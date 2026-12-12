//! Relay mode (`sesad --relay`, ADR 0016): runs on a REMOTE host without any vault or account.
//!
//! It listens on the normal local agent socket, so `sesa run` / `sesa mcp` work unchanged there,
//! and forwards every connection to the upstream socket, the SSH-forwarded socket of the daemon
//! on the user's machine. Per connection it opens the upstream with a signed
//! [`RelayHello`] (the relay's own Ed25519 key, paired once) that carries what the relay saw of the
//! local peer; after the upstream accepted it, bytes are piped unchanged, so the agent's own
//! authentication (token or Ed25519 proof) runs end to end with the laptop daemon.
//!
//! The relay keeps no state besides its key file (`relay.key`, written by `sesa relay pair`)
//! and its configuration. Values pass through it in the responses; root on the remote host can
//! read them anyway.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer, SigningKey};
use sesa_core::ids::AgentId;
use sesa_ipc::peer::{PeerCred, ProcessInfo, process_chain};
use sesa_ipc::proto::{
    ClientAuth, ClientHello, ClientKind, ClientProof, ErrorCode, HelloReply, PROTOCOL_VERSION,
    RelayHello, RelayPeer, RelayProc, Role, read_frame, relay_message, write_frame,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::error::{Error, Result};
use crate::hardening;

/// How long the upstream may take to connect and to finish the relay handshake.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Message for agents when the SSH forward is not active.
pub const NO_UPSTREAM: &str = "no upstream (ssh session with RemoteForward not active)";

/// What the relay is, as it tells the daemon.
#[derive(Debug, Clone)]
pub struct RelayOptions {
    /// Local agent socket the relay listens on.
    pub socket: PathBuf,
    /// Forwarded socket of the daemon on the user's machine.
    pub upstream: PathBuf,
    /// Key file written by `sesa relay pair` (seed line + `agent_id:` line).
    pub key_path: PathBuf,
    pub host: String,
    pub user: String,
    pub machine_id: String,
}

/// The relay's identity: Ed25519 key and the id the laptop daemon gave it at pairing.
pub struct RelayKey {
    signing: SigningKey,
    pub relay_id: Option<AgentId>,
}

impl RelayKey {
    /// Reads the key file (same format as agent keys; refuses group/other access).
    pub fn load(path: &Path) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(Error::Other(format!(
                "relay key {} must not be accessible by group/others (chmod 600)",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(path)?;
        let bad = || Error::Other(format!("relay key {} is malformed", path.display()));
        let (mut seed, mut id) = (None, None);
        for l in text.lines().map(str::trim) {
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some(v) = l.strip_prefix("agent_id:") {
                id = Some(v.trim().parse::<AgentId>().map_err(|_| bad())?);
            } else if l.contains(':') {
                continue; // other metadata lines
            } else {
                let b = B64.decode(l).map_err(|_| bad())?;
                seed = Some(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| bad())?);
            }
        }
        Ok(Self {
            signing: SigningKey::from_bytes(&seed.ok_or_else(bad)?),
            relay_id: id,
        })
    }

    fn sign(&self, challenge_b64: &str, hello: &RelayHello) -> Option<String> {
        let ch = B64.decode(challenge_b64).ok()?;
        let sig = self.signing.sign(&relay_message(&ch, hello));
        Some(B64.encode(sig.to_bytes()))
    }
}

/// A running relay.
pub struct Relay {
    socket: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    pub async fn start(opts: RelayOptions) -> Result<Self> {
        let listener = crate::transport::bind(&opts.socket).await?;
        let inode = std::fs::metadata(&opts.socket)?.ino();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let socket = opts.socket.clone();
        let task = tokio::spawn(serve(Arc::new(opts), listener, inode, shutdown_rx));
        Ok(Self {
            socket,
            shutdown_tx,
            task,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

async fn serve(
    opts: Arc<RelayOptions>,
    listener: UnixListener,
    inode: u64,
    mut shutdown: watch::Receiver<bool>,
) {
    let own_uid = hardening::own_uid();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => match PeerCred::from_socket(&stream) {
                    Ok(peer) if hardening::uid_allowed(peer.uid, own_uid) => {
                        tokio::spawn(forward(opts.clone(), stream, peer, inode));
                    }
                    Ok(peer) => tracing::warn!(uid = peer.uid, "relay: rejecting a different uid"),
                    Err(e) => tracing::warn!("relay: peer identification failed: {e}"),
                },
                Err(e) => {
                    tracing::warn!("relay: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

fn path_str(p: &Path) -> String {
    p.display().to_string()
}

/// Project root of a caller: the nearest directory upwards with `.sesa/agent.toml` or `.git`.
fn project_root(cwd: Option<&Path>) -> Option<PathBuf> {
    cwd?.ancestors()
        .find(|d| d.join(".sesa/agent.toml").is_file() || d.join(".git").exists())
        .map(Path::to_path_buf)
}

/// What the relay saw of the local peer (reported, not proven).
pub(crate) fn peer_info(pid: u32, uid: u32, chain: &[ProcessInfo]) -> RelayPeer {
    let first = chain.first();
    RelayPeer {
        pid,
        uid,
        exe: first.and_then(|p| p.exe.as_deref()).map(path_str),
        cmdline: first.map(|p| p.cmdline.clone()).unwrap_or_default(),
        cwd: first.and_then(|p| p.cwd.as_deref()).map(path_str),
        chain: chain
            .iter()
            .map(|p| RelayProc {
                pid: p.pid,
                exe: p.exe.as_deref().map(path_str),
                cmdline: p.cmdline.clone(),
            })
            .collect(),
        project: project_root(first.and_then(|p| p.cwd.as_deref())).map(|p| path_str(&p)),
    }
}

/// Reads the agent's first frame and answers it with a rejection carrying a clear message
/// (the client library shows `message`).
async fn reject(mut agent: UnixStream, code: ErrorCode, message: &str) {
    let (mut rd, mut wr) = agent.split();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        read_frame::<_, serde_json::Value>(&mut rd),
    )
    .await;
    let _ = write_frame(
        &mut wr,
        &HelloReply::Rejected {
            code,
            message: message.to_owned(),
        },
    )
    .await;
}

/// Opens the upstream and completes the relay handshake. Error = (code, message for the agent).
async fn open_upstream(
    opts: &RelayOptions,
    hello: RelayHello,
) -> std::result::Result<UnixStream, (ErrorCode, String)> {
    let unavailable = |m: &str| (ErrorCode::Unavailable, m.to_owned());
    let mut up =
        match tokio::time::timeout(UPSTREAM_TIMEOUT, UnixStream::connect(&opts.upstream)).await {
            Ok(Ok(s)) => s,
            _ => return Err(unavailable(NO_UPSTREAM)),
        };
    let key = RelayKey::load(&opts.key_path).map_err(|_| {
        unavailable("this relay is not paired with the laptop daemon (run `sesa relay pair`)")
    })?;
    let relay_id = key.relay_id.ok_or_else(|| {
        unavailable("this relay is not paired with the laptop daemon (run `sesa relay pair`)")
    })?;
    let closed = || {
        unavailable(
            "the upstream closed the connection (is sesad running on the laptop and the forward active?)",
        )
    };
    let step = async {
        write_frame(
            &mut up,
            &ClientHello {
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::Relay {
                    relay_id,
                    hello: hello.clone(),
                },
            },
        )
        .await
        .map_err(|_| closed())?;
        let mut reply: HelloReply = read_frame(&mut up).await.map_err(|_| closed())?;
        if let HelloReply::Challenge { challenge } = &reply {
            let signature = key
                .sign(challenge, &hello)
                .ok_or_else(|| unavailable("malformed challenge from the upstream"))?;
            write_frame(&mut up, &ClientProof { signature })
                .await
                .map_err(|_| closed())?;
            reply = read_frame(&mut up).await.map_err(|_| closed())?;
        }
        match reply {
            HelloReply::Accepted(h) if matches!(h.role, Role::Relay { .. }) => Ok(()),
            HelloReply::Rejected { message, .. } => Err((
                ErrorCode::Unauthorized,
                format!(
                    "the laptop daemon refused this relay ({message}); it may have been revoked, run `sesa relay pair`"
                ),
            )),
            _ => Err(unavailable("unexpected answer of the upstream")),
        }
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, step).await {
        Ok(Ok(())) => Ok(up),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(unavailable("the upstream did not answer in time")),
    }
}

async fn forward(opts: Arc<RelayOptions>, agent: UnixStream, peer: PeerCred, inode: u64) {
    let pid = peer.pid;
    let chain = tokio::task::spawn_blocking(move || process_chain(pid))
        .await
        .unwrap_or_default();
    let hello = RelayHello {
        relay_host: opts.host.clone(),
        relay_user: opts.user.clone(),
        relay_machine_id: opts.machine_id.clone(),
        relay_socket_inode: inode,
        peer: peer_info(peer.pid, peer.uid, &chain),
    };
    match open_upstream(&opts, hello).await {
        Ok(mut up) => {
            let mut agent = agent;
            let _ = tokio::io::copy_bidirectional(&mut agent, &mut up).await;
        }
        Err((code, message)) => {
            tracing::info!(pid = peer.pid, "relay: {message}");
            reject(agent, code, &message).await;
        }
    }
}
