//! Relay mode (`sesad --relay`, ADR 0016): runs on a REMOTE host without any vault or account.
//!
//! It listens on the normal local agent socket, so `sesa run` / `sesa mcp` work unchanged there,
//! and forwards every connection to the upstream socket, the SSH-forwarded socket of the daemon
//! on the user's machine. Per connection it opens the upstream with a signed
//! [`RelayHello`] (the relay's own Ed25519 key, paired once) that carries what the relay saw of the
//! local peer; after the upstream accepted it, bytes are piped unchanged, so the agent's own
//! authentication (token or Ed25519 proof) runs end to end with the laptop daemon.
//!
//! Several admins can share one remote account (ADR 0018): every desktop (laptop daemon) has its
//! own forward `upstream-*.sock` in the forward directory and its own key
//! `relays/<desktop id>.key`. The relay decides per connection which forward to use (explicit
//! hint, else the forward of the caller's ssh session, else the only live forward of a
//! `personal` desktop) and refuses otherwise.
//!
//! The relay keeps no state besides its key files (written by `sesa relay pair`) and its
//! configuration. Values pass through it in the responses; root on the remote host can read
//! them anyway.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer, SigningKey};
use sesa_core::ids::AgentId;
use sesa_core::model::{LISTENER_JOBS, RelayTrust, ReportedRoute};
use sesa_ipc::forward::{self, ProcEnv, RealProcEnv};
use sesa_ipc::peer::{PeerCred, ProcessInfo, process_chain};
use sesa_ipc::proto::{
    ClientAuth, ClientHello, ClientKind, ClientProof, ErrorCode, HelloReply, PROTOCOL_VERSION,
    RelayHello, RelayPeer, RelayProc, Role, read_frame, read_frame_raw, relay_message, write_frame,
    write_frame_raw,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::error::{Error, Result};
use crate::hardening;

/// How long the upstream may take to connect and to finish the relay handshake.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Limit for each handshake step with the upstream.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Message for agents when the SSH forward is not active.
pub const NO_UPSTREAM: &str = "no upstream (ssh session with RemoteForward not active)";

/// What the relay is, as it tells the daemon.
#[derive(Clone)]
pub struct RelayOptions {
    /// Local agent socket the relay listens on.
    pub socket: PathBuf,
    /// Single upstream of the old layout (default `upstream.sock` next to the local socket, or
    /// `[relay] upstream` / `--upstream`).
    pub upstream: PathBuf,
    /// `upstream` was set explicitly: it is used for every connection (no session mapping).
    pub upstream_explicit: bool,
    /// Directory with the forwards of the desktops (`upstream-*.sock`).
    pub forward_dir: PathBuf,
    /// Config directory: keys live in `relays/<desktop id>.key`; a legacy `relay.key` there is
    /// moved on first use.
    pub config_dir: PathBuf,
    /// Host name of this machine, reported to the daemon.
    pub host: String,
    /// Account the relay runs as, reported to the daemon.
    pub user: String,
    /// Machine identifier, reported to the daemon.
    pub machine_id: String,
    /// Also serve an ssh-agent socket here (ADR 0022); `None` = no ssh-agent.
    pub ssh_socket: Option<PathBuf>,
    /// Also serve the Vault-compatible API here (ADR 0026); `None` = no Vault API.
    pub vault_socket: Option<PathBuf>,
    /// Opt-in loopback listener of the relay's Vault API.
    pub vault_tcp: Option<std::net::SocketAddr>,
    /// Agent socket for CI job containers (ADR 0030): OIDC hellos only, any uid that the mode
    /// and group of the socket let in.
    pub jobs_socket: Option<PathBuf>,
    /// Vault API socket for CI jobs and the GitLab runner (ADR 0030).
    pub jobs_vault_socket: Option<PathBuf>,
    /// Group of the jobs sockets (name or numeric id).
    pub jobs_group: Option<sesa_core::config::JobsGroup>,
    /// Mode of the jobs sockets.
    pub jobs_mode: u32,
    /// Process and socket access of the session mapping (replaced in tests).
    pub env: Arc<dyn ProcEnv + Send + Sync>,
}

impl std::fmt::Debug for RelayOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayOptions")
            .field("socket", &self.socket)
            .field("upstream", &self.upstream)
            .field("forward_dir", &self.forward_dir)
            .field("config_dir", &self.config_dir)
            .finish_non_exhaustive()
    }
}

impl RelayOptions {
    /// Options with the default forward directory (`/tmp/sesa-<user>`) and the real system.
    #[must_use]
    pub fn new(
        socket: PathBuf,
        upstream: PathBuf,
        config_dir: PathBuf,
        host: String,
        user: String,
        machine_id: String,
    ) -> Self {
        Self {
            socket,
            upstream,
            upstream_explicit: false,
            forward_dir: forward::default_forward_dir(&user),
            config_dir,
            host,
            user,
            machine_id,
            ssh_socket: None,
            vault_socket: None,
            vault_tcp: None,
            jobs_socket: None,
            jobs_vault_socket: None,
            jobs_group: None,
            jobs_mode: sesa_core::config::DEFAULT_JOBS_SOCKET_MODE,
            env: Arc::new(RealProcEnv),
        }
    }
}

/// The relay's identity: Ed25519 key and the id the laptop daemon gave it at pairing.
pub struct RelayKey {
    /// Private key; proves the relay's identity in the handshake.
    signing: SigningKey,
    /// Id assigned by the daemon at pairing; `None` until paired.
    pub relay_id: Option<AgentId>,
}

impl std::fmt::Debug for RelayKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayKey").field("relay_id", &self.relay_id).finish_non_exhaustive()
    }
}

impl RelayKey {
    /// Reads the key file (same format as agent keys; refuses group/other access).
    ///
    /// # Errors
    /// If the file is unreadable, too widely accessible or malformed.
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
            } else if !l.contains(':') {
                // lines with `:` are other metadata
                let b = B64.decode(l).map_err(|_| bad())?;
                seed = Some(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| bad())?);
            }
        }
        Ok(Self { signing: SigningKey::from_bytes(&seed.ok_or_else(bad)?), relay_id: id })
    }

    /// Signature over challenge and hello, base64; `None` if the challenge is not base64.
    fn sign(&self, challenge_b64: &str, hello: &RelayHello) -> Option<String> {
        let ch = B64.decode(challenge_b64).ok()?;
        let sig = self.signing.sign(&relay_message(&ch, hello));
        Some(B64.encode(sig.to_bytes()))
    }
}

/// Shared state of a running relay.
struct Shared {
    /// Options the relay was started with.
    opts: RelayOptions,
    /// Inode of the listening socket file.
    inode: u64,
    /// Listener pid per forward `(inode of the socket file, pid)`: avoids a probe connection
    /// (an ssh channel to the laptop) for every agent connection.
    holders: Mutex<HashMap<PathBuf, (u64, u32)>>,
    /// Desktop id, name and hub flag per forward `(inode, id, name, hub)`.
    desktops: Mutex<HashMap<PathBuf, (u64, String, String, bool)>>,
}

/// A running relay.
pub struct Relay {
    /// Agent socket path.
    socket: PathBuf,
    /// ssh-agent socket path.
    ssh_socket: Option<PathBuf>,
    /// Vault API socket path.
    vault_socket: Option<PathBuf>,
    /// Signals all accept loops to stop.
    shutdown_tx: watch::Sender<bool>,
    /// Accept loop of the agent socket.
    task: tokio::task::JoinHandle<()>,
    /// Accept loop of the ssh-agent socket.
    ssh_task: Option<tokio::task::JoinHandle<()>>,
    /// Accept loops of the Vault API listeners.
    vault_tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Jobs sockets (ADR 0030) that are open, and their tasks.
    jobs_sockets: Vec<PathBuf>,
    /// Accept loops of the jobs sockets.
    jobs_tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Removes stale forward sockets (see [`prune_loop`]).
    prune_task: tokio::task::JoinHandle<()>,
}

/// How often the relay removes stale forward sockets.
const PRUNE_INTERVAL: Duration = Duration::from_secs(10);

/// Removes forward sockets without a listener (left by closed ssh sessions) at start and every
/// [`PRUNE_INTERVAL`]; without `StreamLocalBindUnlink yes` in sshd a stale socket blocks the next
/// `RemoteForward` of the same path.
async fn prune_loop(dir: PathBuf) {
    let mut tick = tokio::time::interval(PRUNE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let d = dir.clone();
        let res =
            tokio::task::spawn_blocking(move || forward::prune_stale(&d, hardening::own_uid()))
                .await;
        if let Ok((removed, failed)) = res {
            for p in removed {
                tracing::info!(socket = %p.display(), "relay: removed stale forward socket (no listener)");
            }
            for p in failed {
                tracing::warn!(socket = %p.display(), "relay: cannot remove stale forward socket");
            }
        }
    }
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay").field("socket", &self.socket).finish_non_exhaustive()
    }
}

impl Relay {
    /// Binds the sockets and starts serving.
    ///
    /// # Errors
    /// If a required socket cannot be bound or its metadata read.
    pub async fn start(opts: RelayOptions) -> Result<Self> {
        let listener = crate::transport::bind(&opts.socket).await?.into_unix();
        let inode = std::fs::metadata(&opts.socket)?.ino();
        // The forward directory exists with mode 0700 before the first `ssh -R` needs it. An
        // unusable directory (foreign owner, group/other access) is reported when it matters.
        if let Err(e) = forward::ensure_forward_dir(&opts.forward_dir, hardening::own_uid()) {
            tracing::warn!("relay: {e}");
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let socket = opts.socket.clone();
        let ssh_socket = opts.ssh_socket.clone();
        let ssh_listener = match &ssh_socket {
            Some(p) => Some(crate::transport::bind(p).await?.into_unix()),
            None => None,
        };
        let vault_socket = opts.vault_socket.clone();
        let vault_listener = match &vault_socket {
            Some(p) => Some(crate::transport::bind(p).await?.into_unix()),
            None => None,
        };
        let vault_tcp = match opts.vault_tcp {
            Some(a) if vault_socket.is_some() => match tokio::net::TcpListener::bind(a).await {
                Ok(l) => {
                    tracing::warn!(%a, "relay Vault API TCP listener enabled: any process on this host can connect, the token is the only protection; prefer the Unix socket");
                    Some(l)
                }
                Err(e) => {
                    tracing::error!("cannot listen on {a} for the Vault API: {e}");
                    None
                }
            },
            _ => None,
        };
        // The jobs sockets (ADR 0030): an unusable one is reported and left out, the relay stays up.
        let mut jobs_listeners: Vec<(PathBuf, UnixListener, bool)> = Vec::new();
        let jobs_wanted = [(&opts.jobs_socket, false), (&opts.jobs_vault_socket, true)];
        if jobs_wanted.iter().any(|(p, _)| p.is_some()) {
            match jobs_gid(opts.jobs_group.as_ref()) {
                Ok(gid) => {
                    for (path, vault) in jobs_wanted {
                        let Some(path) = path else { continue };
                        match bind_jobs(path, &opts.socket, opts.jobs_mode, gid).await {
                            Ok(l) => {
                                tracing::info!(socket = %path.display(), vault, mode = format!("{:o}", opts.jobs_mode), "relay jobs socket open (OIDC job tokens only)");
                                jobs_listeners.push((path.clone(), l, vault));
                            }
                            Err(e) => tracing::error!(
                                "relay: cannot open the jobs socket {}: {e}",
                                path.display()
                            ),
                        }
                    }
                }
                Err(e) => tracing::error!("relay: jobs sockets stay closed: {e}"),
            }
        }
        let shared = Arc::new(Shared {
            opts,
            inode,
            holders: Mutex::new(HashMap::new()),
            desktops: Mutex::new(HashMap::new()),
        });
        let ssh_task = ssh_listener
            .map(|l| tokio::spawn(serve_ssh_agent(shared.clone(), l, shutdown_rx.clone())));
        let mut vault_tasks = Vec::new();
        if let Some(l) = vault_listener {
            vault_tasks.push(tokio::spawn(serve_vault_unix(
                shared.clone(),
                l,
                shutdown_rx.clone(),
            )));
        }
        if let Some(l) = vault_tcp {
            vault_tasks.push(tokio::spawn(serve_vault_tcp(shared.clone(), l, shutdown_rx.clone())));
        }
        let mut jobs_sockets = Vec::new();
        let mut jobs_tasks = Vec::new();
        for (path, l, vault) in jobs_listeners {
            jobs_sockets.push(path);
            jobs_tasks.push(tokio::spawn(serve_jobs(
                shared.clone(),
                l,
                vault,
                shutdown_rx.clone(),
            )));
        }
        let prune_task = tokio::spawn(prune_loop(shared.opts.forward_dir.clone()));
        let task = tokio::spawn(serve(shared, listener, shutdown_rx));
        Ok(Self {
            socket,
            ssh_socket,
            vault_socket,
            shutdown_tx,
            task,
            ssh_task,
            vault_tasks,
            jobs_sockets,
            jobs_tasks,
            prune_task,
        })
    }

    /// Path of the ssh-agent socket, if the relay serves one.
    #[must_use]
    pub fn ssh_socket_path(&self) -> Option<&Path> {
        self.ssh_socket.as_deref()
    }

    /// Path of the Vault API socket, if the relay serves one.
    #[must_use]
    pub fn vault_socket_path(&self) -> Option<&Path> {
        self.vault_socket.as_deref()
    }

    /// Path of the agent socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// Jobs sockets (agent, Vault API) that are open (ADR 0030).
    #[must_use]
    pub fn jobs_socket_paths(&self) -> &[PathBuf] {
        &self.jobs_sockets
    }

    /// Stops all accept loops and removes the sockets.
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public API, awaited by the daemon and tests"
    )]
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
        self.prune_task.abort();
        let _ = std::fs::remove_file(&self.socket);
        if let Some(t) = &self.ssh_task {
            t.abort();
        }
        if let Some(p) = &self.ssh_socket {
            let _ = std::fs::remove_file(p);
        }
        for t in &self.vault_tasks {
            t.abort();
        }
        if let Some(p) = &self.vault_socket {
            let _ = std::fs::remove_file(p);
        }
        for t in &self.jobs_tasks {
            t.abort();
        }
        for p in &self.jobs_sockets {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Accept loop of the agent socket; only allowed uids are served.
async fn serve(shared: Arc<Shared>, listener: UnixListener, mut shutdown: watch::Receiver<bool>) {
    let own_uid = hardening::own_uid();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => match PeerCred::from_socket(&stream) {
                    Ok(peer) if hardening::uid_allowed(peer.uid, own_uid) => {
                        tokio::spawn(forward(shared.clone(), stream, peer));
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

/// Lossy string form of a path for the protocol.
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
        cmdline: first.map_or_default(|p| p.cmdline.clone()),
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

/// Which forward a connection uses and how the relay found out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// Upstream socket to connect to.
    pub path: PathBuf,
    /// `explicit`, `session`, `single` or `legacy`.
    pub mapping: &'static str,
    /// sshd session process that led to this choice.
    pub sshd_pid: Option<u32>,
}

/// What the agent's hello says about itself (reported, only used as hints).
#[derive(Debug, Default, serde::Deserialize)]
struct HelloHints {
    /// Hints from the client hello.
    #[serde(default)]
    hints: Option<sesa_ipc::proto::ClientHints>,
}

/// Inode of the path itself (symlinks not followed).
fn inode_of(p: &Path) -> Option<u64> {
    std::fs::symlink_metadata(p).ok().map(|m| m.ino())
}

impl Shared {
    /// Pid of the process that listens on `path`, cached while the socket file is unchanged and
    /// that process exists. `None` = nobody answers.
    fn holder(&self, path: &Path) -> Option<u32> {
        let ino = inode_of(path)?;
        if let Some((i, pid)) = self
            .holders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .copied()
            && i == ino
            && self.opts.env.node(pid).is_some()
        {
            return Some(pid);
        }
        let pid = self.opts.env.listener_pid(path)?;
        self.holders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(path.to_owned(), (ino, pid));
        Some(pid)
    }

    /// All forwards: the discovered ones plus the legacy single upstream if it exists.
    fn forwards(&self) -> Vec<PathBuf> {
        let mut v = forward::discover(&self.opts.forward_dir, hardening::own_uid());
        if !v.contains(&self.opts.upstream)
            && std::fs::symlink_metadata(&self.opts.upstream).is_ok()
        {
            v.push(self.opts.upstream.clone());
        }
        v
    }

    /// Desktop id and name behind a forward (cached per socket file).
    async fn desktop(&self, path: &Path) -> Option<(String, String)> {
        self.upstream_identity(path).await.map(|(id, name, _)| (id, name))
    }

    /// Desktop id, name and whether the daemon behind `path` is a hub (cached per socket file).
    async fn upstream_identity(&self, path: &Path) -> Option<(String, String, bool)> {
        let ino = inode_of(path)?;
        if let Some((i, id, name, hub)) = self
            .desktops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .cloned()
            && i == ino
        {
            return Some((id, name, hub));
        }
        let (id, name, hub) = query_desktop(path).await?;
        if !forward::valid_desktop_id(&id) {
            return None;
        }
        self.desktops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(path.to_owned(), (ino, id.clone(), name.clone(), hub));
        Some((id, name, hub))
    }

    /// Key for desktop `id`: its own key file, else the legacy `relay.key` (moved on use).
    fn key_for(&self, id: &str) -> Option<(RelayKey, bool)> {
        if let Some(p) = forward::relay_key_path(&self.opts.config_dir, id)
            && p.exists()
        {
            return RelayKey::load(&p).ok().map(|k| (k, false));
        }
        let legacy = forward::legacy_key_path(&self.opts.config_dir);
        legacy.exists().then(|| RelayKey::load(&legacy).ok()).flatten().map(|k| (k, true))
    }

    /// Trust level of the pairing with the desktop behind `path`, asked with a handshake.
    async fn trust_of(&self, path: &Path) -> Option<RelayTrust> {
        for attempt in 0..2 {
            let (id, _) = self.desktop(path).await?;
            let hello = self.hello(None, None);
            if let Some((key, _)) = self.key_for(&id)
                && let Ok((_up, trust)) = handshake(path, &key, hello).await
            {
                return trust.map(|(t, legacy)| if legacy { RelayTrust::Personal } else { t });
            }
            // A socket file can reappear with the same inode but another desktop behind it
            // (new forward after a reconnect, inode reuse): forget the cached identity once.
            if attempt == 0 {
                self.desktops
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(path);
            }
        }
        None
    }

    /// Hello describing this relay and, if known, the local peer.
    fn hello(&self, peer: Option<RelayPeer>, route: Option<ReportedRoute>) -> RelayHello {
        RelayHello {
            relay_host: self.opts.host.clone(),
            relay_user: self.opts.user.clone(),
            relay_machine_id: self.opts.machine_id.clone(),
            relay_socket_inode: self.inode,
            peer: peer.unwrap_or(RelayPeer {
                pid: std::process::id(),
                uid: hardening::own_uid(),
                exe: None,
                cmdline: Vec::new(),
                cwd: None,
                chain: Vec::new(),
                project: None,
            }),
            route,
        }
    }

    /// Chooses the forward of a connection (ADR 0018). Error = (code, message for the agent).
    async fn select(
        self: &Arc<Self>,
        hint: Option<&sesa_ipc::proto::ClientHints>,
        peer_pid: u32,
    ) -> std::result::Result<Selected, (ErrorCode, String)> {
        let unavailable = |m: String| (ErrorCode::Unavailable, m);
        let o = &self.opts;
        // 1. explicit: SESA_UPSTREAM of the client, else `[relay] upstream`.
        if let Some(h) = hint.and_then(|h| h.upstream.as_deref()) {
            let p = PathBuf::from(h);
            if forward::is_in_forward_dir(&p, &o.forward_dir) || p == o.upstream {
                return Ok(Selected { path: p, mapping: "explicit", sshd_pid: None });
            }
            return Err((
                ErrorCode::BadRequest,
                format!(
                    "SESA_UPSTREAM must name a forward socket inside {} (upstream-*.sock)",
                    o.forward_dir.display()
                ),
            ));
        }
        if o.upstream_explicit {
            return Ok(Selected { path: o.upstream.clone(), mapping: "explicit", sshd_pid: None });
        }
        // 2. session ancestry.
        let (this, uid) = (self.clone(), hardening::own_uid());
        let (all, live) = tokio::task::spawn_blocking(move || {
            let all = this.forwards();
            // Resolve (and cache) the holders; only forwards that answer take part.
            let live: Vec<PathBuf> =
                all.iter().filter(|f| this.holder(f).is_some()).cloned().collect();
            (all, live)
        })
        .await
        .unwrap_or_default();
        if all.is_empty() {
            let mut m = NO_UPSTREAM.to_owned();
            if let Err(e) = forward::validate_forward_dir(&o.forward_dir, uid)
                && o.forward_dir.exists()
            {
                m = format!("{m}; {e}");
            }
            return Err(unavailable(m));
        }
        // The old single upstream keeps working without any mapping.
        if all.len() == 1 && all[0] == o.upstream {
            return Ok(Selected { path: o.upstream.clone(), mapping: "legacy", sshd_pid: None });
        }
        let this = self.clone();
        let live2 = live.clone();
        let sm = tokio::task::spawn_blocking(move || {
            // The env's `listener_pid` is served from the cache by `holder`.
            let env = HolderEnv(&this);
            forward::map_by_session(&env, peer_pid, uid, &live2)
        })
        .await
        .map_err(|_| unavailable("internal error".into()))?;
        if let Some(path) = sm.forward {
            return Ok(Selected { path, mapping: "session", sshd_pid: sm.sshd_pid });
        }
        // 3. no session match: exactly one live forward of a personal desktop.
        if live.len() == 1 {
            let trust = self.trust_of(&live[0]).await;
            if trust == Some(RelayTrust::Personal) {
                return Ok(Selected {
                    path: live[0].clone(),
                    mapping: "single",
                    sshd_pid: sm.sshd_pid,
                });
            }
            tracing::info!(
                trust = ?trust,
                "relay: the only live forward is not used without a session match (needs a personal pairing)"
            );
        }
        // 4. no session match and no personal desktop: processes that are not under any
        // desktop's ssh session use the hub forward when exactly one live forward is a hub
        // (ADR 0027). A desktop forward is never chosen this way; the hub's pairing decides.
        let mut hubs = Vec::new();
        for f in &live {
            if self.upstream_identity(f).await.is_some_and(|(_, _, hub)| hub) {
                hubs.push(f.clone());
            }
        }
        if hubs.len() == 1 {
            return Ok(Selected { path: hubs.remove(0), mapping: "hub", sshd_pid: sm.sshd_pid });
        }
        let mut names = Vec::new();
        for f in &live {
            let n = self.desktop(f).await.map_or_else(|| "unknown desktop".to_owned(), |(_, n)| n);
            names.push((n, f.clone()));
        }
        Err((ErrorCode::Unavailable, forward::ambiguous_message(&names)))
    }
}

/// Asks the daemon behind a forward for its desktop id and name (pairing role, no secrets).
async fn query_desktop(path: &Path) -> Option<(String, String, bool)> {
    use sesa_ipc::proto::{Request, RequestEnvelope, Response, ServerMessage};
    let step = async {
        let mut s = UnixStream::connect(path).await.ok()?;
        write_frame(
            &mut s,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::Pairing { display_name: "relay".to_owned() },
                hints: None,
            },
        )
        .await
        .ok()?;
        let reply: HelloReply = read_frame(&mut s).await.ok()?;
        if !matches!(reply, HelloReply::Accepted(_)) {
            return None;
        }
        write_frame(&mut s, &RequestEnvelope { id: 1, body: Request::DesktopInfo }).await.ok()?;
        loop {
            match read_frame::<_, ServerMessage>(&mut s).await.ok()? {
                ServerMessage::Response(r) if r.id == 1 => {
                    return match r.body {
                        Response::Desktop { desktop_id, name, hub } => Some((
                            desktop_id,
                            name.chars().filter(|c| !c.is_control()).take(64).collect(),
                            hub,
                        )),
                        _ => None,
                    };
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, step).await.ok()?
}

/// [`ProcEnv`] over the relay's cached holder lookups.
struct HolderEnv<'a>(&'a Shared);

impl ProcEnv for HolderEnv<'_> {
    fn node(&self, pid: u32) -> Option<forward::ProcNode> {
        self.0.opts.env.node(pid)
    }
    fn listener_pid(&self, path: &Path) -> Option<u32> {
        self.0.holder(path)
    }
}

/// Opens `path` and completes the relay handshake; returns the connection and the trust level
/// the laptop reported (`(level, legacy)`).
async fn handshake(
    path: &Path,
    key: &RelayKey,
    hello: RelayHello,
) -> std::result::Result<(UnixStream, Option<(RelayTrust, bool)>), (ErrorCode, String)> {
    let unavailable = |m: &str| (ErrorCode::Unavailable, m.to_owned());
    let Ok(Ok(mut up)) = tokio::time::timeout(UPSTREAM_TIMEOUT, UnixStream::connect(path)).await
    else {
        return Err(unavailable(NO_UPSTREAM));
    };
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
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::Relay { relay_id, hello: hello.clone() },
                hints: None,
            },
        )
        .await
        .map_err(|_| closed())?;
        let mut reply: HelloReply = read_frame(&mut up).await.map_err(|_| closed())?;
        if let HelloReply::Challenge { challenge, .. } = &reply {
            let signature = key
                .sign(challenge, &hello)
                .ok_or_else(|| unavailable("malformed challenge from the upstream"))?;
            write_frame(&mut up, &ClientProof { signature }).await.map_err(|_| closed())?;
            reply = read_frame(&mut up).await.map_err(|_| closed())?;
        }
        match reply {
            HelloReply::Accepted(h) if matches!(h.role, Role::Relay { .. }) => {
                Ok(h.relay_trust.map(|t| (t, h.relay_trust_legacy)))
            }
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
        Ok(Ok(t)) => Ok((up, t)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(unavailable("the upstream did not answer in time")),
    }
}

/// Opens the selected forward with the key of its desktop. Error = (code, message).
async fn open_upstream(
    shared: &Shared,
    sel: &Selected,
    mut hello: RelayHello,
    client_addr: Option<String>,
    listener: Option<&str>,
) -> std::result::Result<UnixStream, (ErrorCode, String)> {
    let unavailable = |m: &str| (ErrorCode::Unavailable, m.to_owned());
    let Some((desktop_id, desktop_name)) = shared.desktop(&sel.path).await else {
        return Err(unavailable(NO_UPSTREAM));
    };
    hello.route = Some(ReportedRoute {
        forward: Some(path_str(&sel.path)),
        desktop_id: Some(desktop_id.clone()),
        mapping: Some(sel.mapping.to_owned()),
        sshd_pid: sel.sshd_pid,
        client_addr,
        container: container_of(hello.peer.pid),
        listener: listener.map(str::to_owned),
    });
    let Some((key, legacy)) = shared.key_for(&desktop_id) else {
        return Err(unavailable(&format!(
            "this relay is not paired with the laptop daemon of desktop {desktop_name} (run `sesa relay pair`)"
        )));
    };
    if key.relay_id.is_none() {
        return Err(unavailable(&format!(
            "this relay is not paired with the laptop daemon of desktop {desktop_name} (run `sesa relay pair`)"
        )));
    }
    let (up, _) = handshake(&sel.path, &key, hello).await?;
    if legacy {
        // The old key is accepted by this desktop: it belongs to it from now on.
        match forward::migrate_legacy_key(&shared.opts.config_dir, &desktop_id) {
            Ok(true) => tracing::info!(desktop = %desktop_id, "relay: moved relay.key to relays/"),
            Ok(false) => {}
            Err(e) => tracing::warn!("relay: cannot move relay.key: {e}"),
        }
    }
    Ok(up)
}

/// `SSH_CONNECTION` is `client-ip client-port server-ip server-port`; the relay reports the
/// client address only (and only if it looks like an address).
fn client_addr(ssh_connection: Option<&str>) -> Option<String> {
    let a = ssh_connection?.split_whitespace().next()?;
    (a.len() <= 64 && a.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':'))
        .then(|| a.to_owned())
}

/// Forwards a connection of the normal agent socket.
async fn forward(shared: Arc<Shared>, agent: UnixStream, peer: PeerCred) {
    forward_conn(shared, agent, peer, false).await;
}

/// Why a connection to a jobs socket is refused, `None` if its first frame is an OIDC hello.
fn jobs_refusal(first: &[u8]) -> Option<&'static str> {
    match serde_json::from_slice::<ClientHello>(first) {
        Ok(h) if matches!(h.auth, ClientAuth::Oidc { .. }) => None,
        Ok(_) => Some(JOBS_ONLY_OIDC),
        Err(_) => Some("not a sesa client hello"),
    }
}

/// Answer to a hello of another kind on a jobs socket.
pub const JOBS_ONLY_OIDC: &str = "this socket accepts CI job tokens only (`sesa run --oidc-token-env VAR`); bearer tokens, keys and the approver role are not available here";

/// Forwards one agent connection. `jobs`: the connection came in on a jobs socket (ADR 0030):
/// only an OIDC hello is accepted, hints (an explicit upstream) are ignored, and the daemon is
/// told which listener it was.
async fn forward_conn(shared: Arc<Shared>, agent: UnixStream, peer: PeerCred, jobs: bool) {
    let mut agent = agent;
    // The agent's hello is read first: it may carry hints (SESA_UPSTREAM); it is forwarded
    // unchanged once the upstream accepted the relay.
    let Ok(Ok(mut first)) =
        tokio::time::timeout(Duration::from_secs(10), read_frame_raw(&mut agent, 64 * 1024)).await
    else {
        return;
    };
    if jobs && let Some(message) = jobs_refusal(&first) {
        zeroize::Zeroize::zeroize(&mut first);
        tracing::info!(pid = peer.pid, uid = peer.uid, "relay jobs socket: {message}");
        let (_rd, mut wr) = agent.split();
        let _ = write_frame(
            &mut wr,
            &HelloReply::Rejected { code: ErrorCode::Unauthorized, message: message.to_owned() },
        )
        .await;
        return;
    }
    let mut hints: HelloHints = serde_json::from_slice(&first).unwrap_or_default();
    if jobs {
        hints.hints = None;
    }
    let pid = peer.pid;
    let chain = tokio::task::spawn_blocking(move || process_chain(pid)).await.unwrap_or_default();
    let result = async {
        let sel = shared.select(hints.hints.as_ref(), pid).await?;
        let hello = shared.hello(Some(peer_info(peer.pid, peer.uid, &chain)), None);
        let addr = client_addr(hints.hints.as_ref().and_then(|h| h.ssh_connection.as_deref()));
        open_upstream(&shared, &sel, hello, addr, jobs.then_some(LISTENER_JOBS)).await
    }
    .await;
    match result {
        Ok(mut up) => {
            let ok = write_frame_raw(&mut up, &first).await.is_ok();
            zeroize::Zeroize::zeroize(&mut first);
            if ok {
                let _ = tokio::io::copy_bidirectional(&mut agent, &mut up).await;
            }
        }
        Err((code, message)) => {
            zeroize::Zeroize::zeroize(&mut first);
            tracing::info!(pid = peer.pid, "relay: {message}");
            // The first frame is consumed already: answer it directly.
            let (_rd, mut wr) = agent.split();
            let _ = write_frame(&mut wr, &HelloReply::Rejected { code, message }).await;
        }
    }
}

// -------------------------------------------------------------------- ssh-agent (ADR 0022)

/// Accepts ssh-agent connections of the relay until shutdown.
async fn serve_ssh_agent(
    shared: Arc<Shared>,
    listener: UnixListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let own_uid = hardening::own_uid();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => match PeerCred::from_socket(&stream) {
                    Ok(peer) if hardening::uid_allowed(peer.uid, own_uid) => {
                        tokio::spawn(forward_ssh_agent(shared.clone(), stream, peer));
                    }
                    Ok(peer) => tracing::warn!(uid = peer.uid, "relay ssh-agent: rejecting a different uid"),
                    Err(e) => tracing::warn!("relay ssh-agent: peer identification failed: {e}"),
                },
                Err(e) => {
                    tracing::warn!("relay ssh-agent: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Opens the desktop connection of one ssh-agent client: relay hello, then the ssh-agent hello.
async fn open_ssh_upstream(
    shared: &Arc<Shared>,
    peer: &PeerCred,
    chain: &[ProcessInfo],
) -> std::result::Result<UnixStream, (ErrorCode, String)> {
    let unavailable = |m: &str| (ErrorCode::Unavailable, m.to_owned());
    // An ssh client has no way to tell hints: session ancestry, the explicit upstream or the
    // single personal desktop decide (ADR 0018).
    let sel = shared.select(None, peer.pid).await?;
    let hello = shared.hello(Some(peer_info(peer.pid, peer.uid, chain)), None);
    let mut up = open_upstream(shared, &sel, hello, None, None).await?;
    let step = async {
        write_frame(
            &mut up,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::SshAgent,
                hints: None,
            },
        )
        .await
        .map_err(|_| unavailable("the upstream closed the connection"))?;
        match read_frame::<_, HelloReply>(&mut up)
            .await
            .map_err(|_| unavailable("the upstream closed the connection"))?
        {
            HelloReply::Accepted(h) if h.role == Role::SshAgent => Ok(()),
            HelloReply::Rejected { code, message } => Err((code, message)),
            _ => Err(unavailable("unexpected answer of the upstream")),
        }
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, step).await {
        Ok(Ok(())) => Ok(up),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(unavailable("the upstream did not answer in time")),
    }
}

/// Pipes one ssh-agent client to the desktop, or answers every request with failure.
async fn forward_ssh_agent(shared: Arc<Shared>, mut agent: UnixStream, peer: PeerCred) {
    use crate::sshagent::wire;
    let pid = peer.pid;
    let chain = tokio::task::spawn_blocking(move || process_chain(pid)).await.unwrap_or_default();
    match open_ssh_upstream(&shared, &peer, &chain).await {
        Ok(mut up) => {
            // The agent protocol is length-framed and the desktop enforces its limits: bytes are
            // passed on unchanged in both directions.
            let _ = tokio::io::copy_bidirectional(&mut agent, &mut up).await;
        }
        Err((_, message)) => {
            tracing::info!(pid, "relay ssh-agent: {message}");
            // No desktop: every request fails and ssh falls back to its other methods.
            while let Ok(Some(_)) = wire::read_frame(&mut agent).await {
                if wire::write_frame(&mut agent, &[wire::FAILURE]).await.is_err() {
                    break;
                }
            }
        }
    }
}

// -------------------------------------------------------------------- Vault API (ADR 0026)

/// Accepts Vault API connections on the Unix socket of the relay until shutdown.
async fn serve_vault_unix(
    shared: Arc<Shared>,
    listener: UnixListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let own_uid = hardening::own_uid();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => match PeerCred::from_socket(&stream) {
                    Ok(peer) if hardening::uid_allowed(peer.uid, own_uid) => {
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            let pid = peer.pid;
                            let chain = tokio::task::spawn_blocking(move || process_chain(pid))
                                .await
                                .unwrap_or_default();
                            forward_vault(shared, stream, peer.pid, peer.uid, chain, false).await;
                        });
                    }
                    Ok(peer) => tracing::warn!(uid = peer.uid, "relay Vault API: rejecting a different uid"),
                    Err(e) => tracing::warn!("relay Vault API: peer identification failed: {e}"),
                },
                Err(e) => {
                    tracing::warn!("relay Vault API: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Accept loop of the opt-in Vault API TCP listener; loopback peers only.
async fn serve_vault_tcp(
    shared: Arc<Shared>,
    listener: tokio::net::TcpListener,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, peer)) if peer.ip().is_loopback() => {
                    // The client process is unknown (no peer credentials on TCP); the approver
                    // is told.
                    let label = format!("tcp {peer} (process unknown)");
                    let chain = vec![ProcessInfo {
                        pid: 0,
                        ppid: 0,
                        uid: hardening::own_uid(),
                        exe: Some(PathBuf::from(label)),
                        cmdline: Vec::new(),
                        cwd: None,
                        start_time_ticks: 0,
                    }];
                    tokio::spawn(forward_vault(shared.clone(), stream, 0, hardening::own_uid(), chain, false));
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("relay Vault API: tcp accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Opens the desktop connection of one Vault API client: relay hello, then the Vault API hello.
async fn open_vault_upstream(
    shared: &Arc<Shared>,
    pid: u32,
    uid: u32,
    chain: &[ProcessInfo],
    jobs: bool,
) -> std::result::Result<UnixStream, (ErrorCode, String)> {
    let unavailable = |m: &str| (ErrorCode::Unavailable, m.to_owned());
    // An HTTP client cannot carry hints: session ancestry, the explicit upstream or the single
    // personal desktop decide (ADR 0018).
    let sel = shared.select(None, pid).await?;
    let hello = shared.hello(Some(peer_info(pid, uid, chain)), None);
    let mut up = open_upstream(shared, &sel, hello, None, jobs.then_some(LISTENER_JOBS)).await?;
    let step = async {
        write_frame(
            &mut up,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::VaultApi,
                hints: None,
            },
        )
        .await
        .map_err(|_| unavailable("the upstream closed the connection"))?;
        match read_frame::<_, HelloReply>(&mut up)
            .await
            .map_err(|_| unavailable("the upstream closed the connection"))?
        {
            HelloReply::Accepted(h) if h.role == Role::VaultApi => Ok(()),
            HelloReply::Rejected { code, message } => Err((code, message)),
            _ => Err(unavailable("unexpected answer of the upstream")),
        }
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, step).await {
        Ok(Ok(())) => Ok(up),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(unavailable("the upstream did not answer in time")),
    }
}

/// Pipes one Vault API client to the desktop, or answers each request with an error.
async fn forward_vault<S>(
    shared: Arc<Shared>,
    mut client: S,
    pid: u32,
    uid: u32,
    chain: Vec<ProcessInfo>,
    jobs: bool,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use crate::vault_api::http;
    match open_vault_upstream(&shared, pid, uid, &chain, jobs).await {
        Ok(mut up) => {
            // HTTP is passed on unchanged; the desktop parses it and enforces its limits.
            let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
        }
        Err((_, message)) => {
            tracing::info!(pid, "relay Vault API: {message}");
            // No desktop: every request fails with a readable error.
            let mut rd = tokio::io::BufReader::new(&mut client);
            while let http::Next::Request(req) = http::read_request(&mut rd).await {
                let resp = http::Response::error(503, &message);
                if http::write_response(rd.get_mut(), &resp, req.method == "HEAD", req.close)
                    .await
                    .is_err()
                    || req.close
                {
                    break;
                }
            }
        }
    }
}

// -------------------------------------------------------------------- jobs sockets (ADR 0030)

/// Numeric group id of the jobs sockets.
fn jobs_gid(g: Option<&sesa_core::config::JobsGroup>) -> std::result::Result<Option<u32>, String> {
    use sesa_core::config::JobsGroup;
    match g {
        None => Ok(None),
        Some(JobsGroup::Gid(n)) => Ok(Some(*n)),
        Some(JobsGroup::Name(n)) => crate::remote_approver::gid_of_group(n)
            .map(Some)
            .ok_or_else(|| format!("jobs_socket_group `{n}` does not exist in /etc/group")),
    }
}

/// Directory mode that lets the same circle traverse that the socket mode lets connect.
const fn jobs_dir_mode(sock_mode: u32) -> u32 {
    let mut m = 0o700;
    if sock_mode & 0o060 != 0 {
        m |= 0o050;
    }
    if sock_mode & 0o006 != 0 {
        m |= 0o005;
    }
    m
}

/// Opens a jobs socket: its own directory (created with the matching mode), a stale socket is
/// replaced only if nobody answers, then group and mode are applied. The socket directory is what
/// the runner mounts into job containers, so it must not be the directory of the normal sockets.
async fn bind_jobs(
    path: &Path,
    main_socket: &Path,
    mode: u32,
    gid: Option<u32>,
) -> Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let Some(dir) = path.parent() else {
        return Err(Error::Other("the jobs socket has no directory".into()));
    };
    if Some(dir) == main_socket.parent() {
        return Err(Error::Other(format!(
            "the jobs socket must be in its own directory, not next to {}: that directory is mounted into job containers",
            main_socket.display()
        )));
    }
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(jobs_dir_mode(mode)))?;
        if let Some(g) = gid {
            let _ = std::os::unix::fs::chown(dir, None, Some(g));
        }
    } else if let Ok(m) = std::fs::metadata(dir) {
        let want = jobs_dir_mode(mode);
        if m.permissions().mode() & want & 0o077 != want & 0o077 {
            tracing::warn!(
                "{} is not traversable by everyone the socket mode {:o} lets in (needs {:o})",
                dir.display(),
                mode,
                want
            );
        }
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return Err(Error::Other(format!("something already answers on {}", path.display())));
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    // Closed first; opened only after the group is in place.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    if let Some(g) = gid
        && let Err(e) = std::os::unix::fs::chown(path, None, Some(g))
    {
        let _ = std::fs::remove_file(path);
        return Err(Error::Other(format!(
            "cannot give {} to group {g}: {e} (the relay user must be a member of it)",
            path.display()
        )));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

/// Accepts connections of a jobs socket. Every uid that the file mode lets connect is served:
/// the protection is the OIDC token of the job, checked by the daemon, not the account.
async fn serve_jobs(
    shared: Arc<Shared>,
    listener: UnixListener,
    vault: bool,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => match PeerCred::from_socket(&stream) {
                    Ok(peer) => {
                        let shared = shared.clone();
                        if vault {
                            tokio::spawn(async move {
                                let pid = peer.pid;
                                let chain = tokio::task::spawn_blocking(move || process_chain(pid))
                                    .await
                                    .unwrap_or_default();
                                forward_vault(shared, stream, peer.pid, peer.uid, chain, true).await;
                            });
                        } else {
                            tokio::spawn(forward_conn(shared, stream, peer, true));
                        }
                    }
                    Err(e) => tracing::warn!("relay jobs socket: peer identification failed: {e}"),
                },
                Err(e) => {
                    tracing::warn!("relay jobs socket: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Container the process runs in, if its cgroup path says so. macOS has no cgroups (containers
/// run in a virtual machine), so there is never one.
#[cfg(target_os = "macos")]
const fn container_of(_pid: u32) -> Option<String> {
    None
}

/// Container the process runs in, if its cgroup path says so.
#[cfg(not(target_os = "macos"))]
fn container_of(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    sesa_core::container::container_from_cgroup(
        &std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?,
    )
}

#[cfg(test)]
mod jobs_tests {
    use super::*;

    #[test]
    fn jobs_hello_must_be_oidc() {
        use sesa_ipc::proto::SecretValue;
        let hello = |auth| {
            serde_json::to_vec(&ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Cli,
                auth,
                hints: None,
            })
            .unwrap()
        };
        assert_eq!(jobs_refusal(&hello(ClientAuth::Oidc { jwt: SecretValue::new("a.b.c") })), None);
        for auth in [
            ClientAuth::AgentToken { token: SecretValue::new("sesa_x") },
            ClientAuth::Approver { secret: SecretValue::new("s") },
            ClientAuth::Pairing { display_name: "x".into() },
            ClientAuth::Ed25519 { agent_id: AgentId::new() },
        ] {
            assert_eq!(jobs_refusal(&hello(auth)), Some(JOBS_ONLY_OIDC));
        }
        assert!(jobs_refusal(b"{}").is_some());
        assert!(jobs_refusal(b"not json").is_some());
    }

    #[test]
    fn jobs_dir_modes() {
        assert_eq!(jobs_dir_mode(0o660), 0o750);
        assert_eq!(jobs_dir_mode(0o666), 0o755);
        assert_eq!(jobs_dir_mode(0o600), 0o700);
    }
}
