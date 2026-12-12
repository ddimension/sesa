//! Unix-socket transport: bind, accept, peer identification, handshake, per-connection tasks.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::RngCore;
use sesa_core::ids::AgentId;
use sesa_core::model::AgentAuthKind;
use sesa_core::model::CallerContext;
use sesa_core::token::TokenHash;
use sesa_ipc::peer::{AnchorRule, PeerCred, anchor_label, find_anchor, process_chain};
use sesa_ipc::proto::{
    CHALLENGE_LEN, ClientAuth, ClientHello, ClientProof, ErrorCode, HelloReply,
    MIN_PROTOCOL_VERSION, PROTOCOL_VERSION, Request, RequestEnvelope, ResponseEnvelope, Role,
    ServerHello, ServerMessage, auth_message, read_frame, write_frame,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::error::{Error, Result};
use crate::{Inner, hardening};

/// Per-connection state handed to the request handler.
pub struct Conn {
    pub role: Role,
    pub caller: CallerContext,
    pub out: mpsc::UnboundedSender<ServerMessage>,
}

/// Creates the socket (dir 0700, socket 0600). A stale socket is removed only if nobody answers.
pub async fn bind(path: &Path) -> Result<UnixListener> {
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        } else if let Ok(m) = std::fs::metadata(dir)
            && m.permissions().mode() & 0o077 != 0
        {
            tracing::warn!("socket directory {} is accessible by others", dir.display());
        }
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return Err(Error::Other(format!(
                "a daemon already answers on {}",
                path.display()
            )));
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub async fn serve(inner: Arc<Inner>, listener: UnixListener, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok((stream, _)) => {
                    // Identify the peer immediately after accept (before any data is read).
                    match PeerCred::from_socket(&stream) {
                        Ok(peer) => { tokio::spawn(connection(inner.clone(), stream, peer)); }
                        Err(e) => tracing::warn!("peer identification failed: {e}"),
                    }
                }
                Err(e) => {
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

async fn caller_context(peer: &PeerCred, hostname: Option<String>) -> CallerContext {
    caller_with_chain(peer, hostname).await.0
}

/// Caller context and the process chain it was derived from (innermost first).
pub(crate) async fn caller_with_chain(
    peer: &PeerCred,
    hostname: Option<String>,
) -> (CallerContext, Vec<sesa_ipc::peer::ProcessInfo>) {
    let pid = peer.pid;
    let chain = tokio::task::spawn_blocking(move || process_chain(pid))
        .await
        .unwrap_or_default();
    let rules = AnchorRule::defaults();
    let anchor = find_anchor(&chain, &rules).and_then(|i| chain.get(i));
    let ctx = CallerContext {
        pid,
        uid: peer.uid,
        exe: chain.first().and_then(|p| p.exe.clone()),
        cwd: chain.first().and_then(|p| p.cwd.clone()),
        anchor_exe: anchor.and_then(|p| p.exe.clone()),
        anchor_label: anchor.and_then(|p| anchor_label(p, &rules)),
        host: hostname,
        remote: false,
    };
    (ctx, chain)
}

fn authenticate(
    inner: &Inner,
    hello: &ClientHello,
) -> std::result::Result<Role, (ErrorCode, String)> {
    if !(MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&hello.version) {
        return Err((
            ErrorCode::VersionMismatch,
            format!("protocol version {} not supported", hello.version),
        ));
    }
    let unauthorized = || (ErrorCode::Unauthorized, "authentication failed".to_owned());
    match &hello.auth {
        ClientAuth::Approver { secret } => {
            if TokenHash::of(secret.expose()).ct_eq(&inner.approver_hash) {
                Ok(Role::Approver)
            } else {
                Err(unauthorized())
            }
        }
        ClientAuth::AgentToken { token } => {
            let h = TokenHash::of(token.expose());
            let agents = inner
                .store
                .agents()
                .map_err(|_| (ErrorCode::Internal, "store error".to_owned()))?;
            // Compare against every agent (constant-time per comparison, no early exit).
            let mut found = None;
            for a in &agents {
                // Only bearer agents authenticate by token; key-paired agents have no hash.
                if a.auth == AgentAuthKind::BearerToken
                    && a.token_hash.as_ref().is_some_and(|t| t.ct_eq(&h))
                {
                    found = Some(a.id);
                }
            }
            found
                .map(|agent_id| Role::Agent { agent_id })
                .ok_or_else(unauthorized)
        }
        ClientAuth::Pairing { .. } => Ok(Role::Pairing),
        // Handled by the challenge-response handshake in `connection`.
        ClientAuth::Ed25519 { .. } => Err(unauthorized()),
    }
}

/// Public key of an Ed25519 agent, if it exists and uses that method.
fn ed25519_key_of(inner: &Inner, agent_id: AgentId) -> Option<VerifyingKey> {
    let agents = inner.store.agents().ok()?;
    let agent = agents.iter().find(|a| a.id == agent_id)?;
    let AgentAuthKind::Ed25519 { public_key } = &agent.auth else {
        return None;
    };
    let bytes: [u8; 32] = B64.decode(public_key).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Verifies a base64 signature over the auth message of `challenge`.
pub(crate) fn verify_proof(
    key: &VerifyingKey,
    challenge: &[u8],
    socket_inode: u64,
    signature_b64: &str,
) -> bool {
    let Ok(sig_bytes) = B64.decode(signature_b64) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    key.verify(&auth_message(challenge, socket_inode), &sig)
        .is_ok()
}

/// Ed25519 handshake step: random challenge, signed proof. Unknown agents and agents without a
/// key get a challenge too (and fail at the proof) so the answer does not reveal agent ids.
async fn ed25519_handshake(
    inner: &Inner,
    agent_id: AgentId,
    rd: &mut tokio::net::unix::OwnedReadHalf,
    wr: &mut tokio::net::unix::OwnedWriteHalf,
) -> std::result::Result<Role, (ErrorCode, String)> {
    let unauthorized = || (ErrorCode::Unauthorized, "authentication failed".to_owned());
    let mut challenge = [0u8; CHALLENGE_LEN];
    rand::rng().fill_bytes(&mut challenge);
    let reply = HelloReply::Challenge {
        challenge: B64.encode(challenge),
    };
    write_frame(wr, &reply).await.map_err(|_| unauthorized())?;
    let proof: ClientProof =
        match tokio::time::timeout(Duration::from_secs(10), read_frame(rd)).await {
            Ok(Ok(p)) => p,
            _ => return Err(unauthorized()),
        };
    let key = ed25519_key_of(inner, agent_id);
    match key {
        Some(k) if verify_proof(&k, &challenge, inner.socket_inode, &proof.signature) => {
            Ok(Role::Agent { agent_id })
        }
        _ => Err(unauthorized()),
    }
}

async fn connection(inner: Arc<Inner>, stream: UnixStream, peer: PeerCred) {
    if !hardening::uid_allowed(peer.uid, inner.own_uid) {
        tracing::warn!(uid = peer.uid, "rejecting connection from a different uid");
        return;
    }
    let caller = caller_context(&peer, inner.hostname.clone()).await;
    let (mut rd, mut wr) = stream.into_split();
    let hello: ClientHello =
        match tokio::time::timeout(Duration::from_secs(10), read_frame(&mut rd)).await {
            Ok(Ok(h)) => h,
            _ => return,
        };
    let auth_result = match &hello.auth {
        ClientAuth::Ed25519 { agent_id } if hello.version >= 2 => {
            ed25519_handshake(&inner, *agent_id, &mut rd, &mut wr).await
        }
        ClientAuth::Ed25519 { .. } => Err((
            ErrorCode::VersionMismatch,
            "Ed25519 authentication needs protocol version 2".to_owned(),
        )),
        _ => authenticate(&inner, &hello),
    };
    let role = match auth_result {
        Ok(r) => r,
        Err((code, message)) => {
            tracing::warn!(pid = peer.pid, ?code, "handshake rejected");
            let _ = write_frame(&mut wr, &HelloReply::Rejected { code, message }).await;
            return;
        }
    };
    let reply = HelloReply::Accepted(ServerHello {
        version: hello.version.min(PROTOCOL_VERSION),
        role: role.clone(),
        daemon_version: Some(inner.version.clone()),
    });
    if write_frame(&mut wr, &reply).await.is_err() {
        return;
    }
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ServerMessage>();
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if write_frame(&mut wr, &m).await.is_err() {
                break;
            }
        }
    });
    let conn = Arc::new(Conn {
        role,
        caller,
        out: out_tx,
    });
    let mut tasks = JoinSet::new();
    loop {
        let env: RequestEnvelope = match read_frame(&mut rd).await {
            Ok(e) => e,
            Err(_) => break,
        };
        let (inner, conn) = (inner.clone(), conn.clone());
        tasks.spawn(async move {
            let body = if allowed(&conn.role, &env.body) {
                crate::handler::handle(&inner, &conn, env.id, env.body).await
            } else {
                crate::err(ErrorCode::Forbidden, "request not allowed for this role")
            };
            let _ = conn.out.send(ServerMessage::Response(ResponseEnvelope {
                id: env.id,
                body,
            }));
        });
    }
    tasks.abort_all();
    writer.abort();
}

fn allowed(role: &Role, req: &Request) -> bool {
    match role {
        Role::Approver => req.is_approver_only(),
        Role::Agent { .. } => matches!(
            req,
            Request::Access { .. }
                | Request::WaitDecision { .. }
                | Request::Renew
                | Request::ListGrants
                | Request::CreateSecret { .. }
                | Request::CaptureCommand { .. }
                | Request::ShareViaSend { .. }
                | Request::ListSecrets
                | Request::SearchItems { .. }
        ),
        Role::Pairing => matches!(req, Request::PairStart { .. } | Request::PairWait { .. }),
    }
}
