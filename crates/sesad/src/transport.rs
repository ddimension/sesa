//! Unix-socket transport: bind, accept, peer identification, handshake, per-connection tasks.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sesa_core::model::CallerContext;
use sesa_core::token::TokenHash;
use sesa_ipc::peer::{AnchorRule, PeerCred, anchor_label, find_anchor, process_chain};
use sesa_ipc::proto::{
    ClientAuth, ClientHello, ErrorCode, HelloReply, PROTOCOL_VERSION, Request, RequestEnvelope,
    ResponseEnvelope, Role, ServerHello, ServerMessage, read_frame, write_frame,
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
    let pid = peer.pid;
    let chain = tokio::task::spawn_blocking(move || process_chain(pid))
        .await
        .unwrap_or_default();
    let rules = AnchorRule::defaults();
    let anchor = find_anchor(&chain, &rules).and_then(|i| chain.get(i));
    CallerContext {
        pid,
        uid: peer.uid,
        exe: chain.first().and_then(|p| p.exe.clone()),
        cwd: chain.first().and_then(|p| p.cwd.clone()),
        anchor_exe: anchor.and_then(|p| p.exe.clone()),
        anchor_label: anchor.and_then(|p| anchor_label(p, &rules)),
        host: hostname,
        remote: false,
    }
}

fn authenticate(
    inner: &Inner,
    hello: &ClientHello,
) -> std::result::Result<Role, (ErrorCode, String)> {
    if hello.version != PROTOCOL_VERSION {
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
                if a.token_hash.ct_eq(&h) {
                    found = Some(a.id);
                }
            }
            found
                .map(|agent_id| Role::Agent { agent_id })
                .ok_or_else(unauthorized)
        }
        ClientAuth::Pairing { .. } => Ok(Role::Pairing),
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
    let role = match authenticate(&inner, &hello) {
        Ok(r) => r,
        Err((code, message)) => {
            tracing::warn!(pid = peer.pid, ?code, "handshake rejected");
            let _ = write_frame(&mut wr, &HelloReply::Rejected { code, message }).await;
            return;
        }
    };
    let reply = HelloReply::Accepted(ServerHello {
        version: PROTOCOL_VERSION,
        role: role.clone(),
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
        ),
        Role::Pairing => matches!(req, Request::PairStart { .. } | Request::PairWait { .. }),
    }
}
