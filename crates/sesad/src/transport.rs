//! Unix-socket transport: bind, accept, peer identification, handshake, per-connection tasks.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::Rng;
use sesa_core::ids::AgentId;
use sesa_core::model::CallerContext;
use sesa_core::model::{AgentAuthKind, AuditKind};
use sesa_core::token::TokenHash;
use sesa_ipc::peer::{AnchorRule, PeerCred, anchor_label, find_anchor, process_chain};
use sesa_ipc::proto::{
    CHALLENGE_LEN, ClientAuth, ClientHello, ClientProof, ErrorCode, HelloReply, Lenient,
    MIN_PROTOCOL_VERSION, PROTOCOL_VERSION, RelayHello, Request, RequestEnvelope, ResponseEnvelope,
    Role, ServerHello, ServerMessage, auth_message, read_frame, read_frame_lenient, relay_message,
    write_frame,
};
use sesa_ipc::transport::{LocalListener, LocalReadHalf, LocalStream, LocalWriteHalf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::error::{Error, Result};
use crate::{Inner, hardening};

/// Which listener a connection arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockKind {
    /// The daemon socket (owner only).
    Main,
    /// The hub's approver socket (ADR 0028): only remote approvers, group access.
    Approver,
    /// A channel of a stdio link (ADR 0040 point 9): a connection to the daemon socket that the
    /// daemon's own ssh child forwards. Treated exactly like a connection of a forwarding ssh.
    Link,
}

/// Per-connection state handed to the request handler.
pub struct Conn {
    /// Role the handshake established.
    pub role: Role,
    /// Classification of an approver connection (ADR 0023); `None` for other roles.
    pub approver: Option<crate::presence::ApproverConn>,
    /// The enrolled remote approver behind an approver-socket connection (ADR 0028).
    pub remote: Option<Arc<crate::remote_approver::RemoteApprover>>,
    /// Who is on the other end.
    pub caller: CallerContext,
    /// Queue of messages to the peer.
    pub out: mpsc::UnboundedSender<ServerMessage>,
    /// Optional protocol features the client announced in its hello.
    pub features: Vec<String>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn").field("role", &self.role).finish_non_exhaustive()
    }
}

impl Conn {
    /// The local client process behind this connection (polkit subject); `None` for a relay or
    /// remote approver, whose reported pid is not a process of this machine.
    pub(crate) fn local_peer(&self) -> Option<crate::quick::PeerRef> {
        if self.remote.is_some() || self.caller.remote {
            return None;
        }
        Some(crate::quick::PeerRef {
            pid: self.caller.pid,
            uid: self.caller.uid,
            start_ticks: self.approver.map(|a| a.start_ticks),
        })
    }
}

/// Creates the socket (dir 0700, socket 0600). A stale socket is removed only if nobody answers.
///
/// # Errors
///
/// If another daemon answers on the path, or the socket cannot be created.
#[cfg(unix)]
pub async fn bind(path: &Path) -> Result<LocalListener> {
    use std::os::unix::fs::PermissionsExt;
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
        if LocalStream::connect(path).await.is_ok() {
            return Err(Error::Other(format!("a daemon already answers on {}", path.display())));
        }
        std::fs::remove_file(path)?;
    }
    let l = LocalListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// Creates the named pipe of `path` (access for the current user and SYSTEM only; there are no
/// stale pipes). The directory of the path is created as well, private: files that go with the
/// socket (`known_hosts` of a run) live there.
///
/// # Errors
///
/// If another daemon answers on the pipe, or the pipe or directory cannot be created.
#[cfg(windows)]
pub async fn bind(path: &Path) -> Result<LocalListener> {
    let is_pipe_name = path.starts_with(r"\\.\pipe");
    if !is_pipe_name
        && let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        sesa_platform::fs::create_private_dir_all(dir)?;
    }
    // The listener refuses a second first instance; asking first covers systems that do not
    // enforce it (wine). A listener that was just stopped keeps its pipe until its task is
    // dropped, so ask again for a moment before giving up.
    let mut tries = 0;
    while LocalStream::connect(path).await.is_ok() {
        tries += 1;
        if tries > 25 {
            return Err(Error::Other(format!("a daemon already answers on {}", path.display())));
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    LocalListener::bind(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            Error::Other(format!("a daemon already answers on {}", path.display()))
        } else {
            e.into()
        }
    })
}

/// Serves the daemon socket until shutdown.
pub async fn serve(inner: Arc<Inner>, listener: LocalListener, shutdown: watch::Receiver<bool>) {
    serve_kind(inner, listener, shutdown, SockKind::Main).await;
}

/// Serves a listener of the given kind until shutdown.
pub async fn serve_kind(
    inner: Arc<Inner>,
    listener: LocalListener,
    mut shutdown: watch::Receiver<bool>,
    kind: SockKind,
) {
    // Windows: the name of a pipe stays taken while any connected instance is open, so the
    // connections end with their listener (dropping the set aborts them). A restarted daemon
    // could not create the pipe otherwise.
    #[cfg(windows)]
    let mut connections = JoinSet::new();
    loop {
        #[cfg(windows)]
        while connections.try_join_next().is_some() {}
        tokio::select! {
            _ = shutdown.changed() => break,
            acc = listener.accept() => match acc {
                Ok(stream) => {
                    // Identify the peer immediately after accept (before any data is read).
                    match stream.peer_cred() {
                        Ok(peer) => {
                            let c = connection(inner.clone(), stream, peer, kind);
                            #[cfg(windows)]
                            connections.spawn(c);
                            #[cfg(not(windows))]
                            tokio::spawn(c);
                        }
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

/// Caller context without the process chain.
async fn caller_context(inner: &Inner, peer: &PeerCred) -> CallerContext {
    caller_with_chain(inner, peer).await.0
}

/// Caller context and the process chain it was derived from (innermost first).
pub(crate) async fn caller_with_chain(
    inner: &Inner,
    peer: &PeerCred,
) -> (CallerContext, Vec<sesa_ipc::peer::ProcessInfo>) {
    let pid = peer.pid;
    let chain = tokio::task::spawn_blocking(move || process_chain(pid)).await.unwrap_or_default();
    let rules = AnchorRule::defaults();
    let anchor = find_anchor(&chain, &rules).and_then(|i| chain.get(i));
    let mut ctx = CallerContext {
        pid,
        uid: peer.uid,
        exe: chain.first().and_then(|p| p.exe.clone()),
        cwd: chain.first().and_then(|p| p.cwd.clone()),
        anchor_exe: anchor.and_then(|p| p.exe.clone()),
        anchor_label: anchor.and_then(|p| anchor_label(p, &rules)),
        host: inner.hostname.clone(),
        remote: false,
        relay: None,
        oidc: None,
        container: None,
    };
    // A caller in a container reports in-container paths: translate or clear them (ADR 0031).
    crate::container::apply(inner, &mut ctx).await;
    (ctx, chain)
}

/// Checks a hello that needs no challenge and returns the role.
#[expect(clippy::match_same_arms, reason = "one arm per case, each with its own comment")]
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
            found.map(|agent_id| Role::Agent { agent_id }).ok_or_else(unauthorized)
        }
        ClientAuth::Pairing { .. } => Ok(Role::Pairing),
        ClientAuth::Helper { .. } => Ok(Role::Helper),
        // Handled by the relay handshake in `connection`.
        ClientAuth::Relay { .. } => Err(unauthorized()),
        // Handled by the challenge-response handshake in `connection`.
        ClientAuth::Ed25519 { .. } => Err(unauthorized()),
        // Handled in `connection` (after a relay hello only).
        ClientAuth::SshAgent | ClientAuth::VaultApi => Err(unauthorized()),
        // Handled in `connection` (approver socket only).
        ClientAuth::RemoteApprover { .. } => Err(unauthorized()),
        // Handled by the OIDC handshake in `connection`.
        ClientAuth::Oidc { .. } => Err(unauthorized()),
    }
}

/// OIDC handshake (ADR 0029): validates the token, finds or creates (after an approval) the
/// workload agent. The token is checked once per connection; the claims then travel with the
/// connection's caller context.
async fn oidc_handshake(
    inner: &Arc<Inner>,
    jwt: &str,
    caller: &CallerContext,
) -> std::result::Result<(Role, sesa_core::oidc::OidcCaller), (ErrorCode, String)> {
    let who = match inner.oidc_validate(jwt, None, true).await {
        Ok(w) => w,
        Err(e) => {
            inner.oidc_audit("rejected", None, Some(&e), caller);
            return Err((ErrorCode::Unauthorized, e.to_string()));
        }
    };
    match inner.oidc_agent(&who, caller).await {
        Ok(agent_id) => {
            inner.oidc_audit("ok", Some(&who), None, caller);
            Ok((Role::Agent { agent_id }, who))
        }
        Err((code, message)) => {
            inner.oidc_audit("denied", Some(&who), None, caller);
            Err((code, message))
        }
    }
}

/// Public key of an Ed25519 agent (`relay = false`) or of a paired relay (`relay = true`), if it
/// exists and uses that method. A relay record never authenticates as an agent and vice versa.
fn ed25519_key_of(inner: &Inner, id: AgentId, relay: bool) -> Option<VerifyingKey> {
    let agents = inner.store.agents().ok()?;
    let agent = agents.iter().find(|a| a.id == id)?;
    if agent.relay.is_some() != relay {
        return None;
    }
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
    key.verify(&auth_message(challenge, socket_inode), &sig).is_ok()
}

/// Ed25519 handshake step: random challenge, signed proof. Unknown agents and agents without a
/// key get a challenge too (and fail at the proof) so the answer does not reveal agent ids.
async fn ed25519_handshake(
    inner: &Inner,
    agent_id: AgentId,
    socket_inode: u64,
    rd: &mut LocalReadHalf,
    wr: &mut LocalWriteHalf,
) -> std::result::Result<Role, (ErrorCode, String)> {
    let unauthorized = || (ErrorCode::Unauthorized, "authentication failed".to_owned());
    let mut challenge = [0u8; CHALLENGE_LEN];
    rand::rng().fill_bytes(&mut challenge);
    let reply = HelloReply::Challenge { challenge: B64.encode(challenge), hub_id: None };
    write_frame(wr, &reply).await.map_err(|_| unauthorized())?;
    let proof: ClientProof =
        match tokio::time::timeout(Duration::from_secs(10), read_frame(rd)).await {
            Ok(Ok(p)) => p,
            _ => return Err(unauthorized()),
        };
    let key = ed25519_key_of(inner, agent_id, false);
    match key {
        Some(k) if verify_proof(&k, &challenge, socket_inode, &proof.signature) => {
            Ok(Role::Agent { agent_id })
        }
        _ => Err(unauthorized()),
    }
}

/// Verifies the signed relay hello of a forwarded connection (ADR 0016): fresh challenge, the
/// relay's Ed25519 key over [`relay_message`]. Unknown ids, agents that are no relays and bad
/// signatures are indistinguishable.
async fn relay_handshake(
    inner: &Inner,
    relay_id: AgentId,
    hello: &RelayHello,
    rd: &mut LocalReadHalf,
    wr: &mut LocalWriteHalf,
) -> std::result::Result<(), (ErrorCode, String)> {
    let unauthorized = || (ErrorCode::Unauthorized, "authentication failed".to_owned());
    hello.validate().map_err(|m| (ErrorCode::BadRequest, m))?;
    let mut challenge = [0u8; CHALLENGE_LEN];
    rand::rng().fill_bytes(&mut challenge);
    let reply = HelloReply::Challenge { challenge: B64.encode(challenge), hub_id: None };
    write_frame(wr, &reply).await.map_err(|_| unauthorized())?;
    let proof: ClientProof =
        match tokio::time::timeout(Duration::from_secs(10), read_frame(rd)).await {
            Ok(Ok(p)) => p,
            _ => return Err(unauthorized()),
        };
    let ok = ed25519_key_of(inner, relay_id, true).is_some_and(|k| {
        B64.decode(&proof.signature)
            .ok()
            .and_then(|b| Signature::from_slice(&b).ok())
            .is_some_and(|sig| k.verify(&relay_message(&challenge, hello), &sig).is_ok())
    });
    if ok { Ok(()) } else { Err(unauthorized()) }
}

/// The process chain a relay reported (unverified), innermost first.
fn remote_chain(h: &RelayHello) -> Vec<sesa_ipc::peer::ProcessInfo> {
    h.peer
        .chain
        .iter()
        .map(|p| sesa_ipc::peer::ProcessInfo {
            pid: p.pid,
            ppid: 0,
            uid: h.peer.uid,
            exe: p.exe.as_ref().map(Into::into),
            cmdline: p.cmdline.clone(),
            cwd: None,
            start_time_ticks: 0,
        })
        .collect()
}

/// Caller facts of a forwarded connection: everything comes from the relay and is marked
/// remote (the daemon cannot verify the processes of another machine).
fn remote_caller_context(relay_id: AgentId, h: &RelayHello) -> CallerContext {
    let procs = remote_chain(h);
    let rules = AnchorRule::defaults();
    let anchor = find_anchor(&procs, &rules).and_then(|i| procs.get(i));
    CallerContext {
        pid: h.peer.pid,
        uid: h.peer.uid,
        exe: h.peer.exe.as_ref().map(Into::into),
        cwd: h.peer.cwd.as_ref().map(Into::into),
        anchor_exe: anchor.and_then(|p| p.exe.clone()),
        anchor_label: anchor.and_then(|p| anchor_label(p, &rules)),
        host: Some(h.relay_host.clone()),
        remote: true,
        relay: Some(h.remote_caller(relay_id)),
        oidc: None,
        // What the relay reported, unverified; nothing is inspected for a remote caller.
        container: h
            .route
            .as_ref()
            .and_then(|r| r.container.as_deref())
            .map(crate::container::reported),
    }
}

/// Refusal for ssh-forwarded connections without a relay.
const BYPASS_MSG: &str = "connections forwarded by ssh must come through a paired sesa relay";

/// True if `exe` has a base name listed in `clients`.
fn is_ssh_peer(clients: &[String], exe: Option<&Path>) -> bool {
    exe.and_then(|e| e.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| clients.iter().any(|c| c == n))
}

/// Logs and audits an ssh-forwarded connection that bypassed the relay.
#[expect(clippy::unused_async, reason = "the callers await it")]
async fn bypass_rejected(inner: &Inner, caller: &CallerContext, reason: &str) {
    tracing::warn!(pid = caller.pid, "ssh-forwarded connection without relay: {reason}");
    let mut ev = inner.ev(AuditKind::RelayBypassRejected);
    ev.detail = Some(format!(
        "peer exe {}, pid {}: {reason}",
        caller.exe.as_deref().map_or_else(|| "?".to_owned(), |e| e.display().to_string()),
        caller.pid
    ));
    inner.audit.record(ev);
}

/// Serves one client connection: checks the peer, does the handshake and handles its requests.
#[expect(clippy::too_many_lines, reason = "handshake and request loop of one connection, in order")]
pub(crate) async fn connection(
    inner: Arc<Inner>,
    stream: LocalStream,
    peer: PeerCred,
    kind: SockKind,
) {
    // The approver socket is protected by its file mode (group); the peers are the sshd
    // processes of the admins, so the uid rule of the daemon socket does not apply there.
    if kind == SockKind::Main && !hardening::peer_allowed(&peer, inner.own_uid) {
        inner.reject_other_uid(&peer, "daemon socket");
        return;
    }
    let mut caller = caller_context(&inner, &peer).await;
    let (mut rd, mut wr) = stream.into_split();
    let mut hello: ClientHello =
        match tokio::time::timeout(Duration::from_secs(10), read_frame(&mut rd)).await {
            Ok(Ok(h)) => h,
            _ => return,
        };
    // The approver socket speaks one hello only: a remote approver (ADR 0028).
    if kind == SockKind::Approver && !matches!(hello.auth, ClientAuth::RemoteApprover { .. }) {
        inner.refuse_remote_approver("?", "the approver socket accepts remote approvers only");
        let _ = write_frame(
            &mut wr,
            &HelloReply::Rejected {
                code: ErrorCode::Forbidden,
                message: "the approver socket accepts remote approvers only".to_owned(),
            },
        )
        .await;
        return;
    }
    // Connections forwarded by an ssh client must come through a paired relay (ADR 0016): the
    // peer would otherwise look like a local caller.
    let mut via_ssh = kind == SockKind::Link
        || (kind == SockKind::Main
            && is_ssh_peer(&inner.cfg().ssh_forward.ssh_clients, caller.exe.as_deref()));
    // Exception: the one-time relay pairing (restricted to `pair_start` with relay info below).
    if via_ssh && !matches!(hello.auth, ClientAuth::Relay { .. } | ClientAuth::Pairing { .. }) {
        bypass_rejected(&inner, &caller, "no relay hello").await;
        let _ = write_frame(
            &mut wr,
            &HelloReply::Rejected { code: ErrorCode::Forbidden, message: BYPASS_MSG.to_owned() },
        )
        .await;
        return;
    }
    // Inode the agent's Ed25519 proof is bound to: the daemon's socket, or for a forwarded
    // connection the relay's local socket (what the agent really connected to).
    let mut socket_inode = inner.socket_inode;
    let mut relay_chain = Vec::new();
    if let ClientAuth::Relay { relay_id, hello: rh } = &hello.auth {
        let relayed = if hello.version < 2 || hello.client != sesa_ipc::proto::ClientKind::Relay {
            Err((
                ErrorCode::VersionMismatch,
                "relay authentication needs protocol version 2 and client kind relay".to_owned(),
            ))
        } else {
            relay_handshake(&inner, *relay_id, rh, &mut rd, &mut wr).await
        };
        if let Err((code, message)) = relayed {
            tracing::warn!(?code, "relay handshake rejected");
            if via_ssh {
                bypass_rejected(&inner, &caller, "relay hello not valid").await;
                let _ = write_frame(
                    &mut wr,
                    &HelloReply::Rejected {
                        code: ErrorCode::Forbidden,
                        message: BYPASS_MSG.to_owned(),
                    },
                )
                .await;
                return;
            }
            let _ = write_frame(&mut wr, &HelloReply::Rejected { code, message }).await;
            return;
        }
        // A hub remembers which gateway tunnel (ssh process) this relay arrived through.
        if via_ssh {
            inner.hub.note_relay(&inner.state_dir, caller.pid, *relay_id);
        }
        // Authoritative trust level of this pairing (from the daemon's own record).
        let mut remote = remote_caller_context(*relay_id, rh);
        relay_chain = remote_chain(rh);
        inner.refresh_relay_trust(&mut remote, None);
        let trust = remote.relay.as_ref().and_then(|r| r.trust);
        let ok = HelloReply::Accepted(ServerHello {
            version: PROTOCOL_VERSION,
            role: Role::Relay { relay_id: *relay_id },
            daemon_version: Some(inner.version.clone()),
            relay_trust: Some(trust.unwrap_or(sesa_core::model::RelayTrust::Personal)),
            relay_trust_legacy: trust.is_none(),
            mcp_exec: None,
            ssh_exec: None,
            exec_shell: None,
        });
        if write_frame(&mut wr, &ok).await.is_err() {
            return;
        }
        // Relay verified: the forwarded agent is a remote caller now.
        via_ssh = false;
        caller = remote;
        socket_inode = rh.relay_socket_inode;
        // The forwarded agent's own hello follows.
        hello = match tokio::time::timeout(Duration::from_secs(10), read_frame(&mut rd)).await {
            Ok(Ok(h)) => h,
            _ => return,
        };
        if matches!(hello.auth, ClientAuth::Approver { .. } | ClientAuth::Relay { .. }) {
            // An agent on the remote host must never approve its own requests.
            let _ = write_frame(
                &mut wr,
                &HelloReply::Rejected {
                    code: ErrorCode::Forbidden,
                    message: "the approver role is not available over a relay".to_owned(),
                },
            )
            .await;
            return;
        }
        // The jobs sockets of a CI runner host (ADR 0030) carry job identities only. The relay
        // checks this itself; the daemon does not rely on it.
        if caller.relay.as_ref().is_some_and(sesa_core::model::RemoteCaller::is_jobs_listener)
            && !matches!(hello.auth, ClientAuth::Oidc { .. } | ClientAuth::VaultApi)
        {
            tracing::warn!("jobs socket: refused a hello that is not an OIDC job token");
            let _ = write_frame(
                &mut wr,
                &HelloReply::Rejected {
                    code: ErrorCode::Forbidden,
                    message: "the jobs socket of this gateway accepts CI job tokens only"
                        .to_owned(),
                },
            )
            .await;
            return;
        }
    }
    if matches!(hello.auth, ClientAuth::SshAgent) {
        // Only behind a verified relay hello; the connection then speaks the ssh-agent protocol.
        let refusal = if !caller.remote || caller.relay.is_none() {
            Some("the ssh-agent hello is only valid after a relay hello")
        } else if !inner.cfg().ssh_agent.enabled {
            Some("the ssh-agent is not enabled on the desktop (`sesa ssh-agent enable`)")
        } else {
            None
        };
        if let Some(m) = refusal {
            let _ = write_frame(
                &mut wr,
                &HelloReply::Rejected { code: ErrorCode::Forbidden, message: m.to_owned() },
            )
            .await;
            return;
        }
        let ok = HelloReply::Accepted(ServerHello {
            version: PROTOCOL_VERSION,
            role: Role::SshAgent,
            daemon_version: Some(inner.version.clone()),
            relay_trust: None,
            relay_trust_legacy: false,
            mcp_exec: None,
            ssh_exec: None,
            exec_shell: None,
        });
        if write_frame(&mut wr, &ok).await.is_err() {
            return;
        }
        let Some(stream) = LocalStream::reunite(rd, wr) else {
            return;
        };
        crate::sshagent::serve_relayed(inner, stream, caller, relay_chain).await;
        return;
    }
    if matches!(hello.auth, ClientAuth::VaultApi) {
        // Only behind a verified relay hello; the connection then speaks HTTP (ADR 0026).
        let refusal = if !caller.remote || caller.relay.is_none() {
            Some("the Vault API hello is only valid after a relay hello")
        } else if !inner.cfg().vault_api.enabled {
            Some("the Vault API is not enabled on the desktop ([vault_api] enabled = true)")
        } else {
            None
        };
        if let Some(m) = refusal {
            let _ = write_frame(
                &mut wr,
                &HelloReply::Rejected { code: ErrorCode::Forbidden, message: m.to_owned() },
            )
            .await;
            return;
        }
        let ok = HelloReply::Accepted(ServerHello {
            version: PROTOCOL_VERSION,
            role: Role::VaultApi,
            daemon_version: Some(inner.version.clone()),
            relay_trust: None,
            relay_trust_legacy: false,
            mcp_exec: None,
            ssh_exec: None,
            exec_shell: None,
        });
        if write_frame(&mut wr, &ok).await.is_err() {
            return;
        }
        let Some(stream) = LocalStream::reunite(rd, wr) else {
            return;
        };
        Box::pin(crate::vault_api::serve_relayed(inner, stream, caller)).await;
        return;
    }
    if matches!(hello.auth, ClientAuth::Helper { .. }) && caller.remote {
        let _ = write_frame(
            &mut wr,
            &HelloReply::Rejected {
                code: ErrorCode::Forbidden,
                message: "credential helpers are local only".to_owned(),
            },
        )
        .await;
        return;
    }
    // The approver role is for the user at the desktop: never from inside a container, even if
    // the approver secret were readable there (the GUI inode check and the terminal presence
    // check are not meaningful for a containerised process either, ADR 0031).
    if matches!(hello.auth, ClientAuth::Approver { .. }) && caller.container.is_some() {
        let mut ev = inner.ev(AuditKind::ApproverSessionDenied);
        ev.caller = Some(caller.summary());
        ev.detail = Some("approver role refused: the connection comes from a container".to_owned());
        inner.audit.record(ev);
        let _ = write_frame(
            &mut wr,
            &HelloReply::Rejected {
                code: ErrorCode::Forbidden,
                message: "the approver role is not available from inside a container".to_owned(),
            },
        )
        .await;
        return;
    }
    let mut remote: Option<Arc<crate::remote_approver::RemoteApprover>> = None;
    let auth_result = match &hello.auth {
        ClientAuth::RemoteApprover { name, desktop_id }
            if kind == SockKind::Approver && hello.version >= 2 =>
        {
            match crate::remote_approver::handshake(&inner, name, desktop_id, &mut rd, &mut wr)
                .await
            {
                Ok(r) => {
                    remote = Some(Arc::new(r));
                    Ok(Role::Approver)
                }
                Err(e) => Err(e),
            }
        }
        ClientAuth::RemoteApprover { .. } => Err((
            ErrorCode::Forbidden,
            "remote approvers connect to the approver socket of a hub".to_owned(),
        )),
        ClientAuth::Ed25519 { agent_id } if hello.version >= 2 => {
            ed25519_handshake(&inner, *agent_id, socket_inode, &mut rd, &mut wr).await
        }
        ClientAuth::Oidc { jwt } if hello.version >= 2 => {
            match oidc_handshake(&inner, jwt.expose(), &caller).await {
                Ok((role, who)) => {
                    caller.oidc = Some(who);
                    Ok(role)
                }
                Err(e) => Err(e),
            }
        }
        ClientAuth::Oidc { .. } => Err((
            ErrorCode::VersionMismatch,
            "OIDC authentication needs protocol version 2".to_owned(),
        )),
        ClientAuth::Relay { .. } => {
            Err((ErrorCode::Forbidden, "unexpected relay authentication".to_owned()))
        }
        ClientAuth::SshAgent => {
            Err((ErrorCode::Forbidden, "unexpected ssh-agent authentication".to_owned()))
        }
        ClientAuth::VaultApi => {
            Err((ErrorCode::Forbidden, "unexpected Vault API authentication".to_owned()))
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
        relay_trust: None,
        relay_trust_legacy: false,
        mcp_exec: (hello.client == sesa_ipc::proto::ClientKind::Mcp).then(|| {
            let (default_secs, max_secs) = inner.cfg().mcp.exec_limits();
            sesa_ipc::proto::McpExecLimits { default_secs, max_secs }
        }),
        ssh_exec: Some({
            let c = inner.cfg();
            sesa_ipc::proto::SshExecSettings {
                local_agent: c.ssh_exec.local_agent,
                refuse_in_run: c.ssh_exec.refuse_in_run,
            }
        }),
        // only for clients that run commands on this machine
        exec_shell: (caller.relay.is_none()
            && matches!(
                hello.client,
                sesa_ipc::proto::ClientKind::Cli | sesa_ipc::proto::ClientKind::Mcp
            ))
        .then(|| inner.cfg().exec.shell.clone()),
    });
    if write_frame(&mut wr, &reply).await.is_err() {
        return;
    }
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ServerMessage>();
    // aborted with this task too, so that no half of the stream outlives the connection
    let writer = AbortOnDrop(tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if write_frame(&mut wr, &m).await.is_err() {
                break;
            }
        }
    }));
    let act_agent = match &role {
        Role::Agent { agent_id } => Some(*agent_id),
        _ => None,
    };
    let act_relay = caller.relay.as_ref().map(|r| r.relay_id);
    let _active = crate::activity::ConnGuard::open(
        &inner,
        act_agent,
        act_relay,
        caller.relay.as_ref().and_then(|r| r.route.as_ref()).and_then(|r| r.desktop_id.clone()),
        caller.container.as_ref().map(sesa_core::container::ContainerInfo::summary),
    );
    let approver = if remote.is_some() {
        Some(crate::presence::ApproverConn {
            class: crate::presence::Class::Remote,
            start_ticks: 0,
        })
    } else if matches!(role, Role::Approver) {
        Some(inner.classify_approver(peer.pid).await)
    } else {
        None
    };
    // A remote approver whose enrollment is removed or changed loses its connection.
    let kick = Arc::new(tokio::sync::Notify::new());
    let _live =
        remote.as_ref().map(|r| crate::remote_approver::LiveGuard::open(&inner, r, kick.clone()));
    let conn = Arc::new(Conn {
        role,
        approver,
        remote,
        caller,
        out: out_tx,
        features: hello.features.clone(),
    });
    let mut tasks = JoinSet::new();
    loop {
        let env: RequestEnvelope = tokio::select! {
            r = read_frame_lenient::<_, RequestEnvelope>(&mut rd) => match r {
                Ok(Lenient::Ok(e)) => e,
                // A request this daemon does not know (a newer client): answer it and keep the
                // connection, otherwise the client reconnects in a loop.
                Ok(Lenient::Malformed { id, kind }) => {
                    if let Some(id) = id {
                        let _ = conn.out.send(ServerMessage::Response(ResponseEnvelope {
                            id,
                            body: crate::err(
                                ErrorCode::Unsupported,
                                unknown_request_text(kind.as_deref(), &inner.version),
                            ),
                        }));
                    }
                    continue;
                }
                Err(_) => break,
            },
            () = kick.notified() => break,
        };
        inner.activity.touch(act_agent, act_relay, inner.clock.now());
        // A workload's rights end with its token (ADR 0029): a long-lived connection cannot
        // outlive the JWT it was opened with.
        if let Some(o) = &conn.caller.oidc
            && inner.clock.now() >= o.exp + chrono::Duration::seconds(OIDC_EXP_GRACE_SECS)
        {
            let _ = conn.out.send(ServerMessage::Response(ResponseEnvelope {
                id: env.id,
                body: crate::err(
                    ErrorCode::Unauthorized,
                    "the OIDC token of this connection has expired; connect again with a fresh token",
                ),
            }));
            continue;
        }
        // The trust level of a relay pairing can change while a connection lives: refresh it
        // for every request (the daemon's record is authoritative).
        let conn = if conn.caller.relay.is_some() {
            let mut caller = conn.caller.clone();
            let agent = match &conn.role {
                Role::Agent { agent_id } => Some(*agent_id),
                _ => None,
            };
            inner.refresh_relay_trust(&mut caller, agent);
            Arc::new(Conn {
                role: conn.role.clone(),
                approver: conn.approver,
                remote: conn.remote.clone(),
                caller,
                out: conn.out.clone(),
                features: conn.features.clone(),
            })
        } else {
            conn.clone()
        };
        let inner = inner.clone();
        tasks.spawn(async move {
            let ssh_pairing_ok = !via_ssh
                || !matches!(conn.role, Role::Pairing)
                || matches!(
                    env.body,
                    Request::PairStart { relay: Some(_), .. }
                        | Request::PairWait { .. }
                        | Request::DesktopInfo
                );
            let remote_ok = match &conn.remote {
                None => Ok(()),
                Some(r) => crate::remote_approver::request_allowed(&inner, r, &env.body),
            };
            let remote_name = conn.remote.as_ref().map(|r| r.name.clone());
            let body = if let Err(refusal) = remote_ok {
                refusal
            } else if allowed(&conn.role, &env.body) && ssh_pairing_ok {
                // Approver requests other than the presence requests need the GUI or a CLI
                // approver session (ADR 0023).
                match matches!(conn.role, Role::Approver)
                    .then(|| {
                        if crate::presence::needs_no_session(&env.body) {
                            Ok(())
                        } else {
                            inner.approver_gate(&conn, &env.body)
                        }
                    })
                    .unwrap_or(Ok(()))
                {
                    Ok(()) => match remote_name {
                        Some(name) => {
                            Box::pin(crate::remote_approver::run_as(
                                &inner, &name, &conn, env.id, env.body,
                            ))
                            .await
                        }
                        None => {
                            Box::pin(crate::handler::handle(&inner, &conn, env.id, env.body)).await
                        }
                    },
                    Err(refusal) => {
                        let mut ev = inner.ev(sesa_core::model::AuditKind::ApproverSessionDenied);
                        ev.detail = Some(format!(
                            "pid={} request={} refused",
                            conn.caller.pid,
                            env.body.type_name()
                        ));
                        inner.audit.record(ev);
                        refusal
                    }
                }
            } else {
                crate::err(ErrorCode::Forbidden, "request not allowed for this role")
            };
            let _ = conn.out.send(ServerMessage::Response(ResponseEnvelope { id: env.id, body }));
        });
    }
    tasks.abort_all();
    drop(writer);
}

/// A task that ends when its owner does.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Text of the error for a request frame this daemon cannot deserialize.
fn unknown_request_text(kind: Option<&str>, version: &str) -> String {
    let kind: String = kind
        .unwrap_or("?")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(40)
        .collect();
    format!("unknown or malformed request `{kind}`; this daemon is version {version}, update it")
}

/// A connection opened with an OIDC token works until the token's `exp` plus this grace.
const OIDC_EXP_GRACE_SECS: i64 = 60;

/// Whether a connection of this role may send the request.
const fn allowed(role: &Role, req: &Request) -> bool {
    match role {
        Role::Approver => req.is_approver_only(),
        Role::Agent { .. } => matches!(
            req,
            Request::Access { .. }
                | Request::HelperCredential { .. }
                | Request::WaitDecision { .. }
                | Request::Renew
                | Request::VaultToken { .. }
                | Request::VaultTokenRevoke { .. }
                | Request::ListGrants
                | Request::CreateSecret { .. }
                | Request::CaptureCommand { .. }
                | Request::SshExecAgentOpen { .. }
                | Request::SshExecAgentClose { .. }
                | Request::SshExecLearn { .. }
                | Request::SshExecDone { .. }
                | Request::SshExecPassword { .. }
                | Request::SshExecRepick { .. }
                | Request::PasskeyGet { .. }
                | Request::PasskeyCreate { .. }
                | Request::HostFacts { .. }
                | Request::ListHosts { .. }
                | Request::ShareViaSend { .. }
                | Request::VerifySecret { .. }
                | Request::ListSecrets
                | Request::SearchItems { .. }
                | Request::ExecShell
        ),
        Role::Helper => matches!(req, Request::HelperCredential { .. }),
        // Reload and stop: what a process of this user could do with signals (checked further
        // in the handler: local, not from a container).
        Role::Pairing => {
            req.is_local_control()
                || matches!(
                    req,
                    Request::PairStart { .. } | Request::PairWait { .. } | Request::DesktopInfo
                )
        }
        // A relay connection only carries the handshake; requests come from the forwarded role.
        Role::Relay { .. } | Role::SshAgent | Role::VaultApi => false,
    }
}
