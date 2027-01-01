//! Remote approvers on the hub (ADR 0028): the approver socket, the signed handshake, the rights
//! of an enrolled approver and the attribution of everything it does.
//!
//! The hub opens a second Unix socket (`approver.sock`, group-accessible when `[hub]
//! approver_group` is set). Only one hello is accepted there: [`ClientAuth::RemoteApprover`],
//! answered with a challenge that carries the hub's id; the desktop signs
//! [`approver_message`] (challenge, hub id, its own desktop id, its name) with the Ed25519 key
//! whose public half is enrolled in `[[hub.approver]]`. The peer process is an sshd, so nothing
//! about it is trusted: the presence of the human is checked on the desktop, which holds the key.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::Rng;
use sesa_core::hub::{self as core_hub};
use sesa_core::model::AuditKind;
use sesa_ipc::proto::{
    ApprovalOutcome, CHALLENGE_LEN, ClientProof, ErrorCode, Event, HelloReply, Request, Response,
    approver_message, read_frame, write_frame,
};
use sesa_ipc::transport::{LocalListener, LocalReadHalf, LocalWriteHalf};
use tokio::sync::{Notify, watch};

use crate::transport::{Conn, SockKind};
use crate::{Inner, err};

tokio::task_local! {
    /// Name of the remote approver whose request runs in this task: every audit event written
    /// meanwhile carries it ([`Inner::ev`]).
    static CURRENT: String;
}

/// The remote approver behind a connection.
#[derive(Debug, Clone)]
pub struct RemoteApprover {
    /// Enrolled name.
    pub name: String,
    /// Claimed desktop id.
    pub desktop_id: String,
    /// Ed25519 public key.
    pub key: [u8; 32],
}

/// Name of the approver whose request the current task runs, if any.
pub(crate) fn current() -> Option<String> {
    CURRENT.try_with(Clone::clone).ok()
}

/// (open connections, last activity) per approver.
type Counts = BTreeMap<String, (u32, Option<DateTime<Utc>>)>;

/// Open connections and last activity per approver (for the status report).
#[derive(Default)]
pub struct Live {
    /// By approver name.
    map: Mutex<Counts>,
}

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Live").finish_non_exhaustive()
    }
}

impl Live {
    /// Locks despite poisoning.
    fn m(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Counters of one approver.
    pub(crate) fn get(&self, name: &str) -> (u32, Option<DateTime<Utc>>) {
        self.m().get(name).copied().unwrap_or((0, None))
    }

    /// Number of approver connections that are open now.
    pub fn connections(&self) -> u32 {
        self.m().values().map(|v| v.0).sum()
    }
}

/// The listener of the approver socket and where it is bound.
pub(crate) struct SocketState {
    /// Socket path.
    pub path: PathBuf,
    /// Accept loop.
    task: tokio::task::JoinHandle<()>,
}

impl SocketState {
    /// Stops the listener and removes the socket.
    pub(crate) fn stop(self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// No control characters, at most `max`.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>()
}

impl Inner {
    /// Audit entry for a refused approver connection (no keys, no signatures).
    pub(crate) fn refuse_remote_approver(&self, name: &str, reason: &str) {
        let mut ev = self.ev(AuditKind::RemoteApproverRefused);
        ev.detail = Some(format!("name={} reason={reason}", clean(name, 40)));
        self.audit.record(ev);
    }

    /// The enrolled approver `name` with the key `key` in the effective configuration.
    pub(crate) fn enrolled_approver(
        &self,
        name: &str,
        key: Option<&[u8; 32]>,
    ) -> Option<sesa_core::config::HubApprover> {
        let cfg = self.cfg();
        cfg.hub_approvers()
            .iter()
            .find(|a| {
                a.name == name
                    && key.is_none_or(|k| core_hub::parse_ssh_ed25519(&a.pubkey).as_ref() == Ok(k))
            })
            .cloned()
    }
}

/// The challenge-response of a remote approver. Unknown names get a challenge as well and fail
/// at the proof, so the answer does not reveal which names are enrolled.
pub(crate) async fn handshake(
    inner: &Inner,
    name: &str,
    desktop_id: &str,
    rd: &mut LocalReadHalf,
    wr: &mut LocalWriteHalf,
) -> std::result::Result<RemoteApprover, (ErrorCode, String)> {
    let unauthorized = || (ErrorCode::Unauthorized, "authentication failed".to_owned());
    if !core_hub::valid_name(name)
        || desktop_id.is_empty()
        || desktop_id.len() > 64
        || desktop_id.chars().any(char::is_control)
    {
        inner.refuse_remote_approver(name, "malformed name or desktop id");
        return Err((ErrorCode::BadRequest, "malformed approver identity".into()));
    }
    let mut challenge = [0u8; CHALLENGE_LEN];
    rand::rng().fill_bytes(&mut challenge);
    let reply = HelloReply::Challenge {
        challenge: B64.encode(challenge),
        hub_id: Some(inner.desktop_id.clone()),
    };
    write_frame(wr, &reply).await.map_err(|_| unauthorized())?;
    let proof: ClientProof =
        if let Ok(Ok(p)) = tokio::time::timeout(Duration::from_secs(10), read_frame(rd)).await {
            p
        } else {
            inner.refuse_remote_approver(name, "no proof");
            return Err(unauthorized());
        };
    let Some(enrolled) = inner.enrolled_approver(name, None) else {
        inner.refuse_remote_approver(name, "not enrolled (unknown or revoked)");
        return Err(unauthorized());
    };
    let key_bytes = core_hub::parse_ssh_ed25519(&enrolled.pubkey).map_err(|_| unauthorized())?;
    let ok = VerifyingKey::from_bytes(&key_bytes).is_ok_and(|k| {
        B64.decode(&proof.signature).ok().and_then(|b| Signature::from_slice(&b).ok()).is_some_and(
            |sig| {
                k.verify(&approver_message(&challenge, &inner.desktop_id, desktop_id, name), &sig)
                    .is_ok()
            },
        )
    });
    if !ok {
        inner.refuse_remote_approver(name, "bad signature");
        return Err(unauthorized());
    }
    Ok(RemoteApprover { name: name.to_owned(), desktop_id: desktop_id.to_owned(), key: key_bytes })
}

/// Rights check of one request of a remote approver. The configuration is read for every
/// request, so a removed approver or a withdrawn `can_unlock` takes effect at once.
pub(crate) fn request_allowed(
    inner: &Inner,
    r: &RemoteApprover,
    req: &Request,
) -> std::result::Result<(), Response> {
    let Some(enrolled) = inner.enrolled_approver(&r.name, Some(&r.key)) else {
        return Err(err(ErrorCode::Unauthorized, "this approver is no longer enrolled"));
    };
    if !req.remote_approver_allowed() {
        return Err(err(
            ErrorCode::Forbidden,
            format!("`{}` is not available to remote approvers", req.type_name()),
        ));
    }
    if req.needs_unlock_right() && !enrolled.can_unlock {
        let mut ev = inner.ev(AuditKind::RemoteApproverRefused);
        ev.approver = Some(r.name.clone());
        ev.detail = Some(format!("request={} reason=no can_unlock", req.type_name()));
        inner.audit.record(ev);
        return Err(err(
            ErrorCode::Forbidden,
            "this remote approver may not unlock or write to the vault (can_unlock)",
        ));
    }
    Ok(())
}

/// Requests that only read; everything else a remote approver sends is audited.
const fn is_read_only(req: &Request) -> bool {
    matches!(
        req,
        Request::ListPending
            | Request::Status
            | Request::StatusReport { .. }
            | Request::Subscribe
            | Request::ConfigPending
            | Request::SettingsGet
            | Request::ListAgents
            | Request::ListAllGrants
            | Request::ListItems { .. }
            | Request::AuditTail { .. }
            | Request::ScopeCatalog
            | Request::ScopePreview { .. }
            | Request::ScopeResolve { .. }
            | Request::SshAgentInfo
            | Request::ListSends
            | Request::HostsList { .. }
            | Request::DesktopInfo
            | Request::LoginInput { .. }
            | Request::InboxList
            | Request::PlacementOptions { .. }
    )
}

/// Keys of the guarded settings a remote approver must not accept: they decide who may approve
/// and where metadata goes, so they need the hub's own terminal.
const LOCAL_ONLY_KEYS: &[&str] =
    &["hub.desktop", "hub.approver", "hub.approver_group", "hub.approver_socket", "hub.notify"];

/// Runs a request of a remote approver: attributed (audit events carry its name), audited when
/// it changes something, and followed by `ApprovalDecidedBy` for decisions.
pub(crate) async fn run_as(
    inner: &Arc<Inner>,
    name: &str,
    conn: &Arc<Conn>,
    id: u64,
    req: Request,
) -> Response {
    let by = name.to_owned();
    CURRENT
        .scope(by.clone(), async move {
            if let Request::ConfigDecide { accept: true, .. } = &req
                && let Some(p) = inner.guard.pending_info()
                && p.weakenings.iter().any(|w| LOCAL_ONLY_KEYS.contains(&w.key.as_str()))
            {
                return err(
                    ErrorCode::Forbidden,
                    "enrolling approvers, their group or notification targets is accepted on the \
                     hub's own terminal only",
                );
            }
            if !is_read_only(&req) {
                let mut ev = inner.ev(AuditKind::RemoteApproverAction);
                ev.detail = Some(match &req {
                    Request::Decide { request_id, approve, .. } => {
                        format!("request=decide id={request_id} approve={approve}")
                    }
                    Request::DecideSend { request_id, .. } => {
                        format!("request=decide_send id={request_id}")
                    }
                    Request::DecideRepick { request_id, repick } => {
                        format!(
                            "request=decide_repick id={request_id} what={}",
                            repick.what.as_str()
                        )
                    }
                    other => format!("request={}", other.type_name()),
                });
                inner.audit.record(ev);
            }
            let decided = match &req {
                Request::Decide { request_id, approve, .. } => Some((
                    *request_id,
                    if *approve { ApprovalOutcome::Approved } else { ApprovalOutcome::Denied },
                )),
                Request::DecideSend { request_id, .. } => {
                    Some((*request_id, ApprovalOutcome::Approved))
                }
                Request::DecideRepick { request_id, .. } => {
                    Some((*request_id, ApprovalOutcome::Denied))
                }
                _ => None,
            };
            let resp = Box::pin(crate::handler::handle(inner, conn, id, req)).await;
            if let Some((request_id, outcome)) = decided
                && !matches!(resp, Response::Error { .. })
            {
                let _ = inner.events.send(Event::ApprovalDecidedBy { request_id, by, outcome });
            }
            resp
        })
        .await
}

/// Keeps the live counters and ends the connection when the enrollment disappears.
pub(crate) struct LiveGuard {
    /// Daemon.
    inner: Arc<Inner>,
    /// Approver name.
    name: String,
    /// Enrollment check task.
    watchdog: tokio::task::JoinHandle<()>,
}

impl LiveGuard {
    /// Counts the connection and starts the check.
    pub(crate) fn open(inner: &Arc<Inner>, r: &Arc<RemoteApprover>, kick: Arc<Notify>) -> Self {
        {
            let mut m = inner.hub.live.m();
            let e = m.entry(r.name.clone()).or_insert((0, None));
            e.0 += 1;
            e.1 = Some(inner.clock.now());
        }
        let mut ev = inner.ev(AuditKind::RemoteApproverConnected);
        ev.approver = Some(r.name.clone());
        ev.detail = Some(format!("desktop={}", clean(&r.desktop_id, 64)));
        inner.audit.record(ev);
        let (i, rr) = (inner.clone(), r.clone());
        let watchdog = tokio::spawn(async move {
            loop {
                tokio::time::sleep(i.hub.tunables.enrollment_check).await;
                if i.enrolled_approver(&rr.name, Some(&rr.key)).is_none() {
                    i.refuse_remote_approver(&rr.name, "enrollment removed or changed");
                    kick.notify_one();
                    break;
                }
            }
        });
        Self { inner: inner.clone(), name: r.name.clone(), watchdog }
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.watchdog.abort();
        let mut m = self.inner.hub.live.m();
        if let Some(e) = m.get_mut(&self.name) {
            e.0 = e.0.saturating_sub(1);
            e.1 = Some(self.inner.clock.now());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The approver socket

/// Numeric id of a group in `/etc/group`.
#[cfg(unix)]
pub(crate) fn gid_of_group(name: &str) -> Option<u32> {
    #[cfg(target_os = "macos")]
    return crate::presence::mac::gid_by_name(name);
    #[cfg(not(target_os = "macos"))]
    std::fs::read_to_string("/etc/group").ok()?.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
    })
}

/// Binds the socket (replacing a stale file) with mode 0600; the caller opens it up afterwards.
#[cfg(unix)]
fn bind_private(path: &Path, group_dir: bool) -> std::io::Result<LocalListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        let mode = if group_dir { 0o750 } else { 0o700 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let l = LocalListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// Binds the approver pipe; its access rules come from the listener.
#[cfg(windows)]
fn bind_private(path: &Path, _group_dir: bool) -> std::io::Result<LocalListener> {
    LocalListener::bind(path)
}

/// Group access: chown first, then 0660. Without a group (or on failure) 0600.
#[cfg(unix)]
fn open_to_group(path: &Path, group: Option<String>) {
    use std::os::unix::fs::PermissionsExt;
    let mut mode = 0o600;
    if let Some(g) = group {
        match gid_of_group(&g).map(|gid| std::os::unix::fs::chown(path, None, Some(gid))) {
            Some(Ok(())) => {
                mode = 0o660;
                if let Some(dir) = path.parent()
                    && std::fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o010 == 0)
                {
                    tracing::warn!(
                        "{} is not traversable by the group `{g}`: remote approvers cannot reach {}",
                        dir.display(),
                        path.display()
                    );
                }
            }
            Some(Err(e)) => tracing::error!(
                "cannot give the approver socket to the group `{g}`: {e} (the service user must be a member); the socket stays private"
            ),
            None => {
                tracing::error!("approver_group `{g}` does not exist; the socket stays private");
            }
        }
    }
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        tracing::error!("cannot set the mode of {}: {e}", path.display());
    }
}

/// There is no hub side on Windows (never reached: the socket is not opened).
#[cfg(windows)]
fn open_to_group(_path: &Path, _group: Option<String>) {}

impl Inner {
    /// Where the approver socket lives: `[hub] approver_socket`, else next to the agent socket.
    pub(crate) fn approver_socket_path(&self) -> PathBuf {
        self.cfg().hub.as_ref().and_then(|h| h.approver_socket.clone()).unwrap_or_else(|| {
            self.daemon_socket
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(core_hub::APPROVER_SOCKET_NAME)
        })
    }

    /// Opens, moves or closes the approver socket and applies the group (hub mode only). Called
    /// at every configuration change; the socket stays private (0600) until the configured
    /// group could be applied.
    pub(crate) fn approver_socket_reconcile(self: &Arc<Self>) {
        let cfg = self.cfg();
        let hub_on = self.hub.flag || cfg.is_hub();
        let want = hub_on.then(|| self.approver_socket_path());
        let group = cfg.hub.as_ref().and_then(|h| h.approver_group.clone());
        let mut st =
            self.hub.approver_socket.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cur) = st.as_ref()
            && Some(&cur.path) != want.as_ref()
            && let Some(old) = st.take()
        {
            tracing::info!(path = %old.path.display(), "approver socket closed");
            old.stop();
        }
        let Some(path) = want else { return };
        // The hub side runs on Linux (ADR 0040 point 9): no Windows machine could be reached
        // by a desktop.
        if cfg!(windows) {
            tracing::error!(
                "hub mode: the approver socket is not available on Windows (run the hub on Linux)"
            );
            return;
        }
        if st.is_none() {
            match bind_private(&path, group.is_some()) {
                Ok(listener) => {
                    let inner = self.clone();
                    let (tx, rx) = watch::channel(false);
                    let task = tokio::spawn(async move {
                        let _keep = tx;
                        crate::transport::serve_kind(inner, listener, rx, SockKind::Approver).await;
                    });
                    tracing::info!(path = %path.display(), "approver socket open");
                    *st = Some(SocketState { path: path.clone(), task });
                }
                Err(e) => {
                    tracing::error!("cannot open the approver socket {}: {e}", path.display());
                    return;
                }
            }
        }
        open_to_group(&path, group);
    }

    /// Path of the open approver socket.
    pub(crate) fn approver_socket_open(&self) -> Option<PathBuf> {
        self.hub
            .approver_socket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|s| s.path.clone())
    }
}
