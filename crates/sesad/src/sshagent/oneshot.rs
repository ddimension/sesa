//! One-shot ssh-agent for `ssh_exec` (ADR 0038).
//!
//! `ssh_exec` with a vault key announces its command and key BEFORE the approval of the command
//! (`SshExecAgentOpen`). The daemon then
//!
//! - shows the key to the approver (`PendingKind::*::context`, derived here, never agent text),
//! - serves a temporary ssh-agent socket (private directory, 0600) that lists only that key,
//! - signs only after the approval of exactly that command by exactly that agent was observed
//!   (`note_approval` / `note_decided` in the request handler), at most [`MAX_SIGNS`] times
//!   within [`SIGN_WINDOW`] of the approval, and only for clients whose process chain contains
//!   the requesting client process,
//! - removes the socket when the client closes it, disconnects, or after [`LIFETIME`].
//!
//! With `forward_agent` (F1) a second socket per execution is served: the forward socket, which
//! the destination's ssh passes on to the remote host (`ForwardAgent=<path>`). It lists the keys
//! of the agent's search scope and every signature on it is an ordinary `ssh.sign` access
//! request (approval, grants) marked as forwarded; the approval of the command never covers it.
//!
//! The private key never leaves the daemon. Signing needs no second prompt: the approval of the
//! command covers it. The session-bind host-key check of ADR 0012 applies: when ssh binds the
//! session to the destination host key, that key must be known for the resolved host name.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sesa_backend::{BackendStatus, VaultBackend};
use sesa_core::ids::{AccountId, AgentId, RequestId};
use sesa_core::item_ref::{ItemKey, ItemRefInput};
use sesa_core::model::AuditKind;
use sesa_core::selector::FieldSelector;
use sesa_ipc::peer::{PeerCred, ProcessInfo};
use sesa_ipc::proto::{ErrorCode, PasswordDelivery, Repick, RepickWhat, Response};
use sesa_ipc::transport::{LocalListener, LocalStream};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::login::{self, LoginKind, PromptKind};
use super::{SshState, keys, known_hosts, wire};
use crate::Inner;
use crate::hosts::HostCtx;
use crate::hosts::LoginUpdate;
use crate::hosts::model::{KeyLink, PwLink, SuLink};
use crate::{bad, err, internal};
use sesa_ipc::proto::SuStepResult;

/// Hard lifetime of an announced execution.
const LIFETIME: Duration = Duration::from_secs(3600);
/// Signatures are served this long after the approval.
const SIGN_WINDOW: Duration = Duration::from_mins(15);
/// Signatures per execution (ssh signs once per authentication; `ProxyJump` hops add more).
const MAX_SIGNS: u32 = 16;
/// Announced executions per agent at a time.
const MAX_OPEN_PER_AGENT: usize = 8;
/// Pending approvals remembered for `wait_decision`.
const MAX_PENDING: usize = 256;
/// Longest accepted command string.
const MAX_COMMAND: usize = 8192;
/// Signature requests per execution on its forward socket (each one is approved on its own;
/// this only bounds a remote host that keeps asking).
const MAX_FORWARD_SIGNS: u32 = 64;

/// A vault SSH key chosen for an execution.
pub(super) struct VaultKey {
    /// Backend holding the private key.
    pub(super) backend: Arc<dyn VaultBackend>,
    /// Account of the item.
    pub(super) account: AccountId,
    /// Vault item.
    pub(super) item_id: Uuid,
    /// Item reference for audit and inventory.
    pub(super) item_ref: String,
    /// Item name.
    pub(super) name: String,
    /// Public key fingerprint.
    pub(super) fingerprint: String,
    /// Public key wire blob.
    pub(super) blob: Vec<u8>,
    /// OpenSSH public key line.
    pub(super) public_key: String,
}

impl VaultKey {
    /// Key of a listed identity.
    pub(super) fn of(i: &super::Identity) -> Self {
        Self {
            backend: i.backend.clone(),
            account: i.account.clone(),
            item_ref: i.resolved.to_string(),
            item_id: i.summary.id,
            name: i.summary.name.clone(),
            fingerprint: i.info.fingerprint.clone(),
            blob: i.info.blob.clone(),
            public_key: i.info.openssh.clone(),
        }
    }
}

/// Key, password login, local agent, the approved command string and the remote user.
type Decided = (
    Option<Arc<VaultKey>>,
    Option<Arc<PwLogin>>,
    bool,
    String,
    Option<String>,
    // `ssh-su`: the login item of the su user (its password goes into su's prompt)
    Option<Arc<PwLogin>>,
);

/// The `su` part of an `ssh-su` execution (ADR 0038, S1).
struct SuInfo {
    /// User the command runs as.
    user: String,
    /// Login item of the su password.
    password: Option<Arc<PwLogin>>,
    /// The su password was handed to the client (once).
    served: bool,
    /// The field of the login item that holds the password (su: its password).
    field: FieldSelector,
    /// An `ssh-session` (ADR 0045): the password is the enable password of the device, typed
    /// into the enable prompt of the profile; `user` is `enable`.
    enable: bool,
    /// A chain of su steps (`--su root --su postgres`): the steps after the first.
    tail: Vec<SuTail>,
    /// The sesa client sent its done report: only that first one updates the su items.
    reported: bool,
}

/// One su step after the first of a chain.
pub(super) struct SuTail {
    /// Target user of this step.
    pub(super) user: String,
    /// Login item of its password (`None`: the step must not ask, as su from root never does).
    pub(super) password: Option<Arc<PwLogin>>,
    /// Its password was handed to the client (once).
    pub(super) served: bool,
}

impl SuInfo {
    /// The user the command runs as: the target of the last step.
    fn runs_as(&self) -> &str {
        self.tail.last().map_or(self.user.as_str(), |t| t.user.as_str())
    }

    /// The login item and the "handed out" flag of step `step` (0 = the first).
    fn step_mut(&mut self, step: u8) -> Option<(Option<Arc<PwLogin>>, &mut bool)> {
        match step {
            0 => Some((self.password.clone(), &mut self.served)),
            n => self.tail.get_mut(usize::from(n) - 1).map(|t| (t.password.clone(), &mut t.served)),
        }
    }

    /// The su items to remember and to forget after a run: only for steps whose password the
    /// daemon handed out, judged by what the client saw of each step.
    fn links(&self, results: &[SuStepResult]) -> (Vec<SuLink>, Vec<SuLink>) {
        let steps = std::iter::once((&self.user, &self.password, self.served))
            .chain(self.tail.iter().map(|t| (&t.user, &t.password, t.served)));
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        for ((user, password, served), result) in steps.zip(results) {
            let Some(p) = password.as_ref().filter(|_| served) else {
                continue;
            };
            let link = SuLink {
                user: user.clone(),
                item_name: p.name.clone(),
                item_ref: p.item_ref.clone(),
            };
            match result {
                SuStepResult::Accepted => accepted.push(link),
                SuStepResult::Rejected => rejected.push(link),
                SuStepResult::Unused => {}
            }
        }
        (accepted, rejected)
    }

    /// `root>postgres` for the audit trail, and whether any password was handed out.
    fn audit(&self) -> (String, bool) {
        let mut users = vec![self.user.clone()];
        users.extend(self.tail.iter().map(|t| t.user.clone()));
        (users.join(">"), self.served || self.tail.iter().any(|t| t.served))
    }

    /// The chain for the approver: `technik → root (password: ITEM) → postgres (no password)
    /// → command`. `None` for a single step.
    fn chain_line(&self, ssh_user: Option<&str>) -> Option<String> {
        if self.tail.is_empty() {
            return None;
        }
        let part = |user: &str, pw: Option<&Arc<PwLogin>>| match pw {
            Some(p) => format!("{} (password: {})", clean(user), clean(&p.name)),
            None => format!("{} (no password)", clean(user)),
        };
        let mut parts = vec![clean(ssh_user.unwrap_or("ssh user"))];
        parts.push(part(&self.user, self.password.as_ref()));
        parts.extend(self.tail.iter().map(|t| part(&t.user, t.password.as_ref())));
        parts.push("command".to_owned());
        Some(format!("su chain: {}", parts.join(" → ")))
    }
}

/// The device session of an `ssh-session` execution (ADR 0045).
struct SessionCtx {
    /// Lines for the approver: the profile, or the template with every field.
    lines: Vec<String>,
    /// Canonical JSON of a template the agent wrote (for the request review).
    template: Option<String>,
    /// `profile=<name>` or `template=<sha256>` for the audit trail.
    audit: String,
}

/// Arguments of `SshExecAgentOpen`.
#[expect(clippy::struct_excessive_bools, reason = "independent request flags")]
pub struct OpenArgs {
    /// Requested key; `None` if the client named none.
    pub key: Option<String>,
    /// Command as announced.
    pub command: String,
    /// Resolved host name.
    pub hostname: Option<String>,
    /// Resolved port.
    pub port: Option<u16>,
    /// Remote user.
    pub user: Option<String>,
    /// Destination label.
    pub name: Option<String>,
    /// Wait for a pick instead of returning.
    pub wait: bool,
    /// The client has its own ssh-agent.
    pub local_agent: bool,
    /// How the client can hand over a password.
    pub delivery: Option<PasswordDelivery>,
    /// The resolved jump hosts of the route (J1).
    pub route: Vec<sesa_ipc::proto::RouteHop>,
    /// The destination goes through a `ProxyCommand` of the ssh configuration.
    pub via_proxy_command: bool,
    /// Agent forwarding to the destination (F1).
    pub forward_agent: bool,
    /// Remote shell, if the client announced one.
    pub shell: Option<sesa_ipc::proto::RemoteShell>,
    /// The remote command receives secrets.
    pub wraps_secrets: bool,
    /// `ssh-session`: the canonical JSON of a template the agent wrote (ADR 0045).
    pub session_template: Option<String>,
}

/// The forward socket of an execution (F1).
struct Fwd {
    /// Path of the forward socket.
    socket: PathBuf,
    /// Its accept loop.
    task: Option<JoinHandle<()>>,
    /// Signature requests so far.
    signs: u32,
    /// The route to the destination as text, for the approver (`bastion -> web1`).
    route: Option<String>,
    /// The destination's host key was verified by sesa: a vault key login of this execution
    /// carried a session-bind whose key the inventory holds for the destination.
    dest_verified: bool,
}

/// What the end of a forward socket leaves for the audit trail.
pub(super) struct FwdClosed {
    /// Agent of the execution.
    agent: AgentId,
    /// Destination host.
    hostname: Option<String>,
    /// Signature requests made.
    signs: u32,
}

/// The login item whose password (and TOTP) ssh gets through askpass (ADR 0038, X3).
pub(super) struct PwLogin {
    /// Backend holding the item.
    pub(super) backend: Arc<dyn VaultBackend>,
    /// Account of the item.
    pub(super) account: AccountId,
    /// Vault item.
    pub(super) item_id: Uuid,
    /// Item reference for audit and inventory.
    pub(super) item_ref: String,
    /// Item name.
    pub(super) name: String,
    /// Its user name.
    pub(super) username: Option<String>,
    /// Its URIs (to tell the approver when none names the destination).
    pub(super) uris: Vec<String>,
}

/// Password prompts answered per execution (ssh asks once per authentication round; jump hosts
/// and a password change add some).
const MAX_PASSWORD_PROMPTS: u32 = 3;
/// One-time code prompts answered per execution.
const MAX_OTP_PROMPTS: u32 = 3;
/// A pick of the approver waits this long for the agent's next call.
const PICK_TTL: Duration = Duration::from_secs(600);

/// One announced execution (or jump hop).
struct Entry {
    /// Announcing agent.
    agent_id: AgentId,
    /// Command string that must be approved.
    command: String,
    /// Destination host name.
    hostname: Option<String>,
    /// Destination port.
    port: Option<u16>,
    /// Remote user.
    user: Option<String>,
    /// Vault key to sign with.
    key: Option<Arc<VaultKey>>,
    /// Only this process and its children may use the socket.
    client_pid: u32,
    /// Set once approved; starts the signing window.
    approved_at: Option<Instant>,
    /// Signatures made.
    signs: u32,
    /// One-shot agent socket.
    socket: Option<PathBuf>,
    /// Its accept loop.
    task: Option<JoinHandle<()>>,
    /// Destination in the host inventory (X2); `None` for clients that do not name the host.
    host: Option<HostCtx>,
    /// A pre-approved probe of an approver (`sesa hosts probe`), no command approval.
    probe: bool,
    /// The caller's own ssh-agent is part of the login (no vault key was found).
    local_agent: bool,
    /// The password login of this execution (X3).
    password: Option<Arc<PwLogin>>,
    /// How the password reaches ssh.
    delivery: Option<PasswordDelivery>,
    /// Askpass socket.
    askpass_socket: Option<PathBuf>,
    /// Its accept loop.
    askpass_task: Option<JoinHandle<()>>,
    /// Passwords and codes handed out so far.
    pw_served: u32,
    /// One-time codes handed out.
    otp_served: u32,
    /// `ssh-su`: the user the command runs as and the login item of its password.
    su: Option<SuInfo>,
    /// `ssh-session`: the profile or template of the device session.
    session: Option<SessionCtx>,
    /// A jump host of the route of the execution `.0`, at position `.1` (J1). Hop entries share
    /// the approved string of the execution: its approval arms them all.
    hop_of: Option<(Uuid, usize)>,
    /// The hop as announced (`[user@]host[:port]`), for the approval text.
    hop_name: Option<String>,
    /// A host key discovery (J1): the host whose key the approved run learns.
    discover: Option<(String, u16)>,
    /// Text for the approver about the route (the unhardened `ProxyCommand` of the ssh config).
    route_note: Option<String>,
    /// Agent forwarding (F1): the forward socket of this execution.
    forward: Option<Fwd>,
    /// Manual choice of the login: what can be chosen again, and whether it was.
    manual: Manual,
}

/// Approved first contacts whose inventory entries still have to be written.
pub struct Creation {
    /// Agent whose execution was approved.
    agent: AgentId,
    /// The approved destinations to record.
    items: Vec<HostCtx>,
}

impl Entry {
    /// Inventory link of the key.
    fn key_link(&self) -> KeyLink {
        match &self.key {
            Some(k) => KeyLink {
                item_name: Some(k.name.clone()),
                item_ref: Some(k.item_ref.clone()),
                fingerprint: Some(k.fingerprint.clone()),
                local_agent: false,
            },
            None if self.local_agent => KeyLink { local_agent: true, ..Default::default() },
            None => KeyLink::default(),
        }
    }

    /// Inventory link of the password login.
    fn pw_link(&self) -> Option<PwLink> {
        self.password
            .as_ref()
            .map(|p| PwLink { item_name: Some(p.name.clone()), item_ref: Some(p.item_ref.clone()) })
    }

    /// What a successful run teaches the inventory: the password when ssh asked for it (the
    /// key, if any, did not authenticate), otherwise the key.
    fn login_update(&self) -> LoginUpdate {
        let forward = self.forward.is_some();
        let replace = self.manual.replace;
        if self.pw_served > 0 {
            LoginUpdate { key: None, password: self.pw_link(), forward, replace }
        } else if self.key.is_some() || self.local_agent {
            LoginUpdate { key: Some(self.key_link()), password: None, forward, replace }
        } else {
            LoginUpdate { forward, ..LoginUpdate::default() }
        }
    }
}

/// What the daemon knows about an announced `ssh_exec` execution (see
/// [`SshState::announced_exec`]).
pub struct AnnouncedExec {
    /// Operation: `ssh`, `ssh-su`, `scp-up` or `scp-down`.
    pub verb: &'static str,
    /// Destination as announced.
    pub host: String,
    /// Remote user.
    pub user: Option<String>,
    /// Port.
    pub port: Option<u16>,
    /// `vault_key`, `vault_password`, `local_agent` or `none`.
    pub login: &'static str,
    /// The host is new to the inventory.
    pub first_contact: bool,
}

/// A choice of the approver, remembered until the agent repeats its call.
struct Pick {
    /// Account of the picked item.
    account: AccountId,
    /// Picked item.
    item: Uuid,
    /// When it was picked, for expiry.
    at: Instant,
    /// The approver asked for this pick (`decide_repick`): the item is used alone.
    manual: bool,
    /// The su user the pick is for (su password picks only).
    su_user: Option<String>,
}

/// What the approver may choose again for an announced execution (or hop), and whether its
/// login was chosen by hand.
#[derive(Default, Clone)]
struct Manual {
    /// Logins of this entry the approver may choose again (`PendingApproval::repick`).
    options: Vec<RepickWhat>,
    /// The approver answered the approval with "choose again" (`decide_repick`).
    asked: bool,
    /// The login was chosen by hand: it replaces the remembered login once it works.
    replace: bool,
}

/// State of the announced executions (part of [`SshState`]).
#[derive(Default)]
pub(super) struct ExecState {
    /// Executions by id.
    entries: HashMap<Uuid, Entry>,
    /// Approval requests that arm an execution when decided.
    pending: HashMap<RequestId, (AgentId, String, Instant)>,
    /// Logins the approver picked: (agent, hostname, port, kind).
    picks: HashMap<(AgentId, String, u16, LoginKind), Pick>,
    /// Choices the approver wants to make again (`decide_repick`), until the agent's client
    /// announces the execution again: (agent, hostname, port).
    forced: HashMap<(AgentId, String, u16), (RepickWhat, Instant)>,
    /// The choices offered with an approval of (agent, command string), each with the host
    /// and port it is for: an approval can outlive its announced execution (a call that does
    /// not wait), the offer must not.
    offers: HashMap<(AgentId, String), (Vec<Offer>, Instant)>,
}

/// One choice offered with an approval, with the host name and port it is for.
type Offer = (Repick, String, u16);

impl ExecState {
    /// The destination entry of an execution that waits for its approval.
    fn announced_entry(&self, agent: AgentId, command: &str) -> Option<(&Uuid, &Entry)> {
        self.entries.iter().find(|(_, e)| {
            e.agent_id == agent
                && e.command == command
                && e.approved_at.is_none()
                && e.hop_of.is_none()
        })
    }

    /// Ends an execution (and its hops): sockets, tasks, managed `known_hosts`. Returns what the
    /// forward socket (F1) leaves for the audit trail.
    fn close(&mut self, id: &Uuid) -> Option<FwdClosed> {
        let hops: Vec<Uuid> = self
            .entries
            .iter()
            .filter(|(_, e)| e.hop_of.is_some_and(|(p, _)| p == *id))
            .map(|(i, _)| *i)
            .collect();
        for h in hops {
            self.close(&h);
        }
        let mut closed = None;
        if let Some(e) = self.entries.remove(id) {
            if let Some(t) = e.task {
                t.abort();
            }
            if let Some(t) = e.askpass_task {
                t.abort();
            }
            for f in [e.socket, e.askpass_socket].into_iter().flatten() {
                let _ = std::fs::remove_file(f);
            }
            if let Some(fw) = e.forward {
                if let Some(t) = fw.task {
                    t.abort();
                }
                let _ = std::fs::remove_file(&fw.socket);
                closed = Some(FwdClosed {
                    agent: e.agent_id,
                    hostname: e.hostname.clone(),
                    signs: fw.signs,
                });
            }
            if let Some(h) = e.host {
                let _ = std::fs::remove_file(h.known_hosts);
            }
        }
        closed
    }
}

/// True for an announceable verb without NUL bytes.
fn is_ssh_exec_command(c: &str) -> bool {
    login::Verb::of(c).is_some() && !c.contains('\0')
}

impl SshState {
    /// The execution state; a poisoned lock is still used.
    fn exec(&self) -> std::sync::MutexGuard<'_, ExecState> {
        self.exec.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The destination of an announced execution has no vault key and uses the caller's agent.
    pub(crate) fn exec_local_agent(&self, agent: AgentId, command: &str) -> bool {
        is_ssh_exec_command(command)
            && self
                .exec()
                .announced_entry(agent, command)
                .is_some_and(|(_, e)| e.key.is_none() && e.local_agent)
    }

    /// The vault items an announced execution logs in with, short enough for a request
    /// summary: destination first, then the su password and the jump hosts (J1).
    pub(crate) fn exec_vault_login(&self, agent: AgentId, command: &str) -> Option<String> {
        if !is_ssh_exec_command(command) {
            return None;
        }
        let st = self.exec();
        let (pid, e) = st.announced_entry(agent, command)?;
        let mut items = vault_items(e, "");
        if let Some(p) = e.su.as_ref().and_then(|su| su.password.as_ref()) {
            items.push(format!("su password: {}", clean(&p.name)));
        }
        for t in e.su.iter().flat_map(|su| su.tail.iter()) {
            if let Some(p) = &t.password {
                items.push(format!("su password of {}: {}", clean(&t.user), clean(&p.name)));
            }
        }
        let mut hops: Vec<(usize, &Entry)> = st
            .entries
            .values()
            .filter(|h| h.approved_at.is_none())
            .filter_map(|h| h.hop_of.filter(|(p, _)| p == pid).map(|(_, i)| (i, h)))
            .collect();
        hops.sort_by_key(|(i, _)| *i);
        for (_, h) in hops {
            items.extend(vault_items(h, "jump host "));
        }
        (!items.is_empty()).then(|| items.join(", "))
    }

    /// The template of the announced, not yet approved `ssh-session` of `agent` for `command`
    /// (ADR 0045): canonical JSON, for the request review.
    pub(crate) fn exec_session_template(&self, agent: AgentId, command: &str) -> Option<String> {
        if !is_ssh_exec_command(command) {
            return None;
        }
        let st = self.exec();
        st.entries
            .values()
            .find(|e| {
                e.agent_id == agent
                    && e.command == command
                    && e.approved_at.is_none()
                    && e.hop_of.is_none()
            })
            .and_then(|e| e.session.as_ref())
            .and_then(|s| s.template.clone())
    }

    /// The line shown to the approver for an announced `ssh_exec` command.
    pub(crate) fn exec_context(
        &self,
        agent: AgentId,
        command: Option<&str>,
        with_secrets: bool,
    ) -> Option<String> {
        let command = command?;
        if !is_ssh_exec_command(command) {
            return None;
        }
        let st = self.exec();
        let (pid, e) = st.entries.iter().find(|(_, e)| {
            e.agent_id == agent
                && e.command == command
                && e.approved_at.is_none()
                && e.hop_of.is_none()
        })?;
        let mut lines: Vec<String> = Vec::new();
        // The route (J1): every hop with its own login and host key, then the destination.
        let mut hops: Vec<(usize, &Entry)> = st
            .entries
            .values()
            .filter(|h| h.hop_of.is_some_and(|(p, _)| p == *pid) && h.approved_at.is_none())
            .map(|h| (h.hop_of.map_or(0, |(_, i)| i), h))
            .collect();
        hops.sort_by_key(|(i, _)| *i);
        if !hops.is_empty() {
            let mut names: Vec<String> =
                hops.iter().map(|(_, h)| clean(h.hop_name.as_deref().unwrap_or("?"))).collect();
            names.push(if e.discover.is_some() {
                format!("{} (host key discovery)", clean(e.hostname.as_deref().unwrap_or("?")))
            } else {
                clean(e.hostname.as_deref().unwrap_or("?"))
            });
            lines.push(format!("route: {}", names.join(" \u{2192} ")));
            for (i, h) in &hops {
                let mut l = login_lines(
                    h,
                    &format!(
                        "jump host {} ({}): ",
                        i + 1,
                        clean(h.hop_name.as_deref().unwrap_or("?"))
                    ),
                );
                if let Some(line) = h.host.as_ref().and_then(|x| x.line.as_deref()) {
                    l.push(format!(
                        "jump host {} host key: {}",
                        i + 1,
                        line.chars().filter(|c| !c.is_control()).collect::<String>()
                    ));
                }
                lines.extend(l);
            }
        }
        if let Some(n) = &e.route_note {
            lines.push(n.clone());
        }
        if e.discover.is_some() {
            lines.push(
                "this only learns the host key of the destination through the route: the jump hosts ARE logged in to (their logins above are armed), but nothing is authenticated or run on the destination, only its host key is read (the key exchange); the key is shown for your approval with the real command afterwards, and this approval is never remembered".to_owned(),
            );
        }
        lines.extend(login_lines(e, ""));
        if let Some(fw) = &e.forward {
            lines.push(format!(
                "agent forwarding: sesa agent (each signature needs approval){}; the remote host (and root on it) can ask the forwarded agent for signatures with the in-scope keys while the connection is open",
                fw.route
                    .as_deref()
                    .map_or_default(|r| format!(", route {}", clean(r)))
            ));
        }
        lines.extend(session_lines(e));
        if let Some(su) = e.su.as_ref().filter(|su| !su.enable) {
            lines.extend(su_lines(e, su, with_secrets));
        }
        // First contact: the daemon's own host line (scanned keys, user's known_hosts).
        if let Some(line) = e.host.as_ref().and_then(|h| h.line.as_deref()) {
            lines.push(line.chars().filter(|c| !c.is_control()).collect::<String>());
        }
        (!lines.is_empty()).then(|| lines.join(" | "))
    }

    /// The daemon's own record of the announced, not yet approved execution of `agent` for
    /// `command` (target as the client announced it, login as the daemon decided it); `None`
    /// when nothing was announced (then nothing about the target is verified).
    pub(crate) fn announced_exec(&self, agent: AgentId, command: &str) -> Option<AnnouncedExec> {
        if !is_ssh_exec_command(command) {
            return None;
        }
        let st = self.exec();
        let e = st.entries.values().find(|e| {
            e.agent_id == agent
                && e.command == command
                && e.approved_at.is_none()
                && e.hop_of.is_none()
        })?;
        let login = if e.key.is_some() {
            "vault_key"
        } else if e.password.is_some() {
            "vault_password"
        } else if e.local_agent {
            "local_agent"
        } else {
            "none"
        };
        Some(AnnouncedExec {
            verb: login::Verb::of(command)?.word(),
            host: e.hostname.clone()?,
            user: e.user.clone(),
            port: e.port,
            login,
            first_contact: e.host.as_ref().is_some_and(|h| h.first_contact),
        })
    }

    /// True while an announced first contact of `agent` for `command` is not approved yet: no
    /// grant may cover it, it always needs a fresh approval (the host is new to the inventory).
    pub(crate) fn first_contact_pending(&self, agent: AgentId, command: Option<&str>) -> bool {
        let Some(command) = command.filter(|c| is_ssh_exec_command(c)) else {
            return false;
        };
        self.exec().entries.values().any(|e| {
            e.agent_id == agent
                && e.command == command
                && e.approved_at.is_none()
                && e.host.as_ref().is_some_and(|h| h.first_contact)
        })
    }

    /// Arms the executions with this command string.
    fn mark_approved(&self, agent: AgentId, command: &str) -> Option<Creation> {
        let mut st = self.exec();
        // Two executions of one agent may share a string: all of them are armed (S10). The
        // hops of a route share the string of their execution and are armed with it.
        let mut items = Vec::new();
        for e in st
            .entries
            .values_mut()
            .filter(|e| e.agent_id == agent && e.command == command && e.approved_at.is_none())
        {
            e.approved_at = Some(Instant::now());
            if let Some(h) = e.host.as_mut()
                && h.first_contact
                && !h.created
                && !h.discover
                && !items.iter().any(|c: &HostCtx| c.hostname == h.hostname && c.port == h.port)
            {
                h.created = true;
                items.push(h.clone());
            }
        }
        (!items.is_empty()).then_some(Creation { agent, items })
    }

    /// Called with the answer to an `access` / `capture_command` of `agent`: a grant or an
    /// approval of an `ssh <host> <command>` string arms the announced execution.
    pub(crate) fn note_approval(
        &self,
        agent: AgentId,
        command: Option<&str>,
        r: &Response,
    ) -> Option<Creation> {
        let command = command.filter(|c| is_ssh_exec_command(c))?;
        match r {
            Response::AccessGranted { .. } | Response::Ok => self.mark_approved(agent, command),
            Response::AccessPending { request_id } => {
                let mut st = self.exec();
                let now = Instant::now();
                st.pending.retain(|_, (_, _, t)| now - *t < LIFETIME);
                if st.pending.len() < MAX_PENDING {
                    st.pending.insert(*request_id, (agent, command.to_owned(), now));
                }
                None
            }
            _ => None,
        }
    }

    /// Called with the answer to a `wait_decision`.
    pub(crate) fn note_decided(
        &self,
        agent: AgentId,
        request: RequestId,
        r: &Response,
    ) -> Option<Creation> {
        let known = self.exec().pending.get(&request).cloned();
        let (a, command, _) = known?;
        if a != agent {
            return None;
        }
        match r {
            Response::AccessGranted { .. } | Response::Ok => {
                self.exec().pending.remove(&request);
                self.mark_approved(agent, &command)
            }
            Response::AccessPending { .. } => None,
            _ => {
                self.exec().pending.remove(&request);
                None
            }
        }
    }

    /// Remembers the login the approver picked until the agent repeats its call.
    pub(crate) fn record_pick(
        &self,
        agent: AgentId,
        login: &crate::broker::LoginPick,
        account: AccountId,
        item: Uuid,
        _now: chrono::DateTime<chrono::Utc>,
    ) {
        let mut st = self.exec();
        let now = Instant::now();
        st.picks.retain(|_, p| now.saturating_duration_since(p.at) < PICK_TTL);
        st.picks.insert(
            (agent, login.hostname.to_ascii_lowercase(), login.port, login.kind),
            Pick { account, item, at: now, manual: login.manual, su_user: login.su_user.clone() },
        );
    }

    /// What the approver may choose again for the announced execution of `agent` with this
    /// command string: the destination's logins, then those of every jump host.
    pub(crate) fn repick_options(&self, agent: AgentId, command: Option<&str>) -> Vec<Repick> {
        let Some(command) = command.filter(|c| is_ssh_exec_command(c)) else {
            return Vec::new();
        };
        let mut st = self.exec();
        let mut found: Vec<(Option<usize>, RepickWhat, String, u16)> = Vec::new();
        for e in st
            .entries
            .values()
            .filter(|e| e.agent_id == agent && e.command == command && e.approved_at.is_none())
        {
            let Some(h) = e.hostname.as_deref() else {
                continue;
            };
            let hop = e.hop_of.map(|(_, i)| i);
            for w in &e.manual.options {
                found.push((hop, *w, h.to_ascii_lowercase(), e.port.unwrap_or(22)));
            }
        }
        // the destination first, then the hops in route order
        found.sort_by_key(|(hop, ..)| hop.map_or(0, |i| i + 1));
        let offers: Vec<Offer> = found
            .into_iter()
            .filter_map(|(hop, what, h, p)| {
                let hop = match hop {
                    None => None,
                    Some(i) => Some(u8::try_from(i).ok()?),
                };
                Some((Repick { what, hop }, h, p))
            })
            .collect();
        let mut out: Vec<Repick> = offers.iter().map(|(r, ..)| *r).collect();
        out.dedup();
        let now = Instant::now();
        st.offers.retain(|_, (_, at)| now.saturating_duration_since(*at) < PICK_TTL);
        if !offers.is_empty() {
            st.offers.insert((agent, command.to_owned()), (offers, now));
        }
        out
    }

    /// The approver answered the approval of `command` with "choose again": remembers the
    /// choice for the destination (or hop) until the client announces the execution again.
    /// False when the approval did not offer it.
    pub(crate) fn force_repick(&self, agent: AgentId, command: &str, r: Repick) -> bool {
        let mut st = self.exec();
        let now = Instant::now();
        st.forced.retain(|_, (_, at)| now.saturating_duration_since(*at) < PICK_TTL);
        let target = st.offers.get(&(agent, command.to_owned())).and_then(|(offers, at)| {
            (now.saturating_duration_since(*at) < PICK_TTL)
                .then(|| offers.iter().find(|(o, ..)| *o == r).map(|(_, h, p)| (h.clone(), *p)))
                .flatten()
        });
        let Some((h, p)) = target else {
            return false;
        };
        // the destination entry tells a waiting client to announce again
        for e in st.entries.values_mut().filter(|e| {
            e.agent_id == agent
                && e.command == command
                && e.approved_at.is_none()
                && e.hop_of.is_none()
        }) {
            e.manual.asked = true;
        }
        st.forced.insert((agent, h, p), (r.what, now));
        true
    }

    /// The choice the approver wants to make again for this agent and destination, once, when
    /// it is one of `whats`.
    pub(super) fn take_force(
        &self,
        agent: AgentId,
        hostname: &str,
        port: u16,
        whats: &[RepickWhat],
    ) -> Option<RepickWhat> {
        let mut st = self.exec();
        let key = (agent, hostname.to_ascii_lowercase(), port);
        let (what, at) = *st.forced.get(&key)?;
        if !whats.contains(&what) {
            return None;
        }
        st.forced.remove(&key);
        (Instant::now().saturating_duration_since(at) < PICK_TTL).then_some(what)
    }

    /// `SshExecRepick`: whether the approver answered the approval of the execution `id` of
    /// `agent` with "choose again".
    pub(crate) fn repick_asked(&self, agent: AgentId, id: &str) -> bool {
        let Ok(id) = id.parse::<Uuid>() else {
            return false;
        };
        self.exec().entries.get(&id).is_some_and(|e| e.agent_id == agent && e.manual.asked)
    }

    /// The manual pick of the approver (`decide_repick`) for this agent and destination, once;
    /// an ordinary pick stays for [`Self::take_pick`].
    pub(super) fn take_manual_pick(
        &self,
        agent: AgentId,
        hostname: &str,
        port: u16,
        kind: LoginKind,
    ) -> Option<(AccountId, Uuid)> {
        let key = (agent, hostname.to_ascii_lowercase(), port, kind);
        if !self.exec().picks.get(&key).is_some_and(|p| p.manual) {
            return None;
        }
        self.take_pick(agent, hostname, port, kind).map(|(a, i, _)| (a, i))
    }

    /// The su password pick of the approver for this agent, destination and su user, without
    /// using it up. A pick made for another su user never matches.
    pub(super) fn peek_pick(
        &self,
        agent: AgentId,
        hostname: &str,
        port: u16,
        kind: LoginKind,
        su_user: &str,
    ) -> Option<(AccountId, Uuid)> {
        let st = self.exec();
        let p = st.picks.get(&(agent, hostname.to_ascii_lowercase(), port, kind))?;
        (p.su_user.as_deref() == Some(su_user)
            && Instant::now().saturating_duration_since(p.at) < PICK_TTL)
            .then(|| (p.account.clone(), p.item))
    }

    /// Forgets the su picks (all steps) of this agent and destination.
    pub(super) fn drop_su_picks(&self, agent: AgentId, hostname: &str, port: u16) {
        let h = hostname.to_ascii_lowercase();
        self.exec().picks.retain(|(a, host, p, kind), _| {
            !(*a == agent
                && *host == h
                && *p == port
                && matches!(kind, LoginKind::SuPassword | LoginKind::SuStep(_)))
        });
    }

    /// The pick of the approver for this agent and destination, once.
    pub(super) fn take_pick(
        &self,
        agent: AgentId,
        hostname: &str,
        port: u16,
        kind: LoginKind,
    ) -> Option<(AccountId, Uuid, bool)> {
        let mut st = self.exec();
        let p = st.picks.remove(&(agent, hostname.to_ascii_lowercase(), port, kind))?;
        (Instant::now().saturating_duration_since(p.at) < PICK_TTL)
            .then_some((p.account, p.item, p.manual))
    }

    /// Checks that `id` is an approved, open execution of a client in the process chain
    /// `chain` (or of `agent` for the IPC path) with a password login, and counts one answer of
    /// `kind` against its limits. Returns the login.
    fn password_gate(
        &self,
        id: &Uuid,
        who: Who<'_>,
        kind: PromptKind,
        prompt: Option<&str>,
    ) -> Result<Arc<PwLogin>, &'static str> {
        let mut st = self.exec();
        let Some(e) = st.entries.get_mut(id) else {
            return Err("closed");
        };
        match who {
            Who::Chain(chain) => {
                if !chain.iter().any(|c| c.pid == e.client_pid) {
                    return Err("not a process of the client");
                }
            }
            Who::Agent(a) => {
                if e.agent_id != a || e.delivery != Some(PasswordDelivery::Sshpass) {
                    return Err("not available");
                }
            }
        }
        if e.probe {
            return Err("not available");
        }
        let armed = e
            .approved_at
            .is_some_and(|t| Instant::now().saturating_duration_since(t) < SIGN_WINDOW);
        if !armed {
            return Err("the command is not approved");
        }
        let Some(p) = e.password.clone() else {
            return Err("no password login");
        };
        // A password prompt that names another host (a jump host) does not get this password.
        if let Some(pr) = prompt
            && !login::prompt_names_destination(
                pr,
                e.hostname.as_deref(),
                e.port.or(Some(22)),
                e.user.as_deref(),
            )
        {
            return Err("the prompt is for another host");
        }
        match kind {
            PromptKind::Password => {
                if e.pw_served >= MAX_PASSWORD_PROMPTS
                    || (matches!(who, Who::Agent(_)) && e.pw_served > 0)
                {
                    return Err("the password was handed out already");
                }
                e.pw_served += 1;
            }
            PromptKind::Otp => {
                if e.otp_served >= MAX_OTP_PROMPTS {
                    return Err("too many one-time code prompts");
                }
                e.otp_served += 1;
            }
            PromptKind::Other => return Err("not a password or code prompt"),
        }
        Ok(p)
    }

    /// A connection to the forward socket of `exec` may be served: the execution is open,
    /// approved and has a forward socket (F1).
    pub(super) fn forward_armed(&self, exec: &Uuid) -> Result<(), String> {
        let st = self.exec();
        match st.entries.get(exec) {
            Some(e) if e.forward.is_some() && e.approved_at.is_some() && !e.probe => Ok(()),
            Some(_) => Err("the command is not approved".to_owned()),
            None => Err("closed".to_owned()),
        }
    }

    /// [`Self::forward_armed`] for a signature request, which also counts against
    /// [`MAX_FORWARD_SIGNS`].
    pub(super) fn forward_gate(&self, exec: &Uuid) -> Result<(), String> {
        let mut st = self.exec();
        match st.entries.get_mut(exec) {
            Some(e) if e.approved_at.is_some() && !e.probe => match e.forward.as_mut() {
                Some(fw) if fw.signs < MAX_FORWARD_SIGNS => {
                    fw.signs += 1;
                    Ok(())
                }
                Some(_) => Err("too many signature requests on the forwarded agent".to_owned()),
                None => Err("no forwarded agent".to_owned()),
            },
            Some(_) => Err("the command is not approved".to_owned()),
            None => Err("closed".to_owned()),
        }
    }

    /// Stops every announced execution (daemon shutdown).
    pub fn stop_exec(&self) {
        let mut st = self.exec();
        let ids: Vec<Uuid> = st.entries.keys().copied().collect();
        for id in ids {
            st.close(&id);
        }
    }
}

/// Files of a half-built execution (sockets, managed `known_hosts`) that are removed again
/// unless the execution was installed.
#[derive(Default)]
struct Cleanup(Vec<PathBuf>);

impl Cleanup {
    /// Registers a file for removal.
    fn add(&mut self, p: PathBuf) {
        self.0.push(p);
    }

    /// Keeps the files.
    fn disarm(&mut self) {
        self.0.clear();
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for f in &self.0 {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// The decision about one jump host before its entry is installed (J1).
struct HopDec {
    /// Id of the hop's entry.
    id: Uuid,
    /// Announced token.
    token: String,
    /// Resolved host name.
    hostname: String,
    /// Resolved port.
    port: u16,
    /// Remote user.
    user: Option<String>,
    /// Chosen key.
    key: Option<Arc<VaultKey>>,
    /// Chosen password login.
    password: Option<Arc<PwLogin>>,
    /// Uses the caller's ssh-agent.
    local_agent: bool,
    /// Inventory data of the hop.
    host: HostCtx,
    /// What the approver may choose again for this hop, and whether it was chosen by hand.
    manual: Manual,
}

impl HopDec {
    /// The hop as it stands in the approved string: the token plus the login the daemon chose.
    fn decorated(&self) -> String {
        match (&self.key, &self.password) {
            (Some(k), _) => format!("{}~i={}", self.token, k.fingerprint),
            (None, Some(p)) => format!("{}~pw={}", self.token, p.item_id),
            _ => self.token.clone(),
        }
    }
}

/// Outcome of deciding one hop.
enum HopStep {
    /// The hop is decided.
    Ready(Box<HopDec>),
    /// The hop's key is unknown and unscannable: discover it first.
    Discover,
}

/// The approver's line about the proxy of a `--proxy` marker (ADR 0047).
fn proxy_note(url: &str) -> String {
    let resolver =
        if sesa_core::proxy::ProxyUrl::parse(url).is_ok_and(|p| p.scheme.resolves_locally()) {
            "the destination name is resolved locally, not by the proxy"
        } else {
            "the proxy resolves the destination name"
        };
    format!("route: through the proxy {url} ({resolver})")
}

/// What `route_hop` needs besides the connection.
struct RouteCtx<'a> {
    /// Directory for the sockets and host files.
    dir: &'a std::path::Path,
    /// All hops of the route.
    route: &'a [sesa_ipc::proto::RouteHop],
    /// Hop being decided.
    index: usize,
    /// How the client can hand over a password.
    delivery: Option<PasswordDelivery>,
    /// The caller's ssh-agent may be used.
    local_ok: bool,
    /// Wait for a pick.
    wait: bool,
    /// The route goes through a proxy (ADR 0047): even the first hop is not scanned.
    proxy: bool,
}

/// The host a discovery learns the key of.
struct DiscoverAt {
    /// As announced (`[user@]host[:port]` for a hop, the label for the destination).
    token: String,
    /// The host part shown in the approved string.
    label: String,
    /// Resolved host name.
    hostname: String,
    /// Resolved port.
    port: u16,
    /// Remote user.
    user: Option<String>,
    /// User and port as the announced command names them (for the approved string).
    shown_user: Option<String>,
    /// Port as announced.
    shown_port: Option<String>,
    /// The proxy of the announced string.
    proxy: Option<String>,
}

/// An `ssh_exec_agent` answer without a login (defaults for every optional part).
const fn empty_agent_response(id: String) -> Response {
    Response::SshExecAgent {
        id,
        socket: None,
        fingerprint: None,
        key_name: None,
        public_key: None,
        command: None,
        known_hosts: None,
        first_contact: false,
        facts_wanted: false,
        probe: None,
        local_agent: true,
        user: None,
        password_item: None,
        askpass_socket: None,
        su_user: None,
        su_password_item: None,
        su_tail: Vec::new(),
        hops: Vec::new(),
        discover: None,
        route_hint: Vec::new(),
        forward_socket: None,
        shell: None,
    }
}

/// The inventory remembers a route for the destination: the client announces again with it.
fn route_hint_response(tokens: Vec<String>) -> Response {
    let mut r = empty_agent_response(String::new());
    if let Response::SshExecAgent { route_hint, .. } = &mut r {
        *route_hint = tokens;
    }
    r
}

/// A line for the approver when the item whose password is used has no `ssh://` URI for the
/// destination (the approver picked it by hand).
fn unlisted_line(e: &Entry, p: &PwLogin, prefix: &str) -> Option<String> {
    let host = e.hostname.as_deref()?;
    (!login::lists_host(&p.uris, host, e.port.unwrap_or(22))).then(|| {
        format!("{prefix}note: the chosen item {} does not list this host", clean(&p.name))
    })
}

/// Lines of the approval text about the su part of an `ssh-su` execution: the user, the
/// chain, and the password source of every step.
fn su_lines(e: &Entry, su: &SuInfo, with_secrets: bool) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("runs as {} via su (not sudo)", clean(su.runs_as())));
    lines.extend(su.chain_line(e.user.as_deref()));
    for t in &su.tail {
        if let Some(p) = &t.password {
            lines.push(format!(
                "su password of {}: {} from the vault; typed into the prompt of that su step only, once",
                clean(&t.user),
                clean(&p.name)
            ));
        }
    }
    match &su.password {
        Some(p) => lines.push(format!(
            "su password: {} from the vault; handed to the client, which types it into su's prompt once. Whoever controls the ssh account {}@{} (or the agent process) can learn this su password",
            clean(&p.name),
            clean(e.user.as_deref().unwrap_or("?")),
            clean(e.hostname.as_deref().unwrap_or("?"))
        )),
        None => lines.push(
            "su password: none in the vault; the command only works if su asks for none"
                .to_owned(),
        ),
    }
    lines.extend(su.password.as_ref().and_then(|p| unlisted_line(e, p, "")));
    if with_secrets {
        lines.push(if su.runs_as() == "root" {
            "secrets and files are delivered through a private remote directory of the ssh user (root reads it anyway); never through the su terminal".to_owned()
        } else {
            format!(
                "secrets delivered to {} through a private remote directory (ACL, readable by the ssh user and {} only); never through the su terminal",
                clean(su.runs_as()),
                clean(su.runs_as())
            )
        });
    }
    lines
}

/// The lines of the approval text about the device session of an `ssh-session` execution
/// (ADR 0045): the profile or template, and where the enable password comes from.
fn session_lines(e: &Entry) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(s) = &e.session {
        lines.extend(s.lines.iter().cloned());
        match e.su.as_ref().filter(|su| su.enable) {
            Some(SuInfo { password: Some(p), field, .. }) => lines.push(format!(
                "enable password: {} ({}) from the vault; handed to the client, which types it once, only into the line that matches the enable password prompt of the {}. The device (and whoever controls it) learns this password",
                clean(&p.name),
                match field {
                    FieldSelector::Custom(c) => format!("custom field {}", clean(c)),
                    _ => "its password".to_owned(),
                },
                if s.template.is_some() { "template" } else { "profile" },
            )),
            Some(_) => lines.push(
                "enable password: none in the vault; the session only works if the login is privileged already or the device asks for no enable password".to_owned(),
            ),
            None => lines.push("enable password: none (this profile has no enable step)".to_owned()),
        }
        let enable = e.su.as_ref().filter(|su| su.enable).and_then(|su| su.password.as_ref());
        lines.extend(enable.and_then(|p| unlisted_line(e, p, "")));
    }
    lines
}

/// The logins the approver may choose again for a destination or hop whose login sesa chose:
/// any SSH key, any password login when the client can hand a password to ssh, and the caller's
/// own ssh-agent when it is available and not already in use.
fn login_options(password_ok: bool, local_ok: bool, local_now: bool) -> Vec<RepickWhat> {
    let mut v = vec![RepickWhat::Key];
    if password_ok {
        v.push(RepickWhat::Password);
    }
    if local_ok && !local_now {
        v.push(RepickWhat::LocalAgent);
    }
    v
}

/// The key and password lines of the approval text of one execution (or hop).
fn login_lines(e: &Entry, prefix: &str) -> Vec<String> {
    let mut lines = Vec::new();
    match (&e.key, e.local_agent) {
        (Some(k), _) => lines.push(format!(
            "{prefix}key: {} ({}) from the vault; signs only for this command",
            clean(&k.name),
            k.fingerprint
        )),
        (None, true) => lines.push(format!(
            "{prefix}key: local ssh-agent (not from the vault); sesa does not approve the key use"
        )),
        (None, false) => {}
    }
    if let Some(p) = &e.password {
        let how = match e.delivery {
            Some(PasswordDelivery::Sshpass) => {
                "handed to the client (sshpass), which passes it to ssh"
            }
            _ => "handed to ssh only (askpass)",
        };
        // an item of another user supplies only the password: say so (the agent named the
        // ssh user, or the approver picked this item by hand)
        let other = match (e.user.as_deref(), p.username.as_deref()) {
            (Some(u), Some(iu)) if u != iu => {
                lines.push(format!(
                    "{prefix}ssh user: {} (named by the agent, not taken from the password item)",
                    clean(u)
                ));
                format!(" (its user name is {})", clean(iu))
            }
            _ => String::new(),
        };
        lines.push(format!(
            "{prefix}password: {}{other} from the vault; {how}, only for this command",
            clean(&p.name)
        ));
        lines.extend(unlisted_line(e, p, prefix));
    }
    if e.manual.replace {
        lines.push(format!(
            "{prefix}login chosen by you; it replaces the remembered login of this host once it works"
        ));
    }
    lines
}

/// The profile of an `ssh-session` (ADR 0045) with the lines the approver reads: a built-in
/// profile by name, or the template the agent sent (checked against the hash in the command
/// string and against the deterministic rules).
fn session_of(
    src: &login::SessionSource,
    template: Option<&str>,
) -> Result<(sesa_core::device::Profile, SessionCtx), String> {
    use sesa_core::device::{BUILTIN, Profile, builtin};
    match src {
        login::SessionSource::Profile(name) => {
            let Some(p) = builtin(name) else {
                return Err(format!(
                    "unknown profile `{}`; built-in profiles: {}. For another device pass a template",
                    clean(name),
                    BUILTIN.join(", ")
                ));
            };
            let lines = vec![format!(
                "device session: built-in profile {name} (an interactive CLI on a remote terminal; sesa types the commands one by one and waits for the prompt)"
            )];
            Ok((p, SessionCtx { lines, template: None, audit: format!("profile={name}") }))
        }
        login::SessionSource::Template(hash) => {
            let Some(json) = template else {
                return Err("the command names a template but none was sent".to_owned());
            };
            let p = Profile::from_template(json)?;
            if p.hash() != *hash {
                return Err(
                    "the template does not have the SHA-256 that the command names".to_owned()
                );
            }
            let mut lines = vec![format!(
                "device session: TEMPLATE written by the agent, not a built-in profile (sha256 {hash}). It decides what sesa types and into which line; read it"
            )];
            lines.extend(p.describe().into_iter().map(|l| format!("template: {l}")));
            let template = Some(p.canonical());
            Ok((p, SessionCtx { lines, template, audit: format!("template={hash}") }))
        }
    }
}

/// The vault key and password of one execution (or hop) by name.
fn vault_items(e: &Entry, prefix: &str) -> Vec<String> {
    let key = e.key.iter().map(|k| ("key", &k.name));
    let password = e.password.iter().map(|p| ("password", &p.name));
    key.chain(password).map(|(kind, name)| format!("{prefix}{kind}: {}", clean(name))).collect()
}

/// Drops control characters and cuts to 120 characters for display.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(120).collect()
}

impl Inner {
    /// `SshExecAgentOpen`: decides the login, registers the announced execution and serves its
    /// sockets (one-shot ssh-agent, askpass).
    #[expect(
        clippy::too_many_lines,
        clippy::many_single_char_names,
        reason = "one linear sequence of checks over one announced execution"
    )]
    pub(crate) async fn ssh_exec_open(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        a: OpenArgs,
    ) -> Response {
        let OpenArgs {
            key,
            command,
            hostname,
            port,
            user,
            name,
            wait,
            local_agent: caller_agent,
            delivery,
            route,
            via_proxy_command,
            forward_agent,
            shell: requested_shell,
            wraps_secrets,
            session_template,
        } = a;
        if conn.caller.remote || conn.caller.relay.is_some() {
            return err(ErrorCode::Unsupported, "ssh_exec through a relay is not supported yet");
        }
        if !is_ssh_exec_command(&command) || command.len() > MAX_COMMAND {
            return bad("the command must be `ssh <host> <command>` (at most 8 KiB)");
        }
        // checked before trimming: a trailing newline is a control character too
        if name.as_deref().is_some_and(|n| n.chars().any(crate::hosts::is_hidden)) {
            return bad("the announced host name contains control or invisible characters");
        }
        let name = name.as_deref().map(str::trim).filter(|n| !n.is_empty());
        // Agent forwarding (F1): `ssh` and `ssh-su` only, a plain destination name, and the
        // optional allowlist `[ssh_exec] forward_agent_hosts`; refused before anything is announced
        if forward_agent {
            if !matches!(login::Verb::of(&command), Some(login::Verb::Ssh | login::Verb::SshSu)) {
                return bad("forward_agent is only available for ssh_exec and ssh_su_exec");
            }
            let Some(h) = hostname.as_deref().filter(|h| {
                !h.is_empty()
                    && h.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
            }) else {
                return bad(
                    "forward_agent needs a destination with a plain resolved host name (letters, digits, `.`, `_`, `-`)",
                );
            };
            let allow = self.cfg().ssh_exec.forward_agent_hosts.clone();
            let h = h.to_ascii_lowercase();
            if !allow.is_empty()
                && !allow.iter().any(|g| sesa_core::model::glob_match(&g.to_ascii_lowercase(), &h))
            {
                return err(
                    ErrorCode::Forbidden,
                    format!(
                        "agent forwarding to {h} is not allowed by `[ssh_exec] forward_agent_hosts`; run the command without forward_agent, or ask the user to extend the list"
                    ),
                );
            }
        }
        // The remote shell (R1): with secrets or files the requested one, else the one the
        // inventory detected for the resolved destination. Without them the login shell runs the
        // command as it is, so only the detected one counts (a request cannot relabel it).
        let shell = match (requested_shell, hostname.as_deref()) {
            (Some(s), _) if wraps_secrets => Some(s),
            (_, Some(h)) => self.hosts_load().await.ok().and_then(|all| {
                Self::find_dest(&all, h, port.unwrap_or(22))
                    .and_then(|r| r.facts.as_ref().and_then(|f| f.shell))
            }),
            _ => None,
        }
        .filter(|s| s.is_windows());
        let verb = login::Verb::of(&command);
        if verb == Some(login::Verb::SshSu)
            && (shell.is_some()
                || requested_shell.is_some_and(sesa_ipc::proto::RemoteShell::is_windows))
        {
            return err(
                ErrorCode::Unsupported,
                "ssh_su_exec is not available for a Windows remote shell (cmd or PowerShell): there is no su on Windows",
            );
        }
        let shell = shell.filter(|_| verb == Some(login::Verb::Ssh));
        let explicit = key.as_deref().map(str::trim).filter(|k| !k.is_empty());
        let local_ok = self.cfg().ssh_exec.local_agent && caller_agent;

        // ---- the route (J1): the login and the host key of every jump host, before the
        // destination's own
        let id = Uuid::new_v4();
        let dir = self
            .daemon_socket
            .parent()
            .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf);
        let mut guard = Cleanup::default();
        let mut hop_decs: Vec<HopDec> = Vec::new();
        // the proxy of the announced string (ADR 0047): nothing behind it is scanned from here
        let proxy = name.and_then(|n| login::parse_announced(&command, n)).and_then(|a| a.proxy);
        if let Some(n) = name
            && let Some(ann) = login::parse_announced(&command, n)
        {
            if ann.jump.len() != route.len()
                || ann.jump.iter().zip(&route).any(|(t, r)| *t != r.name)
            {
                return bad(
                    "the announced route does not match the resolved jump hosts: update sesa on the client side",
                );
            }
            // the inventory remembers a route for the destination: the client announces again
            if route.is_empty()
                && !via_proxy_command
                && let Some(h) = hostname.as_deref()
                && let Ok(all) = self.hosts_load().await
                && let Some(rec) = Self::find_dest(&all, h, port.unwrap_or(22))
                && let Some(tokens) = rec.via.as_deref().and_then(login::parse_jump)
            {
                return route_hint_response(tokens);
            }
            for (i, rh) in route.iter().enumerate() {
                match self
                    .route_hop(
                        conn,
                        agent_id,
                        &command,
                        RouteCtx {
                            dir: &dir,
                            route: &route,
                            index: i,
                            delivery,
                            local_ok,
                            wait,
                            proxy: proxy.is_some(),
                        },
                        &mut guard,
                    )
                    .await
                {
                    Ok(HopStep::Ready(d)) => hop_decs.push(*d),
                    Ok(HopStep::Discover) => {
                        let (tu, th, tp) =
                            login::split_hop(&rh.name).unwrap_or((None, rh.name.clone(), None));
                        let target = DiscoverAt {
                            token: rh.name.clone(),
                            label: th,
                            hostname: rh.hostname.clone(),
                            port: rh.port,
                            user: rh.user.clone(),
                            shown_user: tu,
                            shown_port: tp.map(|p| p.to_string()),
                            proxy: proxy.clone(),
                        };
                        return self
                            .open_discover(conn, agent_id, id, &dir, hop_decs, target, guard)
                            .await;
                    }
                    Err(r) => return r,
                }
            }
        }
        let decorated: Vec<String> = hop_decs.iter().map(HopDec::decorated).collect();
        let behind = (!hop_decs.is_empty() || proxy.is_some()).then(|| crate::hosts::Behind {
            agent: agent_id,
            via: (!hop_decs.is_empty())
                .then(|| hop_decs.iter().map(|d| d.token.clone()).collect::<Vec<_>>().join(",")),
        });

        // ---- the login: explicit key, or the daemon's choice (names the host: X3 clients)
        let mut login_hint: Option<String> = None;
        let su_user: Option<String>;
        // the su steps after the first, with the login items sesa found for them
        let mut su_tail: Vec<SuTail> = Vec::new();
        let session: Option<(sesa_core::device::Profile, SessionCtx)>;
        // the field of the su or enable password item that holds the password
        let second_field: FieldSelector;
        // what the approver may choose again, and whether this login was chosen by hand
        let mut manual = Manual::default();
        let (vault, password, local_agent, command, final_user, su_pw): Decided = match (
            name, explicit,
        ) {
            (None, _) => {
                // X1/X2 clients named neither host nor destination: no inventory, no first
                // contact, no destination binding. Refused (S8); mixed-version setups must
                // update the client.
                return bad(
                    "this sesa client is too old for this daemon (it does not name the host and its resolved destination): update sesa on the client side",
                );
            }
            (Some(n), k) => {
                let Some(ann) = login::parse_announced(&command, n) else {
                    return bad(
                        "the command must be `ssh [-p PORT] [user@]<host> <command>`, `ssh-su [-p PORT] [user@]<host> --su <user> <command>` or `scp-up|scp-down [-p PORT] [user@]<host>:<remote> <local>` (no options, no login markers)",
                    );
                };
                su_user = ann.su_user.clone();
                session = match ann.session.as_ref() {
                    None => None,
                    Some(src) => match session_of(src, session_template.as_deref()) {
                        Ok(s) => Some(s),
                        Err(m) => return bad(m),
                    },
                };
                let enable = session.as_ref().is_some_and(|(p, _)| p.enable.is_some());
                if enable {
                    manual.options.push(RepickWhat::EnablePassword);
                } else if ann.su_user.is_some() {
                    manual.options.push(RepickWhat::SuPassword);
                }
                if let Some(k) = k {
                    let v = match self.ssh_exec_find_key(k).await {
                        Ok(v) => Arc::new(v),
                        Err(r) => return r,
                    };
                    let su_pw = match self
                        .choose_second_login(
                            conn,
                            agent_id,
                            &ann,
                            enable,
                            ann.user.as_deref().or(user.as_deref()),
                            hostname.as_deref(),
                            port.unwrap_or(22),
                            &command,
                            wait,
                        )
                        .await
                    {
                        Ok((p, f)) => {
                            second_field = f;
                            p
                        }
                        Err(r) => return r,
                    };
                    let ann = match self
                        .choose_su_tail(
                            conn,
                            agent_id,
                            &ann,
                            hostname.as_deref(),
                            port.unwrap_or(22),
                            &command,
                            wait,
                            &mut su_tail,
                        )
                        .await
                    {
                        Ok(a) => a,
                        Err(r) => return r,
                    };
                    let c = login::build_command_fwd(
                        &ann,
                        Some(&v.fingerprint),
                        None,
                        None,
                        su_pw.as_ref().map(|p| p.item_id),
                        &decorated,
                        forward_agent,
                    );
                    (Some(v), None, false, c, ann.user.clone(), su_pw)
                } else {
                    let Some(h) = hostname.as_deref() else {
                        return bad("the resolved host name is missing");
                    };
                    let p = port.unwrap_or(22);
                    let record = self
                        .hosts_load()
                        .await
                        .ok()
                        .and_then(|all| Self::find_dest(&all, h, p).cloned());
                    let dest = super::choose::Dest {
                        // Only the resolved destination counts; neither the label the agent
                        // typed nor the inventory name (the first agent's label) selects a
                        // key or password (S3, review round 2).
                        names: login::dest_names(h, p),
                        announced: &ann,
                        hostname: h,
                        port: p,
                        user: ann.user.clone().or_else(|| user.clone()),
                        record,
                        delivery,
                        local_ok,
                    };
                    let choice =
                        match self.choose_login(conn, agent_id, &dest, &command, wait).await {
                            Ok(c) => c,
                            Err(r) => return r,
                        };
                    let final_user = ann
                        .user
                        .clone()
                        .or_else(|| choice.password.as_ref().and_then(|p| p.username.clone()));
                    if let Some(u) = final_user.as_deref()
                        && !login::valid_user(u)
                    {
                        return bad(
                            "the user name of the chosen login item is not usable for ssh (whitespace, control characters, `@` or a leading `-`); fix the item or name the user in the call (`user@host`)",
                        );
                    }
                    login_hint = choice.hint.clone();
                    manual.replace = choice.manual;
                    manual.options.splice(
                        0..0,
                        login_options(delivery.is_some(), local_ok, choice.local_agent),
                    );
                    let su_pw = match self
                        .choose_second_login(
                            conn,
                            agent_id,
                            &ann,
                            enable,
                            final_user.as_deref().or(user.as_deref()),
                            Some(h),
                            p,
                            &command,
                            wait,
                        )
                        .await
                    {
                        Ok((p, f)) => {
                            second_field = f;
                            p
                        }
                        Err(r) => return r,
                    };
                    let ann = match self
                        .choose_su_tail(
                            conn,
                            agent_id,
                            &ann,
                            Some(h),
                            p,
                            &command,
                            wait,
                            &mut su_tail,
                        )
                        .await
                    {
                        Ok(a) => a,
                        Err(r) => return r,
                    };
                    let c = login::build_command_fwd(
                        &ann,
                        choice.key.as_ref().map(|k| k.fingerprint.as_str()),
                        choice.password.as_ref().map(|p| p.item_id),
                        final_user.as_deref(),
                        su_pw.as_ref().map(|p| p.item_id),
                        &decorated,
                        forward_agent,
                    );
                    (choice.key, choice.password, choice.local_agent, c, final_user, su_pw)
                }
            }
        };
        // refuse before the user is asked: a su run whose password this client could not take
        // cannot work (S1b review)
        if (su_pw.is_some() || su_tail.iter().any(|t| t.password.is_some()))
            && let Err(w) = self.su_client_gate(&conn.caller, conn.caller.pid)
        {
            return err(
                ErrorCode::Forbidden,
                format!(
                    "sesa refuses to hand out the su or enable password: {w}. The sesa of the agent is not the installed one next to sesad (or the process is not the client of this call): restart the agent session after an upgrade, and use the `sesa` binary that is installed with sesad"
                ),
            );
        }
        let su_tail_flags: Vec<bool> = su_tail.iter().map(|t| t.password.is_some()).collect();
        let user = final_user.or(user);
        let command = match shell {
            Some(sh) => login::with_shell_marker(&command, sh),
            None => command,
        };
        // Host inventory (X2): scan the host keys, decide first contact, write the managed
        // known_hosts file. Clients that do not name the host keep the X1 behaviour.
        let mut host = match name {
            None => None,
            Some(n) => {
                let Some(h) = hostname.as_deref() else {
                    return bad(
                        "the resolved host name is missing: update sesa on the client side",
                    );
                };
                let kh = dir.join(format!("kh-{}", &id.simple().to_string()[..12]));
                guard.add(kh.clone());
                match self
                    .hosts_prepare(n, h, port.unwrap_or(22), user.clone(), kh, behind.as_ref())
                    .await
                {
                    Ok(c) => Some(c),
                    Err(r) => return r,
                }
            }
        };
        // behind a route and unknown: the key is discovered through the route first (J1)
        if host.as_ref().is_some_and(|h| h.discover)
            && let Some(n) = name
            && let Some(h) = hostname.as_deref()
        {
            let shown = login::parse_announced(&command, n);
            let target = DiscoverAt {
                token: n.to_owned(),
                label: n.to_owned(),
                hostname: h.to_owned(),
                port: port.unwrap_or(22),
                user: user.clone(),
                shown_user: shown.as_ref().and_then(|a| a.user.clone()),
                shown_port: shown.and_then(|a| a.port),
                proxy: proxy.clone(),
            };
            return self.open_discover(conn, agent_id, id, &dir, hop_decs, target, guard).await;
        }
        if let (Some(c), Some(h)) = (host.as_mut(), login_hint.take()) {
            c.line = Some(c.line.take().map_or(h.clone(), |l| format!("{l}; {h}")));
        }
        let (socket, listener, askpass_socket, askpass_listener) = match self
            .exec_sockets(
                &dir,
                id,
                vault.is_some(),
                password.is_some() && delivery == Some(PasswordDelivery::Askpass),
                &mut guard,
            )
            .await
        {
            Ok(x) => x,
            Err(r) => return r,
        };
        // the forward socket (F1): one more private socket, only for this execution
        let mut forward_listener = None;
        let mut forward_path = None;
        if forward_agent {
            let path = dir.join(format!("f-{}.sock", &id.simple().to_string()[..12]));
            match crate::transport::bind(&path).await {
                Ok(l) => {
                    guard.add(path.clone());
                    forward_path = Some(crate::os::endpoint_name(&path));
                    forward_listener = Some(l);
                }
                Err(e) => return internal(&e),
            }
        }
        let (first_contact, facts_wanted, known_hosts) =
            host.as_ref().map_or((false, false, None), |h| {
                (h.first_contact, h.facts_wanted, Some(h.known_hosts.clone()))
            });
        // the hops are armed by the approval of this string, like the destination
        let hops =
            match self.install_hops(conn, agent_id, id, &command, &dir, hop_decs, &mut guard).await
            {
                Ok(h) => h,
                Err(r) => return r,
            };
        let fwd_route = (forward_path.is_some() && !route.is_empty()).then(|| {
            let mut names: Vec<String> = route.iter().map(|r| clean(&r.name)).collect();
            names.push(clean(hostname.as_deref().unwrap_or("?")));
            names.join(" -> ")
        });
        let hostname_for_audit = hostname.clone();
        let entry = Entry {
            agent_id,
            command: command.clone(),
            hostname,
            port,
            user: user.clone(),
            key: vault.clone(),
            client_pid: conn.caller.pid,
            approved_at: None,
            signs: 0,
            socket: socket.clone(),
            task: None,
            host: host.clone(),
            probe: false,
            local_agent,
            password: password.clone(),
            delivery,
            askpass_socket: askpass_socket.clone(),
            askpass_task: None,
            pw_served: 0,
            otp_served: 0,
            su: match &session {
                Some((p, _)) => p.enable.as_ref().map(|_| SuInfo {
                    user: sesa_core::device::ENABLE_USER.to_owned(),
                    password: su_pw.clone(),
                    served: false,
                    field: second_field.clone(),
                    enable: true,
                    tail: Vec::new(),
                    reported: false,
                }),
                None => su_user.clone().map(|user| SuInfo {
                    user,
                    password: su_pw.clone(),
                    served: false,
                    field: FieldSelector::Password,
                    enable: false,
                    tail: std::mem::take(&mut su_tail),
                    reported: false,
                }),
            },
            session: session.map(|(_, ctx)| ctx),
            manual,
            hop_of: None,
            hop_name: None,
            discover: None,
            route_note: proxy.as_deref().map(proxy_note).or_else(|| {
                via_proxy_command.then(|| {
                    "route: through a ProxyCommand of the ssh configuration, which sesa does not harden or pin (the proxy is not verified by sesa; no password login)".to_owned()
                })
            }),
            forward: forward_path.clone().map(|socket| Fwd {
                socket,
                task: None,
                signs: 0,
                route: fwd_route,
                dest_verified: false,
            }),
        };
        if let Err(r) =
            self.exec_install(conn, id, entry, listener, askpass_listener, forward_listener)
        {
            self.ssh.exec().close(&id);
            return r;
        }
        guard.disarm();
        if forward_path.is_some() {
            let mut ev = self.ev(AuditKind::SshExec);
            ev.agent_id = Some(agent_id);
            ev.detail = Some(format!(
                "event=forward_open hostname={} port={} command={}",
                hostname_for_audit.as_deref().unwrap_or("-"),
                port.map_or("-".to_owned(), |p| p.to_string()),
                command.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>()
            ));
            self.audit.record(ev);
        }
        Response::SshExecAgent {
            id: id.to_string(),
            socket,
            fingerprint: vault.as_ref().map(|k| k.fingerprint.clone()),
            key_name: vault.as_ref().map(|k| k.name.clone()),
            public_key: vault.as_ref().map(|k| k.public_key.clone()),
            command: Some(command),
            known_hosts,
            first_contact,
            facts_wanted,
            probe: None,
            local_agent,
            user,
            password_item: password.as_ref().map(|p| p.name.clone()),
            askpass_socket,
            su_user,
            su_password_item: su_pw.as_ref().map(|p| p.name.clone()),
            su_tail: su_tail_flags,
            hops,
            discover: None,
            route_hint: Vec::new(),
            forward_socket: forward_path,
            shell,
        }
    }

    /// Decides the login and the host key of one jump host (J1).
    async fn route_hop(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        command: &str,
        c: RouteCtx<'_>,
        guard: &mut Cleanup,
    ) -> Result<HopStep, Response> {
        let rh = &c.route[c.index];
        let Some((tok_user, tok_host, _)) = login::split_hop(&rh.name) else {
            return Err(bad("invalid jump host"));
        };
        if rh.hostname.chars().any(crate::hosts::is_hidden) {
            return Err(bad("the resolved jump host name is not valid"));
        }
        let ann = login::Announced {
            verb: login::Verb::Ssh,
            port: None,
            user: tok_user,
            host: tok_host.clone(),
            rest: "-W".to_owned(),
            su_user: None,
            su_tail: Vec::new(),
            jump: Vec::new(),
            proxy: None,
            session: None,
        };
        let record = self
            .hosts_load()
            .await
            .ok()
            .and_then(|all| Self::find_dest(&all, &rh.hostname, rh.port).cloned());
        let dest = super::choose::Dest {
            names: login::dest_names(&rh.hostname, rh.port),
            announced: &ann,
            hostname: &rh.hostname,
            port: rh.port,
            user: ann.user.clone().or_else(|| rh.user.clone()),
            record,
            // a hop's password goes through askpass only: `sshpass` would put it into the
            // inner ssh's command line
            delivery: c.delivery.filter(|d| *d == PasswordDelivery::Askpass),
            local_ok: c.local_ok,
        };
        let choice = self.choose_login(conn, agent_id, &dest, command, c.wait).await?;
        let final_user = ann
            .user
            .clone()
            .or_else(|| choice.password.as_ref().and_then(|p| p.username.clone()))
            .or_else(|| rh.user.clone());
        if let Some(u) = final_user.as_deref()
            && !login::valid_user(u)
        {
            return Err(bad(
                "the user name of the login item of a jump host is not usable for ssh; fix the item or name the user in the jump host (`user@host`)",
            ));
        }
        let hid = Uuid::new_v4();
        let kh = c.dir.join(format!("kh-{}", &hid.simple().to_string()[..12]));
        guard.add(kh.clone());
        let behind = (c.index > 0 || c.proxy).then(|| crate::hosts::Behind {
            agent: agent_id,
            via: (c.index > 0).then(|| {
                c.route[..c.index].iter().map(|r| r.name.clone()).collect::<Vec<_>>().join(",")
            }),
        });
        let mut host = self
            .hosts_prepare(
                &tok_host,
                &rh.hostname,
                rh.port,
                final_user.clone(),
                kh,
                behind.as_ref(),
            )
            .await?;
        if host.discover {
            return Ok(HopStep::Discover);
        }
        // the facts probe is for the destination
        host.facts_wanted = false;
        if let Some(h) = choice.hint.clone() {
            host.line = Some(host.line.take().map_or(h.clone(), |l| format!("{l}; {h}")));
        }
        Ok(HopStep::Ready(Box::new(HopDec {
            id: hid,
            token: rh.name.clone(),
            hostname: rh.hostname.clone(),
            port: rh.port,
            user: final_user,
            manual: Manual {
                options: login_options(c.delivery.is_some(), c.local_ok, choice.local_agent),
                asked: false,
                replace: choice.manual,
            },
            key: choice.key,
            password: choice.password,
            local_agent: choice.local_agent,
            host,
        })))
    }

    /// The sockets of one execution: the one-shot ssh-agent of its vault key and the askpass
    /// socket of its password login. Every path is registered with `guard`.
    async fn exec_sockets(
        &self,
        dir: &std::path::Path,
        id: Uuid,
        key: bool,
        askpass: bool,
        guard: &mut Cleanup,
    ) -> Result<
        (Option<PathBuf>, Option<LocalListener>, Option<PathBuf>, Option<LocalListener>),
        Response,
    > {
        let short = &id.simple().to_string()[..12];
        let mut out = (None, None, None, None);
        if key {
            let path = dir.join(format!("x-{short}.sock"));
            match crate::transport::bind(&path).await {
                Ok(l) => {
                    guard.add(path.clone());
                    out.0 = Some(crate::os::endpoint_name(&path));
                    out.1 = Some(l);
                }
                Err(e) => return Err(internal(&e)),
            }
        }
        if askpass {
            let path = dir.join(format!("a-{short}.sock"));
            match crate::transport::bind(&path).await {
                Ok(l) => {
                    guard.add(path.clone());
                    out.2 = Some(crate::os::endpoint_name(&path));
                    out.3 = Some(l);
                }
                Err(e) => return Err(internal(&e)),
            }
        }
        Ok(out)
    }

    /// Registers the entries of the jump hosts (J1): each with its own sockets, login and
    /// `known_hosts` file, sharing the approved string of the execution `parent`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the execution the hops belong to and its cleanup guard"
    )]
    async fn install_hops(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        parent: Uuid,
        command: &str,
        dir: &std::path::Path,
        decs: Vec<HopDec>,
        guard: &mut Cleanup,
    ) -> Result<Vec<sesa_ipc::proto::SshExecHop>, Response> {
        let mut out = Vec::new();
        for (i, d) in decs.into_iter().enumerate() {
            let askpass = d.password.is_some();
            let (socket, listener, askpass_socket, askpass_listener) =
                match self.exec_sockets(dir, d.id, d.key.is_some(), askpass, guard).await {
                    Ok(x) => x,
                    Err(r) => {
                        self.ssh.exec().close(&parent);
                        return Err(r);
                    }
                };
            let entry = Entry {
                agent_id,
                command: command.to_owned(),
                hostname: Some(d.hostname.clone()),
                port: Some(d.port),
                user: d.user.clone(),
                key: d.key.clone(),
                client_pid: conn.caller.pid,
                approved_at: None,
                signs: 0,
                socket: socket.clone(),
                task: None,
                host: Some(d.host.clone()),
                probe: false,
                local_agent: d.local_agent,
                password: d.password.clone(),
                delivery: askpass.then_some(PasswordDelivery::Askpass),
                askpass_socket: askpass_socket.clone(),
                askpass_task: None,
                pw_served: 0,
                otp_served: 0,
                su: None,
                session: None,
                manual: d.manual.clone(),
                hop_of: Some((parent, i)),
                hop_name: Some(d.token.clone()),
                discover: None,
                route_note: None,
                forward: None,
            };
            if let Err(r) = self.exec_install(conn, d.id, entry, listener, askpass_listener, None) {
                self.ssh.exec().close(&parent);
                return Err(r);
            }
            out.push(sesa_ipc::proto::SshExecHop {
                id: d.id.to_string(),
                name: d.token.clone(),
                hostname: d.hostname.clone(),
                port: d.port,
                user: d.user.clone(),
                socket,
                fingerprint: d.key.as_ref().map(|k| k.fingerprint.clone()),
                key_name: d.key.as_ref().map(|k| k.name.clone()),
                public_key: d.key.as_ref().map(|k| k.public_key.clone()),
                known_hosts: Some(d.host.known_hosts.clone()),
                first_contact: d.host.first_contact,
                local_agent: d.local_agent,
                password_item: d.password.as_ref().map(|p| p.name.clone()),
                askpass_socket,
            });
        }
        Ok(out)
    }

    /// The host key of `at` is unknown and cannot be scanned from here: the client connects to
    /// it through the hops before it (all known) as far as the key exchange (J1). This
    /// registers that run as an execution of its own, approved as
    /// `ssh -J <hops before> <host> # sesa: learn the host key only ...`.
    #[expect(
        clippy::too_many_arguments,
        reason = "takes over the state of `ssh_exec` to register the discovery run"
    )]
    async fn open_discover(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        id: Uuid,
        dir: &std::path::Path,
        hop_decs: Vec<HopDec>,
        at: DiscoverAt,
        mut guard: Cleanup,
    ) -> Response {
        let decorated: Vec<String> = hop_decs.iter().map(HopDec::decorated).collect();
        let ann = login::Announced {
            verb: login::Verb::Ssh,
            port: at.shown_port.clone(),
            user: at.shown_user.clone(),
            host: at.label.clone(),
            rest: sesa_ipc::proto::hosts::DISCOVER_COMMAND.to_owned(),
            su_user: None,
            su_tail: Vec::new(),
            jump: Vec::new(),
            proxy: at.proxy.clone(),
            session: None,
        };
        let command = login::build_command_route(&ann, None, None, None, None, &decorated);
        let hops = match self
            .install_hops(conn, agent_id, id, &command, dir, hop_decs, &mut guard)
            .await
        {
            Ok(h) => h,
            Err(r) => return r,
        };
        let entry = Entry {
            agent_id,
            command: command.clone(),
            hostname: Some(at.hostname.clone()),
            port: Some(at.port),
            user: at.user.clone(),
            key: None,
            client_pid: conn.caller.pid,
            approved_at: None,
            signs: 0,
            socket: None,
            task: None,
            host: None,
            probe: false,
            local_agent: false,
            password: None,
            delivery: None,
            askpass_socket: None,
            askpass_task: None,
            pw_served: 0,
            otp_served: 0,
            su: None,
            session: None,
            hop_of: None,
            hop_name: None,
            discover: Some((at.hostname.clone(), at.port)),
            route_note: at.proxy.as_deref().map(proxy_note),
            forward: None,
            manual: Manual::default(),
        };
        if let Err(r) = self.exec_install(conn, id, entry, None, None, None) {
            self.ssh.exec().close(&id);
            return r;
        }
        guard.disarm();
        let mut r = empty_agent_response(id.to_string());
        if let Response::SshExecAgent { command: c, local_agent, hops: h, discover, .. } = &mut r {
            *c = Some(command);
            *local_agent = false;
            *h = hops;
            *discover = Some(sesa_ipc::proto::SshExecDiscover {
                name: at.token,
                hostname: at.hostname,
                port: at.port,
            });
        }
        r
    }

    /// The approver's choice of the login of one destination or hop, or a pick request
    /// (`PendingKind::PickItem`) that the agent repeats its call for.
    async fn choose_login(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        dest: &super::choose::Dest<'_>,
        command: &str,
        wait: bool,
    ) -> Result<super::choose::Choice, Response> {
        let mut rounds = 0;
        loop {
            match self.ssh_exec_choose(agent_id, dest).await {
                Err(r) => return Err(r),
                Ok(super::choose::Chosen::Done(c)) => return Ok(c),
                Ok(super::choose::Chosen::Pick(req)) => {
                    rounds += 1;
                    if rounds > 3 {
                        return Err(err(
                            ErrorCode::Conflict,
                            "the login choice did not settle; try again",
                        ));
                    }
                    let pd = PickDest {
                        label: &dest.announced.host,
                        hostname: dest.hostname,
                        port: dest.port,
                        su_user: None,
                    };
                    let id =
                        self.ssh_exec_submit_pick(agent_id, &conn.caller, &pd, command, req).await;
                    let Some(id) = id else {
                        return Err(err(
                            ErrorCode::Unavailable,
                            "cannot ask the approver (the agent is no longer registered)",
                        ));
                    };
                    if !wait {
                        return Err(Response::AccessPending { request_id: id });
                    }
                    let Some(rx) = self.broker.subscribe(id, Some(agent_id)) else {
                        return Err(err(ErrorCode::NotFound, "unknown request"));
                    };
                    match crate::broker::wait_outcome(rx).await {
                        crate::broker::Outcome::Approved { .. } => {}
                        crate::broker::Outcome::TimedOut => {
                            return Err(Response::AccessDenied {
                                reason: "the login choice timed out".into(),
                            });
                        }
                        crate::broker::Outcome::Denied => {
                            return Err(Response::AccessDenied {
                                reason: "the login choice was denied".into(),
                            });
                        }
                    }
                }
            }
        }
    }

    /// The second password of an execution: the su password of `ssh-su`
    /// ([`Self::choose_su_login`]) or, for an `ssh-session` whose profile has an enable step,
    /// the enable password of the device (ADR 0045), with the field that holds it. Asks the
    /// approver to pick the item when sesa cannot decide.
    #[expect(clippy::too_many_arguments, reason = "the call context of one execution")]
    async fn choose_second_login(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        ann: &login::Announced,
        enable: bool,
        login_user: Option<&str>,
        hostname: Option<&str>,
        port: u16,
        command: &str,
        wait: bool,
    ) -> Result<(Option<Arc<PwLogin>>, FieldSelector), Response> {
        if !enable {
            return self
                .choose_su_login(conn, agent_id, ann, login_user, hostname, port, command, wait)
                .await
                .map(|p| (p, FieldSelector::Password));
        }
        for _ in 0..3 {
            let req = match self.enable_login(agent_id, hostname, port).await? {
                super::choose::EnableChoice::Login(Some((p, f))) => return Ok((Some(p), f)),
                super::choose::EnableChoice::Login(None) => {
                    return Ok((None, FieldSelector::Password));
                }
                super::choose::EnableChoice::Pick(req) => req,
            };
            let pd = PickDest {
                label: &ann.host,
                hostname: hostname.unwrap_or_default(),
                port,
                su_user: None,
            };
            self.await_pick(conn, agent_id, &pd, command, req, wait, "enable password").await?;
        }
        Err(err(ErrorCode::Conflict, "the choice of the enable password did not settle; try again"))
    }

    /// The su password login of an `ssh-su` execution, asking the approver to pick the item
    /// when sesa cannot decide (`PendingKind::PickItem` with `login` set).
    #[expect(clippy::too_many_arguments, reason = "the call context of one execution")]
    async fn choose_su_login(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        ann: &login::Announced,
        login_user: Option<&str>,
        hostname: Option<&str>,
        port: u16,
        command: &str,
        wait: bool,
    ) -> Result<Option<Arc<PwLogin>>, Response> {
        for _ in 0..3 {
            let req = match self.su_login(agent_id, ann, hostname, port, login_user).await? {
                super::choose::SuChoice::Login(p) => return Ok(p),
                super::choose::SuChoice::Pick(req) => req,
            };
            let pd = PickDest {
                label: &ann.host,
                hostname: hostname.unwrap_or_default(),
                port,
                su_user: ann.su_user.as_deref(),
            };
            if let Err(r) =
                self.await_pick(conn, agent_id, &pd, command, req, wait, "su password").await
            {
                return Err(self.abandon_su(agent_id, hostname, port, r));
            }
        }
        let r = err(ErrorCode::Conflict, "the choice of the su password did not settle; try again");
        Err(self.abandon_su(agent_id, hostname, port, r))
    }

    /// The answer `r` ends an su choice without a result: the picks made for it so far are
    /// forgotten. `AccessPending` keeps them, the caller repeats its call for the next step.
    fn abandon_su(
        &self,
        agent_id: AgentId,
        hostname: Option<&str>,
        port: u16,
        r: Response,
    ) -> Response {
        if !matches!(r, Response::AccessPending { .. })
            && let Some(h) = hostname
        {
            self.ssh.drop_su_picks(agent_id, h, port);
        }
        r
    }

    /// The su steps after the first of a chain: the login item of every step that needs one,
    /// asking the approver like for the first step. Returns the announcement with the items
    /// for the approval string, fills `out` and forgets the su picks of this destination.
    #[expect(clippy::too_many_arguments, reason = "the call context of one execution")]
    async fn choose_su_tail(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        ann: &login::Announced,
        hostname: Option<&str>,
        port: u16,
        command: &str,
        wait: bool,
        out: &mut Vec<SuTail>,
    ) -> Result<login::Announced, Response> {
        let mut ann = ann.clone();
        out.clear();
        let mut before = ann.su_user.clone().unwrap_or_default();
        let host = ann.host.clone();
        'steps: for (step, (user, item)) in (1_u8..).zip(ann.su_tail.iter_mut()) {
            for _ in 0..3 {
                let choice =
                    self.su_tail_login(agent_id, step, user, &before, hostname, port).await;
                let req = match choice {
                    super::choose::SuChoice::Login(password) => {
                        *item = password.as_ref().map(|p| p.item_id);
                        out.push(SuTail { user: user.clone(), password, served: false });
                        before.clone_from(user);
                        continue 'steps;
                    }
                    super::choose::SuChoice::Pick(req) => req,
                };
                let pd = PickDest {
                    label: &host,
                    hostname: hostname.unwrap_or_default(),
                    port,
                    su_user: Some(user),
                };
                if let Err(r) =
                    self.await_pick(conn, agent_id, &pd, command, req, wait, "su password").await
                {
                    return Err(self.abandon_su(agent_id, hostname, port, r));
                }
            }
            let r =
                err(ErrorCode::Conflict, "the choice of the su password did not settle; try again");
            return Err(self.abandon_su(agent_id, hostname, port, r));
        }
        if ann.su_user.is_some()
            && let Some(h) = hostname
        {
            self.ssh.drop_su_picks(agent_id, h, port);
        }
        Ok(ann)
    }

    /// Asks the approver for a login pick and waits for the answer. A caller that does not
    /// wait gets `AccessPending`.
    #[expect(clippy::too_many_arguments, reason = "the call context of one execution")]
    async fn await_pick(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        pd: &PickDest<'_>,
        command: &str,
        req: super::choose::PickRequest,
        wait: bool,
        what: &str,
    ) -> Result<(), Response> {
        let Some(id) = self.ssh_exec_submit_pick(agent_id, &conn.caller, pd, command, req).await
        else {
            return Err(err(
                ErrorCode::Unavailable,
                "cannot ask the approver (the agent is no longer registered)",
            ));
        };
        if !wait {
            return Err(Response::AccessPending { request_id: id });
        }
        let Some(rx) = self.broker.subscribe(id, Some(agent_id)) else {
            return Err(err(ErrorCode::NotFound, "unknown request"));
        };
        match crate::broker::wait_outcome(rx).await {
            crate::broker::Outcome::Approved { .. } => Ok(()),
            crate::broker::Outcome::TimedOut => Err(Response::AccessDenied {
                reason: format!("the choice of the {what} timed out"),
            }),
            crate::broker::Outcome::Denied => Err(Response::AccessDenied {
                reason: format!("the choice of the {what} was denied"),
            }),
        }
    }

    /// `SshExecLearn`: the host keys an approved discovery run saw (J1).
    pub(crate) fn ssh_exec_learn(&self, agent_id: AgentId, id: &str, keys: &[String]) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        let target = {
            let st = self.ssh.exec();
            match st.entries.get(&id) {
                Some(e) if e.agent_id == agent_id && e.approved_at.is_some() => e.discover.clone(),
                _ => None,
            }
        };
        let Some((hostname, port)) = target else {
            return err(ErrorCode::Forbidden, "no approved host key discovery with this id");
        };
        let parsed = crate::hosts::scan::parse_keyscan(
            &keys.iter().take(16).cloned().collect::<Vec<_>>().join("\n"),
        );
        if parsed.is_empty() {
            return bad("no usable host key in the reported lines");
        }
        match self.hosts.learn(agent_id, &hostname, port, parsed) {
            Ok(()) => Response::Ok,
            Err(why) => err(ErrorCode::Conflict, why),
        }
    }

    /// Asks the approver to choose the key or the password login (`PendingKind::PickItem`
    /// with `login` set); `None` when the agent is gone.
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "same shape as the other handlers"
    )]
    async fn ssh_exec_submit_pick(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &sesa_core::model::CallerContext,
        d: &PickDest<'_>,
        command: &str,
        req: super::choose::PickRequest,
    ) -> Option<RequestId> {
        let agent = self.store.agent(agent_id).ok().flatten()?;
        let (target, selector, what) = match req.kind {
            LoginKind::Key => ("SSH_KEY", FieldSelector::SshPrivateKey, "SSH key"),
            LoginKind::Password => ("SSH_PASSWORD", FieldSelector::Password, "password login"),
            LoginKind::SuPassword | LoginKind::SuStep(_) => {
                ("SU_PASSWORD", FieldSelector::Password, "su password")
            }
            LoginKind::EnablePassword => {
                ("ENABLE_PASSWORD", FieldSelector::Password, "enable password")
            }
        };
        let tool = match req.kind {
            LoginKind::SuPassword | LoginKind::SuStep(_) => "ssh_su_exec",
            LoginKind::EnablePassword => "ssh_session",
            _ => "ssh_exec",
        };
        let clean =
            |t: &str| -> String { t.chars().filter(|c| !c.is_control()).take(200).collect() };
        let ctx = crate::broker::PickCtx {
            id: RequestId::new(),
            agent_id,
            targets: vec![sesa_core::mapping::TargetSpec {
                target: sesa_core::mapping::EnvName::new(target).ok()?,
                selector: Some(selector),
            }],
            hint: Some(clean(d.label)),
            uri: Some(format!("ssh://{}:{}", clean(d.hostname), d.port)),
            candidates: req.candidates,
            reason: format!(
                "{tool} needs to know the {what} for {} ({}:{})",
                clean(d.label),
                clean(d.hostname),
                d.port
            ),
            mode: sesa_core::model::AccessMode::Exec,
            caller: caller.clone(),
            command: Some(clean(command)),
            dry_run: false,
            created_at: self.clock.now(),
            renders: Vec::new(),
            helper: None,
            not_found: None,
            stale_id: false,
            login: Some(crate::broker::LoginPick {
                hostname: d.hostname.to_owned(),
                port: d.port,
                kind: req.kind,
                manual: req.manual,
                su_user: d.su_user.map(str::to_owned),
            }),
            context: Some(format!(
                "{}. {}",
                clean(&req.why),
                if matches!(
                    req.kind,
                    LoginKind::SuPassword | LoginKind::SuStep(_) | LoginKind::EnablePassword
                ) {
                    if req.kind == LoginKind::EnablePassword {
                        "This only chooses the item; the command is approved next."
                    } else {
                        "This only chooses the item; the command is approved next. The choice is remembered for this host once su accepts its password."
                    }
                } else {
                    "This only chooses the login; the command is approved next. The choice is remembered for this host once it works."
                }
            )),
            passkey: None,
        };
        Some(self.submit_pick(ctx, &agent.display_name))
    }

    /// Registers an execution, starts its socket and ties it to the announcing connection.
    fn exec_install(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        id: Uuid,
        entry: Entry,
        listener: Option<LocalListener>,
        askpass: Option<LocalListener>,
        forward: Option<LocalListener>,
    ) -> Result<(), Response> {
        {
            let mut st = self.ssh.exec();
            if entry.hop_of.is_none()
                && st
                    .entries
                    .values()
                    .filter(|e| e.agent_id == entry.agent_id && e.hop_of.is_none())
                    .count()
                    >= MAX_OPEN_PER_AGENT
            {
                return Err(err(
                    ErrorCode::RateLimited,
                    "too many ssh_exec executions are open at the same time",
                ));
            }
            st.entries.insert(id, entry);
        }
        if let Some(l) = listener {
            let task = tokio::spawn(serve(self.clone(), l, id));
            if let Some(e) = self.ssh.exec().entries.get_mut(&id) {
                e.task = Some(task);
            }
        }
        if let Some(l) = askpass {
            let task = tokio::spawn(askpass_serve(self.clone(), l, id));
            if let Some(e) = self.ssh.exec().entries.get_mut(&id) {
                e.askpass_task = Some(task);
            }
        }
        if let Some(l) = forward {
            let task = tokio::spawn(forward_serve(self.clone(), l, id));
            if let Some(fw) = self.ssh.exec().entries.get_mut(&id).and_then(|e| e.forward.as_mut())
            {
                fw.task = Some(task);
            }
        }
        // The execution ends with the connection that announced it, or after its lifetime.
        let me = self.clone();
        let out = conn.out.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = out.closed() => {}
                () = tokio::time::sleep(LIFETIME) => {}
            }
            me.ssh_exec_close_audited(&id);
        });
        Ok(())
    }

    /// `HostProbeOpen`: a pre-approved one-shot agent for the facts probe of an approver
    /// (`sesa hosts probe`): the remembered vault key, or the caller's own ssh-agent.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub(crate) async fn host_probe_open(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        host: &str,
    ) -> Response {
        if conn.caller.remote || conn.caller.relay.is_some() {
            return err(ErrorCode::Unsupported, "ssh_exec through a relay is not supported yet");
        }
        let rec = match self.hosts_resolve(host).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        let vault = if rec.key.local_agent || rec.key.item_ref.is_none() {
            None
        } else {
            match self.ssh_exec_find_key(rec.key.item_ref.as_deref().unwrap_or_default()).await {
                Ok(v) => Some(Arc::new(v)),
                Err(r) => return r,
            }
        };
        let id = Uuid::new_v4();
        let dir = self
            .daemon_socket
            .parent()
            .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf);
        let kh = dir.join(format!("kh-{}", &id.simple().to_string()[..12]));
        let mut ctx = match self
            .hosts_prepare(&rec.name, &rec.hostname, rec.port, rec.user.clone(), kh, None)
            .await
        {
            Ok(c) => c,
            Err(r) => return r,
        };
        ctx.facts_wanted = true;
        let mut socket = None;
        let mut listener = None;
        if vault.is_some() {
            let path = dir.join(format!("x-{}.sock", &id.simple().to_string()[..12]));
            match crate::transport::bind(&path).await {
                Ok(l) => {
                    socket = Some(crate::os::endpoint_name(&path));
                    listener = Some(l);
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&ctx.known_hosts);
                    return internal(&e);
                }
            }
        }
        let entry = Entry {
            agent_id: AgentId::from_uuid(Uuid::nil()),
            command: format!("ssh {} {}", rec.name, sesa_ipc::proto::hosts::FACTS_COMMAND),
            hostname: Some(rec.hostname.clone()),
            port: Some(rec.port),
            user: rec.user.clone(),
            key: vault.clone(),
            client_pid: conn.caller.pid,
            approved_at: Some(Instant::now()),
            signs: 0,
            socket: socket.clone(),
            task: None,
            host: Some(ctx.clone()),
            probe: true,
            local_agent: vault.is_none(),
            password: None,
            delivery: None,
            askpass_socket: None,
            askpass_task: None,
            pw_served: 0,
            otp_served: 0,
            su: None,
            session: None,
            hop_of: None,
            hop_name: None,
            discover: None,
            route_note: None,
            forward: None,
            manual: Manual::default(),
        };
        if let Err(r) = self.exec_install(conn, id, entry, listener, None, None) {
            if let Some(s) = &socket {
                let _ = std::fs::remove_file(s);
            }
            let _ = std::fs::remove_file(&ctx.known_hosts);
            return r;
        }
        Response::SshExecAgent {
            id: id.to_string(),
            socket,
            fingerprint: vault.as_ref().map(|k| k.fingerprint.clone()),
            key_name: vault.as_ref().map(|k| k.name.clone()),
            public_key: vault.as_ref().map(|k| k.public_key.clone()),
            command: None,
            known_hosts: Some(ctx.known_hosts),
            first_contact: false,
            facts_wanted: true,
            probe: Some(sesa_ipc::proto::ProbeTarget {
                name: rec.name,
                hostname: rec.hostname,
                port: rec.port,
                user: rec.user,
            }),
            local_agent: rec.key.local_agent || vault.is_none(),
            user: None,
            password_item: None,
            askpass_socket: None,
            su_user: None,
            su_password_item: None,
            su_tail: Vec::new(),
            hops: Vec::new(),
            discover: None,
            route_hint: Vec::new(),
            forward_socket: None,
            shell: None,
        }
    }

    /// Ends a probe.
    pub(crate) fn host_probe_close(&self, id: &str) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        let mut st = self.ssh.exec();
        if st.entries.get(&id).is_some_and(|e| e.probe) {
            st.close(&id);
        }
        Response::Ok
    }

    /// Facts reported by the client after the first successful connection (`host_facts`,
    /// agents; `host_probe_facts`, approvers).
    pub(crate) async fn ssh_exec_facts(
        &self,
        agent_id: Option<AgentId>,
        id: &str,
        output: Option<String>,
        error: Option<String>,
    ) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        let target = {
            let mut st = self.ssh.exec();
            let Some(e) = st.entries.get_mut(&id) else {
                return err(ErrorCode::NotFound, "unknown execution");
            };
            // agents report for their own, approved executions; approvers for probes
            let owner_ok = match agent_id {
                Some(a) => e.agent_id == a && !e.probe && e.approved_at.is_some(),
                None => e.probe,
            };
            let Some(h) = e.host.as_mut().filter(|h| owner_ok && h.facts_wanted) else {
                return err(ErrorCode::Forbidden, "no facts are expected for this execution");
            };
            h.facts_wanted = false;
            (h.hostname.clone(), h.port)
        };
        self.hosts_set_facts(&target.0, target.1, output.as_deref(), error.as_deref()).await
    }

    /// Writes the inventory entry of an approved first contact (after the approval was
    /// observed, before the client runs ssh).
    pub(crate) async fn ssh_exec_created(&self, c: Option<Creation>) {
        if let Some(c) = c {
            for ctx in c.items {
                self.hosts_add_approved(&ctx, c.agent).await;
            }
        }
    }

    /// Resolves an explicit key reference among the SSH-key identities.
    async fn ssh_exec_find_key(&self, reference: &str) -> Result<VaultKey, Response> {
        let want: ItemRefInput =
            reference.parse().map_err(|_| bad("not a valid item reference"))?;
        let (ids, locked) = self.ssh_identities(None, true).await;
        let mut found: Vec<_> = ids
            .into_iter()
            .map(|(i, _)| i)
            .filter(|i| {
                want.account.as_ref().is_none_or(|a| *a == i.account)
                    && match &want.item {
                        ItemKey::Id(u) => *u == i.summary.id,
                        ItemKey::Name(n) => *n == i.summary.name,
                    }
            })
            .collect();
        match found.len() {
            0 => {
                for a in &locked {
                    self.ssh_unlock_notice(a, "ssh_exec asked for a vault key");
                }
                Err(err(
                    ErrorCode::NotFound,
                    if locked.is_empty() {
                        "no SSH key item matches the reference"
                    } else {
                        "no SSH key item matches (an account is locked: unlock it and retry)"
                    },
                ))
            }
            1 => {
                let i = found.remove(0);
                Ok(VaultKey {
                    backend: i.backend,
                    account: i.account,
                    item_ref: i.resolved.to_string(),
                    item_id: i.summary.id,
                    name: i.summary.name,
                    fingerprint: i.info.fingerprint,
                    blob: i.info.blob,
                    public_key: i.info.openssh,
                })
            }
            _ => Err(err(ErrorCode::Ambiguous, "several SSH key items match; use the item id")),
        }
    }

    /// Ends an execution of the agent.
    pub(crate) fn ssh_exec_close(&self, agent_id: AgentId, id: &str) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        let own = self.ssh.exec().entries.get(&id).is_some_and(|e| e.agent_id == agent_id);
        if own {
            self.ssh_exec_close_audited(&id);
        }
        Response::Ok
    }

    /// Closes an execution and records the end of its forward socket (F1) in the audit trail.
    fn ssh_exec_close_audited(&self, id: &Uuid) {
        let closed = self.ssh.exec().close(id);
        if let Some(c) = closed {
            let mut ev = self.ev(AuditKind::SshExec);
            ev.agent_id = Some(c.agent);
            ev.detail = Some(format!(
                "event=forward_close hostname={} signatures={}",
                c.hostname.as_deref().unwrap_or("-"),
                c.signs
            ));
            self.audit.record(ev);
        }
    }

    /// Audit record of the end of an `ssh_exec` run.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of the client's report, all for one audit record"
    )]
    #[expect(clippy::too_many_lines, reason = "one audit record built field by field")]
    #[expect(clippy::many_single_char_names, reason = "short names for the parts of one tuple")]
    pub(crate) async fn ssh_exec_done(
        &self,
        agent_id: AgentId,
        caller: &sesa_core::model::CallerContext,
        id: Option<&str>,
        command: &str,
        hostname: Option<&str>,
        port: Option<u16>,
        user: Option<&str>,
        key: &str,
        exit_code: i32,
        duration_ms: u64,
        bytes: Option<u64>,
        note: Option<&str>,
        su_steps: &[SuStepResult],
    ) -> Response {
        let one_line = |s: &str| -> String {
            s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
        };
        // The daemon's own record of the approved execution is the truth; what the client
        // reports is audited as "reported" (S11).
        let verified = id.and_then(|i| i.parse::<Uuid>().ok()).and_then(|id| {
            let mut st = self.ssh.exec();
            // The su step results change the inventory: only the first report of the sesa
            // client that may take the su password counts, not one of any token holder.
            let su_trusted = st
                .entries
                .get_mut(&id)
                .filter(|e| e.agent_id == agent_id && !e.probe && e.approved_at.is_some())
                .is_some_and(|e| {
                    let client = self.su_client_gate(caller, e.client_pid).is_ok();
                    e.su.as_mut()
                        .is_some_and(|s| client && !std::mem::replace(&mut s.reported, true))
                });
            st.entries
                .get(&id)
                .filter(|e| e.agent_id == agent_id && !e.probe && e.approved_at.is_some())
                .map(|e| {
                    let key = if let Some(k) = &e.key {
                        k.fingerprint.clone()
                    } else if e.local_agent {
                        "local-agent".to_owned()
                    } else if e.password.is_some() {
                        "password".to_owned()
                    } else {
                        "-".to_owned()
                    };
                    (
                        e.command.clone(),
                        e.hostname.clone(),
                        e.port,
                        e.user.clone(),
                        key,
                        e.host.clone().map(|h| (h, e.login_update())),
                        e.su.as_ref().filter(|s| !s.enable).map(SuInfo::audit),
                        // a password without an askpass socket goes through sshpass
                        e.password.is_some() && e.askpass_task.is_none(),
                        e.session.as_ref().map(|s| {
                            format!(
                                " {} enable_password={}",
                                s.audit,
                                if e.su.as_ref().is_some_and(|x| x.served) {
                                    "served"
                                } else {
                                    "none"
                                }
                            )
                        }),
                        e.host.clone().zip(
                            e.su.as_ref()
                                .filter(|s| su_trusted && !s.enable)
                                .map(|s| s.links(su_steps)),
                        ),
                    )
                })
        });
        let (v_command, v_host, v_port, v_user, v_key) = match &verified {
            Some((c, h, p, u, k, ..)) => (c.as_str(), h.as_deref(), *p, u.as_deref(), k.as_str()),
            None => (command, hostname, port, user, key),
        };
        let copy =
            matches!(login::Verb::of(v_command), Some(login::Verb::ScpUp | login::Verb::ScpDown));
        let su_run = matches!(login::Verb::of(v_command), Some(login::Verb::SshSu));
        let session_run = matches!(login::Verb::of(v_command), Some(login::Verb::SshSession));
        let mut ev = self.ev(if copy {
            AuditKind::SshCopy
        } else if session_run {
            AuditKind::SshSession
        } else if su_run {
            AuditKind::SshSuExec
        } else {
            AuditKind::SshExec
        });
        ev.agent_id = Some(agent_id);
        ev.caller = Some(caller.summary());
        let bytes = bytes.map_or(String::new(), |b| format!(" bytes={b}"));
        let su_detail = match verified.as_ref().and_then(|v| v.6.as_ref()) {
            Some((u, served)) => format!(
                " su_user={} su_password={}",
                one_line(u),
                if *served { "served" } else { "none" }
            ),
            None => verified.as_ref().and_then(|v| v.8.clone()).unwrap_or_default(),
        };
        // what the client says about the su secrets directory (S1b): reported, bounded text
        let note = note.map_or(String::new(), |n| {
            format!(" note={}", one_line(&n.chars().take(200).collect::<String>()))
        });
        let reported = if verified.is_some()
            && (command != v_command || hostname != v_host || port != v_port || key != v_key)
        {
            format!(
                " reported_command={} reported_hostname={} reported_key={}",
                one_line(command),
                hostname.map_or("-".to_owned(), one_line),
                one_line(key)
            )
        } else {
            String::new()
        };
        // su items: remembered only after a working login, forgotten whenever su rejected them
        let su_links = match verified.as_ref().and_then(|v| v.9.clone()) {
            Some((h, (accepted, rejected))) => {
                let sshpass = verified.as_ref().is_some_and(|v| v.7);
                let accepted =
                    if login_succeeded(exit_code, copy, sshpass) { accepted } else { Vec::new() };
                self.hosts_su_links(&h, accepted, &rejected).await
            }
            None => String::new(),
        };
        ev.detail = Some(format!(
            "event=done verified={} command={} hostname={} port={} user={} key={} exit={exit_code}{bytes}{su_detail}{su_links}{note} duration_ms={duration_ms}{reported}",
            verified.is_some(),
            one_line(v_command),
            v_host.map_or("-".to_owned(), one_line),
            v_port.map_or("-".to_owned(), |p| p.to_string()),
            v_user.map_or("-".to_owned(), one_line),
            one_line(v_key),
        ));
        self.audit.record(ev);
        // A verified run whose login succeeded refreshes the inventory entry: last seen and
        // the login that worked. A failed login is never remembered.
        if let Some((_, _, _, _, _, Some((h, upd)), _, sshpass, _, _)) = verified
            && login_succeeded(exit_code, copy, sshpass)
        {
            self.hosts_touch(&h, agent_id, upd).await;
            // the jump hosts of the route were reached too (J1)
            let hops: Vec<(crate::hosts::HostCtx, LoginUpdate)> =
                id.and_then(|i| i.parse::<Uuid>().ok()).map_or_default(|pid| {
                    let st = self.ssh.exec();
                    st.entries
                        .values()
                        .filter(|e| {
                            e.agent_id == agent_id
                                && e.approved_at.is_some()
                                && e.hop_of.is_some_and(|(p, _)| p == pid)
                        })
                        .filter_map(|e| e.host.clone().map(|h| (h, e.login_update())))
                        .collect()
                });
            for (h, upd) in hops {
                self.hosts_touch(&h, agent_id, upd).await;
            }
        }
        Response::Ok
    }

    /// Audit event of a signature attempt.
    fn ssh_exec_audit(&self, id: &Uuid, outcome: &str, host_key_fp: Option<&str>) {
        let st = self.ssh.exec();
        let Some(e) = st.entries.get(id) else {
            return;
        };
        let mut ev = self.ev(AuditKind::SshExec);
        ev.agent_id = Some(e.agent_id);
        ev.item = e.key.as_ref().map(|k| k.name.clone());
        ev.detail = Some(format!(
            "event=sign outcome={outcome} key={} hostname={} port={} user={} hostkey={} command={}",
            e.key.as_ref().map_or("-", |k| k.fingerprint.as_str()),
            e.hostname.as_deref().unwrap_or("-"),
            e.port.map_or("-".to_owned(), |p| p.to_string()),
            e.user.as_deref().unwrap_or("-"),
            host_key_fp.unwrap_or("-"),
            e.command.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>(),
        ));
        drop(st);
        self.audit.record(ev);
    }
}

/// Whether the exit code of the client's ssh proves that the login worked. `ssh` itself reports
/// every failure to connect or authenticate as 255; every other code below 128 came from the
/// remote command, so the login succeeded. 128 and above (a killed or timed out run) may have
/// ended before the authentication. `scp` does not keep these apart: only 0 counts. `sshpass`
/// reports a rejected password as 5 and an unknown or changed host key as 6 and 7.
fn login_succeeded(exit_code: i32, copy: bool, sshpass: bool) -> bool {
    if copy {
        return exit_code == 0;
    }
    (0..128).contains(&exit_code) && !(sshpass && (5..=7).contains(&exit_code))
}

/// Accepts connections on the one-shot agent socket of execution `id`.
async fn serve(inner: Arc<Inner>, listener: LocalListener, id: Uuid) {
    loop {
        match listener.accept().await {
            Ok(stream) => match stream.peer_cred() {
                Ok(peer) => {
                    tokio::spawn(connection(inner.clone(), stream, peer, id));
                }
                Err(e) => sesa_ipc::peer::log_failure("ssh_exec agent: ", &e),
            },
            Err(e) => {
                tracing::warn!("ssh_exec agent: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// A verified `session-bind` of this connection.
struct Bind {
    /// SSH session id.
    session_id: Vec<u8>,
    /// Host key blob.
    host_key: Vec<u8>,
    /// Its fingerprint.
    host_key_fp: String,
}

/// Serves the forward socket of the execution `id` (F1).
async fn forward_serve(inner: Arc<Inner>, listener: LocalListener, id: Uuid) {
    loop {
        match listener.accept().await {
            Ok(stream) => match stream.peer_cred() {
                Ok(peer) => {
                    tokio::spawn(forward_connection(inner.clone(), stream, peer, id));
                }
                Err(e) => sesa_ipc::peer::log_failure("forward socket: ", &e),
            },
            Err(e) => {
                tracing::warn!("forward socket: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Directories a forwarding `ssh` (or the `sshpass` in front of it) must run from. Windows: the
/// OpenSSH that ships with Windows only (there is no `sshpass`).
#[cfg(unix)]
fn forward_dirs() -> Vec<String> {
    ["/usr/bin", "/bin", "/usr/local/bin"].map(str::to_owned).to_vec()
}

/// The directory of the system OpenSSH client.
#[cfg(windows)]
fn forward_dirs() -> Vec<String> {
    sesa_platform::windows::system_directory()
        .ok()
        .map(|d| d.join("OpenSSH").to_string_lossy().into_owned())
        .into_iter()
        .collect()
}

/// `exe` is a program called `name` in a root-owned, not group/other-writable directory of
/// `dirs` and is itself root-owned and not group/other-writable (the rule of the client's
/// `trusted_program`).
#[cfg(unix)]
fn trusted_exe(exe: &std::path::Path, name: &str, dirs: &[String]) -> bool {
    use std::os::unix::fs::MetadataExt;
    let safe = |m: &std::fs::Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
    if exe.file_name().and_then(|n| n.to_str()) != Some(name) {
        return false;
    }
    let Some(dir) = exe.parent() else {
        return false;
    };
    dirs.iter().any(|d| std::path::Path::new(d) == dir)
        && std::fs::metadata(dir).is_ok_and(|m| safe(&m))
        && std::fs::metadata(exe).is_ok_and(|m| m.is_file() && safe(&m))
}

/// `exe` is `<name>.exe` in one of `dirs`, and it and the directory belong to Windows
/// (ADR 0040 point 8: owned by SYSTEM or `TrustedInstaller`, not writable by users).
#[cfg(windows)]
fn trusted_exe(exe: &std::path::Path, name: &str, dirs: &[String]) -> bool {
    use sesa_platform::fs::path_eq;
    use sesa_platform::windows::check_system_owned;
    let Some(dir) = exe.parent() else {
        return false;
    };
    path_eq(exe, &dir.join(format!("{name}.exe")))
        && dirs.iter().any(|d| path_eq(std::path::Path::new(d), dir))
        && check_system_owned(dir).is_ok()
        && check_system_owned(exe).is_ok()
}

/// Who may connect to the forward socket: the destination's `ssh`, a DIRECT child of the
/// announcing client (or of the `sshpass` the client runs for an `ssh-su` login) whose
/// executable is a trusted `ssh`. A descendant further down (a shell or script the agent's
/// command started) is refused. `chain[0]` is the peer.
fn forward_peer_ok(
    chain: &[sesa_ipc::peer::ProcessInfo],
    client_pid: u32,
    dirs: &[String],
) -> bool {
    let ssh_ok = |p: &sesa_ipc::peer::ProcessInfo| {
        p.exe.as_deref().is_some_and(|e| trusted_exe(e, "ssh", dirs))
    };
    let Some(peer) = chain.first() else {
        return false;
    };
    // debug builds only: the tests connect from the announcing process itself
    #[cfg(debug_assertions)]
    if peer.pid == client_pid {
        return true;
    }
    if !ssh_ok(peer) {
        return false;
    }
    if peer.ppid == client_pid {
        return true;
    }
    chain.get(1).is_some_and(|w| {
        w.pid == peer.ppid
            && w.ppid == client_pid
            && w.exe.as_deref().is_some_and(|e| trusted_exe(e, "sshpass", dirs))
    })
}

/// One connection to the forward socket. ssh opens it for every forwarded channel, so the peer
/// is the destination's ssh process: only a trusted `ssh` that is a direct child of the
/// announcing client may connect ([`forward_peer_ok`]). What the remote host asks is served by
/// the agent protocol of [`super`], with the identity of the execution's agent.
async fn forward_connection(inner: Arc<Inner>, mut stream: LocalStream, peer: PeerCred, id: Uuid) {
    if !crate::hardening::peer_allowed(&peer, inner.own_uid) {
        inner.reject_other_uid(&peer, "forward socket");
        return;
    }
    let (caller, chain) = crate::transport::caller_with_chain(&inner, &peer).await;
    let ctx = {
        let st = inner.ssh.exec();
        st.entries.get(&id).and_then(|e| {
            let fw = e.forward.as_ref()?;
            Some((
                e.client_pid,
                super::FwdCtx {
                    exec: id,
                    agent: e.agent_id,
                    via: e.hostname.clone().unwrap_or_default(),
                    via_verified: fw.dest_verified,
                    route: fw.route.clone(),
                },
            ))
        })
    };
    let Some((client_pid, fwd)) = ctx else {
        return;
    };
    if !forward_peer_ok(&chain, client_pid, &forward_dirs()) {
        tracing::warn!(
            "forward socket: connection refused (not a trusted ssh started by the announcing client)"
        );
        return;
    }
    super::run_connection(&inner, &mut stream, caller, chain, Some(fwd)).await;
}

/// Serves one connection to the one-shot agent, only for the process tree of the announcing client.
async fn connection(inner: Arc<Inner>, mut stream: LocalStream, peer: PeerCred, id: Uuid) {
    if !crate::hardening::peer_allowed(&peer, inner.own_uid) {
        inner.reject_other_uid(&peer, "ssh_exec agent");
        return;
    }
    let (_, chain) = crate::transport::caller_with_chain(&inner, &peer).await;
    let client_pid = inner.ssh.exec().entries.get(&id).map(|e| e.client_pid);
    // Only the process tree of the sesa client that announced the execution may use the socket.
    if client_pid.is_none_or(|p| !chain.iter().any(|c| c.pid == p)) {
        tracing::warn!("ssh_exec agent: connection from outside the client's process tree");
        return;
    }
    let mut binds: Vec<Bind> = Vec::new();
    loop {
        #[expect(clippy::manual_let_else, reason = "the match stays readable with its end arms")]
        let frame = match wire::read_frame(&mut stream).await {
            Ok(Some(f)) => f,
            _ => return,
        };
        inner.touch_activity();
        let reply = handle(&inner, id, &chain, &mut binds, &frame).await;
        if wire::write_frame(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

/// Answers one agent message.
async fn handle(
    inner: &Arc<Inner>,
    id: Uuid,
    _chain: &[ProcessInfo],
    binds: &mut Vec<Bind>,
    frame: &[u8],
) -> Vec<u8> {
    let failure = vec![wire::FAILURE];
    let Ok(msg) = wire::parse(frame) else {
        return failure;
    };
    let key = inner.ssh.exec().entries.get(&id).and_then(|e| e.key.clone());
    let Some(key) = key else {
        return failure;
    };
    match msg {
        wire::Message::RequestIdentities => {
            let comment: String = key.name.chars().filter(|c| !c.is_control()).collect();
            wire::identities_answer(&[(key.blob.clone(), comment)])
        }
        wire::Message::SignRequest { key_blob, data, flags } => {
            if key_blob != key.blob {
                inner.ssh_exec_audit(&id, "unknown_key", None);
                return failure;
            }
            match sign(inner, id, &key, binds, &data, flags).await {
                Ok(sig) => wire::sign_response(&sig),
                Err(why) => {
                    tracing::debug!("ssh_exec agent: sign refused: {why}");
                    failure
                }
            }
        }
        wire::Message::Extension { name, body } => match name.as_str() {
            wire::SESSION_BIND => {
                if let Ok(sb) = wire::parse_session_bind(&body)
                    && !sb.is_forwarding
                    && let Some(fp) = keys::verify_bind(&sb.host_key, &sb.session_id, &sb.signature)
                {
                    binds.push(Bind {
                        session_id: sb.session_id,
                        host_key: sb.host_key,
                        host_key_fp: fp,
                    });
                    binds.truncate(16);
                }
                vec![wire::SUCCESS]
            }
            wire::QUERY => wire::query_answer(),
            _ => failure,
        },
        wire::Message::Other(_) => failure,
    }
}

/// Signs for the approved execution.
async fn sign(
    inner: &Arc<Inner>,
    id: Uuid,
    key: &VaultKey,
    binds: &[Bind],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, &'static str> {
    // Armed by the approval, within its window, and bounded.
    let (hostname, inventory_keys) = {
        let mut st = inner.ssh.exec();
        let Some(e) = st.entries.get_mut(&id) else {
            return Err("closed");
        };
        let armed = e
            .approved_at
            .is_some_and(|t| Instant::now().saturating_duration_since(t) < SIGN_WINDOW);
        if !armed {
            drop(st);
            inner.ssh_exec_audit(&id, "not_approved", None);
            return Err("the command is not approved");
        }
        if e.signs >= MAX_SIGNS {
            drop(st);
            inner.ssh_exec_audit(&id, "too_many_signatures", None);
            return Err("too many signatures");
        }
        e.signs += 1;
        (
            e.hostname.clone(),
            e.host
                .as_ref()
                .map(|h| h.keys.iter().map(crate::hosts::model::HostKey::blob).collect::<Vec<_>>()),
        )
    };
    // Session-bind host-key check (ADR 0012): the destination's host key must be known for the
    // resolved name; without a bind (old ssh) StrictHostKeyChecking does the job.
    let mut host_key_fp = None;
    if let wire::DataKind::UserAuth { session_id, .. } = wire::classify(data)
        && let Some(b) = binds.iter().find(|b| b.session_id == session_id)
    {
        host_key_fp = Some(b.host_key_fp.clone());
        // X2: the destination's host key must be one the inventory holds for it (or the keys of
        // the approved first contact). Executions without an inventory (older clients) fall
        // back to the known_hosts files of ADR 0012.
        let known = match &inventory_keys {
            Some(blobs) => blobs.contains(&b.host_key),
            None => match hostname.as_deref() {
                None => true,
                Some(h) => {
                    let cfg = inner.cfg();
                    let files = if cfg.ssh_agent.known_hosts.is_empty() {
                        known_hosts::default_files()
                    } else {
                        cfg.ssh_agent.known_hosts.clone()
                    };
                    known_hosts::resolve(&files, &b.host_key, &[h.to_owned()]).is_some()
                }
            },
        };
        if !known {
            inner.ssh_exec_audit(&id, "host_key_unknown", host_key_fp.as_deref());
            return Err("the host key is not known for the destination");
        }
        // The destination of a route is reached through its jump hosts, but the bind is the
        // one of this login: its key was checked against the destination's inventory keys.
        if let Some(fw) = inner.ssh.exec().entries.get_mut(&id).and_then(|e| e.forward.as_mut()) {
            fw.dest_verified = true;
        }
    }
    if key.backend.status().await != BackendStatus::Unlocked {
        inner.ssh_unlock_notice(&key.account, "ssh_exec needs the key");
        inner.ssh_exec_audit(&id, "locked", host_key_fp.as_deref());
        return Err("account is locked");
    }
    let vals = key
        .backend
        .read_fields(key.item_id, &[FieldSelector::SshPrivateKey])
        .await
        .map_err(|_| "cannot read the private key")?;
    let Some((_, secret)) = vals.first() else {
        return Err("cannot read the private key");
    };
    let signature = {
        let pk = keys::parse_private(secrecy::ExposeSecret::expose_secret(secret))
            .map_err(|_| "cannot parse the private key")?;
        if pk.public_key().to_bytes().ok().as_deref() != Some(key.blob.as_slice()) {
            inner.ssh_exec_audit(&id, "key_changed", host_key_fp.as_deref());
            return Err("the key changed in the vault");
        }
        keys::sign(&pk, data, flags).map_err(|_| "signing failed")?
    };
    inner.ssh_exec_audit(&id, "signed", host_key_fp.as_deref());
    Ok(signature)
}

/// Who asks for the password.
#[derive(Clone, Copy)]
enum Who<'a> {
    /// The askpass helper: a process below the announcing client.
    Chain(&'a [ProcessInfo]),
    /// The announcing client itself (`ssh_exec_password`, `sshpass -e`).
    Agent(AgentId),
}

impl Inner {
    /// Audit event of a password request.
    fn password_audit(&self, id: &Uuid, outcome: &str, kind: &str) {
        let st = self.ssh.exec();
        let Some(e) = st.entries.get(id) else {
            return;
        };
        let mut ev = self.ev(AuditKind::SshExec);
        ev.agent_id = Some(e.agent_id);
        ev.item = e.password.as_ref().map(|p| p.name.clone());
        ev.detail = Some(format!(
            "event=password outcome={outcome} kind={kind} item={} hostname={} port={} user={} command={}",
            e.password.as_ref().map_or("-".to_owned(), |p| p.item_id.to_string()),
            e.hostname.as_deref().unwrap_or("-"),
            e.port.map_or("-".to_owned(), |p| p.to_string()),
            e.user.as_deref().unwrap_or("-"),
            e.command.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>(),
        ));
        drop(st);
        self.audit.record(ev);
    }

    /// The value ssh asked for: the password, or the item's current TOTP for a one-time code
    /// prompt. Never logged; the audit names the kind and the item id only.
    async fn password_value(
        &self,
        id: &Uuid,
        who: Who<'_>,
        kind: PromptKind,
        prompt: Option<&str>,
    ) -> Result<Zeroizing<String>, String> {
        let label = if kind == PromptKind::Otp { "otp" } else { "password" };
        let login = match self.ssh.password_gate(id, who, kind, prompt) {
            Ok(l) => l,
            Err(why) => {
                self.password_audit(id, why.replace(' ', "_").as_str(), label);
                return Err(format!("sesa refuses: {why}"));
            }
        };
        if login.backend.status().await != BackendStatus::Unlocked {
            self.ssh_unlock_notice(&login.account, "ssh_exec needs the password");
            self.password_audit(id, "locked", label);
            return Err("the account is locked: unlock it in sesa and retry".to_owned());
        }
        let sel =
            if kind == PromptKind::Otp { FieldSelector::Totp } else { FieldSelector::Password };
        if let Ok(v) = login.backend.read_fields(login.item_id, &[sel]).await {
            if let Some((_, s)) = v.into_iter().next() {
                self.password_audit(id, "served", label);
                Ok(Zeroizing::new(secrecy::ExposeSecret::expose_secret(&s).to_owned()))
            } else {
                self.password_audit(id, "empty", label);
                Err(format!("the login item has no {label}"))
            }
        } else {
            self.password_audit(id, "unavailable", label);
            Err(if kind == PromptKind::Otp {
                "the login item has no TOTP, so sesa cannot answer the one-time code prompt of the host".to_owned()
            } else {
                "the login item has no password".to_owned()
            })
        }
    }

    /// Who may take the su password: the announcing client process itself (same pid as the
    /// announcement, local, same user) while it runs the installed `sesa` binary (not writable
    /// by others, no `LD_*` in its environment: the same checks as for the approver GUI). A
    /// process that only holds an agent token (a script of the agent) fails these.
    fn su_client_gate(
        &self,
        caller: &sesa_core::model::CallerContext,
        client_pid: u32,
    ) -> Result<(), &'static str> {
        if caller.remote || caller.relay.is_some() {
            return Err("not available through a relay");
        }
        if caller.pid != client_pid {
            return Err("not the client process of the execution");
        }
        if let Some(p) = self.ssh.su_client.get() {
            // an explicit client path is a test setup (`DaemonOptions::su_client_exe`): same
            // executable file only (cargo sets `LD_LIBRARY_PATH` for its test processes and a
            // test binary may live in a directory of another user)
            let same = crate::presence::peer_exe_identity(caller.pid)
                .ok()
                .zip(crate::os::file_identity(p).ok())
                .is_some_and(|(a, b)| a == b);
            return if same { Ok(()) } else { Err("the caller is not the installed sesa client") };
        }
        let candidates: Vec<PathBuf> = std::env::current_exe()
            .ok()
            .and_then(|e| {
                e.parent().map(|d| d.join(format!("sesa{}", std::env::consts::EXE_SUFFIX)))
            })
            .into_iter()
            .collect();
        crate::presence::classify_gui(caller.pid, self.own_uid, &candidates, false)
            .map(|_| ())
            .map_err(|_| "the caller is not the installed sesa client")
    }

    /// Audit entry of a request for the su (or enable) password of step `step`: the item and
    /// the outcome, never a value.
    fn audit_su_password(&self, id: Uuid, step: u8, outcome: &str, item: Option<Uuid>) {
        let st = self.ssh.exec();
        let Some(e) = st.entries.get(&id) else {
            return;
        };
        let enable = e.su.as_ref().is_some_and(|s| s.enable);
        let mut ev = self.ev(if enable { AuditKind::SshSession } else { AuditKind::SshSuExec });
        ev.agent_id = Some(e.agent_id);
        let (step_user, step_item) = match (e.su.as_ref(), step) {
            (Some(s), 0) => (s.user.as_str(), s.password.as_ref()),
            (Some(s), n) => s
                .tail
                .get(usize::from(n) - 1)
                .map_or(("-", None), |t| (t.user.as_str(), t.password.as_ref())),
            (None, _) => ("-", None),
        };
        ev.item = step_item.map(|p| p.name.clone());
        ev.detail = Some(format!(
            "event={} outcome={outcome} item={} hostname={} port={} user={} su_user={} command={}",
            if enable { "enable_password" } else { "su_password" },
            item.map_or("-".to_owned(), |i| i.to_string()),
            e.hostname.as_deref().unwrap_or("-"),
            e.port.map_or("-".to_owned(), |p| p.to_string()),
            e.user.as_deref().unwrap_or("-"),
            step_user,
            e.command.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>(),
        ));
        drop(st);
        self.audit.record(ev);
    }

    /// `SshExecPassword { su: true }`: the password of the su user of an approved `ssh-su`
    /// execution, once, to the announcing client (it types it into su's prompt). Never logged;
    /// the audit names the item id only.
    ///
    /// Only the announcing client PROCESS gets it, and only when that process runs the installed
    /// `sesa` binary (`su_client_gate`): an agent that holds a token and talks to the daemon
    /// itself is refused (ADR 0038, S1b review).
    pub(crate) async fn ssh_exec_su_password(
        &self,
        agent_id: AgentId,
        caller: &sesa_core::model::CallerContext,
        id: &str,
        step: u8,
    ) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        let audit =
            |outcome: &str, item: Option<Uuid>| self.audit_su_password(id, step, outcome, item);
        let login = {
            let mut st = self.ssh.exec();
            let Some(e) = st.entries.get_mut(&id) else {
                return err(ErrorCode::Forbidden, "sesa refuses: closed");
            };
            let why = if e.agent_id != agent_id || e.probe {
                Some("not available")
            } else if let Err(w) = self.su_client_gate(caller, e.client_pid) {
                Some(w)
            } else if e
                .approved_at
                .is_none_or(|t| Instant::now().saturating_duration_since(t) >= SIGN_WINDOW)
            {
                Some("the command is not approved")
            } else {
                match e.su.as_mut().map(|su| su.step_mut(step)) {
                    None => Some("not an ssh-su execution"),
                    Some(None) => Some("no such su step"),
                    Some(Some((None, _))) => Some("no su password login"),
                    Some(Some((Some(_), served))) if *served => {
                        Some("the su password was handed out already")
                    }
                    Some(Some((Some(_), served))) => {
                        *served = true;
                        None
                    }
                }
            };
            if let Some(w) = why {
                drop(st);
                audit(&w.replace(' ', "_"), None);
                return err(ErrorCode::Forbidden, format!("sesa refuses: {w}"));
            }
            e.su.as_mut().and_then(|s| {
                let field = s.field.clone();
                s.step_mut(step).and_then(|(p, _)| p).map(|p| (p, field))
            })
        };
        let Some((login, field)) = login else {
            return err(ErrorCode::Forbidden, "sesa refuses: no su password login");
        };
        // the one-time release is spent only by a successful read: a locked account or a
        // backend error leaves it for the retry
        let unserve = || {
            if let Some((_, served)) = self
                .ssh
                .exec()
                .entries
                .get_mut(&id)
                .and_then(|e| e.su.as_mut())
                .and_then(|su| su.step_mut(step))
            {
                *served = false;
            }
        };
        if login.backend.status().await != BackendStatus::Unlocked {
            unserve();
            self.ssh_unlock_notice(&login.account, "ssh_su_exec needs the su password");
            audit("locked", Some(login.item_id));
            return err(ErrorCode::Forbidden, "the account is locked: unlock it in sesa and retry");
        }
        if let Ok(v) = login.backend.read_fields(login.item_id, &[field]).await {
            if let Some((_, s)) = v.into_iter().next() {
                audit("served", Some(login.item_id));
                Response::SshExecPassword {
                    password: sesa_ipc::proto::SecretValue::new(
                        secrecy::ExposeSecret::expose_secret(&s),
                    ),
                }
            } else {
                unserve();
                audit("empty", Some(login.item_id));
                err(ErrorCode::Forbidden, "the su login item has no password")
            }
        } else {
            unserve();
            audit("unavailable", Some(login.item_id));
            err(ErrorCode::Forbidden, "the su login item has no password")
        }
    }

    /// `SshExecPassword`: the password for `sshpass -e`, once, to the announcing client.
    pub(crate) async fn ssh_exec_password(&self, agent_id: AgentId, id: &str) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        match self.password_value(&id, Who::Agent(agent_id), PromptKind::Password, None).await {
            Ok(v) => Response::SshExecPassword {
                password: sesa_ipc::proto::SecretValue::new(v.as_str()),
            },
            Err(m) => err(ErrorCode::Forbidden, m),
        }
    }
}

/// Accepts connections on the askpass socket of execution `id`.
async fn askpass_serve(inner: Arc<Inner>, listener: LocalListener, id: Uuid) {
    loop {
        match listener.accept().await {
            Ok(stream) => match stream.peer_cred() {
                Ok(peer) => {
                    tokio::spawn(askpass_connection(inner.clone(), stream, peer, id));
                }
                Err(e) => sesa_ipc::peer::log_failure("ssh_exec askpass: ", &e),
            },
            Err(e) => {
                tracing::warn!("ssh_exec askpass: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Longest accepted prompt.
const MAX_PROMPT: usize = 1024;

/// The prompt of the askpass helper: everything up to the end of the sending direction.
#[cfg(unix)]
async fn read_prompt(stream: &mut LocalStream, buf: &mut Vec<u8>) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    stream.take(MAX_PROMPT as u64).read_to_end(buf).await?;
    Ok(())
}

/// Windows: a pipe has no half-close; the helper ends its one-line prompt with a newline.
#[cfg(windows)]
async fn read_prompt(stream: &mut LocalStream, buf: &mut Vec<u8>) -> std::io::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    tokio::io::BufReader::new(stream.take(MAX_PROMPT as u64)).read_until(b'\n', buf).await?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    Ok(())
}

/// One helper connection: the prompt (one line) in, `OK\n<value>` or `ERR\n<message>` out.
async fn askpass_connection(inner: Arc<Inner>, mut stream: LocalStream, peer: PeerCred, id: Uuid) {
    use tokio::io::AsyncWriteExt;
    if !crate::hardening::peer_allowed(&peer, inner.own_uid) {
        inner.reject_other_uid(&peer, "ssh_exec askpass");
        return;
    }
    let (_, chain) = crate::transport::caller_with_chain(&inner, &peer).await;
    let mut buf = Vec::new();
    let read =
        tokio::time::timeout(Duration::from_secs(10), read_prompt(&mut stream, &mut buf)).await;
    let reply: Vec<u8> = if read.is_err() {
        b"ERR\nsesa: the askpass request timed out".to_vec()
    } else {
        let prompt = String::from_utf8_lossy(&buf).into_owned();
        let kind = login::classify_prompt(&prompt);
        match inner.password_value(&id, Who::Chain(&chain), kind, Some(&prompt)).await {
            Ok(v) => {
                let mut out = Zeroizing::new(Vec::with_capacity(v.len() + 4));
                out.extend_from_slice(b"OK\n");
                out.extend_from_slice(v.as_bytes());
                let _ = stream.write_all(&out).await;
                let _ = stream.shutdown().await;
                return;
            }
            Err(m) => format!("ERR\n{m}").into_bytes(),
        }
    };
    let _ = stream.write_all(&reply).await;
    let _ = stream.shutdown().await;
}

// Unix only: real system paths and modes; the Windows rule is in `windows_forward_tests`.

/// The destination a login pick is about (shown to the approver; the pick is remembered for
/// `hostname`/`port`).
struct PickDest<'a> {
    /// The host as the agent named it.
    label: &'a str,
    /// The resolved host name.
    hostname: &'a str,
    /// The port.
    port: u16,
    /// The su user an su password pick is for.
    su_user: Option<&'a str>,
}

#[cfg(all(test, unix))]
mod forward_peer_tests {
    use super::*;
    use sesa_ipc::peer::ProcessInfo;
    use std::path::PathBuf;

    #[expect(clippy::similar_names, reason = "`pid` and `ppid` are the usual names")]
    fn proc(pid: u32, ppid: u32, exe: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            uid: 1000,
            exe: Some(PathBuf::from(exe)),
            cmdline: Vec::new(),
            cwd: None,
            start_time_ticks: 1,
        }
    }

    const CLIENT: u32 = 4000;

    #[test]
    fn only_a_trusted_exe_by_name_and_directory_counts() {
        let dirs = &forward_dirs();
        assert!(trusted_exe(std::path::Path::new("/usr/bin/env"), "env", dirs));
        // wrong name, wrong directory
        assert!(!trusted_exe(std::path::Path::new("/usr/bin/env"), "ssh", dirs));
        assert!(!trusted_exe(std::path::Path::new("/tmp/ssh"), "ssh", dirs));
        assert!(!trusted_exe(
            std::path::Path::new("/usr/bin/nonexistent-x"),
            "nonexistent-x",
            dirs
        ));
        // a directory of the user is no trusted directory, even with the right name
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("ssh");
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        assert!(!trusted_exe(&f, "ssh", dirs));
    }

    #[test]
    fn the_forward_socket_takes_only_a_direct_child_that_is_a_trusted_ssh() {
        if !std::path::Path::new("/usr/bin/ssh").exists() {
            return;
        }
        let dirs = &forward_dirs();
        // ssh directly below the client
        let ssh = proc(4100, CLIENT, "/usr/bin/ssh");
        assert!(forward_peer_ok(&[ssh.clone(), proc(CLIENT, 1, "/usr/bin/sesa")], CLIENT, dirs));
        // a script (any process) that is a descendant but not the direct child: refused
        let sh = proc(4200, CLIENT, "/usr/bin/bash");
        let deep = proc(4300, 4200, "/usr/bin/ssh");
        assert!(!forward_peer_ok(
            &[deep, sh.clone(), proc(CLIENT, 1, "/usr/bin/sesa")],
            CLIENT,
            dirs
        ));
        // a direct child that is not ssh
        let other = proc(4400, CLIENT, "/usr/bin/python3");
        assert!(!forward_peer_ok(&[other], CLIENT, dirs));
        // an `ssh` in a directory of the user
        let own = proc(4500, CLIENT, "/home/user/bin/ssh");
        assert!(!forward_peer_ok(&[own], CLIENT, dirs));
        // a process outside the client's tree
        let foreign = proc(4600, 1, "/usr/bin/ssh");
        assert!(!forward_peer_ok(&[foreign], CLIENT, dirs));
        // ssh-su: the ssh below the client's sshpass is accepted, below another program not
        let via_pass = [proc(4700, 4650, "/usr/bin/ssh"), proc(4650, CLIENT, "/usr/bin/sshpass")];
        // only where sshpass is installed in a system directory (macOS ships none)
        if std::path::Path::new("/usr/bin/sshpass").exists() {
            assert!(forward_peer_ok(&via_pass, CLIENT, dirs));
        }
        let via_other = [proc(4700, 4650, "/usr/bin/ssh"), proc(4650, CLIENT, "/usr/bin/bash")];
        assert!(!forward_peer_ok(&via_other, CLIENT, dirs));
        assert!(!forward_peer_ok(&[], CLIENT, dirs));
    }
}

#[cfg(all(test, windows))]
mod windows_forward_tests {
    use super::*;

    #[test]
    fn a_program_of_the_user_is_never_a_trusted_ssh() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("ssh.exe");
        std::fs::write(&f, b"MZ").unwrap();
        let own = vec![d.path().to_string_lossy().into_owned()];
        // right name, listed directory, but the user can replace it
        assert!(!trusted_exe(&f, "ssh", &own));
        // not in a trusted directory
        assert!(!trusted_exe(&f, "ssh", &forward_dirs()));
    }
}
