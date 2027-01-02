//! Approval broker: pending requests, decisions, timeouts.
//!
//! Pending entries live in memory (a restart denies them; agents simply ask again). Waiters
//! (`Access{wait:true}`, `WaitDecision`, `PairWait`) observe a `watch` channel per request.
//! Approval timeouts use real (tokio) time, everything else uses the injected [`Clock`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sesa_backend::ItemKind;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId, GrantId, RequestId};
use sesa_core::item_ref::{ItemRef, encode_segment};
use sesa_core::mapping::{Mapping, TargetSpec, env_slug};
use sesa_core::model::{
    AccessMode, AccessRequest, Agent, AgentAuthKind, AuditKind, Bindings, CallerContext, Grant,
    GrantStatus, ResolvedItem,
};
use sesa_core::policy::ApprovalReason;
use sesa_core::selector::FieldSelector;
use sesa_core::token::AgentToken;
use sesa_ipc::proto::{
    ApprovalOutcome, CandidatesKind, ErrorCode, Event, PendingApproval, PendingKind, PendingPart,
    PickGroup, Response, SecretValue, TargetHint,
};
use tokio::sync::watch;
use uuid::Uuid;

use crate::sshagent::LoginKind;
use crate::{Inner, bad, err};

/// Note an approver must attach when approving a grant for a `reprompt` item (the master
/// password re-prompt itself is the approver's UI responsibility; the daemon only checks the
/// confirmation marker).
pub const REPROMPT_NOTE: &str = "reprompt-confirmed";

/// Final result of a pending request.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// Approved, possibly creating a grant or agent.
    Approved {
        /// Grant that serves the request.
        grant_id: Option<GrantId>,
        /// Agent created by a pairing.
        agent_id: Option<AgentId>,
    },
    /// The approver refused.
    Denied,
    /// Nobody decided in time.
    TimedOut,
}

/// Longest accepted command pattern in bytes.
pub(crate) const MAX_COMMAND_PATTERN: usize = 512;

/// Approver-chosen restrictions of a new grant.
#[derive(Debug, Clone, Default)]
pub struct ApproverGrantOpts {
    /// Output restriction of the grant.
    pub output_mode: sesa_core::model::OutputMode,
    /// Commands the grant is limited to.
    pub command_pattern: Option<String>,
    /// Extend this existing grant instead of creating a new one.
    pub extend_grant: Option<GrantId>,
    /// Item chosen for an item-less request (reference string).
    pub item: Option<String>,
    /// Items chosen for an item-less request with several targets (one per group).
    pub groups: Vec<sesa_ipc::proto::PickGroup>,
    /// Pairing: scope chosen by the approver (`None` = the agent's proposal).
    pub scope: Option<Vec<sesa_core::scope::ScopeEntry>>,
    /// Set by `decide` when the request came through a relay: new grants and agents are bound
    /// to this host unless the approver chose another host binding (`*` widens).
    pub remote_host: Option<String>,
    /// Relay pairing: trust level chosen by the approver (`None` = `shared`, ADR 0018).
    pub relay_trust: Option<sesa_core::model::RelayTrust>,
    /// New grants (and extended ones): every use needs a fresh confirmation (I1).
    pub confirm_each_use: bool,
    /// Request through a relay: set the trust override of the requesting (or, for a pairing,
    /// the new) agent with this decision (ADR 0033). `None` = leave it as it is.
    pub remote_trust: Option<sesa_core::model::RelayTrust>,
}

/// Bindings of a new grant or agent: the approver's choice, with the host defaulting to the
/// relay host of a remote request (ADR 0016).
fn new_bindings(b: Option<Bindings>, opts: &ApproverGrantOpts) -> Bindings {
    let mut b = b.unwrap_or_default();
    b.container = b.container.and_then(sesa_core::container::ContainerBinding::normalized);
    if b.host.is_none() {
        b.host.clone_from(&opts.remote_host);
    }
    b
}

/// The bindings the approval dialog suggests for a new grant of `caller`: the container (local,
/// inspected callers; compose service, else devcontainer, else image), the relay host of a
/// remote caller (via [`new_bindings`]) and the project root of the agent. The automatic
/// grant of an agent-created secret uses the same bindings (ADR 0032).
pub(crate) fn suggested_bindings(
    caller: &sesa_core::model::CallerContext,
    project: Option<&std::path::Path>,
) -> Bindings {
    let opts = ApproverGrantOpts {
        remote_host: if caller.remote { caller.host.clone() } else { None },
        ..ApproverGrantOpts::default()
    };
    let b = Bindings {
        cwd_prefix: project.map(std::path::Path::to_path_buf),
        container: if caller.remote {
            None
        } else {
            caller
                .container
                .as_ref()
                .filter(|k| !k.reported)
                .and_then(sesa_core::container::ContainerInfo::suggested_binding)
        },
        ..Bindings::default()
    };
    new_bindings(Some(b), &opts)
}

/// What the broker remembers about an access request.
#[derive(Debug, Clone)]
pub struct AccessCtx {
    /// Input of the policy evaluation.
    pub req: AccessRequest,
    /// Account holding the item.
    pub account: AccountId,
    /// Backend id of the item.
    pub item_id: Uuid,
    /// Full reference to the item.
    pub resolved: ItemRef,
    /// Item name shown to the approver and audited.
    pub display: String,
    /// The item requires a master password re-prompt.
    pub reprompt: bool,
    /// Dry run: serve no values and count no use.
    pub dry_run: bool,
    /// The grant handle the agent named (`access --grant`), if any.
    pub grant: Option<GrantId>,
    /// Template names of the files to render (`--render`); names only.
    pub renders: Vec<String>,
    /// Set for ssh-agent signature requests (ADR 0012).
    pub ssh: Option<Box<sesa_ipc::proto::SshSignInfo>>,
    /// Set for docker / git credential-helper requests (ADR 0017).
    pub helper: Option<Box<sesa_ipc::proto::HelperInfo>>,
    /// Outside the agent's search scope while the agent warns about that (ADR 0011).
    pub outside_scope: bool,
    /// Compare-only request (ADR 0019): the candidate is held here, in memory, until the
    /// decision.
    pub verify: Option<Box<crate::verify::VerifyCtx>>,
    /// A live grant covers the request, but the item policy or the grant asks for a fresh
    /// confirmation of this use (I1, ADR 0020).
    pub confirm: Option<sesa_ipc::proto::ConfirmUseInfo>,
    /// Host names of the item's URIs, for the request review (ADR 0037); empty = unknown.
    pub item_hosts: Vec<String>,
    /// Set for a WebAuthn assertion (`passkey_get`, ADR 0046).
    pub passkey: Option<Box<crate::passkey::PasskeyCtx>>,
}

/// What the broker remembers about an item-less request until the approver picked the item.
#[derive(Debug, Clone)]
pub struct PickCtx {
    /// Id of the pending request.
    pub id: RequestId,
    /// Requesting agent.
    pub agent_id: AgentId,
    /// Names the picked fields must fill.
    pub targets: Vec<TargetSpec>,
    /// Search term prefilled in the picker.
    pub hint: Option<String>,
    /// `uri:` request with several matches: the URI and the items the approver may pick.
    pub uri: Option<String>,
    /// Items the approver may pick for it, as `(account, item id)`.
    pub candidates: Vec<(AccountId, Uuid)>,
    /// Reason given by the agent.
    pub reason: String,
    /// Reveal or exec.
    pub mode: AccessMode,
    /// Who sent the request.
    pub caller: CallerContext,
    /// Command of an exec request.
    pub command: Option<String>,
    /// Create the grant but serve no values.
    pub dry_run: bool,
    /// Time of the request.
    pub created_at: DateTime<Utc>,
    /// Template names of files to render.
    pub renders: Vec<String>,
    /// Set for docker / git credential-helper requests (ADR 0017).
    pub helper: Option<Box<sesa_ipc::proto::HelperInfo>>,
    /// The item the agent named was not found; the term as given (ADR 0019).
    pub not_found: Option<String>,
    /// The term was a remembered id that is no longer valid.
    pub stale_id: bool,
    /// Set when the pick chooses the key or the password login of an `ssh_exec` (ADR 0038,
    /// X3): the decision only records the choice, it creates no grant and reads no value.
    pub login: Option<LoginPick>,
    /// sesa-supplied line for the approver (login picks).
    pub context: Option<String>,
    /// Set when the pick chooses the item of a passkey sign-in (ADR 0046).
    pub passkey: Option<Box<crate::passkey::PasskeyCtx>>,
}

/// What a login pick decides.
#[derive(Debug, Clone)]
pub struct LoginPick {
    /// Target host.
    pub hostname: String,
    /// Target port.
    pub port: u16,
    /// Key or password login.
    pub kind: crate::sshagent::LoginKind,
    /// The approver asked for this pick (`decide_repick`): the picked item is used alone.
    pub manual: bool,
    /// The su user the pick is for (su password picks only).
    pub su_user: Option<String>,
}

/// One part of a multi-part request.
#[derive(Debug, Clone)]
pub struct MultiPart {
    /// Resolved access of this part.
    pub ctx: AccessCtx,
    /// `Some`: already covered by this live grant; `None`: needs approval for `why`.
    pub covered: Option<GrantId>,
    /// Why it needs approval.
    pub why: ApprovalReason,
}

/// What the broker remembers about a multi-part request until it is decided.
#[derive(Debug, Clone)]
pub struct MultiCtx {
    /// Id of the pending request.
    pub id: RequestId,
    /// Requesting agent.
    pub agent_id: AgentId,
    /// Who sent the request.
    pub caller: CallerContext,
    /// Reason given by the agent.
    pub reason: String,
    /// Reveal or exec.
    pub mode: AccessMode,
    /// Command of an exec request.
    pub command: Option<String>,
    /// Create grants but serve no values.
    pub dry_run: bool,
    /// Time of the request.
    pub created_at: DateTime<Utc>,
    /// Template names of files to render.
    pub renders: Vec<String>,
    /// The individual accesses.
    pub parts: Vec<MultiPart>,
    /// Merged item-less part (targets of all item-less parts), if any.
    pub pick: Option<PickCtx>,
}

/// What a pending request is, with the state needed to decide it.
#[derive(Debug, Clone)]
#[expect(clippy::large_enum_variant, reason = "pairings are rare and short-lived")]
pub enum EntryKind {
    /// Access to a known item.
    Access {
        /// The resolved request.
        ctx: Box<AccessCtx>,
        /// Why it needs approval.
        why: ApprovalReason,
    },
    /// Item-less request waiting for the approver's item and mapping.
    PickItem {
        /// The request so far.
        ctx: Box<PickCtx>,
    },
    /// Combined request with several parts.
    Multi {
        /// All its parts.
        ctx: Box<MultiCtx>,
    },
    /// An approved multi-part request: every part with the grant that serves it
    /// (`None`: re-check the handle at serve time).
    MultiApproved {
        /// Requesting agent.
        agent_id: AgentId,
        /// Parts and their grants.
        parts: Vec<(AccessCtx, Option<GrantId>)>,
    },
    /// Capture-only command waiting for approval (no secret access).
    CaptureCommand {
        /// Requesting agent.
        agent_id: AgentId,
        /// Command line to approve.
        command: String,
    },
    /// A Send share request waiting for the approver (ADR 0015); never covered by a grant.
    Send {
        /// What to share.
        ctx: Box<crate::send::SendCtx>,
    },
    /// An approved Send share request: what the agent may collect (once).
    SendDone {
        /// Requesting agent.
        agent_id: AgentId,
        /// Result to hand out.
        done: Box<crate::send::SendDone>,
    },
    /// A new agent, relay or workload asks to register.
    Pairing {
        /// Name proposed by the client.
        display_name: String,
        /// Base64 Ed25519 public key (validated); `None` = bearer token pairing.
        public_key: Option<String>,
        /// Project directory of the agent.
        project: Option<std::path::PathBuf>,
        /// Self-declared kind of agent.
        agent_type: Option<String>,
        /// Resolved scope proposal of the agent.
        proposed_scope: Vec<sesa_core::scope::ScopeEntry>,
        /// A relay registers instead of an agent (ADR 0016).
        relay: Option<sesa_core::model::RelayInfo>,
        /// A CI job asks for a workload identity (ADR 0029); the claims are in the pending
        /// request's caller.
        workload: Option<sesa_ipc::proto::WorkloadInfo>,
    },
}

/// One pending or recently resolved request.
struct Entry {
    /// What approvers see.
    pending: PendingApproval,
    /// State needed to decide it.
    kind: EntryKind,
    /// Publishes the outcome to waiters.
    tx: watch::Sender<Option<Outcome>>,
    /// Bearer token of a pairing until it is collected once.
    token: Option<SecretString>,
    /// An approved decision has already been delivered.
    claimed: bool,
    /// When it was decided; `None` while open.
    resolved_at: Option<DateTime<Utc>>,
    /// Text for the agent when the request was denied automatically (request review).
    deny_reason: Option<String>,
    /// Metadata for the model review, kept for the on-demand deep review (R3).
    llm_req: Option<crate::review::llm::LlmRequest>,
}

/// Pending requests in memory.
#[derive(Default)]
pub struct Broker {
    /// Entries by request id.
    entries: Mutex<HashMap<RequestId, Entry>>,
}

impl std::fmt::Debug for Broker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Broker").finish_non_exhaustive()
    }
}

impl Broker {
    /// Locks the entries despite poisoning.
    fn m(&self) -> std::sync::MutexGuard<'_, HashMap<RequestId, Entry>> {
        self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a new open request.
    pub(crate) fn insert(&self, pending: PendingApproval, kind: EntryKind) {
        let (tx, _) = watch::channel(None);
        self.m().insert(
            pending.id,
            Entry {
                pending,
                kind,
                tx,
                token: None,
                claimed: false,
                resolved_at: None,
                deny_reason: None,
                llm_req: None,
            },
        );
    }

    /// Remembers the model metadata of an open request (for the deep review).
    pub(crate) fn set_llm_req(&self, id: RequestId, req: crate::review::llm::LlmRequest) {
        if let Some(e) = self.m().get_mut(&id) {
            e.llm_req = Some(req);
        }
    }

    /// Model metadata and request of an open request.
    pub(crate) fn llm_req(
        &self,
        id: RequestId,
    ) -> Option<(crate::review::llm::LlmRequest, PendingApproval)> {
        let m = self.m();
        let e = m.get(&id).filter(|e| e.resolved_at.is_none())?;
        Some((e.llm_req.clone()?, e.pending.clone()))
    }

    /// Changes an open request (the local model review adds findings); returns the changed
    /// request, or `None` when it is unknown or already decided.
    pub(crate) fn update_open(
        &self,
        id: RequestId,
        f: impl FnOnce(&mut PendingApproval),
    ) -> Option<PendingApproval> {
        let mut m = self.m();
        let e = m.get_mut(&id).filter(|e| e.resolved_at.is_none())?;
        f(&mut e.pending);
        Some(e.pending.clone())
    }

    /// Denies an open request with a text for the agent; false if it is not open.
    pub(crate) fn resolve_denied(&self, id: RequestId, reason: String, now: DateTime<Utc>) -> bool {
        let mut m = self.m();
        match m.get_mut(&id) {
            Some(e) if e.resolved_at.is_none() => {
                e.resolved_at = Some(now);
                e.deny_reason = Some(reason);
                e.tx.send_replace(Some(Outcome::Denied));
                true
            }
            _ => false,
        }
    }

    /// Text of an automatic denial.
    pub(crate) fn deny_reason(&self, id: RequestId) -> Option<String> {
        self.m().get(&id).and_then(|e| e.deny_reason.clone())
    }

    /// Open requests.
    pub fn list(&self) -> Vec<PendingApproval> {
        let mut v: Vec<_> = self
            .m()
            .values()
            .filter(|e| e.resolved_at.is_none())
            .map(|e| e.pending.clone())
            .collect();
        v.sort_by_key(|p| p.created_at);
        v
    }

    /// The open pairing request of this workload identity, if one is waiting (ADR 0029): a
    /// second job of the same identity waits for the same approval.
    pub(crate) fn pending_workload(&self, issuer: &str, identity: &str) -> Option<RequestId> {
        self.m()
            .iter()
            .find(|(_, e)| {
                e.resolved_at.is_none()
                    && matches!(&e.kind, EntryKind::Pairing { workload: Some(w), .. }
                        if w.issuer == issuer && w.identity == identity)
            })
            .map(|(id, _)| *id)
    }

    /// Number of open pairing requests.
    pub fn pending_pairings(&self) -> usize {
        self.m()
            .values()
            .filter(|e| e.resolved_at.is_none() && matches!(e.kind, EntryKind::Pairing { .. }))
            .count()
    }

    /// Kind and view of an open request.
    pub(crate) fn open_kind(&self, id: RequestId) -> Option<(EntryKind, PendingApproval)> {
        self.m()
            .get(&id)
            .filter(|e| e.resolved_at.is_none())
            .map(|e| (e.kind.clone(), e.pending.clone()))
    }

    /// The term of a pick that was opened because an item was not found (open or decided).
    pub(crate) fn not_found_term(&self, id: RequestId) -> Option<String> {
        match self.m().get(&id).map(|e| &e.kind) {
            Some(EntryKind::PickItem { ctx }) => ctx.not_found.clone(),
            _ => None,
        }
    }

    /// Resolves an open request; false if unknown or already resolved.
    pub(crate) fn resolve(
        &self,
        id: RequestId,
        outcome: Outcome,
        token: Option<SecretString>,
        now: DateTime<Utc>,
    ) -> bool {
        let mut m = self.m();
        match m.get_mut(&id) {
            Some(e) if e.resolved_at.is_none() => {
                e.resolved_at = Some(now);
                e.token = token;
                e.tx.send_replace(Some(outcome));
                true
            }
            _ => false,
        }
    }

    /// Receiver for the outcome; `owner` must match for access requests (pairing: any).
    pub(crate) fn subscribe(
        &self,
        id: RequestId,
        owner: Option<AgentId>,
    ) -> Option<watch::Receiver<Option<Outcome>>> {
        let m = self.m();
        let e = m.get(&id)?;
        match (&e.kind, owner) {
            (EntryKind::Access { ctx, .. }, Some(a)) if ctx.req.agent_id != a => None,
            (EntryKind::PickItem { ctx }, Some(a)) if ctx.agent_id != a => None,
            (EntryKind::Multi { ctx }, Some(a)) if ctx.agent_id != a => None,
            (EntryKind::MultiApproved { agent_id, .. }, Some(a)) if *agent_id != a => None,
            (EntryKind::CaptureCommand { agent_id, .. }, Some(a)) if *agent_id != a => None,
            (EntryKind::Send { ctx }, Some(a)) if ctx.agent_id != a => None,
            (EntryKind::SendDone { agent_id, .. }, Some(a)) if *agent_id != a => None,
            (
                EntryKind::CaptureCommand { .. }
                | EntryKind::Send { .. }
                | EntryKind::SendDone { .. }
                | EntryKind::Access { .. }
                | EntryKind::PickItem { .. }
                | EntryKind::Multi { .. }
                | EntryKind::MultiApproved { .. },
                None,
            )
            | (EntryKind::Pairing { .. }, Some(_)) => None,
            _ => Some(e.tx.subscribe()),
        }
    }

    /// Replaces the kind of an open request (an item-less request becomes an ordinary access
    /// request once the approver picked the item).
    pub(crate) fn replace_kind(&self, id: RequestId, kind: EntryKind) {
        if let Some(e) = self.m().get_mut(&id) {
            e.kind = kind;
        }
    }

    /// First caller wins; an approved decision is delivered once.
    pub(crate) fn claim(&self, id: RequestId) -> Option<EntryKind> {
        let mut m = self.m();
        let e = m.get_mut(&id)?;
        if e.claimed {
            return None;
        }
        e.claimed = true;
        Some(e.kind.clone())
    }

    /// Hands out a pairing token once.
    fn take_token(&self, id: RequestId) -> Option<SecretString> {
        self.m().get_mut(&id).and_then(|e| e.token.take())
    }

    /// Drops requests resolved longer than `keep` ago.
    pub fn prune(&self, now: DateTime<Utc>, keep: chrono::Duration) {
        self.m().retain(|_, e| e.resolved_at.is_none_or(|t| now - t < keep));
    }
}

/// Waits until the request is decided.
pub(crate) async fn wait_outcome(mut rx: watch::Receiver<Option<Outcome>>) -> Outcome {
    loop {
        let cur = rx.borrow().clone();
        if let Some(o) = cur {
            return o;
        }
        if rx.changed().await.is_err() {
            return Outcome::Denied;
        }
    }
}

/// Audit and prompt text for an approval reason.
const fn reason_text(why: ApprovalReason) -> &'static str {
    match why {
        ApprovalReason::LeaseExpired => "lease expired",
        ApprovalReason::GrantExpired => "grant expired",
        ApprovalReason::FieldsNotCovered => "fields not covered by existing grant",
        ApprovalReason::BindingMismatch => "binding mismatch",
        ApprovalReason::CommandNotCovered => "command not covered by existing grant",
        ApprovalReason::NoGrant => "no grant",
        ApprovalReason::ManyCompares => "many compares",
        ApprovalReason::ConfirmUse => "confirm use",
    }
}

/// The agent a pending request belongs to (`None` for pairings: the agent does not exist yet).
fn kind_agent_id(kind: &EntryKind) -> Option<AgentId> {
    match kind {
        EntryKind::Access { ctx, .. } => Some(ctx.req.agent_id),
        EntryKind::PickItem { ctx } => Some(ctx.agent_id),
        EntryKind::Multi { ctx } => Some(ctx.agent_id),
        EntryKind::MultiApproved { agent_id, .. }
        | EntryKind::CaptureCommand { agent_id, .. }
        | EntryKind::SendDone { agent_id, .. } => Some(*agent_id),
        EntryKind::Send { ctx } => Some(ctx.agent_id),
        EntryKind::Pairing { .. } => None,
    }
}

/// Copies the agent and item of a request into an audit event.
pub(crate) fn audit_subject(ev: &mut sesa_core::model::AuditEvent, kind: &EntryKind) {
    match kind {
        EntryKind::Access { ctx, .. } => {
            ev.agent_id = Some(ctx.req.agent_id);
            ev.item = Some(ctx.display.clone());
        }
        EntryKind::PickItem { ctx } => ev.agent_id = Some(ctx.agent_id),
        EntryKind::Multi { ctx } => ev.agent_id = Some(ctx.agent_id),
        EntryKind::MultiApproved { agent_id, .. }
        | EntryKind::CaptureCommand { agent_id, .. }
        | EntryKind::SendDone { agent_id, .. } => {
            ev.agent_id = Some(*agent_id);
        }
        EntryKind::Send { ctx } => {
            ev.agent_id = Some(ctx.agent_id);
            ev.item = Some(ctx.item_display.clone());
        }
        EntryKind::Pairing { .. } => {}
    }
}

/// `; renders=a,b` for the audit detail (template names only), empty without renders.
fn render_note(renders: &[String]) -> String {
    if renders.is_empty() { String::new() } else { format!("; renders={}", renders.join(",")) }
}

/// Union of two mappings, without duplicates.
fn merge_mappings(old: &Mapping, new: &Mapping) -> Mapping {
    let mut entries = old.entries().to_vec();
    for e in new.entries() {
        if !entries.contains(e) {
            entries.push(e.clone());
        }
    }
    Mapping::new(entries).unwrap_or_else(|_| new.clone())
}

impl Inner {
    /// Denies the request after `approval_timeout_secs`.
    pub(crate) fn schedule_timeout(self: &Arc<Self>, id: RequestId) {
        let secs = self.cfg().policy.approval_timeout_secs;
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            me.expire_request(id);
        });
    }

    /// Times out a request that is still open.
    fn expire_request(&self, id: RequestId) {
        let Some((kind, _)) = self.broker.open_kind(id) else {
            return;
        };
        if self.broker.resolve(id, Outcome::TimedOut, None, self.clock.now()) {
            let mut ev = self.ev(AuditKind::ApprovalTimedOut);
            audit_subject(&mut ev, &kind);
            self.audit.record(ev);
            let _ = self.events.send(Event::ApprovalResolved {
                request_id: id,
                outcome: ApprovalOutcome::TimedOut,
            });
        }
    }

    /// Denies request `id` when `[review.llm] auto_deny = "high"` and a finding is high. A
    /// denial only: a review can never approve (ADR 0037).
    pub(crate) fn maybe_auto_deny(
        &self,
        id: RequestId,
        findings: &[sesa_ipc::proto::ReviewFinding],
    ) {
        if !self.would_auto_deny(findings) {
            return;
        }
        let Some((kind, _)) = self.broker.open_kind(id) else {
            return;
        };
        let high: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == sesa_ipc::proto::ReviewSeverity::High)
            .cloned()
            .collect();
        let codes = crate::review::codes(&high);
        if !self.broker.resolve_denied(
            id,
            format!("denied by request review ({codes})"),
            self.clock.now(),
        ) {
            return;
        }
        let use_denied = match &kind {
            EntryKind::Access { ctx, .. } => ctx.confirm.clone(),
            _ => None,
        };
        let mut ev = self.ev(if use_denied.is_some() {
            AuditKind::UseDenied
        } else {
            AuditKind::ApprovalDenied
        });
        if let Some(ci) = &use_denied {
            ev.grant_id = Some(ci.grant_id);
        }
        audit_subject(&mut ev, &kind);
        ev.approver = Some("request-review".into());
        ev.detail = Some(format!("auto-denied by request review: {codes}"));
        self.audit.record(ev);
        let _ = self
            .events
            .send(Event::ApprovalResolved { request_id: id, outcome: ApprovalOutcome::Denied });
    }

    /// Command patterns of the live `ssh` / `ssh-su` grants of `agent`, for the request
    /// review of an `ssh-su` string (empty for every other command).
    fn agent_ssh_patterns(&self, agent: AgentId, command: Option<&str>) -> Vec<String> {
        if !command.is_some_and(|c| c.starts_with("ssh-su ")) {
            return Vec::new();
        }
        let now = self.clock.now();
        self.store
            .grants_for_agent(agent)
            .unwrap_or_default()
            .into_iter()
            .filter(|g| {
                g.status == sesa_core::model::GrantStatus::Active
                    && !g.once
                    && g.expires_at.is_none_or(|e| e > now)
            })
            .filter_map(|g| g.command_pattern)
            .filter(|p| p.starts_with("ssh ") || p.starts_with("ssh-su "))
            .collect()
    }

    /// Registers an access approval request and notifies approvers.
    #[expect(clippy::too_many_lines, reason = "builds one pending request")]
    pub fn submit_access(
        self: &Arc<Self>,
        ctx: AccessCtx,
        why: ApprovalReason,
        agent_name: &str,
    ) -> RequestId {
        let now = self.clock.now();
        let id = ctx.req.id;
        // ssh-agent and credential-helper requests carry no agent-written reason or command
        let findings = if ctx.ssh.is_some() || ctx.helper.is_some() {
            Vec::new()
        } else {
            let env: Vec<String> =
                ctx.req.mapping.entries().iter().map(|e| e.target.as_str().to_owned()).collect();
            let ssh_patterns =
                self.agent_ssh_patterns(ctx.req.agent_id, ctx.req.command.as_deref());
            self.review(&crate::review::ReviewInput {
                reason: &ctx.req.reason,
                command: ctx.req.command.as_deref(),
                item_hosts: &ctx.item_hosts,
                env_names: &env,
                mode: Some(ctx.req.mode),
                agent_ssh_patterns: &ssh_patterns,
                session_template: None,
            })
        };
        let llm_state = if ctx.ssh.is_some() || ctx.helper.is_some() {
            sesa_ipc::proto::ReviewState::None
        } else {
            self.llm_state_for(&findings)
        };
        let llm_req = (self.cfg().review.llm.enabled && ctx.ssh.is_none() && ctx.helper.is_none())
            .then(|| {
                let env: Vec<String> = ctx
                    .req
                    .mapping
                    .entries()
                    .iter()
                    .map(|e| e.target.as_str().to_owned())
                    .collect();
                let fields =
                    ctx.req.mapping.entries().iter().map(|e| e.selector.to_string()).collect();
                crate::review::llm::LlmRequest::from_input(
                    agent_name,
                    &crate::review::ReviewInput {
                        reason: &ctx.req.reason,
                        command: ctx.req.command.as_deref(),
                        item_hosts: &ctx.item_hosts,
                        env_names: &env,
                        mode: Some(ctx.req.mode),
                        ..Default::default()
                    },
                    vec![ctx.display.clone()],
                    fields,
                    &findings,
                )
                .with_vault_hosts()
            });
        let pending = PendingApproval {
            id,
            agent_name: agent_name.to_owned(),
            caller: ctx.req.caller.clone(),
            created_at: now,
            expires_at: now
                + chrono::Duration::seconds(
                    i64::try_from(self.cfg().policy.approval_timeout_secs)
                        .unwrap_or(i64::MAX / 1000),
                ),
            kind: PendingKind::Access {
                agent_id: ctx.req.agent_id,
                item: ctx.resolved.clone().into(),
                item_display: Some(ctx.display.clone()),
                mapping: ctx.req.mapping.clone(),
                reason: ctx.req.reason.clone(),
                mode: ctx.req.mode,
                why,
                command: ctx.req.command.clone(),
                grant: ctx.grant,
                // A passkey approval never extends another grant.
                existing_grants: if ctx.passkey.is_some() {
                    Vec::new()
                } else {
                    self.existing_handles(&ctx)
                },
                renders: ctx.renders.clone(),
                ssh: ctx.ssh.clone(),
                helper: ctx.helper.clone(),
                outside_scope: ctx.outside_scope,
                verify: ctx.verify.as_ref().map(|v| Box::new(v.info(why))),
                confirm_use: ctx.confirm.clone(),
                context: self.ssh.exec_context(ctx.req.agent_id, ctx.req.command.as_deref(), true),
                passkey: ctx.passkey.as_ref().map(|p| Box::new(p.info.clone())),
            },
            findings: findings.clone(),
            review_state: llm_state,
            review: None,
            deep_available: self.deep_available(llm_req.is_some()),
            deep_state: sesa_ipc::proto::ReviewState::default(),
            deep: None,
            repick: self.ssh.repick_options(ctx.req.agent_id, ctx.req.command.as_deref()),
        };
        let mut ev = self.ev(AuditKind::ApprovalRequested);
        ev.agent_id = Some(ctx.req.agent_id);
        ev.item = Some(ctx.display.clone());
        ev.caller = Some(ctx.req.caller.summary());
        ev.detail = Some(format!(
            "{}{}{}{}{}",
            reason_text(why),
            render_note(&ctx.renders),
            crate::review::audit_note(&findings),
            ctx.verify
                .as_ref()
                .map_or_else(String::new, |v| format!("; compare only ({})", v.audit_label())),
            if ctx.outside_scope { "; outside the agent's search scope" } else { "" }
        ));
        self.audit.record(ev);
        self.broker.insert(pending.clone(), EntryKind::Access { ctx: Box::new(ctx), why });
        let _ = self.events.send(Event::NewApprovalRequest { pending: Box::new(pending) });
        self.schedule_timeout(id);
        self.review_followup(id, &findings, llm_state, llm_req);
        id
    }

    /// Asks for the approval of a passkey registration (ADR 0046): a command approval that can
    /// only be given once; `finish_access` answers `Ok` when it was.
    pub(crate) fn submit_passkey_create(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        agent_name: &str,
        command: String,
        reason: String,
        info: sesa_ipc::proto::PasskeyInfo,
    ) -> RequestId {
        let a = crate::access::CaptureArgs {
            command,
            cwd: None,
            captures: Vec::new(),
            reason,
            wait: true,
        };
        self.submit_capture_command(agent_id, caller, agent_name, a, Some(Box::new(info)))
    }

    /// Registers a capture-only command approval request and notifies approvers.
    pub fn submit_capture_command(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        agent_name: &str,
        a: crate::access::CaptureArgs,
        passkey: Option<Box<sesa_ipc::proto::PasskeyInfo>>,
    ) -> RequestId {
        let now = self.clock.now();
        let id = RequestId::new();
        let template = self.ssh.exec_session_template(agent_id, &a.command);
        let findings = self.review(&crate::review::ReviewInput {
            reason: &a.reason,
            command: Some(&a.command),
            item_hosts: &[],
            env_names: &[],
            mode: None,
            session_template: template.as_deref(),
            ..Default::default()
        });
        let llm_state = self.llm_state_for(&findings);
        let llm_req = self.cfg().review.llm.enabled.then(|| {
            crate::review::llm::LlmRequest::from_input(
                agent_name,
                &crate::review::ReviewInput {
                    reason: &a.reason,
                    command: Some(&a.command),
                    item_hosts: &[],
                    env_names: &[],
                    mode: None,
                    session_template: template.as_deref(),
                    ..Default::default()
                },
                Vec::new(),
                Vec::new(),
                &findings,
            )
        });
        let pending = PendingApproval {
            id,
            agent_name: agent_name.to_owned(),
            caller: caller.clone(),
            created_at: now,
            expires_at: now
                + chrono::Duration::seconds(
                    i64::try_from(self.cfg().policy.approval_timeout_secs)
                        .unwrap_or(i64::MAX / 1000),
                ),
            kind: PendingKind::CaptureCommand {
                agent_id,
                command: a.command.clone(),
                cwd: a.cwd.clone(),
                captures: a.captures.clone(),
                reason: a.reason.clone(),
                context: self.ssh.exec_context(agent_id, Some(&a.command), false),
                vault_login: self.ssh.exec_vault_login(agent_id, &a.command),
                local_agent: self.ssh.exec_local_agent(agent_id, &a.command),
                passkey,
            },
            findings: findings.clone(),
            review_state: llm_state,
            review: None,
            deep_available: self.deep_available(llm_req.is_some()),
            deep_state: sesa_ipc::proto::ReviewState::default(),
            deep: None,
            repick: self.ssh.repick_options(agent_id, Some(&a.command)),
        };
        let mut ev = self.ev(AuditKind::ApprovalRequested);
        ev.agent_id = Some(agent_id);
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "capture_command captures={}; {}{}",
            a.captures.len(),
            a.captures.join(","),
            crate::review::audit_note(&findings)
        ));
        self.audit.record(ev);
        self.broker
            .insert(pending.clone(), EntryKind::CaptureCommand { agent_id, command: a.command });
        let _ = self.events.send(Event::NewApprovalRequest { pending: Box::new(pending) });
        self.schedule_timeout(id);
        self.review_followup(id, &findings, llm_state, llm_req);
        id
    }

    /// The agent's live grants on the item of `ctx` (offered to the approver as "extend").
    fn existing_handles(&self, ctx: &AccessCtx) -> Vec<sesa_ipc::proto::GrantHandle> {
        let now = self.clock.now();
        self.store
            .grants_for_agent(ctx.req.agent_id)
            .unwrap_or_default()
            .iter()
            .filter(|g| {
                crate::store::is_live(g, now)
                    && g.item.item_ref.account == ctx.resolved.account
                    && g.item.item_ref.item == ctx.resolved.item
            })
            .map(crate::handler::handle_of)
            .collect()
    }

    /// Registers an item-less request and notifies approvers.
    #[expect(clippy::too_many_lines, reason = "builds one pending request")]
    pub fn submit_pick(self: &Arc<Self>, ctx: PickCtx, agent_name: &str) -> RequestId {
        let now = self.clock.now();
        let id = ctx.id;
        let env: Vec<String> = ctx.targets.iter().map(|t| t.target.to_string()).collect();
        // a `uri:` request names the host the credential is for
        let hosts: Vec<String> =
            ctx.uri.as_deref().and_then(sesa_core::uri_match::host_only).into_iter().collect();
        let findings = self.review(&crate::review::ReviewInput {
            reason: &ctx.reason,
            command: ctx.command.as_deref(),
            item_hosts: &hosts,
            env_names: &env,
            mode: Some(ctx.mode),
            ..Default::default()
        });
        let llm_state = self.llm_state_for(&findings);
        let llm_req = self.cfg().review.llm.enabled.then(|| {
            crate::review::llm::LlmRequest::from_input(
                agent_name,
                &crate::review::ReviewInput {
                    reason: &ctx.reason,
                    command: ctx.command.as_deref(),
                    item_hosts: &hosts,
                    env_names: &env,
                    mode: Some(ctx.mode),
                    ..Default::default()
                },
                ctx.hint.iter().map(|h| format!("(hint) {h}")).collect(),
                ctx.targets
                    .iter()
                    .filter_map(|t| t.selector.as_ref().map(ToString::to_string))
                    .collect(),
                &findings,
            )
        });
        let pending = PendingApproval {
            id,
            agent_name: agent_name.to_owned(),
            caller: ctx.caller.clone(),
            created_at: now,
            expires_at: now
                + chrono::Duration::seconds(
                    i64::try_from(self.cfg().policy.approval_timeout_secs)
                        .unwrap_or(i64::MAX / 1000),
                ),
            kind: PendingKind::PickItem {
                agent_id: ctx.agent_id,
                targets: ctx
                    .targets
                    .iter()
                    .map(|t| TargetHint {
                        target: t.target.to_string(),
                        selector: t.selector.as_ref().map(ToString::to_string),
                    })
                    .collect(),
                hint: ctx.hint.clone(),
                uri: ctx.uri.clone(),
                candidates: ctx
                    .candidates
                    .iter()
                    .map(|(a, i)| {
                        let inst =
                            self.accounts.get(a).map_or_default(|e| e.instance.id.to_string());
                        format!("vw://{}/{}/{i}", encode_segment(&inst), encode_segment(a.as_str()))
                    })
                    .collect(),
                reason: ctx.reason.clone(),
                mode: ctx.mode,
                command: ctx.command.clone(),
                needs_item_pick: true,
                renders: ctx.renders.clone(),
                helper: ctx.helper.clone(),
                not_found: ctx.not_found.clone(),
                stale_id: ctx.stale_id,
                context: ctx.context.clone(),
                login: ctx.login.is_some(),
                candidates_kind: candidates_kind(&ctx),
            },
            findings: findings.clone(),
            review_state: llm_state,
            review: None,
            deep_available: self.deep_available(llm_req.is_some()),
            deep_state: sesa_ipc::proto::ReviewState::default(),
            deep: None,
            repick: Vec::new(),
        };
        let mut ev = self.ev(AuditKind::ApprovalRequested);
        ev.agent_id = Some(ctx.agent_id);
        ev.caller = Some(ctx.caller.summary());
        ev.detail = Some(format!(
            "{}, targets={}{}{}",
            ctx.uri.as_deref().map_or_else(
                || "item-less request".to_owned(),
                |u| format!(
                    "uri request (host {}, {} matches)",
                    sesa_core::uri_match::host_only(u).unwrap_or_default(),
                    ctx.candidates.len()
                )
            ),
            ctx.targets.iter().map(|t| t.target.as_str()).collect::<Vec<_>>().join(","),
            render_note(&ctx.renders),
            crate::review::audit_note(&findings)
        ));
        self.audit.record(ev);
        self.broker.insert(pending.clone(), EntryKind::PickItem { ctx: Box::new(ctx) });
        let _ = self.events.send(Event::NewApprovalRequest { pending: Box::new(pending) });
        self.schedule_timeout(id);
        self.review_followup(id, &findings, llm_state, llm_req);
        id
    }

    /// Registers a combined multi-part request and notifies approvers.
    #[expect(clippy::too_many_lines, reason = "builds one pending request")]
    pub fn submit_multi(self: &Arc<Self>, ctx: MultiCtx, agent_name: &str) -> RequestId {
        let now = self.clock.now();
        let id = ctx.id;
        let parts: Vec<PendingPart> = ctx
            .parts
            .iter()
            .map(|p| PendingPart {
                item: p.ctx.resolved.clone().into(),
                item_display: Some(p.ctx.display.clone()),
                mapping: p.ctx.req.mapping.clone(),
                grant: p.ctx.grant,
                why: p.covered.is_none().then_some(p.why),
                outside_scope: p.ctx.outside_scope,
            })
            .collect();
        let pick_targets: Vec<TargetHint> = ctx
            .pick
            .iter()
            .flat_map(|p| p.targets.iter())
            .map(|t| TargetHint {
                target: t.target.to_string(),
                selector: t.selector.as_ref().map(ToString::to_string),
            })
            .collect();
        let mut env: Vec<String> = ctx
            .parts
            .iter()
            .flat_map(|p| p.ctx.req.mapping.entries().iter())
            .map(|e| e.target.as_str().to_owned())
            .collect();
        env.extend(pick_targets.iter().map(|t| t.target.clone()));
        let mut hosts: Vec<String> =
            ctx.parts.iter().flat_map(|p| p.ctx.item_hosts.iter().cloned()).collect();
        hosts.sort();
        hosts.dedup();
        let findings = self.review(&crate::review::ReviewInput {
            reason: &ctx.reason,
            command: ctx.command.as_deref(),
            item_hosts: &hosts,
            env_names: &env,
            mode: Some(ctx.mode),
            ..Default::default()
        });
        let llm_state = self.llm_state_for(&findings);
        let llm_req = self.cfg().review.llm.enabled.then(|| {
            let items = ctx.parts.iter().map(|p| p.ctx.display.clone()).collect();
            let fields = ctx
                .parts
                .iter()
                .flat_map(|p| p.ctx.req.mapping.entries().iter())
                .map(|e| e.selector.to_string())
                .collect();
            crate::review::llm::LlmRequest::from_input(
                agent_name,
                &crate::review::ReviewInput {
                    reason: &ctx.reason,
                    command: ctx.command.as_deref(),
                    item_hosts: &hosts,
                    env_names: &env,
                    mode: Some(ctx.mode),
                    ..Default::default()
                },
                items,
                fields,
                &findings,
            )
            .with_vault_hosts()
        });
        let pending = PendingApproval {
            id,
            agent_name: agent_name.to_owned(),
            caller: ctx.caller.clone(),
            created_at: now,
            expires_at: now
                + chrono::Duration::seconds(
                    i64::try_from(self.cfg().policy.approval_timeout_secs)
                        .unwrap_or(i64::MAX / 1000),
                ),
            kind: PendingKind::Multi {
                agent_id: ctx.agent_id,
                needs_item_pick: !pick_targets.is_empty(),
                pick_targets,
                parts,
                hint: ctx.pick.as_ref().and_then(|p| p.hint.clone()),
                reason: ctx.reason.clone(),
                mode: ctx.mode,
                command: ctx.command.clone(),
                renders: ctx.renders.clone(),
                context: self.ssh.exec_context(ctx.agent_id, ctx.command.as_deref(), true),
            },
            findings: findings.clone(),
            review_state: llm_state,
            review: None,
            deep_available: self.deep_available(llm_req.is_some()),
            deep_state: sesa_ipc::proto::ReviewState::default(),
            deep: None,
            repick: self.ssh.repick_options(ctx.agent_id, ctx.command.as_deref()),
        };
        let mut ev = self.ev(AuditKind::ApprovalRequested);
        ev.agent_id = Some(ctx.agent_id);
        ev.caller = Some(ctx.caller.summary());
        ev.detail = Some(format!(
            "multi-part request, {} part(s) ({} need approval){}{}{}",
            ctx.parts.len() + usize::from(ctx.pick.is_some()),
            ctx.parts.iter().filter(|p| p.covered.is_none()).count()
                + usize::from(ctx.pick.is_some()),
            ctx.pick.as_ref().map_or_default(|p| format!(
                ", item-less targets={}",
                p.targets.iter().map(|t| t.target.as_str()).collect::<Vec<_>>().join(",")
            )),
            render_note(&ctx.renders),
            crate::review::audit_note(&findings)
        ));
        self.audit.record(ev);
        self.broker.insert(pending.clone(), EntryKind::Multi { ctx: Box::new(ctx) });
        let _ = self.events.send(Event::NewApprovalRequest { pending: Box::new(pending) });
        self.schedule_timeout(id);
        self.review_followup(id, &findings, llm_state, llm_req);
        id
    }

    /// Registers a pairing request (rate limits are checked by the caller).
    #[expect(
        clippy::too_many_arguments,
        reason = "what one pairing request states, each stored in the pending entry"
    )]
    pub fn submit_pairing(
        self: &Arc<Self>,
        display_name: String,
        public_key: Option<String>,
        project: Option<std::path::PathBuf>,
        agent_type: Option<String>,
        proposed: (Vec<sesa_ipc::proto::ScopeEntryInfo>, Vec<String>),
        relay: Option<sesa_core::model::RelayInfo>,
        workload: Option<sesa_ipc::proto::WorkloadInfo>,
        caller: sesa_core::model::CallerContext,
    ) -> (RequestId, String) {
        let (proposed_info, proposed_unresolved) = proposed;
        let now = self.clock.now();
        let id = RequestId::new();
        let code = pairing_code();
        let fingerprint = relay
            .is_some()
            .then(|| public_key.as_deref().map(sesa_ipc::proto::key_fingerprint))
            .flatten();
        let pending = PendingApproval {
            id,
            agent_name: display_name.clone(),
            caller,
            created_at: now,
            expires_at: now
                + chrono::Duration::seconds(
                    i64::try_from(self.cfg().policy.approval_timeout_secs)
                        .unwrap_or(i64::MAX / 1000),
                ),
            kind: PendingKind::Pairing {
                code: code.clone(),
                project: project.clone(),
                agent_type: agent_type.clone(),
                proposed_scope: proposed_info.clone(),
                proposed_unresolved,
                relay: relay.clone(),
                fingerprint,
                workload: workload.clone(),
            },
            findings: Vec::new(),
            review_state: sesa_ipc::proto::ReviewState::default(),
            review: None,
            deep_available: false,
            deep_state: sesa_ipc::proto::ReviewState::default(),
            deep: None,
            repick: Vec::new(),
        };
        self.broker.insert(
            pending.clone(),
            EntryKind::Pairing {
                display_name,
                public_key,
                project,
                agent_type,
                proposed_scope: proposed_info.into_iter().map(|i| i.entry).collect(),
                relay,
                workload,
            },
        );
        let _ = self.events.send(Event::NewApprovalRequest { pending: Box::new(pending) });
        self.schedule_timeout(id);
        (id, code)
    }

    /// `DecideRepick`: the approver answers the approval of an ssh execution with "choose
    /// another login". The request is withdrawn (the agent side sees a denial with that
    /// reason); the choice is remembered for the destination until the client announces the
    /// execution again, which then asks for the pick (or takes the caller's ssh-agent) and
    /// for a new approval of the command with the new login. The pending approval is never
    /// edited in place: its string binds the login.
    pub fn decide_repick(
        self: &Arc<Self>,
        id: RequestId,
        repick: sesa_ipc::proto::Repick,
    ) -> Response {
        let Some((kind, pending)) = self.broker.open_kind(id) else {
            return err(ErrorCode::NotFound, "no such pending request");
        };
        let (agent_id, command) = match &pending.kind {
            PendingKind::CaptureCommand { agent_id, command, .. } => (*agent_id, command.clone()),
            PendingKind::Access { agent_id, command: Some(c), .. }
            | PendingKind::Multi { agent_id, command: Some(c), .. } => (*agent_id, c.clone()),
            _ => return bad("this request has no ssh login to choose again"),
        };
        if !pending.repick.contains(&repick) || !self.ssh.force_repick(agent_id, &command, repick) {
            return bad("this request does not offer that choice");
        }
        let now = self.clock.now();
        self.broker.resolve_denied(
            id,
            "the approver wants to choose another login for this ssh execution; sesa asks again (repeat the same call if this client does not do it itself)".into(),
            now,
        );
        let mut ev = self.ev(AuditKind::ApprovalDenied);
        ev.detail = Some(format!(
            "repick={}{}",
            repick.what.as_str(),
            repick.hop.map_or_default(|h| format!(" hop={h}"))
        ));
        audit_subject(&mut ev, &kind);
        self.audit.record(ev);
        let _ = self
            .events
            .send(Event::ApprovalResolved { request_id: id, outcome: ApprovalOutcome::Denied });
        Response::Ok
    }

    /// Waits for the decision of an access request and serves the values when approved.
    pub async fn finish_access(self: &Arc<Self>, agent_id: AgentId, id: RequestId) -> Response {
        let Some(rx) = self.broker.subscribe(id, Some(agent_id)) else {
            return err(ErrorCode::NotFound, "unknown request");
        };
        // A picker opened because the named item was not found: without a pick the answer is
        // `not_found` again (ADR 0019).
        let missing = self.broker.not_found_term(id);
        // A `uri:` term is echoed as its host only (URLs may carry tokens).
        let shown = missing.as_deref().map(|t| match t.strip_prefix("uri:") {
            Some(u) => {
                let rest = u.split_once("://").map_or(u, |(_, r)| r);
                let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
                let host = host.rsplit('@').next().unwrap_or_default();
                format!("uri:{host}")
            }
            None => t.to_owned(),
        });
        let not_found = |why: &str| {
            err(
                ErrorCode::NotFound,
                format!(
                    "item \"{}\" was not found and {why}",
                    shown.as_deref().unwrap_or_default()
                ),
            )
        };
        match wait_outcome(rx).await {
            Outcome::Denied if missing.is_some() => {
                not_found("the user did not pick a replacement (denied)")
            }
            Outcome::TimedOut if missing.is_some() => {
                not_found("nobody picked a replacement before the approval timed out")
            }
            Outcome::Denied => Response::AccessDenied {
                reason: self.broker.deny_reason(id).unwrap_or_else(|| "denied by approver".into()),
            },
            Outcome::TimedOut => Response::AccessDenied { reason: "approval timed out".into() },
            Outcome::Approved { grant_id, .. } => match self.broker.claim(id) {
                Some(EntryKind::Access { ctx, .. }) => self.serve_approved(&ctx, grant_id).await,
                Some(EntryKind::MultiApproved { parts, .. }) => self.serve_multi(parts).await,
                Some(EntryKind::CaptureCommand { .. }) => Response::Ok,
                Some(EntryKind::SendDone { agent_id, done }) => {
                    // Drop the URL from the entry: it is delivered once.
                    let mut rest = done.clone();
                    rest.url = None;
                    self.broker.replace_kind(id, EntryKind::SendDone { agent_id, done: rest });
                    done.into_response()
                }
                _ => Response::AccessDenied { reason: "decision was already delivered".into() },
            },
        }
    }

    /// Waits for a pairing decision and hands out the token once.
    pub async fn pair_wait(self: &Arc<Self>, id: RequestId) -> Response {
        let Some(rx) = self.broker.subscribe(id, None) else {
            return err(ErrorCode::NotFound, "unknown pairing request");
        };
        match wait_outcome(rx).await {
            Outcome::Approved { agent_id: Some(agent_id), .. } => {
                match self.broker.take_token(id) {
                    // An empty token marks a pairing with a public key: no bearer secret exists.
                    Some(t) => Response::Paired {
                        agent_id,
                        token: (!t.expose_secret().is_empty())
                            .then(|| SecretValue::new(t.expose_secret())),
                    },
                    None => Response::AccessDenied {
                        reason: "pairing result was already delivered".into(),
                    },
                }
            }
            Outcome::TimedOut => Response::AccessDenied { reason: "pairing timed out".into() },
            _ => Response::AccessDenied { reason: "pairing denied".into() },
        }
    }

    /// Approver decision on a pending request.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of the approver's decision, as `Request::Decide` carries them"
    )]
    #[expect(clippy::too_many_lines, reason = "one dispatch over all request kinds")]
    pub async fn decide(
        self: &Arc<Self>,
        id: RequestId,
        approve: bool,
        duration: GrantDuration,
        renew_secs: Option<u64>,
        mapping: Option<String>,
        bindings: Option<Bindings>,
        note: Option<String>,
        opts: ApproverGrantOpts,
    ) -> Response {
        let Some((kind, pending)) = self.broker.open_kind(id) else {
            return err(ErrorCode::NotFound, "no such pending request");
        };
        let mut opts = opts;
        if pending.caller.remote {
            opts.remote_host = pending.caller.host.clone();
            // A shared relay (ADR 0018): only `once` / short durations, bound to its host.
            if approve && pending.caller.oidc.is_none() {
                let dur = if matches!(kind, EntryKind::Pairing { .. }) {
                    GrantDuration::Once
                } else {
                    duration
                };
                let host = bindings.as_ref().and_then(|b| b.host.as_deref());
                if let Err(m) = self.check_shared_choice(
                    &pending.caller,
                    kind_agent_id(&kind),
                    opts.remote_trust,
                    dur,
                    host,
                ) {
                    return bad(m);
                }
            }
        }
        let now = self.clock.now();
        if !approve {
            self.broker.resolve(id, Outcome::Denied, None, now);
            let use_denied = match &kind {
                EntryKind::Access { ctx, .. } => ctx.confirm.clone(),
                _ => None,
            };
            let mut ev = self.ev(if use_denied.is_some() {
                AuditKind::UseDenied
            } else {
                AuditKind::ApprovalDenied
            });
            if let Some(ci) = &use_denied {
                ev.grant_id = Some(ci.grant_id);
                ev.detail = Some(format!("reason={}", ci.reason.as_str()));
            }
            audit_subject(&mut ev, &kind);
            self.audit.record(ev);
            let _ = self
                .events
                .send(Event::ApprovalResolved { request_id: id, outcome: ApprovalOutcome::Denied });
            return Response::Ok;
        }
        let _op = self.op_lock.lock().await;
        let cfg = self.cfg();
        if let Some(r) = renew_secs
            && let Err(e) = cfg.policy.check_renew(r)
        {
            return bad(e.to_string());
        }
        // A relay pairing has its own level (`relay_trust`); the override is for agents.
        let want_trust = opts.remote_trust.filter(|_| {
            pending.caller.remote && !matches!(&kind, EntryKind::Pairing { relay: Some(_), .. })
        });
        let result = match &kind {
            EntryKind::Pairing {
                display_name,
                public_key,
                project,
                agent_type,
                proposed_scope,
                relay,
                workload,
            } => {
                let secs = renew_secs.unwrap_or(cfg.policy.default_renew_secs);
                // Key pairing: the bearer hash belongs to a token that is generated and dropped,
                // so no bearer secret for this agent exists anywhere.
                let token = AgentToken::generate();
                let token_hash = (public_key.is_none() && workload.is_none()).then(|| token.hash());
                let agent = Agent {
                    id: AgentId::new(),
                    display_name: display_name.clone(),
                    renew_interval_secs: secs,
                    token_hash,
                    // A relay is a transport identity: its "lease" never matters.
                    lease_expires_at: if relay.is_some() {
                        now + chrono::Duration::days(36_500)
                    } else {
                        now + chrono::Duration::seconds(
                            i64::try_from(secs).unwrap_or(i64::MAX / 1000),
                        )
                    },
                    created_at: now,
                    bindings: {
                        // An agent paired through a relay is bound to the relay host.
                        let mut b = new_bindings(bindings, &opts);
                        // Agent-level project binding: the agent works only below its project.
                        if b.cwd_prefix.is_none() {
                            b.cwd_prefix.clone_from(project);
                        }
                        // A workload is not tied to the host of its first job (runners come
                        // and go): its grants are bound to hosts and claims instead.
                        if workload.is_some() {
                            b.host = Some(sesa_core::model::HOST_ANY.to_owned());
                            b.claims.clear();
                        }
                        b
                    },
                    project: project.clone(),
                    agent_type: agent_type
                        .clone()
                        .or_else(|| relay.is_some().then(|| "relay".to_owned())),
                    relay: relay.clone().map(|mut r| {
                        r.trust = Some(
                            opts.relay_trust
                                .or_else(|| self.hub.trust_for_pid(pending.caller.pid))
                                .unwrap_or(sesa_core::model::RelayTrust::Shared),
                        );
                        r
                    }),
                    scope: sesa_core::scope::SearchScope {
                        entries: opts.scope.clone().unwrap_or_else(|| proposed_scope.clone()),
                        ..Default::default()
                    },
                    auth: match (public_key, workload) {
                        (_, Some(w)) => AgentAuthKind::Oidc {
                            issuer: w.issuer.clone(),
                            identity: w.identity.clone(),
                        },
                        (Some(k), None) => AgentAuthKind::Ed25519 { public_key: k.clone() },
                        (None, None) => AgentAuthKind::BearerToken,
                    },
                    remote_trust: None,
                };
                if let Err(e) = self.store.put_agent(&agent) {
                    return crate::internal(&e);
                }
                let hub_gateway = relay
                    .is_some()
                    .then(|| self.hub.note_relay(&self.state_dir, pending.caller.pid, agent.id))
                    .flatten();
                let mut ev = self.ev(AuditKind::AgentPaired);
                ev.agent_id = Some(agent.id);
                ev.detail = Some(
                    format!(
                        "name={} auth={} scope_entries={}{}{}",
                        agent.display_name,
                        agent.auth.label(),
                        agent.scope.entries.len(),
                        agent
                            .project
                            .as_ref()
                            .map_or_default(|p| format!(" project={}", p.display())),
                        hub_gateway.map_or_default(|g| format!(" hub_gateway={g}"))
                    ) + &agent
                        .relay
                        .as_ref()
                        .and_then(|r| r.trust)
                        .map_or_default(|t| format!(" relay_trust={t}")),
                );
                self.audit.record(ev);
                let bearer = if public_key.is_some() || workload.is_some() {
                    String::new()
                } else {
                    token.expose().to_owned()
                };
                (
                    Outcome::Approved { grant_id: None, agent_id: Some(agent.id) },
                    Some(SecretString::from(bearer)),
                )
            }
            EntryKind::Access { ctx, why } => {
                match self.approve_access(
                    ctx, *why, duration, renew_secs, mapping, bindings, note, opts, now,
                ) {
                    Ok(o) => (o, None),
                    Err(r) => return r,
                }
            }
            EntryKind::PickItem { ctx } if ctx.login.is_some() => {
                // The choice of a key or password login for `ssh_exec` (ADR 0038, X3): it is
                // only remembered for the next call of the agent. No grant, no value; the
                // command itself is approved separately.
                let Some(login) = &ctx.login else {
                    return bad("not a login pick");
                };
                if opts.extend_grant.is_some() {
                    return bad("a login pick creates no grant to extend");
                }
                let groups = decision_groups(&opts, mapping.as_deref());
                let acs = match self.pick_groups_to_ctxs(ctx, groups).await {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let [ac] = acs.as_slice() else {
                    return bad("pick exactly one item");
                };
                let listed = if login.kind == LoginKind::Key {
                    ctx.candidates.is_empty()
                        || ctx.candidates.iter().any(|(a, i)| *a == ac.account && *i == ac.item_id)
                } else {
                    let uris = self.item_uris(&ac.account, ac.item_id).await;
                    crate::sshagent::login::lists_host(&uris, &login.hostname, login.port)
                };
                if !listed {
                    let mut ev = self.ev(AuditKind::ApprovalGranted);
                    ev.agent_id = Some(ctx.agent_id);
                    ev.item = Some(ac.display.clone());
                    ev.detail = Some(format!(
                        "login choice for {}:{}; the chosen item does not list this host",
                        login.hostname.chars().filter(|c| !c.is_control()).collect::<String>(),
                        login.port
                    ));
                    self.audit.record(ev);
                }
                self.ssh.record_pick(ctx.agent_id, login, ac.account.clone(), ac.item_id, now);
                self.broker.replace_kind(
                    id,
                    EntryKind::CaptureCommand { agent_id: ctx.agent_id, command: String::new() },
                );
                (Outcome::Approved { grant_id: None, agent_id: None }, None)
            }
            EntryKind::PickItem { ctx } => {
                let groups = decision_groups(&opts, mapping.as_deref());
                let acs = match self.pick_groups_to_ctxs(ctx, groups).await {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let why = ApprovalReason::NoGrant;
                for ac in &acs {
                    if let Err(r) = self.precheck(ac, why, duration, note.as_deref()) {
                        return r;
                    }
                }
                if acs.len() == 1 {
                    let ac = acs.into_iter().next().unwrap_or_else(|| unreachable!());
                    match self.approve_access(
                        &ac, why, duration, renew_secs, None, bindings, note, opts, now,
                    ) {
                        Ok(o) => {
                            self.broker
                                .replace_kind(id, EntryKind::Access { ctx: Box::new(ac), why });
                            (o, None)
                        }
                        Err(r) => return r,
                    }
                } else {
                    let mut parts = Vec::new();
                    for ac in acs {
                        match self.approve_access(
                            &ac,
                            why,
                            duration,
                            renew_secs,
                            None,
                            bindings.clone(),
                            note.clone(),
                            opts.clone(),
                            now,
                        ) {
                            Ok(Outcome::Approved { grant_id, .. }) => parts.push((ac, grant_id)),
                            Ok(_) => unreachable!(),
                            Err(r) => return r,
                        }
                    }
                    self.broker.replace_kind(
                        id,
                        EntryKind::MultiApproved { agent_id: ctx.agent_id, parts },
                    );
                    (Outcome::Approved { grant_id: None, agent_id: None }, None)
                }
            }
            EntryKind::Multi { ctx } => {
                if opts.extend_grant.is_some() {
                    return bad("extending a grant is not supported for multi-part requests");
                }
                if mapping.is_some() && ctx.pick.is_none() {
                    return bad("a narrowed mapping is not supported for multi-part requests");
                }
                let picks = match &ctx.pick {
                    Some(p) => {
                        let groups = decision_groups(&opts, mapping.as_deref());
                        match self.pick_groups_to_ctxs(p, groups).await {
                            Ok(c) => c,
                            Err(r) => return r,
                        }
                    }
                    None if opts.item.is_some() || !opts.groups.is_empty() => {
                        return bad("this request has no item-less targets to pick an item for");
                    }
                    None => Vec::new(),
                };
                if let Err(r) = check_unique_targets(
                    ctx.parts
                        .iter()
                        .map(|p| &p.ctx.req.mapping)
                        .chain(picks.iter().map(|c| &c.req.mapping)),
                ) {
                    return r;
                }
                for p in ctx.parts.iter().filter(|p| p.covered.is_none()) {
                    if let Err(r) = self.precheck(&p.ctx, p.why, duration, note.as_deref()) {
                        return r;
                    }
                }
                for ac in &picks {
                    if let Err(r) =
                        self.precheck(ac, ApprovalReason::NoGrant, duration, note.as_deref())
                    {
                        return r;
                    }
                }
                let mut parts: Vec<(AccessCtx, Option<GrantId>)> = Vec::new();
                for p in &ctx.parts {
                    if let Some(g) = p.covered {
                        parts.push((p.ctx.clone(), Some(g)));
                        continue;
                    }
                    match self.approve_access(
                        &p.ctx,
                        p.why,
                        duration,
                        renew_secs,
                        None,
                        bindings.clone(),
                        note.clone(),
                        opts.clone(),
                        now,
                    ) {
                        Ok(Outcome::Approved { grant_id, .. }) => {
                            parts.push((p.ctx.clone(), grant_id));
                        }
                        Ok(_) => unreachable!(),
                        Err(r) => return r,
                    }
                }
                for ac in picks {
                    match self.approve_access(
                        &ac,
                        ApprovalReason::NoGrant,
                        duration,
                        renew_secs,
                        None,
                        bindings.clone(),
                        note.clone(),
                        opts.clone(),
                        now,
                    ) {
                        Ok(Outcome::Approved { grant_id, .. }) => parts.push((ac, grant_id)),
                        Ok(_) => unreachable!(),
                        Err(r) => return r,
                    }
                }
                self.broker
                    .replace_kind(id, EntryKind::MultiApproved { agent_id: ctx.agent_id, parts });
                (Outcome::Approved { grant_id: None, agent_id: None }, None)
            }
            EntryKind::CaptureCommand { agent_id, command } => {
                match self.approve_capture_command(
                    id, *agent_id, command, duration, renew_secs, bindings, note, opts, now,
                ) {
                    Ok(o) => (o, None),
                    Err(r) => return r,
                }
            }
            EntryKind::MultiApproved { .. } | EntryKind::SendDone { .. } => {
                return err(ErrorCode::Conflict, "request is already decided");
            }
            EntryKind::Send { .. } => {
                return bad("a send request is approved with decide_send (it needs limits)");
            }
        };
        if let Some(t) = want_trust {
            let subject = match &result.0 {
                Outcome::Approved { agent_id: Some(a), .. } => Some(*a),
                _ => kind_agent_id(&kind),
            };
            if let Some(a) = subject
                && let Err((code, m)) = self.store_remote_trust(a, Some(t))
            {
                return err(code, m);
            }
        }
        self.broker.resolve(id, result.0, result.1, now);
        let _ = self
            .events
            .send(Event::ApprovalResolved { request_id: id, outcome: ApprovalOutcome::Approved });
        Response::Ok
    }

    /// Approves a capture-only command: once (no grant) or remembered as an `exec` grant
    /// with a command pattern. Never grants access to a secret.
    #[expect(
        clippy::too_many_arguments,
        reason = "the request and the approver's decision inputs; one caller"
    )]
    #[expect(clippy::needless_pass_by_value, reason = "takes over the approver's decision inputs")]
    fn approve_capture_command(
        &self,
        request_id: RequestId,
        agent_id: AgentId,
        command: &str,
        duration: GrantDuration,
        renew_secs: Option<u64>,
        bindings: Option<Bindings>,
        note: Option<String>,
        opts: ApproverGrantOpts,
        now: DateTime<Utc>,
    ) -> Result<Outcome, Response> {
        let cfg = self.cfg();
        let Some(mut agent) = self.store.agent(agent_id).ok().flatten() else {
            return Err(err(ErrorCode::NotFound, "the requesting agent no longer exists"));
        };
        if duration != GrantDuration::Once && sesa_core::model::is_passkey_create_command(command) {
            return Err(bad(
                "a passkey registration can only be approved once (it is never remembered)",
            ));
        }
        // A host key discovery (J1) learns one key and runs nothing: it is approved once, never
        // remembered.
        if duration != GrantDuration::Once && sesa_core::model::is_discovery_command(command) {
            return Err(bad(
                "a host key discovery can only be approved once (it is never remembered)",
            ));
        }
        let remember = duration != GrantDuration::Once;
        let mut pattern = None;
        if remember {
            cfg.policy.check_duration(duration).map_err(|e| bad(e.to_string()))?;
            let p = crate::access::clean_pattern(opts.command_pattern.clone())?;
            pattern = Some(match p {
                Some(p) => p,
                None if command.contains(['*', '?']) => {
                    return Err(bad(
                        "the command contains wildcard characters; give an explicit command pattern",
                    ));
                }
                None if command.len() > MAX_COMMAND_PATTERN || command.contains(['\n', '\r']) => {
                    return Err(bad(
                        "the command is too long or has several lines; give an explicit command pattern",
                    ));
                }
                None => command.to_owned(),
            });
            if let Some(p) = &pattern
                && !sesa_core::model::command_pattern_match(p, command)
            {
                return Err(bad("the command pattern does not match the requested command"));
            }
        }
        if let Some(r) = renew_secs {
            agent.renew_interval_secs = r;
        }
        if now >= agent.lease_expires_at || renew_secs.is_some() {
            sesa_core::policy::renew(&mut agent, now);
            self.store.put_agent(&agent).map_err(|e| crate::internal(&e))?;
        }
        let mut grant_id = None;
        if let Some(pattern) = pattern {
            let (once, expires_at) = crate::access::duration_parts(duration, now);
            let (item, mapping) = Grant::exec_placeholder();
            let grant = Grant {
                id: GrantId::new(),
                agent_id,
                item,
                mapping,
                reason: note.clone().unwrap_or_else(|| "capture-only command".to_owned()),
                granted_at: now,
                granted_by: "approver".to_owned(),
                expires_at,
                once,
                uses: 0,
                last_access_at: None,
                bindings: new_bindings(bindings, &opts),
                status: GrantStatus::Active,
                output_mode: sesa_core::model::OutputMode::Masked,
                command_pattern: Some(pattern.clone()),
                command_exact: None,
                secret_id: None,
                kind: sesa_core::model::GrantKind::Exec,
                confirm_each_use: false,
                rev: 0,
            };
            self.store.put_grant(&grant).map_err(|e| crate::store_err(&e))?;
            let mut ev = self.ev(AuditKind::ApprovalGranted);
            ev.agent_id = Some(agent_id);
            ev.grant_id = Some(grant.id);
            ev.detail = Some(format!("capture_command remembered pattern={pattern}"));
            self.audit.record(ev);
            let _ =
                self.events.send(Event::GrantChanged { grant_id: grant.id, status: grant.status });
            grant_id = Some(grant.id);
        } else {
            let mut ev = self.ev(AuditKind::ApprovalGranted);
            ev.agent_id = Some(agent_id);
            ev.detail = Some(format!("capture_command once request={request_id}"));
            self.audit.record(ev);
        }
        Ok(Outcome::Approved { grant_id, agent_id: None })
    }

    /// Applies an approved access decision: creates or extends the grant.
    #[expect(
        clippy::too_many_arguments,
        reason = "the request and the approver's decision inputs, passed on from `decide`"
    )]
    #[expect(clippy::too_many_lines, reason = "one approval transaction")]
    #[expect(clippy::needless_pass_by_value, reason = "takes over the approver's decision inputs")]
    fn approve_access(
        &self,
        ctx: &AccessCtx,
        why: ApprovalReason,
        duration: GrantDuration,
        renew_secs: Option<u64>,
        mapping: Option<String>,
        bindings: Option<Bindings>,
        note: Option<String>,
        opts: ApproverGrantOpts,
        now: DateTime<Utc>,
    ) -> Result<Outcome, Response> {
        let cfg = self.cfg();
        let mut command_pattern = crate::access::clean_pattern(opts.command_pattern.clone())?;
        if let Some(info) = &ctx.ssh {
            // ssh signature requests are approved as they are: the field stays `ssh.sign` and a
            // host pattern must fit the request it is approved for.
            if mapping.is_some() {
                return Err(bad("the fields of an ssh signature request cannot be changed"));
            }
            if let Some(p) = &command_pattern
                && !sesa_core::model::command_pattern_match(p, &info.command)
            {
                return Err(bad("the host pattern does not match this request"));
            }
            // A signature on a forwarded agent (ADR 0038, F1) without a verified onward host key
            // (no session-bind) can only be approved once: nothing but the client-reported
            // destination name would bind a remembered grant.
            if info.forwarded_via.is_some()
                && info.host_key.is_none()
                && !matches!(duration, GrantDuration::Once)
            {
                return Err(bad(
                    "a forwarded signature request without a verified onward host key can only be approved once",
                ));
            }
            // With a host key a remembered grant is bound to the forwarding destination and that
            // key, never "any use": a grant without a pattern would not serve it anyway.
            if command_pattern.is_none()
                && !matches!(duration, GrantDuration::Once)
                && let Some(via) = &info.forwarded_via
            {
                command_pattern = Some(format!(
                    "{} {via} * {}",
                    sesa_core::model::FORWARDED_SIGN_VERB,
                    info.host_key.as_deref().unwrap_or("*")
                ));
            }
            // The host name is only reported by a relay (ADR 0022): a remembered grant without an
            // explicit pattern is bound to the verified host KEY, never to the unverified name.
            if command_pattern.is_none()
                && info.host_reported
                && !matches!(duration, GrantDuration::Once)
                && let Some(k) = &info.host_key
            {
                command_pattern = Some(format!("ssh-sign * {k}"));
            }
        }
        if let Some(pk) = &ctx.passkey {
            if mapping.is_some() || opts.extend_grant.is_some() {
                return Err(bad("a passkey request cannot be changed or merged into a grant"));
            }
            let cmd = ctx.req.command.as_deref().unwrap_or_default();
            match &command_pattern {
                Some(p)
                    if !(sesa_core::model::is_passkey_get_command(p)
                        && sesa_core::model::command_pattern_match(p, cmd)) =>
                {
                    return Err(bad(
                        "a passkey grant needs a `passkey-get <rp_id> <origin>` pattern that covers the request",
                    ));
                }
                Some(_) => {}
                // A remembered approval covers later sign-ins at the same relying party.
                None => {
                    command_pattern = Some(if matches!(duration, GrantDuration::Once) {
                        cmd.to_owned()
                    } else {
                        format!("{} {} *", sesa_core::model::PASSKEY_GET_VERB, pk.info.rp_id)
                    });
                }
            }
        }
        // The glob has no escaping: a pattern that is the raw command line of a command with
        // `*` / `?` would also cover other commands (defence in depth against frontends that
        // offer "exactly this command").
        if ctx.ssh.is_none()
            && let (Some(p), Some(cmd)) = (&command_pattern, ctx.req.command.as_deref())
            && p == cmd.trim()
            && p.contains(['*', '?'])
        {
            return Err(bad(
                "the command contains wildcard characters; give an explicit command pattern",
            ));
        }
        let once = matches!(duration, GrantDuration::Once) && opts.extend_grant.is_none();
        let command_exact = command_binding(ctx, why, command_pattern.as_deref(), once)?;
        if why == ApprovalReason::ConfirmUse {
            // A light confirmation of one use (I1): no grant is created or changed, no lease
            // is renewed, no duration applies. The request is re-evaluated when it is served.
            if mapping.is_some() || opts.extend_grant.is_some() {
                return Err(bad("a use confirmation cannot be narrowed or extended"));
            }
            let Some(ci) = &ctx.confirm else {
                return Err(err(ErrorCode::Internal, "confirmation without a grant"));
            };
            let live = self
                .store
                .grant(ci.grant_id)
                .map_err(|e| crate::internal(&e))?
                .is_some_and(|g| crate::store::is_live(&g, now));
            if !live {
                return Err(err(
                    ErrorCode::Conflict,
                    "the grant is no longer valid (revoked, expired or used up)",
                ));
            }
            let mut ev = self.ev(AuditKind::UseConfirmed);
            ev.agent_id = Some(ctx.req.agent_id);
            ev.grant_id = Some(ci.grant_id);
            ev.item = Some(ctx.display.clone());
            ev.caller = Some(ctx.req.caller.summary());
            ev.detail = Some(format!("reason={}", ci.reason.as_str()));
            self.audit.record(ev);
            return Ok(Outcome::Approved { grant_id: None, agent_id: None });
        }
        let verify = ctx.verify.is_some();
        if verify && (mapping.is_some() || opts.extend_grant.is_some()) {
            return Err(bad(
                "a compare-only request cannot be narrowed or merged into another grant",
            ));
        }
        let Some(mut agent) = self.store.agent(ctx.req.agent_id).ok().flatten() else {
            return Err(err(ErrorCode::NotFound, "the requesting agent no longer exists"));
        };
        let renewing = why == ApprovalReason::LeaseExpired;
        if !renewing {
            if ctx.reprompt && note.as_deref() != Some(REPROMPT_NOTE) {
                return Err(bad(format!(
                    "item requires a master password re-prompt; approve with note \"{REPROMPT_NOTE}\""
                )));
            }
            cfg.policy.check_duration(duration).map_err(|e| bad(e.to_string()))?;
            if ctx.req.caller.oidc.is_some() {
                check_workload_duration(duration, cfg.oidc.max_grant_secs)?;
            }
        }
        let new_mapping = match mapping {
            Some(s) => {
                let m = Mapping::parse_with_prefix(&s, Some(&env_slug(&ctx.display)))
                    .map_err(|e| bad(format!("invalid mapping: {e}")))?;
                if m.touches_agent_field() {
                    return Err(bad("mapping must not include agent_* fields"));
                }
                m
            }
            None => ctx.req.mapping.clone(),
        };
        if let Some(r) = renew_secs {
            agent.renew_interval_secs = r;
        }
        let was_expired = now >= agent.lease_expires_at;
        if was_expired || renew_secs.is_some() {
            sesa_core::policy::renew(&mut agent, now);
        }
        self.store.put_agent(&agent).map_err(|e| crate::internal(&e))?;
        if was_expired {
            let mut ev = self.ev(AuditKind::LeaseRenewed);
            ev.agent_id = Some(agent.id);
            self.audit.record(ev);
        }
        let mut grant_id = None;
        if renewing {
            let mut ev = self.ev(AuditKind::ApprovalGranted);
            ev.agent_id = Some(agent.id);
            ev.item = Some(ctx.display.clone());
            ev.detail = Some("lease renewed".to_owned());
            self.audit.record(ev);
        } else {
            // By default an approval creates a new, independent grant; only an explicit
            // choice of the approver extends one of the agent's existing grants.
            let existing = match opts.extend_grant {
                Some(gid) => {
                    let g = self.store.grant(gid).map_err(|e| crate::internal(&e))?.filter(|g| {
                        g.agent_id == agent.id
                            && matches!(g.status, GrantStatus::Active | GrantStatus::Expired)
                            && g.item.item_ref.account == ctx.resolved.account
                            && g.item.item_ref.item == ctx.resolved.item
                    });
                    match g {
                        Some(g) => Some(g),
                        None => {
                            return Err(bad(
                                "grant to extend not found (it must be an active grant of this agent on the same item)",
                            ));
                        }
                    }
                }
                None => None,
            };
            let (once, expires_at) = crate::access::duration_parts(duration, now);
            let extend_before = existing.as_ref().map(|g| (g.expires_at, g.once));
            let (grant, extended) = match existing {
                Some(mut g) => {
                    // The approver changes the grant: a new generation (ADR 0039).
                    g.rev += 1;
                    g.mapping = merge_mappings(&g.mapping, &new_mapping);
                    g.reason.clone_from(&ctx.req.reason);
                    g.once = once;
                    g.expires_at = expires_at;
                    if let Some(b) = bindings {
                        // Only what the approver set; the rest of the grant stays as it was.
                        if b.cwd_prefix.is_some() {
                            g.bindings.cwd_prefix = b.cwd_prefix;
                        }
                        if b.anchor_exe.is_some() {
                            g.bindings.anchor_exe = b.anchor_exe;
                        }
                        if b.host.is_some() {
                            g.bindings.host = b.host;
                        }
                        if let Some(c) =
                            b.container.and_then(sesa_core::container::ContainerBinding::normalized)
                        {
                            g.bindings.container = Some(c);
                        }
                        if !b.claims.is_empty() {
                            g.bindings.claims = b.claims;
                        }
                    }
                    // The approver's explicit choice replaces the previous one.
                    g.output_mode = opts.output_mode;
                    g.command_pattern.clone_from(&command_pattern);
                    // an extension follows the pattern rules: no exact binding
                    g.command_exact = None;
                    // An extension never clears the flag; it can only be set here.
                    g.confirm_each_use = g.confirm_each_use || opts.confirm_each_use;
                    g.status = GrantStatus::Active;
                    (g, true)
                }
                None => (
                    Grant {
                        id: GrantId::new(),
                        agent_id: agent.id,
                        item: ResolvedItem {
                            item_ref: ctx.resolved.clone(),
                            display_name: ctx.display.clone(),
                        },
                        mapping: new_mapping,
                        reason: ctx.req.reason.clone(),
                        granted_at: now,
                        granted_by: "approver".to_owned(),
                        expires_at,
                        once,
                        uses: 0,
                        last_access_at: None,
                        bindings: {
                            let mut b = new_bindings(bindings, &opts);
                            // A workload's grant is bound to claims: the approver's edit, else
                            // the proposal from the presented token (ADR 0029).
                            if let Some(o) = &ctx.req.caller.oidc
                                && b.claims.is_empty()
                            {
                                b.claims = sesa_core::oidc::proposed_constraints(&o.claims);
                            }
                            b
                        },
                        status: GrantStatus::Active,
                        output_mode: if verify {
                            sesa_core::model::OutputMode::default()
                        } else {
                            opts.output_mode
                        },
                        command_pattern: if verify { None } else { command_pattern.clone() },
                        command_exact,
                        secret_id: None,
                        // Approved as "compare only": never usable for reads (ADR 0019).
                        kind: if verify {
                            sesa_core::model::GrantKind::Verify
                        } else {
                            sesa_core::model::GrantKind::Secret
                        },
                        confirm_each_use: opts.confirm_each_use,
                        rev: 0,
                    },
                    false,
                ),
            };
            self.store.put_grant(&grant).map_err(|e| crate::store_err(&e))?;
            if extended && let Some(w) = extend_before {
                // An extension bumped the generation and may have changed anything (expiry,
                // output mode, pattern, bindings, confirm flag): an older row with the looser
                // settings must not come back after a restart (ADR 0039).
                self.queue_revocation(&grant, w.0);
            }
            let mut ev = self.ev(AuditKind::ApprovalGranted);
            ev.agent_id = Some(agent.id);
            ev.grant_id = Some(grant.id);
            ev.item = Some(ctx.display.clone());
            ev.detail = Some(format!(
                "fields={}{}{}{}",
                grant.mapping,
                if extended { " (extended)" } else { "" },
                if verify { " (compare only)" } else { "" },
                if ctx.outside_scope {
                    " (outside the agent's search scope, approved anyway)"
                } else {
                    ""
                }
            ));
            self.audit.record(ev);
            let _ =
                self.events.send(Event::GrantChanged { grant_id: grant.id, status: grant.status });
            grant_id = Some(grant.id);
        }
        Ok(Outcome::Approved { grant_id, agent_id: None })
    }
}

/// Command binding of a grant-making approval of a command: a pattern must cover the command
/// itself (else the approved request would not be served). An ssh/scp string needs a binding,
/// because an unbound grant never serves it (ADR 0038), not even once: a `once` approval without
/// a pattern is bound to exactly that command line (returned, compared literally); anything else
/// needs a pattern.
fn command_binding(
    ctx: &AccessCtx,
    why: ApprovalReason,
    pattern: Option<&str>,
    once: bool,
) -> Result<Option<String>, Response> {
    if ctx.ssh.is_some()
        || ctx.verify.is_some()
        || matches!(why, ApprovalReason::ConfirmUse | ApprovalReason::LeaseExpired)
    {
        return Ok(None);
    }
    let Some(cmd) = ctx.req.command.as_deref().map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    match pattern {
        Some(p) if !sesa_core::model::command_pattern_match(p, cmd) => {
            Err(bad("the command pattern does not cover the requested command"))
        }
        None if sesa_core::model::is_ssh_command_string(cmd) => {
            if once {
                Ok(Some(cmd.to_owned()))
            } else {
                Err(bad("an ssh approval needs a host or command pattern"))
            }
        }
        _ => Ok(None),
    }
}

/// A grant of a workload agent is limited by `[oidc] max_grant` (never unlimited).
fn check_workload_duration(d: GrantDuration, max_secs: u64) -> Result<(), Response> {
    let ok = match d {
        GrantDuration::Once => true,
        GrantDuration::For(s) => s <= max_secs,
        GrantDuration::Unlimited => false,
    };
    if ok {
        Ok(())
    } else {
        Err(bad(format!(
            "grants of CI workloads are limited to {} (`[oidc] max_grant`)",
            sesa_core::duration::format_secs(max_secs)
        )))
    }
}

/// The approver's item choices of a decision as groups (`groups`, else the single
/// `item` + `mapping`).
fn decision_groups(opts: &ApproverGrantOpts, mapping: Option<&str>) -> Vec<(String, String)> {
    if !opts.groups.is_empty() {
        return opts
            .groups
            .iter()
            .map(|g: &PickGroup| (g.item.clone(), g.mapping.clone()))
            .collect();
    }
    match (&opts.item, mapping) {
        (Some(i), Some(m)) => vec![(i.clone(), m.to_owned())],
        _ => Vec::new(),
    }
}

/// Explicit target names must be unique across the mappings of a multi-part request
/// (`*` wildcards expand later and are checked when the values arrive).
pub(crate) fn check_unique_targets<'a>(
    mappings: impl Iterator<Item = &'a Mapping>,
) -> Result<(), Response> {
    let mut seen = std::collections::HashSet::new();
    for m in mappings {
        for e in m.entries() {
            if e.selector == sesa_core::selector::FieldSelector::All {
                continue;
            }
            if !seen.insert(e.target.as_str().to_owned()) {
                return Err(bad(format!(
                    "environment target {} appears more than once in the request",
                    e.target
                )));
            }
        }
    }
    Ok(())
}

impl Inner {
    /// Checks the approver-independent conditions of approving `ctx` (so a multi-part
    /// approval fails before it creates any grant).
    fn precheck(
        &self,
        ctx: &AccessCtx,
        why: ApprovalReason,
        duration: GrantDuration,
        note: Option<&str>,
    ) -> Result<(), Response> {
        if why == ApprovalReason::LeaseExpired {
            return Ok(());
        }
        if ctx.reprompt && note != Some(REPROMPT_NOTE) {
            return Err(bad(format!(
                "item \"{}\" requires a master password re-prompt; approve with note \"{REPROMPT_NOTE}\"",
                ctx.display
            )));
        }
        self.cfg().policy.check_duration(duration).map_err(|e| bad(e.to_string()))
    }

    /// Validates the approver's choice for an item-less request (one or several `(item,
    /// mapping)` groups) and turns each group into the access context of an ordinary approval.
    /// Every requested target must be mapped in exactly one group.
    #[expect(clippy::too_many_lines, reason = "one linear check of every chosen group")]
    async fn pick_groups_to_ctxs(
        &self,
        p: &PickCtx,
        groups: Vec<(String, String)>,
    ) -> Result<Vec<AccessCtx>, Response> {
        if groups.is_empty() {
            return Err(bad(
                "this request needs an item and a mapping (item + mapping in the decision)",
            ));
        }
        let mut out = Vec::new();
        let mut mapped: Vec<String> = Vec::new();
        for (item, mapping) in &groups {
            let input: sesa_core::item_ref::ItemRefInput =
                item.parse().map_err(|e| bad(format!("invalid item reference: {e}")))?;
            let (account, backend, summary, resolved) = match self.resolve_item(input).await {
                Ok(r) => r,
                Err(Response::AccessDenied { reason }) => {
                    return Err(err(ErrorCode::Locked, reason));
                }
                Err(r) => return Err(r),
            };
            let outside_scope = self.outside_scope(p.agent_id, &account, summary.id).await;
            // The candidates of a login pick only rank (the approver knows which item holds
            // the password); an agent's `uri:` request stays limited to its matches.
            if p.login.is_none()
                && !p.candidates.is_empty()
                && !p.candidates.iter().any(|(a, i)| *a == account && *i == summary.id)
            {
                return Err(bad(format!(
                    "the item does not match the requested URI; pick one of the {} matching items",
                    p.candidates.len()
                )));
            }
            if p.login.as_ref().is_some_and(|l| l.kind != LoginKind::Key)
                && summary.kind != ItemKind::Login
            {
                return Err(bad("pick a login item: its password is used for this login"));
            }
            let m = Mapping::parse_with_prefix(mapping, Some(&env_slug(&summary.name)))
                .map_err(|e| bad(format!("invalid mapping: {e}")))?;
            if m.touches_agent_field() {
                return Err(bad("mapping must not include agent_* fields"));
            }
            let has_passkey = m.selectors().any(|s| *s == FieldSelector::Passkey);
            if has_passkey != p.passkey.is_some() {
                return Err(bad("the passkey field is only used for passkey sign-ins"));
            }
            crate::access::check_fields(&m, &summary).map_err(bad)?;
            if let Some(pk) = &p.passkey {
                crate::passkey::check_pick(&backend, &summary, pk).await?;
            }
            let passkey = p.passkey.clone().map(|mut pk| {
                pk.info.item_name.clone_from(&summary.name);
                pk
            });
            if let Some(e) =
                m.entries().iter().find(|e| !p.targets.iter().any(|t| t.target == e.target))
            {
                return Err(bad(format!("target {} was not requested by the agent", e.target)));
            }
            for e in m.entries() {
                if mapped.iter().any(|t| t == e.target.as_str()) {
                    return Err(bad(format!(
                        "target {} is mapped more than once in the decision",
                        e.target
                    )));
                }
                mapped.push(e.target.as_str().to_owned());
            }
            out.push(AccessCtx {
                req: AccessRequest {
                    id: p.id,
                    agent_id: p.agent_id,
                    item: resolved.clone().into(),
                    mapping: m,
                    reason: p.reason.clone(),
                    mode: p.mode,
                    caller: p.caller.clone(),
                    created_at: p.created_at,
                    command: p.command.clone(),
                },
                account,
                item_id: summary.id,
                resolved,
                display: summary.name,
                reprompt: summary.reprompt,
                dry_run: p.dry_run,
                grant: None,
                renders: p.renders.clone(),
                ssh: None,
                helper: p.helper.clone(),
                outside_scope,
                verify: None,
                confirm: None,
                item_hosts: Vec::new(),
                passkey,
            });
        }
        for t in &p.targets {
            if !mapped.iter().any(|m| m == t.target.as_str()) {
                return Err(bad(format!(
                    "target {} of the request is not mapped to a field",
                    t.target
                )));
            }
        }
        Ok(out)
    }
}

/// What the candidates of an item-less request are (`None`: there are none).
fn candidates_kind(ctx: &PickCtx) -> Option<CandidatesKind> {
    if ctx.candidates.is_empty() {
        return None;
    }
    Some(if ctx.passkey.is_some() {
        CandidatesKind::Passkey
    } else if ctx.login.as_ref().is_some_and(|l| l.kind == LoginKind::Key) {
        CandidatesKind::SshKeys
    } else if ctx.uri.is_some() {
        CandidatesKind::UriMatches
    } else {
        CandidatesKind::SameName
    })
}

/// Six characters without look-alikes, shown to compare the pairing on both sides.
fn pairing_code() -> String {
    use rand::RngExt;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rng();
    (0..6).map(|_| char::from(ALPHABET[rng.random_range(0..ALPHABET.len())])).collect()
}
