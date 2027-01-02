//! Access flow: resolve item, evaluate policy, serve values or start an approval.

use std::sync::Arc;

use sesa_backend::{BackendError, BackendStatus, ItemSummary, VaultBackend};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::RequestId;
use sesa_core::ids::{AccountId, AgentId, GrantId, InstanceId};
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput, VaultScope};
use sesa_core::mapping::{Mapping, auto_target, env_slug};
use sesa_core::model::{
    AccessMode, AccessRequest, AuditKind, CallerContext, Grant, GrantStatus, OutputMode,
    ResolvedItem,
};
use sesa_core::policy::{ApprovalReason, Decision, DenyReason, GrantRejection, HandleDecision};
use sesa_core::selector::FieldSelector;
use sesa_core::uri_match::{UriQuery, parse_uri_ref};
use sesa_ipc::proto::{ErrorCode, Event, GrantChanges, Response, SecretValue};

use crate::broker::{AccessCtx, MAX_COMMAND_PATTERN, PickCtx, REPROMPT_NOTE};
use crate::{Inner, bad, err, internal};

/// One access request as received from a client, or one part of it.
#[derive(Clone)]
pub struct AccessArgs {
    /// Item reference; `None` for a handle or item-less request.
    pub item: Option<String>,
    /// Field selectors and target names.
    pub mapping: String,
    /// Why the agent wants access; shown to the approver.
    pub reason: String,
    /// Reveal to the caller or inject into a command.
    pub mode: AccessMode,
    /// Whether to block until the approver decides.
    pub wait: bool,
    /// Command that receives the values (exec mode).
    pub command: Option<String>,
    /// Obtain or check the grant only; no value is read or used.
    pub dry_run: bool,
    /// Handle of the grant to use.
    pub grant: Option<GrantId>,
    /// Search term suggested to the approver's picker.
    pub hint: Option<String>,
    /// Further parts of a multi-part request (when not empty the fields above are ignored).
    pub parts: Vec<sesa_ipc::proto::AccessPart>,
    /// Template names of the files to render (`--render`).
    pub renders: Vec<String>,
    /// Set for docker / git credential-helper requests (ADR 0017; shown to the approver).
    pub helper: Option<Box<sesa_ipc::proto::HelperInfo>>,
}

impl std::fmt::Debug for AccessArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessArgs")
            .field("item", &self.item)
            .field("mode", &self.mode)
            .field("wait", &self.wait)
            .finish_non_exhaustive()
    }
}

/// How a delivery was requested (audited as `mode=` for the status counters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    /// Values returned to the caller.
    Reveal,
    /// Values injected into a command.
    Exec,
    /// docker / git credential helper (counted by its own audit event).
    Helper,
    /// Vault-compatible API read (counted by `vault_api_read`, ADR 0026).
    VaultApi,
}

impl Via {
    /// The vault-compatible API is recognized by the helper kind, not the mode.
    pub(crate) fn of(mode: AccessMode, helper: Option<&sesa_ipc::proto::HelperInfo>) -> Self {
        match (helper, mode) {
            (Some(h), _) if h.helper == sesa_core::credential::HelperKind::Vault => Self::VaultApi,
            (Some(_), _) => Self::Helper,
            (None, AccessMode::Exec) => Self::Exec,
            (None, _) => Self::Reveal,
        }
    }

    /// Name of the mode in audit records and log messages.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Reveal => "reveal",
            Self::Exec => "exec",
            Self::Helper => "helper",
            Self::VaultApi => "vault_api",
        }
    }
}

/// Parameters of [`Inner::capture_command`].
pub struct CaptureArgs {
    /// Command line to run.
    pub command: String,
    /// Its working directory.
    pub cwd: Option<std::path::PathBuf>,
    /// Names of the outputs to capture.
    pub captures: Vec<String>,
    /// Shown to the approver.
    pub reason: String,
    /// Whether to block until the approver decides.
    pub wait: bool,
}

impl std::fmt::Debug for CaptureArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureArgs")
            .field("captures", &self.captures)
            .field("wait", &self.wait)
            .finish_non_exhaustive()
    }
}

/// Longest accepted command line of a capture-only approval.
const MAX_CAPTURE_COMMAND: usize = 8192;

/// Limits the render template names shown to the approver and written to the audit log:
/// at most 16 names of at most 128 printable characters.
pub(crate) fn clean_renders(r: Vec<String>) -> Vec<String> {
    r.into_iter()
        .map(|n| {
            n.chars().filter(|c| !c.is_control()).take(128).collect::<String>().trim().to_owned()
        })
        .filter(|n| !n.is_empty())
        .take(16)
        .collect()
}

/// Parameters of [`Inner::create_grant`] (approver-created grant).
pub struct NewGrant {
    /// Agent that receives the grant.
    pub agent_id: AgentId,
    /// Item reference.
    pub item: String,
    /// Field selectors and target names.
    pub mapping: String,
    /// Note on why the grant exists.
    pub reason: Option<String>,
    /// Validity.
    pub duration: GrantDuration,
    /// Output restriction.
    pub output_mode: Option<OutputMode>,
    /// Commands the grant is limited to.
    pub command_pattern: Option<String>,
    /// Working directory the grant is limited to.
    pub cwd_prefix: Option<std::path::PathBuf>,
    /// Container binding (ADR 0031); an empty one counts as none.
    pub container: Option<sesa_core::container::ContainerBinding>,
    /// Host binding; `None` = inherit the agent's (a remote agent's grants stay bound to its relay host).
    pub host: Option<String>,
    /// Approver's free-text note.
    pub note: Option<String>,
    /// Every use of the grant needs a fresh confirmation (I1).
    pub confirm_each_use: bool,
    /// Claim constraints of a workload agent's grant (ADR 0029).
    pub claims: Vec<sesa_core::oidc::ClaimConstraint>,
}

impl std::fmt::Debug for NewGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewGrant")
            .field("agent_id", &self.agent_id)
            .field("item", &self.item)
            .field("duration", &self.duration)
            .finish_non_exhaustive()
    }
}

/// Limits of a container binding typed by an approver.
pub(crate) fn check_container_binding(
    c: &sesa_core::container::ContainerBinding,
) -> Result<(), String> {
    for v in [&c.image, &c.image_id, &c.compose_project, &c.compose_service, &c.devcontainer_folder]
        .into_iter()
        .flatten()
    {
        if v.len() > 256 || v.chars().any(char::is_control) {
            return Err("invalid container binding".to_owned());
        }
    }
    Ok(())
}

/// True if `agent` is a CI workload identified by an OIDC token (ADR 0029).
pub(crate) const fn is_workload(agent: &sesa_core::model::Agent) -> bool {
    matches!(agent.auth, sesa_core::model::AgentAuthKind::Oidc { .. })
}

/// True if the validity `new` (expiry, once) is shorter than `old`: a `once` grant where there
/// was none, an earlier expiry, or an expiry where there was none.
pub(crate) fn expiry_narrowed(
    old: (Option<chrono::DateTime<chrono::Utc>>, bool),
    new: (Option<chrono::DateTime<chrono::Utc>>, bool),
) -> bool {
    (new.1 && !old.1)
        || matches!((new.0, old.0), (Some(n), Some(o)) if n < o)
        || (new.0.is_some() && old.0.is_none())
}

/// `(once, expires_at)` of a grant duration counted from `now`.
pub(crate) fn duration_parts(
    d: GrantDuration,
    now: chrono::DateTime<chrono::Utc>,
) -> (bool, Option<chrono::DateTime<chrono::Utc>>) {
    match d {
        GrantDuration::Once => (true, None),
        GrantDuration::Unlimited => (false, None),
        GrantDuration::For(s) => (
            false,
            Some(now + chrono::Duration::seconds(i64::try_from(s).unwrap_or(i64::MAX / 1000))),
        ),
    }
}

/// Validates an approver-supplied command pattern; empty means none.
pub(crate) fn clean_pattern(p: Option<String>) -> Result<Option<String>, Response> {
    let p = p.map(|p| p.trim().to_owned()).filter(|p| !p.is_empty());
    if let Some(p) = &p
        && (p.len() > MAX_COMMAND_PATTERN || p.contains(['\n', '\r']))
    {
        return Err(bad("invalid command pattern (single line, at most 512 bytes)"));
    }
    Ok(p)
}

/// Every non-wildcard selector must exist with a non-empty value on the item
/// (`summary.fields` lists only such fields); `agent_*` fields are left to the policy.
pub(crate) fn check_fields(mapping: &Mapping, summary: &ItemSummary) -> Result<(), String> {
    for e in mapping.entries() {
        let sel = &e.selector;
        if matches!(sel, FieldSelector::All)
            || matches!(sel, FieldSelector::Custom(n) if FieldSelector::is_agent_field(n))
            // Attachment ids are not part of the descriptors; the backend reports a missing one.
            || matches!(sel, FieldSelector::AttachmentId(_))
        {
            continue;
        }
        if *sel == FieldSelector::SshSign {
            // `ssh.sign` is a capability of SSH-key items, not a readable field.
            if summary.kind != sesa_backend::ItemKind::SshKey {
                return Err(format!(
                    "\"ssh.sign\" needs an SSH-key item; \"{}\" is not one",
                    summary.name
                ));
            }
            continue;
        }
        if !summary.fields.iter().any(|d| &d.selector == sel) {
            return Err(format!(
                "field \"{sel}\" is empty or does not exist on item \"{}\"",
                summary.name
            ));
        }
    }
    Ok(())
}

/// The response of an unresolvable item reference (name, `uri:` without a match, unknown
/// `secret_id`): the trigger of the picker flow (ADR 0019).
pub(crate) const fn is_item_not_found(r: &Response) -> bool {
    matches!(r, Response::Error { code: ErrorCode::NotFound, .. })
}

/// Targets (`NAME` or `NAME=selector`) of a picker for a request whose item was not found:
/// the explicit targets of `mapping`, or the derived targets of bare selectors (prefix from the
/// agent's term). `None` for a wildcard (nothing to map) or an unparsable mapping.
fn pick_targets_text(mapping: &str, term: &str) -> Option<String> {
    let prefix = env_slug(term.trim_start_matches("uri:"));
    let prefix = if prefix.is_empty() { "SECRET" } else { &prefix };
    // Bare selectors (`password`) first: `parse_targets` would take them for target names.
    if let Ok(m) = Mapping::parse_with_prefix(mapping, Some(prefix)) {
        if m.selectors().any(|s| *s == FieldSelector::All) {
            return None;
        }
        return Some(
            m.entries()
                .iter()
                .map(|e| format!("{}={}", e.target, e.selector))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    let t = sesa_core::mapping::parse_targets(mapping).ok()?;
    Some(
        t.iter()
            .map(|t| match &t.selector {
                Some(s) => format!("{}={s}", t.target),
                None => t.target.to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Rejection of a grant handle with its machine-readable code.
pub(crate) fn rejected(code: GrantRejection) -> Response {
    Response::GrantRejected { code, reason: code.text().to_owned() }
}

/// Maps a backend failure to the error response sent to the client, with its error code.
#[must_use]
pub fn backend_err(e: &BackendError) -> Response {
    let code = match e {
        BackendError::NotUnlocked | BackendError::SessionExpired(_) => ErrorCode::Locked,
        BackendError::NotFound | BackendError::FieldUnavailable { .. } => ErrorCode::NotFound,
        BackendError::Ambiguous(_) => ErrorCode::Ambiguous,
        BackendError::Forbidden => ErrorCode::Forbidden,
        BackendError::TooLarge { .. } => ErrorCode::BadRequest,
        BackendError::Conflict => ErrorCode::Conflict,
        BackendError::RateLimited { .. } => ErrorCode::RateLimited,
        BackendError::Unsupported => ErrorCode::Unsupported,
        BackendError::Auth(_) | BackendError::TwoFactorRequired => ErrorCode::Unauthorized,
        BackendError::Network(_) | BackendError::Internal(_) => ErrorCode::Internal,
    };
    let msg = match e {
        BackendError::Ambiguous(c) => format!(
            "ambiguous item reference; candidates: {}",
            c.iter().map(|i| format!("{} ({})", i.name, i.id)).collect::<Vec<_>>().join(", ")
        ),
        other => other.to_string(),
    };
    err(code, msg)
}

/// Message a client gets when the policy denies a request.
pub(crate) const fn deny_text(why: DenyReason) -> &'static str {
    match why {
        DenyReason::Locked => "account is locked",
        DenyReason::RevealDisabled => "reveal mode is disabled by policy",
        DenyReason::ReasonRequired => "a reason is required",
        DenyReason::ForbiddenField => "agent_* fields are never accessible",
        DenyReason::AttachmentReveal => {
            "attachments can only be delivered to commands as files (sesa run --file), never revealed"
        }
    }
}

/// Stable reference the agent remembers for the item behind `grant`: the `sesa_secret_id` of an
/// agent-created secret, else `vw://<instance>/<account>/<item-uuid>` (ADR 0019). Empty while
/// the grant item is only named (never for stored grants).
pub(crate) fn secret_id_of(g: &Grant) -> String {
    match g.secret_id {
        Some(s) => s.to_string(),
        None => g.item.item_ref.stable().unwrap_or_default(),
    }
}

/// A request resolved to one item, ready for policy evaluation.
pub(crate) struct Prepared {
    /// Account holding the item.
    pub(crate) account: AccountId,
    /// Backend of that account.
    pub(crate) backend: Arc<dyn VaultBackend>,
    /// Item metadata without values.
    pub(crate) summary: ItemSummary,
    /// Full reference to the item.
    pub(crate) resolved: ItemRef,
    /// Input of the policy evaluation.
    pub(crate) req: AccessRequest,
    /// Whether the account is unlocked.
    pub(crate) unlocked: bool,
    /// Outside the agent's search scope while the agent warns about that.
    pub(crate) outside_scope: bool,
}

/// Result of resolving a `uri:` reference (ADR 0013).
pub(crate) enum UriResolution {
    /// Exactly one item matches.
    One(ItemRefInput),
    /// Several items match: `(account, item id)` of each.
    Many(Vec<(AccountId, uuid::Uuid)>),
}

impl Inner {
    /// `fallback`, unless `account` is unusable because its session expired: then the user
    /// needs to hear that a sign-in is needed, not an unlock.
    pub(crate) async fn locked_text(
        &self,
        account: &AccountId,
        fallback: impl Into<String>,
    ) -> String {
        match self.accounts.get(account) {
            Some(e) if e.backend.sync_info().await.session_expired => {
                BackendError::SessionExpired(account.to_string()).to_string()
            }
            _ => fallback.into(),
        }
    }

    /// Why nothing is unlocked: names an account whose session expired, else the generic text.
    pub(crate) async fn none_unlocked_text(&self) -> String {
        for (account, e) in self.accounts.all() {
            if e.backend.sync_info().await.session_expired {
                return BackendError::SessionExpired(account.to_string()).to_string();
            }
        }
        "no account is unlocked".to_owned()
    }

    /// Items of the unlocked accounts with a login URI that matches `q` (the agent's search
    /// scope is not applied, see ADR 0011). A missing match is an error response.
    pub(crate) async fn resolve_uri(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        q: &UriQuery,
    ) -> Result<UriResolution, Response> {
        if self.store.agent(agent_id).ok().flatten().is_none() {
            return Err(err(ErrorCode::Unauthorized, "agent no longer registered"));
        }
        // The search scope is only a warning for the approver (ADR 0011 amendment): every
        // matching item of every unlocked account is a candidate.
        let snaps = self.snapshots(None).await;
        if snaps.is_empty() {
            return Err(err(ErrorCode::Locked, self.none_unlocked_text().await));
        }
        let mut hits: Vec<(AccountId, InstanceId, uuid::Uuid)> = Vec::new();
        for s in &snaps {
            for m in &s.items {
                if m.uris.iter().any(|u| q.matches(&u.uri, u.match_type)) {
                    hits.push((s.account.clone(), s.instance.clone(), m.id));
                }
            }
        }
        hits.sort();
        hits.dedup();
        let host = sesa_core::uri_match::host_only(q.as_str()).unwrap_or_default();
        match hits.len() {
            0 => {
                let reason = format!("no item matches the URI (host {host})");
                self.audit_denied(agent_id, caller, None, &reason);
                Err(err(ErrorCode::NotFound, reason))
            }
            1 => {
                let (account, instance, id) = hits.remove(0);
                Ok(UriResolution::One(ItemRefInput {
                    instance: Some(instance),
                    account: Some(account),
                    scope: None,
                    item: ItemKey::Id(id),
                }))
            }
            _ => Ok(UriResolution::Many(hits.into_iter().map(|(a, _, i)| (a, i)).collect())),
        }
    }

    /// Resolves `input` to a backend item. Partial references use the default account and
    /// search the personal vault first, then all scopes.
    /// Resolves an item reference. A bare item id (no account, as the GUI's item picker and
    /// `sesa run --item <uuid>` send it) that is not in the default account (or whose default
    /// account is locked) is looked up in the other unlocked accounts: ids are unique, so
    /// exactly one hit is taken; several hits stay ambiguous.
    pub(crate) async fn resolve_item(
        &self,
        input: ItemRefInput,
    ) -> Result<(AccountId, Arc<dyn VaultBackend>, ItemSummary, ItemRef), Response> {
        let bare_id = match (&input.account, &input.instance, &input.scope, &input.item) {
            (None, None, None, ItemKey::Id(id)) => Some(*id),
            _ => None,
        };
        let first = self.resolve_item_in(input.clone()).await;
        let Some(id) = bare_id else { return first };
        let retry = match &first {
            Err(Response::Error { code, .. }) => *code == ErrorCode::NotFound,
            Err(Response::AccessDenied { .. }) => true,
            _ => false,
        };
        if !retry {
            return first;
        }
        let tried = self.accounts.default_account(&self.cfg()).ok();
        let mut hits = Vec::new();
        for (account, entry) in self.accounts.all() {
            if Some(&account) == tried.as_ref()
                || entry.backend.status().await != BackendStatus::Unlocked
            {
                continue;
            }
            let Ok(items) = entry.backend.list_items().await else {
                continue;
            };
            if items.iter().any(|i| i.id == id) {
                hits.push(account);
            }
        }
        match hits.as_slice() {
            [account] => {
                let mut input = input;
                input.account = Some(account.clone());
                self.resolve_item_in(input).await
            }
            [] => first,
            _ => Err(err(
                ErrorCode::Ambiguous,
                format!(
                    "item {id} exists in several accounts ({}); name the account",
                    hits.iter()
                        .map(sesa_core::ids::AccountId::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }

    /// Resolves within the one account the reference or default names.
    async fn resolve_item_in(
        &self,
        input: ItemRefInput,
    ) -> Result<(AccountId, Arc<dyn VaultBackend>, ItemSummary, ItemRef), Response> {
        let account = match &input.account {
            Some(a) => a.clone(),
            None => self.accounts.default_account(&self.cfg()).map_err(bad)?,
        };
        let Some(entry) = self.accounts.get(&account) else {
            return Err(Response::AccessDenied {
                reason: format!(
                    "account `{account}` is not configured (removed from the configuration?); \
                     existing grants are kept and work again when the account returns"
                ),
            });
        };
        if let Some(i) = &input.instance
            && *i != entry.instance.id
        {
            return Err(bad(format!("account `{account}` does not belong to instance `{i}`")));
        }
        let backend = entry.backend;
        if backend.status().await != BackendStatus::Unlocked {
            return Err(Response::AccessDenied {
                reason: self.locked_text(&account, format!("account `{account}` is locked")).await,
            });
        }
        let mk = |scope: VaultScope| ItemRef {
            instance: entry.instance.id.clone(),
            account: account.clone(),
            scope,
            item: input.item.clone(),
        };
        let summary = match &input.scope {
            Some(s) => backend.resolve(&mk(s.clone())).await,
            None => match backend.resolve(&mk(VaultScope::Personal)).await {
                Err(BackendError::NotFound) => {
                    let all = backend.list_items().await.map_err(|e| backend_err(&e))?;
                    let mut hits: Vec<ItemSummary> = all
                        .into_iter()
                        .filter(|i| match &input.item {
                            ItemKey::Id(u) => i.id == *u,
                            ItemKey::Name(n) => &i.name == n,
                        })
                        .collect();
                    match hits.len() {
                        0 => Err(BackendError::NotFound),
                        1 => Ok(hits.remove(0)),
                        _ => Err(BackendError::Ambiguous(hits)),
                    }
                }
                other => other,
            },
        }
        .map_err(|e| backend_err(&e))?;
        let resolved = ItemRef {
            instance: entry.instance.id,
            account: account.clone(),
            scope: summary.scope.clone(),
            item: ItemKey::Id(summary.id),
        };
        Ok((account, backend, summary, resolved))
    }

    /// Parses and resolves a request without evaluating the policy.
    pub(crate) async fn prepare(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
        item: &str,
    ) -> Result<Prepared, Response> {
        self.prepare_with(agent_id, caller, a, item, None).await
    }

    /// Like [`Self::prepare`]; `fixed` replaces the parsed mapping (compare requests).
    pub(crate) async fn prepare_with(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        mut a: AccessArgs,
        item: &str,
        fixed: Option<Mapping>,
    ) -> Result<Prepared, Response> {
        // A bare agent-created secret id (as returned in `secret_id`) is accepted like
        // `secret:<id>` (ADR 0019).
        let bare_secret = uuid::Uuid::parse_str(item.trim())
            .ok()
            .map(sesa_core::ids::SecretId::from_uuid)
            .filter(|id| self.secrets.get(*id).is_some());
        let secret_ref = match bare_secret {
            Some(id) => Some(Ok(id)),
            None => sesa_core::secret::parse_secret_ref(item),
        };
        let input: ItemRefInput = match secret_ref {
            // `secret:<id>`: resolved through the secret index (ADR 0009).
            Some(Ok(sid)) => {
                let (input, mapping) = self.resolve_secret_ref(sid, &a.mapping).await?;
                a.mapping = mapping;
                input
            }
            Some(Err(e)) => return Err(bad(e.0)),
            None => match parse_uri_ref(item) {
                // `uri:<url>`: resolved by URI matching; several matches need the approver's
                // pick, which only a single (non multi-part) request can offer.
                Some(Ok(q)) => match self.resolve_uri(agent_id, caller, &q).await? {
                    UriResolution::One(i) => i,
                    UriResolution::Many(c) => {
                        return Err(bad(format!(
                            "the URI matches {} items; use a more specific URI or request the \
                             item by its item_ref",
                            c.len()
                        )));
                    }
                },
                Some(Err(e)) => return Err(bad(format!("invalid URI reference: {}", e.0))),
                None => item.parse().map_err(|e| bad(format!("invalid item reference: {e}")))?,
            },
        };
        let (account, backend, summary, resolved) = self.resolve_item(input).await?;
        let outside_scope = self.outside_scope(agent_id, &account, summary.id).await;
        let passkey_request =
            fixed.as_ref().is_some_and(|m| m.selectors().any(|s| *s == FieldSelector::Passkey));
        let mapping = match fixed {
            Some(m) => m,
            None => Mapping::parse_with_prefix(&a.mapping, Some(&env_slug(&summary.name)))
                .map_err(|e| bad(format!("invalid mapping: {e}")))?,
        };
        // Passkeys are only used through `passkey_get` (which passes its fixed mapping).
        if !passkey_request && mapping.selectors().any(|s| *s == FieldSelector::Passkey) {
            return Err(Response::AccessDenied {
                reason: "passkeys are only used through passkey_get, they cannot be requested"
                    .to_owned(),
            });
        }
        if mapping.selectors().any(|s| *s == FieldSelector::SshSign) {
            return Err(Response::AccessDenied {
                reason:
                    "ssh.sign is only used through the ssh-agent socket, it cannot be requested"
                        .to_owned(),
            });
        }
        // Fail early (before any approval prompt) if a requested field is not usable on the item.
        // Not for passkey sign-ins: `passkey_get` checks the passkeys itself and must answer for
        // items outside the search scope without telling whether they hold one (ADR 0046).
        if !passkey_request {
            check_fields(&mapping, &summary).map_err(|reason| Response::AccessDenied { reason })?;
        }
        let req = AccessRequest {
            id: RequestId::new(),
            agent_id,
            item: resolved.clone().into(),
            mapping,
            reason: a.reason,
            mode: a.mode,
            caller: caller.clone(),
            created_at: self.clock.now(),
            command: a.command,
        };
        Ok(Prepared { account, backend, summary, resolved, req, unlocked: true, outside_scope })
    }

    /// Handles one access request of an agent: serves it under a live grant, denies it by policy
    /// or queues an approval.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub async fn access(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        mut a: AccessArgs,
    ) -> Response {
        if !a.parts.is_empty() {
            return self.access_multi(agent_id, caller, a).await;
        }
        let renders = clean_renders(std::mem::take(&mut a.renders));
        a.renders = renders.clone();
        if let Some(gid) = a.grant {
            return self.access_by_handle(agent_id, caller, gid, a).await;
        }
        a.renders = renders.clone();
        let Some(mut item) = a.item.clone() else {
            return self.access_itemless(agent_id, caller, a).await;
        };
        // `uri:<url>`: several matches go to the approver (pick among the matches); no match
        // lets the approver pick any item (ADR 0019).
        let term = item.clone();
        match parse_uri_ref(&item) {
            Some(Err(e)) => return bad(format!("invalid URI reference: {}", e.0)),
            Some(Ok(q)) => match self.resolve_uri(agent_id, caller, &q).await {
                Err(r) if is_item_not_found(&r) => {
                    return self
                        .access_not_found_pick(agent_id, caller, a, &term, Some(q), Vec::new(), r)
                        .await;
                }
                Err(r) => return r,
                Ok(UriResolution::One(i)) => item = i.to_string(),
                Ok(UriResolution::Many(c)) => {
                    return self.access_uri_pick(agent_id, caller, a, &q, c).await;
                }
            },
            None => {}
        }
        let wait = a.wait;
        let dry_run = a.dry_run;
        let helper = a.helper.clone();
        let backup = a.clone();
        let p = match self.prepare(agent_id, caller, a, &item).await {
            Ok(p) => p,
            Err(r) => {
                if is_item_not_found(&r) {
                    return self
                        .access_not_found_pick(agent_id, caller, backup, &term, None, Vec::new(), r)
                        .await;
                }
                // several items have the name: the approver picks among them instead of
                // the agent getting an error it can only answer by guessing an id
                if matches!(&r, Response::Error { code: ErrorCode::Ambiguous, .. }) {
                    let same = self.same_name_items(&term).await;
                    if !same.is_empty() {
                        return self
                            .access_not_found_pick(agent_id, caller, backup, &term, None, same, r)
                            .await;
                    }
                }
                if let Response::AccessDenied { reason } = &r {
                    self.audit_denied(agent_id, caller, None, reason);
                }
                return r;
            }
        };
        let op = self.op_lock.lock().await;
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let grants = match self.store.grants_for_agent(agent_id) {
            Ok(g) => g,
            Err(e) => return internal(&e),
        };
        let now = self.clock.now();
        let cfg = self.cfg();
        let mut decision =
            cfg.policy.evaluate(now, p.unlocked, &agent, &grants, &p.req, &p.resolved);
        if let Decision::NeedApproval { why: ApprovalReason::LeaseExpired } = decision {
            // Look behind the lapsed lease: if a grant covers the request, renewing is enough;
            // otherwise ask once for the real reason (approval also renews the lease).
            let mut probe = agent.clone();
            sesa_core::policy::renew(&mut probe, now);
            if let d @ Decision::NeedApproval { .. } =
                cfg.policy.evaluate(now, p.unlocked, &probe, &grants, &p.req, &p.resolved)
            {
                decision = d;
            }
        }
        // A live grant covers the request; the item policy or the grant may still ask for a
        // fresh confirmation of this use (I1).
        let mut confirm = None;
        if !dry_run
            && let Decision::Allow { grant_id } = decision
            && let Some(ci) = self.confirm_needed(&p.backend, p.summary.id, grant_id).await
        {
            confirm = Some(ci);
            decision = Decision::NeedApproval { why: ApprovalReason::ConfirmUse };
        }
        // The first contact with an ssh host always needs a fresh approval (ADR 0038, X2).
        if !dry_run
            && matches!(decision, Decision::Allow { .. })
            && self.ssh.first_contact_pending(agent_id, p.req.command.as_deref())
        {
            decision = Decision::NeedApproval { why: ApprovalReason::CommandNotCovered };
        }
        match decision {
            Decision::Allow { grant_id } => {
                if dry_run {
                    drop(op);
                    return self.dry_granted(&agent, grant_id);
                }
                let r = self
                    .serve(
                        &p.backend,
                        &p.summary,
                        agent,
                        grant_id,
                        &p.req.mapping,
                        caller,
                        Via::of(p.req.mode, helper.as_deref()),
                    )
                    .await;
                drop(op);
                r
            }
            Decision::Deny { why } => {
                drop(op);
                self.audit_denied(agent_id, caller, Some(&p.summary.name), deny_text(why));
                Response::AccessDenied { reason: deny_text(why).to_owned() }
            }
            Decision::NeedApproval { why } => {
                drop(op);
                let item_hosts =
                    self.item_hosts(&p.account, p.summary.id, p.req.command.as_deref()).await;
                let ctx = AccessCtx {
                    account: p.account,
                    item_id: p.summary.id,
                    resolved: p.resolved,
                    display: p.summary.name.clone(),
                    reprompt: p.summary.reprompt,
                    dry_run,
                    grant: None,
                    req: p.req,
                    renders,
                    ssh: None,
                    helper,
                    outside_scope: p.outside_scope,
                    verify: None,
                    confirm,
                    item_hosts,
                    passkey: None,
                };
                let id = self.submit_access(ctx, why, &agent.display_name);
                if wait {
                    self.finish_access(agent_id, id).await
                } else {
                    Response::AccessPending { request_id: id }
                }
            }
        }
    }

    /// Capture-only run (no secret injected): allowed by a live `exec` grant whose command
    /// pattern matches, else approved by a human (once or remembered as an `exec` grant).
    pub async fn capture_command(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        mut a: CaptureArgs,
    ) -> Response {
        a.command = a.command.trim().to_owned();
        if a.command.is_empty() || a.command.len() > MAX_CAPTURE_COMMAND {
            return bad("the command must be non-empty and at most 8 KiB");
        }
        if a.command.contains('\0') {
            return bad("invalid command");
        }
        a.reason = a.reason.trim().to_owned();
        if self.cfg().policy.require_reason && a.reason.is_empty() {
            return bad("a reason is required");
        }
        a.captures = clean_renders(std::mem::take(&mut a.captures));
        let wait = a.wait;
        let op = self.op_lock.lock().await;
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let now = self.clock.now();
        let in_project = agent.project.as_ref().is_none_or(|p| {
            caller.cwd.as_ref().is_some_and(|c| sesa_platform::fs::path_starts_with(c, p))
        });
        // A first contact with an ssh host is never covered by a grant (ADR 0038, X2).
        let first_contact = self.ssh.first_contact_pending(agent_id, Some(&a.command));
        if !first_contact
            && now < agent.lease_expires_at
            && in_project
            && agent.bindings.matches(caller)
        {
            let grants = self.store.grants_for_agent(agent_id).unwrap_or_default();
            let covering = grants.into_iter().find(|g| {
                g.kind == sesa_core::model::GrantKind::Exec
                    && crate::store::is_live(g, now)
                    && g.usable_by(caller)
                    && g.command_pattern
                        .as_deref()
                        .is_some_and(|p| sesa_core::model::command_pattern_match(p, &a.command))
            });
            if let Some(mut g) = covering {
                g.uses += 1;
                g.last_access_at = Some(now);
                if let Err(e) = self.store.put_grant(&g) {
                    return crate::store_err(&e);
                }
                let mut ev = self.ev(AuditKind::AccessAllowed);
                ev.agent_id = Some(agent_id);
                ev.grant_id = Some(g.id);
                ev.caller = Some(caller.summary());
                ev.detail =
                    Some(format!("capture_command (exec grant) captures={}", a.captures.len()));
                self.audit.record(ev);
                return Response::Ok;
            }
        }
        drop(op);
        let id = self.submit_capture_command(agent_id, caller, &agent.display_name, a, None);
        if wait {
            self.finish_access(agent_id, id).await
        } else {
            Response::AccessPending { request_id: id }
        }
    }

    /// Access by grant handle: exactly that grant (its item, mapping, pattern and output mode)
    /// or a machine-readable rejection.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    async fn access_by_handle(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        gid: GrantId,
        a: AccessArgs,
    ) -> Response {
        let (wait, dry_run) = (a.wait, a.dry_run);
        let a_renders = a.renders.clone();
        // Another agent's grant is indistinguishable from a missing one.
        let grant = self
            .store
            .grant(gid)
            .ok()
            .flatten()
            .filter(|g| g.agent_id == agent_id && g.kind.is_secret());
        let Some(grant) = grant else {
            self.audit_denied(agent_id, caller, None, "unknown grant");
            return rejected(GrantRejection::UnknownGrant);
        };
        let grant = match self.refresh_secret_grant(grant).await {
            Ok(g) => g,
            Err(code) => {
                self.audit_denied(agent_id, caller, None, code.as_str());
                return rejected(code);
            }
        };
        // A grant the user created is honoured, whatever the search scope says (ADR 0011).
        let entry = self.accounts.get(&grant.item.item_ref.account);
        let unlocked = match &entry {
            Some(e) => e.backend.status().await == BackendStatus::Unlocked,
            None => false,
        };
        let op = self.op_lock.lock().await;
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        // Reload under the lock: it may have been revoked or used up meanwhile.
        let Some(grant) = self
            .store
            .grant(gid)
            .ok()
            .flatten()
            .filter(|g| g.agent_id == agent_id && g.kind.is_secret())
        else {
            return rejected(GrantRejection::UnknownGrant);
        };
        let now = self.clock.now();
        let cfg = self.cfg();
        let req = AccessRequest {
            id: RequestId::new(),
            agent_id,
            item: grant.item.item_ref.clone().into(),
            mapping: grant.mapping.clone(),
            reason: if a.reason.trim().is_empty() { grant.reason.clone() } else { a.reason },
            mode: a.mode,
            caller: caller.clone(),
            created_at: now,
            command: a.command,
        };
        let mut decision = sesa_core::policy::evaluate_handle(
            &cfg.policy,
            now,
            unlocked,
            &agent,
            Some(&grant),
            &req,
        );
        if decision == (HandleDecision::NeedApproval { why: ApprovalReason::LeaseExpired }) {
            // Look behind the lapsed lease: a terminal state or another gap is reported as it is.
            let mut probe = agent.clone();
            sesa_core::policy::renew(&mut probe, now);
            let d = sesa_core::policy::evaluate_handle(
                &cfg.policy,
                now,
                unlocked,
                &probe,
                Some(&grant),
                &req,
            );
            if d != HandleDecision::Allow {
                decision = d;
            }
        }
        let item_name = grant.item.display_name.clone();
        match decision {
            HandleDecision::Reject(code) => {
                drop(op);
                self.audit_denied(agent_id, caller, Some(&item_name), code.as_str());
                rejected(code)
            }
            HandleDecision::Deny { why } => {
                drop(op);
                self.audit_denied(agent_id, caller, Some(&item_name), deny_text(why));
                Response::AccessDenied { reason: deny_text(why).to_owned() }
            }
            HandleDecision::Allow | HandleDecision::NeedApproval { .. } => {
                let Some(entry) = entry else {
                    drop(op);
                    return Response::AccessDenied {
                        reason: format!(
                            "account `{}` is not configured",
                            grant.item.item_ref.account
                        ),
                    };
                };
                let summary = match entry.backend.resolve(&grant.item.item_ref).await {
                    Ok(s) => s,
                    Err(e) => {
                        drop(op);
                        return backend_err(&e);
                    }
                };
                // The grant covers the request; the item policy or the grant may still ask
                // for a fresh confirmation of this use (I1).
                let mut confirm = None;
                let mut decision = decision;
                if !dry_run
                    && decision == HandleDecision::Allow
                    && let Some(ci) = self.confirm_needed(&entry.backend, summary.id, gid).await
                {
                    confirm = Some(ci);
                    decision = HandleDecision::NeedApproval { why: ApprovalReason::ConfirmUse };
                }
                if !dry_run
                    && decision == HandleDecision::Allow
                    && self.ssh.first_contact_pending(agent_id, req.command.as_deref())
                {
                    decision =
                        HandleDecision::NeedApproval { why: ApprovalReason::CommandNotCovered };
                }
                match decision {
                    HandleDecision::Allow if dry_run => {
                        drop(op);
                        self.dry_granted(&agent, gid)
                    }
                    HandleDecision::Allow => {
                        let r = self
                            .serve(
                                &entry.backend,
                                &summary,
                                agent,
                                gid,
                                &grant.mapping,
                                caller,
                                Via::of(a.mode, None),
                            )
                            .await;
                        drop(op);
                        r
                    }
                    HandleDecision::NeedApproval { why } => {
                        drop(op);
                        let item_hosts = self
                            .item_hosts(
                                &grant.item.item_ref.account,
                                summary.id,
                                req.command.as_deref(),
                            )
                            .await;
                        let ctx = AccessCtx {
                            account: grant.item.item_ref.account.clone(),
                            item_id: summary.id,
                            resolved: grant.item.item_ref.clone(),
                            display: summary.name.clone(),
                            reprompt: summary.reprompt,
                            dry_run,
                            grant: Some(gid),
                            req,
                            renders: a_renders,
                            ssh: None,
                            helper: None,
                            outside_scope: false,
                            verify: None,
                            confirm,
                            item_hosts,
                            passkey: None,
                        };
                        let id = self.submit_access(ctx, why, &agent.display_name);
                        if wait {
                            self.finish_access(agent_id, id).await
                        } else {
                            Response::AccessPending { request_id: id }
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    /// Checks of an item-less part: parsable targets without `agent_*` selectors, policy
    /// (reveal, reason), an unlocked account to pick from. Returns the targets and the
    /// cleaned hint.
    pub(crate) async fn itemless_checks(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        mapping: &str,
        hint: Option<String>,
        mode: AccessMode,
        reason: &str,
    ) -> Result<(Vec<sesa_core::mapping::TargetSpec>, Option<String>), Response> {
        let targets = match sesa_core::mapping::parse_targets(mapping) {
            Ok(t) => t,
            Err(e) => {
                return Err(bad(format!(
                    "an item-less request needs the wanted targets (NAME or NAME=selector): {e}"
                )));
            }
        };
        if targets
            .iter()
            .any(|t| t.selector.as_ref().is_some_and(FieldSelector::touches_agent_field))
        {
            return Err(Response::AccessDenied {
                reason: deny_text(DenyReason::ForbiddenField).to_owned(),
            });
        }
        let hint = hint
            .map(|h| {
                h.chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect::<String>()
                    .trim()
                    .to_owned()
            })
            .filter(|h| !h.is_empty());
        let cfg = self.cfg();
        let deny = |why: DenyReason| Response::AccessDenied { reason: deny_text(why).to_owned() };
        if mode == AccessMode::Reveal && !cfg.policy.allow_reveal {
            return Err(deny(DenyReason::RevealDisabled));
        }
        if mode == AccessMode::Reveal
            && targets.iter().any(|t| t.selector.as_ref().is_some_and(FieldSelector::is_attachment))
        {
            return Err(deny(DenyReason::AttachmentReveal));
        }
        if cfg.policy.require_reason && reason.trim().is_empty() {
            return Err(deny(DenyReason::ReasonRequired));
        }
        // The approver can only pick from unlocked accounts.
        let mut any_unlocked = false;
        for (_, e) in self.accounts.all() {
            if e.backend.status().await == BackendStatus::Unlocked {
                any_unlocked = true;
                break;
            }
        }
        if !any_unlocked {
            let reason = deny_text(DenyReason::Locked).to_owned();
            self.audit_denied(agent_id, caller, None, &reason);
            return Err(Response::AccessDenied { reason });
        }
        Ok((targets, hint))
    }

    /// The item the agent named does not exist (name, `uri:` without a match, stale
    /// `secret_id`): instead of `not_found` the approver gets the picker, prefilled with the
    /// agent's term (ADR 0019). Answers `original` when no picker can be built (the mapping is
    /// a wildcard or unparsable) or the request is not allowed at all. With `same_name` (the
    /// name fits several items) the picker is restricted to those items.
    #[expect(clippy::too_many_arguments, reason = "the request and what was found for it")]
    async fn access_not_found_pick(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
        term: &str,
        uri: Option<UriQuery>,
        same_name: Vec<(AccountId, uuid::Uuid)>,
        original: Response,
    ) -> Response {
        // Credential helpers and other machine callers cannot wait for a human to pick.
        if a.helper.is_some() {
            return original;
        }
        let stale_id = sesa_core::secret::parse_secret_ref(term).is_some()
            || term.trim().starts_with("vw://")
            || uuid::Uuid::parse_str(term.trim()).is_ok();
        let mapping = if a.mapping.trim().is_empty() && stale_id {
            "SECRET".to_owned()
        } else {
            a.mapping.clone()
        };
        let Some(targets_text) = pick_targets_text(&mapping, term) else {
            return original;
        };
        let (targets, _) = match self
            .itemless_checks(agent_id, caller, &targets_text, None, a.mode, &a.reason)
            .await
        {
            Ok(t) => t,
            Err(Response::AccessDenied { .. } | Response::Error { .. }) => return original,
            Err(r) => return r,
        };
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let clean = |t: &str, n: usize| -> String {
            t.chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_owned()
        };
        // A name or host is a useful search; an id is not.
        let hint = match &uri {
            Some(q) => sesa_core::uri_match::host_only(q.as_str()),
            None if stale_id => None,
            None => Some(clean(term, 200)),
        }
        .filter(|h| !h.is_empty());
        let ctx = PickCtx {
            id: RequestId::new(),
            agent_id,
            targets,
            hint,
            uri: uri.as_ref().map(|q| clean(q.as_str(), 300)),
            context: (!same_name.is_empty()).then(|| {
                let n = same_name.len();
                let have = if n == 1 { "item has" } else { "items have" };
                format!("{n} {have} the name the agent gave; pick the one to use")
            }),
            // an ambiguous name is not "not found": a denial stays a denial
            not_found: same_name.is_empty().then(|| clean(term, 300)),
            candidates: same_name,
            reason: a.reason,
            mode: a.mode,
            caller: caller.clone(),
            command: a.command,
            dry_run: a.dry_run,
            created_at: self.clock.now(),
            renders: a.renders,
            helper: a.helper,
            stale_id,
            login: None,
            passkey: None,
        };
        let id = self.submit_pick(ctx, &agent.display_name);
        if a.wait {
            self.finish_access(agent_id, id).await
        } else {
            Response::AccessPending { request_id: id }
        }
    }

    /// The items of the named (or default) account whose name is exactly the name of the
    /// reference `term`; empty for a reference by id or an unreadable account.
    async fn same_name_items(&self, term: &str) -> Vec<(AccountId, uuid::Uuid)> {
        let Ok(input) = term.parse::<ItemRefInput>() else {
            return Vec::new();
        };
        let ItemKey::Name(name) = &input.item else {
            return Vec::new();
        };
        let account = match &input.account {
            Some(a) => a.clone(),
            None => match self.accounts.default_account(&self.cfg()) {
                Ok(a) => a,
                Err(_) => return Vec::new(),
            },
        };
        let Some(entry) = self.accounts.get(&account) else {
            return Vec::new();
        };
        let Ok(items) = entry.backend.list_items().await else {
            return Vec::new();
        };
        items
            .iter()
            .filter(|i| &i.name == name && !i.is_host_inventory())
            .map(|i| (account.clone(), i.id))
            .collect()
    }

    /// A `uri:` request with several matches: the approver picks one of them
    /// (the item-less flow, restricted to the candidates).
    async fn access_uri_pick(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
        q: &UriQuery,
        candidates: Vec<(AccountId, uuid::Uuid)>,
    ) -> Response {
        if a.mapping.trim().is_empty() {
            return bad(format!(
                "the URI matches {} items; the request needs a mapping (NAME=selector) so that \
                 the user can pick the item",
                candidates.len()
            ));
        }
        let (targets, hint) =
            match self.itemless_checks(agent_id, caller, &a.mapping, None, a.mode, &a.reason).await
            {
                Ok(t) => t,
                Err(r) => return r,
            };
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let ctx = PickCtx {
            id: RequestId::new(),
            agent_id,
            targets,
            hint,
            uri: Some(q.as_str().chars().filter(|c| !c.is_control()).take(300).collect()),
            candidates,
            reason: a.reason,
            mode: a.mode,
            caller: caller.clone(),
            command: a.command,
            dry_run: a.dry_run,
            created_at: self.clock.now(),
            renders: a.renders,
            helper: a.helper,
            not_found: None,
            stale_id: false,
            login: None,
            context: None,
            passkey: None,
        };
        let id = self.submit_pick(ctx, &agent.display_name);
        if a.wait {
            self.finish_access(agent_id, id).await
        } else {
            Response::AccessPending { request_id: id }
        }
    }

    /// Item-less request: the approver picks item and fields.
    async fn access_itemless(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
    ) -> Response {
        let (targets, hint) = match self
            .itemless_checks(agent_id, caller, &a.mapping, a.hint.clone(), a.mode, &a.reason)
            .await
        {
            Ok(t) => t,
            Err(r) => return r,
        };
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let ctx = PickCtx {
            id: RequestId::new(),
            agent_id,
            targets,
            hint,
            uri: None,
            candidates: Vec::new(),
            reason: a.reason,
            mode: a.mode,
            caller: caller.clone(),
            command: a.command,
            dry_run: a.dry_run,
            created_at: self.clock.now(),
            renders: a.renders,
            helper: a.helper,
            not_found: None,
            stale_id: false,
            login: None,
            context: None,
            passkey: None,
        };
        let id = self.submit_pick(ctx, &agent.display_name);
        if a.wait {
            self.finish_access(agent_id, id).await
        } else {
            Response::AccessPending { request_id: id }
        }
    }

    /// Approver-created grant (`CreateGrant`), validated like an access request.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub async fn create_grant(self: &Arc<Self>, n: NewGrant) -> Response {
        let input: ItemRefInput = match n.item.parse() {
            Ok(i) => i,
            Err(e) => return bad(format!("invalid item reference: {e}")),
        };
        let (_account, _backend, summary, resolved) = match self.resolve_item(input).await {
            Ok(r) => r,
            Err(Response::AccessDenied { reason }) => return err(ErrorCode::Locked, reason),
            Err(r) => return r,
        };
        let mapping = match Mapping::parse_with_prefix(&n.mapping, Some(&env_slug(&summary.name))) {
            Ok(m) => m,
            Err(e) => return bad(format!("invalid mapping: {e}")),
        };
        if mapping.touches_agent_field() {
            return bad("mapping must not include agent_* fields");
        }
        if let Err(m) = check_fields(&mapping, &summary) {
            return bad(m);
        }
        let pattern = match clean_pattern(n.command_pattern) {
            Ok(p) => p,
            Err(r) => return r,
        };
        if let Some(c) = &n.cwd_prefix
            && !c.is_absolute()
        {
            return bad("cwd prefix must be an absolute path");
        }
        if let Some(c) = &n.container
            && let Err(m) = check_container_binding(c)
        {
            return bad(m);
        }
        let cfg = self.cfg();
        if let Err(e) = cfg.policy.check_duration(n.duration) {
            return bad(e.to_string());
        }
        let reason = match n.reason.map(|r| r.trim().to_owned()) {
            Some(r) if r.contains(['\n', '\r']) => {
                return bad("reason must be a single line");
            }
            Some(r) if !r.is_empty() => r,
            _ if cfg.policy.require_reason => return bad("a reason is required"),
            _ => "created by approver".to_owned(),
        };
        if summary.reprompt && n.note.as_deref() != Some(REPROMPT_NOTE) {
            return bad(format!(
                "item requires a master password re-prompt; create with note \"{REPROMPT_NOTE}\""
            ));
        }
        let _op = self.op_lock.lock().await;
        let Some(agent) = self.store.agent(n.agent_id).ok().flatten() else {
            return err(ErrorCode::NotFound, "no such agent");
        };
        let now = self.clock.now();
        if is_workload(&agent) {
            // A workload proves its identity with a JWT per connection: its grants are limited
            // by `[oidc] max_grant`, not by the shared relay limit (ADR 0029).
            let max = cfg.oidc.max_grant_secs;
            if !crate::relay_trust::duration_ok(n.duration, max) {
                return bad(format!(
                    "grants of CI workloads are limited to {} (`[oidc] max_grant`)",
                    sesa_core::duration::format_secs(max)
                ));
            }
        } else if !n.claims.is_empty() {
            return bad("claim constraints only apply to workload agents (CI identities)");
        }
        // A host binding that names a shared relay (ADR 0018) allows only short grants.
        if !is_workload(&agent)
            && let Some(h) = n
                .host
                .as_deref()
                .or(agent.bindings.host.as_deref())
                .filter(|h| *h != sesa_core::model::HOST_ANY)
            && let Some(max) = self.shared_limit_for_host(h, Some(agent.id))
            && !crate::relay_trust::duration_ok(n.duration, max)
        {
            return bad(crate::relay_trust::refusal(h, max));
        }
        let (once, expires_at) = duration_parts(n.duration, now);
        let grant = Grant {
            id: GrantId::new(),
            agent_id: agent.id,
            item: ResolvedItem { item_ref: resolved, display_name: summary.name.clone() },
            mapping,
            reason,
            granted_at: now,
            granted_by: "approver".to_owned(),
            expires_at,
            once,
            uses: 0,
            last_access_at: None,
            bindings: sesa_core::model::Bindings {
                cwd_prefix: n.cwd_prefix,
                container: n.container.and_then(sesa_core::container::ContainerBinding::normalized),
                host: n.host.or_else(|| agent.bindings.host.clone()),
                claims: n.claims,
                ..Default::default()
            },
            status: GrantStatus::Active,
            output_mode: n.output_mode.unwrap_or_default(),
            command_pattern: pattern,
            command_exact: None,
            secret_id: None,
            kind: sesa_core::model::GrantKind::Secret,
            confirm_each_use: n.confirm_each_use,
            rev: 0,
        };
        if let Err(e) = self.store.put_grant(&grant) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::ApprovalGranted);
        ev.agent_id = Some(agent.id);
        ev.grant_id = Some(grant.id);
        ev.item = Some(summary.name);
        ev.detail = Some(format!("created by approver; fields={}", grant.mapping));
        self.audit.record(ev);
        let _ = self.events.send(Event::GrantChanged { grant_id: grant.id, status: grant.status });
        Response::GrantCreated { grant: Box::new(grant) }
    }

    /// Audits a refused request.
    pub(crate) fn audit_denied(
        &self,
        agent: AgentId,
        caller: &CallerContext,
        item: Option<&str>,
        why: &str,
    ) {
        let mut ev = self.ev(AuditKind::AccessDenied);
        ev.agent_id = Some(agent);
        ev.item = item.map(str::to_owned);
        ev.caller = Some(caller.summary());
        ev.detail = Some(why.to_owned());
        self.audit.record(ev);
    }

    /// Serves an approved request (see `broker::finish_access`).
    pub async fn serve_approved(
        self: &Arc<Self>,
        ctx: &AccessCtx,
        grant_id: Option<GrantId>,
    ) -> Response {
        let Some(entry) = self.accounts.get(&ctx.account) else {
            return Response::AccessDenied {
                reason: format!("account `{}` is no longer configured", ctx.account),
            };
        };
        if entry.backend.status().await != BackendStatus::Unlocked {
            return Response::AccessDenied {
                reason: self.locked_text(&ctx.account, "account is locked").await,
            };
        }
        let summary = match entry.backend.resolve(&ctx.resolved).await {
            Ok(s) => s,
            Err(e) => return backend_err(&e),
        };
        let _op = self.op_lock.lock().await;
        let Some(agent) = self.store.agent(ctx.req.agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let (gid, entries) = match grant_id {
            Some(g) => match self.store.grant(g) {
                Ok(Some(gr)) if crate::store::is_live(&gr, self.clock.now()) => (g, gr.mapping),
                _ => {
                    return Response::AccessDenied { reason: "grant is no longer valid".into() };
                }
            },
            None if ctx.grant.is_some() => {
                // Approved on a handle (lease renewal, binding, ...): re-check that very grant.
                let gr = ctx.grant.and_then(|g| self.store.grant(g).ok().flatten());
                let now = self.clock.now();
                match sesa_core::policy::evaluate_handle(
                    &self.cfg().policy,
                    now,
                    true,
                    &agent,
                    gr.as_ref(),
                    &ctx.req,
                ) {
                    HandleDecision::Allow => match gr {
                        Some(gr) => (gr.id, gr.mapping),
                        None => unreachable!(),
                    },
                    _ => {
                        return Response::AccessDenied {
                            reason: "not allowed after approval".into(),
                        };
                    }
                }
            }
            None => {
                let grants = self.store.grants_for_agent(agent.id).unwrap_or_default();
                match self.cfg().policy.evaluate(
                    self.clock.now(),
                    true,
                    &agent,
                    &grants,
                    &ctx.req,
                    &ctx.resolved,
                ) {
                    Decision::Allow { grant_id } => (grant_id, ctx.req.mapping.clone()),
                    _ => {
                        return Response::AccessDenied {
                            reason: "not allowed after approval".into(),
                        };
                    }
                }
            }
        };
        if let Some(pk) = &ctx.passkey {
            return self
                .passkey_serve(&entry.backend, &summary, agent, gid, pk, &ctx.req.caller)
                .await;
        }
        if let Some(v) = &ctx.verify {
            return self
                .serve_verify(
                    &entry.backend,
                    &summary,
                    agent,
                    gid,
                    v,
                    &ctx.req.caller,
                    &ctx.account,
                )
                .await;
        }
        if ctx.dry_run {
            return self.dry_granted(&agent, gid);
        }
        self.serve(
            &entry.backend,
            &summary,
            agent,
            gid,
            &entries,
            &ctx.req.caller,
            Via::of(ctx.req.mode, ctx.helper.as_deref()),
        )
        .await
    }

    /// Dry-run result: the grant exists and covers the request; no value is read, no use counted.
    pub(crate) fn dry_granted(
        &self,
        agent: &sesa_core::model::Agent,
        grant_id: GrantId,
    ) -> Response {
        let Ok(Some(grant)) = self.store.grant(grant_id) else {
            return err(ErrorCode::NotFound, "grant vanished");
        };
        Response::AccessGranted {
            grant_id,
            values: Vec::new(),
            lease_expires_at: agent.lease_expires_at,
            output_mode: grant.output_mode,
            item_name: Some(grant.item.display_name.clone()),
            parts: Vec::new(),
            binary: Vec::new(),
            secret_id: Some(secret_id_of(&grant)).filter(|s| !s.is_empty()),
        }
    }

    /// Reads the values, records the use, persists, audits and schedules the mirror update.
    #[expect(
        clippy::too_many_arguments,
        reason = "the resolved item, agent, grant and caller of one serve; all get recorded"
    )]
    #[expect(clippy::too_many_lines, reason = "read, record and audit belong to one flow")]
    pub(crate) async fn serve(
        &self,
        backend: &Arc<dyn VaultBackend>,
        summary: &ItemSummary,
        mut agent: sesa_core::model::Agent,
        grant_id: GrantId,
        entries: &Mapping,
        caller: &CallerContext,
        via: Via,
    ) -> Response {
        if entries.selectors().any(|s| *s == FieldSelector::Passkey) {
            return Response::AccessDenied {
                reason: "a passkey grant is only used through passkey_get".to_owned(),
            };
        }
        let prefix = env_slug(&summary.name);
        let mut wanted: Vec<(String, FieldSelector)> = Vec::new();
        for e in entries.entries() {
            if e.selector == FieldSelector::All {
                // `*` never includes attachments.
                for d in &summary.fields {
                    if d.selector != FieldSelector::All
                        && !d.selector.touches_agent_field()
                        && !d.selector.is_attachment()
                        && d.selector != FieldSelector::Passkey
                        && let Ok(t) = auto_target(&prefix, &d.selector)
                    {
                        wanted.push((t.as_str().to_owned(), d.selector.clone()));
                    }
                }
            } else {
                wanted.push((e.target.as_str().to_owned(), e.selector.clone()));
            }
        }
        let mut seen = std::collections::HashSet::new();
        wanted.retain(|(t, _)| seen.insert(t.clone()));
        let text_sels: Vec<FieldSelector> =
            wanted.iter().filter(|(_, s)| !s.is_attachment()).map(|(_, s)| s.clone()).collect();
        let mut text_values = if text_sels.is_empty() {
            Vec::new()
        } else {
            match backend.read_fields(summary.id, &text_sels).await {
                Ok(v) => v,
                Err(BackendError::FieldUnavailable { field, reason }) => {
                    return Response::AccessDenied {
                        reason: format!("field \"{field}\" {reason} on item \"{}\"", summary.name),
                    };
                }
                Err(e) => return backend_err(&e),
            }
        };
        if text_values.len() != text_sels.len() {
            return err(ErrorCode::Internal, "backend returned an unexpected number of fields");
        }
        text_values.reverse();
        let max_bytes = self.cfg().limits.attachment_max_bytes;
        let mut binary: Vec<String> = Vec::new();
        let mut out: Vec<(String, SecretValue)> = Vec::new();
        for (t, sel) in wanted {
            if sel.is_attachment() {
                let bytes = match backend.read_attachment(summary.id, &sel, max_bytes).await {
                    Ok(b) => b,
                    Err(BackendError::FieldUnavailable { field, reason }) => {
                        return Response::AccessDenied {
                            reason: format!(
                                "attachment \"{field}\" {reason} on item \"{}\"",
                                summary.name
                            ),
                        };
                    }
                    Err(e @ BackendError::TooLarge { .. }) => {
                        return Response::AccessDenied {
                            reason: format!(
                                "{e} (raise [limits] attachment_max_bytes to allow it)"
                            ),
                        };
                    }
                    Err(e) => return backend_err(&e),
                };
                // Best effort: keep the plaintext out of swap while it is in this process.
                let locked = sesa_ipc::secmem::LockedBytes::new(bytes);
                out.push((t.clone(), SecretValue::from(locked.to_base64_secret())));
                binary.push(t);
            } else if let Some((_, v)) = text_values.pop() {
                out.push((t, SecretValue::from(v)));
            }
        }

        let Ok(Some(mut grant)) = self.store.grant(grant_id) else {
            return err(ErrorCode::NotFound, "grant vanished");
        };
        let now = self.clock.now();
        sesa_core::policy::apply_access(&mut agent, &mut grant, now);
        if let Err(e) = self.store.put_agent(&agent).and_then(|()| self.store.put_grant(&grant)) {
            return crate::store_err(&e);
        }
        self.lease_logged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&agent.id);
        let mut ev = self.ev(AuditKind::AccessAllowed);
        ev.agent_id = Some(agent.id);
        ev.grant_id = Some(grant.id);
        ev.item = Some(summary.name.clone());
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "targets={} mode={} files={}",
            out.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>().join(","),
            via.label(),
            binary.len()
        ));
        self.audit.record(ev);
        if grant.status == GrantStatus::Consumed {
            let _ =
                self.events.send(Event::GrantChanged { grant_id: grant.id, status: grant.status });
        }
        Response::AccessGranted {
            grant_id: grant.id,
            values: out,
            lease_expires_at: agent.lease_expires_at,
            output_mode: grant.output_mode,
            item_name: Some(summary.name.clone()),
            parts: Vec::new(),
            binary,
            secret_id: Some(secret_id_of(&grant)).filter(|s| !s.is_empty()),
        }
    }

    /// `Renew`: extends the lease unless it already lapsed (then an access triggers approval).
    pub fn renew_lease(&self, agent_id: AgentId) -> Response {
        let Some(mut agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let now = self.clock.now();
        if now >= agent.lease_expires_at {
            return Response::AccessDenied {
                reason: "lease expired; request access to ask the approver for a renewal".into(),
            };
        }
        sesa_core::policy::renew(&mut agent, now);
        if let Err(e) = self.store.put_agent(&agent) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::LeaseRenewed);
        ev.agent_id = Some(agent_id);
        self.audit.record(ev);
        Response::Renewed { lease_expires_at: agent.lease_expires_at }
    }

    /// Revokes a grant. `source` is `approver`, `vault`, `agent_removed`, ...
    pub fn revoke_grant(&self, id: GrantId, source: &str) -> bool {
        let Ok(Some(mut g)) = self.store.grant(id) else {
            return false;
        };
        if g.status != GrantStatus::Active {
            return false;
        }
        // Rows of an earlier generation must not come back across a restart (ADR 0039): the
        // new generation is the minimum on the revocation list in the vault.
        let widest = g.expires_at;
        g.rev += 1;
        g.status = GrantStatus::Revoked;
        if self.store.put_grant(&g).is_err() {
            return false;
        }
        self.queue_revocation(&g, widest);
        let mut ev = self.ev(AuditKind::GrantRevoked);
        ev.agent_id = Some(g.agent_id);
        ev.grant_id = Some(g.id);
        ev.item = Some(g.item.display_name.clone());
        ev.detail = Some(format!("source={source}"));
        self.audit.record(ev);
        let _ =
            self.events.send(Event::GrantChanged { grant_id: id, status: GrantStatus::Revoked });
        true
    }

    /// `sesa revoke` for a grant that is not an active verified one: an unverifiable row (never
    /// served) is deleted and its id remembered; a row of a locked account says so.
    pub fn revoke_unverifiable(&self, id: GrantId) -> Response {
        use crate::store::RowState;
        let signer = self.store.signer_of_row(&id.to_string());
        match self.store.row_state(id) {
            Ok(RowState::Locked) => err(
                ErrorCode::Locked,
                "the account of this grant is locked: unlock it to revoke the grant",
            ),
            Ok(RowState::Invalid(_)) => match self.store.delete_if_invalid(id) {
                Ok(Some(g)) => {
                    // The tombstone is in memory only: an explicit revoke also goes on the
                    // revocation list so the row stays rejected after a restart.
                    match &signer {
                        Some(sg) => self.queue_revocation_for(sg, &g.id, u64::MAX, None),
                        None => self.queue_revocation_entry(&g.account, &g.id, u64::MAX, None),
                    }
                    let mut ev = self.ev(AuditKind::GrantRevoked);
                    ev.grant_id = Some(id);
                    ev.detail = Some(format!(
                        "source=approver account={} unverifiable row deleted: {}",
                        g.account,
                        g.reason.text()
                    ));
                    self.audit.record(ev);
                    Response::GrantsPurged {
                        purged: vec![sesa_ipc::proto::PurgedGrant {
                            id: g.id,
                            account: g.account,
                            reason: g.reason.text().to_owned(),
                        }],
                    }
                }
                Ok(None) => err(ErrorCode::NotFound, "no active grant with this id"),
                Err(e) => internal(&e),
            },
            _ => err(ErrorCode::NotFound, "no active grant with this id"),
        }
    }

    /// Approver edit of a grant (`UpdateGrant`). Active grants and grants whose time limit has
    /// passed can be edited; setting a new expiry reactivates a time-expired grant. Revoked and
    /// consumed grants cannot.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub async fn update_grant(&self, id: GrantId, ch: GrantChanges) -> Response {
        if ch.is_empty() {
            return bad("no changes given");
        }
        let _op = self.op_lock.lock().await;
        let now = self.clock.now();
        let cfg = self.cfg();
        let mut g = match self.store.grant(id) {
            Ok(Some(g)) => g,
            Ok(None) => return err(ErrorCode::NotFound, "no such grant"),
            Err(e) => return internal(&e),
        };
        let wider_expiry = (g.expires_at, g.once);
        match g.status {
            GrantStatus::Active | GrantStatus::Expired => {}
            s => {
                return err(ErrorCode::Conflict, format!("grant is {s} and cannot be edited"));
            }
        }
        let mut changed: Vec<&str> = Vec::new();
        if g.kind == sesa_core::model::GrantKind::Exec && ch.mapping.is_some() {
            return bad("an exec grant has no mapping; it only holds a command pattern");
        }
        if let Some(m) = &ch.mapping {
            let Some(entry) = self.accounts.get(&g.item.item_ref.account) else {
                return bad("the account of this grant is not configured");
            };
            if entry.backend.status().await != BackendStatus::Unlocked {
                return err(
                    ErrorCode::Locked,
                    self.locked_text(&g.item.item_ref.account, "account is locked").await,
                );
            }
            let summary = match entry.backend.resolve(&g.item.item_ref).await {
                Ok(s) => s,
                Err(e) => return backend_err(&e),
            };
            let mapping = match Mapping::parse_with_prefix(m, Some(&env_slug(&summary.name))) {
                Ok(m) => m,
                Err(e) => return bad(format!("invalid mapping: {e}")),
            };
            if mapping.touches_agent_field() {
                return bad("mapping must not include agent_* fields");
            }
            for e in mapping.entries() {
                let sel = &e.selector;
                if matches!(sel, FieldSelector::All) {
                    continue;
                }
                if !summary.fields.iter().any(|d| &d.selector == sel) {
                    return bad(format!(
                        "field \"{sel}\" is empty or does not exist on item \"{}\"",
                        summary.name
                    ));
                }
            }
            if mapping != g.mapping {
                g.mapping = mapping;
                changed.push("mapping");
            }
        }
        let workload = self.store.agent(g.agent_id).ok().flatten().is_some_and(|a| is_workload(&a));
        if let Some(d) = ch.expires {
            if let Err(e) = cfg.policy.check_duration(d) {
                return bad(e.to_string());
            }
            if workload && !crate::relay_trust::duration_ok(d, cfg.oidc.max_grant_secs) {
                return bad(format!(
                    "grants of CI workloads are limited to {} (`[oidc] max_grant`)",
                    sesa_core::duration::format_secs(cfg.oidc.max_grant_secs)
                ));
            }
            let (once, expires_at) = duration_parts(d, now);
            g.once = once;
            g.expires_at = expires_at;
            g.status = GrantStatus::Active;
            changed.push("expires");
        }
        if let Some(r) = &ch.reason {
            let r = r.trim();
            if r.is_empty() || r.contains(['\n', '\r']) {
                return bad("reason must be a non-empty single line");
            }
            if r != g.reason {
                g.reason = r.to_owned();
                changed.push("reason");
            }
        }
        if let Some(o) = ch.output_mode
            && o != g.output_mode
        {
            g.output_mode = o;
            changed.push("output_mode");
        }
        if let Some(p) = ch.command_pattern {
            let p = p.map(|p| p.trim().to_owned()).filter(|p| !p.is_empty());
            if let Some(p) = &p
                && (p.len() > crate::broker::MAX_COMMAND_PATTERN || p.contains(['\n', '\r']))
            {
                return bad("invalid command pattern (single line, at most 512 bytes)");
            }
            // a pattern replaces the exact command of a Once approval
            let dropped_exact = p.is_some() && g.command_exact.take().is_some();
            if dropped_exact || p != g.command_pattern {
                g.command_pattern = p;
                changed.push("command_pattern");
            }
        }
        // Exactly one command is a binding of a single use: remembering needs a pattern.
        if g.command_exact.is_some() && !g.once {
            return bad("an exactly-once grant needs a command pattern to be remembered");
        }
        if let Some(cs) = ch.claims {
            if !workload && !cs.is_empty() {
                return bad("claim constraints only apply to workload agents (CI identities)");
            }
            if cs.len() > 16 {
                return bad("at most 16 claim constraints");
            }
            if cs != g.bindings.claims {
                g.bindings.claims = cs;
                changed.push("claims");
            }
        }
        if let Some(c) = ch.confirm_each_use
            && c != g.confirm_each_use
        {
            g.confirm_each_use = c;
            changed.push("confirm_each_use");
        }
        if let Some(c) = ch.cwd_prefix {
            if let Some(p) = &c
                && !p.is_absolute()
            {
                return bad("cwd prefix must be an absolute path");
            }
            if c != g.bindings.cwd_prefix {
                g.bindings.cwd_prefix = c;
                changed.push("cwd_prefix");
            }
        }
        if let Some(c) = ch.container {
            let c = c.and_then(sesa_core::container::ContainerBinding::normalized);
            if let Some(c) = &c
                && let Err(m) = check_container_binding(c)
            {
                return bad(m);
            }
            if c != g.bindings.container {
                g.bindings.container = c;
                changed.push("container");
            }
        }
        if let Some(h) = ch.host {
            let h = h.map(|h| h.trim().to_owned()).filter(|h| !h.is_empty());
            if let Some(h) = &h
                && (h.len() > 255 || h.chars().any(char::is_control))
            {
                return bad("invalid host binding");
            }
            if h != g.bindings.host {
                g.bindings.host = h;
                changed.push("host");
            }
        }
        // Bound to a shared relay host (ADR 0018): the whole validity must stay within the limit.
        if !workload
            && (changed.contains(&"expires") || changed.contains(&"host"))
            && let Some(h) = g.bindings.host.as_deref().filter(|h| *h != sesa_core::model::HOST_ANY)
            && let Some(max) = self.shared_limit_for_host(h, Some(g.agent_id))
        {
            // A new validity counts from now (the duration limit is measured from the grant).
            if changed.contains(&"expires") {
                g.granted_at = now;
            }
            if !g.within_secs(max) {
                return bad(crate::relay_trust::refusal(h, max));
            }
        }
        if changed.is_empty() {
            return Response::GrantUpdated { grant: Box::new(g) };
        }
        // Every approver change starts a new generation (ADR 0039); uses do not.
        g.rev += 1;
        if let Err(e) = self.store.put_grant(&g) {
            return crate::store_err(&e);
        }
        // A narrowing (shorter validity, tighter binding, fewer fields) must survive a replay
        // of the old row across a restart: the new generation becomes the minimum on the
        // revocation list. A widening needs no entry (its generation is higher than the old
        // row's, which stays valid history only until the list says otherwise).
        let shorter =
            changed.contains(&"expires") && expiry_narrowed(wider_expiry, (g.expires_at, g.once));
        let tighter = changed.iter().any(|c| {
            matches!(
                *c,
                "mapping"
                    | "output_mode"
                    | "command_pattern"
                    | "claims"
                    | "confirm_each_use"
                    | "cwd_prefix"
                    | "container"
                    | "host"
            )
        });
        if shorter || tighter {
            self.queue_revocation(&g, wider_expiry.0);
        }
        let mut ev = self.ev(AuditKind::GrantUpdated);
        ev.agent_id = Some(g.agent_id);
        ev.grant_id = Some(g.id);
        ev.item = Some(g.item.display_name.clone());
        ev.detail = Some(format!("changed={}", changed.join(",")));
        self.audit.record(ev);
        let _ = self.events.send(Event::GrantChanged { grant_id: g.id, status: g.status });
        Response::GrantUpdated { grant: Box::new(g) }
    }
}
