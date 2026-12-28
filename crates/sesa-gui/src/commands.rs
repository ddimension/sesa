//! Tauri commands: thin typed wrappers over `sesa-client`. There is deliberately no command
//! that returns secret values: the GUI is an approver, it never reads item fields.

use std::process::{Command, Stdio};
use std::sync::Arc;

use secrecy::ExposeSecret;
use serde::Serialize;
use sesa_client::proto::{
    AccountPlacements, AccountStatus, AgentInfo, GrantChanges, InboxEntry, ListedItem,
    PendingApproval, PendingKind, Placement, ReconnectResult, SendInfo,
};
use sesa_core::ids::{AccountId, GrantId, RequestId, SecretId};
use sesa_core::model::{AccessMode, AuditEvent, Grant};
use tauri::{AppHandle, State};

use crate::core::{ConnState, Core};
use crate::logic::{
    self, DecideInput, MapEntry, SendDecisionInput, build_send_decision, check_reprompt,
    check_reprompt_all, check_ssh_decision, chosen_items, find_item, is_renewal,
    is_use_confirmation,
};
use crate::source::Source;
use crate::windows;

type Res<T> = Result<T, String>;
type Ctx<'a> = State<'a, Arc<Core>>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[tauri::command]
pub fn connection(core: Ctx) -> ConnState {
    core.conn_state()
}

#[tauri::command]
pub async fn status(core: Ctx<'_>, source: Option<String>) -> Res<Vec<AccountStatus>> {
    core.client_for(source.as_deref())
        .await?
        .status()
        .await
        .map_err(err)
}

/// Approvals waiting on the source: this computer's queue or the attached hub's list.
#[tauri::command]
pub fn list_pending(core: Ctx, source: Option<String>) -> Res<Vec<PendingApproval>> {
    Ok(core.pending_of(&Source::parse(source.as_deref())?))
}

/// Policy default of the renew interval of the daemon that owns the request. A hub's value
/// comes from its settings (one call over the forwarded socket) and is remembered per hub for
/// the GUI session.
async fn default_renew(core: &Core, client: &sesa_client::Client, src: &Source) -> u64 {
    static HUB_RENEW: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<String, u64>>,
    > = std::sync::LazyLock::new(Default::default);
    match src {
        Source::Local => core
            .paths
            .config
            .as_ref()
            .map_or(3600, |c| c.policy.default_renew_secs),
        Source::Hub(h) => {
            let cached = HUB_RENEW
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(h)
                .copied();
            if let Some(v) = cached {
                return v;
            }
            match client
                .settings_get()
                .await
                .ok()
                .and_then(|v| v.values.get("policy.default_renew_secs")?.as_u64())
            {
                Some(v) => {
                    HUB_RENEW
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(h.clone(), v);
                    v
                }
                None => 3600,
            }
        }
    }
}

/// Everything the approval window needs besides the request itself.
#[derive(Debug, Serialize)]
pub struct ApprovalContext {
    /// The vault item (descriptors only, no values), if it could be resolved.
    pub item: Option<ListedItem>,
    /// Selectable fields of the item (no `*`, no `agent_*`).
    pub selectors: Vec<String>,
    /// The requested mapping as editor entries.
    pub requested: Vec<MapEntry>,
    /// Convention-based target suggestions for all selectable fields.
    pub suggested: Vec<MapEntry>,
    /// Renew interval to preselect (agent's current one, else the policy default).
    pub renew_secs: u64,
    /// `renew_secs` is the agent's own current interval. Otherwise it is only the policy default
    /// (unknown agent, failed lookup): the frontend then sends an interval only when the user
    /// edited it, so an approval never overwrites an interval it could not see.
    pub renew_known: bool,
    pub reprompt: bool,
}

#[tauri::command]
pub async fn approval_context(
    core: Ctx<'_>,
    request_id: RequestId,
    source: Option<String>,
) -> Res<ApprovalContext> {
    let p = core
        .pending_in(source.as_deref(), request_id)
        .ok_or("request is no longer pending")?;
    let client = core.client_for(source.as_deref()).await?;
    let src = Source::parse(source.as_deref())?;
    // The agent of the request (every kind but a pairing has one): its current renew interval
    // is preselected, and only a known value counts as "unchanged".
    let request_agent = match &p.kind {
        PendingKind::Access { agent_id, .. }
        | PendingKind::PickItem { agent_id, .. }
        | PendingKind::Multi { agent_id, .. }
        | PendingKind::CaptureCommand { agent_id, .. }
        | PendingKind::Send { agent_id, .. } => Some(*agent_id),
        _ => None,
    };
    let PendingKind::Access {
        item_display,
        mapping,
        item: item_ref,
        ..
    } = &p.kind
    else {
        let default = default_renew(&core, &client, &src).await;
        let (renew_secs, renew_known) = match request_agent {
            Some(id) => match client.list_agents().await {
                Ok(a) => a
                    .into_iter()
                    .find(|x| x.id == id)
                    .map_or((default, false), |a| (a.renew_interval_secs, true)),
                Err(_) => (default, false),
            },
            None => (default, false),
        };
        return Ok(ApprovalContext {
            item: None,
            selectors: vec![],
            requested: vec![],
            suggested: vec![],
            renew_secs,
            renew_known,
            reprompt: false,
        });
    };
    // One round trip of latency instead of three in a row (a hub's calls travel over an ssh
    // forwarded socket), and only the account of the request instead of every account.
    let (items, agents, default_renew) = tokio::join!(
        client.list_items(item_ref.account.clone()),
        client.list_agents(),
        default_renew(&core, &client, &src),
    );
    let items = items.unwrap_or_default();
    let item = find_item(&items, &p).cloned();
    let own = agents
        .ok()
        .and_then(|a| a.into_iter().find(|x| Some(x.id) == request_agent));
    let renew_known = own.is_some();
    let renew_secs = own.map_or(default_renew, |a| a.renew_interval_secs);
    let selectors = item
        .as_ref()
        .map(|li| logic::selectable(&li.item))
        .unwrap_or_default();
    let prefix = item_display.clone().unwrap_or_default();
    Ok(ApprovalContext {
        suggested: logic::mapping_suggest(&prefix, &selectors).unwrap_or_default(),
        requested: logic::mapping_parse(&mapping.to_string(), None).unwrap_or_default(),
        reprompt: item.as_ref().is_some_and(|li| li.item.reprompt),
        item,
        selectors,
        renew_secs,
        renew_known,
    })
}

/// The account an access request names (to list only that account's items).
fn item_account(p: &PendingApproval) -> Option<AccountId> {
    match &p.kind {
        PendingKind::Access { item, .. } => item.account.clone(),
        _ => None,
    }
}

/// Sends the decision. Re-validates everything the frontend claims (unlimited and reveal
/// confirmation, re-prompt item name) so a buggy or compromised frontend cannot skip it.
#[tauri::command]
pub async fn decide(
    core: Ctx<'_>,
    input: DecideInput,
    confirm_reveal: Option<bool>,
    source: Option<String>,
) -> Res<()> {
    let pending = core.pending_in(source.as_deref(), input.request_id);
    let approve = input.approve;
    let mut params = input.clone().into_params()?;
    // Without the request in the cache the checks below cannot run: never approve blind.
    if approve && pending.is_none() {
        return Err("request is no longer pending".into());
    }
    if approve && let Some(p) = &pending {
        if is_renewal(p) {
            // Renewal only: no grant parameters apply.
            params.mapping = None;
            params.output_mode = None;
            params.command_pattern = None;
            params.confirm_each_use = false;
        } else if is_use_confirmation(p) {
            // Light confirmation of one use (I1): no grant is created or changed; reveal
            // requests still need the explicit confirmation.
            params.mapping = None;
            params.output_mode = None;
            params.command_pattern = None;
            params.extend_grant = None;
            params.confirm_each_use = false;
            if let PendingKind::Access { mode, .. } = &p.kind
                && *mode == AccessMode::Reveal
                && confirm_reveal != Some(true)
            {
                return Err("reveal requests need an explicit confirmation".into());
            }
        } else if let PendingKind::Access { mode, ssh, .. } = &p.kind {
            if ssh.is_some() {
                check_ssh_decision(p, &input)?;
                // Fixed fields, no output: nothing the approver may change.
                params.mapping = None;
                params.output_mode = None;
            }
            if *mode == AccessMode::Reveal && confirm_reveal != Some(true) {
                return Err("reveal requests need an explicit confirmation".into());
            }
            let client = core.client_for(source.as_deref()).await?;
            let items = client.list_items(item_account(p)).await.unwrap_or_default();
            params.note = check_reprompt(find_item(&items, p), input.reprompt_name.as_deref())?;
        } else if matches!(
            &p.kind,
            PendingKind::PickItem { .. } | PendingKind::Multi { .. }
        ) {
            let mode = match &p.kind {
                PendingKind::PickItem { mode, .. } | PendingKind::Multi { mode, .. } => *mode,
                _ => AccessMode::Exec,
            };
            if mode == AccessMode::Reveal && confirm_reveal != Some(true) {
                return Err("reveal requests need an explicit confirmation".into());
            }
            let client = core.client_for(source.as_deref()).await?;
            let items = client.list_items(None).await.unwrap_or_default();
            let chosen = chosen_items(&items, p, &input);
            params.note = check_reprompt_all(&chosen, &input.reprompt_names)?;
        }
    }
    core.client_for(source.as_deref())
        .await?
        .decide(params)
        .await
        .map_err(err)
}

/// Result of approving a send request, for the approver's result dialog only. URL and
/// password are intentionally returned here (and nowhere else); the frontend keeps them in
/// component state only.
#[derive(Serialize)]
pub struct SendResult {
    pub send: SendInfo,
    pub url: String,
    pub password: Option<String>,
}

/// Approves a send request with the limits the approver chose (validated against the policy
/// limits of the request) and creates the Send.
#[tauri::command]
pub async fn decide_send(
    core: Ctx<'_>,
    request_id: RequestId,
    input: SendDecisionInput,
    source: Option<String>,
) -> Res<SendResult> {
    let p = core
        .pending_in(source.as_deref(), request_id)
        .ok_or("request is no longer pending")?;
    let decision = build_send_decision(&p.kind, &input)?;
    // Keep the approval window open: it shows the URL and password once.
    let client = core.client_for(source.as_deref()).await?;
    windows::hold_approval(true);
    windows::send_in_flight(true);
    let r = client.decide_send(request_id, decision).await;
    windows::send_in_flight(false);
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            windows::hold_approval(false);
            return Err(err(e));
        }
    };
    Ok(SendResult {
        send: r.send,
        url: r.url.expose_secret().to_owned(),
        password: r.password.map(|p| p.expose_secret().to_owned()),
    })
}

/// Sends created through sesa (metadata only), newest first.
#[tauri::command]
pub async fn list_sends(core: Ctx<'_>) -> Res<Vec<SendInfo>> {
    core.client()?.list_sends().await.map_err(err)
}

/// Deletes a Send on the server (the link stops working at once).
#[tauri::command]
pub async fn revoke_send(core: Ctx<'_>, id: String) -> Res<()> {
    core.client()?.revoke_send(&id).await.map_err(err)
}

/// State of the ssh-agent and its keys (ADR 0012; metadata and public keys only).
#[tauri::command]
pub async fn ssh_agent_info(core: Ctx<'_>) -> Res<sesa_client::SshAgentStatus> {
    core.client()?.ssh_agent_info().await.map_err(err)
}

/// Status page: daemon, accounts, relays, active agents, counters and endpoints (G2).
#[tauri::command]
pub async fn status_report(
    core: Ctx<'_>,
    window: Option<sesa_client::proto::StatusWindow>,
    source: Option<String>,
) -> Res<sesa_client::proto::StatusReport> {
    core.client_for(source.as_deref())
        .await?
        .status_report(window)
        .await
        .map_err(err)
}

/// Rotates the grant signing key of an account (ADR 0039).
#[tauri::command]
pub async fn grants_rekey(
    core: Ctx<'_>,
    account: Option<String>,
    drop_previous: bool,
    source: Option<String>,
) -> Res<sesa_client::proto::GrantsRekeyed> {
    core.client_for(source.as_deref())
        .await?
        .grants_rekey(account.as_deref().map(Into::into), drop_previous)
        .await
        .map_err(err)
}

/// Lists (`rows` = null) or adopts unsigned grant rows (ADR 0039); `rows` carry the digests
/// of the listing.
#[tauri::command]
pub async fn grants_adopt(
    core: Ctx<'_>,
    account: Option<String>,
    rows: Option<Vec<sesa_client::proto::AdoptSelection>>,
    source: Option<String>,
) -> Res<sesa_client::proto::GrantsAdoptReport> {
    core.client_for(source.as_deref())
        .await?
        .grants_adopt(account.as_deref().map(Into::into), rows)
        .await
        .map_err(err)
}

/// Deletes the grant rows that do not verify (ADR 0039).
#[tauri::command]
pub async fn grants_purge_invalid(
    core: Ctx<'_>,
    account: Option<String>,
    source: Option<String>,
) -> Res<Vec<sesa_client::proto::PurgedGrant>> {
    core.client_for(source.as_deref())
        .await?
        .grants_purge_invalid(account.as_deref().map(Into::into))
        .await
        .map_err(err)
}

/// The configuration change the daemon holds for a confirmation, if any (ADR 0024).
#[tauri::command]
pub async fn config_pending(
    core: Ctx<'_>,
    source: Option<String>,
) -> Res<Option<sesa_client::proto::PendingConfigInfo>> {
    core.client_for(source.as_deref())
        .await?
        .config_pending()
        .await
        .map_err(err)
}

/// Accepts or rejects the held configuration change identified by `hash` (ADR 0024).
#[tauri::command]
pub async fn config_decide(
    core: Ctx<'_>,
    hash: String,
    accept: bool,
    source: Option<String>,
) -> Res<Option<sesa_client::proto::PendingConfigInfo>> {
    core.client_for(source.as_deref())
        .await?
        .config_decide(&hash, accept)
        .await
        .map_err(err)
}

#[tauri::command]
pub async fn list_grants(core: Ctx<'_>, source: Option<String>) -> Res<Vec<Grant>> {
    core.client_for(source.as_deref())
        .await?
        .list_all_grants()
        .await
        .map_err(err)
}

/// Starts the deep model review of an open request (ADR 0037, R3); the result arrives as an
/// `approval_updated` event.
#[tauri::command]
pub async fn review_deep(core: Ctx<'_>, request_id: RequestId, source: Option<String>) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .review_deep(request_id)
        .await
        .map_err(err)
}

#[tauri::command]
pub async fn revoke(core: Ctx<'_>, grant_id: GrantId, source: Option<String>) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .revoke(grant_id)
        .await
        .map_err(err)
}

#[tauri::command]
pub async fn update_grant(
    core: Ctx<'_>,
    grant_id: GrantId,
    changes: GrantChanges,
    source: Option<String>,
) -> Res<Grant> {
    core.client_for(source.as_deref())
        .await?
        .update_grant(grant_id, changes)
        .await
        .map_err(err)
}

/// Input of `create_grant` (the UI's "add grant" / "duplicate grant" actions).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CreateGrantInput {
    pub agent_id: sesa_core::ids::AgentId,
    /// Item reference (name, UUID or `vw://` URI).
    pub item: String,
    /// `TARGET=selector,...`
    pub mapping: String,
    #[serde(default)]
    pub reason: Option<String>,
    /// `once`, `unlimited` or `<n>[smhd]` (default `1h`).
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub output_mode: Option<sesa_core::model::OutputMode>,
    #[serde(default)]
    pub command_pattern: Option<String>,
    #[serde(default)]
    pub cwd_prefix: Option<std::path::PathBuf>,
    /// Container binding (ADR 0031).
    #[serde(default)]
    pub container: Option<sesa_core::container::ContainerBinding>,
    #[serde(default)]
    pub host: Option<String>,
    /// `reprompt-confirmed` for re-prompt items (the UI asks for the item name first).
    #[serde(default)]
    pub note: Option<String>,
    /// Every use of the grant needs a fresh confirmation (I1).
    #[serde(default)]
    pub confirm_each_use: bool,
    /// CI workloads: claim constraints, `claim=pattern`.
    #[serde(default)]
    pub claims: Vec<String>,
}

/// Creates a grant for an agent without a request (`sesa grants add`).
#[tauri::command]
pub async fn create_grant(
    core: Ctx<'_>,
    input: CreateGrantInput,
    source: Option<String>,
) -> Res<Grant> {
    let duration: sesa_core::duration::GrantDuration = input
        .expires
        .as_deref()
        .unwrap_or("1h")
        .parse()
        .map_err(|e: sesa_core::duration::DurationError| e.to_string())?;
    core.client_for(source.as_deref())
        .await?
        .create_grant(sesa_client::CreateGrantParams {
            agent_id: input.agent_id,
            item: input.item,
            mapping: input.mapping,
            reason: input.reason,
            duration,
            output_mode: input.output_mode,
            command_pattern: input.command_pattern,
            cwd_prefix: input.cwd_prefix,
            container: input.container,
            host: input.host,
            note: input.note,
            confirm_each_use: input.confirm_each_use,
            claims: sesa_core::oidc::parse_constraints(&input.claims).map_err(|e| e.to_string())?,
        })
        .await
        .map_err(err)
}

/// Sets the item policy (`sesa items policy`): `always` = confirm every use, `off` = none.
#[tauri::command]
pub async fn set_item_policy(
    core: Ctx<'_>,
    item: String,
    confirm: sesa_core::item_policy::ConfirmMode,
) -> Res<()> {
    core.client()?
        .set_item_policy(item, confirm)
        .await
        .map(|_| ())
        .map_err(err)
}

#[tauri::command]
pub async fn list_agents(core: Ctx<'_>, source: Option<String>) -> Res<Vec<AgentInfo>> {
    core.client_for(source.as_deref())
        .await?
        .list_agents()
        .await
        .map_err(err)
}

#[tauri::command]
pub async fn audit_tail(core: Ctx<'_>, n: usize, source: Option<String>) -> Res<Vec<AuditEvent>> {
    core.client_for(source.as_deref())
        .await?
        .audit_tail(n.min(1000))
        .await
        .map_err(err)
}

/// Items with field descriptors (names and types), never values.
#[tauri::command]
pub async fn list_items(
    core: Ctx<'_>,
    account: Option<AccountId>,
    scope_of: Option<sesa_core::ids::AgentId>,
    source: Option<String>,
) -> Res<Vec<ListedItem>> {
    core.client_for(source.as_deref())
        .await?
        .list_items_scoped(account, scope_of)
        .await
        .map_err(err)
}

/// Names and placement of all items per account (search scope picker; metadata only).
#[tauri::command]
pub async fn scope_catalog(
    core: Ctx<'_>,
    source: Option<String>,
) -> Res<Vec<sesa_client::proto::CatalogAccount>> {
    core.client_for(source.as_deref())
        .await?
        .scope_catalog()
        .await
        .map_err(err)
}

/// Result of `scope_preview`.
#[derive(Debug, Serialize)]
pub struct ScopePreviewOut {
    pub total: usize,
    pub items: Vec<sesa_client::proto::ScopePreviewItem>,
}

/// Items an entry list covers right now (count and the first `limit` names).
#[tauri::command]
pub async fn scope_preview(
    core: Ctx<'_>,
    entries: Vec<sesa_core::scope::ScopeEntry>,
    limit: Option<usize>,
    source: Option<String>,
) -> Res<ScopePreviewOut> {
    let (total, items) = core
        .client_for(source.as_deref())
        .await?
        .scope_preview(entries, limit)
        .await
        .map_err(err)?;
    Ok(ScopePreviewOut { total, items })
}

/// Sets the search scope and/or its options of an agent (`None` = unchanged).
#[tauri::command]
pub async fn agent_set_scope(
    core: Ctx<'_>,
    agent_id: sesa_core::ids::AgentId,
    entries: Option<Vec<sesa_core::scope::ScopeEntry>>,
    show_uri_hosts: Option<bool>,
    restrict_requests: Option<bool>,
    source: Option<String>,
) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .set_agent_scope(agent_id, entries, show_uri_hosts, restrict_requests)
        .await
        .map_err(err)
}

#[tauri::command]
pub async fn lock(core: Ctx<'_>, account: Option<AccountId>, source: Option<String>) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .lock(account)
        .await
        .map_err(err)
}

#[tauri::command]
pub async fn reconnect(
    core: Ctx<'_>,
    account: Option<AccountId>,
    source: Option<String>,
) -> Res<Vec<ReconnectResult>> {
    core.client_for(source.as_deref())
        .await?
        .reconnect(account)
        .await
        .map_err(err)
}

#[tauri::command]
pub fn mapping_parse(mapping: String, prefix: Option<String>) -> Res<Vec<MapEntry>> {
    logic::mapping_parse(&mapping, prefix.as_deref())
}

#[tauri::command]
pub fn mapping_build(entries: Vec<MapEntry>) -> Res<String> {
    logic::mapping_build(&entries)
}

#[tauri::command]
pub fn mapping_suggest(prefix: String, selectors: Vec<String>) -> Res<Vec<MapEntry>> {
    logic::mapping_suggest(&prefix, &selectors)
}

/// Open inbox entries (metadata and proposals, never values).
#[tauri::command]
pub async fn inbox_list(core: Ctx<'_>, source: Option<String>) -> Res<Vec<InboxEntry>> {
    core.client_for(source.as_deref())
        .await?
        .inbox_list()
        .await
        .map_err(err)
}

/// The host inventory of ssh_exec (ADR 0038): destinations, host key fingerprints, remembered
/// key, facts. Public data only.
#[tauri::command]
pub async fn hosts_list(
    core: Ctx<'_>,
    source: Option<String>,
) -> Res<Vec<sesa_client::proto::HostInfo>> {
    core.client_for(source.as_deref())
        .await?
        .hosts_list(None)
        .await
        .map_err(err)
}

/// Removes a host from the inventory (the next ssh_exec to it is a first contact again).
#[tauri::command]
pub async fn host_forget(core: Ctx<'_>, host: String, source: Option<String>) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .host_forget(host)
        .await
        .map_err(err)
}

/// Re-scans a host and returns the stored and the offered host keys (nothing is changed).
#[tauri::command]
pub async fn host_rekey_preview(
    core: Ctx<'_>,
    host: String,
    source: Option<String>,
) -> Res<sesa_client::proto::RekeyPreview> {
    core.client_for(source.as_deref())
        .await?
        .host_rekey_preview(host)
        .await
        .map_err(err)
}

/// Replaces the stored host keys by the offered ones; `confirmed` are the fingerprints the user saw.
#[tauri::command]
pub async fn host_rekey(
    core: Ctx<'_>,
    host: String,
    confirmed: Vec<String>,
    source: Option<String>,
) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .host_rekey(host, confirmed)
        .await
        .map_err(err)
}

/// Collects the system facts of a host again with a read-only ssh run from THIS computer (the
/// remembered key or the local ssh-agent); this computer's daemon owns the inventory entry.
#[tauri::command]
pub async fn host_probe(core: Ctx<'_>, host: String) -> Res<()> {
    let c = core.client()?;
    sesa_client::ssh_exec::probe_host(&c, &host)
        .await
        .map_err(|e| e.to_string())
}

/// Folders, organizations and writable collections per unlocked account (picker data).
#[tauri::command]
pub async fn placement_options(
    core: Ctx<'_>,
    account: Option<AccountId>,
    source: Option<String>,
) -> Res<Vec<AccountPlacements>> {
    core.client_for(source.as_deref())
        .await?
        .placement_options(account)
        .await
        .map_err(err)
}

/// Result of `inbox_place`.
#[derive(Debug, Serialize)]
pub struct PlacedItem {
    pub account: AccountId,
    pub item_id: uuid::Uuid,
    pub item_name: String,
    /// Created folders / collections and existing ones selected instead of duplicates.
    pub notes: Vec<String>,
}

/// Places an inbox entry (`sesa inbox place`); the daemon validates the placement.
#[tauri::command]
pub async fn inbox_place(
    core: Ctx<'_>,
    secret_id: SecretId,
    placement: Placement,
    source: Option<String>,
) -> Res<PlacedItem> {
    let (account, item_id, item_name, notes) = core
        .client_for(source.as_deref())
        .await?
        .inbox_place_notes(secret_id, placement)
        .await
        .map_err(err)?;
    Ok(PlacedItem {
        account,
        item_id,
        item_name,
        notes,
    })
}

/// Discards an inbox entry: deletes the staged value permanently and revokes its grants.
#[tauri::command]
pub async fn inbox_discard(core: Ctx<'_>, secret_id: SecretId, source: Option<String>) -> Res<()> {
    core.client_for(source.as_deref())
        .await?
        .inbox_discard(secret_id)
        .await
        .map_err(err)
}

/// Starts `sesad --foreground` detached (from `~/bin` or `PATH`).
#[tauri::command]
pub fn start_sesad() -> Res<()> {
    spawn_sesad()
}

pub fn spawn_sesad() -> Res<()> {
    let exe = locate_sesad().ok_or("sesad not found next to sesa-gui, in ~/bin or in PATH")?;
    let mut cmd = Command::new(exe);
    cmd.arg("--foreground")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    #[cfg(windows)]
    sesa_client::sys::detach_child(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start sesad: {e}"))?;
    // Reap it if it exits while the GUI runs; it keeps running if the GUI quits.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// The `sesad` the GUI starts: on Linux `~/bin` then `PATH`; on Windows first the one installed
/// next to the GUI (the MSI layout), so that nothing earlier in `PATH` is taken.
pub(crate) fn locate_sesad() -> Option<std::path::PathBuf> {
    let path = std::env::var("PATH").ok();
    #[cfg(windows)]
    {
        sesa_client::daemon::find_sesad(None, std::env::current_exe().ok(), path.as_deref())
    }
    #[cfg(not(windows))]
    {
        crate::logic::find_sesad(std::env::var("HOME").ok().as_deref(), path.as_deref())
    }
}

#[tauri::command]
pub fn open_dashboard(app: AppHandle) -> Res<()> {
    windows::open_dashboard(&app).map_err(err)
}

/// Opens the approval window, optionally at one request (`focus_source` / `focus_id`: the
/// request clicked on the Approvals page, of this computer or an attached hub).
#[tauri::command]
pub fn open_approval(
    app: AppHandle,
    focus_source: Option<String>,
    focus_id: Option<String>,
) -> Res<()> {
    if let Some(request_id) = focus_id {
        let source = Source::parse(focus_source.as_deref())?;
        windows::focus_request(
            &app,
            windows::FocusRequest {
                source: match source {
                    Source::Local => crate::source::LOCAL.to_owned(),
                    Source::Hub(h) => h,
                },
                request_id,
            },
        );
    }
    windows::open_approval(&app, true).map_err(err)
}

/// The request the approval window was asked to show (taken once; `None` = the first one).
#[tauri::command]
pub fn approval_focus() -> Option<windows::FocusRequest> {
    windows::take_focus()
}

#[tauri::command]
pub fn close_approval(app: AppHandle) {
    windows::close_approval(&app);
}

/// The Send result dialog was closed: the approval window may close again (when no request
/// is pending).
#[tauri::command]
pub fn release_approval(app: AppHandle, core: Ctx) {
    windows::hold_approval(false);
    if core.pending().is_empty() && core.hub_pending_all().is_empty() {
        windows::close_approval(&app);
    }
}

#[tauri::command]
pub fn app_info() -> serde_json::Value {
    serde_json::json!({ "name": "sesa-gui", "version": env!("CARGO_PKG_VERSION") })
}

/// Versions of the running daemon and of this GUI (for the "restart the daemon" banner).
#[derive(Debug, Serialize)]
pub struct DaemonVersionStatus {
    /// Version the daemon reported in the handshake (`None`: not connected or an old daemon).
    pub daemon_version: Option<String>,
    pub gui_version: String,
    /// True if a daemon is connected and its version differs from this GUI's.
    pub mismatch: bool,
}

#[tauri::command]
pub fn daemon_version_status(core: Ctx) -> DaemonVersionStatus {
    let gui_version = sesa_core::version::current();
    let (daemon_version, mismatch) = match core.client() {
        Ok(c) => (
            c.daemon_version().map(str::to_owned),
            c.version_warning().is_some(),
        ),
        Err(_) => (None, false),
    };
    DaemonVersionStatus {
        daemon_version,
        gui_version,
        mismatch,
    }
}

/// Stops the daemon gracefully (accounts are locked) and starts the installed version. The
/// connection loop reconnects on its own; accounts have to be unlocked again.
#[tauri::command]
pub async fn restart_daemon(core: Ctx<'_>) -> Res<()> {
    let socket = core.paths.socket.clone();
    if sesa_client::daemon::reachable(&socket).await {
        let client = core.client()?;
        let pid = client.daemon_pid();
        client.stop_daemon().map_err(err)?;
        drop(client);
        if !sesa_client::daemon::wait_gone(&socket, pid, std::time::Duration::from_secs(10)).await {
            return Err("sesad did not stop in time".into());
        }
    }
    sesa_client::daemon::start(&core.paths)
        .await
        .map(|_| ())
        .map_err(err)
}

// ---- Remote hosts (R1b): thin wrappers over `sesa remote ...` ----

pub(crate) fn sesa_binary() -> Res<std::path::PathBuf> {
    crate::remotes::find_sesa(
        std::env::current_exe().ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::var("PATH").ok().as_deref(),
    )
    .ok_or_else(|| {
        "the `sesa` command line tool was not found (install it next to sesa-gui or in ~/bin)"
            .to_owned()
    })
}

async fn sesa_remote(core: &Core, args: Vec<String>) -> Res<serde_json::Value> {
    let sesa = sesa_binary()?;
    let socket = core.paths.socket.clone();
    let config = core.paths.config_file.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::remotes::run(&sesa, &socket, &config, &a)
    })
    .await
    .map_err(err)?
}

/// Remotes set up with `sesa remote add` plus the relay state of the daemon.
#[tauri::command]
pub async fn remotes_list(core: Ctx<'_>) -> Res<serde_json::Value> {
    // The stored records come from the CLI; the relay state comes from the GUI's own approver
    // connection (the child has no terminal, hence no CLI presence, ADR 0023).
    let mut v = sesa_remote(&core, vec!["list".into()]).await?;
    let reports = match core.client() {
        Ok(c) => c.status_report(None).await.ok().map(|r| r.relays),
        Err(_) => None,
    };
    crate::remotes::merge_relay_state(&mut v, reports.as_deref());
    Ok(v)
}

/// Dry run of `sesa remote add`: probes the host and lists every planned change.
#[tauri::command]
pub async fn remote_add_plan(
    core: Ctx<'_>,
    host: String,
    name: Option<String>,
) -> Res<serde_json::Value> {
    let a = crate::remotes::add_args(&host, name.as_deref(), &["--dry-run"])?;
    sesa_remote(&core, a.into_iter().map(str::to_owned).collect()).await
}

/// `sesa remote add --yes`: installs, configures, writes the ssh config and pairs; returns after
/// the pairing was approved (in this GUI) or failed.
#[tauri::command]
pub async fn remote_add(
    core: Ctx<'_>,
    host: String,
    name: Option<String>,
) -> Res<serde_json::Value> {
    let args = |flag: &'static str| -> Res<Vec<String>> {
        let a = crate::remotes::add_args(&host, name.as_deref(), &[flag])?;
        Ok(a.into_iter().map(str::to_owned).collect())
    };
    let new_link = if crate::remotes::stdio_links(&core.paths.config_file) {
        set_up_link(&core, args("--dry-run")?).await?
    } else {
        None
    };
    let res = sesa_remote(&core, args("--yes")?).await;
    if res.is_err()
        && let Some(name) = new_link
        && let Ok(c) = core.client()
    {
        // no half set-up link; the error of the run is what the user needs
        let _ = c.remote_link_remove(&name).await;
    }
    res
}

/// A new stdio link needs presence, which the `sesa` child does not have: the GUI asks the daemon
/// for it as the approver, then the child finds the identical link (which needs nothing). The
/// link starts to work once the child has installed sesa on the host. Returns the name of a link
/// this call added.
async fn set_up_link(core: &Core, dry_run: Vec<String>) -> Res<Option<String>> {
    let plan = sesa_remote(core, dry_run).await?;
    let Some(l) = crate::remotes::link_request(&plan)? else {
        return Ok(None);
    };
    let c = core.client()?;
    let existed = c
        .remote_links()
        .await
        .map_err(err)?
        .iter()
        .any(|x| x.name == l.name);
    c.remote_link_set(
        &l.name,
        &l.host,
        l.ssh_config.as_deref(),
        &l.bin_dir,
        &l.forward_dir,
    )
    .await
    .map_err(err)?;
    Ok((!existed).then_some(l.name))
}

#[tauri::command]
pub async fn remote_upgrade(core: Ctx<'_>, name: String) -> Res<()> {
    crate::remotes::add_args(&name, None, &[])?;
    sesa_remote(&core, vec!["upgrade".into(), name, "--yes".into()])
        .await
        .map(|_| ())
}

#[tauri::command]
pub async fn remote_remove(core: Ctx<'_>, name: String, uninstall: bool) -> Res<()> {
    crate::remotes::add_args(&name, None, &[])?;
    let mut a = vec!["remove".to_owned(), name.clone(), "--yes".to_owned()];
    if uninstall {
        a.push("--uninstall".into());
    }
    // The child cannot revoke the relay: keep the pairing there and revoke it here.
    let list = sesa_remote(&core, vec!["list".into()]).await?;
    let relay = crate::remotes::relay_id_of(&list, &name);
    a.push("--keep-pairing".into());
    sesa_remote(&core, a).await?;
    let Some(id) = relay.and_then(|id| id.parse().ok()) else {
        return Ok(());
    };
    let failed = |e: &dyn std::fmt::Display| {
        format!(
            "the remote was removed, but revoking its relay failed ({e}): remove it on the Agents page"
        )
    };
    match core
        .client()
        .map_err(|e| failed(&e))?
        .remove_agent(id)
        .await
    {
        Ok(())
        | Err(sesa_client::Error::Server {
            code: sesa_client::proto::ErrorCode::NotFound,
            ..
        }) => Ok(()),
        Err(e) => Err(failed(&e)),
    }
}
