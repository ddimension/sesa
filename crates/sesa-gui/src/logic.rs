//! Pure logic of the GUI backend (no Tauri types): decision input validation, mapping helpers
//! for the editor, tooltip texts, reconnect backoff and the pending queue. Unit tested.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sesa_client::DecideParams;
use sesa_client::ItemSummary;
use sesa_client::proto::{ListedItem, PendingApproval, PendingKind, SendDecision, SendDeliver};
use sesa_core::duration::{GrantDuration, check_renew};
use sesa_core::ids::{GrantId, RequestId};
use sesa_core::item_ref::ItemKey;
use sesa_core::mapping::{EnvName, Mapping, MappingEntry, env_slug, suggest_mapping};
use sesa_core::model::{OutputMode, glob_match};
use sesa_core::policy::ApprovalReason;
use sesa_core::selector::FieldSelector;

/// Note the daemon requires when approving a re-prompt item.
pub const REPROMPT_NOTE: &str = "reprompt-confirmed";

/// Decision as sent by the frontend. The frontend never sends the daemon's `note`; the
/// re-prompt confirmation is derived here from `reprompt_name`.
#[derive(Debug, Clone, Deserialize)]
pub struct DecideInput {
    pub request_id: RequestId,
    pub approve: bool,
    /// `once`, `15m`, `1h`, `8h`, `1d`, `7d`, `30d` or `unlimited`.
    #[serde(default)]
    pub duration: Option<String>,
    /// Must be true for `unlimited`.
    #[serde(default)]
    pub confirm_unlimited: bool,
    #[serde(default)]
    pub renew_secs: Option<u64>,
    /// Edited mapping (`TARGET=selector,...`); `None` keeps the request's mapping.
    #[serde(default)]
    pub mapping: Option<String>,
    #[serde(default)]
    pub output_mode: Option<OutputMode>,
    /// Glob over the command line; empty or `None` = any command.
    #[serde(default)]
    pub command_pattern: Option<String>,
    /// Item name typed by the user (re-prompt items).
    #[serde(default)]
    pub reprompt_name: Option<String>,
    /// Extend this existing grant of the agent instead of creating a new one.
    #[serde(default)]
    pub extend_grant: Option<GrantId>,
    /// Item chosen for an item-less request (`pick_item`); `mapping` then holds the choice.
    #[serde(default)]
    pub item: Option<String>,
    /// Item-less request with several targets: one item per group of targets.
    #[serde(default)]
    pub groups: Vec<PickGroupInput>,
    /// Names of the re-prompt items typed by the user (item-less and multi-part requests,
    /// where several items may be involved).
    #[serde(default)]
    pub reprompt_names: Vec<String>,
    /// Pairing requests: the search scope for the new agent (the GUI always sends it; `None`
    /// would apply the agent's own proposal).
    #[serde(default)]
    pub scope: Option<Vec<sesa_core::scope::ScopeEntry>>,
    /// Host binding of the new grant/agent: `*` widens a remote request to any host. `None`
    /// keeps the daemon's default (bound to the relay host for remote requests).
    #[serde(default)]
    pub host: Option<String>,
    /// Relay pairing requests: trust level of the new relay pairing (`shared` | `personal`).
    #[serde(default)]
    pub relay_trust: Option<String>,
    /// Requests through a relay: set the trust override of the requesting (or new) agent with
    /// this decision (`personal` | `shared`, ADR 0033). `None` = unchanged.
    #[serde(default)]
    pub remote_trust: Option<String>,
    /// New grants: every use needs a fresh confirmation (`confirm_each_use`, I1).
    #[serde(default)]
    pub confirm_each_use: bool,
    /// CI workloads (OIDC, ADR 0029): claim constraints of the new grant, `claim=pattern`.
    /// `None` = the daemon proposes project_path, ref_protected and environment.
    #[serde(default)]
    pub claims: Option<Vec<String>>,
    /// Container binding of the new grant/agent (ADR 0031): only for a request from a local
    /// container; an empty binding counts as none.
    #[serde(default)]
    pub container: Option<sesa_core::container::ContainerBinding>,
}

/// One item of a decision on an item-less request with several targets.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PickGroupInput {
    pub item: String,
    pub mapping: String,
}

impl DecideInput {
    /// Validates the input and builds the client parameters (without the re-prompt note, see
    /// [`check_reprompt`]). A denial ignores everything but the request id.
    pub fn into_params(self) -> Result<DecideParams, String> {
        if !self.approve {
            return Ok(DecideParams::deny(self.request_id));
        }
        let mut d = DecideParams::deny(self.request_id);
        d.approve = true;
        if let Some(s) = self.duration.as_deref() {
            let dur = GrantDuration::from_str(s).map_err(|e| e.to_string())?;
            if dur == GrantDuration::Unlimited && !self.confirm_unlimited {
                return Err("unlimited access needs an explicit confirmation".into());
            }
            d.duration = dur;
        }
        d.renew_secs = self
            .renew_secs
            .map(|s| check_renew(s).map_err(|e| e.to_string()))
            .transpose()?;
        d.mapping = match self.mapping.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(m) => Some(Mapping::from_str(m).map_err(|e| e.to_string())?.to_string()),
        };
        d.extend_grant = self.extend_grant;
        d.scope = self.scope;
        d.item = self
            .item
            .map(|i| i.trim().to_owned())
            .filter(|i| !i.is_empty());
        d.groups = self
            .groups
            .into_iter()
            .map(|g| {
                Ok(sesa_client::PickGroup {
                    item: g.item.trim().to_owned(),
                    mapping: Mapping::from_str(g.mapping.trim())
                        .map_err(|e| e.to_string())?
                        .to_string(),
                })
            })
            .collect::<Result<_, String>>()?;
        d.output_mode = self.output_mode;
        d.confirm_each_use = self.confirm_each_use;
        d.relay_trust = self
            .relay_trust
            .as_deref()
            .map(|t| {
                sesa_core::model::RelayTrust::parse(t)
                    .ok_or_else(|| format!("unknown relay trust level `{t}`"))
            })
            .transpose()?;
        d.remote_trust = self
            .remote_trust
            .as_deref()
            .map(|t| {
                sesa_core::model::RelayTrust::parse(t)
                    .ok_or_else(|| format!("unknown remote trust level `{t}`"))
            })
            .transpose()?;
        let claims = match &self.claims {
            Some(c) => sesa_core::oidc::parse_constraints(c).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let host = self
            .host
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty());
        let container = self
            .container
            .and_then(sesa_core::container::ContainerBinding::normalized);
        d.bindings = if host.is_some() || !claims.is_empty() || container.is_some() {
            Some(sesa_core::model::Bindings {
                cwd_prefix: None,
                anchor_exe: None,
                host,
                claims,
                container,
            })
        } else {
            None
        };
        d.command_pattern = self
            .command_pattern
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        Ok(d)
    }
}

/// Re-validation of a decision on an ssh signature request (ADR 0012): the mapping is fixed
/// (`SSH_SIGN=ssh.sign`) and must not be edited; a command pattern (host restriction) has to
/// match the request's own `ssh.command`, otherwise the grant would never apply.
pub fn check_ssh_decision(p: &PendingApproval, input: &DecideInput) -> Result<(), String> {
    let PendingKind::Access {
        ssh: Some(info), ..
    } = &p.kind
    else {
        return Ok(());
    };
    if input
        .mapping
        .as_deref()
        .is_some_and(|m| !m.trim().is_empty())
    {
        return Err("the fields of an ssh signature request cannot be edited".into());
    }
    if let Some(pat) = input
        .command_pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !glob_match(pat, &info.command)
    {
        return Err(format!(
            "the host pattern \"{}\" does not match this request (\"{}\")",
            clean(pat),
            clean(&info.command)
        ));
    }
    Ok(())
}

/// Finds the vault item a pending access request refers to (same matching as `sesa approve`).
pub fn find_item<'a>(items: &'a [ListedItem], p: &PendingApproval) -> Option<&'a ListedItem> {
    let PendingKind::Access {
        item, item_display, ..
    } = &p.kind
    else {
        return None;
    };
    find_ref(items, item, item_display.as_deref())
}

fn find_ref<'a>(
    items: &'a [ListedItem],
    item: &sesa_core::item_ref::ItemRefInput,
    display: Option<&str>,
) -> Option<&'a ListedItem> {
    items.iter().find(|li| {
        let key = match &item.item {
            ItemKey::Id(u) => li.item.id == *u,
            ItemKey::Name(n) => li.item.name == *n || display == Some(li.item.name.as_str()),
        };
        key && item.account.as_ref().is_none_or(|a| a == &li.account)
    })
}

/// Items an approval of an item-less or multi-part request would hand out: the items chosen
/// in `input` (`item` / `groups`) plus the parts of a multi-part request that need approval.
pub fn chosen_items<'a>(
    items: &'a [ListedItem],
    p: &PendingApproval,
    input: &DecideInput,
) -> Vec<&'a ListedItem> {
    let mut out: Vec<&ListedItem> = Vec::new();
    let mut add = |r: &str| {
        if let Ok(parsed) = r.trim().parse::<sesa_core::item_ref::ItemRefInput>()
            && let Some(li) = find_ref(items, &parsed, None)
        {
            out.push(li);
        }
    };
    if let Some(i) = &input.item {
        add(i);
    }
    for g in &input.groups {
        add(&g.item);
    }
    if let PendingKind::Multi { parts, .. } = &p.kind {
        for part in parts.iter().filter(|x| x.why.is_some()) {
            if let Some(li) = find_ref(items, &part.item, part.item_display.as_deref()) {
                out.push(li);
            }
        }
    }
    out
}

/// Re-prompt rule for several items: every re-prompt item among `items` needs its exact name
/// in `typed`. Returns the note to send, or `None` if no item needs a confirmation.
pub fn check_reprompt_all(
    items: &[&ListedItem],
    typed: &[String],
) -> Result<Option<String>, String> {
    let mut note = None;
    for li in items.iter().filter(|i| i.item.reprompt) {
        if !typed.contains(&li.item.name) {
            return Err(format!(
                "type the item name \"{}\" to approve a re-prompt item",
                li.item.name
            ));
        }
        note = Some(REPROMPT_NOTE.to_owned());
    }
    Ok(note)
}

/// Re-prompt rule: approving a re-prompt item requires typing its exact name. Returns the
/// note to send (`reprompt-confirmed`) or `None` if no confirmation is needed.
pub fn check_reprompt(
    item: Option<&ListedItem>,
    typed: Option<&str>,
) -> Result<Option<String>, String> {
    match item.filter(|i| i.item.reprompt) {
        None => Ok(None),
        Some(li) if typed == Some(li.item.name.as_str()) => Ok(Some(REPROMPT_NOTE.to_owned())),
        Some(_) => Err("type the item name to approve a re-prompt item".into()),
    }
}

/// True if approving this request only renews the lease (no grant parameters apply).
/// True for the light confirmation of one use of a live grant (I1): no grant parameters apply.
pub fn is_use_confirmation(p: &PendingApproval) -> bool {
    matches!(
        &p.kind,
        PendingKind::Access {
            why: ApprovalReason::ConfirmUse,
            ..
        }
    )
}

pub fn is_renewal(p: &PendingApproval) -> bool {
    matches!(
        &p.kind,
        PendingKind::Access {
            why: ApprovalReason::LeaseExpired,
            ..
        }
    )
}

/// Limits the approver chose for a send request, as sent by the frontend.
#[derive(Debug, Clone, Deserialize)]
pub struct SendDecisionInput {
    pub max_access_count: u32,
    pub expires_in_secs: u64,
    pub password_protect: bool,
    pub hide_email: bool,
    pub deliver: SendDeliver,
}

/// Validates the approver's send limits against the policy limits carried by the request and
/// builds the decision: access count `1..=max_access_cap`, expiry `1..=max_expiry_secs`, and
/// the delivery may only be downgraded (`agent` -> `approver`), never upgraded.
pub fn build_send_decision(
    kind: &PendingKind,
    input: &SendDecisionInput,
) -> Result<SendDecision, String> {
    let PendingKind::Send {
        max_access_cap,
        max_expiry_secs,
        url_to_agent,
        deliver,
        ..
    } = kind
    else {
        return Err("request is not a send request".into());
    };
    if input.max_access_count == 0 || input.max_access_count > *max_access_cap {
        return Err(format!(
            "maximum access count must be between 1 and {max_access_cap}"
        ));
    }
    if input.expires_in_secs == 0 || input.expires_in_secs > *max_expiry_secs {
        return Err(format!(
            "expiry must be between 1 second and {max_expiry_secs} seconds"
        ));
    }
    if input.deliver == SendDeliver::Agent && (*deliver != SendDeliver::Agent || !*url_to_agent) {
        return Err("the URL can only be delivered to the agent if it was requested and allowed by the policy".into());
    }
    Ok(SendDecision {
        max_access_count: Some(input.max_access_count),
        expires_in_secs: Some(input.expires_in_secs),
        password_protect: Some(input.password_protect),
        hide_email: Some(input.hide_email),
        deliver: Some(input.deliver),
    })
}

/// One mapping line for the editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEntry {
    pub target: String,
    pub selector: String,
}

fn to_entries(m: &Mapping) -> Vec<MapEntry> {
    m.entries()
        .iter()
        .map(|e| MapEntry {
            target: e.target.to_string(),
            selector: e.selector.to_string(),
        })
        .collect()
}

/// Parses a mapping string into editor entries.
pub fn mapping_parse(mapping: &str, prefix: Option<&str>) -> Result<Vec<MapEntry>, String> {
    let p = prefix.map(env_slug);
    Mapping::parse_with_prefix(mapping, p.as_deref())
        .map(|m| to_entries(&m))
        .map_err(|e| e.to_string())
}

/// Validates editor entries (target names, selectors, duplicates, `agent_*`) and returns the
/// canonical mapping string.
pub fn mapping_build(entries: &[MapEntry]) -> Result<String, String> {
    if entries.is_empty() {
        return Err("select at least one field".into());
    }
    let mut out = Vec::new();
    for e in entries {
        let target = EnvName::new(e.target.trim()).map_err(|er| er.to_string())?;
        let selector = FieldSelector::from_str(&e.selector).map_err(|er| er.to_string())?;
        out.push(MappingEntry { target, selector });
    }
    let m = Mapping::new(out).map_err(|e| e.to_string())?;
    if m.touches_agent_field() {
        return Err("agent_* fields cannot be granted".into());
    }
    Ok(m.to_string())
}

/// Suggests targets by convention (shared with the CLI field picker).
pub fn mapping_suggest(prefix: &str, selectors: &[String]) -> Result<Vec<MapEntry>, String> {
    let sels = selectors
        .iter()
        .map(|s| FieldSelector::from_str(s).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(suggest_mapping(&env_slug(prefix), &sels)
        .map(|m| to_entries(&m))
        .unwrap_or_default())
}

/// Selectable selectors of an item (no `*`, no `agent_*`).
pub fn selectable(item: &ItemSummary) -> Vec<String> {
    item.fields
        .iter()
        .map(|f| &f.selector)
        .filter(|s| **s != FieldSelector::All && !s.touches_agent_field())
        .map(ToString::to_string)
        .collect()
}

/// Tray tooltip.
pub fn tooltip(pending: usize, connected: bool) -> String {
    if !connected {
        "sesa: daemon not running".into()
    } else if pending == 0 {
        "sesa: no pending approvals".into()
    } else {
        format!("sesa: {pending} pending approval{}", plural(pending))
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Label of the tray menu entry.
pub fn pending_label(pending: usize) -> String {
    format!("Pending approvals ({pending})")
}

/// Notification text for a new request (`<agent> requests <item>`); control characters of
/// agent-supplied strings are replaced.
pub fn notification_text(p: &PendingApproval) -> (String, String) {
    let agent = clean(&p.agent_name);
    match &p.kind {
        PendingKind::Access {
            helper: Some(info), ..
        }
        | PendingKind::PickItem {
            helper: Some(info), ..
        } if info.helper == sesa_core::credential::HelperKind::Vault => (
            "sesa approval request".into(),
            format!(
                "{agent} reads {} through the Vault API",
                clean(&info.target)
            ),
        ),
        PendingKind::Access {
            helper: Some(info), ..
        }
        | PendingKind::PickItem {
            helper: Some(info), ..
        } => (
            "sesa approval request".into(),
            format!(
                "{agent} wants the {} credential for {}",
                info.helper,
                clean(&info.target)
            ),
        ),
        PendingKind::Access {
            ssh: Some(info), ..
        } => (
            "sesa approval request".into(),
            format!(
                "{agent} wants to sign with the ssh key {}{}",
                clean(&info.key_name),
                info.host
                    .as_deref()
                    .map(|h| format!(" for {}", clean(h)))
                    .unwrap_or_default()
            ),
        ),
        PendingKind::Access {
            item, item_display, ..
        } => {
            let name = item_display.clone().unwrap_or_else(|| item.to_string());
            (
                "sesa approval request".into(),
                format!("{agent} requests {}", clean(&name)),
            )
        }
        PendingKind::PickItem { targets, hint, .. } => (
            "sesa approval request".into(),
            format!(
                "{agent} asks for {}{}",
                clean(
                    &targets
                        .iter()
                        .map(|t| t.target.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                hint.as_deref()
                    .map(|h| format!(" (item hint: {})", clean(h)))
                    .unwrap_or_default()
            ),
        ),
        PendingKind::Multi {
            parts,
            pick_targets,
            ..
        } => (
            "sesa approval request".into(),
            format!(
                "{agent} requests {} item(s) in one request",
                parts.len() + usize::from(!pick_targets.is_empty())
            ),
        ),
        PendingKind::CaptureCommand { command, .. } => (
            "sesa approval request".into(),
            format!(
                "{agent} wants to run a command outside its sandbox: {}",
                clean(command)
            ),
        ),
        PendingKind::Send {
            item_display,
            recipient_hint,
            ..
        } => (
            "sesa approval request".into(),
            format!(
                "{agent} wants to share {} with a third party ({}) through a Send link",
                clean(item_display),
                clean(recipient_hint)
            ),
        ),
        PendingKind::Pairing {
            workload: Some(w), ..
        } => (
            "sesa workload pairing request".into(),
            format!(
                "CI workload {} (issuer {}) wants to pair",
                clean(&w.identity),
                clean(&w.issuer)
            ),
        ),
        PendingKind::Pairing { code, project, .. } => (
            "sesa pairing request".into(),
            match project {
                Some(p) => format!(
                    "{agent} wants to pair for project {} (code {})",
                    clean(&p.display().to_string()),
                    clean(code)
                ),
                None => format!("{agent} wants to pair (code {})", clean(code)),
            },
        ),
    }
}

/// Notification text for `Event::UnlockNeeded` (an ssh client asked for a key of a locked
/// account); control characters are replaced.
pub fn unlock_needed_text(account: &str) -> (String, String) {
    (
        "sesa: unlock needed".into(),
        format!(
            "An ssh client asked for a key of account {}",
            clean(account)
        ),
    )
}

/// Notification text for an attached hub whose vault got locked (screen lock, restart).
pub fn hub_locked_text(hub: &str) -> (String, String) {
    (
        format!("sesa: {} is locked", clean(hub)),
        "The accounts of this hub are locked. Open the Status page to unlock them.".into(),
    )
}

/// True when a hub went from unlocked to locked: only a known `Some(false)` before and
/// `Some(true)` now counts (the first sight of a hub that is already locked is no event).
pub fn became_locked(before: Option<bool>, now: Option<bool>) -> bool {
    before == Some(false) && now == Some(true)
}

/// Notification text for `Event::ConfigPendingChanged` (a configuration change that weakens
/// guarded settings waits for a confirmation, ADR 0024). Settings are not named: the keys come
/// from the configuration file.
pub fn config_pending_text(count: usize) -> (String, String) {
    (
        "sesa: configuration change waiting".into(),
        format!(
            "The configuration file weakens {count} guarded setting{}; confirm or reject it in the sesa dashboard (Status).",
            plural(count)
        ),
    )
}

/// Replaces control characters in agent-supplied strings.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Reconnect delay: 1 s, 2 s, 4 s, 8 s, then 10 s.
pub fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(3)).min(10))
}

/// Pending requests in arrival order, without duplicates.
#[derive(Debug, Default)]
pub struct PendingQueue(Vec<PendingApproval>);

impl PendingQueue {
    /// Adds a request; false if it is already queued.
    pub fn push(&mut self, p: PendingApproval) -> bool {
        if self.0.iter().any(|x| x.id == p.id) {
            return false;
        }
        self.0.push(p);
        true
    }

    /// Replaces a queued request with its newer version (same id); false if it is not queued.
    pub fn update(&mut self, p: PendingApproval) -> bool {
        match self.0.iter_mut().find(|x| x.id == p.id) {
            Some(x) => {
                *x = p;
                true
            }
            None => false,
        }
    }

    pub fn remove(&mut self, id: RequestId) -> bool {
        let n = self.0.len();
        self.0.retain(|p| p.id != id);
        self.0.len() != n
    }

    /// Replaces the content with the daemon's list; returns the requests that are new.
    pub fn replace(&mut self, list: Vec<PendingApproval>) -> Vec<PendingApproval> {
        let new = list
            .iter()
            .filter(|p| !self.0.iter().any(|x| x.id == p.id))
            .cloned()
            .collect();
        self.0 = list;
        new
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn to_vec(&self) -> Vec<PendingApproval> {
        self.0.clone()
    }
}

/// Locates `sesad`: `~/bin/sesad` first, then `PATH`.
pub fn find_sesad(home: Option<&str>, path: Option<&str>) -> Option<PathBuf> {
    let exe = |p: &PathBuf| p.is_file();
    let name = format!("sesad{}", std::env::consts::EXE_SUFFIX);
    if let Some(h) = home {
        let p = PathBuf::from(h).join("bin").join(&name);
        if exe(&p) {
            return Some(p);
        }
    }
    std::env::split_paths(path?)
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(&name))
        .find(exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sesa_core::ids::AgentId;
    use sesa_core::model::{AccessMode, CallerContext};

    fn pending(why: ApprovalReason) -> PendingApproval {
        PendingApproval {
            id: RequestId::new(),
            agent_name: "ag\x1b[2Jent".into(),
            caller: CallerContext {
                pid: 1,
                uid: 1,
                exe: None,
                cwd: None,
                anchor_exe: None,
                anchor_label: None,
                host: None,
                remote: false,
                relay: None,
                oidc: None,
                container: None,
            },
            created_at: Utc::now(),
            expires_at: Utc::now(),
            kind: PendingKind::Access {
                agent_id: AgentId::new(),
                item: "demo-login".parse().unwrap(),
                item_display: Some("demo-login".into()),
                mapping: "DB_PASS=password".parse().unwrap(),
                reason: "r".into(),
                mode: AccessMode::Exec,
                why,
                command: None,
                grant: None,
                existing_grants: vec![],
                renders: vec![],
                ssh: None,
                helper: None,
                outside_scope: false,
                verify: None,
                confirm_use: None,
                context: None,
            },
            findings: Vec::new(),
            review_state: Default::default(),
            review: None,
            deep_available: false,
            deep_state: Default::default(),
            deep: None,
        }
    }

    fn ssh_pending() -> PendingApproval {
        let mut p = pending(ApprovalReason::NoGrant);
        if let PendingKind::Access { ssh, mapping, .. } = &mut p.kind {
            *mapping = "SSH_SIGN=ssh.sign".parse().unwrap();
            *ssh = Some(Box::new(sesa_client::proto::SshSignInfo {
                forwarded_via: None,
                forwarded_via_verified: false,
                forwarded_route: None,
                key_name: "deploy\x1bkey".into(),
                fingerprint: "SHA256:abc".into(),
                key_type: "ssh-ed25519".into(),
                host: Some("host.example".into()),
                host_key: Some("SHA256:hk".into()),
                forwarded: Some(false),
                remote: None,
                host_reported: false,
                data_kind: "ssh_userauth".into(),
                user: Some("root".into()),
                namespace: None,
                process_chain: vec![],
                command: "ssh-sign host.example SHA256:hk".into(),
            }));
        }
        p
    }

    fn input(approve: bool) -> DecideInput {
        DecideInput {
            request_id: RequestId::new(),
            approve,
            duration: Some("1h".into()),
            confirm_unlimited: false,
            renew_secs: Some(3600),
            mapping: None,
            output_mode: Some(OutputMode::ExitCodeOnly),
            command_pattern: Some("  psql *  ".into()),
            reprompt_name: None,
            extend_grant: None,
            groups: vec![],
            item: None,
            reprompt_names: vec![],
            scope: None,
            host: None,
            relay_trust: None,
            remote_trust: None,
            confirm_each_use: false,
            claims: None,
            container: None,
        }
    }

    #[test]
    fn hub_lock_transition() {
        assert!(became_locked(Some(false), Some(true)));
        assert!(!became_locked(None, Some(true)));
        assert!(!became_locked(Some(true), Some(true)));
        assert!(!became_locked(Some(false), None));
        assert!(!became_locked(Some(true), Some(false)));
        assert_eq!(hub_locked_text("of\x1bfice").0, "sesa: of?fice is locked");
    }

    #[test]
    fn decide_input_carries_the_container_binding() {
        use sesa_core::container::ContainerBinding;
        let mut i = input(true);
        i.container = Some(ContainerBinding {
            compose_service: Some("web".into()),
            ..Default::default()
        });
        let d = i.clone().into_params().unwrap();
        assert_eq!(
            d.bindings
                .unwrap()
                .container
                .unwrap()
                .compose_service
                .as_deref(),
            Some("web")
        );
        // an empty binding is no binding; a denial ignores it
        i.container = Some(ContainerBinding::default());
        assert!(i.clone().into_params().unwrap().bindings.is_none());
        i.container = Some(ContainerBinding {
            image: Some("x".into()),
            ..Default::default()
        });
        i.approve = false;
        assert!(i.into_params().unwrap().bindings.is_none());
    }

    #[test]
    fn decide_input_carries_the_pairing_scope() {
        use sesa_core::scope::{ScopeEntry, ScopeTarget};
        let mut i = input(true);
        i.scope = Some(vec![ScopeEntry::new(ScopeTarget::Account {
            account: "alice".into(),
        })]);
        assert_eq!(i.clone().into_params().unwrap().scope.unwrap().len(), 1);
        // A denial ignores the scope.
        i.approve = false;
        assert!(i.into_params().unwrap().scope.is_none());
    }

    #[test]
    fn decide_input_validation() {
        let d = input(true).into_params().unwrap();
        assert!(d.approve);
        assert_eq!(d.duration, GrantDuration::For(3600));
        assert_eq!(d.renew_secs, Some(3600));
        assert_eq!(d.output_mode, Some(OutputMode::ExitCodeOnly));
        assert_eq!(d.command_pattern.as_deref(), Some("psql *"));

        let mut i = input(true);
        i.duration = Some("unlimited".into());
        assert!(i.clone().into_params().is_err());
        i.confirm_unlimited = true;
        assert_eq!(i.into_params().unwrap().duration, GrantDuration::Unlimited);

        let mut i = input(true);
        i.renew_secs = Some(5);
        assert!(i.into_params().is_err());
        let mut i = input(true);
        i.duration = Some("soon".into());
        assert!(i.into_params().is_err());
        let mut i = input(true);
        i.mapping = Some("A=password,A=username".into());
        assert!(i.into_params().is_err());
        let mut i = input(true);
        i.command_pattern = Some(" ".into());
        i.mapping = Some("U=username".into());
        let d = i.into_params().unwrap();
        assert_eq!(d.command_pattern, None);
        assert_eq!(d.mapping.as_deref(), Some("U=username"));

        let d = input(false).into_params().unwrap();
        assert!(!d.approve && d.mapping.is_none() && d.output_mode.is_none());
    }

    #[test]
    fn ssh_decisions_are_revalidated() {
        let p = ssh_pending();
        let mut i = input(true);
        i.command_pattern = None;
        assert!(check_ssh_decision(&p, &i).is_ok());
        for ok in [
            "ssh-sign host.example *",
            "ssh-sign * SHA256:hk",
            " ssh-sign * * ",
        ] {
            i.command_pattern = Some(ok.into());
            assert!(check_ssh_decision(&p, &i).is_ok(), "{ok}");
        }
        for bad in ["ssh-sign other.example *", "ssh-sign * SHA256:zz", "psql *"] {
            i.command_pattern = Some(bad.into());
            assert!(check_ssh_decision(&p, &i).is_err(), "{bad}");
        }
        i.command_pattern = None;
        i.mapping = Some("X=password".into());
        assert!(check_ssh_decision(&p, &i).is_err());
        i.mapping = Some("  ".into());
        assert!(check_ssh_decision(&p, &i).is_ok());
        // Other requests are not affected.
        i.mapping = Some("X=password".into());
        i.command_pattern = Some("psql *".into());
        assert!(check_ssh_decision(&pending(ApprovalReason::NoGrant), &i).is_ok());
        // Texts: control characters are replaced.
        assert_eq!(
            notification_text(&p).1,
            "ag?[2Jent wants to sign with the ssh key deploy?key for host.example"
        );
        assert_eq!(
            unlock_needed_text("al\x07ice").1,
            "An ssh client asked for a key of account al?ice"
        );
    }

    #[test]
    fn helper_requests_have_their_own_notification() {
        let mut p = pending(ApprovalReason::NoGrant);
        p.agent_name = "docker client".into();
        if let PendingKind::Access { helper, .. } = &mut p.kind {
            *helper = Some(Box::new(sesa_client::proto::HelperInfo {
                helper: sesa_core::credential::HelperKind::Docker,
                op: sesa_core::credential::HelperOp::Get,
                target: "registry.exam\x1bple.org".into(),
                protocol: None,
                path: None,
                command: "docker-credential get registry.example.org".into(),
                process_chain: vec![],
            }));
        }
        assert_eq!(
            notification_text(&p).1,
            "docker client wants the docker credential for registry.exam?ple.org"
        );
    }

    #[test]
    fn mapping_roundtrip_and_validation() {
        let e = mapping_parse("DB_USER=username,DB_PASS=password", None).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(
            mapping_build(&e).unwrap(),
            "DB_USER=username, DB_PASS=password"
        );
        let mut bad = e.clone();
        bad[0].target = "1x".into();
        assert!(mapping_build(&bad).is_err());
        bad[0].target = "DB_PASS".into();
        assert!(mapping_build(&bad).is_err(), "duplicate target");
        assert!(mapping_build(&[]).is_err());
        let agent = [MapEntry {
            target: "X".into(),
            selector: "field:agent_foo".into(),
        }];
        assert!(mapping_build(&agent).is_err());
    }

    #[test]
    fn suggestions_follow_convention() {
        let s = mapping_suggest(
            "prod db",
            &["username".into(), "password".into(), "totp".into()],
        )
        .unwrap();
        let t: Vec<_> = s.iter().map(|e| e.target.as_str()).collect();
        assert_eq!(t, ["PROD_DB_USER", "PROD_DB_PASS", "PROD_DB_TOTP"]);
        assert!(mapping_suggest("x", &["bogus!".into()]).is_err());
    }

    #[test]
    fn suggestions_cover_attachments() {
        let s = mapping_suggest(
            "prod db",
            &[
                "attachment:client.pem".into(),
                "attachment:keystore.p12".into(),
            ],
        )
        .unwrap();
        let t: Vec<_> = s.iter().map(|e| e.target.as_str()).collect();
        assert_eq!(
            t,
            ["PROD_DB_CLIENT_CERT_FILE", "PROD_DB_KEYSTORE_PKCS12_FILE"]
        );
    }

    #[test]
    fn suggestions_cover_card_and_identity() {
        let s = mapping_suggest(
            "bank",
            &[
                "card.number".into(),
                "card.holder".into(),
                "card.exp_month".into(),
                "identity.first_name".into(),
            ],
        )
        .unwrap();
        let t: Vec<_> = s
            .iter()
            .map(|e| (e.target.as_str(), e.selector.as_str()))
            .collect();
        assert_eq!(
            t,
            [
                ("BANK_CARD_NUMBER", "card.number"),
                ("BANK_CARD_HOLDER", "card.cardholder"),
                ("BANK_CARD_EXP_MONTH", "card.exp_month"),
                ("BANK_IDENTITY_FIRST_NAME", "identity.first_name"),
            ]
        );
        assert!(mapping_suggest("x", &["identity.bogus".into()]).is_err());
    }

    #[test]
    fn reprompt_requires_exact_name() {
        use sesa_client::ItemSummary;
        use sesa_core::item_ref::VaultScope;
        let li = ListedItem {
            account: sesa_core::ids::AccountId::new("alice"),
            item: ItemSummary {
                id: uuid::Uuid::nil(),
                name: "Prod DB".into(),
                scope: VaultScope::Personal,
                kind: sesa_backend::ItemKind::Login,
                fields: vec![],
                reprompt: true,
                writable: true,
                revision: Utc::now(),
            },
            outside_scope: false,
            confirm_always: false,
        };
        assert!(check_reprompt(Some(&li), None).is_err());
        assert!(check_reprompt(Some(&li), Some("prod db")).is_err());
        assert_eq!(
            check_reprompt(Some(&li), Some("Prod DB"))
                .unwrap()
                .as_deref(),
            Some(REPROMPT_NOTE)
        );
        assert_eq!(check_reprompt(None, None).unwrap(), None);

        // several items: every re-prompt item needs its name
        assert!(check_reprompt_all(&[&li], &[]).is_err());
        assert!(check_reprompt_all(&[&li], &["other".into()]).is_err());
        assert_eq!(
            check_reprompt_all(&[&li], &["Prod DB".into()])
                .unwrap()
                .as_deref(),
            Some(REPROMPT_NOTE)
        );
        assert_eq!(check_reprompt_all(&[], &[]).unwrap(), None);
    }

    #[test]
    fn texts_and_queue() {
        assert_eq!(
            config_pending_text(2).1,
            "The configuration file weakens 2 guarded settings; confirm or reject it in the sesa dashboard (Status)."
        );
        assert_eq!(tooltip(0, false), "sesa: daemon not running");
        assert_eq!(tooltip(0, true), "sesa: no pending approvals");
        assert_eq!(tooltip(1, true), "sesa: 1 pending approval");
        assert_eq!(tooltip(3, true), "sesa: 3 pending approvals");
        assert_eq!(pending_label(2), "Pending approvals (2)");
        let p = pending(ApprovalReason::NoGrant);
        let (_, body) = notification_text(&p);
        assert_eq!(body, "ag?[2Jent requests demo-login");
        let mut c = p.clone();
        c.kind = PendingKind::CaptureCommand {
            agent_id: AgentId::new(),
            command: "kube\x1bctl token".into(),
            cwd: None,
            captures: vec!["TOKEN".into()],
            reason: "r".into(),
            context: None,
            vault_login: None,
            local_agent: false,
        };
        let (_, body) = notification_text(&c);
        assert_eq!(
            body,
            "ag?[2Jent wants to run a command outside its sandbox: kube?ctl token"
        );
        assert!(!is_renewal(&p));
        assert!(is_renewal(&pending(ApprovalReason::LeaseExpired)));
        assert!(!is_renewal(&pending(ApprovalReason::ConfirmUse)));
        assert!(is_use_confirmation(&pending(ApprovalReason::ConfirmUse)));
        assert!(!is_use_confirmation(&pending(ApprovalReason::NoGrant)));

        let mut q = PendingQueue::default();
        assert!(q.push(p.clone()));
        assert!(!q.push(p.clone()));
        assert_eq!(q.len(), 1);
        let p2 = pending(ApprovalReason::NoGrant);
        let new = q.replace(vec![p.clone(), p2.clone()]);
        assert_eq!(new.len(), 1);
        // the model review finished: the queued request is replaced by its newer version
        let mut upd = p.clone();
        upd.review_state = sesa_client::proto::ReviewState::Done;
        assert!(q.update(upd.clone()));
        assert_eq!(q.to_vec()[0], upd);
        assert!(!q.update(pending(ApprovalReason::NoGrant)));
        assert!(q.remove(p.id) && !q.remove(p.id));
        assert_eq!(q.to_vec(), vec![p2]);
    }

    fn send_kind(deliver: SendDeliver, url_to_agent: bool) -> PendingKind {
        PendingKind::Send {
            agent_id: AgentId::new(),
            item: "demo-login".parse().unwrap(),
            item_display: "demo-login".into(),
            fields: vec!["Password".into()],
            attachment: None,
            recipient_hint: "Alice".into(),
            reason: "r".into(),
            max_access_count: 1,
            expires_in_secs: 86400,
            password_protect: false,
            hide_email: true,
            deliver,
            max_expiry_secs: 7 * 86400,
            max_access_cap: 10,
            url_to_agent,
            outside_scope: false,
        }
    }

    #[test]
    fn send_decision_is_validated() {
        let input = |n, e, d| SendDecisionInput {
            max_access_count: n,
            expires_in_secs: e,
            password_protect: true,
            hide_email: true,
            deliver: d,
        };
        let k = send_kind(SendDeliver::Agent, true);
        let d = build_send_decision(&k, &input(3, 3600, SendDeliver::Agent)).unwrap();
        assert_eq!(d.max_access_count, Some(3));
        assert_eq!(d.password_protect, Some(true));
        assert!(build_send_decision(&k, &input(0, 3600, SendDeliver::Agent)).is_err());
        assert!(build_send_decision(&k, &input(11, 3600, SendDeliver::Agent)).is_err());
        assert!(build_send_decision(&k, &input(1, 0, SendDeliver::Agent)).is_err());
        assert!(build_send_decision(&k, &input(1, 8 * 86400, SendDeliver::Agent)).is_err());
        assert!(build_send_decision(&k, &input(1, 60, SendDeliver::Approver)).is_ok());
        // never upgrade: the request said approver, or the policy forbids it
        let k = send_kind(SendDeliver::Approver, true);
        assert!(build_send_decision(&k, &input(1, 60, SendDeliver::Agent)).is_err());
        let k = send_kind(SendDeliver::Agent, false);
        assert!(build_send_decision(&k, &input(1, 60, SendDeliver::Agent)).is_err());
        let (_, body) = notification_text(&pending_send());
        assert!(body.contains("Send link"));
    }

    fn pending_send() -> PendingApproval {
        let mut p = pending(ApprovalReason::NoGrant);
        p.kind = send_kind(SendDeliver::Approver, false);
        p
    }

    #[test]
    fn backoff_is_capped() {
        let v: Vec<_> = (0..6).map(|a| backoff(a).as_secs()).collect();
        assert_eq!(v, [1, 2, 4, 8, 8, 8]);
    }

    #[test]
    fn sesad_lookup() {
        let d = tempfile::tempdir().unwrap();
        let bin = d
            .path()
            .join(format!("sesad{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&bin, b"").unwrap();
        let path = std::env::join_paths([std::path::Path::new("/nonexistent"), d.path()]).unwrap();
        assert_eq!(find_sesad(None, path.to_str()), Some(bin));
        assert_eq!(find_sesad(Some("/nonexistent"), None), None);
    }

    #[test]
    fn relay_trust_is_validated_and_passed_on() {
        let mut i = input(true);
        i.relay_trust = Some("personal".into());
        assert_eq!(
            i.into_params().unwrap().relay_trust,
            Some(sesa_core::model::RelayTrust::Personal)
        );
        let mut i = input(true);
        i.relay_trust = Some("bogus".into());
        assert!(i.into_params().is_err());
        assert_eq!(input(true).into_params().unwrap().relay_trust, None);
    }
}
