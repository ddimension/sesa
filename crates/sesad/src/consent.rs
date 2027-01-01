//! Windows Hello / Touch ID confirmation of approvals (`[approver] hello_confirm`, ADR 0040
//! point 12, ADR 0048).
//!
//! On Windows any process of the user can start `sesa-gui` itself and inject code into it, or
//! into the `WebView2` children of a running one, so injected code can click "Allow". With the
//! confirmation, every approver request that grants access or widens it is applied only after
//! the daemon itself has verified the user. `"auto"` (default) asks when Windows Hello is set
//! up, `true` always, `false` never. The logic here does not depend on the platform; only
//! [`system_verifier`] does (tests inject a fake).

use std::sync::Arc;

use async_trait::async_trait;
use sesa_core::config::HelloConfirm;
use sesa_core::item_policy::ConfirmMode;
use sesa_core::item_ref::{ItemKey, ItemRefInput};
use sesa_core::model::{AccessMode, AuditKind, OutputMode, RelayTrust};
use sesa_core::policy::ApprovalReason;
use sesa_ipc::proto::{ErrorCode, PendingApproval, PendingKind, Request, Response};

use crate::{Inner, bad, err};

/// What the platform calls the verification, for messages.
pub(crate) const DEVICE_AUTH: &str =
    if cfg!(target_os = "macos") { "Touch ID" } else { "Windows Hello" };

/// Longest verification message (the dialog is small).
const MESSAGE_MAX: usize = 400;

/// Result of one verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consent {
    /// The user confirmed.
    Verified,
    /// Dismissed, failed or timed out.
    Canceled(String),
    /// The user cannot be asked (not set up, disabled by policy, no device).
    Unavailable(String),
}

/// Whether the user of this machine can be asked at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// The user can be asked.
    Available,
    /// Not set up, disabled by policy or no device: `"auto"` goes on without asking.
    Absent(String),
    /// Busy or the check failed. `"auto"` asks anyway: any process could make the device busy
    /// with a dialog of its own.
    Unknown(String),
}

/// Asks the user of this machine to confirm something. The daemon performs the check itself:
/// no client takes part in it.
#[async_trait]
pub trait ConsentVerifier: Send + Sync {
    /// Shows `message` to the user and waits for the confirmation.
    async fn verify(&self, message: &str) -> Consent;

    /// Whether the user can be asked right now.
    async fn availability(&self) -> Availability {
        Availability::Available
    }
}

/// Windows Hello or Touch ID; `None` on other platforms (the setting is ignored there).
#[must_use]
pub fn system_verifier() -> Option<Arc<dyn ConsentVerifier>> {
    #[cfg(windows)]
    {
        Some(Arc::new(crate::quick_hello::HelloConsent))
    }
    #[cfg(target_os = "macos")]
    {
        Some(Arc::new(crate::quick_touchid::TouchIdConsent))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        None
    }
}

/// Whether `req` grants or widens access, so it needs a verification. Deny, revoke, discard and
/// other restricting requests never do. A hub request is judged by what it carries.
pub(crate) fn needs_consent(req: &Request) -> bool {
    match req {
        Request::Decide { approve, .. } => *approve,
        Request::DecideSend { .. }
        | Request::CreateGrant { .. }
        | Request::SetAgentScope { .. }
        | Request::SetRenewInterval { .. }
        | Request::InboxPlace { .. }
        // forgetting or replacing a pinned host key lets another host be trusted
        | Request::HostForget { .. } => true,
        Request::HostRekey { confirm, .. } => confirm.is_some(),
        Request::ConfigDecide { accept, .. } => *accept,
        // without a selection this only lists the rows
        Request::GrantsAdopt { rows, .. } => rows.is_some(),
        // only a note, the reason text or an added confirmation are harmless; anything else is
        // treated as a widening (narrowing is not told apart)
        Request::UpdateGrant { changes: c, .. } => {
            c.expires.is_some()
                || c.mapping.is_some()
                || c.output_mode.is_some()
                || c.command_pattern.is_some()
                || c.cwd_prefix.is_some()
                || c.container.is_some()
                || c.host.is_some()
                || c.claims.is_some()
                || c.confirm_each_use == Some(false)
        }
        Request::SetRelayTrust { trust, .. } => *trust != RelayTrust::Shared,
        // `None` removes the override, which can raise the level
        Request::SetRemoteTrust { trust, .. } => *trust != Some(RelayTrust::Shared),
        Request::SetItemPolicy { confirm, .. } => *confirm != ConfirmMode::Always,
        // a PIN set here opens the vault after a later lock
        Request::SetQuickUnlock { enable, .. } => *enable,
        Request::Hub { request, .. } => needs_consent(request),
        _ => false,
    }
}

/// Printable, single-line, bounded: the text may contain agent supplied parts.
fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| {
            !c.is_control()
                // bidirectional overrides and zero width characters could disguise the text
                && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        })
        .take(max + 1)
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max).collect();
        out.push('…');
    }
    out
}

/// Item reference as text: the id or the name.
fn key_name(k: &ItemKey) -> String {
    match k {
        ItemKey::Id(id) => id.to_string(),
        ItemKey::Name(n) => n.clone(),
    }
}

/// What the approver chose besides the pending request itself.
struct Choice<'a> {
    /// Grant duration as shown; empty if the decision has none.
    duration: String,
    /// Extends an existing grant instead of creating one.
    extend: bool,
    /// Display names of the items the decision covers.
    items: Vec<String>,
    /// The grant is not limited to the requested command.
    any_command: bool,
    /// Output restriction of the grant.
    output: Option<OutputMode>,
    /// Trust given to the relay of the request.
    relay_trust: Option<RelayTrust>,
    /// Trust given to the remote host of the request.
    remote_trust: Option<RelayTrust>,
    /// Mapping the approver chose instead of the requested one.
    mapping: Option<&'a str>,
}

/// The sentence for a decision on a pending request. `picked` are the display names of the
/// items the approver chose.
fn describe_pending(p: &PendingApproval, c: &Choice<'_>) -> String {
    let who = match (&p.caller.remote, &p.caller.host) {
        (true, Some(h)) => format!("{} on {}", clean(&p.agent_name, 40), clean(h, 40)),
        _ => clean(&p.agent_name, 40),
    };
    let picked = c.items.iter().map(|i| clean(i, 40)).collect::<Vec<_>>().join(", ");
    let command = |cmd: &Option<String>| {
        cmd.as_deref()
            .filter(|s| !s.is_empty())
            .map_or_default(|s| format!(", command `{}`", clean(s, 80)))
    };
    let reveal = |m: AccessMode| {
        if m == AccessMode::Reveal { "REVEAL " } else { "" }
    };
    let mut timed = true;
    let what = match &p.kind {
        PendingKind::Access {
            item, item_display, mapping, mode, why, command: cmd, ssh, ..
        } => {
            let name = item_display.clone().unwrap_or_else(|| key_name(&item.item));
            let name = clean(&name, 60);
            if ssh.is_some() {
                format!("sign with SSH key `{name}`{}", command(cmd))
            } else if *why == ApprovalReason::ConfirmUse {
                timed = false;
                format!("one {}use of `{name}`{}", reveal(*mode), command(cmd))
            } else {
                let fields = clean(c.mapping.unwrap_or(&mapping.to_string()), 60);
                format!("{}access to `{name}` ({fields}){}", reveal(*mode), command(cmd))
            }
        }
        PendingKind::PickItem { mode, command: cmd, login, .. } => {
            timed = !*login;
            let verb = if *login { "log in with" } else { "access to" };
            format!("{}{verb} `{picked}`{}", reveal(*mode), command(cmd))
        }
        PendingKind::Multi { parts, mode, command: cmd, .. } => {
            let mut names: Vec<String> = parts
                .iter()
                .map(|x| {
                    let n = x.item_display.clone().unwrap_or_else(|| key_name(&x.item.item));
                    clean(&n, 30)
                })
                .collect();
            names.extend(c.items.iter().map(|i| clean(i, 30)));
            format!("{}access to {}{}", reveal(*mode), clean(&names.join(", "), 160), command(cmd))
        }
        PendingKind::CaptureCommand { command: cmd, .. } => {
            format!("run `{}`", clean(cmd, 100))
        }
        PendingKind::Send { item_display, recipient_hint, .. } => {
            timed = false;
            format!(
                "share `{}` with {} by Send",
                clean(item_display, 60),
                clean(recipient_hint, 60)
            )
        }
        PendingKind::Pairing { .. } => {
            timed = false;
            "pairing".to_owned()
        }
    };
    let mut extra = Vec::new();
    if timed {
        extra.push(c.duration.clone());
        if c.duration != "once" && c.any_command {
            extra.push("any command".to_owned());
        }
        if c.extend {
            extra.push("extending a grant".to_owned());
        }
    }
    match c.output {
        Some(OutputMode::Masked) | None => {}
        Some(m) => extra.push(format!("output {m:?}").to_lowercase()),
    }
    if c.relay_trust == Some(RelayTrust::Personal) || c.remote_trust == Some(RelayTrust::Personal) {
        extra.push("trust: personal".to_owned());
    }
    let extra = if extra.is_empty() { String::new() } else { format!(" [{}]", extra.join(", ")) };
    format!("sesa: allow {who}: {what}{extra}")
}

impl Inner {
    /// Performs the verification `req` needs before it may take effect. Call after the rights of
    /// the connection were checked and before anything is changed.
    pub(crate) async fn consent_gate(self: &Arc<Self>, req: &Request) -> Result<(), Response> {
        if !needs_consent(req) || !self.hello_required().await {
            return Ok(());
        }
        let Some(verifier) = self.consent.clone() else {
            return Ok(());
        };
        // One dialog at a time; the request is described after the wait, so a request that
        // was decided meanwhile is not asked about again.
        let _one = self.consent_lock.lock().await;
        let message = clean(&self.consent_message(req).await?, MESSAGE_MAX);
        let outcome = verifier.verify(&message).await;
        let (result, refusal) = match outcome {
            Consent::Verified => ("verified", None),
            Consent::Canceled(m) => (
                "cancelled",
                Some(format!(
                    "{DEVICE_AUTH} confirmation failed ({m}); nothing was applied, the request \
                     stays pending"
                )),
            ),
            Consent::Unavailable(m) => (
                "unavailable",
                Some(format!(
                    "{DEVICE_AUTH} confirmation is required ([approver] hello_confirm) but not \
                     possible: {m}. Nothing was applied"
                )),
            ),
        };
        let mut ev = self.ev(AuditKind::HelloConfirm);
        ev.detail = Some(format!("result={result} {}", subject(req)));
        self.audit.record(ev);
        match refusal {
            None => Ok(()),
            Some(m) => Err(err(ErrorCode::Forbidden, m)),
        }
    }

    /// Whether an allowing decision has to be verified now.
    pub(crate) async fn hello_required(&self) -> bool {
        let Some(verifier) = &self.consent else {
            return false;
        };
        match self.cfg().approver.hello_confirm {
            HelloConfirm::Off => false,
            HelloConfirm::On => true,
            HelloConfirm::Auto => !matches!(verifier.availability().await, Availability::Absent(_)),
        }
    }

    /// What `sesa doctor`, `sesa status` and the GUI warn about: approvals that are not
    /// confirmed, or that cannot be given. `None` on platforms without the confirmation.
    pub(crate) async fn hello_warning(&self) -> Option<String> {
        const UNPROTECTED: &str =
            "approvals are not protected against programs running as your user";
        let verifier = self.consent.as_ref()?;
        match self.cfg().approver.hello_confirm {
            HelloConfirm::Off => Some(format!("[approver] hello_confirm = false: {UNPROTECTED}")),
            mode => match (mode, verifier.availability().await) {
                (_, Availability::Available) => None,
                (HelloConfirm::Auto, Availability::Absent(why)) => Some(format!(
                    "{DEVICE_AUTH} is not set up ({why}): approvals are allowed without it, so \
                     {UNPROTECTED}"
                )),
                (_, Availability::Absent(why) | Availability::Unknown(why)) => Some(format!(
                    "{DEVICE_AUTH} cannot be used right now ({why}): nothing can be allowed"
                )),
            },
        }
    }

    /// Names what is being allowed, from the daemon's own records.
    async fn consent_message(self: &Arc<Self>, req: &Request) -> Result<String, Response> {
        let agent_name = |id| {
            self.store
                .agent(id)
                .ok()
                .flatten()
                .map_or_else(|| "unknown agent".to_owned(), |a| clean(&a.display_name, 40))
        };
        let gone = || err(ErrorCode::NotFound, "no such pending request");
        Ok(match req {
            Request::Hub { hub, request } => self.hub_consent_message(hub, request).await?,
            Request::Decide { request_id, .. } => {
                let (_, pending) = self.broker.open_kind(*request_id).ok_or_else(gone)?;
                let items = self.picked_names(req).await;
                describe_decision(&pending, req, items)
            }
            Request::DecideSend { request_id, .. } => {
                let (_, pending) = self.broker.open_kind(*request_id).ok_or_else(gone)?;
                describe_decision(&pending, req, Vec::new())
            }
            Request::ConfigDecide { hash, .. } => {
                // Never let a decision pass unasked: it may become pending a moment later.
                let p = self.guard.pending_info().filter(|p| p.hash == *hash).ok_or_else(|| {
                    err(
                        ErrorCode::Conflict,
                        "no pending configuration change with that hash (it changed or was \
                             decided; query it again)",
                    )
                })?;
                let keys: Vec<_> = p.weakenings.iter().map(|w| w.key.as_str()).collect();
                format!("sesa: accept weaker settings: {}", clean(&keys.join(", "), 250))
            }
            Request::CreateGrant { agent_id, item, duration, command_pattern, .. } => format!(
                "sesa: create a grant for {}: `{}` [{duration}{}]",
                agent_name(*agent_id),
                self.item_name(item).await,
                if command_pattern.is_none() { ", any command" } else { "" }
            ),
            Request::UpdateGrant { grant_id, .. } => {
                let g = self
                    .store
                    .grant(*grant_id)
                    .ok()
                    .flatten()
                    .ok_or_else(|| err(ErrorCode::NotFound, "no such grant"))?;
                format!(
                    "sesa: change the grant of {} for `{}`",
                    agent_name(g.agent_id),
                    clean(&g.item.display_name, 60)
                )
            }
            Request::SetAgentScope { agent_id, .. } => {
                format!("sesa: change the search scope of {}", agent_name(*agent_id))
            }
            Request::SetRenewInterval { agent_id, renew_secs } => format!(
                "sesa: set the lease of {} to {}",
                agent_name(*agent_id),
                sesa_core::duration::format_secs(*renew_secs)
            ),
            Request::SetRelayTrust { agent_id, trust } => {
                format!("sesa: trust the relay {} as {trust}", agent_name(*agent_id))
            }
            Request::SetRemoteTrust { agent_id, trust } => format!(
                "sesa: set the remote trust of {} to {}",
                agent_name(*agent_id),
                trust.map_or("inherited", RelayTrust::as_str)
            ),
            Request::SetItemPolicy { item, .. } => {
                format!("sesa: stop asking for every use of `{}`", self.item_name(item).await)
            }
            Request::InboxPlace { secret_id, .. } => {
                format!("sesa: place the inbox secret {secret_id} in the vault")
            }
            Request::GrantsAdopt { rows, .. } => {
                format!("sesa: adopt {} unsigned grant(s)", rows.as_ref().map_or(0, Vec::len))
            }
            Request::HostForget { host } => {
                format!("sesa: forget the SSH host keys of `{}`", clean(host, 80))
            }
            Request::HostRekey { host, .. } => {
                format!("sesa: accept new SSH host keys of `{}`", clean(host, 80))
            }
            Request::SetQuickUnlock { account, .. } => {
                format!("sesa: enable quick unlock of the account `{account}`")
            }
            _ => return Err(bad("this request cannot be confirmed")),
        })
    }

    /// Display name of an item reference as typed by an approver (the input if unresolvable).
    async fn item_name(self: &Arc<Self>, reference: &str) -> String {
        let name = match reference.parse::<ItemRefInput>() {
            Ok(input) => self.resolve_item(input).await.ok().map(|r| r.2.name),
            Err(_) => None,
        };
        clean(name.as_deref().unwrap_or(reference), 60)
    }

    /// Names of the items the approver picked in a `Decide`.
    async fn picked_names(self: &Arc<Self>, req: &Request) -> Vec<String> {
        let Request::Decide { item, groups, .. } = req else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if groups.is_empty() {
            if let Some(i) = item {
                out.push(self.item_name(i).await);
            }
        } else {
            for g in groups.iter().take(5) {
                out.push(self.item_name(&g.item).await);
            }
            if groups.len() > 5 {
                out.push(format!("{} more", groups.len() - 5));
            }
        }
        out
    }

    /// The message for a decision that goes to an attached hub. The hub cannot verify that it
    /// happened; it trusts this desktop as it did before.
    async fn hub_consent_message(
        self: &Arc<Self>,
        hub: &str,
        request: &Request,
    ) -> Result<String, Response> {
        let hub = clean(hub, 40);
        Ok(match request {
            Request::Decide { request_id, .. } | Request::DecideSend { request_id, .. } => {
                let pending = self
                    .hub_pending(&hub)
                    .await?
                    .into_iter()
                    .find(|p| p.id == *request_id)
                    .ok_or_else(|| err(ErrorCode::NotFound, "no such pending request"))?;
                let items = match request {
                    Request::Decide { item, groups, .. } if groups.is_empty() => {
                        item.iter().cloned().collect()
                    }
                    Request::Decide { groups, .. } => {
                        groups.iter().take(5).map(|g| g.item.clone()).collect()
                    }
                    _ => Vec::new(),
                };
                format!("{} (hub `{hub}`)", describe_decision(&pending, request, items))
            }
            other => format!("sesa: allow `{}` on the hub `{hub}`", other.type_name()),
        })
    }
}

/// The confirmation sentence for a decision on `p`, built from the request and the daemon's data.
fn describe_decision(p: &PendingApproval, req: &Request, items: Vec<String>) -> String {
    let mut c = Choice {
        duration: String::new(),
        extend: false,
        items,
        any_command: false,
        output: None,
        relay_trust: None,
        remote_trust: None,
        mapping: None,
    };
    if let Request::Decide {
        duration,
        extend_grant,
        command_pattern,
        output_mode,
        relay_trust,
        remote_trust,
        mapping,
        ..
    } = req
    {
        c.duration = duration.to_string();
        c.extend = extend_grant.is_some();
        c.any_command = command_pattern.is_none();
        c.output = *output_mode;
        c.relay_trust = *relay_trust;
        c.remote_trust = *remote_trust;
        c.mapping = mapping.as_deref();
    }
    let text = describe_pending(p, &c);
    match &p.kind {
        // the name and the code are what the user compares
        PendingKind::Pairing { code, .. } => format!("{text} (code {})", clean(code, 12)),
        _ => text,
    }
}

/// `request=...` part of the audit detail: request type and ids, never values.
fn subject(req: &Request) -> String {
    match req {
        Request::Decide { request_id, .. } | Request::DecideSend { request_id, .. } => {
            format!("request={} id={request_id}", req.type_name())
        }
        Request::Hub { hub, request } => format!("{} hub={}", subject(request), clean(hub, 40)),
        other => format!("request={}", other.type_name()),
    }
}
