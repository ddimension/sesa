//! Sharing a secret with a third party through a Bitwarden Send (P2.12, ADR 0015).
//!
//! An agent asks (`share_via_send`); a human approves with limits (`decide_send`); only then
//! sesad reads the values from the vault and creates the Send. The values never pass through
//! the agent connection, and the URL reaches the agent only if the policy and the approver
//! allow it. A request is never covered by a grant and creates none.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sesa_backend::{BackendError, BackendStatus, NewSend, NewSendContent};
use sesa_core::ids::{AccountId, AgentId, RequestId};
use sesa_core::item_ref::ItemRefInput;
use sesa_core::model::{AccessMode, AuditKind, CallerContext};
use sesa_core::secret::GenSpec;
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{
    ApprovalOutcome, ErrorCode, Event, PendingApproval, PendingKind, Response, SecretValue,
    SendAttachmentInfo, SendDecision, SendDeliver, SendInfo, SendKind, SendState,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::access::{AccessArgs, backend_err};
use crate::broker::{EntryKind, Outcome};
use crate::{Inner, bad, err, internal};

/// Longest accepted recipient hint (characters).
const MAX_HINT: usize = 200;
/// The server deletes a Send this long after it expired.
const DELETION_GRACE_SECS: i64 = 86_400;

/// Parameters of [`Inner::share_via_send`] (the agent's request).
pub struct SendArgs {
    /// Item reference.
    pub item: String,
    /// Field selectors to share.
    pub fields: Vec<String>,
    /// Attachment to share instead of fields.
    pub attachment: Option<String>,
    /// Who the Send is meant for (agent's text).
    pub recipient_hint: String,
    /// Reason given by the agent.
    pub reason: String,
    /// Requested access limit.
    pub max_access_count: Option<u32>,
    /// Requested lifetime in seconds.
    pub expires_in_secs: Option<u64>,
    /// Protect the Send with a generated password.
    pub password_protect: bool,
    /// Hide the sender's e-mail address from the recipient.
    pub hide_email: Option<bool>,
    /// Who gets the URL.
    pub deliver: Option<SendDeliver>,
    /// Block until decided.
    pub wait: bool,
}

impl std::fmt::Debug for SendArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendArgs")
            .field("item", &self.item)
            .field("fields", &self.fields)
            .finish_non_exhaustive()
    }
}

/// What the broker remembers about a send request until it is decided.
#[derive(Debug, Clone)]
pub struct SendCtx {
    /// Requesting agent.
    pub agent_id: AgentId,
    /// Its display name.
    pub agent_name: String,
    /// Account holding the item.
    pub account: AccountId,
    /// Vault item.
    pub item_id: Uuid,
    /// Reference as requested.
    pub item: ItemRefInput,
    /// Display name of the item.
    pub item_display: String,
    /// Selectors to share (empty for an attachment send).
    pub selectors: Vec<FieldSelector>,
    /// Attachment to share and its metadata.
    pub attachment: Option<(FieldSelector, SendAttachmentInfo)>,
    /// Sanitized recipient hint.
    pub recipient_hint: String,
    /// Reason given by the agent.
    pub reason: String,
    /// Access limit.
    pub max_access_count: u32,
    /// Lifetime in seconds.
    pub expires_in_secs: u64,
    /// Password protection requested.
    pub password_protect: bool,
    /// Hide the sender's e-mail address.
    pub hide_email: bool,
    /// Who gets the URL.
    pub deliver: SendDeliver,
    /// Outside the agent's search scope while the agent warns about that (ADR 0011).
    pub outside_scope: bool,
}

/// The result an agent may collect once the Send exists (the URL only for `deliver = agent`).
#[derive(Debug, Clone)]
pub struct SendDone {
    /// Id of the Send on the server.
    pub send_id: String,
    /// Expiry of the Send.
    pub expires_at: DateTime<Utc>,
    /// Access limit.
    pub max_access_count: u32,
    /// A password was set.
    pub password_protected: bool,
    /// Who got the URL.
    pub deliver: SendDeliver,
    /// Capability URL including the key.
    pub url: Option<SecretString>,
}

impl SendDone {
    /// Response for the agent.
    pub(crate) fn into_response(self) -> Response {
        Response::SendShared {
            send_id: self.send_id,
            url: self.url.map(|u| SecretValue::new(u.expose_secret())),
            expires_at: self.expires_at,
            max_access_count: self.max_access_count,
            password_protected: self.password_protected,
            deliver: self.deliver,
        }
    }
}

/// Removes control characters and limits the length.
fn clean_hint(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_HINT).collect::<String>().trim().to_owned()
}

/// Seconds as `i64`, capped so date arithmetic cannot overflow.
fn secs_i64(s: u64) -> i64 {
    i64::try_from(s).unwrap_or(i64::MAX / 1000)
}

/// Effective delivery: never `agent` unless the policy allows it.
fn effective_deliver(url_to_agent: bool, wanted: Option<SendDeliver>) -> SendDeliver {
    if url_to_agent { wanted.unwrap_or(SendDeliver::Agent) } else { SendDeliver::Approver }
}

/// A random password for a Send: a passphrase, else random characters.
#[expect(clippy::unnecessary_wraps, reason = "the fallback keeps an error path")]
#[expect(clippy::items_after_statements, reason = "only the fallback needs these items")]
fn gen_password() -> Result<SecretString, String> {
    let spec = GenSpec::Passphrase {
        words: 4,
        separator: "-".into(),
        capitalize: false,
        include_number: false,
    };
    if let Ok(p) = crate::secrets::generate_value(&spec) {
        return Ok(SecretString::from(p));
    }
    // Without the SDK generator: random alphanumeric characters.
    use rand::RngExt;
    const CHARS: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rng();
    let p: String = (0..24).map(|_| char::from(CHARS[rng.random_range(0..CHARS.len())])).collect();
    Ok(SecretString::from(p))
}

/// Audit-safe form of the Send URL: the web base and the access id, without the key.
fn public_url(url: &str, access_id: &str) -> String {
    let base = url.split('#').next().unwrap_or("");
    format!("{base}#/send/{access_id}")
}

impl Inner {
    /// `share_via_send`: validates the request and asks a human; never evaluates grants.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub async fn share_via_send(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: SendArgs,
    ) -> Response {
        let cfg = self.cfg();
        if !cfg.send.allowed {
            let reason = "sharing via Send is disabled; set `[send] allowed = true` in the \
                          configuration to enable it"
                .to_owned();
            self.audit_denied(agent_id, caller, None, &reason);
            return Response::AccessDenied { reason };
        }
        let reason = a.reason.trim().to_owned();
        if cfg.policy.require_reason && reason.is_empty() {
            return bad("a reason is required");
        }
        if a.fields.is_empty() == a.attachment.is_none() {
            return bad("give either `fields` or `attachment` (exactly one of them)");
        }
        let max_access = match a.max_access_count {
            None => sesa_core::config::DEFAULT_SEND_ACCESS.min(cfg.send.max_access_count),
            Some(0) => return bad("max_access_count must be at least 1"),
            Some(n) => n.min(cfg.send.max_access_count),
        };
        let expires_in = match a.expires_in_secs {
            None => sesa_core::config::DEFAULT_SEND_EXPIRY_SECS.min(cfg.send.max_expiry_secs),
            Some(0) => return bad("expires_in must be greater than zero"),
            Some(n) => n.min(cfg.send.max_expiry_secs),
        };
        // Selectors: no `*`, no ssh.sign, no agent_* fields, no attachments among `fields`.
        let mut selectors: Vec<FieldSelector> = Vec::new();
        for f in &a.fields {
            let sel: FieldSelector = match f.parse() {
                Ok(s) => s,
                Err(e) => return bad(format!("invalid field `{f}`: {e}")),
            };
            if sel == FieldSelector::All {
                return bad("`*` cannot be shared; name the fields explicitly");
            }
            if sel == FieldSelector::SshSign {
                return Response::AccessDenied { reason: "ssh.sign cannot be shared".to_owned() };
            }
            if sel == FieldSelector::Passkey {
                return Response::AccessDenied { reason: "a passkey cannot be shared".to_owned() };
            }
            if sel.touches_agent_field() {
                return Response::AccessDenied {
                    reason: "agent_* fields are never accessible".to_owned(),
                };
            }
            if sel.is_attachment() {
                return bad("share an attachment with `attachment`, not with `fields`");
            }
            if !selectors.contains(&sel) {
                selectors.push(sel);
            }
        }
        let att_sel = match &a.attachment {
            None => None,
            Some(n) => {
                let n = n.trim();
                let sel = if n.starts_with("attachment:") || n.starts_with("attachment#") {
                    n.parse::<FieldSelector>()
                } else if n.is_empty() {
                    return bad("the attachment name must not be empty");
                } else {
                    Ok(FieldSelector::Attachment(n.to_owned()))
                };
                match sel {
                    Ok(s) => Some(s),
                    Err(e) => return bad(format!("invalid attachment `{n}`: {e}")),
                }
            }
        };
        let wanted: Vec<&FieldSelector> = selectors.iter().chain(att_sel.as_ref()).collect();
        let mapping =
            wanted.iter().map(std::string::ToString::to_string).collect::<Vec<_>>().join(",");
        let hint = clean_hint(&a.recipient_hint);
        let item_str = a.item.clone();
        let p = match self
            .prepare(
                agent_id,
                caller,
                AccessArgs {
                    helper: None,
                    item: Some(a.item.clone()),
                    mapping,
                    reason: reason.clone(),
                    mode: AccessMode::Reveal,
                    wait: false,
                    command: None,
                    dry_run: false,
                    grant: None,
                    hint: None,
                    parts: Vec::new(),
                    renders: Vec::new(),
                },
                &item_str,
            )
            .await
        {
            Ok(p) => p,
            Err(r) => {
                if let Response::AccessDenied { reason } = &r {
                    self.audit_denied(agent_id, caller, None, reason);
                }
                return r;
            }
        };
        if !p.backend.capabilities().sends {
            return err(ErrorCode::Unsupported, "this account's backend cannot create Sends");
        }
        let attachment = match &att_sel {
            None => None,
            Some(sel) => {
                let desc = p.summary.fields.iter().find(|d| &d.selector == sel);
                let name = match sel {
                    FieldSelector::Attachment(n) | FieldSelector::AttachmentId(n) => n.clone(),
                    _ => String::new(),
                };
                let size = desc.and_then(|d| d.size);
                let max = cfg.limits.attachment_max_bytes;
                if let Some(sz) = size
                    && sz > max
                {
                    let e = BackendError::TooLarge { field: name, size: sz, max };
                    let reason = format!("{e} (raise [limits] attachment_max_bytes to allow it)");
                    self.audit_denied(agent_id, caller, Some(&p.summary.name), &reason);
                    return Response::AccessDenied { reason };
                }
                Some((sel.clone(), SendAttachmentInfo { name, size }))
            }
        };
        let agent_name = match self.store.agent(agent_id) {
            Ok(Some(ag)) => ag.display_name,
            Ok(None) => return err(ErrorCode::Unauthorized, "agent no longer registered"),
            Err(e) => return internal(&e),
        };
        let deliver = effective_deliver(cfg.send.url_to_agent, a.deliver);
        let ctx = SendCtx {
            agent_id,
            agent_name,
            account: p.account,
            item_id: p.summary.id,
            item: p.resolved.into(),
            item_display: p.summary.name.clone(),
            selectors,
            attachment,
            recipient_hint: hint,
            reason,
            max_access_count: max_access,
            expires_in_secs: expires_in,
            password_protect: a.password_protect,
            hide_email: a.hide_email.unwrap_or(true),
            deliver,
            outside_scope: p.outside_scope,
        };
        let id = self.submit_send(ctx, caller);
        if a.wait {
            self.finish_access(agent_id, id).await
        } else {
            Response::AccessPending { request_id: id }
        }
    }

    /// Registers a send request and notifies approvers.
    fn submit_send(self: &Arc<Self>, ctx: SendCtx, caller: &CallerContext) -> RequestId {
        let cfg = self.cfg();
        let now = self.clock.now();
        let id = RequestId::new();
        let labels = field_labels(&ctx);
        let pending = PendingApproval {
            id,
            agent_name: ctx.agent_name.clone(),
            caller: caller.clone(),
            created_at: now,
            expires_at: now + chrono::Duration::seconds(secs_i64(cfg.policy.approval_timeout_secs)),
            kind: PendingKind::Send {
                agent_id: ctx.agent_id,
                item: ctx.item.clone(),
                item_display: ctx.item_display.clone(),
                fields: ctx.selectors.iter().map(ToString::to_string).collect(),
                attachment: ctx.attachment.as_ref().map(|(_, i)| i.clone()),
                recipient_hint: ctx.recipient_hint.clone(),
                reason: ctx.reason.clone(),
                max_access_count: ctx.max_access_count,
                expires_in_secs: ctx.expires_in_secs,
                password_protect: ctx.password_protect,
                hide_email: ctx.hide_email,
                deliver: ctx.deliver,
                max_expiry_secs: cfg.send.max_expiry_secs,
                max_access_cap: cfg.send.max_access_count,
                url_to_agent: cfg.send.url_to_agent,
                outside_scope: ctx.outside_scope,
            },
            findings: Vec::new(),
            review_state: sesa_ipc::proto::ReviewState::default(),
            review: None,
            deep_available: false,
            deep_state: sesa_ipc::proto::ReviewState::default(),
            deep: None,
            repick: Vec::new(),
        };
        let mut ev = self.ev(AuditKind::ApprovalRequested);
        ev.agent_id = Some(ctx.agent_id);
        ev.item = Some(ctx.item_display.clone());
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "share_via_send fields={} recipient=\"{}\" max_access={} expires_in={}s password={} deliver={}",
            labels.join(","),
            ctx.recipient_hint,
            ctx.max_access_count,
            ctx.expires_in_secs,
            yes_no(ctx.password_protect),
            ctx.deliver.as_str()
        ));
        self.audit.record(ev);
        self.broker.insert(pending.clone(), EntryKind::Send { ctx: Box::new(ctx) });
        let _ = self.events.send(Event::NewApprovalRequest { pending: Box::new(pending) });
        self.schedule_timeout(id);
        id
    }

    /// Approver decision on a send request: creates the Send.
    #[expect(clippy::too_many_lines, reason = "one linear flow from decision to created Send")]
    pub async fn decide_send(self: &Arc<Self>, id: RequestId, d: SendDecision) -> Response {
        let _op = self.op_lock.lock().await;
        let Some((EntryKind::Send { ctx }, _)) = self.broker.open_kind(id) else {
            return err(ErrorCode::NotFound, "no such pending send request");
        };
        let cfg = self.cfg();
        if !cfg.send.allowed {
            return bad("sharing via Send is disabled by the configuration ([send] allowed)");
        }
        let max_access = match d.max_access_count {
            None => ctx.max_access_count,
            Some(0) => return bad("max_access_count must be at least 1"),
            Some(n) => n,
        }
        .min(cfg.send.max_access_count);
        let expires_in = match d.expires_in_secs {
            None => ctx.expires_in_secs,
            Some(0) => return bad("expires_in must be greater than zero"),
            Some(n) => n,
        }
        .min(cfg.send.max_expiry_secs);
        let password_on = d.password_protect.unwrap_or(ctx.password_protect);
        let hide_email = d.hide_email.unwrap_or(ctx.hide_email);
        // The approver may only downgrade the delivery.
        let mut deliver = effective_deliver(cfg.send.url_to_agent, Some(ctx.deliver));
        if d.deliver == Some(SendDeliver::Approver) {
            deliver = SendDeliver::Approver;
        }
        let Some(entry) = self.accounts.get(&ctx.account) else {
            return err(ErrorCode::NotFound, "the account is no longer configured");
        };
        let backend = entry.backend;
        if backend.status().await != BackendStatus::Unlocked {
            return err(
                ErrorCode::Locked,
                self.locked_text(&ctx.account, format!("account `{}` is locked", ctx.account))
                    .await,
            );
        }
        if !backend.capabilities().sends {
            return err(ErrorCode::Unsupported, "this account's backend cannot create Sends");
        }
        // Read the values now; they never leave this function except into the Send.
        let (content, kind, labels) = match self.read_send_content(&backend, &ctx).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let password = if password_on {
            match gen_password() {
                Ok(p) => Some(p),
                Err(e) => return err(ErrorCode::Internal, e),
            }
        } else {
            None
        };
        let now = self.clock.now();
        let expiration = now + chrono::Duration::seconds(secs_i64(expires_in));
        let name: String = format!("sesa share {}", ctx.item_display)
            .chars()
            .filter(|c| !c.is_control())
            .take(100)
            .collect();
        let created = match backend
            .create_send(NewSend {
                name,
                notes: None,
                content,
                max_access_count: max_access,
                expiration,
                deletion: expiration + chrono::Duration::seconds(DELETION_GRACE_SECS),
                password: password.clone(),
                hide_email,
            })
            .await
        {
            Ok(c) => c,
            // The request stays pending: the approver may retry.
            Err(e) => return backend_err(&e),
        };
        let info = SendInfo {
            id: created.id.clone(),
            agent_id: ctx.agent_id,
            agent_name: ctx.agent_name.clone(),
            account: ctx.account.clone(),
            item: ctx.item_display.clone(),
            fields: labels.clone(),
            kind,
            recipient_hint: ctx.recipient_hint.clone(),
            reason: ctx.reason.clone(),
            created_at: now,
            expires_at: expiration,
            max_access_count: max_access,
            access_count: None,
            password_protected: password.is_some(),
            deliver,
            state: SendState::Active,
        };
        if let Err(e) = self.store.put_send(&info, ctx.item_id) {
            // The Send exists on the server; do not lose track of it silently.
            tracing::error!("could not store the send record: {e}");
        }
        let url = created.url.expose_secret();
        let mut ev = self.ev(AuditKind::SendCreated);
        ev.agent_id = Some(ctx.agent_id);
        ev.item = Some(ctx.item_display.clone());
        ev.detail = Some(format!(
            "send={} kind={} fields={} recipient=\"{}\" max_access={} expires={} password={} deliver={} url={}",
            info.id,
            match kind {
                SendKind::Text => "text",
                SendKind::File => "file",
            },
            labels.join(","),
            ctx.recipient_hint,
            max_access,
            expiration.to_rfc3339(),
            yes_no(password.is_some()),
            deliver.as_str(),
            public_url(url, &created.access_id)
        ));
        self.audit.record(ev);
        let done = SendDone {
            send_id: info.id.clone(),
            expires_at: expiration,
            max_access_count: max_access,
            password_protected: password.is_some(),
            deliver,
            url: (deliver == SendDeliver::Agent).then(|| created.url.clone()),
        };
        self.broker
            .replace_kind(id, EntryKind::SendDone { agent_id: ctx.agent_id, done: Box::new(done) });
        self.broker.resolve(id, Outcome::Approved { grant_id: None, agent_id: None }, None, now);
        let _ = self
            .events
            .send(Event::ApprovalResolved { request_id: id, outcome: ApprovalOutcome::Approved });
        Response::SendCreated {
            send: info,
            url: SecretValue::new(url),
            password: password.map(|p| SecretValue::new(p.expose_secret())),
        }
    }

    /// Reads the values to share and builds the Send content, the kind and the labels.
    async fn read_send_content(
        &self,
        backend: &Arc<dyn sesa_backend::VaultBackend>,
        ctx: &SendCtx,
    ) -> Result<(NewSendContent, SendKind, Vec<String>), Response> {
        let labels = field_labels(ctx);
        if let Some((sel, info)) = &ctx.attachment {
            let max = self.cfg().limits.attachment_max_bytes;
            return match backend.read_attachment(ctx.item_id, sel, max).await {
                Ok(bytes) => Ok((
                    NewSendContent::File { file_name: info.name.clone(), content: bytes },
                    SendKind::File,
                    labels,
                )),
                Err(e @ BackendError::TooLarge { .. }) => Err(Response::AccessDenied {
                    reason: format!("{e} (raise [limits] attachment_max_bytes to allow it)"),
                }),
                Err(BackendError::FieldUnavailable { field, reason }) => {
                    Err(Response::AccessDenied {
                        reason: format!(
                            "attachment \"{field}\" {reason} on item \"{}\"",
                            ctx.item_display
                        ),
                    })
                }
                Err(e) => Err(backend_err(&e)),
            };
        }
        let values = match backend.read_fields(ctx.item_id, &ctx.selectors).await {
            Ok(v) => v,
            Err(BackendError::FieldUnavailable { field, reason }) => {
                return Err(Response::AccessDenied {
                    reason: format!("field \"{field}\" {reason} on item \"{}\"", ctx.item_display),
                });
            }
            Err(e) => return Err(backend_err(&e)),
        };
        if values.len() != ctx.selectors.len() {
            return Err(err(
                ErrorCode::Internal,
                "backend returned an unexpected number of fields",
            ));
        }
        let text = if values.len() == 1 {
            Zeroizing::new(values[0].1.expose_secret().to_owned())
        } else {
            let mut t = Zeroizing::new(String::new());
            for (sel, v) in &values {
                if !t.is_empty() {
                    t.push('\n');
                }
                t.push_str(&sel.to_string());
                t.push_str(": ");
                t.push_str(v.expose_secret());
            }
            t
        };
        Ok((
            NewSendContent::Text(SecretString::from(text.as_str().to_owned())),
            SendKind::Text,
            labels,
        ))
    }

    /// `ListSends`: all records, newest first, refreshed from the server where possible.
    pub async fn list_sends(&self) -> Response {
        let mut sends = match self.store.sends() {
            Ok(s) => s,
            Err(e) => return internal(&e),
        };
        let now = self.clock.now();
        let mut accounts: Vec<AccountId> = Vec::new();
        for s in &sends {
            if matches!(s.state, SendState::Active | SendState::Expired | SendState::Exhausted)
                && !accounts.contains(&s.account)
            {
                accounts.push(s.account.clone());
            }
        }
        for account in accounts {
            let Some(entry) = self.accounts.get(&account) else {
                continue;
            };
            // Best effort: a locked account or a network error keeps the stored state.
            let Ok(statuses) = entry.backend.send_statuses().await else {
                continue;
            };
            for s in sends.iter_mut().filter(|s| {
                s.account == account
                    && matches!(
                        s.state,
                        SendState::Active | SendState::Expired | SendState::Exhausted
                    )
            }) {
                match statuses.iter().find(|x| x.id == s.id) {
                    Some(st) => {
                        s.access_count = Some(st.access_count);
                        s.state = state_of(s, st.access_count, now);
                    }
                    None => s.state = SendState::Gone,
                }
            }
        }
        for s in &mut sends {
            if s.state == SendState::Active && now > s.expires_at {
                s.state = SendState::Expired;
            }
        }
        // Persist changes.
        let stored = self.store.sends().unwrap_or_default();
        for s in &sends {
            if stored.iter().find(|o| o.id == s.id) != Some(s)
                && let Err(e) = self.store.update_send(s)
            {
                tracing::warn!("could not update a send record: {e}");
            }
        }
        Response::Sends { sends }
    }

    /// `RevokeSend`: deletes the Send on the server (idempotent).
    pub async fn revoke_send(&self, id: &str) -> Response {
        let mut info = match self.store.send(id) {
            Ok(Some(i)) => i,
            Ok(None) => return err(ErrorCode::NotFound, "no such send"),
            Err(e) => return internal(&e),
        };
        if info.state == SendState::Revoked {
            return Response::Ok;
        }
        let Some(entry) = self.accounts.get(&info.account) else {
            return err(ErrorCode::NotFound, "the account of this send is not configured");
        };
        if let Err(e) = entry.backend.delete_send(id).await {
            return backend_err(&e);
        }
        info.state = SendState::Revoked;
        if let Err(e) = self.store.update_send(&info) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::SendRevoked);
        ev.agent_id = Some(info.agent_id);
        ev.item = Some(info.item.clone());
        ev.detail = Some(format!("send={id}"));
        self.audit.record(ev);
        Response::Ok
    }
}

/// State shown for a Send record.
fn state_of(s: &SendInfo, count: u32, now: DateTime<Utc>) -> SendState {
    if count >= s.max_access_count {
        SendState::Exhausted
    } else if now > s.expires_at {
        SendState::Expired
    } else {
        SendState::Active
    }
}

/// Text for a boolean in messages.
const fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Field labels of a send request (selector display), or `attachment:<name>`.
fn field_labels(ctx: &SendCtx) -> Vec<String> {
    match &ctx.attachment {
        Some((_, i)) => vec![format!("attachment:{}", i.name)],
        None => ctx.selectors.iter().map(ToString::to_string).collect(),
    }
}
