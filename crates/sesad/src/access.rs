//! Access flow: resolve item, evaluate policy, serve values or start an approval.

use std::sync::Arc;

use sesa_backend::{BackendError, BackendStatus, ItemSummary, VaultBackend};
use sesa_core::ids::RequestId;
use sesa_core::ids::{AccountId, AgentId, GrantId};
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput, VaultScope};
use sesa_core::mapping::{Mapping, auto_target, env_slug};
use sesa_core::model::{AccessMode, AccessRequest, AuditKind, CallerContext, GrantStatus};
use sesa_core::policy::{ApprovalReason, Decision, DenyReason};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{ErrorCode, Event, GrantChanges, Response, SecretValue};

use crate::broker::AccessCtx;
use crate::mirror::{Cause, MirrorJob};
use crate::{Inner, bad, err, internal};

pub struct AccessArgs {
    pub item: String,
    pub mapping: String,
    pub reason: String,
    pub mode: AccessMode,
    pub wait: bool,
    pub command: Option<String>,
    pub dry_run: bool,
}

pub fn backend_err(e: &BackendError) -> Response {
    let code = match e {
        BackendError::NotUnlocked => ErrorCode::Locked,
        BackendError::NotFound | BackendError::FieldUnavailable { .. } => ErrorCode::NotFound,
        BackendError::Ambiguous(_) => ErrorCode::Ambiguous,
        BackendError::Forbidden => ErrorCode::Forbidden,
        BackendError::Conflict => ErrorCode::Conflict,
        BackendError::RateLimited { .. } => ErrorCode::RateLimited,
        BackendError::Unsupported => ErrorCode::Unsupported,
        BackendError::Auth(_) | BackendError::TwoFactorRequired => ErrorCode::Unauthorized,
        BackendError::Network(_) | BackendError::Internal(_) => ErrorCode::Internal,
    };
    let msg = match e {
        BackendError::Ambiguous(c) => format!(
            "ambiguous item reference; candidates: {}",
            c.iter()
                .map(|i| format!("{} ({})", i.name, i.id))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => other.to_string(),
    };
    err(code, msg)
}

fn deny_text(why: DenyReason) -> &'static str {
    match why {
        DenyReason::Locked => "account is locked",
        DenyReason::RevealDisabled => "reveal mode is disabled by policy",
        DenyReason::ReasonRequired => "a reason is required",
        DenyReason::ForbiddenField => "agent_* fields are never accessible",
    }
}

struct Prepared {
    account: AccountId,
    backend: Arc<dyn VaultBackend>,
    summary: ItemSummary,
    resolved: ItemRef,
    req: AccessRequest,
    unlocked: bool,
}

impl Inner {
    /// Resolves `input` to a backend item. Partial references use the default account and
    /// search the personal vault first, then all scopes.
    async fn resolve_item(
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
            return Err(bad(format!(
                "account `{account}` does not belong to instance `{i}`"
            )));
        }
        let backend = entry.backend;
        if backend.status().await != BackendStatus::Unlocked {
            return Err(Response::AccessDenied {
                reason: format!("account `{account}` is locked"),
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

    async fn prepare(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
    ) -> Result<Prepared, Response> {
        let input: ItemRefInput = a
            .item
            .parse()
            .map_err(|e| bad(format!("invalid item reference: {e}")))?;
        let (account, backend, summary, resolved) = self.resolve_item(input).await?;
        let mapping = Mapping::parse_with_prefix(&a.mapping, Some(&env_slug(&summary.name)))
            .map_err(|e| bad(format!("invalid mapping: {e}")))?;
        // Fail early (before any approval prompt) if a requested field is not usable on the item.
        // `summary.fields` lists only fields with a non-empty value; agent_* fields are left to
        // the policy (ForbiddenField).
        for e in mapping.entries() {
            let sel = &e.selector;
            if matches!(sel, FieldSelector::All)
                || matches!(sel, FieldSelector::Custom(n) if FieldSelector::is_agent_field(n))
            {
                continue;
            }
            if !summary.fields.iter().any(|d| &d.selector == sel) {
                return Err(Response::AccessDenied {
                    reason: format!(
                        "field \"{sel}\" is empty or does not exist on item \"{}\"",
                        summary.name
                    ),
                });
            }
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
        Ok(Prepared {
            account,
            backend,
            summary,
            resolved,
            req,
            unlocked: true,
        })
    }

    pub async fn access(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
    ) -> Response {
        let wait = a.wait;
        let dry_run = a.dry_run;
        let p = match self.prepare(agent_id, caller, a).await {
            Ok(p) => p,
            Err(r) => {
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
            cfg.policy
                .evaluate(now, p.unlocked, &agent, &grants, &p.req, &p.resolved);
        if let Decision::NeedApproval {
            why: ApprovalReason::LeaseExpired,
        } = decision
        {
            // Look behind the lapsed lease: if a grant covers the request, renewing is enough;
            // otherwise ask once for the real reason (approval also renews the lease).
            let mut probe = agent.clone();
            sesa_core::policy::renew(&mut probe, now);
            if let d @ Decision::NeedApproval { .. } =
                cfg.policy
                    .evaluate(now, p.unlocked, &probe, &grants, &p.req, &p.resolved)
            {
                decision = d;
            }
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
                    )
                    .await;
                drop(op);
                r
            }
            Decision::Deny { why } => {
                drop(op);
                self.audit_denied(agent_id, caller, Some(&p.summary.name), deny_text(why));
                Response::AccessDenied {
                    reason: deny_text(why).to_owned(),
                }
            }
            Decision::NeedApproval { why } => {
                drop(op);
                let ctx = AccessCtx {
                    account: p.account,
                    item_id: p.summary.id,
                    resolved: p.resolved,
                    display: p.summary.name.clone(),
                    reprompt: p.summary.reprompt,
                    dry_run,
                    req: p.req,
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

    fn audit_denied(&self, agent: AgentId, caller: &CallerContext, item: Option<&str>, why: &str) {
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
                reason: "account is locked".into(),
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
                    return Response::AccessDenied {
                        reason: "grant is no longer valid".into(),
                    };
                }
            },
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
        )
        .await
    }

    /// Dry-run result: the grant exists and covers the request; no value is read, no use counted.
    fn dry_granted(&self, agent: &sesa_core::model::Agent, grant_id: GrantId) -> Response {
        let Ok(Some(grant)) = self.store.grant(grant_id) else {
            return err(ErrorCode::NotFound, "grant vanished");
        };
        Response::AccessGranted {
            grant_id,
            values: Vec::new(),
            lease_expires_at: agent.lease_expires_at,
            output_mode: grant.output_mode,
        }
    }

    /// Reads the values, records the use, persists, audits and schedules the mirror update.
    async fn serve(
        &self,
        backend: &Arc<dyn VaultBackend>,
        summary: &ItemSummary,
        mut agent: sesa_core::model::Agent,
        grant_id: GrantId,
        entries: &Mapping,
        caller: &CallerContext,
    ) -> Response {
        let prefix = env_slug(&summary.name);
        let mut wanted: Vec<(String, FieldSelector)> = Vec::new();
        for e in entries.entries() {
            if e.selector == FieldSelector::All {
                for d in &summary.fields {
                    if d.selector != FieldSelector::All
                        && !d.selector.touches_agent_field()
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
        let sels: Vec<FieldSelector> = wanted.iter().map(|(_, s)| s.clone()).collect();
        let values = match backend.read_fields(summary.id, &sels).await {
            Ok(v) => v,
            Err(BackendError::FieldUnavailable { field, reason }) => {
                return Response::AccessDenied {
                    reason: format!("field \"{field}\" {reason} on item \"{}\"", summary.name),
                };
            }
            Err(e) => return backend_err(&e),
        };
        if values.len() != wanted.len() {
            return err(
                ErrorCode::Internal,
                "backend returned an unexpected number of fields",
            );
        }
        let out: Vec<(String, SecretValue)> = wanted
            .into_iter()
            .zip(values)
            .map(|((t, _), (_, v))| (t, SecretValue::from(v)))
            .collect();

        let Ok(Some(mut grant)) = self.store.grant(grant_id) else {
            return err(ErrorCode::NotFound, "grant vanished");
        };
        let now = self.clock.now();
        sesa_core::policy::apply_access(&mut agent, &mut grant, now);
        if let Err(e) = self
            .store
            .put_agent(&agent)
            .and_then(|()| self.store.put_grant(&grant))
        {
            return internal(&e);
        }
        self.lease_logged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&agent.id);
        let mut ev = self.ev(AuditKind::AccessAllowed);
        ev.agent_id = Some(agent.id);
        ev.grant_id = Some(grant.id);
        ev.item = Some(summary.name.clone());
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "targets={}",
            out.iter()
                .map(|(t, _)| t.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
        self.audit.record(ev);
        if grant.status == GrantStatus::Consumed {
            let _ = self.events.send(Event::GrantChanged {
                grant_id: grant.id,
                status: grant.status,
            });
            self.mirror(MirrorJob::grant(grant.id, Cause::Changed));
        } else {
            self.mirror(MirrorJob::access(grant.id, caller.summary()));
        }
        Response::AccessGranted {
            grant_id: grant.id,
            values: out,
            lease_expires_at: agent.lease_expires_at,
            output_mode: grant.output_mode,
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
        Response::Renewed {
            lease_expires_at: agent.lease_expires_at,
        }
    }

    /// Revokes a grant. `source` is `approver`, `vault`, `agent_removed`, ...
    pub fn revoke_grant(&self, id: GrantId, source: &str, mirror: bool) -> bool {
        let Ok(Some(mut g)) = self.store.grant(id) else {
            return false;
        };
        if g.status != GrantStatus::Active {
            return false;
        }
        g.status = GrantStatus::Revoked;
        if self.store.put_grant(&g).is_err() {
            return false;
        }
        let mut ev = self.ev(AuditKind::GrantRevoked);
        ev.agent_id = Some(g.agent_id);
        ev.grant_id = Some(g.id);
        ev.item = Some(g.item.display_name.clone());
        ev.detail = Some(format!("source={source}"));
        self.audit.record(ev);
        let _ = self.events.send(Event::GrantChanged {
            grant_id: id,
            status: GrantStatus::Revoked,
        });
        if mirror {
            self.mirror(MirrorJob::grant(id, Cause::Changed));
        }
        true
    }

    /// Approver edit of a grant (`UpdateGrant`). Active grants and grants whose time limit has
    /// passed can be edited; setting a new expiry reactivates a time-expired grant. Revoked and
    /// consumed grants cannot.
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
        match g.status {
            GrantStatus::Active | GrantStatus::Expired => {}
            s => {
                return err(
                    ErrorCode::Conflict,
                    format!("grant is {s} and cannot be edited"),
                );
            }
        }
        let mut changed: Vec<&str> = Vec::new();
        if let Some(m) = &ch.mapping {
            let Some(entry) = self.accounts.get(&g.item.item_ref.account) else {
                return bad("the account of this grant is not configured");
            };
            if entry.backend.status().await != BackendStatus::Unlocked {
                return err(ErrorCode::Locked, "account is locked");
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
        if let Some(d) = ch.expires {
            if let Err(e) = cfg.policy.check_duration(d) {
                return bad(e.to_string());
            }
            let (once, expires_at) = match d {
                sesa_core::duration::GrantDuration::Once => (true, None),
                sesa_core::duration::GrantDuration::Unlimited => (false, None),
                sesa_core::duration::GrantDuration::For(s) => (
                    false,
                    Some(
                        now + chrono::Duration::seconds(
                            i64::try_from(s).unwrap_or(i64::MAX / 1000),
                        ),
                    ),
                ),
            };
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
            if p != g.command_pattern {
                g.command_pattern = p;
                changed.push("command_pattern");
            }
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
        if changed.is_empty() {
            return Response::GrantUpdated { grant: Box::new(g) };
        }
        if let Err(e) = self.store.put_grant(&g) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::GrantUpdated);
        ev.agent_id = Some(g.agent_id);
        ev.grant_id = Some(g.id);
        ev.item = Some(g.item.display_name.clone());
        ev.detail = Some(format!("changed={}", changed.join(",")));
        self.audit.record(ev);
        let _ = self.events.send(Event::GrantChanged {
            grant_id: g.id,
            status: g.status,
        });
        self.mirror(MirrorJob::Grant {
            id: g.id,
            cause: Cause::Updated,
            ctx: Some("approver".to_owned()),
            attempt: 0,
        });
        Response::GrantUpdated { grant: Box::new(g) }
    }
}
