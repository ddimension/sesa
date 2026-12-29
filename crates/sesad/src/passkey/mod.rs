//! Passkeys for agents (ADR 0046): the daemon is the WebAuthn authenticator for the passkeys
//! stored in Bitwarden login items. `passkey_get` is approved like an access request (the
//! approval string is `passkey-get <rp_id> <origin>`), `passkey_create` always by a human.
//! Private keys never leave the daemon and are never logged.

mod webauthn;

use std::sync::Arc;

use sesa_backend::{BackendStatus, ItemKind, ItemSummary, Passkey, VaultBackend};
use sesa_core::ids::{AccountId, AgentId, GrantId, RequestId};
use sesa_core::item_ref::ItemRefInput;
use sesa_core::mapping::{EnvName, Mapping, MappingEntry, TargetSpec};
use sesa_core::model::{AccessMode, AuditKind, CallerContext, GrantStatus, PASSKEY_CREATE_VERB};
use sesa_core::policy::{ApprovalReason, Decision};
use sesa_core::secret::{NewItemKind, NewItemSpec, PlacementHints, SecretTarget, UriSpec};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{
    ErrorCode, Event, PasskeyAssertion, PasskeyInfo, PasskeyOperation, PasskeyRegistration,
    Response, SecretValue,
};
use uuid::Uuid;

use crate::access::{AccessArgs, Prepared, UriResolution, backend_err, deny_text};
use crate::broker::{AccessCtx, PickCtx};
use crate::{Inner, bad, err, internal};

/// The passkey part of a pending or approved request.
#[derive(Debug, Clone)]
pub struct PasskeyCtx {
    /// What the approver sees.
    pub info: PasskeyInfo,
    /// The relying party's challenge, normalized (base64url).
    pub challenge: String,
    /// Raw credential ids the relying party allows; empty = any.
    pub allow: Vec<Vec<u8>>,
}

/// Parameters of `passkey_get`.
pub(crate) struct GetArgs {
    /// Relying party id.
    pub rp_id: String,
    /// Origin of the page.
    pub origin: String,
    /// Normalized challenge (base64url).
    pub challenge: String,
    /// Allowed credential ids (base64url).
    pub allow_credentials: Vec<String>,
    /// Item reference.
    pub item: Option<String>,
    /// Shown to the approver.
    pub reason: String,
}

/// Parameters of `passkey_create`.
pub(crate) struct CreateArgs {
    /// Relying party id.
    pub rp_id: String,
    /// Relying party name.
    pub rp_name: Option<String>,
    /// Origin of the page.
    pub origin: String,
    /// Normalized challenge (base64url).
    pub challenge: String,
    /// User handle (base64url).
    pub user_id: String,
    /// User name.
    pub user_name: String,
    /// User display name.
    pub user_display_name: Option<String>,
    /// Credential ids that must not exist.
    pub exclude_credentials: Vec<String>,
    /// Item reference.
    pub item: Option<String>,
    /// Name of the new item.
    pub name: Option<String>,
    /// Placement suggestions.
    pub placement: PlacementHints,
    /// Shown to the approver.
    pub reason: String,
}

/// The one mapping of a passkey grant: `PASSKEY=passkey`.
fn passkey_mapping() -> Result<Mapping, Response> {
    let target = EnvName::new("PASSKEY").map_err(|e| internal(&e))?;
    Mapping::new(vec![MappingEntry { target, selector: FieldSelector::Passkey }])
        .map_err(|e| internal(&e))
}

/// Refusal of a registration because of `exclude_credentials`.
fn already_registered() -> Response {
    Response::AccessDenied {
        reason: "a credential of exclude_credentials is already registered".into(),
    }
}

/// Text from the agent that is shown to people: no control characters, bounded.
fn line(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_owned()
}

/// The passkeys of `all` for `rp_id` that the relying party allows, newest first.
fn matching(all: Vec<Passkey>, rp_id: &str, allow: &[Vec<u8>]) -> Vec<Passkey> {
    let mut out: Vec<Passkey> = all
        .into_iter()
        .filter(|p| p.rp_id == rp_id)
        .filter(|p| {
            allow.is_empty()
                || webauthn::raw_credential_id(&p.credential_id).is_some_and(|i| allow.contains(&i))
        })
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.created));
    out
}

/// Refuses the approver's pick of an item without a passkey this sign-in can use.
pub(crate) async fn check_pick(
    backend: &Arc<dyn VaultBackend>,
    summary: &ItemSummary,
    passkey: &PasskeyCtx,
) -> Result<(), Response> {
    let all = backend.passkeys(summary.id).await.map_err(|e| backend_err(&e))?;
    if matching(all, &passkey.info.rp_id, &passkey.allow).is_empty() {
        return Err(bad(format!(
            "item \"{}\" has no usable passkey for {}",
            summary.name, passkey.info.rp_id
        )));
    }
    Ok(())
}

/// A login item with passkeys for a relying party.
struct Candidate {
    /// Account of the item.
    account: AccountId,
    /// Item id.
    id: Uuid,
    /// Inside the agent's search scope.
    in_scope: bool,
}

impl Inner {
    /// Login items (of unlocked accounts) with a passkey for `rp_id`.
    async fn passkey_candidates(
        &self,
        agent_id: AgentId,
        rp_id: &str,
        allow: &[Vec<u8>],
    ) -> Vec<Candidate> {
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for s in self.snapshots(None).await {
            let Some(entry) = self.accounts.get(&s.account) else {
                continue;
            };
            let scope = self.scope_allowed_ids(&agent, &s.account).await;
            for m in s.items.iter().filter(|m| m.kind == ItemKind::Login) {
                let all = entry.backend.passkeys(m.id).await.unwrap_or_default();
                if !matching(all, rp_id, allow).is_empty() {
                    out.push(Candidate {
                        account: s.account.clone(),
                        id: m.id,
                        in_scope: scope.contains(&m.id),
                    });
                }
            }
        }
        out
    }

    /// The single item to use without asking: the one candidate inside the scope, else the one
    /// candidate a live passkey grant of the agent covers.
    fn passkey_obvious<'a>(
        &self,
        agent_id: AgentId,
        command: &str,
        candidates: &'a [Candidate],
    ) -> Option<&'a Candidate> {
        let now = self.clock.now();
        let grants = self.store.grants_for_agent(agent_id).unwrap_or_default();
        let granted: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| {
                grants.iter().any(|g| {
                    crate::store::is_live(g, now)
                        && g.item.item_ref.account == c.account
                        && g.item.item_ref.item == sesa_core::item_ref::ItemKey::Id(c.id)
                        && g.mapping.selectors().any(|s| *s == FieldSelector::Passkey)
                        && g.command_pattern
                            .as_deref()
                            .is_some_and(|p| sesa_core::model::command_pattern_match(p, command))
                })
            })
            .collect();
        if let [one] = granted.as_slice() {
            return Some(one);
        }
        let mut scoped = candidates.iter().filter(|c| c.in_scope);
        match (scoped.next(), scoped.next()) {
            (Some(one), None) => Some(one),
            _ => None,
        }
    }

    /// Common checks of both passkey requests; returns the normalized challenge and reason.
    fn passkey_checks(
        &self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
        reason: &str,
    ) -> Result<(String, String), Response> {
        webauthn::check_origin(rp_id, origin).map_err(bad)?;
        let challenge = webauthn::challenge(challenge).map_err(bad)?;
        let reason = line(reason, 500);
        if self.cfg().policy.require_reason && reason.is_empty() {
            return Err(bad("a reason is required"));
        }
        Ok((challenge, reason))
    }

    /// Refusal when no account is unlocked.
    async fn passkey_unlocked(&self) -> Result<(), Response> {
        for (_, e) in self.accounts.all() {
            if e.backend.status().await == BackendStatus::Unlocked {
                return Ok(());
            }
        }
        Err(Response::AccessDenied { reason: self.none_unlocked_text().await })
    }

    /// `passkey_get`: answers with a WebAuthn assertion, after an approval or under a grant.
    pub(crate) async fn passkey_get(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: GetArgs,
    ) -> Response {
        match self.passkey_get_inner(agent_id, caller, a).await {
            Ok(r) | Err(r) => r,
        }
    }

    /// [`Self::passkey_get`] with `?` for refusals.
    async fn passkey_get_inner(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: GetArgs,
    ) -> Result<Response, Response> {
        let (challenge, reason) =
            self.passkey_checks(&a.rp_id, &a.origin, &a.challenge, &a.reason)?;
        let allow = webauthn::credential_ids(&a.allow_credentials).map_err(bad)?;
        self.passkey_unlocked().await?;
        let command = format!("{} {} {}", sesa_core::model::PASSKEY_GET_VERB, a.rp_id, a.origin);
        let ctx = PasskeyCtx {
            info: PasskeyInfo {
                operation: PasskeyOperation::Get,
                rp_id: a.rp_id.clone(),
                origin: a.origin.clone(),
                user_name: None,
                item_name: String::new(),
                new_item: false,
            },
            challenge,
            allow,
        };
        let item = if let Some(i) = a.item {
            i
        } else {
            let found = self.passkey_candidates(agent_id, &a.rp_id, &ctx.allow).await;
            if let Some(c) = self.passkey_obvious(agent_id, &command, &found) {
                let entry = self.accounts.get(&c.account).ok_or_else(|| internal(&"no account"))?;
                crate::scope::stable_ref(&entry.instance.id, &c.account, c.id)
            } else {
                return Ok(self.passkey_pick(agent_id, caller, ctx, command, reason, &found).await);
            }
        };
        let args = AccessArgs {
            item: Some(item.clone()),
            mapping: String::new(),
            reason,
            mode: AccessMode::Exec,
            wait: true,
            command: Some(command),
            dry_run: false,
            grant: None,
            hint: None,
            parts: Vec::new(),
            renders: Vec::new(),
            helper: None,
        };
        let p = self.prepare_with(agent_id, caller, args, &item, Some(passkey_mapping()?)).await?;
        Ok(self.passkey_decide(agent_id, caller, p, ctx).await)
    }

    /// No single item in scope: the approver picks one of the items with a passkey for the
    /// relying party (and approves the sign-in with the same decision), or denies. Opened also
    /// when `found` is empty, so that the agent cannot tell from the answer whether a passkey
    /// exists outside its search scope.
    async fn passkey_pick(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        passkey: PasskeyCtx,
        command: String,
        reason: String,
        found: &[Candidate],
    ) -> Response {
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let scoped: Vec<_> =
            found.iter().filter(|c| c.in_scope).map(|c| (c.account.clone(), c.id)).collect();
        let candidates = if scoped.is_empty() {
            found.iter().map(|c| (c.account.clone(), c.id)).collect()
        } else {
            scoped
        };
        let Ok(target) = EnvName::new("PASSKEY") else {
            return err(ErrorCode::Internal, "invalid target name");
        };
        let ctx = PickCtx {
            id: RequestId::new(),
            agent_id,
            targets: vec![TargetSpec { target, selector: Some(FieldSelector::Passkey) }],
            hint: Some(passkey.info.rp_id.clone()),
            uri: Some(passkey.info.origin.clone()),
            candidates,
            reason,
            mode: AccessMode::Exec,
            caller: caller.clone(),
            command: Some(command),
            dry_run: false,
            created_at: self.clock.now(),
            renders: Vec::new(),
            helper: None,
            not_found: None,
            stale_id: false,
            login: None,
            context: Some(if found.is_empty() {
                format!(
                    "Passkey sign-in at {}: nothing matches, no usable passkey for {} was found. \
                     Deny the request.",
                    passkey.info.origin, passkey.info.rp_id
                )
            } else {
                format!(
                    "Passkey sign-in at {}: pick the item with the passkey; approving also signs \
                     in.",
                    passkey.info.origin
                )
            }),
            passkey: Some(Box::new(passkey)),
        };
        let id = self.submit_pick(ctx, &agent.display_name);
        self.finish_access(agent_id, id).await
    }

    /// Policy of one assertion with a resolved item: serve under a grant or ask.
    async fn passkey_decide(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        p: Prepared,
        mut passkey: PasskeyCtx,
    ) -> Response {
        let all = match p.backend.passkeys(p.summary.id).await {
            Ok(a) => a,
            Err(e) => return backend_err(&e),
        };
        let Some(newest) = matching(all, &passkey.info.rp_id, &passkey.allow).into_iter().next()
        else {
            // The answer for a named item outside the search scope must not tell whether it
            // holds a passkey: the approver gets the picker, as for a search without a match.
            let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
                return err(ErrorCode::Unauthorized, "agent no longer registered");
            };
            if !self.scope_allowed_ids(&agent, &p.account).await.contains(&p.summary.id) {
                let command = p.req.command.unwrap_or_default();
                return self
                    .passkey_pick(agent_id, caller, passkey, command, p.req.reason, &[])
                    .await;
            }
            let why = format!(
                "item \"{}\" has no passkey for {}{}",
                p.summary.name,
                passkey.info.rp_id,
                if passkey.allow.is_empty() { "" } else { " among the allowed credentials" }
            );
            self.audit_denied(agent_id, caller, Some(&p.summary.name), &why);
            return Response::AccessDenied { reason: why };
        };
        passkey.info.item_name.clone_from(&p.summary.name);
        passkey.info.user_name = newest.user_name.map(|n| line(&n, 200));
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
            let mut probe = agent.clone();
            sesa_core::policy::renew(&mut probe, now);
            if let d @ Decision::NeedApproval { .. } =
                cfg.policy.evaluate(now, p.unlocked, &probe, &grants, &p.req, &p.resolved)
            {
                decision = d;
            }
        }
        let mut confirm = None;
        if let Decision::Allow { grant_id } = decision
            && let Some(ci) = self.confirm_needed(&p.backend, p.summary.id, grant_id).await
        {
            confirm = Some(ci);
            decision = Decision::NeedApproval { why: ApprovalReason::ConfirmUse };
        }
        match decision {
            Decision::Allow { grant_id } => {
                self.passkey_serve(&p.backend, &p.summary, agent, grant_id, &passkey, caller).await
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
                    dry_run: false,
                    grant: None,
                    req: p.req,
                    renders: Vec::new(),
                    ssh: None,
                    helper: None,
                    outside_scope: p.outside_scope,
                    verify: None,
                    confirm,
                    item_hosts,
                    passkey: Some(Box::new(passkey)),
                };
                let id = self.submit_access(ctx, why, &agent.display_name);
                self.finish_access(agent_id, id).await
            }
        }
    }

    /// Signs the challenge under `grant_id` and records the use. The caller holds the
    /// operation lock.
    pub(crate) async fn passkey_serve(
        &self,
        backend: &Arc<dyn VaultBackend>,
        summary: &ItemSummary,
        mut agent: sesa_core::model::Agent,
        grant_id: GrantId,
        passkey: &PasskeyCtx,
        caller: &CallerContext,
    ) -> Response {
        let all = match backend.passkeys(summary.id).await {
            Ok(a) => a,
            Err(e) => return backend_err(&e),
        };
        let info = &passkey.info;
        let Some(p) = matching(all, &info.rp_id, &passkey.allow).into_iter().next() else {
            return Response::AccessDenied {
                reason: format!("item \"{}\" has no passkey for {}", summary.name, info.rp_id),
            };
        };
        let a = match webauthn::assert(&p, &passkey.challenge, &info.origin) {
            Ok(a) => a,
            Err(e) => return err(ErrorCode::Internal, e),
        };
        let Ok(Some(mut grant)) = self.store.grant(grant_id) else {
            return err(ErrorCode::NotFound, "grant vanished");
        };
        if !grant.mapping.selectors().any(|s| *s == FieldSelector::Passkey) {
            return Response::AccessDenied { reason: "the grant does not cover passkeys".into() };
        }
        let now = self.clock.now();
        sesa_core::policy::apply_access(&mut agent, &mut grant, now);
        if let Err(e) = self.store.put_agent(&agent).and_then(|()| self.store.put_grant(&grant)) {
            return crate::store_err(&e);
        }
        let mut ev = self.ev(AuditKind::AccessAllowed);
        ev.agent_id = Some(agent.id);
        ev.grant_id = Some(grant.id);
        ev.item = Some(summary.name.clone());
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!("passkey-get rp={} origin={}", info.rp_id, info.origin));
        self.audit.record(ev);
        if grant.status == GrantStatus::Consumed {
            let _ =
                self.events.send(Event::GrantChanged { grant_id: grant.id, status: grant.status });
        }
        Response::PasskeyAssertion(PasskeyAssertion {
            item_name: summary.name.clone(),
            credential_id: webauthn::b64(&a.credential_id),
            authenticator_data: webauthn::b64(&a.authenticator_data),
            client_data_json: webauthn::b64(&a.client_data_json),
            signature: webauthn::b64(&a.signature),
            user_handle: a.user_handle.map(|h| webauthn::b64(&h)),
        })
    }

    /// `passkey_create`: after a human approval, a new passkey is stored in a login item.
    pub(crate) async fn passkey_create(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: CreateArgs,
    ) -> Response {
        match self.passkey_create_inner(agent_id, caller, a).await {
            Ok(r) | Err(r) => r,
        }
    }

    /// `exclude_credentials` before the approval: only the search scope is answered at once, so
    /// that the agent learns nothing about credentials elsewhere. `true`: there is a match
    /// outside the scope, to be reported after a person approved the registration.
    async fn passkey_excluded(
        &self,
        agent_id: AgentId,
        rp_id: &str,
        exclude: &[Vec<u8>],
    ) -> Result<bool, Response> {
        if exclude.is_empty() {
            return Ok(false);
        }
        let found = self.passkey_candidates(agent_id, rp_id, exclude).await;
        if found.iter().any(|c| c.in_scope) {
            return Err(already_registered());
        }
        Ok(!found.is_empty())
    }

    /// The existing login item a new passkey goes into, and whether it may.
    async fn passkey_target(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        item: &str,
        rp_id: &str,
        user_handle: &[u8],
    ) -> Result<(AccountId, Arc<dyn VaultBackend>, ItemSummary), Response> {
        let input: ItemRefInput = match sesa_core::uri_match::parse_uri_ref(item) {
            Some(Err(e)) => return Err(bad(format!("invalid URI reference: {}", e.0))),
            Some(Ok(q)) => match self.resolve_uri(agent_id, caller, &q).await? {
                UriResolution::One(i) => {
                    i.to_string().parse().map_err(|e| internal(&format!("{e}")))?
                }
                UriResolution::Many(_) => {
                    return Err(bad("the URI matches several items; use the item_ref"));
                }
            },
            None => item.parse().map_err(|e| bad(format!("invalid item reference: {e}")))?,
        };
        let (account, backend, summary, _) = self.resolve_item(input).await?;
        self.passkey_writable(&backend, &summary, rp_id, user_handle).await?;
        Ok((account, backend, summary))
    }

    /// A login item the account may write, without a passkey of another account (the Bitwarden
    /// clients keep one passkey per item; a registration of the same user replaces it).
    async fn passkey_writable(
        &self,
        backend: &Arc<dyn VaultBackend>,
        summary: &ItemSummary,
        rp_id: &str,
        user_handle: &[u8],
    ) -> Result<(), Response> {
        if summary.kind != ItemKind::Login {
            return Err(bad(format!("item \"{}\" is not a login item", summary.name)));
        }
        if !summary.writable {
            return Err(bad(format!("item \"{}\" is read-only", summary.name)));
        }
        let held = backend.passkeys(summary.id).await.map_err(|e| backend_err(&e))?;
        let same = |p: &Passkey| {
            p.rp_id == rp_id
                && p.user_handle.as_ref().is_some_and(|h| {
                    webauthn::unb64(secrecy::ExposeSecret::expose_secret(h)).as_deref()
                        == Some(user_handle)
                })
        };
        if held.iter().any(|p| !same(p)) {
            return Err(bad(format!(
                "item \"{}\" already has a passkey (one per item); name another item",
                summary.name
            )));
        }
        Ok(())
    }

    /// [`Self::passkey_create`] with `?` for refusals.
    async fn passkey_create_inner(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: CreateArgs,
    ) -> Result<Response, Response> {
        let (challenge, reason) =
            self.passkey_checks(&a.rp_id, &a.origin, &a.challenge, &a.reason)?;
        let user_handle = webauthn::user_handle(&a.user_id).map_err(bad)?;
        let exclude = webauthn::credential_ids(&a.exclude_credentials).map_err(bad)?;
        let user_name = line(&a.user_name, 200);
        if user_name.is_empty() {
            return Err(bad("user_name is required"));
        }
        self.passkey_unlocked().await?;
        let excluded_elsewhere = self.passkey_excluded(agent_id, &a.rp_id, &exclude).await?;
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return Err(err(ErrorCode::Unauthorized, "agent no longer registered"));
        };
        let target = match &a.item {
            Some(i) => {
                Some(self.passkey_target(agent_id, caller, i, &a.rp_id, &user_handle).await?)
            }
            None => None,
        };
        let new_name = [a.name.as_deref(), a.rp_name.as_deref()]
            .into_iter()
            .flatten()
            .map(|n| line(n, 100))
            .find(|n| !n.is_empty())
            .unwrap_or_else(|| a.rp_id.clone());
        let info = PasskeyInfo {
            operation: PasskeyOperation::Create,
            rp_id: a.rp_id.clone(),
            origin: a.origin.clone(),
            user_name: Some(user_name.clone()),
            item_name: target.as_ref().map_or_else(|| new_name.clone(), |t| t.2.name.clone()),
            new_item: target.is_none(),
        };
        let command = format!("{PASSKEY_CREATE_VERB} {} {} {user_name}", a.rp_id, a.origin);
        let id = self.submit_passkey_create(
            agent_id,
            caller,
            &agent.display_name,
            command,
            reason.clone(),
            info,
        );
        match self.finish_access(agent_id, id).await {
            Response::Ok => {}
            other => return Err(other),
        }
        if excluded_elsewhere {
            return Err(already_registered());
        }
        let made = webauthn::register(&webauthn::NewCredential {
            rp_id: &a.rp_id,
            rp_name: a.rp_name.as_deref().map(|n| line(n, 200)).as_deref(),
            origin: &a.origin,
            challenge: &challenge,
            user_handle: &user_handle,
            user_name: &user_name,
            user_display_name: a.user_display_name.as_deref().map(|n| line(n, 200)).as_deref(),
            now: self.clock.now(),
        })
        .map_err(|e| err(ErrorCode::Internal, e))?;
        let item_name = if let Some((_, backend, summary)) = target {
            let _op = self.op_lock.lock().await;
            // Checked again: the item may have changed while the approval was pending.
            self.passkey_writable(&backend, &summary, &a.rp_id, &user_handle).await?;
            backend.set_passkey(summary.id, made.passkey).await.map_err(|e| backend_err(&e))?;
            summary.name
        } else {
            let new = NewItem {
                name: new_name,
                user_name,
                origin: a.origin.clone(),
                rp_id: a.rp_id.clone(),
                hints: a.placement,
                reason,
            };
            self.passkey_new_item(agent_id, caller, new, made.passkey).await?
        };
        let mut ev = self.ev(AuditKind::AccessAllowed);
        ev.agent_id = Some(agent_id);
        ev.item = Some(item_name.clone());
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!("passkey-create rp={} origin={}", a.rp_id, a.origin));
        self.audit.record(ev);
        Ok(Response::PasskeyRegistration(PasskeyRegistration {
            item_name,
            credential_id: webauthn::b64(&made.credential_id),
            attestation_object: webauthn::b64(&made.attestation_object),
            client_data_json: webauthn::b64(&made.client_data_json),
            public_key: webauthn::b64(&made.public_key),
            authenticator_data: webauthn::b64(&made.authenticator_data),
        }))
    }

    /// Creates the login item of a new passkey like `create_secret` does (inbox, placement by
    /// the approver) and stores the passkey in it.
    async fn passkey_new_item(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        new: NewItem,
        passkey: Passkey,
    ) -> Result<String, Response> {
        let spec = NewItemSpec {
            name: new.name,
            kind: NewItemKind::Login,
            username: None,
            uris: vec![UriSpec { uri: new.origin, match_type: None }],
            notes: None,
            fields: Vec::new(),
            hints: new.hints,
        };
        let created = self
            .create_secret(
                agent_id,
                caller,
                SecretTarget::New { item: spec, field: "username".into() },
                None,
                Some(SecretValue::new(&new.user_name)),
                false,
                None,
                line(&format!("passkey for {}: {}", new.rp_id, new.reason), 500),
                false,
                None,
            )
            .await;
        let Response::SecretCreated { secret_id, item_name, .. } = created else {
            return Err(created);
        };
        let _op = self.op_lock.lock().await;
        let entry = self.secrets.get(secret_id).ok_or_else(|| internal(&"new item not indexed"))?;
        let backend =
            self.accounts.get(&entry.account).ok_or_else(|| internal(&"account vanished"))?.backend;
        if let Err(e) = backend.set_passkey(entry.item_id, passkey).await {
            // No item without its passkey.
            let _ = backend.delete_item_permanent(entry.item_id).await;
            return Err(backend_err(&e));
        }
        Ok(item_name)
    }
}

/// The login item `passkey_create` makes.
struct NewItem {
    /// Name of the new item.
    name: String,
    /// User name.
    user_name: String,
    /// Origin of the page.
    origin: String,
    /// Relying party id.
    rp_id: String,
    /// Placement suggestions.
    hints: PlacementHints,
    /// Shown to the approver.
    reason: String,
}
