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
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId, GrantId, RequestId};
use sesa_core::item_ref::ItemRef;
use sesa_core::mapping::{Mapping, env_slug};
use sesa_core::model::{
    AccessRequest, Agent, AgentAuthKind, AuditKind, Bindings, Grant, GrantStatus, ResolvedItem,
};
use sesa_core::policy::ApprovalReason;
use sesa_core::token::AgentToken;
use sesa_ipc::proto::{
    ApprovalOutcome, ErrorCode, Event, PendingApproval, PendingKind, Response, SecretValue,
};
use tokio::sync::watch;
use uuid::Uuid;

use crate::mirror::{Cause, MirrorJob};
use crate::{Inner, bad, err};

/// Note an approver must attach when approving a grant for a `reprompt` item (the master
/// password re-prompt itself is the approver's UI responsibility; the daemon only checks the
/// confirmation marker).
pub const REPROMPT_NOTE: &str = "reprompt-confirmed";

#[derive(Debug, Clone)]
pub enum Outcome {
    Approved {
        grant_id: Option<GrantId>,
        agent_id: Option<AgentId>,
    },
    Denied,
    TimedOut,
}

/// Longest accepted command pattern in bytes.
pub(crate) const MAX_COMMAND_PATTERN: usize = 512;

/// Approver-chosen restrictions of a new grant.
#[derive(Debug, Clone, Default)]
pub struct ApproverGrantOpts {
    pub output_mode: sesa_core::model::OutputMode,
    pub command_pattern: Option<String>,
}

/// What the broker remembers about an access request.
#[derive(Debug, Clone)]
pub struct AccessCtx {
    pub req: AccessRequest,
    pub account: AccountId,
    pub item_id: Uuid,
    pub resolved: ItemRef,
    pub display: String,
    pub reprompt: bool,
    /// Dry run: serve no values and count no use.
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub enum EntryKind {
    Access {
        ctx: Box<AccessCtx>,
        why: ApprovalReason,
    },
    Pairing {
        display_name: String,
        /// Base64 Ed25519 public key (validated); `None` = bearer token pairing.
        public_key: Option<String>,
        project: Option<std::path::PathBuf>,
        agent_type: Option<String>,
    },
}

struct Entry {
    pending: PendingApproval,
    kind: EntryKind,
    tx: watch::Sender<Option<Outcome>>,
    token: Option<SecretString>,
    claimed: bool,
    resolved_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
pub struct Broker {
    entries: Mutex<HashMap<RequestId, Entry>>,
}

impl Broker {
    fn m(&self) -> std::sync::MutexGuard<'_, HashMap<RequestId, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert(&self, pending: PendingApproval, kind: EntryKind) {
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
            },
        );
    }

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

    pub fn pending_pairings(&self) -> usize {
        self.m()
            .values()
            .filter(|e| e.resolved_at.is_none() && matches!(e.kind, EntryKind::Pairing { .. }))
            .count()
    }

    fn open_kind(&self, id: RequestId) -> Option<(EntryKind, PendingApproval)> {
        self.m()
            .get(&id)
            .filter(|e| e.resolved_at.is_none())
            .map(|e| (e.kind.clone(), e.pending.clone()))
    }

    /// Resolves an open request; false if unknown or already resolved.
    fn resolve(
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
    fn subscribe(
        &self,
        id: RequestId,
        owner: Option<AgentId>,
    ) -> Option<watch::Receiver<Option<Outcome>>> {
        let m = self.m();
        let e = m.get(&id)?;
        match (&e.kind, owner) {
            (EntryKind::Access { ctx, .. }, Some(a)) if ctx.req.agent_id != a => None,
            (EntryKind::Access { .. }, None) | (EntryKind::Pairing { .. }, Some(_)) => None,
            _ => Some(e.tx.subscribe()),
        }
    }

    /// First caller wins; an approved decision is delivered once.
    fn claim(&self, id: RequestId) -> Option<EntryKind> {
        let mut m = self.m();
        let e = m.get_mut(&id)?;
        if e.claimed {
            return None;
        }
        e.claimed = true;
        Some(e.kind.clone())
    }

    fn take_token(&self, id: RequestId) -> Option<SecretString> {
        self.m().get_mut(&id).and_then(|e| e.token.take())
    }

    pub fn prune(&self, now: DateTime<Utc>, keep: chrono::Duration) {
        self.m()
            .retain(|_, e| e.resolved_at.is_none_or(|t| now - t < keep));
    }
}

async fn wait_outcome(mut rx: watch::Receiver<Option<Outcome>>) -> Outcome {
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

fn reason_text(why: ApprovalReason) -> &'static str {
    match why {
        ApprovalReason::LeaseExpired => "lease expired",
        ApprovalReason::GrantExpired => "grant expired",
        ApprovalReason::FieldsNotCovered => "fields not covered by existing grant",
        ApprovalReason::BindingMismatch => "binding mismatch",
        ApprovalReason::CommandNotCovered => "command not covered by existing grant",
        ApprovalReason::NoGrant => "no grant",
    }
}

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
    fn schedule_timeout(self: &Arc<Self>, id: RequestId) {
        let secs = self.cfg().policy.approval_timeout_secs;
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            me.expire_request(id);
        });
    }

    fn expire_request(&self, id: RequestId) {
        let Some((kind, _)) = self.broker.open_kind(id) else {
            return;
        };
        if self
            .broker
            .resolve(id, Outcome::TimedOut, None, self.clock.now())
        {
            let mut ev = self.ev(AuditKind::ApprovalTimedOut);
            if let EntryKind::Access { ctx, .. } = &kind {
                ev.agent_id = Some(ctx.req.agent_id);
                ev.item = Some(ctx.display.clone());
            }
            self.audit.record(ev);
            let _ = self.events.send(Event::ApprovalResolved {
                request_id: id,
                outcome: ApprovalOutcome::TimedOut,
            });
        }
    }

    /// Registers an access approval request and notifies approvers.
    pub fn submit_access(
        self: &Arc<Self>,
        ctx: AccessCtx,
        why: ApprovalReason,
        agent_name: &str,
    ) -> RequestId {
        let now = self.clock.now();
        let id = ctx.req.id;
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
            },
        };
        let mut ev = self.ev(AuditKind::ApprovalRequested);
        ev.agent_id = Some(ctx.req.agent_id);
        ev.item = Some(ctx.display.clone());
        ev.caller = Some(ctx.req.caller.summary());
        ev.detail = Some(reason_text(why).to_owned());
        self.audit.record(ev);
        self.broker.insert(
            pending.clone(),
            EntryKind::Access {
                ctx: Box::new(ctx),
                why,
            },
        );
        let _ = self.events.send(Event::NewApprovalRequest {
            pending: Box::new(pending),
        });
        self.schedule_timeout(id);
        id
    }

    /// Registers a pairing request (rate limits are checked by the caller).
    pub fn submit_pairing(
        self: &Arc<Self>,
        display_name: String,
        public_key: Option<String>,
        project: Option<std::path::PathBuf>,
        agent_type: Option<String>,
        caller: sesa_core::model::CallerContext,
    ) -> (RequestId, String) {
        let now = self.clock.now();
        let id = RequestId::new();
        let code = pairing_code();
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
            },
        };
        self.broker.insert(
            pending.clone(),
            EntryKind::Pairing {
                display_name,
                public_key,
                project,
                agent_type,
            },
        );
        let _ = self.events.send(Event::NewApprovalRequest {
            pending: Box::new(pending),
        });
        self.schedule_timeout(id);
        (id, code)
    }

    /// Waits for the decision of an access request and serves the values when approved.
    pub async fn finish_access(self: &Arc<Self>, agent_id: AgentId, id: RequestId) -> Response {
        let Some(rx) = self.broker.subscribe(id, Some(agent_id)) else {
            return err(ErrorCode::NotFound, "unknown request");
        };
        match wait_outcome(rx).await {
            Outcome::Denied => Response::AccessDenied {
                reason: "denied by approver".into(),
            },
            Outcome::TimedOut => Response::AccessDenied {
                reason: "approval timed out".into(),
            },
            Outcome::Approved { grant_id, .. } => match self.broker.claim(id) {
                Some(EntryKind::Access { ctx, .. }) => self.serve_approved(&ctx, grant_id).await,
                _ => Response::AccessDenied {
                    reason: "decision was already delivered".into(),
                },
            },
        }
    }

    pub async fn pair_wait(self: &Arc<Self>, id: RequestId) -> Response {
        let Some(rx) = self.broker.subscribe(id, None) else {
            return err(ErrorCode::NotFound, "unknown pairing request");
        };
        match wait_outcome(rx).await {
            Outcome::Approved {
                agent_id: Some(agent_id),
                ..
            } => match self.broker.take_token(id) {
                // An empty token marks a pairing with a public key: no bearer secret exists.
                Some(t) => Response::Paired {
                    agent_id,
                    token: (!t.expose_secret().is_empty())
                        .then(|| SecretValue::new(t.expose_secret())),
                },
                None => Response::AccessDenied {
                    reason: "pairing result was already delivered".into(),
                },
            },
            Outcome::TimedOut => Response::AccessDenied {
                reason: "pairing timed out".into(),
            },
            _ => Response::AccessDenied {
                reason: "pairing denied".into(),
            },
        }
    }

    /// Approver decision on a pending request.
    #[allow(clippy::too_many_arguments)]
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
        let Some((kind, _)) = self.broker.open_kind(id) else {
            return err(ErrorCode::NotFound, "no such pending request");
        };
        let now = self.clock.now();
        if !approve {
            self.broker.resolve(id, Outcome::Denied, None, now);
            let mut ev = self.ev(AuditKind::ApprovalDenied);
            if let EntryKind::Access { ctx, .. } = &kind {
                ev.agent_id = Some(ctx.req.agent_id);
                ev.item = Some(ctx.display.clone());
            }
            self.audit.record(ev);
            let _ = self.events.send(Event::ApprovalResolved {
                request_id: id,
                outcome: ApprovalOutcome::Denied,
            });
            return Response::Ok;
        }
        let _op = self.op_lock.lock().await;
        let cfg = self.cfg();
        if let Some(r) = renew_secs
            && let Err(e) = cfg.policy.check_renew(r)
        {
            return bad(e.to_string());
        }
        let result = match &kind {
            EntryKind::Pairing {
                display_name,
                public_key,
                project,
                agent_type,
            } => {
                let secs = renew_secs.unwrap_or(cfg.policy.default_renew_secs);
                // Key pairing: the bearer hash belongs to a token that is generated and dropped,
                // so no bearer secret for this agent exists anywhere.
                let token = AgentToken::generate();
                let token_hash = public_key.is_none().then(|| token.hash());
                let agent = Agent {
                    id: AgentId::new(),
                    display_name: display_name.clone(),
                    renew_interval_secs: secs,
                    token_hash,
                    lease_expires_at: now
                        + chrono::Duration::seconds(i64::try_from(secs).unwrap_or(i64::MAX / 1000)),
                    created_at: now,
                    bindings: {
                        let mut b = bindings.unwrap_or_default();
                        // Agent-level project binding: the agent works only below its project.
                        if b.cwd_prefix.is_none() {
                            b.cwd_prefix = project.clone();
                        }
                        b
                    },
                    project: project.clone(),
                    agent_type: agent_type.clone(),
                    auth: match public_key {
                        Some(k) => AgentAuthKind::Ed25519 {
                            public_key: k.clone(),
                        },
                        None => AgentAuthKind::BearerToken,
                    },
                };
                if let Err(e) = self.store.put_agent(&agent) {
                    return crate::internal(&e);
                }
                let mut ev = self.ev(AuditKind::AgentPaired);
                ev.agent_id = Some(agent.id);
                ev.detail = Some(format!(
                    "name={} auth={}{}",
                    agent.display_name,
                    agent.auth.label(),
                    agent
                        .project
                        .as_ref()
                        .map(|p| format!(" project={}", p.display()))
                        .unwrap_or_default()
                ));
                self.audit.record(ev);
                let bearer = if public_key.is_some() {
                    String::new()
                } else {
                    token.expose().to_owned()
                };
                (
                    Outcome::Approved {
                        grant_id: None,
                        agent_id: Some(agent.id),
                    },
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
        };
        self.broker.resolve(id, result.0, result.1, now);
        let _ = self.events.send(Event::ApprovalResolved {
            request_id: id,
            outcome: ApprovalOutcome::Approved,
        });
        Response::Ok
    }

    #[allow(clippy::too_many_arguments)]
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
        let command_pattern = opts
            .command_pattern
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        if let Some(p) = &command_pattern
            && (p.len() > MAX_COMMAND_PATTERN || p.contains(['\n', '\r']))
        {
            return Err(bad(
                "invalid command pattern (single line, at most 512 bytes)",
            ));
        }
        let Some(mut agent) = self.store.agent(ctx.req.agent_id).ok().flatten() else {
            return Err(err(
                ErrorCode::NotFound,
                "the requesting agent no longer exists",
            ));
        };
        let renewing = why == ApprovalReason::LeaseExpired;
        if !renewing {
            if ctx.reprompt && note.as_deref() != Some(REPROMPT_NOTE) {
                return Err(bad(format!(
                    "item requires a master password re-prompt; approve with note \"{REPROMPT_NOTE}\""
                )));
            }
            cfg.policy
                .check_duration(duration)
                .map_err(|e| bad(e.to_string()))?;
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
        self.store
            .put_agent(&agent)
            .map_err(|e| crate::internal(&e))?;
        if was_expired {
            let mut ev = self.ev(AuditKind::LeaseRenewed);
            ev.agent_id = Some(agent.id);
            self.audit.record(ev);
        }
        let mut grant_id = None;
        if !renewing {
            let grants = self
                .store
                .grants_for_agent(agent.id)
                .map_err(|e| crate::internal(&e))?;
            let existing = grants.into_iter().find(|g| {
                g.status == GrantStatus::Active
                    && g.item.item_ref.account == ctx.resolved.account
                    && g.item.item_ref.item == ctx.resolved.item
            });
            let (once, expires_at) = match duration {
                GrantDuration::Once => (true, None),
                GrantDuration::For(s) => (
                    false,
                    Some(
                        now + chrono::Duration::seconds(
                            i64::try_from(s).unwrap_or(i64::MAX / 1000),
                        ),
                    ),
                ),
                GrantDuration::Unlimited => (false, None),
            };
            let (grant, cause) = match existing {
                Some(mut g) => {
                    g.mapping = merge_mappings(&g.mapping, &new_mapping);
                    g.reason = ctx.req.reason.clone();
                    g.once = once;
                    g.expires_at = expires_at;
                    if let Some(b) = bindings {
                        g.bindings = b;
                    }
                    // The approver's explicit choice replaces the previous one.
                    g.output_mode = opts.output_mode;
                    g.command_pattern = command_pattern.clone();
                    (g, Cause::Changed)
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
                        bindings: bindings.unwrap_or_default(),
                        status: GrantStatus::Active,
                        output_mode: opts.output_mode,
                        command_pattern: command_pattern.clone(),
                    },
                    Cause::Created,
                ),
            };
            self.store
                .put_grant(&grant)
                .map_err(|e| crate::internal(&e))?;
            let mut ev = self.ev(AuditKind::ApprovalGranted);
            ev.agent_id = Some(agent.id);
            ev.grant_id = Some(grant.id);
            ev.item = Some(ctx.display.clone());
            ev.detail = Some(format!("fields={}", grant.mapping));
            self.audit.record(ev);
            let _ = self.events.send(Event::GrantChanged {
                grant_id: grant.id,
                status: grant.status,
            });
            self.mirror(MirrorJob::grant(grant.id, cause));
            grant_id = Some(grant.id);
        } else {
            let mut ev = self.ev(AuditKind::ApprovalGranted);
            ev.agent_id = Some(agent.id);
            ev.item = Some(ctx.display.clone());
            ev.detail = Some("lease renewed".to_owned());
            self.audit.record(ev);
        }
        Ok(Outcome::Approved {
            grant_id,
            agent_id: None,
        })
    }
}

fn pairing_code() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rng();
    (0..6)
        .map(|_| char::from(ALPHABET[rng.random_range(0..ALPHABET.len())]))
        .collect()
}
