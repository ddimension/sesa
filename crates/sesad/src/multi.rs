//! Multi-part access requests (`sesa run --grant G1 --grant G2`, repeated `--item/--map`):
//! every part is evaluated on its own; parts that need approval share ONE combined pending
//! approval; the values of all parts come back in one response.

use std::sync::Arc;

use sesa_backend::{BackendStatus, ItemSummary, VaultBackend};
use sesa_core::ids::{AgentId, GrantId, RequestId};
use sesa_core::mapping::TargetSpec;
use sesa_core::model::{AccessRequest, CallerContext, Grant, OutputMode};
use sesa_core::policy::{ApprovalReason, Decision, GrantRejection, HandleDecision};
use sesa_ipc::proto::{ErrorCode, GrantedPart, Response};

use crate::access::{AccessArgs, backend_err, clean_renders, deny_text, rejected};
use crate::broker::{AccessCtx, MultiCtx, MultiPart, PickCtx};
use crate::{Inner, bad, err};

/// Most parts one request may carry.
pub const MAX_PARTS: usize = 8;

/// A part after resolution (phase 1, no lock held).
enum Resolved {
    Item(Box<crate::access::Prepared>),
    Handle {
        grant: Box<Grant>,
        backend: Arc<dyn VaultBackend>,
        unlocked: bool,
        summary: ItemSummary,
    },
}

/// A part after policy evaluation (phase 2, under the operation lock).
struct Planned {
    ctx: AccessCtx,
    backend: Arc<dyn VaultBackend>,
    summary: ItemSummary,
    state: State,
}

enum State {
    Covered(GrantId),
    Needs(ApprovalReason),
}

impl Inner {
    /// Evaluates every part of a multi-part request and serves it, or submits one combined
    /// approval for the parts that need one.
    pub(crate) async fn access_multi(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: AccessArgs,
    ) -> Response {
        if a.parts.len() > MAX_PARTS {
            return bad(format!("at most {MAX_PARTS} parts per request"));
        }
        let renders = clean_renders(a.renders.clone());
        let (wait, dry_run) = (a.wait, a.dry_run);
        let combined_id = RequestId::new();

        // Phase 1: resolve items / handles, collect item-less targets.
        let mut resolved: Vec<Resolved> = Vec::new();
        let mut pick_targets: Vec<TargetSpec> = Vec::new();
        let mut pick_hints: Vec<String> = Vec::new();
        for part in &a.parts {
            match (&part.grant, &part.item) {
                (Some(_), Some(_)) => {
                    return bad("a part names either a grant or an item, not both");
                }
                (Some(gid), None) => {
                    let Some(grant) = self
                        .store
                        .grant(*gid)
                        .ok()
                        .flatten()
                        .filter(|g| g.agent_id == agent_id && g.kind.is_secret())
                    else {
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
                    let Some(entry) = self.accounts.get(&grant.item.item_ref.account) else {
                        return Response::AccessDenied {
                            reason: format!(
                                "account `{}` is not configured",
                                grant.item.item_ref.account
                            ),
                        };
                    };
                    let unlocked = entry.backend.status().await == BackendStatus::Unlocked;
                    let summary = match entry.backend.resolve(&grant.item.item_ref).await {
                        Ok(s) => s,
                        Err(e) => return backend_err(&e),
                    };
                    resolved.push(Resolved::Handle {
                        grant: Box::new(grant),
                        backend: entry.backend,
                        unlocked,
                        summary,
                    });
                }
                (None, Some(item)) => {
                    let pa = AccessArgs {
                        helper: None,
                        item: Some(item.clone()),
                        mapping: part.mapping.clone(),
                        reason: a.reason.clone(),
                        mode: a.mode,
                        wait,
                        command: a.command.clone(),
                        dry_run,
                        grant: None,
                        hint: None,
                        parts: Vec::new(),
                        renders: Vec::new(),
                    };
                    match self.prepare(agent_id, caller, pa, item).await {
                        Ok(mut p) => {
                            p.req.id = combined_id;
                            resolved.push(Resolved::Item(Box::new(p)));
                        }
                        Err(r) => {
                            if let Response::AccessDenied { reason } = &r {
                                self.audit_denied(agent_id, caller, None, reason);
                            }
                            return r;
                        }
                    }
                }
                (None, None) => {
                    match self
                        .itemless_checks(
                            agent_id,
                            caller,
                            &part.mapping,
                            part.hint.clone(),
                            a.mode,
                            &a.reason,
                        )
                        .await
                    {
                        Ok((t, h)) => {
                            pick_targets.extend(t);
                            pick_hints.extend(h);
                        }
                        Err(r) => return r,
                    }
                }
            }
        }

        // Phase 2: policy evaluation under the lock.
        let op = self.op_lock.lock().await;
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        let grants = match self.store.grants_for_agent(agent_id) {
            Ok(g) => g,
            Err(e) => return crate::internal(&e),
        };
        let now = self.clock.now();
        let cfg = self.cfg();
        let mut planned: Vec<Planned> = Vec::new();
        for r in resolved {
            match r {
                Resolved::Item(p) => {
                    let mut decision =
                        cfg.policy
                            .evaluate(now, p.unlocked, &agent, &grants, &p.req, &p.resolved);
                    if let Decision::NeedApproval {
                        why: ApprovalReason::LeaseExpired,
                    } = decision
                    {
                        let mut probe = agent.clone();
                        sesa_core::policy::renew(&mut probe, now);
                        if let d @ Decision::NeedApproval { .. } = cfg.policy.evaluate(
                            now,
                            p.unlocked,
                            &probe,
                            &grants,
                            &p.req,
                            &p.resolved,
                        ) {
                            decision = d;
                        }
                    }
                    // A covered part may still need a fresh confirmation of this use (I1).
                    let mut confirm = None;
                    if !dry_run
                        && let Decision::Allow { grant_id } = decision
                        && let Some(ci) = self
                            .confirm_needed(&p.backend, p.summary.id, grant_id)
                            .await
                    {
                        confirm = Some(ci);
                        decision = Decision::NeedApproval {
                            why: ApprovalReason::ConfirmUse,
                        };
                    }
                    if !dry_run
                        && matches!(decision, Decision::Allow { .. })
                        && self
                            .ssh
                            .first_contact_pending(agent_id, p.req.command.as_deref())
                    {
                        decision = Decision::NeedApproval {
                            why: ApprovalReason::CommandNotCovered,
                        };
                    }
                    let state = match decision {
                        Decision::Allow { grant_id } => State::Covered(grant_id),
                        Decision::NeedApproval { why } => State::Needs(why),
                        Decision::Deny { why } => {
                            drop(op);
                            self.audit_denied(
                                agent_id,
                                caller,
                                Some(&p.summary.name),
                                deny_text(why),
                            );
                            return Response::AccessDenied {
                                reason: deny_text(why).to_owned(),
                            };
                        }
                    };
                    let p = *p;
                    let item_hosts = self
                        .item_hosts(&p.account, p.summary.id, p.req.command.as_deref())
                        .await;
                    planned.push(Planned {
                        ctx: AccessCtx {
                            account: p.account,
                            item_id: p.summary.id,
                            resolved: p.resolved,
                            display: p.summary.name.clone(),
                            reprompt: p.summary.reprompt,
                            dry_run,
                            grant: None,
                            req: p.req,
                            renders: renders.clone(),
                            ssh: None,
                            helper: None,
                            outside_scope: p.outside_scope,
                            verify: None,
                            confirm,
                            item_hosts,
                        },
                        backend: p.backend,
                        summary: p.summary,
                        state,
                    });
                }
                Resolved::Handle {
                    grant,
                    backend,
                    unlocked,
                    summary,
                } => {
                    // Reload under the lock: it may have been revoked or used up meanwhile.
                    let Some(grant) = self
                        .store
                        .grant(grant.id)
                        .ok()
                        .flatten()
                        .filter(|g| g.agent_id == agent_id && g.kind.is_secret())
                    else {
                        return rejected(GrantRejection::UnknownGrant);
                    };
                    let req = AccessRequest {
                        id: combined_id,
                        agent_id,
                        item: grant.item.item_ref.clone().into(),
                        mapping: grant.mapping.clone(),
                        reason: if a.reason.trim().is_empty() {
                            grant.reason.clone()
                        } else {
                            a.reason.clone()
                        },
                        mode: a.mode,
                        caller: caller.clone(),
                        created_at: now,
                        command: a.command.clone(),
                    };
                    let mut d = sesa_core::policy::evaluate_handle(
                        &cfg.policy,
                        now,
                        unlocked,
                        &agent,
                        Some(&grant),
                        &req,
                    );
                    if d == (HandleDecision::NeedApproval {
                        why: ApprovalReason::LeaseExpired,
                    }) {
                        let mut probe = agent.clone();
                        sesa_core::policy::renew(&mut probe, now);
                        let d2 = sesa_core::policy::evaluate_handle(
                            &cfg.policy,
                            now,
                            unlocked,
                            &probe,
                            Some(&grant),
                            &req,
                        );
                        if d2 != HandleDecision::Allow {
                            d = d2;
                        }
                    }
                    let mut confirm = None;
                    if !dry_run
                        && d == HandleDecision::Allow
                        && let Some(ci) = self.confirm_needed(&backend, summary.id, grant.id).await
                    {
                        confirm = Some(ci);
                        d = HandleDecision::NeedApproval {
                            why: ApprovalReason::ConfirmUse,
                        };
                    }
                    if !dry_run
                        && d == HandleDecision::Allow
                        && self
                            .ssh
                            .first_contact_pending(agent_id, req.command.as_deref())
                    {
                        d = HandleDecision::NeedApproval {
                            why: ApprovalReason::CommandNotCovered,
                        };
                    }
                    let state = match d {
                        HandleDecision::Allow => State::Covered(grant.id),
                        HandleDecision::NeedApproval { why } => State::Needs(why),
                        HandleDecision::Reject(code) => {
                            drop(op);
                            self.audit_denied(
                                agent_id,
                                caller,
                                Some(&grant.item.display_name),
                                code.as_str(),
                            );
                            return rejected(code);
                        }
                        HandleDecision::Deny { why } => {
                            drop(op);
                            self.audit_denied(
                                agent_id,
                                caller,
                                Some(&grant.item.display_name),
                                deny_text(why),
                            );
                            return Response::AccessDenied {
                                reason: deny_text(why).to_owned(),
                            };
                        }
                    };
                    let item_hosts = self
                        .item_hosts(
                            &grant.item.item_ref.account,
                            summary.id,
                            req.command.as_deref(),
                        )
                        .await;
                    planned.push(Planned {
                        ctx: AccessCtx {
                            account: grant.item.item_ref.account.clone(),
                            item_id: summary.id,
                            resolved: grant.item.item_ref.clone(),
                            display: summary.name.clone(),
                            reprompt: summary.reprompt,
                            dry_run,
                            grant: Some(grant.id),
                            req,
                            renders: renders.clone(),
                            ssh: None,
                            helper: None,
                            outside_scope: false,
                            verify: None,
                            confirm,
                            item_hosts,
                        },
                        backend,
                        summary,
                        state,
                    });
                }
            }
        }

        // Environment target names must be unique across all parts.
        let mut names: Vec<String> = Vec::new();
        for p in &planned {
            for e in p.ctx.req.mapping.entries() {
                if e.selector != sesa_core::selector::FieldSelector::All {
                    names.push(e.target.as_str().to_owned());
                }
            }
        }
        names.extend(pick_targets.iter().map(|t| t.target.as_str().to_owned()));
        let mut seen = std::collections::HashSet::new();
        if let Some(d) = names.iter().find(|n| !seen.insert(n.as_str())) {
            drop(op);
            return bad(format!(
                "environment target {d} appears more than once in the request"
            ));
        }

        let needs_approval =
            !pick_targets.is_empty() || planned.iter().any(|p| matches!(p.state, State::Needs(_)));
        if !needs_approval {
            // Everything is covered: serve all parts under the lock.
            let mut resps = Vec::new();
            for p in &planned {
                let State::Covered(gid) = p.state else {
                    unreachable!()
                };
                let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
                    return err(ErrorCode::Unauthorized, "agent no longer registered");
                };
                let r = if dry_run {
                    self.dry_granted(&agent, gid)
                } else {
                    self.serve(
                        &p.backend,
                        &p.summary,
                        agent,
                        gid,
                        &p.ctx.req.mapping,
                        caller,
                        crate::access::Via::of(p.ctx.req.mode, None),
                    )
                    .await
                };
                if !matches!(r, Response::AccessGranted { .. }) {
                    return r;
                }
                resps.push(r);
            }
            drop(op);
            return combine(resps);
        }
        drop(op);

        let pick = (!pick_targets.is_empty()).then(|| PickCtx {
            id: combined_id,
            agent_id,
            targets: pick_targets,
            hint: (!pick_hints.is_empty()).then(|| pick_hints.join("; ")),
            uri: None,
            candidates: Vec::new(),
            reason: a.reason.clone(),
            mode: a.mode,
            caller: caller.clone(),
            command: a.command.clone(),
            dry_run,
            created_at: now,
            renders: renders.clone(),
            helper: None,
            not_found: None,
            stale_id: false,
            login: None,
            context: None,
        });
        let ctx = MultiCtx {
            id: combined_id,
            agent_id,
            caller: caller.clone(),
            reason: a.reason,
            mode: a.mode,
            command: a.command,
            dry_run,
            created_at: now,
            renders,
            parts: planned
                .into_iter()
                .map(|p| match p.state {
                    State::Covered(g) => MultiPart {
                        ctx: p.ctx,
                        covered: Some(g),
                        why: ApprovalReason::NoGrant,
                    },
                    State::Needs(why) => MultiPart {
                        ctx: p.ctx,
                        covered: None,
                        why,
                    },
                })
                .collect(),
            pick,
        };
        let id = self.submit_multi(ctx, &agent.display_name);
        if wait {
            self.finish_access(agent_id, id).await
        } else {
            Response::AccessPending { request_id: id }
        }
    }

    /// Serves an approved multi-part request: every part with its grant.
    pub(crate) async fn serve_multi(
        self: &Arc<Self>,
        parts: Vec<(AccessCtx, Option<GrantId>)>,
    ) -> Response {
        let mut resps = Vec::new();
        for (ctx, gid) in &parts {
            let r = self.serve_approved(ctx, *gid).await;
            if !matches!(r, Response::AccessGranted { .. }) {
                return r;
            }
            resps.push(r);
        }
        combine(resps)
    }
}

fn rank(m: OutputMode) -> u8 {
    match m {
        OutputMode::Masked => 0,
        OutputMode::ExitCodeOnly => 1,
        OutputMode::None => 2,
    }
}

/// Merges the per-part `AccessGranted` responses: all values in part order, one entry per
/// part, the most restrictive output mode. Duplicate target names (e.g. from wildcards) deny.
fn combine(resps: Vec<Response>) -> Response {
    let mut values = Vec::new();
    let mut parts = Vec::new();
    let mut mode = OutputMode::Masked;
    let mut lease = None;
    let mut names: Vec<String> = Vec::new();
    let mut binary: Vec<String> = Vec::new();
    for r in resps {
        let Response::AccessGranted {
            grant_id,
            values: v,
            lease_expires_at,
            output_mode,
            item_name,
            binary: b,
            secret_id,
            ..
        } = r
        else {
            return r;
        };
        if rank(output_mode) > rank(mode) {
            mode = output_mode;
        }
        lease = Some(
            lease.map_or(lease_expires_at, |l: chrono::DateTime<chrono::Utc>| {
                l.max(lease_expires_at)
            }),
        );
        if let Some(n) = &item_name {
            names.push(n.clone());
        }
        parts.push(GrantedPart {
            grant_id,
            item_name,
            targets: v.iter().map(|(t, _)| t.clone()).collect(),
            secret_id,
        });
        values.extend(v);
        binary.extend(b);
    }
    let mut seen = std::collections::HashSet::new();
    if let Some((t, _)) = values.iter().find(|(t, _)| !seen.insert(t.as_str())) {
        return Response::AccessDenied {
            reason: format!("environment target {t} appears more than once in the request"),
        };
    }
    let Some(first) = parts.first() else {
        return err(ErrorCode::Internal, "empty multi-part result");
    };
    Response::AccessGranted {
        grant_id: first.grant_id,
        values,
        lease_expires_at: lease.unwrap_or_else(chrono::Utc::now),
        output_mode: mode,
        item_name: Some(names.join(", ")),
        secret_id: parts.first().and_then(|p| p.secret_id.clone()),
        parts,
        binary,
    }
}
