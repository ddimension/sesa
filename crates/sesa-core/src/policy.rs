//! Policy and the access decision function.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::duration::{DurationError, GrantDuration, check_renew};
use crate::item_ref::{ItemKey, ItemRef};
use crate::model::{AccessMode, AccessRequest, Agent, Grant, GrantStatus};
use crate::{DEFAULT_RENEW_SECS, MAX_RENEW_SECS};

/// Central policy settings (`[policy]` in the config).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Longest allowed finite grant; `None` = no limit.
    pub max_grant_secs: Option<u64>,
    pub allow_unlimited: bool,
    pub require_reason: bool,
    pub default_renew_secs: u64,
    pub max_renew_secs: u64,
    /// Pending approvals are denied after this many seconds.
    pub approval_timeout_secs: u64,
    /// Whether `AccessMode::Reveal` may be used at all.
    pub allow_reveal: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_grant_secs: None,
            allow_unlimited: true,
            require_reason: true,
            default_renew_secs: DEFAULT_RENEW_SECS,
            max_renew_secs: MAX_RENEW_SECS,
            approval_timeout_secs: 120,
            allow_reveal: false,
        }
    }
}

/// A rejected approval choice.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("unlimited grants are not allowed by policy")]
    UnlimitedNotAllowed,
    #[error("grant duration exceeds the policy maximum of {0}s")]
    TooLong(u64),
    #[error("renewal interval exceeds the policy maximum of {0}s")]
    RenewTooLong(u64),
    #[error(transparent)]
    Duration(#[from] DurationError),
}

impl Policy {
    /// Checks a duration chosen by the approver.
    pub fn check_duration(&self, d: GrantDuration) -> Result<(), PolicyError> {
        match d {
            GrantDuration::Once => Ok(()),
            GrantDuration::Unlimited if !self.allow_unlimited => {
                Err(PolicyError::UnlimitedNotAllowed)
            }
            GrantDuration::Unlimited => Ok(()),
            GrantDuration::For(s) => match self.max_grant_secs {
                Some(m) if s > m => Err(PolicyError::TooLong(m)),
                _ => Ok(()),
            },
        }
    }

    /// Checks a renewal interval against the global and the policy bounds.
    pub fn check_renew(&self, secs: u64) -> Result<(), PolicyError> {
        check_renew(secs)?;
        if secs > self.max_renew_secs {
            return Err(PolicyError::RenewTooLong(self.max_renew_secs));
        }
        Ok(())
    }

    /// Validates internal consistency of the policy itself.
    pub fn validate(&self) -> Result<(), PolicyError> {
        check_renew(self.default_renew_secs)?;
        check_renew(self.max_renew_secs)?;
        if self.default_renew_secs > self.max_renew_secs {
            return Err(PolicyError::RenewTooLong(self.max_renew_secs));
        }
        Ok(())
    }
}

impl Policy {
    /// Method form of [`evaluate`].
    pub fn evaluate(
        &self,
        now: DateTime<Utc>,
        unlocked: bool,
        agent: &Agent,
        grants: &[Grant],
        req: &AccessRequest,
        resolved_item: &ItemRef,
    ) -> Decision {
        evaluate(self, now, unlocked, agent, grants, req, resolved_item)
    }
}

/// Why a request is denied outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    Locked,
    RevealDisabled,
    ReasonRequired,
    ForbiddenField,
}

/// Why an approval prompt is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalReason {
    LeaseExpired,
    GrantExpired,
    FieldsNotCovered,
    BindingMismatch,
    /// Grant is command-bound (or output-restricted) and the request does not fit.
    CommandNotCovered,
    NoGrant,
}

/// Result of [`evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow { grant_id: crate::ids::GrantId },
    NeedApproval { why: ApprovalReason },
    Deny { why: DenyReason },
}

fn same_item(a: &ItemRef, b: &ItemRef) -> bool {
    a.instance == b.instance
        && a.account == b.account
        && matches!((&a.item, &b.item), (ItemKey::Id(x), ItemKey::Id(y)) if x == y)
}

/// Decides what to do with `req`. Pure; does not mutate state (see [`apply_access`]).
///
/// Order: locked, reveal disabled, reason missing, forbidden field, lease expired, then grants.
/// Among the agent's grants for the item, live ones (Active, not past `expires_at`) are
/// considered first; revoked and consumed grants are ignored.
pub fn evaluate(
    policy: &Policy,
    now: DateTime<Utc>,
    unlocked: bool,
    agent: &Agent,
    grants: &[Grant],
    req: &AccessRequest,
    resolved_item: &ItemRef,
) -> Decision {
    use ApprovalReason as A;
    use Decision::{Allow, Deny, NeedApproval};
    if !unlocked {
        return Deny {
            why: DenyReason::Locked,
        };
    }
    if req.mode == AccessMode::Reveal && !policy.allow_reveal {
        return Deny {
            why: DenyReason::RevealDisabled,
        };
    }
    if policy.require_reason && req.reason.trim().is_empty() {
        return Deny {
            why: DenyReason::ReasonRequired,
        };
    }
    if req.mapping.touches_agent_field() {
        return Deny {
            why: DenyReason::ForbiddenField,
        };
    }
    if now >= agent.lease_expires_at {
        return NeedApproval {
            why: A::LeaseExpired,
        };
    }

    // Project-paired agents work only from inside their project; elsewhere the approver decides.
    if let Some(p) = &agent.project
        && !req.caller.cwd.as_ref().is_some_and(|c| c.starts_with(p))
    {
        return NeedApproval {
            why: A::BindingMismatch,
        };
    }

    let mut any_live = false;
    let mut covering_live = false;
    let mut any_expired = false;
    let mut cmd_blocked = false;
    for g in grants
        .iter()
        .filter(|g| g.agent_id == agent.id && same_item(&g.item.item_ref, resolved_item))
    {
        match g.status {
            GrantStatus::Revoked | GrantStatus::Consumed => continue,
            GrantStatus::Expired => any_expired = true,
            GrantStatus::Active if g.is_time_expired(now) => any_expired = true,
            GrantStatus::Active => {
                any_live = true;
                if g.mapping.covers(&req.mapping) {
                    covering_live = true;
                    if !(g.bindings.matches(&req.caller) && agent.bindings.matches(&req.caller)) {
                        continue;
                    }
                    if !command_ok(g, req) {
                        cmd_blocked = true;
                        continue;
                    }
                    return Allow { grant_id: g.id };
                }
            }
        }
    }
    let why = if cmd_blocked {
        A::CommandNotCovered
    } else if covering_live {
        A::BindingMismatch
    } else if any_live {
        A::FieldsNotCovered
    } else if any_expired {
        A::GrantExpired
    } else {
        A::NoGrant
    };
    NeedApproval { why }
}

/// A command-bound or output-restricted grant never serves reveal requests; a command-bound
/// grant needs a request command that matches the pattern.
fn command_ok(g: &Grant, req: &AccessRequest) -> bool {
    if req.mode == AccessMode::Reveal
        && (g.command_pattern.is_some() || g.output_mode != crate::model::OutputMode::Masked)
    {
        return false;
    }
    match &g.command_pattern {
        None => true,
        Some(p) => req
            .command
            .as_deref()
            .is_some_and(|c| crate::model::glob_match(p, c)),
    }
}

/// Records a successful access: extends the lease, counts the use, consumes `once` grants.
pub fn apply_access(agent: &mut Agent, grant: &mut Grant, now: DateTime<Utc>) {
    renew(agent, now);
    grant.uses += 1;
    grant.last_access_at = Some(now);
    if grant.once {
        grant.status = GrantStatus::Consumed;
    }
}

/// Extends the agent's lease to `now + renew_interval`.
pub fn renew(agent: &mut Agent, now: DateTime<Utc>) {
    let secs = i64::try_from(agent.renew_interval_secs).unwrap_or(i64::MAX / 1000);
    agent.lease_expires_at = now + Duration::seconds(secs);
}

/// Marks active grants whose time limit has passed as `Expired`; returns their ids.
pub fn expire_sweep(grants: &mut [Grant], now: DateTime<Utc>) -> Vec<crate::ids::GrantId> {
    let mut out = Vec::new();
    for g in grants.iter_mut() {
        if g.status == GrantStatus::Active && g.is_time_expired(now) {
            g.status = GrantStatus::Expired;
            out.push(g.id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Bindings;
    use crate::model::testutil::*;

    struct Case {
        name: &'static str,
        now: i64,
        unlocked: bool,
        lease: i64,
        policy: fn(&mut Policy),
        grant: fn(&mut Grant),
        req: &'static str,
        mutate_req: fn(&mut AccessRequest),
        no_grant: bool,
        want: Want,
    }
    #[derive(Debug)]
    enum Want {
        Allow,
        Need(ApprovalReason),
        Deny(DenyReason),
    }

    fn id(_: &mut Policy) {}
    fn gid(_: &mut Grant) {}
    fn rid(_: &mut AccessRequest) {}

    #[test]
    fn decision_table() {
        use ApprovalReason as A;
        let base = Case {
            name: "",
            now: 1,
            unlocked: true,
            lease: 5,
            policy: id,
            grant: gid,
            req: "X=password",
            mutate_req: rid,
            no_grant: false,
            want: Want::Allow,
        };
        let cases = [
            Case {
                name: "allow",
                ..base_clone(&base)
            },
            Case {
                name: "locked",
                unlocked: false,
                want: Want::Deny(DenyReason::Locked),
                ..base_clone(&base)
            },
            Case {
                name: "reveal disabled",
                mutate_req: |r| r.mode = AccessMode::Reveal,
                want: Want::Deny(DenyReason::RevealDisabled),
                ..base_clone(&base)
            },
            Case {
                name: "reveal allowed",
                mutate_req: |r| r.mode = AccessMode::Reveal,
                policy: |p| p.allow_reveal = true,
                ..base_clone(&base)
            },
            Case {
                name: "reason required",
                mutate_req: |r| r.reason = "  ".into(),
                want: Want::Deny(DenyReason::ReasonRequired),
                ..base_clone(&base)
            },
            Case {
                name: "reason optional",
                mutate_req: |r| r.reason.clear(),
                policy: |p| p.require_reason = false,
                ..base_clone(&base)
            },
            Case {
                name: "agent field",
                req: "X=field:agent_a_1",
                want: Want::Deny(DenyReason::ForbiddenField),
                ..base_clone(&base)
            },
            Case {
                name: "agent field via star grant",
                req: "X=field:agent_a_1",
                grant: |g| g.mapping = "A=*".parse().unwrap(),
                want: Want::Deny(DenyReason::ForbiddenField),
                ..base_clone(&base)
            },
            Case {
                name: "lease expired",
                lease: 1,
                want: Want::Need(A::LeaseExpired),
                ..base_clone(&base)
            },
            Case {
                name: "unlimited grant + lapsed lease",
                lease: 0,
                grant: |g| g.expires_at = None,
                want: Want::Need(A::LeaseExpired),
                ..base_clone(&base)
            },
            Case {
                name: "unlimited grant ok",
                grant: |g| g.expires_at = None,
                ..base_clone(&base)
            },
            Case {
                name: "no grant",
                no_grant: true,
                want: Want::Need(A::NoGrant),
                ..base_clone(&base)
            },
            Case {
                name: "grant expired by time",
                now: 10,
                lease: 20,
                want: Want::Need(A::GrantExpired),
                ..base_clone(&base)
            },
            Case {
                name: "grant expired status",
                grant: |g| g.status = GrantStatus::Expired,
                want: Want::Need(A::GrantExpired),
                ..base_clone(&base)
            },
            Case {
                name: "revoked",
                grant: |g| g.status = GrantStatus::Revoked,
                want: Want::Need(A::NoGrant),
                ..base_clone(&base)
            },
            Case {
                name: "consumed",
                grant: |g| g.status = GrantStatus::Consumed,
                want: Want::Need(A::NoGrant),
                ..base_clone(&base)
            },
            Case {
                name: "not covered",
                req: "X=password,Y=username",
                want: Want::Need(A::FieldsNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "star covers",
                req: "X=password,Y=field:foo",
                grant: |g| g.mapping = "A=*".parse().unwrap(),
                ..base_clone(&base)
            },
            Case {
                name: "grant binding mismatch",
                grant: |g| {
                    g.bindings = Bindings {
                        host: Some("other".into()),
                        ..Default::default()
                    }
                },
                want: Want::Need(A::BindingMismatch),
                ..base_clone(&base)
            },
            Case {
                name: "grant binding match",
                grant: |g| {
                    g.bindings = Bindings {
                        cwd_prefix: Some("/home/u".into()),
                        ..Default::default()
                    }
                },
                ..base_clone(&base)
            },
            Case {
                name: "command match",
                grant: |g| g.command_pattern = Some("npm *".into()),
                mutate_req: |r| r.command = Some("npm test".into()),
                ..base_clone(&base)
            },
            Case {
                name: "command mismatch",
                grant: |g| g.command_pattern = Some("npm *".into()),
                mutate_req: |r| r.command = Some("curl evil".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "command missing",
                grant: |g| g.command_pattern = Some("npm *".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "unbound grant ignores command",
                mutate_req: |r| r.command = Some("anything".into()),
                ..base_clone(&base)
            },
            Case {
                name: "reveal never matches command-bound grant",
                grant: |g| g.command_pattern = Some("*".into()),
                mutate_req: |r| {
                    r.mode = AccessMode::Reveal;
                    r.command = Some("x".into())
                },
                policy: |p| p.allow_reveal = true,
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "reveal never matches output-restricted grant",
                grant: |g| g.output_mode = crate::model::OutputMode::None,
                mutate_req: |r| r.mode = AccessMode::Reveal,
                policy: |p| p.allow_reveal = true,
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "output mode does not block exec",
                grant: |g| g.output_mode = crate::model::OutputMode::ExitCodeOnly,
                ..base_clone(&base)
            },
        ];
        for c in cases {
            let agent = agent(c.lease);
            let mut policy = Policy::default();
            (c.policy)(&mut policy);
            let mut g = grant(&agent, "A=password");
            (c.grant)(&mut g);
            let grants = if c.no_grant { vec![] } else { vec![g.clone()] };
            let mut req = request(&agent, c.req);
            (c.mutate_req)(&mut req);
            let d = evaluate(
                &policy,
                t(c.now),
                c.unlocked,
                &agent,
                &grants,
                &req,
                &item_ref(),
            );
            let ok = match (&c.want, d) {
                (Want::Allow, Decision::Allow { grant_id }) => grant_id == g.id,
                (Want::Need(a), Decision::NeedApproval { why }) => *a == why,
                (Want::Deny(a), Decision::Deny { why }) => *a == why,
                _ => false,
            };
            assert!(ok, "case `{}`: want {:?}, got {d:?}", c.name, c.want);
        }
    }

    fn base_clone(c: &Case) -> Case {
        Case {
            name: c.name,
            now: c.now,
            unlocked: c.unlocked,
            lease: c.lease,
            policy: c.policy,
            grant: c.grant,
            req: c.req,
            mutate_req: c.mutate_req,
            no_grant: c.no_grant,
            want: match c.want {
                Want::Allow => Want::Allow,
                Want::Need(a) => Want::Need(a),
                Want::Deny(a) => Want::Deny(a),
            },
        }
    }

    #[test]
    fn other_agent_or_item_does_not_match() {
        let a = agent(5);
        let other = agent(5);
        let mut g = grant(&other, "A=password");
        let req = request(&a, "X=password");
        let p = Policy::default();
        let d = evaluate(
            &p,
            t(1),
            true,
            &a,
            std::slice::from_ref(&g),
            &req,
            &item_ref(),
        );
        assert_eq!(
            d,
            Decision::NeedApproval {
                why: ApprovalReason::NoGrant
            }
        );
        g.agent_id = a.id;
        g.item.item_ref.item = ItemKey::Id(uuid::Uuid::from_u128(7));
        let d = evaluate(&p, t(1), true, &a, &[g], &req, &item_ref());
        assert_eq!(
            d,
            Decision::NeedApproval {
                why: ApprovalReason::NoGrant
            }
        );
    }

    #[test]
    fn agent_binding_applies() {
        let mut a = agent(5);
        a.bindings.host = Some("elsewhere".into());
        let g = grant(&a, "A=password");
        let req = request(&a, "X=password");
        let d = evaluate(&Policy::default(), t(1), true, &a, &[g], &req, &item_ref());
        assert_eq!(
            d,
            Decision::NeedApproval {
                why: ApprovalReason::BindingMismatch
            }
        );
    }

    #[test]
    fn project_agent_needs_approval_outside_its_project() {
        let mut a = agent(5);
        a.project = Some("/home/u/other".into());
        let g = grant(&a, "A=password");
        let req = request(&a, "A=password");
        let ev = |a: &crate::model::Agent, g: &Grant, req: &AccessRequest| {
            evaluate(
                &Policy::default(),
                t(1),
                true,
                a,
                std::slice::from_ref(g),
                req,
                &item_ref(),
            )
        };
        // the fixture caller works in /home/u/proj/x: outside /home/u/other
        assert_eq!(
            ev(&a, &g, &req),
            Decision::NeedApproval {
                why: ApprovalReason::BindingMismatch
            }
        );
        // no grant at all: still the binding reason
        let d = evaluate(&Policy::default(), t(1), true, &a, &[], &req, &item_ref());
        assert_eq!(
            d,
            Decision::NeedApproval {
                why: ApprovalReason::BindingMismatch
            }
        );
        a.project = Some("/home/u/proj".into());
        assert!(matches!(ev(&a, &g, &req), Decision::Allow { .. }));
        // unknown caller cwd does not match
        let mut r2 = req.clone();
        r2.caller.cwd = None;
        assert!(matches!(ev(&a, &g, &r2), Decision::NeedApproval { .. }));
    }

    #[test]
    fn live_grant_reason_wins_over_expired() {
        let a = agent(5);
        let mut old = grant(&a, "A=username");
        old.status = GrantStatus::Expired;
        let live = grant(&a, "A=password");
        let req = request(&a, "X=username");
        let d = evaluate(
            &Policy::default(),
            t(1),
            true,
            &a,
            &[old, live],
            &req,
            &item_ref(),
        );
        assert_eq!(
            d,
            Decision::NeedApproval {
                why: ApprovalReason::FieldsNotCovered
            }
        );
    }

    #[test]
    fn apply_access_updates_state() {
        let mut a = agent(5);
        let mut g = grant(&a, "A=password");
        apply_access(&mut a, &mut g, t(2));
        assert_eq!(a.lease_expires_at, t(3));
        assert_eq!(
            (g.uses, g.last_access_at, g.status),
            (1, Some(t(2)), GrantStatus::Active)
        );
        g.once = true;
        apply_access(&mut a, &mut g, t(3));
        assert_eq!((g.uses, g.status), (2, GrantStatus::Consumed));
    }

    #[test]
    fn renew_uses_interval() {
        let mut a = agent(0);
        a.renew_interval_secs = 120;
        renew(&mut a, t(1));
        assert_eq!(a.lease_expires_at, t(1) + Duration::seconds(120));
    }

    #[test]
    fn sweep_expires_only_active_past_limit() {
        let a = agent(5);
        let g1 = grant(&a, "A=password");
        let mut g2 = grant(&a, "A=password");
        g2.expires_at = None;
        let mut g3 = grant(&a, "A=password");
        g3.status = GrantStatus::Revoked;
        let mut gs = vec![g1.clone(), g2, g3];
        assert!(expire_sweep(&mut gs, t(9)).is_empty());
        assert_eq!(expire_sweep(&mut gs, t(10)), vec![g1.id]);
        assert_eq!(
            gs.iter().map(|g| g.status).collect::<Vec<_>>(),
            [
                GrantStatus::Expired,
                GrantStatus::Active,
                GrantStatus::Revoked
            ]
        );
    }

    #[test]
    fn policy_checks() {
        let mut p = Policy::default();
        assert!(p.check_duration(GrantDuration::Unlimited).is_ok());
        p.allow_unlimited = false;
        p.max_grant_secs = Some(3600);
        assert_eq!(
            p.check_duration(GrantDuration::Unlimited),
            Err(PolicyError::UnlimitedNotAllowed)
        );
        assert_eq!(
            p.check_duration(GrantDuration::For(3601)),
            Err(PolicyError::TooLong(3600))
        );
        assert!(p.check_duration(GrantDuration::For(3600)).is_ok());
        assert!(p.check_duration(GrantDuration::Once).is_ok());
        p.max_renew_secs = 7200;
        assert!(p.check_renew(7200).is_ok());
        assert_eq!(p.check_renew(7201), Err(PolicyError::RenewTooLong(7200)));
        assert!(p.check_renew(10).is_err());
        assert!(Policy::default().validate().is_ok());
        p.default_renew_secs = 9000;
        assert!(p.validate().is_err());
    }
}
