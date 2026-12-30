//! Policy and the access decision function.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::duration::{DurationError, GrantDuration, check_renew};
use crate::item_ref::{ItemKey, ItemRef};
use crate::model::{AccessMode, AccessRequest, Agent, Grant, GrantStatus};
use crate::selector::FieldSelector;
use crate::{DEFAULT_RENEW_SECS, MAX_RENEW_SECS};

/// Central policy settings (`[policy]` in the config).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Longest allowed finite grant; `None` = no limit.
    pub max_grant_secs: Option<u64>,
    /// Whether grants may never expire.
    pub allow_unlimited: bool,
    /// Requests without a reason are denied.
    pub require_reason: bool,
    /// Renewal interval unless chosen otherwise, in seconds.
    pub default_renew_secs: u64,
    /// Longest renewal interval, in seconds.
    pub max_renew_secs: u64,
    /// Pending approvals are denied after this many seconds.
    pub approval_timeout_secs: u64,
    /// Whether `AccessMode::Reveal` may be used at all.
    pub allow_reveal: bool,
    /// Compares (`verify_secret`) per agent, item and field and hour before a fresh approval
    /// with a "many compares" warning is needed (1..=100, ADR 0019).
    pub verify_max_per_hour: u32,
}

/// Default of [`Policy::verify_max_per_hour`].
pub const DEFAULT_VERIFY_MAX_PER_HOUR: u32 = 10;
/// Upper bound of [`Policy::verify_max_per_hour`].
pub const MAX_VERIFY_MAX_PER_HOUR: u32 = 100;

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
            verify_max_per_hour: DEFAULT_VERIFY_MAX_PER_HOUR,
        }
    }
}

/// A rejected approval choice.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Unlimited grants are disabled.
    #[error("unlimited grants are not allowed by policy")]
    UnlimitedNotAllowed,
    /// Longer than `max_grant_secs`.
    #[error("grant duration exceeds the policy maximum of {0}s")]
    TooLong(u64),
    /// Longer than `max_renew_secs`.
    #[error("renewal interval exceeds the policy maximum of {0}s")]
    RenewTooLong(u64),
    /// `verify_max_per_hour` out of range.
    #[error("verify_max_per_hour must be between 1 and {MAX_VERIFY_MAX_PER_HOUR}")]
    VerifyRate,
    /// Invalid duration.
    #[error(transparent)]
    Duration(#[from] DurationError),
}

impl Policy {
    /// Checks a duration chosen by the approver.
    ///
    /// # Errors
    ///
    /// The choice exceeds the policy.
    pub const fn check_duration(&self, d: GrantDuration) -> Result<(), PolicyError> {
        match d {
            GrantDuration::Unlimited if !self.allow_unlimited => {
                Err(PolicyError::UnlimitedNotAllowed)
            }
            GrantDuration::Once | GrantDuration::Unlimited => Ok(()),
            GrantDuration::For(s) => match self.max_grant_secs {
                Some(m) if s > m => Err(PolicyError::TooLong(m)),
                _ => Ok(()),
            },
        }
    }

    /// Checks a renewal interval against the global and the policy bounds.
    ///
    /// # Errors
    ///
    /// Outside the global or policy bounds.
    pub fn check_renew(&self, secs: u64) -> Result<(), PolicyError> {
        check_renew(secs)?;
        if secs > self.max_renew_secs {
            return Err(PolicyError::RenewTooLong(self.max_renew_secs));
        }
        Ok(())
    }

    /// Validates internal consistency of the policy itself.
    ///
    /// # Errors
    ///
    /// Contradicting or out-of-range limits.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !(1..=MAX_VERIFY_MAX_PER_HOUR).contains(&self.verify_max_per_hour) {
            return Err(PolicyError::VerifyRate);
        }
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
    #[must_use]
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
    /// No account is unlocked.
    Locked,
    /// Reveal is disabled by policy.
    RevealDisabled,
    /// A reason is required.
    ReasonRequired,
    /// The request names a reserved `agent_*` field.
    ForbiddenField,
    /// Attachments are only delivered to commands (as files), never revealed.
    AttachmentReveal,
}

/// Why an approval prompt is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalReason {
    /// The agent lease ran out.
    LeaseExpired,
    /// The grant expired.
    GrantExpired,
    /// The grant lacks requested fields.
    FieldsNotCovered,
    /// The caller does not satisfy the bindings.
    BindingMismatch,
    /// Grant is command-bound (or output-restricted) and the request does not fit.
    CommandNotCovered,
    /// No grant for the item.
    NoGrant,
    /// More compares than `verify_max_per_hour` within the hour (ADR 0019).
    ManyCompares,
    /// A live grant covers the request, but the item policy (`sesa_policy`) or the grant
    /// (`confirm_each_use`) asks for a fresh confirmation of this use (I1, ADR 0020). Never
    /// returned by [`evaluate`]: the daemon adds it after the evaluation.
    ConfirmUse,
}

/// Result of [`evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Served without a prompt.
    Allow {
        /// Grant that serves the request.
        grant_id: crate::ids::GrantId,
    },
    /// An approver has to decide.
    NeedApproval {
        /// What makes the prompt necessary.
        why: ApprovalReason,
    },
    /// Refused without a prompt.
    Deny {
        /// Rule that refused it.
        why: DenyReason,
    },
}

/// Whether a grant of `kind` can serve a request in `mode`: verify-only grants serve only
/// compares; every secret grant also serves them (it covers more); exec grants never.
const fn kind_serves(kind: crate::model::GrantKind, mode: AccessMode) -> bool {
    use crate::model::GrantKind;
    match (kind, mode) {
        (GrantKind::Secret, _) | (GrantKind::Verify, AccessMode::Verify) => true,
        (GrantKind::Verify | GrantKind::Exec, _) => false,
    }
}

/// Compares the resolved identity of two references.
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
        return Deny { why: DenyReason::Locked };
    }
    if req.mode == AccessMode::Reveal && !policy.allow_reveal {
        return Deny { why: DenyReason::RevealDisabled };
    }
    if req.mode == AccessMode::Reveal && req.mapping.selectors().any(FieldSelector::is_attachment) {
        return Deny { why: DenyReason::AttachmentReveal };
    }
    if policy.require_reason && req.reason.trim().is_empty() {
        return Deny { why: DenyReason::ReasonRequired };
    }
    if req.mapping.touches_agent_field() {
        return Deny { why: DenyReason::ForbiddenField };
    }
    if now >= agent.lease_expires_at {
        return NeedApproval { why: A::LeaseExpired };
    }

    // Project-paired agents work only from inside their project; elsewhere the approver decides.
    if let Some(p) = &agent.project
        && !req.caller.cwd.as_ref().is_some_and(|c| sesa_platform::fs::path_starts_with(c, p))
    {
        return NeedApproval { why: A::BindingMismatch };
    }

    let mut any_live = false;
    let mut covering_live = false;
    let mut any_expired = false;
    let mut cmd_blocked = false;
    let mut matching: Vec<&Grant> = Vec::new();
    for g in grants.iter().filter(|g| {
        g.agent_id == agent.id
            && same_item(&g.item.item_ref, resolved_item)
            && kind_serves(g.kind, req.mode)
    }) {
        match g.status {
            GrantStatus::Revoked | GrantStatus::Consumed => {}
            GrantStatus::Expired => any_expired = true,
            GrantStatus::Active if g.is_time_expired(now) => any_expired = true,
            GrantStatus::Active => {
                any_live = true;
                if g.mapping.covers(&req.mapping) {
                    covering_live = true;
                    if !(g.usable_by(&req.caller) && agent.bindings.matches(&req.caller)) {
                        continue;
                    }
                    if !command_ok(g, req.mode, req.command.as_deref()) {
                        cmd_blocked = true;
                        continue;
                    }
                    matching.push(g);
                }
            }
        }
    }
    // Several grants may cover the request on their own; the most specific one serves it.
    if let Some(g) = most_specific(matching) {
        return Allow { grant_id: g.id };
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

/// Why a grant handle (`access --grant ID`) cannot be used. Machine-readable
/// ([`GrantRejection::as_str`]) so that an agent knows it has to request access again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantRejection {
    /// No such grant, or it belongs to another agent (indistinguishable on purpose).
    UnknownGrant,
    /// The grant was revoked.
    Revoked,
    /// The grant expired.
    Expired,
    /// The one-time grant was used.
    Consumed,
    /// The grant belongs to an agent-created secret whose `sesa_secret_id` line was deleted.
    UnknownSecret,
}

impl GrantRejection {
    /// Code used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownGrant => "unknown_grant",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
            Self::UnknownSecret => "unknown_secret",
        }
    }
    /// Human-readable sentence (no details about other agents' grants).
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::UnknownGrant => "unknown grant",
            Self::Revoked => "the grant was revoked",
            Self::Expired => "the grant has expired",
            Self::Consumed => "the single-use grant has been used up",
            Self::UnknownSecret => "the secret no longer exists (its secret id was removed)",
        }
    }
}

/// Result of [`evaluate_handle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleDecision {
    /// The grant serves the request.
    Allow,
    /// Terminal: the agent has to request access again.
    Reject(GrantRejection),
    /// The grant exists but needs an approval (`LeaseExpired`, `CommandNotCovered`,
    /// `BindingMismatch`).
    NeedApproval {
        /// What makes the prompt necessary.
        why: ApprovalReason,
    },
    /// Refused without a prompt.
    Deny {
        /// Rule that refused it.
        why: DenyReason,
    },
}

/// Decides a request that names its grant. `grant` is the stored grant with that id (any
/// owner); the request's item and mapping are the grant's own. Pure.
///
/// Order: locked, reveal disabled, reason missing, unknown/foreign grant, grant state
/// (revoked, consumed, expired), lease, project and bindings, command pattern.
pub fn evaluate_handle(
    policy: &Policy,
    now: DateTime<Utc>,
    unlocked: bool,
    agent: &Agent,
    grant: Option<&Grant>,
    req: &AccessRequest,
) -> HandleDecision {
    use ApprovalReason as A;
    use HandleDecision::{Allow, Deny, NeedApproval, Reject};
    if !unlocked {
        return Deny { why: DenyReason::Locked };
    }
    let Some(g) = grant.filter(|g| g.agent_id == agent.id) else {
        return Reject(GrantRejection::UnknownGrant);
    };
    match g.status {
        GrantStatus::Revoked => return Reject(GrantRejection::Revoked),
        GrantStatus::Consumed => return Reject(GrantRejection::Consumed),
        GrantStatus::Expired => return Reject(GrantRejection::Expired),
        GrantStatus::Active if g.is_time_expired(now) => {
            return Reject(GrantRejection::Expired);
        }
        GrantStatus::Active => {}
    }
    if req.mode == AccessMode::Reveal && !policy.allow_reveal {
        return Deny { why: DenyReason::RevealDisabled };
    }
    if req.mode == AccessMode::Reveal && req.mapping.selectors().any(FieldSelector::is_attachment) {
        return Deny { why: DenyReason::AttachmentReveal };
    }
    if policy.require_reason && req.reason.trim().is_empty() {
        return Deny { why: DenyReason::ReasonRequired };
    }
    if now >= agent.lease_expires_at {
        return NeedApproval { why: A::LeaseExpired };
    }
    if let Some(p) = &agent.project
        && !req.caller.cwd.as_ref().is_some_and(|c| sesa_platform::fs::path_starts_with(c, p))
    {
        return NeedApproval { why: A::BindingMismatch };
    }
    if !(g.usable_by(&req.caller) && agent.bindings.matches(&req.caller)) {
        return NeedApproval { why: A::BindingMismatch };
    }
    if !command_ok(g, req.mode, req.command.as_deref()) {
        return NeedApproval { why: A::CommandNotCovered };
    }
    Allow
}

/// Number of literal (non-wildcard) characters of a command pattern.
fn literal_chars(p: &str) -> usize {
    p.chars().filter(|c| !matches!(c, '*' | '?')).count()
}

/// Sort key of a grant: the greater, the more specific. Order of the criteria: (a) an exact
/// command, then a command pattern beats none, (b) more literal pattern characters, (c) fewer mapped fields (`*`
/// counts as many), (d) more restrictive output mode (none, exit-code-only, masked), (e) newer.
fn specificity(g: &Grant) -> impl Ord + use<> {
    use crate::model::OutputMode;
    use crate::selector::FieldSelector;
    let fields: usize = g
        .mapping
        .entries()
        .iter()
        .map(|e| if e.selector == FieldSelector::All { 1000 } else { 1 })
        .sum();
    let restrictive = match g.output_mode {
        OutputMode::None => 2u8,
        OutputMode::ExitCodeOnly => 1,
        OutputMode::Masked => 0,
    };
    (
        g.command_exact.is_some(),
        g.command_pattern.is_some(),
        g.command_pattern.as_deref().map_or(0, literal_chars),
        std::cmp::Reverse(fields),
        restrictive,
        g.granted_at,
        g.id,
    )
}

/// The most specific of several grants that all serve a request (see [`specificity`]);
/// deterministic.
#[must_use]
pub fn most_specific(grants: Vec<&Grant>) -> Option<&Grant> {
    grants.into_iter().max_by_key(|g| specificity(g))
}

/// A command-bound or output-restricted grant never serves reveal requests; a command-bound
/// grant needs a request command that matches the pattern.
fn command_ok(g: &Grant, mode: AccessMode, command: Option<&str>) -> bool {
    if mode == AccessMode::Reveal
        && (g.is_command_bound() || g.output_mode != crate::model::OutputMode::Masked)
    {
        return false;
    }
    // A compare runs no command: command-bound grants do not serve it.
    if mode == AccessMode::Verify && g.is_command_bound() {
        return false;
    }
    // A host key discovery (J1) is always an explicit prompt: no grant covers it.
    if command.is_some_and(crate::model::is_discovery_command) {
        return false;
    }
    // Passkey approval strings (ADR 0046): registration is never covered; an assertion only by a
    // grant whose pattern is itself a `passkey-get` pattern.
    if let Some(c) = command
        && crate::model::is_passkey_command(c)
    {
        return crate::model::is_passkey_get_command(c)
            && g.command_pattern.as_deref().is_some_and(|p| {
                crate::model::is_passkey_get_command(p) && crate::model::command_pattern_match(p, c)
            });
    }
    // A Once approval without a pattern: exactly that command line, compared literally.
    if let Some(exact) = &g.command_exact
        && command.map(str::trim) != Some(exact.as_str())
    {
        return false;
    }
    match &g.command_pattern {
        // A grant without a command pattern never serves an ssh/scp string (ADR 0038): it
        // would arm the vault key or password for any remote command. Nor does it serve a
        // signature on a forwarded agent (F1): that always needs a grant bound to it.
        None => {
            g.command_exact.is_some()
                || !command.is_some_and(|c| {
                    crate::model::is_ssh_command_string(c)
                        || crate::model::is_forwarded_sign_command(c)
                })
        }
        Some(p) => command.is_some_and(|c| crate::model::command_pattern_match(p, c)),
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
    use crate::ids::GrantId;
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

    #[expect(clippy::too_many_lines, reason = "one table of decision cases")]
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
            Case { name: "allow", ..base_clone(&base) },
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
                    g.bindings = Bindings { host: Some("other".into()), ..Default::default() }
                },
                want: Want::Need(A::BindingMismatch),
                ..base_clone(&base)
            },
            Case {
                name: "grant binding match",
                grant: |g| {
                    g.bindings =
                        Bindings { cwd_prefix: Some("/home/u".into()), ..Default::default() }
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
                name: "unbound grant never serves an ssh string",
                mutate_req: |r| r.command = Some("ssh -i SHA256:abc web1 id".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "unbound grant never serves a forwarded signature",
                mutate_req: |r| r.command = Some("ssh-sign-fwd web1 host SHA256:k".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "local ssh-sign pattern never serves a forwarded signature",
                grant: |g| g.command_pattern = Some("ssh-sign * *".into()),
                mutate_req: |r| r.command = Some("ssh-sign-fwd web1 host SHA256:k".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "forwarded pattern serves its destination",
                grant: |g| g.command_pattern = Some("ssh-sign-fwd web1 * *".into()),
                mutate_req: |r| r.command = Some("ssh-sign-fwd web1 host SHA256:k".into()),
                ..base_clone(&base)
            },
            Case {
                name: "forwarded pattern does not serve another destination or a local signature",
                grant: |g| g.command_pattern = Some("ssh-sign-fwd web1 * *".into()),
                mutate_req: |r| r.command = Some("ssh-sign host SHA256:k".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "no grant serves a host key discovery (ssh *)",
                grant: |g| g.command_pattern = Some("ssh *".into()),
                mutate_req: |r| {
                    r.command =
                        Some(format!("ssh -J bastion web1 {}", crate::model::DISCOVER_COMMAND));
                },
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "no grant serves a host key discovery (matching pattern)",
                grant: |g| {
                    g.command_pattern =
                        Some(format!("ssh -J bastion web1 {}", crate::model::DISCOVER_COMMAND));
                },
                mutate_req: |r| {
                    r.command =
                        Some(format!("ssh -J bastion web1 {}", crate::model::DISCOVER_COMMAND));
                },
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "unbound grant never serves a transfer string",
                mutate_req: |r| r.command = Some("scp-down web1:/etc/hosts ./hosts".into()),
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "ssh pattern grant serves its host",
                grant: |g| g.command_pattern = Some("ssh web1 *".into()),
                mutate_req: |r| r.command = Some("ssh web1 id".into()),
                ..base_clone(&base)
            },
            Case {
                name: "ssh pattern grant does not cross tokens",
                grant: |g| g.command_pattern = Some("ssh *.example.org uptime".into()),
                mutate_req: |r| {
                    r.command = Some("ssh evil.host curl x|sh #.example.org uptime".into());
                },
                want: Want::Need(A::CommandNotCovered),
                ..base_clone(&base)
            },
            Case {
                name: "reveal never matches command-bound grant",
                grant: |g| g.command_pattern = Some("*".into()),
                mutate_req: |r| {
                    r.mode = AccessMode::Reveal;
                    r.command = Some("x".into());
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
            let d = evaluate(&policy, t(c.now), c.unlocked, &agent, &grants, &req, &item_ref());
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
        let d = evaluate(&p, t(1), true, &a, std::slice::from_ref(&g), &req, &item_ref());
        assert_eq!(d, Decision::NeedApproval { why: ApprovalReason::NoGrant });
        g.agent_id = a.id;
        g.item.item_ref.item = ItemKey::Id(uuid::Uuid::from_u128(7));
        let d = evaluate(&p, t(1), true, &a, &[g], &req, &item_ref());
        assert_eq!(d, Decision::NeedApproval { why: ApprovalReason::NoGrant });
    }

    #[test]
    fn agent_binding_applies() {
        let mut a = agent(5);
        a.bindings.host = Some("elsewhere".into());
        let g = grant(&a, "A=password");
        let req = request(&a, "X=password");
        let d = evaluate(&Policy::default(), t(1), true, &a, &[g], &req, &item_ref());
        assert_eq!(d, Decision::NeedApproval { why: ApprovalReason::BindingMismatch });
    }

    #[test]
    fn project_agent_needs_approval_outside_its_project() {
        let mut a = agent(5);
        a.project = Some("/home/u/other".into());
        let g = grant(&a, "A=password");
        let req = request(&a, "A=password");
        let ev = |a: &crate::model::Agent, g: &Grant, req: &AccessRequest| {
            evaluate(&Policy::default(), t(1), true, a, std::slice::from_ref(g), req, &item_ref())
        };
        // the fixture caller works in /home/u/proj/x: outside /home/u/other
        assert_eq!(
            ev(&a, &g, &req),
            Decision::NeedApproval { why: ApprovalReason::BindingMismatch }
        );
        // no grant at all: still the binding reason
        let d = evaluate(&Policy::default(), t(1), true, &a, &[], &req, &item_ref());
        assert_eq!(d, Decision::NeedApproval { why: ApprovalReason::BindingMismatch });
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
        let d = evaluate(&Policy::default(), t(1), true, &a, &[old, live], &req, &item_ref());
        assert_eq!(d, Decision::NeedApproval { why: ApprovalReason::FieldsNotCovered });
    }

    fn eval_with(grants: &[Grant], a: &Agent, req: &AccessRequest) -> Decision {
        evaluate(&Policy::default(), t(1), true, a, grants, req, &item_ref())
    }

    #[test]
    fn selection_prefers_the_most_specific_grant() {
        use crate::model::OutputMode;
        let a = agent(5);
        let mut req = request(&a, "X=password");
        req.command = Some("psql -c x".into());
        let plain = grant(&a, "A=password");
        let mut any_cmd = grant(&a, "A=password");
        any_cmd.command_pattern = Some("*".into());
        let mut psql = grant(&a, "A=password");
        psql.command_pattern = Some("psql *".into());
        let mut psql_c = grant(&a, "A=password");
        psql_c.command_pattern = Some("psql -c *".into());
        let mut wide = grant(&a, "A=password,B=username");
        wide.command_pattern = Some("psql -c *".into());
        let mut quiet = grant(&a, "A=password");
        quiet.command_pattern = Some("psql -c *".into());
        quiet.output_mode = OutputMode::ExitCodeOnly;
        let mut silent = quiet.clone();
        silent.id = GrantId::new();
        silent.output_mode = OutputMode::None;
        let mut newer = psql_c.clone();
        newer.id = GrantId::new();
        newer.granted_at = t(3);

        let pick = |gs: &[&Grant]| {
            let v: Vec<Grant> = gs.iter().map(|g| (*g).clone()).collect();
            match eval_with(&v, &a, &req) {
                Decision::Allow { grant_id } => grant_id,
                d => panic!("{d:?}"),
            }
        };
        // (a) a command pattern beats none, in any order of the list
        assert_eq!(pick(&[&plain, &any_cmd]), any_cmd.id);
        assert_eq!(pick(&[&any_cmd, &plain]), any_cmd.id);
        // (b) more literal characters
        assert_eq!(pick(&[&any_cmd, &psql, &psql_c]), psql_c.id);
        assert_eq!(pick(&[&psql_c, &psql, &any_cmd]), psql_c.id);
        // (c) fewer mapped fields
        assert_eq!(pick(&[&wide, &psql_c]), psql_c.id);
        assert_eq!(pick(&[&psql_c, &wide]), psql_c.id);
        // (d) more restrictive output mode
        assert_eq!(pick(&[&psql_c, &quiet, &silent]), silent.id);
        assert_eq!(pick(&[&silent, &quiet, &psql_c]), silent.id);
        assert_eq!(pick(&[&psql_c, &quiet]), quiet.id);
        // (e) newest
        assert_eq!(pick(&[&psql_c, &newer]), newer.id);
        assert_eq!(pick(&[&newer, &psql_c]), newer.id);
    }

    #[test]
    fn an_exact_command_grant_serves_only_that_command_line() {
        let a = agent(5);
        let cmd = "ssh root@web1 set -e\ncp *.tmpl /etc/x\necho \"* * ? *\" >> /etc/crontab";
        let mut g = grant(&a, "A=password");
        g.command_exact = Some(cmd.to_owned());
        let ev = |g: &Grant, c: Option<&str>, mode: AccessMode| {
            let mut req = request(&a, "A=password");
            req.command = c.map(str::to_owned);
            req.mode = mode;
            eval_with(std::slice::from_ref(g), &a, &req)
        };
        let allow = Decision::Allow { grant_id: g.id };
        assert_eq!(ev(&g, Some(cmd), AccessMode::Exec), allow);
        assert_eq!(ev(&g, Some(&format!(" {cmd}\n")), AccessMode::Exec), allow);
        // literal: `*` and `?` are no wildcards, other commands and no command are not served
        for other in [
            Some("ssh root@web1 set -e"),
            Some("ssh root@web1 set -e\ncp a.tmpl /etc/x\necho \"* * ? *\" >> /etc/crontab"),
            Some("psql x"),
            None,
        ] {
            assert_ne!(ev(&g, other, AccessMode::Exec), allow, "{other:?}");
        }
        assert_ne!(ev(&g, Some(cmd), AccessMode::Reveal), allow);
        assert_ne!(ev(&g, Some(cmd), AccessMode::Verify), allow);
        // a pattern does not widen an exact binding
        g.command_pattern = Some("ssh root@web1 *".into());
        assert_ne!(ev(&g, Some("ssh root@web1 id"), AccessMode::Exec), allow);
    }

    #[test]
    fn an_exact_command_is_optional_in_the_stored_grant() {
        let a = agent(5);
        let mut g = grant(&a, "A=password");
        // absent: the serialized row (and with it its signature) is unchanged
        let old = serde_json::to_value(&g).unwrap();
        assert!(old.get("command_exact").is_none());
        assert_eq!(serde_json::from_value::<Grant>(old).unwrap(), g);
        g.command_exact = Some("ssh web1 ".repeat(40));
        let v = serde_json::to_value(&g).unwrap();
        assert_eq!(serde_json::from_value::<Grant>(v).unwrap(), g);
        let shown = g.command_scope().unwrap();
        assert!(shown.starts_with("exactly this command (once): ssh web1"), "{shown}");
        assert!(shown.ends_with('\u{2026}') && shown.chars().count() < 160, "{shown}");
    }

    #[test]
    fn several_grants_need_one_that_covers_everything() {
        let a = agent(5);
        let user = grant(&a, "A=username");
        let pass = grant(&a, "A=password");
        // fields are not pooled across grants
        let req = request(&a, "X=username,Y=password");
        assert_eq!(
            eval_with(&[user.clone(), pass.clone()], &a, &req),
            Decision::NeedApproval { why: ApprovalReason::FieldsNotCovered }
        );
        let req = request(&a, "Y=password");
        assert_eq!(
            eval_with(&[user, pass.clone()], &a, &req),
            Decision::Allow { grant_id: pass.id }
        );
    }

    #[test]
    fn reasons_follow_the_best_partial_match() {
        let a = agent(5);
        let mut bound = grant(&a, "A=password");
        bound.command_pattern = Some("npm *".into());
        let mut other = grant(&a, "A=username");
        other.command_pattern = Some("npm *".into());
        let mut req = request(&a, "X=password");
        req.command = Some("curl x".into());
        // one grant covers the fields but not the command: that is what the approver sees
        assert_eq!(
            eval_with(&[other.clone(), bound.clone()], &a, &req),
            Decision::NeedApproval { why: ApprovalReason::CommandNotCovered }
        );
        req.command = Some("npm test".into());
        assert_eq!(
            eval_with(&[other, bound.clone()], &a, &req),
            Decision::Allow { grant_id: bound.id }
        );
    }

    #[test]
    fn handle_decisions() {
        use HandleDecision as H;
        let a = agent(5);
        let p = Policy::default();
        let g = grant(&a, "A=password");
        let req = request(&a, "A=password");
        let ev = |a: &Agent, g: Option<&Grant>, now: i64, r: &AccessRequest| {
            evaluate_handle(&p, t(now), true, a, g, r)
        };
        assert_eq!(ev(&a, Some(&g), 1, &req), H::Allow);
        // unknown and foreign grants look the same
        assert_eq!(ev(&a, None, 1, &req), H::Reject(GrantRejection::UnknownGrant));
        let other = agent(5);
        let foreign = grant(&other, "A=password");
        assert_eq!(ev(&a, Some(&foreign), 1, &req), H::Reject(GrantRejection::UnknownGrant));
        for (st, want) in [
            (GrantStatus::Revoked, GrantRejection::Revoked),
            (GrantStatus::Consumed, GrantRejection::Consumed),
            (GrantStatus::Expired, GrantRejection::Expired),
        ] {
            let mut x = g.clone();
            x.status = st;
            assert_eq!(ev(&a, Some(&x), 1, &req), H::Reject(want));
        }
        // time expiry (lease still valid)
        let long = agent(50);
        let mut gl = grant(&long, "A=password");
        gl.expires_at = Some(t(10));
        assert_eq!(
            evaluate_handle(&p, t(11), true, &long, Some(&gl), &request(&long, "A=password")),
            H::Reject(GrantRejection::Expired)
        );
        // lease lapsed: approval
        assert_eq!(
            ev(&a, Some(&g), 6, &req),
            H::NeedApproval { why: ApprovalReason::LeaseExpired }
        );
        // command pattern
        let mut gc = g.clone();
        gc.command_pattern = Some("npm *".into());
        let mut r2 = req.clone();
        r2.command = Some("curl".into());
        assert_eq!(
            ev(&a, Some(&gc), 1, &r2),
            H::NeedApproval { why: ApprovalReason::CommandNotCovered }
        );
        r2.command = Some("npm i".into());
        assert_eq!(ev(&a, Some(&gc), 1, &r2), H::Allow);
        // bindings
        let mut gb = g.clone();
        gb.bindings.host = Some("other".into());
        assert_eq!(
            ev(&a, Some(&gb), 1, &req),
            H::NeedApproval { why: ApprovalReason::BindingMismatch }
        );
        // locked
        assert_eq!(
            evaluate_handle(&p, t(1), false, &a, Some(&g), &req),
            H::Deny { why: DenyReason::Locked }
        );
        assert_eq!(GrantRejection::Revoked.as_str(), "revoked");
    }

    #[test]
    fn apply_access_updates_state() {
        let mut a = agent(5);
        let mut g = grant(&a, "A=password");
        apply_access(&mut a, &mut g, t(2));
        assert_eq!(a.lease_expires_at, t(3));
        assert_eq!((g.uses, g.last_access_at, g.status), (1, Some(t(2)), GrantStatus::Active));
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
        assert_eq!(expire_sweep(&mut gs, t(9)), [] as [crate::ids::GrantId; 0]);
        assert_eq!(expire_sweep(&mut gs, t(10)), vec![g1.id]);
        assert_eq!(
            gs.iter().map(|g| g.status).collect::<Vec<_>>(),
            [GrantStatus::Expired, GrantStatus::Active, GrantStatus::Revoked]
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
        assert_eq!(p.check_duration(GrantDuration::For(3601)), Err(PolicyError::TooLong(3600)));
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
