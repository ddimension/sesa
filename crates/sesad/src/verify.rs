//! Compare without reveal (`verify_secret`, ADR 0019): the agent hands in a candidate value (read
//! from a project file, produced by an approved command, or given literally) and learns only
//! whether it equals a stored field. The stored value never leaves the daemon, and neither
//! does anything else about it (no length, no common prefix).
//!
//! Comparison: both sides are hashed with HMAC-SHA256 under a random per-process key and the two
//! 32-byte tags are compared in constant time (`subtle`). Neither the lengths nor the positions
//! of differences influence the time, and the tags are useless outside this process. Attachments
//! are compared the same way over their bytes (equivalent to comparing SHA-256 digests).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sesa_backend::{BackendError, ItemSummary, VaultBackend};
use sesa_core::ids::{AccountId, AgentId, GrantId};
use sesa_core::mapping::{EnvName, Mapping, MappingEntry};
use sesa_core::model::{AccessMode, AuditKind, CallerContext, GrantKind};
use sesa_core::policy::{ApprovalReason, Decision};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{ErrorCode, Response, SecretValue, VerifyInfo, VerifyResult, VerifySource};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::access::{AccessArgs, backend_err, deny_text, secret_id_of};
use crate::broker::AccessCtx;
use crate::{Inner, bad, err, internal};

/// Longest accepted text candidate (bytes). Attachments may be as large as the attachment limit.
pub const MAX_CANDIDATE_BYTES: usize = 16 * 1024;

/// Length of the window of the compare rate limit.
const RATE_WINDOW: chrono::Duration = chrono::Duration::hours(1);

/// What the broker remembers about a compare-only request until it is decided.
#[derive(Clone)]
pub struct VerifyCtx {
    /// The candidate bytes (text as UTF-8). Held in memory only; never logged or audited.
    pub candidate: Arc<Zeroizing<Vec<u8>>>,
    /// Field to compare with.
    pub selector: FieldSelector,
    /// Where the candidate came from.
    pub source: VerifySource,
    /// More compares than allowed within the hour: the approver sees a warning.
    pub many_compares: bool,
}

impl std::fmt::Debug for VerifyCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyCtx")
            .field("selector", &self.selector.to_string())
            .field("source", &self.source.label())
            .finish_non_exhaustive()
    }
}

/// Removes control characters, caps the length and trims.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_owned()
}

impl VerifyCtx {
    /// What the approver sees (no candidate).
    #[must_use]
    pub fn info(&self, why: ApprovalReason) -> VerifyInfo {
        let source = match &self.source {
            VerifySource::File { path } => VerifySource::File { path: clean(path, 300) },
            VerifySource::Command { command } => {
                VerifySource::Command { command: clean(command, 300) }
            }
            other => other.clone(),
        };
        VerifyInfo {
            field: self.selector.to_string(),
            source,
            many_compares: self.many_compares || why == ApprovalReason::ManyCompares,
        }
    }

    /// Audit text: source kind and field (never the candidate).
    #[must_use]
    pub fn audit_label(&self) -> String {
        format!("field={} source={}", self.selector, self.source.label())
    }
}

/// Parameters of [`Inner::verify_secret`].
pub struct VerifyArgs {
    /// Item reference.
    pub item: Option<String>,
    /// Grant to use.
    pub grant: Option<GrantId>,
    /// Field name.
    pub field: String,
    /// Value to compare; never logged.
    pub candidate: SecretValue,
    /// The candidate is base64 binary.
    pub binary: bool,
    /// Where the candidate came from.
    pub source: VerifySource,
    /// Reason shown to the approver.
    pub reason: String,
    /// Block until decided.
    pub wait: bool,
}

impl std::fmt::Debug for VerifyArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyArgs")
            .field("item", &self.item)
            .field("grant", &self.grant)
            .field("field", &self.field)
            .field("binary", &self.binary)
            .finish_non_exhaustive()
    }
}

/// Compares per agent, item and field within the last hour (in memory; a restart resets it).
#[derive(Default)]
pub struct VerifyLog(Mutex<HashMap<String, Vec<DateTime<Utc>>>>);

impl std::fmt::Debug for VerifyLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyLog").finish_non_exhaustive()
    }
}

impl VerifyLog {
    /// A poisoned lock is still used.
    fn m(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<DateTime<Utc>>>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Rate limit key.
    fn key(agent: AgentId, account: &AccountId, item: Uuid, sel: &FieldSelector) -> String {
        format!("{agent}/{account}/{item}/{sel}")
    }
    /// Number of compares within the window; drops older ones.
    fn count(&self, key: &str, now: DateTime<Utc>) -> usize {
        let mut m = self.m();
        let Some(v) = m.get_mut(key) else { return 0 };
        v.retain(|t| now - *t < RATE_WINDOW);
        v.len()
    }
    /// Counts a compare.
    fn record(&self, key: String, now: DateTime<Utc>) {
        let mut m = self.m();
        m.retain(|_, v| v.last().is_some_and(|t| now - *t < RATE_WINDOW));
        m.entry(key).or_default().push(now);
    }
    /// Restarts the window.
    fn clear(&self, key: &str) {
        self.m().remove(key);
    }
}

/// Random per-process key, so tags are useless outside this process.
fn mac_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        use rand::Rng;
        let mut k = [0u8; 32];
        rand::rng().fill_bytes(&mut k);
        k
    })
}

/// Tag under the process key.
fn tag(bytes: &[u8]) -> [u8; 32] {
    tag_with(mac_key(), bytes)
}

/// HMAC-SHA256 of `bytes` under `key`.
fn tag_with(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    m.update(bytes);
    m.finalize().into_bytes().into()
}

/// Constant-time equality of two byte strings of any lengths (see the module docs).
pub(crate) fn equal_ct(a: &[u8], b: &[u8]) -> bool {
    tag(a).ct_eq(&tag(b)).into()
}

impl Inner {
    /// `verify_secret`: covered by a live grant, otherwise a compare-only approval.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub async fn verify_secret(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        a: VerifyArgs,
    ) -> Response {
        let selector: FieldSelector = match a.field.trim().parse() {
            Ok(s) => s,
            Err(e) => return bad(format!("invalid field selector: {e}")),
        };
        if matches!(selector, FieldSelector::All | FieldSelector::SshSign | FieldSelector::Passkey)
            || selector.touches_agent_field()
        {
            return bad(
                "a compare needs one readable field (not `*`, ssh.sign, passkey or agent_*)",
            );
        }
        let max_att = self.cfg().limits.attachment_max_bytes;
        let candidate: Zeroizing<Vec<u8>> = if a.binary {
            use base64::Engine as _;
            if !selector.is_attachment() {
                return bad("a binary candidate can only be compared with an attachment");
            }
            match base64::engine::general_purpose::STANDARD.decode(a.candidate.expose()) {
                Ok(b) => Zeroizing::new(b),
                Err(_) => return bad("the binary candidate is not valid base64"),
            }
        } else {
            Zeroizing::new(a.candidate.expose().as_bytes().to_vec())
        };
        if candidate.is_empty() {
            return bad("the candidate is empty");
        }
        let limit = if selector.is_attachment() {
            usize::try_from(max_att).unwrap_or(usize::MAX)
        } else {
            MAX_CANDIDATE_BYTES
        };
        if candidate.len() > limit {
            return bad(format!("the candidate is too large (limit {limit} bytes)"));
        }
        if self.cfg().policy.require_reason && a.reason.trim().is_empty() {
            return bad("a reason is required");
        }
        let item = match (&a.item, a.grant) {
            (Some(i), _) => i.clone(),
            (None, Some(g)) => match self
                .store
                .grant(g)
                .ok()
                .flatten()
                .filter(|g| g.agent_id == agent_id && g.kind != GrantKind::Exec)
            {
                Some(g) => g.item.item_ref.to_string(),
                None => {
                    return crate::access::rejected(
                        sesa_core::policy::GrantRejection::UnknownGrant,
                    );
                }
            },
            (None, None) => return bad("give `item` (or a grant handle) to compare with"),
        };
        let mapping = match EnvName::new("SESA_VERIFY").and_then(|t| {
            Mapping::new(vec![MappingEntry { target: t, selector: selector.clone() }])
        }) {
            Ok(m) => m,
            Err(e) => return bad(e.to_string()),
        };
        let args = AccessArgs {
            item: Some(item.clone()),
            mapping: String::new(),
            reason: a.reason.clone(),
            mode: AccessMode::Verify,
            wait: a.wait,
            command: None,
            dry_run: false,
            grant: None,
            hint: None,
            parts: Vec::new(),
            renders: Vec::new(),
            helper: None,
        };
        let p = match self.prepare_with(agent_id, caller, args, &item, Some(mapping)).await {
            Ok(p) => p,
            Err(r) => {
                if let Response::AccessDenied { reason } = &r {
                    self.audit_denied(agent_id, caller, None, reason);
                }
                return match r {
                    Response::Error { code: ErrorCode::NotFound, message } => err(
                        ErrorCode::NotFound,
                        format!(
                            "{message} (nothing was compared; request_access with the same item \
                             lets the user pick the item)"
                        ),
                    ),
                    other => other,
                };
            }
        };
        let vctx = VerifyCtx {
            candidate: Arc::new(candidate),
            selector: selector.clone(),
            source: a.source.clone(),
            many_compares: false,
        };
        let key = VerifyLog::key(agent_id, &p.account, p.summary.id, &selector);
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
        let over_limit =
            self.verify_log.count(&key, now) >= cfg.policy.verify_max_per_hour as usize;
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
        if over_limit && matches!(decision, Decision::Allow { .. }) {
            decision = Decision::NeedApproval { why: ApprovalReason::ManyCompares };
        }
        // A live grant covers the compare; the item policy or the grant may still ask for a
        // fresh confirmation of this use (I1).
        let mut confirm = None;
        if let Decision::Allow { grant_id } = decision
            && let Some(ci) = self.confirm_needed(&p.backend, p.summary.id, grant_id).await
        {
            confirm = Some(ci);
            decision = Decision::NeedApproval { why: ApprovalReason::ConfirmUse };
        }
        match decision {
            Decision::Allow { grant_id } => {
                let r = self
                    .serve_verify(
                        &p.backend, &p.summary, agent, grant_id, &vctx, caller, &p.account,
                    )
                    .await;
                drop(op);
                r
            }
            Decision::Deny { why } => {
                drop(op);
                self.audit_denied(agent_id, caller, Some(&p.summary.name), deny_text(why));
                Response::AccessDenied { reason: deny_text(why).to_owned() }
            }
            Decision::NeedApproval { why } => {
                drop(op);
                let wait = a.wait;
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
                    verify: Some(Box::new(VerifyCtx { many_compares: over_limit, ..vctx })),
                    confirm,
                    item_hosts: Vec::new(),
                    passkey: None,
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

    /// Reads the stored value, compares, records the use and audits. Called with the operation
    /// lock held and after the policy (grant or approval) allowed the compare.
    #[expect(
        clippy::too_many_arguments,
        reason = "the resolved item, agent, grant and caller of one compare"
    )]
    pub(crate) async fn serve_verify(
        &self,
        backend: &Arc<dyn VaultBackend>,
        summary: &ItemSummary,
        mut agent: sesa_core::model::Agent,
        grant_id: GrantId,
        v: &VerifyCtx,
        caller: &CallerContext,
        account: &AccountId,
    ) -> Response {
        let key = VerifyLog::key(agent.id, account, summary.id, &v.selector);
        let outcome: Result<bool, BackendError> = if v.selector.is_attachment() {
            let max = self.cfg().limits.attachment_max_bytes;
            backend
                .read_attachment(summary.id, &v.selector, max)
                .await
                .map(|stored| equal_ct(&stored, &v.candidate))
        } else {
            use secrecy::ExposeSecret;
            backend.read_fields(summary.id, std::slice::from_ref(&v.selector)).await.and_then(
                |mut vals| match vals.pop() {
                    Some((_, s)) => Ok(equal_ct(s.expose_secret().as_bytes(), &v.candidate)),
                    None => Err(BackendError::Internal("no value returned".into())),
                },
            )
        };
        let now = self.clock.now();
        let agent_id = agent.id;
        let audit = |detail: String, grant: Option<GrantId>| {
            let mut ev = self.ev(AuditKind::SecretVerified);
            ev.agent_id = Some(agent_id);
            ev.grant_id = grant;
            ev.item = Some(summary.name.clone());
            ev.caller = Some(caller.summary());
            ev.detail = Some(detail);
            self.audit.record(ev);
        };
        let matched = match outcome {
            Ok(m) => m,
            Err(e) => {
                audit(format!("outcome=error {}", v.audit_label()), Some(grant_id));
                return match e {
                    BackendError::FieldUnavailable { field, reason } => Response::AccessDenied {
                        reason: format!("field \"{field}\" {reason} on item \"{}\"", summary.name),
                    },
                    e => backend_err(&e),
                };
            }
        };
        if v.many_compares {
            // The approver confirmed the warning: the window starts again.
            self.verify_log.clear(&key);
        }
        self.verify_log.record(key, now);
        let Ok(Some(mut grant)) = self.store.grant(grant_id) else {
            return err(ErrorCode::NotFound, "grant vanished");
        };
        sesa_core::policy::apply_access(&mut agent, &mut grant, now);
        if let Err(e) = self.store.put_agent(&agent).and_then(|()| self.store.put_grant(&grant)) {
            return internal(&e);
        }
        audit(
            format!(
                "outcome={} {}{}",
                if matched { "match" } else { "no_match" },
                v.audit_label(),
                // The compare limit was exceeded and an approver confirmed the warning.
                if v.many_compares { " many_compares=1" } else { "" }
            ),
            Some(grant.id),
        );
        if grant.status == sesa_core::model::GrantStatus::Consumed {
            let _ = self.events.send(sesa_ipc::proto::Event::GrantChanged {
                grant_id: grant.id,
                status: grant.status,
            });
        }
        Response::Verified {
            result: if matched { VerifyResult::Match } else { VerifyResult::NoMatch },
            grant_id: Some(grant.id),
            item_name: Some(summary.name.clone()),
            secret_id: Some(secret_id_of(&grant)).filter(|s| !s.is_empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equality_is_exact_for_any_length() {
        assert!(equal_ct(b"s3cret", b"s3cret"));
        assert!(!equal_ct(b"s3cret", b"s3cre"));
        assert!(!equal_ct(b"s3cret", b"s3cret\n"));
        assert!(!equal_ct(b"", b"x"));
        assert!(equal_ct(b"", b""));
        let big = vec![7u8; 100_000];
        assert!(equal_ct(&big, &big.clone()));
    }

    #[test]
    fn rate_window_prunes() {
        let log = VerifyLog::default();
        let t0 = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        for i in 0..3 {
            log.record("k".into(), t0 + chrono::Duration::minutes(i));
        }
        assert_eq!(log.count("k", t0 + chrono::Duration::minutes(5)), 3);
        // A compare exactly one hour old no longer counts.
        assert_eq!(log.count("k", t0 + chrono::Duration::minutes(61)), 1);
        assert_eq!(log.count("k", t0 + chrono::Duration::minutes(130)), 0);
        log.record("k".into(), t0);
        log.clear("k");
        assert_eq!(log.count("k", t0), 0);
    }

    /// Known answer computed with Python `hmac`.
    #[test]
    fn tag_known_answer() {
        let hex = tag_with(&[9; 32], b"sesa verify").iter().fold(String::new(), |mut s, b| {
            let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
            s
        });
        assert_eq!(hex, "4948a7a134ff6eaacae98e05fcdc513b7f636bb4205710dbb2b9df64f210dd2b");
    }
}
