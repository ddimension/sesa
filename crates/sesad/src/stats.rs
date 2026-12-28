//! Incremental counters for the status report, derived from the audit log.
//!
//! The audit log is a JSON-lines file ([`crate::audit`]). Scanning it on every refresh would
//! cost O(history); instead every recorded event is classified once and added to a per-minute
//! bucket (at most 7 days + 1 minute are kept, so memory is bounded by 10 081 small arrays).
//! At start the file is read backwards from its end until it is older than the longest window,
//! so a restart does not lose the counters. A query sums at most the buckets of the window.
//!
//! Resolution: a window starts at the beginning of the minute `now - window` falls into, so
//! it may include up to one minute more than asked, never less.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use sesa_core::ids::AgentId;
use sesa_core::model::{AuditEvent, AuditKind};
use sesa_ipc::proto::{CountersReport, DeliveryCounts, ProblemCounts, StatusWindow};

/// Longest window (and retention) in seconds.
const RETENTION_SECS: i64 = 7 * 24 * 3600;
/// Read size when scanning the audit file backwards.
const CHUNK: u64 = 256 * 1024;

/// What an audit event counts as. One event may count as several (`Files` with `Access`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Class {
    /// Secret access.
    Access,
    /// Command run with secrets.
    Run,
    /// SSH signature.
    SshSign,
    /// Vault API request.
    VaultApi,
    /// Credential helper request.
    CredentialHelper,
    /// Verification.
    Verify,
    /// Send.
    Send,
    /// File access.
    Files,
    /// Denied request.
    Denied,
    /// Approval timed out.
    TimedOut,
    /// Error.
    Errors,
    /// Relay bypass.
    RelayBypass,
    /// Mirror failure (legacy).
    MirrorFailed,
    /// Rate limited.
    RateLimited,
}

/// Number of [`Class`] variants.
const N_CLASSES: usize = 14;

/// Value of `key=value` in a free-form audit detail (first whitespace-separated match).
fn token<'a>(detail: &'a str, key: &str) -> Option<&'a str> {
    detail.split_whitespace().find_map(|w| w.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
}

/// Classifies one audit event (see the table in `docs/design/interfaces.md`).
#[must_use]
pub fn classify(ev: &AuditEvent) -> Vec<Class> {
    let d = ev.detail.as_deref().unwrap_or("");
    let outcome = token(d, "outcome");
    match ev.kind {
        AuditKind::AccessAllowed => {
            let mut v = Vec::new();
            match token(d, "mode") {
                Some("helper" | "vault_api") => return v,
                Some("exec") => v.push(Class::Run),
                _ if d.starts_with("capture_command") => v.push(Class::Run),
                _ => v.push(Class::Access),
            }
            if token(d, "files").and_then(|n| n.parse::<u32>().ok()) > Some(0) {
                v.push(Class::Files);
            }
            v
        }
        AuditKind::AccessDenied | AuditKind::ApprovalDenied | AuditKind::UseDenied => {
            vec![Class::Denied]
        }
        AuditKind::ApprovalTimedOut => vec![Class::TimedOut],
        AuditKind::SshSign => match outcome {
            Some("signed") => vec![Class::SshSign],
            Some("denied" | "denied_by_policy" | "unknown_key") => vec![Class::Denied],
            Some("timed_out") => vec![Class::TimedOut],
            _ => vec![Class::Errors],
        },
        AuditKind::VaultApiRead => match outcome {
            Some("read") => vec![Class::VaultApi],
            // denied / timed out reads are counted by the access and approval events
            Some("error") => vec![Class::Errors],
            _ => Vec::new(),
        },
        AuditKind::CredentialHelper => match (token(d, "op"), outcome) {
            (Some("get"), Some("found")) => vec![Class::CredentialHelper],
            (_, Some("denied")) => vec![Class::Denied],
            (_, Some("error" | "config_error" | "store_failed")) => vec![Class::Errors],
            _ => Vec::new(),
        },
        AuditKind::SecretVerified => match outcome {
            Some("match" | "no_match") => {
                let mut v = vec![Class::Verify];
                if token(d, "many_compares") == Some("1") {
                    v.push(Class::RateLimited);
                }
                v
            }
            Some("error") => vec![Class::Errors],
            _ => Vec::new(),
        },
        AuditKind::SendCreated => vec![Class::Send],
        AuditKind::RelayBypassRejected => vec![Class::RelayBypass],
        AuditKind::MirrorFailed => vec![Class::MirrorFailed],
        _ => Vec::new(),
    }
}

/// True for the classes that deliver something to an agent (they set "last access").
const fn is_delivery(c: Class) -> bool {
    matches!(
        c,
        Class::Access
            | Class::Run
            | Class::SshSign
            | Class::VaultApi
            | Class::CredentialHelper
            | Class::Verify
    )
}

/// Buckets and last access times.
#[derive(Debug, Default)]
struct Inner {
    /// Minute (unix seconds / 60) -> counts per class.
    buckets: BTreeMap<i64, [u32; N_CLASSES]>,
    /// Last delivery per agent.
    last_access: HashMap<AgentId, DateTime<Utc>>,
}

impl Inner {
    /// Counts one event.
    fn add(&mut self, ev: &AuditEvent) {
        let classes = classify(ev);
        if classes.is_empty() {
            return;
        }
        let b =
            self.buckets.entry(ev.timestamp.timestamp().div_euclid(60)).or_insert([0; N_CLASSES]);
        for c in &classes {
            b[*c as usize] = b[*c as usize].saturating_add(1);
        }
        if let Some(a) = ev.agent_id
            && classes.iter().copied().any(is_delivery)
        {
            let e = self.last_access.entry(a).or_insert(ev.timestamp);
            if ev.timestamp > *e {
                *e = ev.timestamp;
            }
        }
    }

    /// Drops data older than the retention.
    fn prune(&mut self, now: DateTime<Utc>) {
        let keep_from = (now.timestamp() - RETENTION_SECS).div_euclid(60);
        self.buckets = self.buckets.split_off(&keep_from);
        let cutoff = now - Duration::seconds(RETENTION_SECS);
        self.last_access.retain(|_, t| *t >= cutoff);
    }
}

/// Counters over the last 7 days of the audit log.
#[derive(Debug, Default)]
pub struct Stats {
    /// Lock-protected counters.
    inner: Mutex<Inner>,
}

impl Stats {
    /// A poisoned lock is still used.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Builds the counters from the end of the audit file (events of the last 7 days).
    #[must_use]
    pub fn load(path: &Path, now: DateTime<Utc>) -> Self {
        let stats = Self::default();
        let cutoff = now - Duration::seconds(RETENTION_SECS);
        {
            let mut inner = stats.lock();
            for ev in events_since(path, cutoff) {
                inner.add(&ev);
            }
            inner.prune(now);
        }
        stats
    }

    /// Adds a freshly recorded event.
    pub fn record(&self, ev: &AuditEvent) {
        let mut inner = self.lock();
        inner.add(ev);
        // Keep the map bounded without pruning on every event.
        #[expect(clippy::cast_possible_truncation, reason = "constant 10 200 fits any usize")]
        let max_buckets = (RETENTION_SECS / 60 + 120) as usize;
        if inner.buckets.len() > max_buckets {
            inner.prune(ev.timestamp);
        }
    }

    /// Last delivery to `agent` (within the retention).
    pub fn last_access(&self, agent: AgentId) -> Option<DateTime<Utc>> {
        self.lock().last_access.get(&agent).copied()
    }

    /// Counters of `window` ending at `now`.
    pub fn counters(&self, window: StatusWindow, now: DateTime<Utc>) -> CountersReport {
        let since_min = (now.timestamp() - window.secs()).div_euclid(60);
        let mut t = [0u64; N_CLASSES];
        {
            let inner = self.lock();
            for (_, b) in inner.buckets.range(since_min..) {
                for (i, n) in b.iter().enumerate() {
                    t[i] += u64::from(*n);
                }
            }
        }
        let g = |c: Class| t[c as usize];
        CountersReport {
            window,
            since: DateTime::from_timestamp(since_min * 60, 0).unwrap_or(now),
            deliveries: DeliveryCounts {
                access: g(Class::Access),
                run: g(Class::Run),
                ssh_sign: g(Class::SshSign),
                vault_api: g(Class::VaultApi),
                credential_helper: g(Class::CredentialHelper),
                verify: g(Class::Verify),
                send: g(Class::Send),
                files: g(Class::Files),
            },
            problems: ProblemCounts {
                denied: g(Class::Denied),
                timed_out: g(Class::TimedOut),
                errors: g(Class::Errors),
                relay_bypass_rejected: g(Class::RelayBypass),
                mirror_failed: g(Class::MirrorFailed),
                rate_limited: g(Class::RateLimited),
            },
        }
    }
}

/// Reads the events of the file's tail that are not older than `cutoff` (one hour of slack
/// for slightly unordered timestamps). Reads backwards in chunks, so the cost depends on the
/// size of the window, not on the history.
fn events_since(path: &Path, cutoff: DateTime<Utc>) -> Vec<AuditEvent> {
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return Vec::new();
    };
    let slack = cutoff - Duration::hours(1);
    let mut start = len;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let from = start.saturating_sub(CHUNK);
        #[expect(clippy::cast_possible_truncation, reason = "at most CHUNK (256 KiB)")]
        let len = (start - from) as usize;
        let mut chunk = vec![0u8; len];
        if f.seek(SeekFrom::Start(from)).is_err() || f.read_exact(&mut chunk).is_err() {
            break;
        }
        chunk.extend_from_slice(&buf);
        buf = chunk;
        start = from;
        if start == 0 {
            break;
        }
        // The first complete line of the buffer tells how far back we are.
        let first = buf
            .iter()
            .position(|b| *b == b'\n')
            .and_then(|i| buf.get(i + 1..))
            .and_then(|r| r.split(|b| *b == b'\n').next())
            .and_then(|l| serde_json::from_slice::<AuditEvent>(l).ok());
        if first.is_some_and(|e| e.timestamp < slack) {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if start > 0 {
        lines.next(); // partial first line
    }
    lines
        .filter_map(|l| serde_json::from_str::<AuditEvent>(l).ok())
        .filter(|e| e.timestamp >= cutoff)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn ev(kind: AuditKind, at: i64, detail: &str) -> AuditEvent {
        let mut e = AuditEvent::new(t(at), kind);
        e.detail = Some(detail.to_owned());
        e
    }

    fn day() -> StatusWindow {
        StatusWindow::Day
    }

    #[test]
    fn classifies_deliveries() {
        let c = |k, d: &str| classify(&ev(k, 0, d));
        assert_eq!(c(AuditKind::AccessAllowed, "targets=A mode=reveal files=0"), [Class::Access]);
        assert_eq!(c(AuditKind::AccessAllowed, "targets=A"), [Class::Access]);
        assert_eq!(
            c(AuditKind::AccessAllowed, "targets=A mode=exec files=2"),
            [Class::Run, Class::Files]
        );
        assert_eq!(
            c(AuditKind::AccessAllowed, "capture_command (exec grant) captures=1"),
            [Class::Run]
        );
        assert!(
            c(AuditKind::AccessAllowed, "targets=A mode=helper files=0").is_empty(),
            "not counted"
        );
        assert_eq!(c(AuditKind::SshSign, "outcome=signed fingerprint=x"), [Class::SshSign]);
        assert_eq!(
            c(AuditKind::CredentialHelper, "helper=git op=get target=h outcome=found"),
            [Class::CredentialHelper]
        );
        assert!(
            c(AuditKind::CredentialHelper, "helper=git op=store target=h outcome=stored")
                .is_empty(),
            "expected nothing"
        );
        assert_eq!(c(AuditKind::SecretVerified, "outcome=match field=password"), [Class::Verify]);
        assert_eq!(
            c(AuditKind::SecretVerified, "outcome=no_match many_compares=1"),
            [Class::Verify, Class::RateLimited]
        );
        assert_eq!(c(AuditKind::SendCreated, "send=1 kind=text"), [Class::Send]);
    }

    #[test]
    fn classifies_problems() {
        let c = |k, d: &str| classify(&ev(k, 0, d));
        assert_eq!(c(AuditKind::AccessDenied, "no grant"), [Class::Denied]);
        assert_eq!(c(AuditKind::ApprovalDenied, ""), [Class::Denied]);
        assert_eq!(c(AuditKind::ApprovalTimedOut, ""), [Class::TimedOut]);
        assert_eq!(c(AuditKind::SshSign, "outcome=denied_by_policy"), [Class::Denied]);
        assert_eq!(c(AuditKind::SshSign, "outcome=timed_out"), [Class::TimedOut]);
        assert_eq!(c(AuditKind::SshSign, "outcome=account is locked"), [Class::Errors]);
        assert_eq!(c(AuditKind::CredentialHelper, "op=get outcome=denied"), [Class::Denied]);
        assert_eq!(c(AuditKind::CredentialHelper, "op=get outcome=error"), [Class::Errors]);
        assert_eq!(c(AuditKind::SecretVerified, "outcome=error"), [Class::Errors]);
        assert_eq!(c(AuditKind::RelayBypassRejected, "x"), [Class::RelayBypass]);
        assert_eq!(c(AuditKind::MirrorFailed, "x"), [Class::MirrorFailed]);
        assert!(c(AuditKind::Unlocked, "x").is_empty(), "not counted");
    }

    #[test]
    fn windows_include_only_recent_events() {
        let s = Stats::default();
        s.record(&ev(AuditKind::AccessAllowed, 0, "mode=exec")); // 7 d ago
        s.record(&ev(AuditKind::AccessAllowed, 6 * 24 * 3600 - 600, "mode=exec")); // 1 d 10 min ago
        s.record(&ev(AuditKind::AccessAllowed, 7 * 24 * 3600 - 1800, "mode=exec")); // 30 min ago
        s.record(&ev(AuditKind::AccessDenied, 7 * 24 * 3600 - 60, "x")); // 1 min ago
        let now = t(7 * 24 * 3600);
        let h = s.counters(StatusWindow::Hour, now);
        assert_eq!(h.deliveries.run, 1);
        assert_eq!(h.problems.denied, 1);
        let d = s.counters(StatusWindow::Day, now);
        assert_eq!(d.deliveries.run, 1);
        let w = s.counters(StatusWindow::Week, now);
        assert_eq!(w.deliveries.run, 3);
        assert_eq!(w.window, StatusWindow::Week);
        // Everything is gone after the retention.
        assert_eq!(s.counters(day(), t(40 * 24 * 3600)).deliveries.run, 0);
    }

    #[test]
    fn last_access_tracks_deliveries_only() {
        let s = Stats::default();
        let a = AgentId::new();
        let mut e = ev(AuditKind::AccessAllowed, 10, "mode=exec");
        e.agent_id = Some(a);
        s.record(&e);
        let mut d = ev(AuditKind::AccessDenied, 99, "x");
        d.agent_id = Some(a);
        s.record(&d);
        assert_eq!(s.last_access(a), Some(t(10)));
        let mut later = ev(AuditKind::SshSign, 50, "outcome=signed");
        later.agent_id = Some(a);
        s.record(&later);
        assert_eq!(s.last_access(a), Some(t(50)));
    }

    #[test]
    fn load_reads_only_the_recent_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut text = String::new();
        // 20 000 old events (~3 MiB, more than one chunk), then 3 recent ones.
        for i in 0..20_000 {
            let e = ev(AuditKind::AccessAllowed, -30 * 24 * 3600 + i, "targets=OLD mode=exec");
            text.push_str(&serde_json::to_string(&e).unwrap());
            text.push('\n');
        }
        for i in 0..3 {
            let e = ev(AuditKind::AccessAllowed, 100 + i, "mode=exec");
            text.push_str(&serde_json::to_string(&e).unwrap());
            text.push('\n');
        }
        text.push_str("not json\n");
        std::fs::write(&path, text).unwrap();
        let s = Stats::load(&path, t(200));
        assert_eq!(s.counters(StatusWindow::Week, t(200)).deliveries.run, 3);
        // Missing file: empty counters.
        let s = Stats::load(&dir.path().join("none"), t(200));
        assert_eq!(s.counters(StatusWindow::Week, t(200)).deliveries.run, 0);
    }
}
