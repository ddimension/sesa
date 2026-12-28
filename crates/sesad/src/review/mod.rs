//! Advisory review of approval requests (ADR 0037, package R1).
//!
//! Deterministic local rules compare what an agent says (reason, command) with what it asks for
//! (item hosts, environment variable names) and produce [`ReviewFinding`]s that the approval
//! UIs show. Findings never approve, deny or block anything, and the review never sees a secret
//! value: only the reason, the command line, host names of the item's URIs and the names of
//! the requested variables. Reason and command are untrusted agent text; messages quote at
//! most a short sanitized excerpt of them. [`llm`] adds an optional asynchronous review by a
//! local language model (package R2).

use sesa_core::config::ReviewAutoDeny;
use sesa_core::ids::RequestId;
use sesa_core::model::AccessMode;
use sesa_ipc::proto::{ReviewFinding, ReviewSeverity, ReviewSource, ReviewState};

use std::sync::Arc;

use crate::Inner;

pub mod llm;
mod rules;
mod shell;

/// Longest excerpt of agent-controlled text that a finding message may quote.
pub const MAX_EXCERPT: usize = 80;

/// Everything the review looks at (metadata only, never values).
#[derive(Debug, Clone, Default)]
pub struct ReviewInput<'a> {
    /// Reason given by the agent.
    pub reason: &'a str,
    /// Command line the agent wants to run, if it said so.
    pub command: Option<&'a str>,
    /// Host names of the item's URIs (lowercase); empty when the item has none or is unknown.
    pub item_hosts: &'a [String],
    /// Names of the environment variables of the mapping (or the item-less targets).
    pub env_names: &'a [String],
    /// Reveal or exec.
    pub mode: Option<AccessMode>,
    /// Command patterns of the live `ssh` / `ssh-su` grants of the requesting agent (S1b): an
    /// `ssh-su` request from an agent that can log in to the same account itself is a finding.
    pub agent_ssh_patterns: &'a [String],
    /// `ssh-session` with a template the agent wrote (ADR 0045): its canonical JSON.
    pub session_template: Option<&'a str>,
}

/// Runs the rules; the result is ordered by severity (high first) and has at most one finding
/// per code. Pure and cheap.
#[must_use]
pub fn assess(input: &ReviewInput<'_>) -> Vec<ReviewFinding> {
    rules::assess(input)
}

/// Finding codes for the audit log (`a,b`), never the messages.
#[must_use]
pub fn codes(findings: &[ReviewFinding]) -> String {
    findings.iter().map(|f| f.code.as_str()).collect::<Vec<_>>().join(",")
}

/// `; review=a,b` for an audit detail, empty without findings.
#[must_use]
pub fn audit_note(findings: &[ReviewFinding]) -> String {
    if findings.is_empty() { String::new() } else { format!("; review={}", codes(findings)) }
}

/// Invisible Unicode format characters that can hide or reorder text: zero-width and
/// direction marks (U+200B-200F), bidi embeddings and overrides (U+202A-202E), word joiner,
/// invisible operators and bidi isolates (U+2060-2069) and the byte order mark (U+FEFF).
pub(crate) const fn is_invisible_format(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// Makes agent-controlled text safe to quote: control characters and double quotes are
/// removed, whitespace runs collapse, and the result is cut at `max` characters.
#[must_use]
pub fn excerpt(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut n = 0usize;
    let mut space = false;
    for c in s.chars() {
        let c = if c.is_whitespace() { ' ' } else { c };
        if c.is_control() || is_invisible_format(c) || c == '"' || c == '\u{1}' {
            continue;
        }
        if c == ' ' {
            if space || out.is_empty() {
                continue;
            }
            space = true;
        } else {
            space = false;
        }
        if n >= max {
            out.push('…');
            break;
        }
        out.push(c);
        n += 1;
    }
    out.trim_end().to_owned()
}

/// Like [`excerpt`], but for a single token (path, host): characters outside a conservative
/// set become `?`, so that a sentence cannot be smuggled in as a "file name".
#[must_use]
pub fn token_excerpt(s: &str, max: usize) -> String {
    excerpt(s, max)
        .chars()
        .map(|c| if c.is_alphanumeric() || "._/~+@:=,-…[]".contains(c) { c } else { '?' })
        .collect()
}

/// Builds a finding.
pub(crate) fn finding(
    severity: ReviewSeverity,
    code: &str,
    message: impl Into<String>,
) -> ReviewFinding {
    ReviewFinding {
        source: ReviewSource::Rules,
        severity,
        code: code.to_owned(),
        message: message.into(),
        evidence: None,
    }
}

impl Inner {
    /// Findings of the enabled review (`[review] rules`); empty when it is off.
    pub(crate) fn review(&self, input: &ReviewInput<'_>) -> Vec<ReviewFinding> {
        if self.cfg().review.rules { assess(input) } else { Vec::new() }
    }

    /// `true` when `[review.llm] auto_deny = "high"` applies to these findings.
    pub(crate) fn would_auto_deny(&self, findings: &[ReviewFinding]) -> bool {
        self.cfg().review.llm.auto_deny == ReviewAutoDeny::High
            && findings.iter().any(|f| f.severity == ReviewSeverity::High)
    }

    /// State of the model review of a new request: `running` when the model will be asked.
    pub(crate) fn llm_state_for(&self, findings: &[ReviewFinding]) -> ReviewState {
        if self.cfg().review.llm.enabled && !self.would_auto_deny(findings) {
            ReviewState::Running
        } else {
            ReviewState::None
        }
    }

    /// After a request was announced: denies it when `auto_deny` applies, else starts the model
    /// review (`req` is only built when the model is asked). Findings never approve anything.
    pub(crate) fn review_followup(
        self: &Arc<Self>,
        id: RequestId,
        findings: &[ReviewFinding],
        state: ReviewState,
        req: Option<llm::LlmRequest>,
    ) {
        if let Some(r) = &req {
            // kept for the on-demand deep review
            self.broker.set_llm_req(id, r.clone());
        }
        if self.would_auto_deny(findings) {
            self.maybe_auto_deny(id, findings);
        } else if let (ReviewState::Running, Some(req)) = (state, req) {
            self.spawn_llm_review(id, req);
        }
    }

    /// Host names of the URIs of an item, for the host check; empty when unknown. Metadata
    /// only (the backend's cached item list), no values.
    pub(crate) async fn item_hosts(
        &self,
        account: &sesa_core::ids::AccountId,
        item: uuid::Uuid,
        command: Option<&str>,
    ) -> Vec<String> {
        // only a request with a command has anything to compare the hosts with
        if command.is_none_or(|c| c.trim().is_empty())
            || !(self.cfg().review.rules || self.cfg().review.llm.enabled)
        {
            return Vec::new();
        }
        let Some(e) = self.accounts.get(account) else {
            return Vec::new();
        };
        let Ok(metas) = e.backend.list_item_meta().await else {
            return Vec::new();
        };
        let mut hosts: Vec<String> = metas
            .iter()
            .filter(|m| m.id == item)
            .flat_map(|m| m.uris.iter())
            .filter_map(|u| crate::scope::uri_host(&u.uri))
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_strips_and_cuts() {
        assert_eq!(excerpt("a\u{0}b\nc  \"d\"\u{1b}[31m", 80), "ab c d[31m");
        let long = "x".repeat(200);
        let e = excerpt(&long, MAX_EXCERPT);
        assert_eq!(e.chars().count(), MAX_EXCERPT + 1);
        assert!(e.ends_with('…'));
        assert_eq!(excerpt("   ", 10), "");
        // invisible format characters (zero width, bidi overrides, BOM) are dropped
        assert_eq!(excerpt("a\u{200B}b\u{202E}c\u{2066}d\u{FEFF}e\u{2060}f\u{200F}", 80), "abcdef");
    }

    #[test]
    fn codes_and_audit_note() {
        let f = vec![
            finding(ReviewSeverity::High, "network_exfil", "m1"),
            finding(ReviewSeverity::Warn, "encoding", "m2"),
        ];
        assert_eq!(codes(&f), "network_exfil,encoding");
        assert_eq!(audit_note(&f), "; review=network_exfil,encoding");
        assert_eq!(audit_note(&[]), "");
    }
}
