//! Trust levels of paired relays, laptop side (ADR 0018). The daemon decides from its own
//! record; nothing a relay reports changes the level.

use std::sync::Arc;

use sesa_core::config::DEFAULT_SHARED_MAX_GRANT_SECS;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AgentId;
use sesa_core::model::{Agent, CallerContext, RelayTrust};

use crate::Inner;

/// Longest grant duration for a request through a shared relay, as text for refusals.
pub fn limit_text(max_secs: u64) -> String {
    if max_secs == 0 {
        "once".to_owned()
    } else {
        format!(
            "once or up to {}",
            sesa_core::duration::format_secs(max_secs)
        )
    }
}

/// Message for a refused durable grant through a shared relay.
pub fn refusal(host: &str, max_secs: u64) -> String {
    format!(
        "this relay ({host}) is shared: other users of its account can use the connection, so grants through it are limited to {} (`[relay] shared_max_grant`), bound to that host; change the trust level with `sesa agents set <relay> --relay-trust personal` if you are the only user",
        limit_text(max_secs)
    )
}

/// True if `d` is allowed for a shared relay with limit `max_secs`.
pub fn duration_ok(d: GrantDuration, max_secs: u64) -> bool {
    match d {
        GrantDuration::Once => true,
        GrantDuration::For(s) => s <= max_secs,
        GrantDuration::Unlimited => false,
    }
}

impl Inner {
    /// `[relay] shared_max_grant` in seconds.
    pub(crate) fn shared_max_secs(&self) -> u64 {
        self.cfg()
            .shared_max_grant_secs()
            .unwrap_or(DEFAULT_SHARED_MAX_GRANT_SECS)
    }

    /// The record of a paired relay.
    pub(crate) fn relay_record(&self, id: AgentId) -> Option<Agent> {
        self.store
            .agent(id)
            .ok()
            .flatten()
            .filter(|a| a.relay.is_some())
    }

    /// Sets the authoritative trust fields of a remote caller from the stored relay record.
    pub(crate) fn refresh_relay_trust(&self, caller: &mut CallerContext) {
        let Some(r) = caller.relay.as_mut() else {
            return;
        };
        let trust = self
            .relay_record(r.relay_id)
            .and_then(|a| a.relay)
            .and_then(|i| i.trust);
        r.trust = trust;
        r.shared_max_secs = (trust == Some(RelayTrust::Shared)).then(|| self.shared_max_secs());
    }

    /// Grant limit for a host binding that names a shared relay host (`None` = not shared).
    pub(crate) fn shared_limit_for_host(&self, host: &str) -> Option<u64> {
        self.store
            .agents()
            .ok()?
            .iter()
            .filter_map(|a| a.relay.as_ref())
            .any(|r| r.host == host && r.trust == Some(RelayTrust::Shared))
            .then(|| self.shared_max_secs())
    }

    /// Checks the approver's choice for a request that comes through a shared relay: duration
    /// and host binding. `Ok` for every other request.
    pub(crate) fn check_shared_choice(
        self: &Arc<Self>,
        caller: &CallerContext,
        duration: GrantDuration,
        host_binding: Option<&str>,
    ) -> Result<(), String> {
        let mut c = caller.clone();
        self.refresh_relay_trust(&mut c);
        let Some(r) = c.relay.as_ref().filter(|r| r.is_shared()) else {
            return Ok(());
        };
        let max = r.shared_max_secs.unwrap_or(0);
        let host = c.host.clone().unwrap_or_default();
        if !duration_ok(duration, max) {
            return Err(refusal(&host, max));
        }
        if host_binding.is_some_and(|h| h != host) {
            return Err(format!(
                "this relay ({host}) is shared: its grants stay bound to that host (no `*`, no other host)"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_against_the_limit() {
        assert!(duration_ok(GrantDuration::Once, 0));
        assert!(!duration_ok(GrantDuration::For(1), 0));
        assert!(duration_ok(GrantDuration::For(900), 900));
        assert!(!duration_ok(GrantDuration::For(901), 900));
        assert!(!duration_ok(GrantDuration::Unlimited, 3600));
    }

    #[test]
    fn refusal_names_host_limit_and_the_way_out() {
        let m = refusal("build-1", 900);
        assert!(m.contains("build-1") && m.contains("shared"), "{m}");
        assert!(m.contains("once or up to 15m"), "{m}");
        assert!(m.contains("--relay-trust personal"), "{m}");
        assert!(
            refusal("h", 0).contains("limited to once "),
            "{}",
            refusal("h", 0)
        );
    }
}
