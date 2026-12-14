//! Trust levels of paired relays, laptop side (ADR 0018). The daemon decides from its own
//! record; nothing a relay reports changes the level.

use std::sync::Arc;

use sesa_core::config::DEFAULT_SHARED_MAX_GRANT_SECS;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AgentId;
use sesa_core::model::{Agent, AuditKind, CallerContext, RelayTrust};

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

    /// The per-agent trust override (ADR 0033), if the agent has one.
    pub(crate) fn agent_remote_trust(&self, agent: Option<AgentId>) -> Option<RelayTrust> {
        self.store
            .agent(agent?)
            .ok()
            .flatten()
            .and_then(|a| a.remote_trust)
    }

    /// Sets the authoritative trust fields of a remote caller from the stored relay record and,
    /// when `agent` is known, from the agent's own override (which wins over the relay).
    pub(crate) fn refresh_relay_trust(&self, caller: &mut CallerContext, agent: Option<AgentId>) {
        let over = self.agent_remote_trust(agent);
        self.refresh_relay_trust_with(caller, over);
    }

    /// [`Self::refresh_relay_trust`] with the override given (also for a choice the approver
    /// is making right now).
    fn refresh_relay_trust_with(&self, caller: &mut CallerContext, over: Option<RelayTrust>) {
        let Some(r) = caller.relay.as_mut() else {
            return;
        };
        let relay = self
            .relay_record(r.relay_id)
            .and_then(|a| a.relay)
            .and_then(|i| i.trust);
        let trust = over.or(relay);
        r.trust = trust;
        r.trust_override = over.is_some();
        r.shared_max_secs = (trust == Some(RelayTrust::Shared)).then(|| self.shared_max_secs());
    }

    /// Grant limit for a host binding that names a relay host: `Some` if requests of `agent`
    /// through that host are limited as shared (the relay is shared, or the agent is marked
    /// shared), `None` otherwise (also for a host that is no relay).
    pub(crate) fn shared_limit_for_host(&self, host: &str, agent: Option<AgentId>) -> Option<u64> {
        let agents = self.store.agents().ok()?;
        let mut relays = agents
            .iter()
            .filter_map(|a| a.relay.as_ref())
            .filter(|r| r.host == host)
            .peekable();
        relays.peek()?;
        let relay_shared = relays.any(|r| r.trust == Some(RelayTrust::Shared));
        let shared = match self.agent_remote_trust(agent) {
            Some(t) => t == RelayTrust::Shared,
            None => relay_shared,
        };
        shared.then(|| self.shared_max_secs())
    }

    /// Checks the approver's choice for a request that comes through a shared relay: duration
    /// and host binding. `Ok` for every other request. `agent` is the requesting agent (if it
    /// exists yet) and `choice` the override the approver sets with this decision.
    pub(crate) fn check_shared_choice(
        self: &Arc<Self>,
        caller: &CallerContext,
        agent: Option<AgentId>,
        choice: Option<RelayTrust>,
        duration: GrantDuration,
        host_binding: Option<&str>,
    ) -> Result<(), String> {
        let mut c = caller.clone();
        let over = choice.or_else(|| self.agent_remote_trust(agent));
        self.refresh_relay_trust_with(&mut c, over);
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

    /// Sets or clears (`None` = inherit) the trust override of an agent and audits it. The
    /// caller holds the operation lock. Relay records have their own level and are refused.
    pub(crate) fn store_remote_trust(
        &self,
        agent_id: AgentId,
        trust: Option<RelayTrust>,
    ) -> Result<(), (sesa_ipc::proto::ErrorCode, String)> {
        use sesa_ipc::proto::ErrorCode;
        let Some(mut agent) = self.store.agent(agent_id).ok().flatten() else {
            return Err((ErrorCode::NotFound, "no such agent".to_owned()));
        };
        if agent.relay.is_some() {
            return Err((
                ErrorCode::BadRequest,
                "this is a relay: change its level with `sesa agents set <relay> --relay-trust`"
                    .to_owned(),
            ));
        }
        let old = agent.remote_trust;
        if old == trust {
            return Ok(());
        }
        agent.remote_trust = trust;
        if let Err(e) = self.store.put_agent(&agent) {
            return Err((ErrorCode::Internal, e.to_string()));
        }
        let label = |t: Option<RelayTrust>| t.map_or("inherit", RelayTrust::as_str);
        let mut ev = self.ev(AuditKind::AgentRemoteTrustChanged);
        ev.agent_id = Some(agent_id);
        ev.detail = Some(format!("{} -> {}", label(old), label(trust)));
        self.audit.record(ev);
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
