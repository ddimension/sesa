//! Attribution of callers that carry no agent identity (ssh-agent, credential helpers).
//!
//! A registered agent whose binding (or project) matches the caller wins; otherwise the caller
//! is attributed to a built-in pseudo agent (`ssh client`, `docker client`, `git client`),
//! created on first use. Pseudo agents have no token and no key, so they cannot authenticate
//! over IPC; their lease is refreshed on every request.

use sesa_core::ids::AgentId;
use sesa_core::model::{Agent, AgentAuthKind, Bindings, CallerContext};
use sesa_core::token::TokenHash;

use crate::Inner;

/// `Agent::agent_type` values of the built-in pseudo agents.
pub const PSEUDO_TYPES: [&str; 3] = ["ssh-client", "docker-client", "git-client"];

/// True for the built-in pseudo agents.
pub fn is_pseudo(a: &Agent) -> bool {
    a.agent_type
        .as_deref()
        .is_some_and(|t| PSEUDO_TYPES.contains(&t))
}

impl Inner {
    /// A registered agent whose binding or project matches the caller (the most specific wins).
    pub(crate) fn registered_agent_for(&self, caller: &CallerContext) -> Option<Agent> {
        let mut best: Option<(usize, Agent)> = None;
        for a in self.store.agents().ok()? {
            if is_pseudo(&a) {
                continue;
            }
            let bound = !a.bindings.is_empty() || a.project.is_some();
            let project_ok = a.project.as_ref().is_none_or(|p| {
                caller
                    .cwd
                    .as_ref()
                    .is_some_and(|c| sesa_platform::fs::path_starts_with(c, p))
            });
            if bound && project_ok && a.bindings.matches(caller) {
                let weight = a
                    .bindings
                    .cwd_prefix
                    .as_ref()
                    .or(a.project.as_ref())
                    .map_or(0, |p| p.components().count());
                if best.as_ref().is_none_or(|(w, _)| weight > *w) {
                    best = Some((weight, a));
                }
            }
        }
        best.map(|(_, a)| a)
    }

    /// The built-in pseudo agent of `agent_type` (created on first use). `host` is the relay
    /// host of a remote caller (ADR 0022): each relay host gets its own pseudo agent bound to
    /// that host (`ssh client@build-1`), local callers share the unbound one.
    pub(crate) async fn pseudo_agent(
        &self,
        agent_type: &str,
        name: &str,
        host: Option<&str>,
    ) -> Option<Agent> {
        let _g = self.ssh.pseudo.lock().await;
        if let Some(a) = self.store.agents().ok()?.into_iter().find(|a| {
            a.agent_type.as_deref() == Some(agent_type) && a.bindings.host.as_deref() == host
        }) {
            return Some(a);
        }
        let name = host.map_or_else(|| name.to_owned(), |h| format!("{name}@{h}"));
        let now = self.clock.now();
        let secs = 3600;
        let a = Agent {
            id: AgentId::new(),
            display_name: name,
            renew_interval_secs: secs,
            token_hash: None::<TokenHash>,
            lease_expires_at: now + chrono::Duration::seconds(3600),
            created_at: now,
            bindings: Bindings {
                host: host.map(str::to_owned),
                ..Bindings::default()
            },
            auth: AgentAuthKind::BearerToken,
            project: None,
            agent_type: Some(agent_type.to_owned()),
            scope: Default::default(),
            relay: None,
            remote_trust: None,
        };
        self.store.put_agent(&a).ok()?;
        Some(a)
    }
}
