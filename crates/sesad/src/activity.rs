//! In-memory connection activity for the status report: open connections and last request
//! time per agent and per paired relay. Lost on restart by design (it describes "now").

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use sesa_core::ids::AgentId;

use crate::Inner;

#[derive(Debug, Default, Clone)]
pub struct Entry {
    pub open: u32,
    pub last_seen: Option<DateTime<Utc>>,
    /// Desktop id reported by the relay on its last connection (unverified).
    pub reported_desktop: Option<String>,
    /// Container of the last connection of a local caller (summary, ADR 0031).
    pub container: Option<String>,
}

#[derive(Default)]
pub struct Activity {
    agents: Mutex<HashMap<AgentId, Entry>>,
    relays: Mutex<HashMap<AgentId, Entry>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Activity {
    pub fn agent(&self, id: AgentId) -> Entry {
        lock(&self.agents).get(&id).cloned().unwrap_or_default()
    }

    pub fn relay(&self, id: AgentId) -> Entry {
        lock(&self.relays).get(&id).cloned().unwrap_or_default()
    }

    /// Records a request on a connection.
    pub fn touch(&self, agent: Option<AgentId>, relay: Option<AgentId>, now: DateTime<Utc>) {
        if let Some(a) = agent {
            lock(&self.agents).entry(a).or_default().last_seen = Some(now);
        }
        if let Some(r) = relay {
            lock(&self.relays).entry(r).or_default().last_seen = Some(now);
        }
    }
}

/// Counts one open connection while alive.
pub struct ConnGuard {
    inner: Arc<Inner>,
    agent: Option<AgentId>,
    relay: Option<AgentId>,
}

impl ConnGuard {
    pub fn open(
        inner: &Arc<Inner>,
        agent: Option<AgentId>,
        relay: Option<AgentId>,
        reported_desktop: Option<String>,
        container: Option<String>,
    ) -> Self {
        let now = inner.clock.now();
        if let Some(a) = agent {
            let mut m = lock(&inner.activity.agents);
            let e = m.entry(a).or_default();
            e.open += 1;
            e.last_seen = Some(now);
            e.container = container;
        }
        if let Some(r) = relay {
            let mut m = lock(&inner.activity.relays);
            let e = m.entry(r).or_default();
            e.open += 1;
            e.last_seen = Some(now);
            if reported_desktop.is_some() {
                e.reported_desktop = reported_desktop;
            }
        }
        Self {
            inner: inner.clone(),
            agent,
            relay,
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let now = self.inner.clock.now();
        let a = &self.inner.activity;
        if let Some(id) = self.agent {
            let mut m = lock(&a.agents);
            let e = m.entry(id).or_default();
            e.open = e.open.saturating_sub(1);
            e.last_seen = Some(now);
        }
        if let Some(id) = self.relay {
            let mut m = lock(&a.relays);
            let e = m.entry(id).or_default();
            e.open = e.open.saturating_sub(1);
            e.last_seen = Some(now);
        }
    }
}
