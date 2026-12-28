//! Periodic maintenance: signing keys of unlocked accounts, expire grants, report lapsed leases
//! once, prune old records.

use std::sync::Arc;

use chrono::Duration;
use sesa_core::model::{AuditKind, GrantStatus};
use sesa_ipc::proto::Event;

use crate::Inner;

/// Consumed grants are deleted this long after their last use.
const PRUNE_CONSUMED_AFTER: Duration = Duration::hours(1);
/// Resolved approval records are kept this long for late `WaitDecision` calls.
const KEEP_RESOLVED: Duration = Duration::minutes(10);

impl Inner {
    /// One maintenance pass.
    pub async fn sweep(self: &Arc<Self>) {
        self.sweep_sessions();
        self.grant_keys_sync().await;
        let _op = self.op_lock.lock().await;
        let now = self.clock.now();
        let mut grants = self.store.active_grants().unwrap_or_default();
        for id in sesa_core::policy::expire_sweep(&mut grants, now) {
            let Some(g) = grants.iter().find(|g| g.id == id) else {
                continue;
            };
            if self.store.put_grant(g).is_err() {
                continue;
            }
            let mut ev = self.ev(AuditKind::LeaseExpired);
            ev.agent_id = Some(g.agent_id);
            ev.grant_id = Some(id);
            ev.item = Some(g.item.display_name.clone());
            ev.detail = Some("grant expired".into());
            self.audit.record(ev);
            let _ = self
                .events
                .send(Event::GrantChanged { grant_id: id, status: GrantStatus::Expired });
        }
        let agents = self.store.agents().unwrap_or_default();
        {
            let mut logged =
                self.lease_logged.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for a in &agents {
                if now >= a.lease_expires_at {
                    if logged.insert(a.id) {
                        let mut ev = self.ev(AuditKind::LeaseExpired);
                        ev.agent_id = Some(a.id);
                        ev.detail = Some("agent lease expired".into());
                        self.audit.record(ev);
                    }
                } else {
                    logged.remove(&a.id);
                }
            }
        }
        for g in self.store.all_grants().unwrap_or_default() {
            let done = g.status == GrantStatus::Consumed
                && g.last_access_at.is_some_and(|t| now - t > PRUNE_CONSUMED_AFTER);
            if done {
                let _ = self.store.delete_grant(g.id);
            }
        }
        self.broker.prune(now, KEEP_RESOLVED);
        self.vault.prune(now);
        self.pair_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, t| t.elapsed() < std::time::Duration::from_secs(60));
    }
}
