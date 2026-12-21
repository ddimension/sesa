//! Grant mirror: writes one `agent_<name>_<grant uuid>` field per grant into vault items (forward direction) and
//! detects revocations made in Vaultwarden (reverse direction).

use std::sync::Arc;
use std::time::Duration;

use chrono::Offset;
use sesa_backend::{BackendError, BackendEvent, BackendStatus, VaultBackend};
use sesa_core::config::RevokeMode;
use sesa_core::grant_field::{
    FieldClass, GrantFieldDoc, GrantFieldValue, MAX_VALUE_CHARS, MirrorCheck, MirrorInput,
    check_mirror, classify_field, finished_to_prune, grant_field_name, parse_field_suffix,
    split_legacy,
};
use sesa_core::ids::{AccountId, GrantId};
use sesa_core::item_ref::ItemKey;
use sesa_core::model::{AuditKind, Grant, GrantStatus};
use sesa_ipc::proto::Event;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::Inner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// Grant created, changed, revoked, expired or consumed: always written.
    Created,
    Changed,
    /// Edited by an approver: like `Changed`, plus an `updated:` line (`ctx` = who).
    Updated,
    /// Access or renewal: `last_access`/`last_renew` updates are throttled.
    Access,
}

pub enum MirrorJob {
    Grant {
        id: GrantId,
        cause: Cause,
        ctx: Option<String>,
        attempt: u8,
    },
    Flush(oneshot::Sender<()>),
}

impl MirrorJob {
    pub fn grant(id: GrantId, cause: Cause) -> Self {
        Self::Grant {
            id,
            cause,
            ctx: None,
            attempt: 0,
        }
    }
    pub fn access(id: GrantId, ctx: String) -> Self {
        Self::Grant {
            id,
            cause: Cause::Access,
            ctx: Some(ctx),
            attempt: 0,
        }
    }
}

/// A missing `agent_*` field or grant block revokes only after a fresh server read this long
/// after the first observation (guards against stale caches).
pub const MISSING_CONFIRM_DELAY: Duration = Duration::from_secs(2);

/// Interval of the periodic reverse check (in addition to backend events).
pub const REVERSE_CHECK_INTERVAL: Duration = Duration::from_secs(300);

pub fn spawn_mirror_task(
    inner: Arc<Inner>,
    mut rx: mpsc::UnboundedReceiver<MirrorJob>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            match job {
                MirrorJob::Flush(done) => {
                    let _ = done.send(());
                }
                MirrorJob::Grant {
                    id,
                    cause,
                    ctx,
                    attempt,
                } => {
                    inner.mirror_one(id, cause, ctx, attempt).await;
                }
            }
        }
    })
}

fn item_uuid(g: &Grant) -> Option<Uuid> {
    match g.item.item_ref.item {
        ItemKey::Id(u) => Some(u),
        ItemKey::Name(_) => None,
    }
}

impl Inner {
    pub fn mirror(&self, job: MirrorJob) {
        let _ = self.mirror_tx.send(job);
    }

    pub(crate) async fn mirror_one(
        self: &Arc<Self>,
        id: GrantId,
        cause: Cause,
        ctx: Option<String>,
        attempt: u8,
    ) {
        let cfg = self.cfg();
        if !cfg.mirror.enabled {
            return;
        }
        let Ok(Some(grant)) = self.store.grant(id) else {
            return;
        };
        if !grant.kind.is_secret() {
            // Exec grants have no item to mirror into; compare-only grants (ADR 0019) are
            // not mirrored (the vault field format knows no compare-only grant).
            let _ = self.store.set_mirror(id, "not_mirrored", None);
            return;
        }
        let Some(item_id) = item_uuid(&grant) else {
            return;
        };
        let Ok(Some(agent)) = self.store.agent(grant.agent_id) else {
            return;
        };
        let info = self.store.mirror(id).ok().flatten();
        let prev_state = info
            .as_ref()
            .map_or("pending", |i| i.state.as_str())
            .to_owned();
        let now = self.clock.now();
        if cause == Cause::Access {
            if prev_state == "not_mirrored" {
                return;
            }
            let throttle = i64::try_from(cfg.mirror.effective_throttle(agent.renew_interval_secs))
                .unwrap_or(i64::MAX);
            if info
                .and_then(|i| i.written_at)
                .is_some_and(|w| (now - w).num_seconds() < throttle)
            {
                return;
            }
        }
        let Some(entry) = self.accounts.get(&grant.item.item_ref.account) else {
            let _ = self.store.set_mirror(id, "pending", None);
            return;
        };
        let backend = entry.backend;
        if backend.status().await != BackendStatus::Unlocked {
            let _ = self.store.set_mirror(id, "pending", None);
            return;
        }
        let res = self
            .write_mirror(
                &backend,
                &grant,
                &agent,
                item_id,
                cause,
                ctx.as_deref(),
                cfg.mirror.on_revoke,
            )
            .await;
        match res {
            Ok(()) => {
                let _ = self.store.set_mirror(id, "mirrored", Some(now));
            }
            Err(BackendError::Forbidden) => {
                let _ = self.store.set_mirror(id, "not_mirrored", None);
                if prev_state != "not_mirrored" {
                    let mut ev = self.ev(AuditKind::MirrorFailed);
                    ev.agent_id = Some(grant.agent_id);
                    ev.grant_id = Some(id);
                    ev.item = Some(grant.item.display_name.clone());
                    ev.detail = Some(
                        "item is read-only for this account; grant is valid but not mirrored"
                            .into(),
                    );
                    self.audit.record(ev);
                }
            }
            Err(BackendError::Conflict) if attempt < 3 => {
                let me = self.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    me.mirror(MirrorJob::Grant {
                        id,
                        cause,
                        ctx,
                        attempt: attempt + 1,
                    });
                });
            }
            Err(e) => {
                tracing::warn!(grant = %id, "mirror write failed (will retry): {e}");
                let _ = self.store.set_mirror(id, "pending", None);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_mirror(
        &self,
        backend: &Arc<dyn VaultBackend>,
        grant: &Grant,
        agent: &sesa_core::model::Agent,
        item_id: Uuid,
        cause: Cause,
        ctx: Option<&str>,
        on_revoke: RevokeMode,
    ) -> Result<(), BackendError> {
        let fields = backend.agent_fields(item_id).await?;
        // The grant's own field (`agent_<name>_<grant id>`); a legacy per-agent field
        // (`agent_<name>_<agent id>`, possibly several blocks) is migrated on this write.
        let own = fields
            .iter()
            .find(|(n, _)| parse_field_suffix(n).is_some_and(|(_, u)| u == grant.id.as_uuid()));
        if let Some((n, v)) = own
            && !matches!(classify_field(n, v), FieldClass::PerGrant { .. })
        {
            tracing::warn!(grant = %grant.id, "mirror field has an unknown format; not modified");
            return Ok(());
        }
        let legacy = fields.iter().find(|(n, v)| {
            matches!(classify_field(n, v), FieldClass::Legacy { agent: a } if a == agent.id)
        });
        let mut upserts: Vec<(String, String)> = Vec::new();
        let mut removes: Vec<String> = Vec::new();
        let mut legacy_parts: Vec<(GrantId, GrantFieldValue)> = Vec::new();
        if let Some((ln, lv)) = legacy {
            match GrantFieldDoc::parse(lv) {
                Ok(doc) => {
                    legacy_parts = split_legacy(&doc, agent);
                    removes.push(ln.clone());
                }
                Err(_) => {
                    tracing::warn!(grant = %grant.id, "legacy mirror field is unreadable; not migrated");
                }
            }
        }
        // Blocks of the other grants move into fields of their own, content preserved.
        for (gid, v) in &legacy_parts {
            let exists = fields
                .iter()
                .any(|(n, _)| parse_field_suffix(n).is_some_and(|(_, u)| u == gid.as_uuid()));
            if *gid != grant.id && !exists {
                upserts.push((grant_field_name(&agent.display_name, *gid), v.to_string()));
            }
        }
        let name = own.map_or_else(
            || grant_field_name(&agent.display_name, grant.id),
            |(n, _)| n.clone(),
        );
        if grant.status == GrantStatus::Revoked && on_revoke == RevokeMode::Remove {
            if own.is_some() {
                removes.push(name);
            }
        } else {
            let mut value = match own {
                Some((_, v)) => GrantFieldDoc::parse(v)
                    .ok()
                    .and_then(|d| d.blocks().first().cloned())
                    .unwrap_or_default(),
                None => legacy_parts
                    .iter()
                    .find(|(g, _)| *g == grant.id)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default(),
            };
            let input = MirrorInput {
                grant,
                agent,
                // A grant of a remote agent names the relay host it is bound to.
                host: grant
                    .bindings
                    .host
                    .as_deref()
                    .filter(|h| *h != sesa_core::model::HOST_ANY)
                    .or(self.hostname.as_deref()),
                offset: chrono::Local::now().offset().fix(),
                last_renew: if cause == Cause::Access {
                    grant.last_access_at
                } else {
                    None
                },
                last_access_ctx: ctx.filter(|_| cause != Cause::Updated),
            };
            value.apply(&input);
            if cause == Cause::Updated {
                value.set_updated(self.clock.now(), ctx.unwrap_or("approver"), input.offset);
                value.normalize();
                value.fit(MAX_VALUE_CHARS);
            }
            upserts.push((name, value.to_string()));
        }
        // Keep only the newest finished grant fields of this agent on the item.
        let mut after: Vec<(String, String)> = fields
            .iter()
            .filter(|(n, _)| !removes.contains(n) && !upserts.iter().any(|(u, _)| u == n))
            .cloned()
            .collect();
        after.extend(upserts.iter().cloned());
        removes.extend(finished_to_prune(&after, agent.id, grant.id));
        if upserts.is_empty() && removes.is_empty() {
            return Ok(());
        }
        backend
            .write_agent_fields(item_id, &upserts, &removes)
            .await
    }

    // ----- reverse direction -----

    pub fn spawn_watcher(self: &Arc<Self>, account: AccountId, backend: Arc<dyn VaultBackend>) {
        let me = self.clone();
        let acc = account.clone();
        let mut rx = backend.subscribe();
        let h = tokio::spawn(async move {
            let debounce = Arc::new(Debounce::default());
            loop {
                match rx.recv().await {
                    Ok(BackendEvent::ItemChanged(id)) => {
                        me.hosts.invalidate();
                        me.refresh_secrets(&acc).await;
                        if debounce.schedule(id) {
                            let (me, acc, debounce) = (me.clone(), acc.clone(), debounce.clone());
                            tokio::spawn(async move {
                                tokio::time::sleep(CHECK_DEBOUNCE).await;
                                debounce.done(id);
                                me.check_item(&acc, id).await;
                            });
                        }
                    }
                    Ok(BackendEvent::ItemDeleted(id)) => {
                        me.hosts.invalidate();
                        me.refresh_secrets(&acc).await;
                        let grants = me
                            .store
                            .active_grants_for_item(acc.as_str(), id)
                            .unwrap_or_default();
                        for g in grants {
                            me.revoke_grant(g.id, "vault", false);
                        }
                    }
                    Ok(BackendEvent::Locked | BackendEvent::LoggedOut) => {
                        let _ = me.events.send(Event::LockStateChanged {
                            account: acc.clone(),
                            status: backend.status().await,
                        });
                    }
                    Ok(BackendEvent::FullSyncRequired)
                    | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        me.hosts.invalidate();
                        me.refresh_secrets(&acc).await;
                        me.check_account(&acc).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        self.accounts.set_watcher(account, h);
    }

    /// Checks one item's active, mirrored grants against the vault's `agent_*` fields.
    pub async fn check_item(&self, account: &AccountId, item_id: Uuid) {
        let grants = self
            .store
            .active_grants_for_item(account.as_str(), item_id)
            .unwrap_or_default();
        let grants: Vec<Grant> = grants
            .into_iter()
            .filter(|g| {
                self.store
                    .mirror(g.id)
                    .ok()
                    .flatten()
                    .is_some_and(|m| m.state == "mirrored")
            })
            .collect();
        if grants.is_empty() {
            return;
        }
        let Some(entry) = self.accounts.get(account) else {
            return;
        };
        if entry.backend.status().await != BackendStatus::Unlocked {
            return;
        }
        let Ok(fields) = entry.backend.agent_fields(item_id).await else {
            return;
        };
        // A MISSING field or block may be a stale cache (sync lag, a half-applied push): it
        // only revokes after a fresh read from the server confirms it. An explicit
        // `status: revoked` revokes at once.
        let mut suspects: Vec<(Grant, sesa_core::model::Agent)> = Vec::new();
        for g in grants {
            let Ok(Some(agent)) = self.store.agent(g.agent_id) else {
                continue;
            };
            match check_mirror(&g, &agent, &fields) {
                MirrorCheck::StatusRevoked => {
                    self.revoke_grant(g.id, "vault", false);
                }
                MirrorCheck::FieldMissing | MirrorCheck::BlockMissing => {
                    suspects.push((g, agent));
                }
                MirrorCheck::Unreadable => {
                    tracing::warn!(grant = %g.id, "mirror field is unreadable; not treated as revocation");
                }
                MirrorCheck::Intact => {}
            }
        }
        if suspects.is_empty() {
            return;
        }
        tokio::time::sleep(MISSING_CONFIRM_DELAY).await;
        if entry.backend.status().await != BackendStatus::Unlocked {
            return;
        }
        // A fresh single-item read is enough (and cheap), no full sync.
        if let Err(e) = entry.backend.refresh_item(item_id).await {
            tracing::warn!("cannot confirm a missing grant block with a fresh read: {e}");
            return;
        }
        let Ok(fresh) = entry.backend.agent_fields(item_id).await else {
            return;
        };
        for (g, agent) in suspects {
            // The grant may have changed (revoked, expired) while we waited.
            let Ok(Some(cur)) = self.store.grant(g.id) else {
                continue;
            };
            if cur.status != GrantStatus::Active {
                continue;
            }
            match check_mirror(&cur, &agent, &fresh) {
                c if c.is_revocation() => {
                    self.revoke_grant(g.id, "vault", false);
                }
                MirrorCheck::Unreadable => {
                    tracing::warn!(grant = %g.id, "mirror field is unreadable; not treated as revocation");
                }
                _ => {
                    tracing::info!(grant = %g.id, "block was missing in the cache but is present after a fresh read; not revoked");
                }
            }
        }
    }

    pub async fn check_account(&self, account: &AccountId) {
        let mut items: Vec<Uuid> = self
            .store
            .active_grants()
            .unwrap_or_default()
            .iter()
            .filter(|g| &g.item.item_ref.account == account)
            .filter_map(item_uuid)
            .collect();
        items.sort();
        items.dedup();
        for i in items {
            self.check_item(account, i).await;
        }
    }

    /// Checks every account (periodic task and `Daemon::mirror_check_now`).
    pub async fn check_all(&self) {
        for (id, _) in self.accounts.all() {
            self.check_account(&id).await;
        }
    }
}

/// Window in which repeated `ItemChanged` events of one item are folded into a single reverse
/// check (a push, the following sync and our own mirror write usually report the same change).
/// The check runs at the end of the window, so it sees the final state.
const CHECK_DEBOUNCE: Duration = Duration::from_secs(2);

/// Set of items with a check already scheduled.
#[derive(Default)]
struct Debounce {
    pending: std::sync::Mutex<std::collections::HashSet<Uuid>>,
}

impl Debounce {
    /// `true` if the caller must schedule the check (no check is pending for `key` yet).
    fn schedule(&self, key: Uuid) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key)
    }

    fn done(&self, key: Uuid) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }
}

#[cfg(test)]
mod debounce_tests {
    use super::*;

    #[test]
    fn events_of_one_item_share_one_scheduled_check() {
        let d = Debounce::default();
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(d.schedule(a));
        assert!(!d.schedule(a));
        assert!(d.schedule(b));
        d.done(a);
        assert!(d.schedule(a));
    }
}
