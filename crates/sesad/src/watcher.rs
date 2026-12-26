//! Per-account vault event watcher: keeps the caches in step with the vault and revokes the
//! grants of an item that was deleted in the vault. (The grant mirror that used to live here
//! was removed by ADR 0039: grants are stored locally and signed, the vault is not their
//! database any more.)

use std::sync::Arc;

use sesa_backend::{BackendEvent, VaultBackend};
use sesa_core::ids::AccountId;
use sesa_ipc::proto::Event;

use crate::Inner;

impl Inner {
    pub fn spawn_watcher(self: &Arc<Self>, account: AccountId, backend: Arc<dyn VaultBackend>) {
        let me = self.clone();
        let acc = account.clone();
        let mut rx = backend.subscribe();
        let h = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(BackendEvent::ItemChanged(id)) => {
                        me.hosts.invalidate();
                        me.refresh_secrets(&acc).await;
                        if me.grantkeys.is_key_item(&acc, id) {
                            me.grant_keys_refresh(&acc).await;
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
                            me.revoke_grant(g.id, "vault");
                        }
                    }
                    Ok(BackendEvent::Locked | BackendEvent::LoggedOut) => {
                        me.grant_keys_drop(&acc);
                        let _ = me.events.send(Event::LockStateChanged {
                            account: acc.clone(),
                            status: backend.status().await,
                        });
                    }
                    Ok(BackendEvent::FullSyncRequired)
                    | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        me.hosts.invalidate();
                        me.refresh_secrets(&acc).await;
                        if me.store.has_keys(acc.as_str()) {
                            me.grant_keys_refresh(&acc).await;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        self.accounts.set_watcher(account, h);
    }
}
