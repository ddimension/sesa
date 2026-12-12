//! "Always confirm" (I1, ADR 0020): a live grant covers a request, but the item policy
//! (`sesa_policy`, `confirm: always`) or the grant (`confirm_each_use`) asks for a fresh,
//! light confirmation of this single use.
//!
//! The policy stays pure ([`sesa_core::policy`] only evaluates grants). After an `Allow` the
//! daemon asks [`Inner::confirm_needed`]; when it returns `Some`, the use becomes a pending
//! request with reason [`ApprovalReason::ConfirmUse`] and `confirm_use` set. Approving it
//! creates no grant and renews no lease: the request is re-evaluated and served with the
//! existing grant (a `once` grant is consumed only then). Denying it denies this use only.
//! The same gate is used by access, run, verify, ssh-sign, credential helpers and multi-part
//! requests; Sends always need an approval anyway.

use std::sync::Arc;

use sesa_backend::{BackendError, VaultBackend};
use sesa_core::ids::GrantId;
use sesa_core::item_policy::{ConfirmMode, ConfirmReason, ItemPolicy};
use sesa_ipc::proto::ConfirmUseInfo;
use uuid::Uuid;

use crate::Inner;

/// Whether the item policy text asks for a confirmation of every use. An unreadable format
/// version is ignored (like the other sesa fields); a garbled `confirm` value fails closed.
pub(crate) fn policy_confirms(raw: Option<&str>) -> bool {
    raw.and_then(ItemPolicy::parse)
        .is_some_and(|p| p.confirm == ConfirmMode::Always)
}

impl Inner {
    /// `Some` if using `grant_id` on item `item_id` needs a fresh confirmation.
    ///
    /// The item policy is read from the backend's decrypted cache, which follows the item
    /// revision (edits in Vaultwarden are picked up on sync), so nothing else is cached here.
    /// A backend error other than "not found" fails closed (the confirmation is asked).
    pub(crate) async fn confirm_needed(
        &self,
        backend: &Arc<dyn VaultBackend>,
        item_id: Uuid,
        grant_id: GrantId,
    ) -> Option<ConfirmUseInfo> {
        let item_policy = match backend.item_policy(item_id).await {
            Ok(raw) => policy_confirms(raw.as_deref()),
            Err(BackendError::NotFound) => false,
            Err(e) => {
                tracing::warn!(item = %item_id, "cannot read the item policy: {e}");
                true
            }
        };
        if item_policy {
            return Some(ConfirmUseInfo {
                grant_id,
                reason: ConfirmReason::ItemPolicy,
            });
        }
        let flag = self
            .store
            .grant(grant_id)
            .ok()
            .flatten()
            .is_some_and(|g| g.confirm_each_use);
        flag.then_some(ConfirmUseInfo {
            grant_id,
            reason: ConfirmReason::GrantFlag,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::policy_confirms;

    #[test]
    fn policy_text() {
        assert!(policy_confirms(Some("format: sesa/1\nconfirm: always")));
        assert!(!policy_confirms(Some("format: sesa/1")));
        assert!(!policy_confirms(Some("format: sesa/9\nconfirm: always")));
        assert!(!policy_confirms(None));
        assert!(policy_confirms(Some("confirm: ???")));
    }
}
