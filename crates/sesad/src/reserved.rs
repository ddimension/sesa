//! The hub approver key item (ADR 0028) and the grant signing key item (ADR 0039) are reserved
//! for the daemon: no agent path can see or deliver them.
//!
//! The key of a desktop's hub approver identity lives in the user's vault as an SSH key item
//! named `sesa hub approver (<desktop id>)`. [`Guarded`] wraps the backend of every account and
//! hides such items from everything that agents or approver listings can reach: item lists,
//! resolving by id or name (grants, `Access`, the Vault API, verify, Send), the search scope
//! metadata, the ssh-agent identities, field reads, attachments, edits and deletes. The daemon's
//! own key code uses the unwrapped backend (`AccountEntry::raw`).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use secrecy::SecretString;
use sesa_backend::{
    BackendError, BackendEvent, BackendStatus, Capabilities, CollectionInfo, CreateItem,
    CreatedSend, FolderInfo, ItemKind, ItemMeta, ItemSummary, LoginInteractor, MetaItem, MoveItem,
    NewSend, OrgInfo, Passkey, Result, SendStatus, SyncInfo, UpdateItem, VaultBackend,
};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::ItemRef;
use sesa_core::selector::FieldSelector;
use uuid::Uuid;

pub use sesa_core::secret::{APPROVER_ITEM_PREFIX, is_reserved_item_name};

/// True for an item the daemon reserves for its own key: the hub approver key (ADR 0028) and the
/// grant signing key (ADR 0039). By name only (trimmed, case-insensitive), whatever the kind: an
/// item an agent planted under such a name is hidden too.
#[must_use]
pub fn is_reserved(name: &str, _kind: ItemKind) -> bool {
    is_reserved_item_name(name)
}

/// Ids of reserved items seen so far plus the registered one; shared by the wrapper and the key
/// code so that a direct id access is refused even before the next listing.
#[derive(Debug, Default)]
pub struct ReservedIds(Mutex<HashSet<Uuid>>);

impl ReservedIds {
    /// Marks an id as reserved.
    pub fn add(&self, id: Uuid) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id);
    }
    /// Whether an id is reserved.
    pub fn contains(&self, id: &Uuid) -> bool {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(id)
    }
}

/// Backend wrapper that hides the reserved item(s).
pub struct Guarded {
    /// Wrapped backend.
    inner: Arc<dyn VaultBackend>,
    /// Reserved ids.
    ids: Arc<ReservedIds>,
}

impl std::fmt::Debug for Guarded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guarded").field("ids", &self.ids).finish_non_exhaustive()
    }
}

impl Guarded {
    /// Wraps a backend.
    pub fn new(inner: Arc<dyn VaultBackend>, ids: Arc<ReservedIds>) -> Self {
        Self { inner, ids }
    }

    /// `NotFound` for reserved ids.
    fn check(&self, id: Uuid) -> Result<()> {
        if self.ids.contains(&id) { Err(BackendError::NotFound) } else { Ok(()) }
    }
}

#[async_trait]
impl VaultBackend for Guarded {
    fn account(&self) -> &AccountId {
        self.inner.account()
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn status(&self) -> BackendStatus {
        self.inner.status().await
    }
    async fn login_and_unlock(&self, ui: &dyn LoginInteractor) -> Result<()> {
        self.inner.login_and_unlock(ui).await
    }
    async fn lock(&self) -> Result<()> {
        self.inner.lock().await
    }
    async fn keep_session_for_restart(&self, ttl: std::time::Duration) -> Result<bool> {
        self.inner.keep_session_for_restart(ttl).await
    }
    async fn resume_kept_session(&self, resume: bool) -> Result<bool> {
        self.inner.resume_kept_session(resume).await
    }
    async fn forget_remember_token(&self) -> Result<()> {
        self.inner.forget_remember_token().await
    }
    async fn sync(&self) -> Result<()> {
        self.inner.sync().await
    }
    async fn reconnect_notifications(&self) -> Result<bool> {
        self.inner.reconnect_notifications().await
    }
    async fn refresh_item(&self, id: Uuid) -> Result<()> {
        self.inner.refresh_item(id).await
    }
    async fn list_items(&self) -> Result<Vec<ItemSummary>> {
        let mut v = self.inner.list_items().await?;
        v.retain(|i| {
            let r = is_reserved(&i.name, i.kind) || self.ids.contains(&i.id);
            if r {
                self.ids.add(i.id);
            }
            !r
        });
        Ok(v)
    }
    async fn resolve(&self, r: &ItemRef) -> Result<ItemSummary> {
        let s = self.inner.resolve(r).await?;
        if is_reserved(&s.name, s.kind) || self.ids.contains(&s.id) {
            self.ids.add(s.id);
            return Err(BackendError::NotFound);
        }
        Ok(s)
    }
    async fn read_fields(
        &self,
        item_id: Uuid,
        sel: &[FieldSelector],
    ) -> Result<Vec<(FieldSelector, SecretString)>> {
        self.check(item_id)?;
        self.inner.read_fields(item_id, sel).await
    }
    async fn passkeys(&self, item_id: Uuid) -> Result<Vec<Passkey>> {
        self.check(item_id)?;
        self.inner.passkeys(item_id).await
    }
    async fn set_passkey(&self, item_id: Uuid, passkey: Passkey) -> Result<()> {
        self.check(item_id)?;
        self.inner.set_passkey(item_id, passkey).await
    }
    async fn agent_fields(&self, item_id: Uuid) -> Result<Vec<(String, String)>> {
        self.check(item_id)?;
        self.inner.agent_fields(item_id).await
    }
    async fn upsert_text_field(&self, item_id: Uuid, name: &str, value: &str) -> Result<()> {
        self.check(item_id)?;
        self.inner.upsert_text_field(item_id, name, value).await
    }
    async fn remove_field(&self, item_id: Uuid, name: &str) -> Result<()> {
        self.check(item_id)?;
        self.inner.remove_field(item_id, name).await
    }
    async fn write_agent_fields(
        &self,
        item_id: Uuid,
        upserts: &[(String, String)],
        removes: &[String],
    ) -> Result<()> {
        self.check(item_id)?;
        self.inner.write_agent_fields(item_id, upserts, removes).await
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<BackendEvent> {
        self.inner.subscribe()
    }
    async fn sync_info(&self) -> SyncInfo {
        self.inner.sync_info().await
    }
    async fn meta_items(&self) -> Result<Vec<MetaItem>> {
        let mut v = self.inner.meta_items().await?;
        v.retain(|i| !self.ids.contains(&i.id) && !is_reserved_item_name(&i.name));
        Ok(v)
    }
    async fn list_item_meta(&self) -> Result<Vec<ItemMeta>> {
        let mut v = self.inner.list_item_meta().await?;
        v.retain(|i| {
            let r = is_reserved(&i.name, i.kind) || self.ids.contains(&i.id);
            if r {
                self.ids.add(i.id);
            }
            !r
        });
        Ok(v)
    }
    async fn list_folders(&self) -> Result<Vec<FolderInfo>> {
        self.inner.list_folders().await
    }
    async fn create_folder(&self, name: &str) -> Result<FolderInfo> {
        self.inner.create_folder(name).await
    }
    async fn list_orgs(&self) -> Result<Vec<OrgInfo>> {
        self.inner.list_orgs().await
    }
    async fn create_collection(&self, org: Uuid, name: &str) -> Result<CollectionInfo> {
        self.inner.create_collection(org, name).await
    }
    async fn item_policy(&self, id: Uuid) -> Result<Option<String>> {
        self.check(id)?;
        self.inner.item_policy(id).await
    }
    async fn list_collections(&self) -> Result<Vec<CollectionInfo>> {
        self.inner.list_collections().await
    }
    async fn create_item(&self, item: CreateItem) -> Result<Uuid> {
        if is_reserved_item_name(&item.name) {
            return Err(BackendError::Forbidden);
        }
        self.inner.create_item(item).await
    }
    async fn update_item(&self, id: Uuid, edit: UpdateItem) -> Result<()> {
        self.check(id)?;
        if edit.name.as_deref().is_some_and(is_reserved_item_name) {
            return Err(BackendError::Forbidden);
        }
        self.inner.update_item(id, edit).await
    }
    async fn write_secret_field(
        &self,
        id: Uuid,
        sel: &FieldSelector,
        value: SecretString,
    ) -> Result<()> {
        self.check(id)?;
        self.inner.write_secret_field(id, sel, value).await
    }
    async fn set_meta_field(&self, id: Uuid, name: &str, value: Option<&str>) -> Result<()> {
        self.check(id)?;
        self.inner.set_meta_field(id, name, value).await
    }
    async fn move_item(&self, id: Uuid, to: MoveItem) -> Result<()> {
        self.check(id)?;
        self.inner.move_item(id, to).await
    }
    async fn read_proposal(&self, id: Uuid) -> Result<sesa_core::secret::NewItemSpec> {
        self.check(id)?;
        self.inner.read_proposal(id).await
    }
    async fn read_attachment(
        &self,
        item_id: Uuid,
        sel: &FieldSelector,
        max_bytes: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.check(item_id)?;
        self.inner.read_attachment(item_id, sel, max_bytes).await
    }
    async fn add_attachment(&self, item_id: Uuid, file_name: &str, content: &[u8]) -> Result<()> {
        self.check(item_id)?;
        self.inner.add_attachment(item_id, file_name, content).await
    }
    async fn delete_item_permanent(&self, id: Uuid) -> Result<()> {
        self.check(id)?;
        self.inner.delete_item_permanent(id).await
    }
    async fn create_send(&self, send: NewSend) -> Result<CreatedSend> {
        self.inner.create_send(send).await
    }
    async fn send_statuses(&self) -> Result<Vec<SendStatus>> {
        self.inner.send_statuses().await
    }
    async fn delete_send(&self, id: &str) -> Result<()> {
        self.inner.delete_send(id).await
    }
    async fn export_user_key(&self) -> Result<SecretString> {
        self.inner.export_user_key().await
    }
    async fn unlock_with_user_key(&self, key: &SecretString) -> Result<()> {
        self.inner.unlock_with_user_key(key).await
    }
    async fn verify_master_password(&self, password: &SecretString) -> Result<()> {
        self.inner.verify_master_password(password).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_backend::mock::{MockBackend, MockItem};
    use sesa_core::item_ref::{ItemKey, ItemRef, VaultScope};

    const PEM: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----\n";

    fn setup() -> (Arc<MockBackend>, Guarded, Uuid, Uuid) {
        let b = Arc::new(MockBackend::new("alice").unlocked());
        let secret = MockItem::ssh_key("sesa hub approver (desk-1)", PEM, "ssh-ed25519 AAAA x");
        let other = MockItem::ssh_key("my deploy key", PEM, "ssh-ed25519 AAAA y");
        let (sid, oid) = (secret.id, other.id);
        b.add_item(secret);
        b.add_item(other);
        let g = Guarded::new(b.clone(), Arc::new(ReservedIds::default()));
        (b, g, sid, oid)
    }

    #[tokio::test]
    async fn the_approver_key_item_is_invisible_to_every_agent_path() {
        let (_b, g, sid, oid) = setup();
        // listings: item list, search scope metadata, meta items
        let names: Vec<_> = g.list_items().await.unwrap().into_iter().map(|i| i.name).collect();
        assert!(names.contains(&"my deploy key".to_owned()));
        assert!(!names.iter().any(|n| n.starts_with(APPROVER_ITEM_PREFIX)));
        let meta = g.list_item_meta().await;
        if let Ok(m) = meta {
            assert!(!m.iter().any(|i| i.id == sid));
        }
        // resolving by id and by name (grants, Access, Vault API, ssh-agent identities)
        let by_name = ItemRef {
            instance: "i".into(),
            account: "alice".into(),
            scope: VaultScope::Personal,
            item: ItemKey::Name("sesa hub approver (desk-1)".into()),
        };
        let by_id = ItemRef { item: ItemKey::Id(sid), ..by_name.clone() };
        assert!(matches!(g.resolve(&by_id).await, Err(BackendError::NotFound)));
        assert!(matches!(g.resolve(&by_name).await, Err(BackendError::NotFound)));
        // direct id access after a listing: no reads, no writes, no delete
        let ssh = [FieldSelector::SshPrivateKey];
        assert!(matches!(g.read_fields(sid, &ssh).await, Err(BackendError::NotFound)));
        assert!(matches!(
            g.read_fields(sid, &[FieldSelector::All]).await,
            Err(BackendError::NotFound)
        ));
        assert!(g.agent_fields(sid).await.is_err());
        assert!(matches!(g.passkeys(sid).await, Err(BackendError::NotFound)));
        assert!(g.upsert_text_field(sid, "agent_x", "v").await.is_err());
        assert!(g.delete_item_permanent(sid).await.is_err());
        assert!(g.read_proposal(sid).await.is_err());
        // an ordinary SSH key stays reachable
        assert!(g.read_fields(oid, &ssh).await.is_ok());
        // agents cannot create or rename an item into the reserved name
        let c = sesa_backend::CreateItem {
            name: format!("{APPROVER_ITEM_PREFIX}x)"),
            kind: sesa_core::secret::NewItemKind::Login,
            username: None,
            uris: Vec::new(),
            notes: None,
            fields: Vec::new(),
            secret_selector: FieldSelector::Password,
            secret_value: SecretString::from("x".to_owned()),
            meta: Vec::new(),
            folder: None,
        };
        assert!(matches!(g.create_item(c).await, Err(BackendError::Forbidden)));
    }

    #[tokio::test]
    async fn the_grant_key_name_cannot_be_created_or_renamed_to() {
        let (b, g, _sid, oid) = setup();
        for name in ["sesa grant signing key", "  SESA Grant Signing Key "] {
            let c = sesa_backend::CreateItem {
                name: name.to_owned(),
                kind: sesa_core::secret::NewItemKind::SecureNote,
                username: None,
                uris: Vec::new(),
                notes: None,
                fields: Vec::new(),
                secret_selector: FieldSelector::Custom("grant_key".into()),
                secret_value: SecretString::from("x".to_owned()),
                meta: Vec::new(),
                folder: None,
            };
            assert!(matches!(g.create_item(c).await, Err(BackendError::Forbidden)));
            let edit = UpdateItem { name: Some(name.to_owned()), ..Default::default() };
            assert!(matches!(g.update_item(oid, edit).await, Err(BackendError::Forbidden)));
        }
        assert_eq!(b.item_name(oid).as_deref(), Some("my deploy key"));
    }
}
