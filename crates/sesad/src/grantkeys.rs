//! Grant signing keys in the vault, the migration of the old grant mirror and key rotation
//! (ADR 0039).
//!
//! The signing key of an account lives in a secure note `sesa grant signing key` in the personal
//! vault of that account (folder `sesa`). Hidden custom fields hold one key per slot, each as
//! `<key id>:<base64 key>` so that id and key can never get out of step:
//!
//! | field                | meaning                                                          |
//! |----------------------|------------------------------------------------------------------|
//! | `grant_key`          | the current key                                                  |
//! | `grant_next_key`     | a key of an unfinished rotation (empty otherwise)                |
//! | `grant_prev_key`     | the key before the last rotation, so that other machines of the  |
//! |                      | same user can follow (dropped by the next rotation)              |
//! | `grant_store_<desk>` | text: migration state of the machine `<desk>` (`signed:` / `done:`) |
//!
//! The daemon loads the keys into the store when an account is unlocked and drops them when it
//! is locked. The item is reserved (hidden from agents, see `reserved.rs`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use secrecy::{ExposeSecret, SecretString};
use sesa_backend::{BackendError, BackendStatus, CreateItem, ItemKind, UpdateItem, VaultBackend};
use sesa_core::grant_field::{
    FieldClass, MirrorCheck, check_mirror, classify_field, parse_field_suffix,
};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::ItemKey;
use sesa_core::model::{AuditKind, Grant, GrantStatus};
use sesa_core::secret::{CustomFieldKind, CustomFieldSpec, NewItemKind};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{GrantStoreReport, GrantsRekeyed, RekeyedAccount};
use uuid::Uuid;

use crate::Inner;
use crate::grantsig::{AccountKeys, KEY_LEN, SigningKey};

/// Name of the key item (reserved for the daemon).
pub const KEY_ITEM_NAME: &str = "sesa grant signing key";
/// Folder of the key item.
pub const KEY_FOLDER: &str = "sesa";
const F_KEY: &str = "grant_key";
const F_NEXT: &str = "grant_next_key";
const F_PREV: &str = "grant_prev_key";
const NOTE_TEXT: &str = "Managed by sesa (ADR 0039). The hidden fields hold the key that signs the grants of this account in the local sesa database. Do not edit or delete: grants signed with a lost key stop working and have to be approved again.";
/// Pause between two vault items during the migration cleanup.
const CLEANUP_THROTTLE: Duration = Duration::from_millis(250);
/// A failed key setup is retried on a sweep after this long (an unlock retries at once).
const RETRY_AFTER: Duration = Duration::from_secs(300);

fn migrated_flag(account: &AccountId) -> String {
    format!("grant_store_v2:{account}")
}

fn cleaned_key(account: &AccountId) -> String {
    format!("grant_store_v2_cleaned:{account}")
}

fn marker_field(desktop: &str) -> String {
    format!("grant_store_{desktop}")
}

fn encode_slot(k: &SigningKey) -> String {
    format!("{}:{}", k.id, B64.encode(k.bytes()))
}

fn decode_slot(s: &str) -> Option<SigningKey> {
    let (id, b) = s.trim().split_once(':')?;
    let bytes = zeroize::Zeroizing::new(B64.decode(b).ok()?);
    let key: [u8; KEY_LEN] = bytes.as_slice().try_into().ok()?;
    (id.len() == 16 && id.bytes().all(|c| c.is_ascii_hexdigit())).then(|| SigningKey::new(id, key))
}

/// What the daemon knows about the key state of an account.
#[derive(Debug, Clone)]
pub enum KeyState {
    Ready { key_id: String, migrated: bool },
    Unavailable(String),
}

#[derive(Default)]
pub struct GrantKeys {
    state: Mutex<HashMap<AccountId, (KeyState, Instant)>>,
    locks: Mutex<HashMap<AccountId, Arc<tokio::sync::Mutex<()>>>>,
    /// Ids of the key items per account (events about them reload the keys).
    items: Mutex<HashMap<AccountId, Vec<Uuid>>>,
}

impl GrantKeys {
    fn lock_of(&self, a: &AccountId) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(a.clone())
            .or_default()
            .clone()
    }

    fn set(&self, a: &AccountId, s: KeyState) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(a.clone(), (s, Instant::now()));
    }

    pub fn get(&self, a: &AccountId) -> Option<KeyState> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(a)
            .map(|(s, _)| s.clone())
    }

    fn forget(&self, a: &AccountId) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(a);
        self.items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(a);
    }

    /// True if `id` is a key item of `a`.
    pub fn is_key_item(&self, a: &AccountId, id: Uuid) -> bool {
        self.items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(a)
            .is_some_and(|v| v.contains(&id))
    }

    fn retry_due(&self, a: &AccountId) -> bool {
        match self.state.lock().unwrap_or_else(|e| e.into_inner()).get(a) {
            None => true,
            Some((KeyState::Unavailable(_), at)) => at.elapsed() >= RETRY_AFTER,
            Some(_) => false,
        }
    }
}

/// One key item as read from the vault.
#[derive(Debug, Clone)]
struct KeyItem {
    id: Uuid,
    current: Option<SigningKey>,
    next: Option<SigningKey>,
    prev: Option<SigningKey>,
    /// Migration marker of this machine.
    marker: Option<String>,
}

async fn read_opt(
    b: &Arc<dyn VaultBackend>,
    id: Uuid,
    sel: FieldSelector,
) -> Result<Option<String>, BackendError> {
    match b.read_fields(id, &[sel]).await {
        Ok(v) => Ok(v
            .into_iter()
            .next()
            .map(|(_, s)| s.expose_secret().to_owned())),
        Err(BackendError::FieldUnavailable { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn read_key_items(
    raw: &Arc<dyn VaultBackend>,
    desktop: &str,
) -> Result<Vec<KeyItem>, BackendError> {
    let metas = raw.list_item_meta().await?;
    let mut out = Vec::new();
    for m in metas
        .into_iter()
        .filter(|m| m.name == KEY_ITEM_NAME && m.kind == ItemKind::SecureNote && m.org.is_none())
    {
        let slot = |n: &'static str| {
            let raw = raw.clone();
            async move {
                Ok::<_, BackendError>(
                    read_opt(&raw, m.id, FieldSelector::Custom(n.to_owned()))
                        .await?
                        .and_then(|s| decode_slot(&s)),
                )
            }
        };
        out.push(KeyItem {
            id: m.id,
            current: slot(F_KEY).await?,
            next: slot(F_NEXT).await?,
            prev: slot(F_PREV).await?,
            marker: read_opt(raw, m.id, FieldSelector::Custom(marker_field(desktop))).await?,
        });
    }
    out.sort_by_key(|i| i.id);
    Ok(out)
}

async fn write_slot(
    raw: &Arc<dyn VaultBackend>,
    item: Uuid,
    field: &str,
    key: Option<&SigningKey>,
) -> Result<(), BackendError> {
    let v = key.map(encode_slot).unwrap_or_default();
    raw.write_secret_field(
        item,
        &FieldSelector::Custom(field.to_owned()),
        SecretString::from(v),
    )
    .await
}

async fn write_marker(
    raw: &Arc<dyn VaultBackend>,
    item: Uuid,
    desktop: &str,
    value: &str,
) -> Result<(), BackendError> {
    raw.update_item(
        item,
        UpdateItem {
            set_fields: vec![CustomFieldSpec {
                name: marker_field(desktop),
                value: value.to_owned(),
                kind: CustomFieldKind::Text,
            }],
            ..Default::default()
        },
    )
    .await
}

/// The item whose key signs: the lowest item id with a readable key (all machines agree).
fn primary_of(items: &[KeyItem]) -> Option<&KeyItem> {
    items.iter().find(|i| i.current.is_some())
}

/// The keys the store needs for the items found: the current key of the primary item (lowest item
/// id, so that all machines agree) signs; all other keys (next, previous, other items) verify.
fn ring_of(items: &[KeyItem]) -> AccountKeys {
    let current = items.iter().find_map(|i| i.current.clone());
    let mut others: Vec<SigningKey> = Vec::new();
    for i in items {
        for k in [&i.current, &i.next, &i.prev].into_iter().flatten() {
            if current.as_ref().is_none_or(|c| c.id != k.id) && !others.iter().any(|o| o.id == k.id)
            {
                others.push(k.clone());
            }
        }
    }
    AccountKeys { current, others }
}

fn stamp(prefix: &str, now: chrono::DateTime<chrono::Utc>) -> String {
    format!("{prefix}:{}", now.to_rfc3339())
}

/// Result counters of the migration of the vault mirror.
#[derive(Debug, Default, Clone, Copy)]
pub struct MirrorCleanup {
    pub signed: usize,
    pub own_fields: usize,
    pub foreign_fields: usize,
    pub revoked_applied: usize,
    pub removed: usize,
    pub skipped_items: usize,
}

impl Inner {
    /// Loads the signing keys of all unlocked accounts (running the migration where it is due)
    /// and drops them for accounts that are no longer unlocked. Called after every unlock, on
    /// config changes and by the sweeper.
    pub(crate) async fn grant_keys_sync(&self) {
        for (id, entry) in self.accounts.all() {
            if entry.raw.status().await == BackendStatus::Unlocked {
                if !self.store.has_keys(id.as_str()) && self.grantkeys.retry_due(&id) {
                    self.grant_keys_open(&id).await;
                }
            } else {
                self.grant_keys_drop(&id);
            }
        }
        self.report_invalid_grants();
    }

    /// Re-reads the key item after it changed in the vault (another machine rotated the key):
    /// the verification keys follow, the grants are signed again with the current key.
    pub(crate) async fn grant_keys_refresh(&self, account: &AccountId) {
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        if !self.store.has_keys(account.as_str()) {
            return;
        }
        let Some(entry) = self.accounts.get(account) else {
            return;
        };
        let Ok(items) = read_key_items(&entry.raw, &self.desktop_id).await else {
            return;
        };
        // A rotation of this daemon is in progress when `next` is set; leave it alone then.
        if primary_of(&items).is_none() || items.iter().any(|i| i.next.is_some()) {
            return;
        }
        self.store.set_keys(account.as_str(), ring_of(&items));
        self.follow_rotation(account);
    }

    /// Forgets the keys of an account (lock, logout, removal).
    pub(crate) fn grant_keys_drop(&self, account: &AccountId) {
        self.store.clear_keys(account.as_str());
        self.grantkeys.forget(account);
    }

    /// Audits each grant that does not verify, once.
    fn report_invalid_grants(&self) {
        for g in self.store.unreported_invalid().unwrap_or_default() {
            let mut ev = self.ev(AuditKind::GrantSignatureInvalid);
            ev.grant_id = g.id.parse().ok();
            ev.detail = Some(format!(
                "account={} reason={}; the grant is not served, approve a new one",
                g.account,
                g.reason.text()
            ));
            self.audit.record(ev);
            tracing::warn!(grant = %g.id, account = %g.account, "grant signature invalid: {}", g.reason.text());
        }
    }

    /// Reads (or creates) the key item, finishes an interrupted rotation, installs the keys in
    /// the store and runs the migration. Never panics, never fails the unlock: on error the
    /// account's grants stay unserved and the state says why.
    pub(crate) async fn grant_keys_open(&self, account: &AccountId) {
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        if self.store.has_keys(account.as_str()) {
            return;
        }
        match self.grant_keys_open_inner(account).await {
            Ok(()) => {}
            Err(msg) => {
                self.store.clear_keys(account.as_str());
                tracing::warn!(%account, "grant signing key unavailable: {msg}");
                if !matches!(
                    self.grantkeys.get(account),
                    Some(KeyState::Unavailable(m)) if m == msg
                ) {
                    let mut ev = self.ev(AuditKind::GrantKeyUnavailable);
                    ev.detail = Some(format!("account={account}: {msg}"));
                    self.audit.record(ev);
                }
                self.grantkeys.set(account, KeyState::Unavailable(msg));
            }
        }
    }

    async fn grant_keys_open_inner(&self, account: &AccountId) -> Result<(), String> {
        let entry = self
            .accounts
            .get(account)
            .ok_or_else(|| "account is not configured".to_owned())?;
        let raw = entry.raw.clone();
        let backend = entry.backend.clone();
        if raw.status().await != BackendStatus::Unlocked {
            return Err("account is locked".into());
        }
        let read = |e: BackendError| format!("cannot read the key item: {e}");
        let mut items = read_key_items(&raw, &self.desktop_id).await.map_err(read)?;
        // A key item without a readable key (damaged) is not usable; keep looking at the rest.
        if !items.iter().any(|i| i.current.is_some()) {
            if !items.is_empty() {
                return Err("the key item has no readable key; restore it or delete it so that a new key is created (grants signed with the lost key must be approved again)".into());
            }
            let id = self.create_key_item(&raw).await?;
            tracing::info!(%account, "created the grant signing key item");
            items = vec![
                self.read_item_again(&raw, id)
                    .await
                    .map_err(|e| format!("cannot read the new key item: {e}"))?,
            ];
        }
        for i in &items {
            self.accounts.reserved().add(i.id);
        }
        self.grantkeys
            .items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(account.clone(), items.iter().map(|i| i.id).collect());
        // Install the keys first: recovery and migration need to verify and sign.
        self.store.set_keys(account.as_str(), ring_of(&items));
        let primary_id = primary_of(&items)
            .map(|i| i.id)
            .ok_or("the key item has no readable key")?;
        if let Err(e) = self
            .finish_rotation(
                account,
                &raw,
                items
                    .iter()
                    .find(|i| i.id == primary_id)
                    .unwrap_or(&items[0]),
            )
            .await
        {
            // Do not serve with a half-rotated state.
            self.store.clear_keys(account.as_str());
            return Err(format!("cannot finish the interrupted key rotation: {e}"));
        }
        items = read_key_items(&raw, &self.desktop_id).await.map_err(read)?;
        self.store.set_keys(account.as_str(), ring_of(&items));
        let primary = primary_of(&items)
            .cloned()
            .ok_or("the key item has no readable key")?;
        let marker = primary.marker.clone().unwrap_or_default();
        let flag = migrated_flag(account);
        // Durable local flag: once set, the migration never touches the vault again.
        if self.store.meta_get(&flag).ok().flatten().as_deref() != Some("done") {
            let fresh = self.store.is_fresh_install();
            let has_grants = self.store.grant_count(account.as_str()).unwrap_or(0) > 0;
            if marker.starts_with("done") {
                let _ = self.store.meta_set(&flag, "done");
            } else if marker.is_empty() && (fresh || !has_grants) {
                // Fresh install or nothing to migrate: never scan the vault. The vault marker
                // keeps a deleted local flag from turning into a second trust-on-upgrade.
                if let Err(e) = write_marker(
                    &raw,
                    primary.id,
                    &self.desktop_id,
                    &stamp("done", self.clock.now()),
                )
                .await
                {
                    tracing::warn!(%account, "cannot store the migration marker: {e}");
                }
                let _ = self.store.meta_set(&flag, "done");
            } else if marker.is_empty() {
                // (b) trust on upgrade, exactly once per machine and account
                match self.store.sign_unsigned(account.as_str()) {
                    Ok(n) => {
                        if let Err(e) = write_marker(
                            &raw,
                            primary.id,
                            &self.desktop_id,
                            &stamp("signed", self.clock.now()),
                        )
                        .await
                        {
                            tracing::warn!(%account, "cannot store the migration marker: {e}");
                        }
                        let c = MirrorCleanup {
                            signed: n,
                            ..Default::default()
                        };
                        self.mirror_cleanup_and_finish(account, &raw, &backend, &primary, c)
                            .await?;
                    }
                    Err(e) => {
                        self.store.clear_keys(account.as_str());
                        return Err(format!("cannot sign the stored grants: {e}"));
                    }
                }
            } else if marker.starts_with("signed") {
                self.mirror_cleanup_and_finish(
                    account,
                    &raw,
                    &backend,
                    &primary,
                    MirrorCleanup::default(),
                )
                .await?;
            }
        }
        // Follow a rotation by another machine: rows signed with a previous key.
        self.follow_rotation(account);
        let key_id = ring_of(&items).current.map(|k| k.id).unwrap_or_default();
        self.grantkeys.set(
            account,
            KeyState::Ready {
                key_id,
                migrated: true,
            },
        );
        Ok(())
    }

    async fn read_item_again(
        &self,
        raw: &Arc<dyn VaultBackend>,
        id: Uuid,
    ) -> Result<KeyItem, BackendError> {
        read_key_items(raw, &self.desktop_id)
            .await?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or(BackendError::NotFound)
    }

    async fn create_key_item(&self, raw: &Arc<dyn VaultBackend>) -> Result<Uuid, String> {
        let forb = |what: &str, e: BackendError| match e {
            BackendError::Forbidden | BackendError::Unsupported => format!(
                "this account cannot create the grant signing key item ({what}): its grants cannot be signed and are not served. Give the account the right to create personal items"
            ),
            e => format!("cannot create the grant signing key item ({what}): {e}"),
        };
        let folders = raw.list_folders().await.map_err(|e| forb("folders", e))?;
        let folder = match folders.iter().find(|f| f.name == KEY_FOLDER) {
            Some(f) => f.id,
            None => {
                raw.create_folder(KEY_FOLDER)
                    .await
                    .map_err(|e| forb("folder", e))?
                    .id
            }
        };
        let key = SigningKey::generate();
        raw.create_item(CreateItem {
            name: KEY_ITEM_NAME.to_owned(),
            kind: NewItemKind::SecureNote,
            username: None,
            uris: vec![],
            notes: Some(NOTE_TEXT.to_owned()),
            fields: vec![],
            secret_selector: FieldSelector::Custom(F_KEY.to_owned()),
            secret_value: SecretString::from(encode_slot(&key)),
            meta: vec![],
            folder: Some(folder),
        })
        .await
        .map_err(|e| forb("item", e))
    }

    /// Completes a rotation that was interrupted (crash, lost connection): see ADR 0039.
    async fn finish_rotation(
        &self,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        item: &KeyItem,
    ) -> Result<(), String> {
        let (Some(cur), Some(next)) = (&item.current, &item.next) else {
            return Ok(());
        };
        if cur.id != next.id {
            // The rows are signed with the old key, the new one, or a mix; all verify (both
            // keys are in the ring). Signing everything with the new key is idempotent.
            self.store
                .resign_account(account.as_str(), next)
                .map_err(|e| e.to_string())?;
            write_slot(raw, item.id, F_PREV, Some(cur))
                .await
                .map_err(|e| e.to_string())?;
            write_slot(raw, item.id, F_KEY, Some(next))
                .await
                .map_err(|e| e.to_string())?;
        }
        write_slot(raw, item.id, F_NEXT, None)
            .await
            .map_err(|e| e.to_string())?;
        let mut ev = self.ev(AuditKind::GrantKeyRotated);
        ev.detail = Some(format!(
            "account={account} recovered an interrupted rotation"
        ));
        self.audit.record(ev);
        Ok(())
    }

    /// Rows signed with a key that is not the current one (another machine rotated, or a
    /// duplicate key item): sign them again with the current key.
    fn follow_rotation(&self, account: &AccountId) {
        let ids = self
            .store
            .key_ids_in_use(account.as_str())
            .unwrap_or_default();
        let Some(key) = self.store.current_key_of(account.as_str()) else {
            return;
        };
        if ids.iter().all(|k| *k == key.id) {
            return;
        }
        if let Ok(r) = self.store.resign_account(account.as_str(), &key) {
            let mut ev = self.ev(AuditKind::GrantKeyRotated);
            ev.detail = Some(format!(
                "account={account} followed a key change: re-signed {} grants",
                r.signed
            ));
            self.audit.record(ev);
        }
    }

    /// Steps (c) to (f) of the migration: apply revocations from the mirror fields, back the
    /// grants up, remove the own mirror fields from the vault, mark the migration done.
    async fn mirror_cleanup_and_finish(
        &self,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        backend: &Arc<dyn VaultBackend>,
        primary: &KeyItem,
        mut c: MirrorCleanup,
    ) -> Result<(), String> {
        let grants: Vec<Grant> = self
            .store
            .all_grants()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.item.item_ref.account == *account)
            .collect();
        let local_grants: HashSet<_> = grants.iter().map(|g| g.id.as_uuid()).collect();
        let agents = self.store.agents().unwrap_or_default();
        let local_agents: HashSet<_> = agents.iter().map(|a| a.id.as_uuid()).collect();
        let mut items: Vec<Uuid> = grants
            .iter()
            .filter(|g| g.kind.is_secret())
            .filter_map(|g| match g.item.item_ref.item {
                ItemKey::Id(u) => Some(u),
                ItemKey::Name(_) => None,
            })
            .collect();
        items.sort();
        items.dedup();
        // Items already cleaned by an interrupted run are not read again.
        let mut cleaned: HashSet<Uuid> = self
            .store
            .meta_get(&cleaned_key(account))
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();
        items.retain(|i| !cleaned.contains(i));
        // (c) read the mirror fields
        let mut removals: Vec<(Uuid, Vec<String>)> = Vec::new();
        let mut untouched: Vec<Uuid> = Vec::new();
        for item in &items {
            let Ok(fields) = backend.agent_fields(*item).await else {
                c.skipped_items += 1;
                continue;
            };
            let mut names = Vec::new();
            for (n, v) in &fields {
                let Some((_, suffix)) = parse_field_suffix(n) else {
                    continue;
                };
                let own = local_grants.contains(&suffix)
                    || matches!(classify_field(n, v), FieldClass::Legacy { agent } if local_agents.contains(&agent.as_uuid()));
                if !own {
                    c.foreign_fields += 1;
                    continue;
                }
                c.own_fields += 1;
                names.push(n.clone());
                if let Some(g) = grants.iter().find(|g| g.id.as_uuid() == suffix)
                    && g.status == GrantStatus::Active
                    && let Some(a) = agents.iter().find(|a| a.id == g.agent_id)
                    && check_mirror(g, a, &fields) == MirrorCheck::StatusRevoked
                    && self.revoke_grant(g.id, "vault")
                {
                    c.revoked_applied += 1;
                }
            }
            if names.is_empty() {
                untouched.push(*item);
            } else {
                removals.push((*item, names));
            }
        }
        // (e) backup before anything is removed from the vault
        if !removals.is_empty() {
            self.write_grants_backup(account, c).map_err(|e| {
                format!("cannot write the grant backup (nothing was removed from the vault): {e}")
            })?;
        }
        cleaned.extend(untouched);
        let save = |c: &HashSet<Uuid>| {
            if let Ok(j) = serde_json::to_string(c) {
                let _ = self.store.meta_set(&cleaned_key(account), &j);
            }
        };
        save(&cleaned);
        // (d) remove only the own fields; foreign ones belong to other machines
        for (item, names) in &removals {
            let mut tries = 0;
            loop {
                match backend.write_agent_fields(*item, &[], names).await {
                    Ok(()) => {
                        c.removed += names.len();
                        cleaned.insert(*item);
                        save(&cleaned);
                        break;
                    }
                    Err(BackendError::Conflict) if tries < 3 => {
                        tries += 1;
                        let _ = backend.refresh_item(*item).await;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(BackendError::Forbidden | BackendError::NotFound) => {
                        // read-only or gone: leave it (the item is not ours to change)
                        c.skipped_items += 1;
                        cleaned.insert(*item);
                        save(&cleaned);
                        break;
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot remove the old grant fields from the vault (will retry at the next unlock): {e}"
                        ));
                    }
                }
            }
            tokio::time::sleep(CLEANUP_THROTTLE).await;
        }
        // (f)
        if let Err(e) = write_marker(
            raw,
            primary.id,
            &self.desktop_id,
            &stamp("done", self.clock.now()),
        )
        .await
        {
            return Err(format!("cannot store the migration marker: {e}"));
        }
        // From here on the migration is never tried again.
        let _ = self.store.meta_set(&migrated_flag(account), "done");
        let _ = self.store.meta_set(&cleaned_key(account), "[]");
        let mut ev = self.ev(AuditKind::GrantStoreMigrated);
        ev.detail = Some(format!(
            "account={account} signed={} mirror_fields_own={} removed={} foreign_left={} revoked_from_vault={} items_skipped={}",
            c.signed, c.own_fields, c.removed, c.foreign_fields, c.revoked_applied, c.skipped_items
        ));
        self.audit.record(ev);
        Ok(())
    }

    /// `grants-backup-<date>.json` in the state directory (0600). Grants hold no secret values:
    /// item references, mappings (field names), bindings, approval metadata.
    fn write_grants_backup(&self, account: &AccountId, _c: MirrorCleanup) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let records = self
            .store
            .grant_records(account.as_str())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let now = self.clock.now();
        let doc = serde_json::json!({
            "account": account.as_str(),
            "created_at": now.to_rfc3339(),
            "note": "Backup of the grant table before the vault mirror fields were removed (ADR 0039). Contains no secret values.",
            "grants": records,
        });
        let path = self.state_dir.join(format!(
            "grants-backup-{}.json",
            now.format("%Y%m%d-%H%M%S")
        ));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(serde_json::to_string_pretty(&doc)?.as_bytes())?;
        f.sync_all()
    }

    // ---- rotation ----

    /// `sesa grants rekey`: new key, all grants of the accounts signed again, key item updated.
    pub(crate) async fn grants_rekey(
        &self,
        account: Option<AccountId>,
        drop_previous: bool,
    ) -> Result<GrantsRekeyed, String> {
        let targets: Vec<AccountId> = match account {
            Some(a) => {
                if self.accounts.get(&a).is_none() {
                    return Err(format!("account `{a}` is not configured"));
                }
                vec![a]
            }
            None => self.accounts.all().into_iter().map(|(a, _)| a).collect(),
        };
        let mut out = Vec::new();
        let mut errors = Vec::new();
        for a in targets {
            match self.grants_rekey_one(&a, drop_previous).await {
                Ok(r) => out.push(r),
                Err(e) => errors.push(format!("{a}: {e}")),
            }
        }
        if out.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(GrantsRekeyed {
            accounts: out,
            errors,
        })
    }

    async fn grants_rekey_one(
        &self,
        account: &AccountId,
        drop_previous: bool,
    ) -> Result<RekeyedAccount, String> {
        let entry = self
            .accounts
            .get(account)
            .ok_or_else(|| "account is not configured".to_owned())?;
        let raw = entry.raw;
        if raw.status().await != BackendStatus::Unlocked {
            return Err("account is locked; unlock it first".into());
        }
        if !self.store.has_keys(account.as_str()) {
            self.grant_keys_open(account).await;
        }
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        if !self.store.has_keys(account.as_str()) {
            return Err(match self.grantkeys.get(account) {
                Some(KeyState::Unavailable(m)) => m,
                _ => "no signing key is available".into(),
            });
        }
        let _op = self.op_lock.lock().await;
        let items = read_key_items(&raw, &self.desktop_id)
            .await
            .map_err(|e| format!("cannot read the key item: {e}"))?;
        let primary = primary_of(&items).ok_or("the key item is gone")?.clone();
        let old = primary.current.clone().ok_or("the key item has no key")?;
        if drop_previous {
            write_slot(&raw, primary.id, F_PREV, None)
                .await
                .map_err(|e| e.to_string())?;
            let items = read_key_items(&raw, &self.desktop_id)
                .await
                .map_err(|e| e.to_string())?;
            self.store.set_keys(account.as_str(), ring_of(&items));
            return Ok(RekeyedAccount {
                account: account.clone(),
                key_id: old.id,
                resigned: 0,
                skipped: 0,
                previous_dropped: true,
            });
        }
        let new = SigningKey::generate();
        // (1) the new key goes into the vault first: a crash after (2) can always be finished
        write_slot(&raw, primary.id, F_NEXT, Some(&new))
            .await
            .map_err(|e| format!("cannot store the new key in the vault: {e}"))?;
        let mut keys = self
            .store
            .keys_of(account.as_str())
            .ok_or("signing keys are not loaded")?;
        keys.others.push(new.clone());
        self.store.set_keys(account.as_str(), keys);
        // (2) all grants of the account signed again, in one transaction
        let r = self
            .store
            .resign_account(account.as_str(), &new)
            .map_err(|e| format!("cannot sign the grants with the new key: {e}"))?;
        // (3) promote in the vault: previous := current, current := new, next := empty
        write_slot(&raw, primary.id, F_PREV, Some(&old))
            .await
            .map_err(|e| e.to_string())?;
        write_slot(&raw, primary.id, F_KEY, Some(&new))
            .await
            .map_err(|e| e.to_string())?;
        write_slot(&raw, primary.id, F_NEXT, None)
            .await
            .map_err(|e| e.to_string())?;
        let items = read_key_items(&raw, &self.desktop_id)
            .await
            .map_err(|e| e.to_string())?;
        self.store.set_keys(account.as_str(), ring_of(&items));
        self.grantkeys.set(
            account,
            KeyState::Ready {
                key_id: new.id.clone(),
                migrated: true,
            },
        );
        let mut ev = self.ev(AuditKind::GrantKeyRotated);
        ev.detail = Some(format!(
            "account={account} key_id={} resigned={} skipped_invalid={}",
            new.id, r.signed, r.skipped
        ));
        self.audit.record(ev);
        Ok(RekeyedAccount {
            account: account.clone(),
            key_id: new.id,
            resigned: r.signed as u64,
            skipped: r.skipped as u64,
            previous_dropped: false,
        })
    }

    // ---- status ----

    /// The grant store state of an account for the status report and `sesa doctor`.
    pub(crate) fn grant_store_report(
        &self,
        account: &AccountId,
        unlocked: bool,
    ) -> GrantStoreReport {
        let invalid = self
            .store
            .invalid_grants()
            .map(|v| v.iter().filter(|g| g.account == account.as_str()).count())
            .unwrap_or(0);
        let invalid = u32::try_from(invalid).unwrap_or(u32::MAX);
        match self.grantkeys.get(account) {
            Some(KeyState::Ready { key_id, .. }) if unlocked => GrantStoreReport {
                state: "ready".into(),
                key_id: Some(key_id),
                invalid,
                detail: None,
            },
            Some(KeyState::Unavailable(m)) if unlocked => GrantStoreReport {
                state: "unavailable".into(),
                key_id: None,
                invalid,
                detail: Some(m),
            },
            _ => GrantStoreReport {
                state: "locked".into(),
                key_id: None,
                invalid,
                detail: None,
            },
        }
    }
}
