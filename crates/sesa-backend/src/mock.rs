//! In-memory mock backend for tests (feature `mock`). Uses dummy data only.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use secrecy::{ExposeSecret, SecretString};
use sesa_core::config::UnlockMethod;
use sesa_core::ids::AccountId;
use sesa_core::item_ref::{ItemKey, ItemRef, VaultScope};
use sesa_core::selector::{FieldSelector, IdentityField};
use tokio::sync::broadcast;
use uuid::Uuid;

use sesa_core::secret::{
    CustomFieldKind, CustomFieldSpec, NewItemKind, NewItemSpec, PlacementHints, UriSpec,
    is_meta_field,
};

use crate::{
    BackendError, BackendEvent, BackendStatus, Capabilities, CollectionInfo, CreateItem,
    CreatedSend, FieldDescriptor, FieldUnavailableReason, FolderInfo, ItemKind, ItemSummary,
    LoginInteractor, MetaItem, MoveItem, NewSend, NewSendContent, OrgInfo, Result, SendStatus,
    UpdateItem, VaultBackend,
};

/// A custom field of a mock item.
#[derive(Debug, Clone)]
pub struct MockCustomField {
    /// Field name.
    pub name: String,
    /// Field value.
    pub value: String,
    /// Hidden (secret) custom field.
    pub hidden: bool,
    /// Boolean custom field (`true`/`false`).
    pub boolean: bool,
}

/// An attachment of a mock item.
#[derive(Clone)]
pub struct MockAttachment {
    /// Attachment id.
    pub id: String,
    /// File name.
    pub name: String,
    /// Size announced in the metadata (may differ from `content.len()` in limit tests).
    pub size: Option<u64>,
    /// File content.
    pub content: Vec<u8>,
}

impl std::fmt::Debug for MockAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockAttachment")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// A stored item with values. `Debug` is intentionally not derived.
#[derive(Clone)]
pub struct MockItem {
    /// Item id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// Personal vault or organization.
    pub scope: VaultScope,
    /// Item type.
    pub kind: ItemKind,
    /// Standard fields (username, password, totp, notes, uris, ssh, card).
    pub values: Vec<(FieldSelector, String)>,
    /// Custom fields.
    pub custom: Vec<MockCustomField>,
    /// The account may write to the item.
    pub writable: bool,
    /// Requires master password re-prompt.
    pub reprompt: bool,
    /// Personal folder.
    pub folder: Option<Uuid>,
    /// Organization (set by `move_item`).
    pub org_id: Option<Uuid>,
    /// Collections holding the item.
    pub collection_ids: Vec<Uuid>,
    /// Replaced password / hidden field values (password history).
    pub history: Vec<String>,
    /// Attachments (content is kept so tests can read and compare it).
    pub attachments: Vec<MockAttachment>,
    /// Match types of the `Uri(n)` values (index = n); missing = default.
    pub uri_match: Vec<(usize, sesa_core::secret::UriMatch)>,
    /// Linked custom fields: `(field name, property it points to)`.
    pub linked: Vec<(String, FieldSelector)>,
    /// Creation date reported in the item metadata (tests of "oldest item wins").
    pub created: Option<chrono::DateTime<chrono::Utc>>,
    /// Passkeys of a login item (ADR 0046).
    pub passkeys: Vec<crate::Passkey>,
}

impl std::fmt::Debug for MockItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockItem")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl MockItem {
    /// A writable login item with a username and password.
    #[must_use]
    pub fn login(name: &str, username: &str, password: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            scope: VaultScope::Personal,
            kind: ItemKind::Login,
            values: vec![
                (FieldSelector::Username, username.to_owned()),
                (FieldSelector::Password, password.to_owned()),
            ],
            custom: Vec::new(),
            writable: true,
            reprompt: false,
            folder: None,
            org_id: None,
            collection_ids: Vec::new(),
            history: Vec::new(),
            attachments: Vec::new(),
            passkeys: Vec::new(),
            uri_match: Vec::new(),
            linked: Vec::new(),
            created: None,
        }
    }

    /// A secure note (without a note text).
    #[must_use]
    pub fn secure_note(name: &str) -> Self {
        let mut i = Self::login(name, "", "");
        i.kind = ItemKind::SecureNote;
        i.values = Vec::new();
        i
    }

    /// A card item (cipher type 3).
    #[must_use]
    pub fn card(name: &str, holder: &str, number: &str, code: &str) -> Self {
        let mut i = Self::login(name, "", "");
        i.kind = ItemKind::Card;
        i.values = vec![
            (FieldSelector::CardHolder, holder.to_owned()),
            (FieldSelector::CardNumber, number.to_owned()),
            (FieldSelector::CardCode, code.to_owned()),
        ];
        i
    }
    /// An identity item (cipher type 4) with the given properties.
    #[must_use]
    pub fn identity(name: &str, fields: &[(sesa_core::selector::IdentityField, &str)]) -> Self {
        let mut i = Self::login(name, "", "");
        i.kind = ItemKind::Identity;
        i.values =
            fields.iter().map(|(f, v)| (FieldSelector::Identity(*f), (*v).to_owned())).collect();
        i
    }
    /// A login URI (appended as `uri[n]`) with an optional match type.
    #[must_use]
    pub fn with_uri(mut self, uri: &str, mt: Option<sesa_core::secret::UriMatch>) -> Self {
        let n = self.values.iter().filter(|(k, _)| matches!(k, FieldSelector::Uri(_))).count();
        self.values.push((FieldSelector::Uri(n), uri.to_owned()));
        if let Some(m) = mt {
            self.uri_match.push((n, m));
        }
        self
    }
    /// A linked custom field pointing at a property of the item (`password`, `card.number`, ...).
    #[must_use]
    pub fn with_linked(mut self, name: &str, target: FieldSelector) -> Self {
        self.linked.push((name.to_owned(), target));
        self
    }
    /// An SSH-key item (cipher type 5): OpenSSH private key text and public key line.
    #[must_use]
    pub fn ssh_key(name: &str, private_openssh: &str, public_openssh: &str) -> Self {
        let mut i = Self::login(name, "", "");
        i.kind = ItemKind::SshKey;
        i.values = vec![
            (FieldSelector::SshPrivateKey, private_openssh.to_owned()),
            (FieldSelector::SshPublicKey, public_openssh.to_owned()),
        ];
        i
    }
    /// Adds a passkey.
    #[must_use]
    pub fn with_passkey(mut self, passkey: crate::Passkey) -> Self {
        self.passkeys.push(passkey);
        self
    }

    /// Puts the item into a personal folder.
    #[must_use]
    pub const fn in_folder(mut self, folder: Uuid) -> Self {
        self.folder = Some(folder);
        self
    }
    /// Puts the item into an organization (by id and name) and its collections; also sets the
    /// matching `VaultScope`.
    #[must_use]
    pub fn in_org(mut self, org: Uuid, org_name: &str, collections: &[Uuid]) -> Self {
        self.scope = VaultScope::Org { org: org_name.to_owned(), collection: None };
        self.org_id = Some(org);
        self.collection_ids = collections.to_vec();
        self
    }
    /// An attachment with an announced size and zero-filled content of that size (metadata
    /// tests; use [`MockItem::with_attachment_bytes`] for real content).
    #[must_use]
    pub fn with_attachment(mut self, name: &str, size: u64) -> Self {
        let id = format!("att-{}", self.attachments.len() + 1);
        self.attachments.push(MockAttachment {
            id,
            name: name.to_owned(),
            size: Some(size),
            content: vec![0; usize::try_from(size.min(1 << 20)).unwrap_or(0)],
        });
        self
    }
    /// An attachment with content (size = content length).
    #[must_use]
    pub fn with_attachment_bytes(mut self, name: &str, content: &[u8]) -> Self {
        let id = format!("att-{}", self.attachments.len() + 1);
        self.attachments.push(MockAttachment {
            id,
            name: name.to_owned(),
            size: Some(content.len() as u64),
            content: content.to_vec(),
        });
        self
    }
    /// Puts the item into `scope`.
    #[must_use]
    pub fn in_scope(mut self, scope: VaultScope) -> Self {
        self.scope = scope;
        self
    }
    /// Adds a standard field.
    #[must_use]
    pub fn with_value(mut self, sel: FieldSelector, v: &str) -> Self {
        self.values.push((sel, v.to_owned()));
        self
    }
    /// Adds a custom field.
    #[must_use]
    pub fn with_custom(mut self, name: &str, value: &str, hidden: bool) -> Self {
        self.custom.push(MockCustomField {
            name: name.to_owned(),
            value: value.to_owned(),
            hidden,
            boolean: false,
        });
        self
    }
    /// Makes the item read-only.
    #[must_use]
    pub const fn read_only(mut self) -> Self {
        self.writable = false;
        self
    }
}

/// Recorded backend call (values are never recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `login_and_unlock`.
    Login,
    /// `lock`.
    Lock,
    /// `sync`.
    Sync,
    /// `reconnect_notifications`.
    Reconnect,
    /// Single-item refresh (`refresh_item`).
    RefreshItem(Uuid),
    /// `list_items`.
    ListItems,
    /// `resolve`, with the reference.
    Resolve(String),
    /// `read_fields`.
    ReadFields(Uuid, Vec<FieldSelector>),
    /// `agent_fields`.
    AgentFields(Uuid),
    /// `upsert_text_field`: item and field name.
    Upsert(Uuid, String),
    /// `set_passkey`: the item.
    SetPasskey(Uuid),
    /// `remove_field`: item and field name.
    Remove(Uuid, String),
    /// `create_item`, with the item name.
    CreateItem(String),
    /// `update_item`.
    UpdateItem(Uuid),
    /// `write_secret_field`: item and selector.
    WriteSecret(Uuid, String),
    /// `write_secret_fields`: one update for all named hidden fields.
    WriteSecrets(Uuid, Vec<String>),
    /// `set_meta_field`: item and field name.
    SetMeta(Uuid, String),
    /// `move_item`.
    Move(Uuid),
    /// `delete_item_permanent`.
    DeletePermanent(Uuid),
    /// `create_folder`, with the name.
    CreateFolder(String),
    /// `create_collection`: organization and name.
    CreateCollection(Uuid, String),
    /// `export_user_key`.
    ExportKey,
    /// `unlock_with_user_key`.
    UnlockWithKey,
    /// `read_attachment`: item and selector.
    ReadAttachment(Uuid, String),
    /// `add_attachment`: item and file name.
    AddAttachment(Uuid, String),
    /// `create_send`.
    CreateSend,
    /// `delete_send`, with the Send id.
    DeleteSend(String),
}

/// A Send created through the mock (dummy data; tests inspect it).
#[derive(Debug, Clone)]
pub struct MockSend {
    /// Server id.
    pub id: String,
    /// Access id of the URL.
    pub access_id: String,
    /// Name.
    pub name: String,
    /// Note.
    pub notes: Option<String>,
    /// Text content (text sends).
    pub text: Option<String>,
    /// `(file name, bytes)` (file sends).
    pub file: Option<(String, Vec<u8>)>,
    /// Access limit.
    pub max_access_count: u32,
    /// Expiration date.
    pub expiration: chrono::DateTime<Utc>,
    /// Deletion date.
    pub deletion: chrono::DateTime<Utc>,
    /// Plaintext password the Send is protected with.
    pub password: Option<String>,
    /// Sender address hidden.
    pub hide_email: bool,
    /// Accesses so far.
    pub access_count: u32,
}

/// Mutable server-side state of the mock.
#[expect(clippy::struct_excessive_bools, reason = "independent switches of the simulation")]
struct State {
    /// Time of the last sync.
    last_sync: Option<chrono::DateTime<Utc>>,
    /// Sends not yet deleted.
    sends: Vec<MockSend>,
    /// Login/unlock state.
    status: BackendStatus,
    /// Accepted master password.
    master_password: String,
    /// Required TOTP code, if any.
    totp: Option<String>,
    /// Login goes through SSO.
    sso: bool,
    /// Offers "login with device": `Some(approves)`.
    device_login: Option<bool>,
    /// Milliseconds the simulated other device takes to answer.
    device_delay_ms: u64,
    /// Items with their revision dates.
    items: Vec<(MockItem, chrono::DateTime<Utc>)>,
    /// Recorded calls.
    calls: Vec<Call>,
    /// Error for the next fallible call.
    fail_next: Option<BackendError>,
    /// `create_item` / `create_folder` answer `Forbidden` (an account that cannot create items).
    deny_create: bool,
    /// The refresh token is refused until the next full login.
    session_expired: bool,
    /// The notification hub of this account is unreachable.
    hub_down: bool,
    /// Every call this predicate accepts fails with an internal error (until cleared).
    fail_while: Option<fn(&Call) -> bool>,
    /// Per item: outdated `agent_fields` answer until the next sync.
    stale_agent_fields: Vec<(Uuid, Vec<(String, String)>)>,
    /// Folders.
    folders: Vec<FolderInfo>,
    /// Organizations.
    orgs: Vec<OrgInfo>,
    /// Collections.
    collections: Vec<CollectionInfo>,
}

/// One-shot closure run at the start of `merge_secret_fields` (tests: another client writes
/// between the caller's last read and the write).
type RaceHook = Box<dyn FnOnce(&MockBackend) + Send>;

/// In-memory [`VaultBackend`].
pub struct MockBackend {
    /// Account served.
    account: AccountId,
    /// Simulated server and cache.
    state: Mutex<State>,
    /// Event channel of `subscribe`.
    tx: broadcast::Sender<BackendEvent>,
    /// Pending [`RaceHook`].
    race_hook: Mutex<Option<RaceHook>>,
}

impl std::fmt::Debug for MockBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockBackend").field("account", &self.account).finish_non_exhaustive()
    }
}

/// True for fields whose values are secrets.
const fn secret_selector(s: &FieldSelector) -> bool {
    matches!(
        s,
        FieldSelector::Password
            | FieldSelector::Totp
            | FieldSelector::SshPrivateKey
            | FieldSelector::CardNumber
            | FieldSelector::CardCode
            | FieldSelector::Identity(
                IdentityField::Ssn | IdentityField::PassportNumber | IdentityField::LicenseNumber,
            )
    )
}

/// `agent_*` and `sesa_*` meta fields are never listed or readable.
fn hidden_name(n: &str) -> bool {
    FieldSelector::is_agent_field(n) || is_meta_field(n)
}

/// Value-free summary of an item, as listed to callers.
fn summarize(item: &MockItem, revision: chrono::DateTime<Utc>) -> ItemSummary {
    let mut fields: Vec<FieldDescriptor> = item
        .values
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(s, _)| FieldDescriptor {
            selector: s.clone(),
            label: s.to_string(),
            secret: secret_selector(s),
            linked_to: None,
            size: None,
        })
        .collect();
    fields.extend(item.custom.iter().filter(|c| !hidden_name(&c.name) && !c.value.is_empty()).map(
        |c| FieldDescriptor {
            selector: FieldSelector::Custom(c.name.clone()),
            label: c.name.clone(),
            secret: c.hidden,
            linked_to: None,
            size: None,
        },
    ));
    if !item.passkeys.is_empty() {
        fields.push(FieldDescriptor {
            selector: FieldSelector::Passkey,
            label: "Passkey".to_owned(),
            secret: true,
            linked_to: None,
            size: None,
        });
    }
    fields.extend(item.attachments.iter().map(|a| FieldDescriptor {
        selector: FieldSelector::Attachment(a.name.clone()),
        label: format!("Attachment: {}", a.name),
        secret: true,
        linked_to: None,
        size: a.size,
    }));
    fields.extend(item.linked.iter().filter_map(|(n, t)| {
        let v = item.values.iter().find(|(k, _)| k == t)?;
        (!v.1.is_empty() && !hidden_name(n)).then(|| FieldDescriptor {
            selector: FieldSelector::Custom(n.clone()),
            label: n.clone(),
            secret: secret_selector(t),
            linked_to: Some(t.to_string()),
            size: None,
        })
    }));
    ItemSummary {
        id: item.id,
        name: item.name.clone(),
        scope: item.scope.clone(),
        kind: item.kind,
        fields,
        reprompt: item.reprompt,
        writable: item.writable,
        revision,
    }
}

/// An org scope without a collection matches any collection of that org.
fn scope_matches(want: &VaultScope, have: &VaultScope) -> bool {
    match (want, have) {
        (VaultScope::Personal, VaultScope::Personal) => true,
        (VaultScope::Org { org: a, collection: None }, VaultScope::Org { org: b, .. }) => a == b,
        (
            VaultScope::Org { org: a, collection: Some(c) },
            VaultScope::Org { org: b, collection: Some(d) },
        ) => a == b && c == d,
        _ => false,
    }
}

impl MockBackend {
    /// New logged-out mock with master password `mock-master-password`.
    pub fn new(account: impl Into<AccountId>) -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            account: account.into(),
            state: Mutex::new(State {
                last_sync: None,
                sends: Vec::new(),
                status: BackendStatus::LoggedOut,
                master_password: "mock-master-password".to_owned(),
                totp: None,
                sso: false,
                device_login: None,
                device_delay_ms: 0,
                items: Vec::new(),
                calls: Vec::new(),
                fail_next: None,
                deny_create: false,
                session_expired: false,
                hub_down: false,
                fail_while: None,
                stale_agent_fields: Vec::new(),
                folders: Vec::new(),
                orgs: Vec::new(),
                collections: Vec::new(),
            }),
            tx,
            race_hook: Mutex::new(None),
        }
    }

    /// Runs `f` once at the start of the next `merge_secret_fields`. Tests only.
    pub fn before_next_merge(&self, f: impl FnOnce(&Self) + Send + 'static) {
        *self.race_hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Locks the state, ignoring poisoning.
    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the accepted master password.
    #[must_use]
    pub fn with_master_password(self, p: &str) -> Self {
        p.clone_into(&mut self.st().master_password);
        self
    }
    /// Requires this TOTP code at login.
    #[must_use]
    pub fn with_totp(self, code: &str) -> Self {
        self.st().totp = Some(code.to_owned());
        self
    }
    /// Offers "login with device": the simulated other device approves (`true`) or denies after
    /// `delay_ms`; the fingerprint phrase is `MOCK_FINGERPRINT`.
    #[must_use]
    pub fn with_device_login(self, approves: bool, delay_ms: u64) -> Self {
        {
            let mut s = self.st();
            s.device_login = Some(approves);
            s.device_delay_ms = delay_ms;
        }
        self
    }
    /// Simulates an SSO instance: login opens the browser first.
    #[must_use]
    pub fn with_sso(self) -> Self {
        self.st().sso = true;
        self
    }
    /// Adds an item, builder style.
    #[must_use]
    pub fn with_item(self, item: MockItem) -> Self {
        self.add_item(item);
        self
    }
    /// Adds an item.
    pub fn add_item(&self, item: MockItem) {
        self.st().items.push((item, Utc::now()));
    }
    /// Skips login (state `Unlocked`).
    #[must_use]
    pub fn unlocked(self) -> Self {
        {
            let mut s = self.st();
            s.status = BackendStatus::Unlocked;
            s.last_sync = Some(Utc::now());
        }
        self
    }

    /// Live updates down (reconnecting) until [`VaultBackend::reconnect_notifications`].
    pub fn set_hub_down(&self, down: bool) {
        self.st().hub_down = down;
    }

    /// The next fallible backend call fails with `e`.
    pub fn fail_next(&self, e: BackendError) {
        self.st().fail_next = Some(e);
    }
    /// Makes `create_item` and `create_folder` fail with `Forbidden` (or allows them again).
    /// Every following call that `pred` accepts fails (`None` clears it).
    pub fn fail_while(&self, pred: Option<fn(&Call) -> bool>) {
        self.st().fail_while = pred;
    }
    /// The server refused the refresh token; the next full login clears it.
    pub fn expire_session(&self) {
        self.st().session_expired = true;
    }
    /// Makes `create_item` and `create_folder` fail with `Forbidden`, or allows them again.
    pub fn set_deny_create(&self, deny: bool) {
        self.st().deny_create = deny;
    }
    /// Calls recorded so far.
    pub fn calls(&self) -> Vec<Call> {
        self.st().calls.clone()
    }
    /// Forgets the recorded calls.
    pub fn clear_calls(&self) {
        self.st().calls.clear();
    }
    /// Changes write permission of an item.
    pub fn set_writable(&self, id: Uuid, writable: bool) {
        if let Some((i, _)) = self.st().items.iter_mut().find(|(i, _)| i.id == id) {
            i.writable = writable;
        }
    }

    /// Simulates a stale cache: `agent_fields` of the item answers with `snapshot` until the
    /// next `sync` (which refetches the real state).
    pub fn set_stale_agent_fields(&self, id: Uuid, snapshot: Vec<(String, String)>) {
        let mut s = self.st();
        s.stale_agent_fields.retain(|(i, _)| *i != id);
        s.stale_agent_fields.push((id, snapshot));
    }

    /// Simulates a change made in Vaultwarden by someone else: sets (or with `None` removes)
    /// a custom field and emits `ItemChanged`.
    pub fn external_set_field(&self, id: Uuid, name: &str, value: Option<&str>) {
        {
            let mut s = self.st();
            if let Some((i, rev)) = s.items.iter_mut().find(|(i, _)| i.id == id) {
                i.custom.retain(|c| c.name != name);
                if let Some(v) = value {
                    i.custom.push(MockCustomField {
                        name: name.to_owned(),
                        value: v.to_owned(),
                        hidden: false,
                        boolean: false,
                    });
                }
                *rev = Utc::now();
            }
        }
        self.emit(BackendEvent::ItemChanged(id));
    }

    /// Simulates a rename made in Vaultwarden by someone else and emits `ItemChanged`.
    pub fn external_rename(&self, id: Uuid, name: &str) {
        {
            let mut s = self.st();
            if let Some((i, rev)) = s.items.iter_mut().find(|(i, _)| i.id == id) {
                name.clone_into(&mut i.name);
                *rev = Utc::now();
            }
        }
        self.emit(BackendEvent::ItemChanged(id));
    }

    // ---- test setup and introspection for agent-created secrets (P2.7a) ----

    /// Adds a folder.
    pub fn add_folder(&self, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.st().folders.push(FolderInfo { id, name: name.to_owned() });
        id
    }
    /// Adds an organization.
    pub fn add_org(&self, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.st().orgs.push(OrgInfo {
            id,
            name: name.to_owned(),
            can_create_collections: true,
            create_collections_reason: None,
        });
        id
    }
    /// Sets whether the account may create collections in an organization (default: yes).
    pub fn set_can_create_collections(&self, org: Uuid, can: bool) {
        for o in &mut self.st().orgs {
            if o.id == org {
                o.can_create_collections = can;
                o.create_collections_reason = (!can).then(|| {
                    "your role in this organization may not create collections".to_owned()
                });
            }
        }
    }
    /// Collections of the mock (all, writable or not), for tests.
    pub fn collections_snapshot(&self) -> Vec<CollectionInfo> {
        self.st().collections.clone()
    }
    /// Folders of the mock, for tests.
    pub fn folders_snapshot(&self) -> Vec<FolderInfo> {
        self.st().folders.clone()
    }
    /// Adds a collection to an organization.
    pub fn add_collection(&self, org: Uuid, name: &str, writable: bool) -> Uuid {
        let id = Uuid::new_v4();
        self.st().collections.push(CollectionInfo {
            id,
            org_id: org,
            name: name.to_owned(),
            writable,
            reason: (!writable).then(|| "read-only access to this collection".to_owned()),
        });
        id
    }
    /// Whether the item exists.
    pub fn has_item(&self, id: Uuid) -> bool {
        self.st().items.iter().any(|(i, _)| i.id == id)
    }
    /// Sends that exist on the mock server (not deleted).
    pub fn sends(&self) -> Vec<MockSend> {
        self.st().sends.clone()
    }

    /// Simulates recipients opening a Send.
    pub fn set_send_access_count(&self, id: &str, n: u32) {
        if let Some(x) = self.st().sends.iter_mut().find(|x| x.id == id) {
            x.access_count = n;
        }
    }

    /// Ids of all items.
    pub fn item_ids(&self) -> Vec<Uuid> {
        self.st().items.iter().map(|(i, _)| i.id).collect()
    }
    /// Name of an item.
    pub fn item_name(&self, id: Uuid) -> Option<String> {
        self.peek(id, |i| i.name.clone())
    }
    /// Folder of an item.
    pub fn item_folder(&self, id: Uuid) -> Option<Uuid> {
        self.peek(id, |i| i.folder).flatten()
    }
    /// Organization of an item.
    pub fn item_org(&self, id: Uuid) -> Option<Uuid> {
        self.peek(id, |i| i.org_id).flatten()
    }
    /// Collections of an item.
    pub fn item_collections(&self, id: Uuid) -> Vec<Uuid> {
        self.peek(id, |i| i.collection_ids.clone()).unwrap_or_default()
    }
    /// Raw custom field text (also `sesa_*` / `agent_*`), for tests.
    pub fn custom_value(&self, id: Uuid, name: &str) -> Option<String> {
        self.peek(id, |i| i.custom.iter().find(|c| c.name == name).map(|c| c.value.clone()))
            .flatten()
    }
    /// Raw standard value (password, username, ...), for tests.
    pub fn value_of(&self, id: Uuid, sel: &FieldSelector) -> Option<String> {
        self.peek(id, |i| match sel {
            FieldSelector::Custom(n) => {
                i.custom.iter().find(|c| &c.name == n).map(|c| c.value.clone())
            }
            o => i.values.iter().find(|(k, _)| k == o).map(|(_, v)| v.clone()),
        })
        .flatten()
    }
    /// Content of an attachment by name, for tests.
    pub fn attachment_content(&self, id: Uuid, name: &str) -> Option<Vec<u8>> {
        self.peek(id, |i| i.attachments.iter().find(|a| a.name == name).map(|a| a.content.clone()))
            .flatten()
    }
    /// Number of history entries.
    pub fn password_history_len(&self, id: Uuid) -> usize {
        self.peek(id, |i| i.history.len()).unwrap_or(0)
    }
    /// Applies `f` to the item with `id`.
    fn peek<T>(&self, id: Uuid, f: impl FnOnce(&MockItem) -> T) -> Option<T> {
        self.st().items.iter().find(|(i, _)| i.id == id).map(|(i, _)| f(i))
    }
    /// Simulates somebody deleting the item in Vaultwarden (emits `ItemDeleted`).
    pub fn external_delete(&self, id: Uuid) {
        self.st().items.retain(|(i, _)| i.id != id);
        self.emit(BackendEvent::ItemDeleted(id));
    }

    /// Sends an event to subscribers.
    pub fn emit(&self, e: BackendEvent) {
        let _ = self.tx.send(e); // no subscribers is fine
    }

    /// Records the call, applies `fail_next` and checks the unlocked state.
    fn begin(&self, call: Call) -> Result<MutexGuard<'_, State>> {
        let mut s = self.st();
        let injected = s.fail_while.is_some_and(|p| p(&call));
        s.calls.push(call);
        if injected {
            return Err(BackendError::Internal("injected failure".into()));
        }
        if let Some(e) = s.fail_next.take() {
            return Err(e);
        }
        if s.status != BackendStatus::Unlocked {
            return Err(BackendError::NotUnlocked);
        }
        Ok(s)
    }
}

#[async_trait]
impl VaultBackend for MockBackend {
    fn account(&self) -> &AccountId {
        &self.account
    }

    fn capabilities(&self) -> Capabilities {
        let s = self.st();
        Capabilities {
            sso: s.sso,
            password: true,
            api_key: false,
            totp_2fa: s.totp.is_some(),
            write_fields: true,
            create_items: true,
            watch: true,
            quick_unlock: true,
            device_login: s.device_login.is_some(),
            sends: true,
        }
    }

    async fn status(&self) -> BackendStatus {
        self.st().status
    }

    async fn login_and_unlock(&self, ui: &dyn LoginInteractor) -> Result<()> {
        let (sso, master, totp, device, delay) = {
            let mut s = self.st();
            s.calls.push(Call::Login);
            if let Some(e) = s.fail_next.take() {
                return Err(e);
            }
            (s.sso, s.master_password.clone(), s.totp.clone(), s.device_login, s.device_delay_ms)
        };
        if let Some(approves) = device {
            let allowed = [UnlockMethod::Password, UnlockMethod::Device];
            if ui.choose_unlock_method(&self.account, &allowed).await? == UnlockMethod::Device {
                ui.device_login_started(&self.account, MOCK_FINGERPRINT).await?;
                let deadline = std::time::Instant::now() + ui.device_login_timeout();
                let answer_at = std::time::Instant::now() + Duration::from_millis(delay);
                loop {
                    if ui.device_login_cancelled() {
                        return Err(BackendError::Auth("device login cancelled".into()));
                    }
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(BackendError::Auth("device login timed out".into()));
                    }
                    if now >= answer_at {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                if !approves {
                    return Err(BackendError::Auth(
                        "device login denied on the other device".into(),
                    ));
                }
                {
                    let mut s = self.st();
                    s.status = BackendStatus::Unlocked;
                    s.session_expired = false;
                    s.last_sync = Some(Utc::now());
                }
                return Ok(());
            }
        }
        if sso {
            ui.open_browser("https://mock.invalid/sso").await?;
            if ui.sso_relay() {
                // Relayed login: the approver delivers the redirect query (dummy code).
                let q = ui.sso_callback().await?;
                if q != MOCK_SSO_CALLBACK {
                    return Err(BackendError::Auth("SSO callback rejected".into()));
                }
            }
        }
        let pw: SecretString = ui.master_password(&self.account).await?;
        if pw.expose_secret() != master {
            return Err(BackendError::Auth("invalid master password".into()));
        }
        if let Some(expected) = totp {
            let code = ui.totp_code(&self.account).await?;
            if code != expected {
                return Err(BackendError::Auth("invalid two-factor code".into()));
            }
        }
        {
            let mut s = self.st();
            s.status = BackendStatus::Unlocked;
            s.session_expired = false;
            s.last_sync = Some(Utc::now());
        }
        Ok(())
    }

    async fn verify_master_password(&self, password: &SecretString) -> Result<()> {
        let s = self.st();
        if s.status != BackendStatus::Unlocked {
            return Err(BackendError::NotUnlocked);
        }
        if password.expose_secret() == s.master_password {
            Ok(())
        } else {
            Err(BackendError::Auth("invalid master password".into()))
        }
    }

    async fn lock(&self) -> Result<()> {
        {
            let mut s = self.st();
            s.calls.push(Call::Lock);
            if let Some(e) = s.fail_next.take() {
                return Err(e);
            }
            if s.status == BackendStatus::Unlocked {
                s.status = BackendStatus::Locked;
            }
        }
        self.emit(BackendEvent::Locked);
        Ok(())
    }

    async fn sync(&self) -> Result<()> {
        let mut s = self.begin(Call::Sync)?;
        // A sync refetches the server state: stale cached answers are gone.
        s.stale_agent_fields.clear();
        s.last_sync = Some(Utc::now());
        Ok(())
    }

    async fn reconnect_notifications(&self) -> Result<bool> {
        let mut s = self.st();
        s.calls.push(Call::Reconnect);
        if s.session_expired {
            return Err(BackendError::SessionExpired(self.account.to_string()));
        }
        if s.status != BackendStatus::Unlocked {
            return Err(BackendError::NotUnlocked);
        }
        Ok(std::mem::take(&mut s.hub_down))
    }

    async fn refresh_item(&self, id: Uuid) -> Result<()> {
        let mut s = self.begin(Call::RefreshItem(id))?;
        // Like a sync: the fresh read replaces any stale cached agent fields.
        s.stale_agent_fields.clear();
        Ok(())
    }

    async fn sync_info(&self) -> crate::SyncInfo {
        let s = self.st();
        let up = s.status == BackendStatus::Unlocked;
        crate::SyncInfo {
            session_expired: s.session_expired,
            last_sync: s.last_sync.filter(|_| up),
            next_retry: s.hub_down.then(|| Utc::now() + chrono::Duration::seconds(180)),
            notifications: if up && s.hub_down {
                crate::NotificationsState::Reconnecting
            } else if up {
                crate::NotificationsState::Connected
            } else {
                crate::NotificationsState::Off
            },
            last_error: None,
            mode: if up && s.hub_down {
                crate::SyncMode::Polling
            } else if up {
                crate::SyncMode::Live
            } else {
                crate::SyncMode::Off
            },
            ..Default::default()
        }
    }

    async fn list_items(&self) -> Result<Vec<ItemSummary>> {
        let s = self.begin(Call::ListItems)?;
        Ok(s.items.iter().map(|(i, rev)| summarize(i, *rev)).collect())
    }

    async fn resolve(&self, r: &ItemRef) -> Result<ItemSummary> {
        let s = self.begin(Call::Resolve(r.to_string()))?;
        if r.account != self.account {
            return Err(BackendError::NotFound);
        }
        let mut hits: Vec<ItemSummary> = s
            .items
            .iter()
            .filter(|(i, _)| scope_matches(&r.scope, &i.scope))
            .filter(|(i, _)| match &r.item {
                ItemKey::Id(id) => i.id == *id,
                ItemKey::Name(n) => &i.name == n,
            })
            .map(|(i, rev)| summarize(i, *rev))
            .collect();
        match hits.len() {
            0 => Err(BackendError::NotFound),
            1 => Ok(hits.remove(0)),
            _ => Err(BackendError::Ambiguous(hits)),
        }
    }

    async fn read_fields(
        &self,
        item_id: Uuid,
        sel: &[FieldSelector],
    ) -> Result<Vec<(FieldSelector, SecretString)>> {
        let s = self.begin(Call::ReadFields(item_id, sel.to_vec()))?;
        if sel.iter().any(FieldSelector::touches_agent_field) {
            return Err(BackendError::Forbidden);
        }
        let (item, _) =
            s.items.iter().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
        let lookup = |w: &FieldSelector| -> Option<String> {
            match w {
                FieldSelector::Custom(n) => {
                    item.custom.iter().find(|c| &c.name == n).map(|c| c.value.clone()).or_else(
                        || {
                            let (_, t) = item.linked.iter().find(|(l, _)| l == n)?;
                            item.values.iter().find(|(k, _)| k == t).map(|(_, v)| v.clone())
                        },
                    )
                }
                other => item.values.iter().find(|(k, _)| k == other).map(|(_, v)| v.clone()),
            }
        };
        let mut out = Vec::new();
        for w in sel {
            if *w == FieldSelector::All {
                let all = item
                    .values
                    .iter()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .chain(
                        item.custom
                            .iter()
                            .filter(|c| !hidden_name(&c.name) && !c.value.is_empty())
                            .map(|c| (FieldSelector::Custom(c.name.clone()), c.value.clone())),
                    );
                out.extend(all.map(|(k, v)| (k, SecretString::from(v))));
            } else {
                let reason = match lookup(w) {
                    Some(v) if !v.is_empty() => {
                        out.push((w.clone(), SecretString::from(v)));
                        continue;
                    }
                    Some(_) => FieldUnavailableReason::Empty,
                    None => FieldUnavailableReason::Missing,
                };
                return Err(BackendError::FieldUnavailable { field: w.to_string(), reason });
            }
        }
        Ok(out)
    }

    async fn passkeys(&self, item_id: Uuid) -> Result<Vec<crate::Passkey>> {
        let s = self.st();
        if s.status != BackendStatus::Unlocked {
            return Err(BackendError::NotUnlocked);
        }
        let (item, _) =
            s.items.iter().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
        Ok(item.passkeys.clone())
    }

    async fn set_passkey(&self, item_id: Uuid, passkey: crate::Passkey) -> Result<()> {
        {
            let mut s = self.begin(Call::SetPasskey(item_id))?;
            let (item, revision) =
                s.items.iter_mut().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
            if !item.writable {
                return Err(BackendError::Forbidden);
            }
            item.passkeys = vec![passkey];
            *revision = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(item_id));
        Ok(())
    }

    async fn agent_fields(&self, item_id: Uuid) -> Result<Vec<(String, String)>> {
        let s = self.begin(Call::AgentFields(item_id))?;
        if let Some((_, snap)) = s.stale_agent_fields.iter().find(|(i, _)| *i == item_id) {
            return Ok(snap.clone());
        }
        let (item, _) =
            s.items.iter().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
        Ok(item
            .custom
            .iter()
            .filter(|c| FieldSelector::is_agent_field(&c.name))
            .map(|c| (c.name.clone(), c.value.clone()))
            .collect())
    }

    async fn upsert_text_field(&self, item_id: Uuid, name: &str, value: &str) -> Result<()> {
        {
            let mut s = self.begin(Call::Upsert(item_id, name.to_owned()))?;
            if !FieldSelector::is_agent_field(name) {
                return Err(BackendError::Forbidden);
            }
            let (item, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
            if !item.writable {
                return Err(BackendError::Forbidden);
            }
            match item.custom.iter_mut().find(|c| c.name == name) {
                Some(c) => value.clone_into(&mut c.value),
                None => item.custom.push(MockCustomField {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    hidden: false,
                    boolean: false,
                }),
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(item_id));
        Ok(())
    }

    async fn remove_field(&self, item_id: Uuid, name: &str) -> Result<()> {
        {
            let mut s = self.begin(Call::Remove(item_id, name.to_owned()))?;
            if !FieldSelector::is_agent_field(name) {
                return Err(BackendError::Forbidden);
            }
            let (item, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
            if !item.writable {
                return Err(BackendError::Forbidden);
            }
            let before = item.custom.len();
            item.custom.retain(|c| c.name != name);
            if item.custom.len() == before {
                return Err(BackendError::NotFound);
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(item_id));
        Ok(())
    }

    async fn meta_items(&self) -> Result<Vec<MetaItem>> {
        let s = self.begin(Call::ListItems)?;
        let get =
            |i: &MockItem, n: &str| i.custom.iter().find(|c| c.name == n).map(|c| c.value.clone());
        Ok(s.items
            .iter()
            .filter_map(|(i, _)| {
                let secret_ids = get(i, sesa_core::secret::SECRET_ID_FIELD);
                let inbox = get(i, sesa_core::secret::INBOX_FIELD);
                (secret_ids.is_some() || inbox.is_some()).then(|| MetaItem {
                    id: i.id,
                    name: i.name.clone(),
                    folder: i.folder,
                    org: i.org_id,
                    secret_ids,
                    inbox,
                })
            })
            .collect())
    }

    async fn list_item_meta(&self) -> Result<Vec<crate::ItemMeta>> {
        let s = self.begin(Call::ListItems)?;
        Ok(s.items
            .iter()
            .map(|(i, rev)| {
                let sum = summarize(i, *rev);
                // Organization by id, or by name from the item's scope.
                let org = i.org_id.or_else(|| match &i.scope {
                    VaultScope::Org { org, .. } => s
                        .orgs
                        .iter()
                        .find(|o| o.name == *org || o.id.to_string() == *org)
                        .map(|o| o.id),
                    VaultScope::Personal => None,
                });
                crate::ItemMeta {
                    id: i.id,
                    name: i.name.clone(),
                    kind: i.kind,
                    folder: i.folder,
                    org,
                    collections: i.collection_ids.clone(),
                    fields: sum
                        .fields
                        .iter()
                        .filter(|f| {
                            !matches!(f.selector, FieldSelector::Uri(_))
                                && !f.selector.is_attachment()
                        })
                        .map(|f| f.label.clone())
                        .collect(),
                    uris: i
                        .values
                        .iter()
                        .filter_map(|(sel, v)| match sel {
                            FieldSelector::Uri(n) if !v.is_empty() => {
                                Some(sesa_core::secret::UriSpec {
                                    uri: v.clone(),
                                    match_type: i
                                        .uri_match
                                        .iter()
                                        .find(|(k, _)| k == n)
                                        .map(|(_, m)| *m),
                                })
                            }
                            _ => None,
                        })
                        .collect(),
                    attachments: i
                        .attachments
                        .iter()
                        .map(|a| crate::AttachmentMeta {
                            name: a.name.clone(),
                            size: a.size,
                            id: Some(a.id.clone()),
                        })
                        .collect(),
                    created: i.created,
                }
            })
            .collect())
    }

    async fn list_folders(&self) -> Result<Vec<FolderInfo>> {
        Ok(self.begin(Call::ListItems)?.folders.clone())
    }

    async fn create_folder(&self, name: &str) -> Result<FolderInfo> {
        let mut s = self.begin(Call::CreateFolder(name.to_owned()))?;
        if s.deny_create {
            return Err(BackendError::Forbidden);
        }
        let f = FolderInfo { id: Uuid::new_v4(), name: name.to_owned() };
        s.folders.push(f.clone());
        Ok(f)
    }

    async fn list_orgs(&self) -> Result<Vec<OrgInfo>> {
        Ok(self.begin(Call::ListItems)?.orgs.clone())
    }

    async fn create_collection(&self, org: Uuid, name: &str) -> Result<CollectionInfo> {
        let mut s = self.begin(Call::CreateCollection(org, name.to_owned()))?;
        let o = s.orgs.iter().find(|o| o.id == org).ok_or(BackendError::NotFound)?;
        if !o.can_create_collections {
            return Err(BackendError::Forbidden);
        }
        let c = CollectionInfo {
            id: Uuid::new_v4(),
            org_id: org,
            name: name.to_owned(),
            writable: true,
            reason: None,
        };
        s.collections.push(c.clone());
        Ok(c)
    }

    async fn item_policy(&self, id: Uuid) -> Result<Option<String>> {
        let s = self.begin(Call::ListItems)?;
        Ok(s.items.iter().find(|(i, _)| i.id == id).and_then(|(i, _)| {
            i.custom
                .iter()
                .find(|c| c.name == sesa_core::item_policy::POLICY_FIELD)
                .map(|c| c.value.clone())
        }))
    }

    async fn list_collections(&self) -> Result<Vec<CollectionInfo>> {
        Ok(self.begin(Call::ListItems)?.collections.clone())
    }

    async fn create_item(&self, item: CreateItem) -> Result<Uuid> {
        let id = Uuid::new_v4();
        {
            let mut s = self.begin(Call::CreateItem(item.name.clone()))?;
            if s.deny_create {
                return Err(BackendError::Forbidden);
            }
            let mut m = MockItem::login(&item.name, "", "");
            m.id = id;
            m.created = Some(Utc::now());
            m.values.clear();
            m.kind = match item.kind {
                NewItemKind::Login => ItemKind::Login,
                NewItemKind::SecureNote => ItemKind::SecureNote,
                NewItemKind::SshKey => ItemKind::SshKey,
            };
            if let Some(u) = &item.username {
                m.values.push((FieldSelector::Username, u.clone()));
            }
            for (n, u) in item.uris.iter().enumerate() {
                m.values.push((FieldSelector::Uri(n), u.uri.clone()));
            }
            if let Some(n) = &item.notes {
                m.values.push((FieldSelector::Notes, n.clone()));
            }
            for f in &item.fields {
                m.custom.push(MockCustomField {
                    name: f.name.clone(),
                    value: f.value.clone(),
                    hidden: false,
                    boolean: f.kind == CustomFieldKind::Boolean,
                });
            }
            let v = item.secret_value.expose_secret().to_owned();
            match &item.secret_selector {
                FieldSelector::Custom(n) => m.custom.push(MockCustomField {
                    name: n.clone(),
                    value: v,
                    hidden: true,
                    boolean: false,
                }),
                // The attachment is uploaded by the caller afterwards (`add_attachment`).
                FieldSelector::Attachment(_) | FieldSelector::AttachmentId(_) => {}
                other => m.values.push((other.clone(), v)),
            }
            for (n, v) in &item.meta {
                if !is_meta_field(n) {
                    return Err(BackendError::Forbidden);
                }
                m.custom.push(MockCustomField {
                    name: n.clone(),
                    value: v.clone(),
                    hidden: false,
                    boolean: false,
                });
            }
            m.folder = item.folder;
            s.items.push((m, Utc::now()));
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(id)
    }

    async fn update_item(&self, id: Uuid, edit: UpdateItem) -> Result<()> {
        {
            let mut s = self.begin(Call::UpdateItem(id))?;
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
            if !m.writable {
                return Err(BackendError::Forbidden);
            }
            if let Some(n) = edit.name {
                m.name = n;
            }
            let set = |m: &mut MockItem, sel: FieldSelector, v: String| {
                m.values.retain(|(k, _)| k != &sel);
                m.values.push((sel, v));
            };
            if let Some(u) = edit.username {
                set(m, FieldSelector::Username, u);
            }
            if let Some(n) = edit.notes {
                set(m, FieldSelector::Notes, n);
            }
            if let Some(uris) = edit.uris {
                m.values.retain(|(k, _)| !matches!(k, FieldSelector::Uri(_)));
                for (n, u) in uris.into_iter().enumerate() {
                    m.values.push((FieldSelector::Uri(n), u.uri));
                }
            }
            for f in edit.set_fields {
                if hidden_name(&f.name) {
                    return Err(BackendError::Forbidden);
                }
                m.custom.retain(|c| c.name != f.name);
                m.custom.push(MockCustomField {
                    boolean: f.kind == CustomFieldKind::Boolean,
                    name: f.name,
                    value: f.value,
                    hidden: false,
                });
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(())
    }

    async fn merge_secret_fields(
        &self,
        id: Uuid,
        names: Vec<String>,
        merge: crate::SecretMerge,
    ) -> Result<()> {
        let hook = self.race_hook.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(h) = hook {
            h(self);
        }
        {
            let mut s = self.begin(Call::WriteSecrets(id, names.clone()))?;
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
            if !m.writable {
                return Err(BackendError::Forbidden);
            }
            let cur: std::collections::HashMap<String, String> = m
                .custom
                .iter()
                .filter(|c| names.contains(&c.name))
                .map(|c| (c.name.clone(), c.value.clone()))
                .collect();
            for (n, v) in merge(&cur) {
                m.custom.retain(|c| c.name != n);
                if let Some(v) = v {
                    m.custom.push(MockCustomField {
                        name: n,
                        value: v.expose_secret().to_owned(),
                        hidden: true,
                        boolean: false,
                    });
                }
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(())
    }

    async fn write_secret_fields(
        &self,
        id: Uuid,
        fields: Vec<(String, Option<SecretString>)>,
    ) -> Result<()> {
        {
            let mut s = self
                .begin(Call::WriteSecrets(id, fields.iter().map(|(n, _)| n.clone()).collect()))?;
            if fields.iter().any(|(n, _)| FieldSelector::Custom(n.clone()).touches_agent_field()) {
                return Err(BackendError::Forbidden);
            }
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
            if !m.writable {
                return Err(BackendError::Forbidden);
            }
            for (n, v) in fields {
                m.custom.retain(|c| c.name != n);
                if let Some(v) = v {
                    m.custom.push(MockCustomField {
                        name: n,
                        value: v.expose_secret().to_owned(),
                        hidden: true,
                        boolean: false,
                    });
                }
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(())
    }

    #[expect(clippy::many_single_char_names, reason = "short local names")]
    async fn write_secret_field(
        &self,
        id: Uuid,
        sel: &FieldSelector,
        value: SecretString,
    ) -> Result<()> {
        {
            let mut s = self.begin(Call::WriteSecret(id, sel.to_string()))?;
            if sel.touches_agent_field() {
                return Err(BackendError::Forbidden);
            }
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
            if !m.writable {
                return Err(BackendError::Forbidden);
            }
            let v = value.expose_secret().to_owned();
            match sel {
                FieldSelector::Custom(n) => match m.custom.iter().position(|c| &c.name == n) {
                    Some(i) => {
                        let old = std::mem::replace(&mut m.custom[i].value, v.clone());
                        m.custom[i].hidden = true;
                        if !old.is_empty() && old != v {
                            m.history.push(old);
                        }
                    }
                    None => m.custom.push(MockCustomField {
                        name: n.clone(),
                        value: v,
                        hidden: true,
                        boolean: false,
                    }),
                },
                FieldSelector::Password
                | FieldSelector::Username
                | FieldSelector::Totp
                | FieldSelector::Notes => match m.values.iter().position(|(k, _)| k == sel) {
                    Some(i) => {
                        let old = std::mem::replace(&mut m.values[i].1, v.clone());
                        if *sel == FieldSelector::Password && !old.is_empty() && old != v {
                            m.history.push(old);
                        }
                    }
                    None => m.values.push((sel.clone(), v)),
                },
                _ => return Err(BackendError::Unsupported),
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(())
    }

    async fn set_meta_field(&self, id: Uuid, name: &str, value: Option<&str>) -> Result<()> {
        {
            let mut s = self.begin(Call::SetMeta(id, name.to_owned()))?;
            if !is_meta_field(name) {
                return Err(BackendError::Forbidden);
            }
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
            if !m.writable {
                return Err(BackendError::Forbidden);
            }
            m.custom.retain(|c| c.name != name);
            if let Some(v) = value {
                m.custom.push(MockCustomField {
                    name: name.to_owned(),
                    value: v.to_owned(),
                    hidden: false,
                    boolean: false,
                });
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(())
    }

    async fn move_item(&self, id: Uuid, to: MoveItem) -> Result<()> {
        {
            let mut s = self.begin(Call::Move(id))?;
            let (orgs, colls) = (s.orgs.clone(), s.collections.clone());
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
            if let Some(org) = to.org {
                let o = orgs.iter().find(|o| o.id == org).ok_or(BackendError::NotFound)?;
                if to.collections.is_empty() {
                    return Err(BackendError::Forbidden);
                }
                let mut first = None;
                for c in &to.collections {
                    let ci = colls
                        .iter()
                        .find(|x| x.id == *c && x.org_id == org)
                        .ok_or(BackendError::NotFound)?;
                    if !ci.writable {
                        return Err(BackendError::Forbidden);
                    }
                    first.get_or_insert(ci.name.clone());
                }
                m.org_id = Some(org);
                m.collection_ids.clone_from(&to.collections);
                m.scope = VaultScope::Org { org: o.name.clone(), collection: first };
            }
            if let Some(f) = to.folder {
                m.folder = f;
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(id));
        Ok(())
    }

    async fn read_attachment(
        &self,
        item_id: Uuid,
        sel: &FieldSelector,
        max_bytes: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let s = self.begin(Call::ReadAttachment(item_id, sel.to_string()))?;
        let (item, _) =
            s.items.iter().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
        let hit = item.attachments.iter().find(|a| match sel {
            FieldSelector::Attachment(n) => &a.name == n,
            FieldSelector::AttachmentId(i) => &a.id == i,
            _ => false,
        });
        let Some(a) = hit else {
            return Err(BackendError::FieldUnavailable {
                field: sel.to_string(),
                reason: FieldUnavailableReason::Missing,
            });
        };
        let size = a.size.unwrap_or(a.content.len() as u64);
        if size > max_bytes || a.content.len() as u64 > max_bytes {
            return Err(BackendError::TooLarge {
                field: sel.to_string(),
                size: size.max(a.content.len() as u64),
                max: max_bytes,
            });
        }
        Ok(zeroize::Zeroizing::new(a.content.clone()))
    }

    async fn add_attachment(&self, item_id: Uuid, file_name: &str, content: &[u8]) -> Result<()> {
        {
            let mut s = self.begin(Call::AddAttachment(item_id, file_name.to_owned()))?;
            let (m, rev) =
                s.items.iter_mut().find(|(i, _)| i.id == item_id).ok_or(BackendError::NotFound)?;
            if !m.writable {
                return Err(BackendError::Forbidden);
            }
            m.attachments.retain(|a| a.name != file_name);
            let id = format!("att-{}-{}", m.attachments.len() + 1, uuid::Uuid::new_v4().simple());
            m.attachments.push(MockAttachment {
                id,
                name: file_name.to_owned(),
                size: Some(content.len() as u64),
                content: content.to_vec(),
            });
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(item_id));
        Ok(())
    }

    async fn create_send(&self, send: NewSend) -> Result<CreatedSend> {
        let mut s = self.begin(Call::CreateSend)?;
        let n = s.sends.len() + 1;
        let id = format!("mock-send-{n}-{}", Uuid::new_v4().simple());
        let access_id = format!("mockaccess{n}");
        let (text, file) = match &send.content {
            NewSendContent::Text(t) => (Some(t.expose_secret().to_owned()), None),
            NewSendContent::File { file_name, content } => {
                (None, Some((file_name.clone(), content.to_vec())))
            }
        };
        s.sends.push(MockSend {
            id: id.clone(),
            access_id: access_id.clone(),
            name: send.name,
            notes: send.notes,
            text,
            file,
            max_access_count: send.max_access_count,
            expiration: send.expiration,
            deletion: send.deletion,
            password: send.password.map(|p| p.expose_secret().to_owned()),
            hide_email: send.hide_email,
            access_count: 0,
        });
        Ok(CreatedSend {
            id,
            url: SecretString::from(format!(
                "https://mock.invalid/#/send/{access_id}/mock-send-key-{n}"
            )),
            access_id,
        })
    }

    async fn send_statuses(&self) -> Result<Vec<SendStatus>> {
        let s = self.begin(Call::ListItems)?;
        Ok(s.sends
            .iter()
            .map(|x| SendStatus {
                id: x.id.clone(),
                access_count: x.access_count,
                max_access_count: Some(x.max_access_count),
                expiration: Some(x.expiration),
                deletion: Some(x.deletion),
                disabled: false,
            })
            .collect())
    }

    async fn delete_send(&self, id: &str) -> Result<()> {
        let mut s = self.begin(Call::DeleteSend(id.to_owned()))?;
        s.sends.retain(|x| x.id != id);
        Ok(())
    }

    async fn read_proposal(&self, id: Uuid) -> Result<NewItemSpec> {
        let s = self.begin(Call::ListItems)?;
        let (m, _) = s.items.iter().find(|(i, _)| i.id == id).ok_or(BackendError::NotFound)?;
        let val =
            |sel: &FieldSelector| m.values.iter().find(|(k, _)| k == sel).map(|(_, v)| v.clone());
        let mut uris: Vec<(usize, String)> = m
            .values
            .iter()
            .filter_map(|(k, v)| match k {
                FieldSelector::Uri(n) => Some((*n, v.clone())),
                _ => None,
            })
            .collect();
        uris.sort();
        Ok(NewItemSpec {
            name: m.name.clone(),
            kind: if m.kind == ItemKind::SecureNote {
                NewItemKind::SecureNote
            } else {
                NewItemKind::Login
            },
            username: val(&FieldSelector::Username),
            uris: uris.into_iter().map(|(_, uri)| UriSpec { uri, match_type: None }).collect(),
            notes: val(&FieldSelector::Notes),
            fields: m
                .custom
                .iter()
                .filter(|c| !c.hidden && !hidden_name(&c.name))
                .map(|c| CustomFieldSpec {
                    name: c.name.clone(),
                    value: c.value.clone(),
                    kind: if c.boolean { CustomFieldKind::Boolean } else { CustomFieldKind::Text },
                })
                .collect(),
            hints: PlacementHints::default(),
        })
    }

    async fn delete_item_permanent(&self, id: Uuid) -> Result<()> {
        {
            let mut s = self.begin(Call::DeletePermanent(id))?;
            let n = s.items.len();
            s.items.retain(|(i, _)| i.id != id);
            if s.items.len() == n {
                return Err(BackendError::NotFound);
            }
        }
        self.emit(BackendEvent::ItemDeleted(id));
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<BackendEvent> {
        self.tx.subscribe()
    }

    async fn export_user_key(&self) -> Result<SecretString> {
        let mut s = self.st();
        s.calls.push(Call::ExportKey);
        if s.status != BackendStatus::Unlocked {
            return Err(BackendError::NotUnlocked);
        }
        Ok(SecretString::from(mock_user_key(&self.account)))
    }

    async fn unlock_with_user_key(&self, key: &SecretString) -> Result<()> {
        {
            let mut s = self.st();
            s.calls.push(Call::UnlockWithKey);
            if let Some(e) = s.fail_next.take() {
                return Err(e);
            }
            if s.status == BackendStatus::LoggedOut {
                return Err(BackendError::Auth("session expired".into()));
            }
            if key.expose_secret() != mock_user_key(&self.account) {
                return Err(BackendError::Auth("invalid key".into()));
            }
            s.status = BackendStatus::Unlocked;
        }
        Ok(())
    }
}

/// Fingerprint phrase shown by the mock for "login with device".
pub const MOCK_FINGERPRINT: &str = "mock-fingerprint-phrase-of-five";

/// The mock "user key" of an account (dummy value).
#[must_use]
pub fn mock_user_key(account: &AccountId) -> String {
    format!("mock-user-key-{account}")
}

/// Scripted interactor for tests.
pub struct ScriptedInteractor {
    /// Returned master password.
    pub master_password: String,
    /// Returned TOTP code.
    pub totp: String,
    /// URLs passed to `open_browser`.
    pub browser_opened: Mutex<Vec<String>>,
}

impl std::fmt::Debug for ScriptedInteractor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptedInteractor").finish_non_exhaustive()
    }
}

impl ScriptedInteractor {
    /// An interactor that answers with these values.
    #[must_use]
    pub fn new(master_password: &str, totp: &str) -> Self {
        Self {
            master_password: master_password.to_owned(),
            totp: totp.to_owned(),
            browser_opened: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl LoginInteractor for ScriptedInteractor {
    async fn master_password(&self, _: &AccountId) -> Result<SecretString> {
        Ok(SecretString::from(self.master_password.clone()))
    }
    async fn totp_code(&self, _: &AccountId) -> Result<String> {
        Ok(self.totp.clone())
    }
    async fn open_browser(&self, url: &str) -> Result<()> {
        self.browser_opened.lock().unwrap_or_else(PoisonError::into_inner).push(url.to_owned());
        Ok(())
    }
}

/// The redirect query the mock accepts for a relayed SSO login.
pub const MOCK_SSO_CALLBACK: &str = "code=MOCKCODE&state=MOCKSTATE";

#[cfg(test)]
#[expect(clippy::assert_is_empty, reason = "emptiness is what these tests state")]
mod tests {
    use super::*;

    fn r(item: ItemKey, scope: VaultScope) -> ItemRef {
        ItemRef { instance: "i".into(), account: "acc".into(), scope, item }
    }
    fn name(n: &str) -> ItemKey {
        ItemKey::Name(n.into())
    }

    fn backend() -> (MockBackend, Uuid) {
        let item = MockItem::login("db", "root", "s3cret")
            .with_custom("api_key", "k1", true)
            .with_custom("agent_x_1", "grant: g", false);
        let id = item.id;
        (
            MockBackend::new("acc")
                .with_item(item)
                .with_item(MockItem::login("ro", "u", "p").read_only()),
            id,
        )
    }

    #[tokio::test]
    async fn login_flow_and_lock() {
        let (b, _) = backend();
        assert_eq!(b.status().await, BackendStatus::LoggedOut);
        assert!(matches!(b.list_items().await, Err(BackendError::NotUnlocked)));
        let bad = ScriptedInteractor::new("wrong", "");
        assert!(matches!(b.login_and_unlock(&bad).await, Err(BackendError::Auth(_))));
        let ok = ScriptedInteractor::new("mock-master-password", "");
        b.login_and_unlock(&ok).await.unwrap();
        assert_eq!(b.status().await, BackendStatus::Unlocked);
        let mut rx = b.subscribe();
        b.lock().await.unwrap();
        assert_eq!(b.status().await, BackendStatus::Locked);
        assert_eq!(rx.recv().await.unwrap(), BackendEvent::Locked);
        assert!(matches!(b.sync().await, Err(BackendError::NotUnlocked)));
    }

    #[tokio::test]
    async fn totp_and_sso() {
        let b = MockBackend::new("acc").with_totp("123456").with_sso();
        assert!(b.capabilities().sso && b.capabilities().totp_2fa);
        let wrong = ScriptedInteractor::new("mock-master-password", "000000");
        assert!(matches!(b.login_and_unlock(&wrong).await, Err(BackendError::Auth(_))));
        let ok = ScriptedInteractor::new("mock-master-password", "123456");
        b.login_and_unlock(&ok).await.unwrap();
        assert_eq!(ok.browser_opened.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn list_hides_agent_fields_and_values() {
        let (b, id) = backend();
        let b = b.unlocked();
        let items = b.list_items().await.unwrap();
        let db = items.iter().find(|i| i.id == id).unwrap();
        let labels: Vec<_> = db.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["username", "password", "api_key"]);
        assert!(db.fields.iter().find(|f| f.label == "api_key").unwrap().secret);
        assert!(!format!("{db:?}").contains("s3cret"));
    }

    #[tokio::test]
    async fn read_fields_refuses_agent_fields() {
        let (b, id) = backend();
        let b = b.unlocked();
        let got = b.read_fields(id, &[FieldSelector::Password]).await.unwrap();
        assert_eq!(got[0].1.expose_secret(), "s3cret");
        let agent = FieldSelector::Custom("agent_x_1".into());
        assert!(matches!(b.read_fields(id, &[agent]).await, Err(BackendError::Forbidden)));
        assert!(matches!(
            b.read_fields(id, &[FieldSelector::Totp]).await,
            Err(BackendError::FieldUnavailable { reason: FieldUnavailableReason::Missing, .. })
        ));
        let all = b.read_fields(id, &[FieldSelector::All]).await.unwrap();
        let keys: Vec<_> = all.iter().map(|(k, _)| k.to_string()).collect();
        assert_eq!(keys, ["username", "password", "field:api_key"]);
    }

    #[tokio::test]
    async fn empty_fields_hidden_and_unreadable() {
        let b = MockBackend::new("acc").with_item(MockItem::login("nb", "", "tok")).unlocked();
        let it = b.list_items().await.unwrap().remove(0);
        let labels: Vec<_> = it.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["password"]);
        let e = b.read_fields(it.id, &[FieldSelector::Username]).await.unwrap_err();
        assert!(matches!(
            e,
            BackendError::FieldUnavailable { reason: FieldUnavailableReason::Empty, .. }
        ));
        assert!(!e.to_string().contains("tok"));
        let all = b.read_fields(it.id, &[FieldSelector::All]).await.unwrap();
        assert_eq!(all.len(), 1);
    }

    #[tokio::test]
    async fn resolve_by_id_name_and_ambiguity() {
        let (b, id) = backend();
        let b = b.with_item(MockItem::login("db", "other", "x")).with_item(
            MockItem::login("org-db", "u", "p")
                .in_scope(VaultScope::Org { org: "acme".into(), collection: Some("ops".into()) }),
        );
        let b = b.unlocked();
        assert_eq!(b.resolve(&r(ItemKey::Id(id), VaultScope::Personal)).await.unwrap().id, id);
        match b.resolve(&r(name("db"), VaultScope::Personal)).await {
            Err(BackendError::Ambiguous(c)) => assert_eq!(c.len(), 2),
            other => panic!("expected ambiguity, got {other:?}"),
        }
        assert_eq!(b.resolve(&r(name("ro"), VaultScope::Personal)).await.unwrap().name, "ro");
        assert!(matches!(
            b.resolve(&r(name("nope"), VaultScope::Personal)).await,
            Err(BackendError::NotFound)
        ));
        let org = VaultScope::Org { org: "acme".into(), collection: None };
        assert_eq!(b.resolve(&r(name("org-db"), org)).await.unwrap().name, "org-db");
        let wrong_col = VaultScope::Org { org: "acme".into(), collection: Some("dev".into()) };
        assert!(b.resolve(&r(name("org-db"), wrong_col)).await.is_err());
        let mut other_acc = r(name("ro"), VaultScope::Personal);
        other_acc.account = "other".into();
        assert!(matches!(b.resolve(&other_acc).await, Err(BackendError::NotFound)));
    }

    #[tokio::test]
    async fn writes_emit_events_and_respect_writable() {
        let (b, id) = backend();
        let b = b.unlocked();
        let mut rx = b.subscribe();
        b.upsert_text_field(id, "agent_y_2", "grant: h").await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), BackendEvent::ItemChanged(id));
        let names: Vec<_> = b.agent_fields(id).await.unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["agent_x_1", "agent_y_2"]);
        b.upsert_text_field(id, "agent_y_2", "grant: i").await.unwrap();
        b.remove_field(id, "agent_y_2").await.unwrap();
        assert!(matches!(b.remove_field(id, "agent_y_2").await, Err(BackendError::NotFound)));
        assert!(matches!(
            b.upsert_text_field(id, "api_key", "x").await,
            Err(BackendError::Forbidden)
        ));

        let ro = b.list_items().await.unwrap().into_iter().find(|i| i.name == "ro").unwrap();
        assert!(!ro.writable);
        assert!(matches!(
            b.upsert_text_field(ro.id, "agent_z_1", "v").await,
            Err(BackendError::Forbidden)
        ));
        b.set_writable(ro.id, true);
        assert!(b.upsert_text_field(ro.id, "agent_z_1", "v").await.is_ok());
    }

    #[tokio::test]
    async fn fail_next_and_call_log() {
        let (b, id) = backend();
        let b = b.unlocked();
        b.fail_next(BackendError::RateLimited { retry_after: None });
        assert!(matches!(b.sync().await, Err(BackendError::RateLimited { .. })));
        b.sync().await.unwrap();
        b.agent_fields(id).await.unwrap();
        assert_eq!(b.calls(), [Call::Sync, Call::Sync, Call::AgentFields(id)]);
        b.clear_calls();
        assert!(b.calls().is_empty());
    }

    #[tokio::test]
    async fn external_changes_emit() {
        let (b, id) = backend();
        let b = b.unlocked();
        let mut rx = b.subscribe();
        b.external_set_field(id, "agent_x_1", None);
        assert_eq!(rx.recv().await.unwrap(), BackendEvent::ItemChanged(id));
        assert!(b.agent_fields(id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn works_as_trait_object() {
        let (b, _) = backend();
        let boxed: Box<dyn VaultBackend> = Box::new(b.unlocked());
        assert_eq!(boxed.list_items().await.unwrap().len(), 2);
        assert_eq!(boxed.account().as_str(), "acc");
    }
}
