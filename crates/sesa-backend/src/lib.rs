//! `VaultBackend` trait, shared types and (feature `mock`) an in-memory mock.
//!
//! Real implementations (SDK, bw CLI, ...) live in separate crates/modules and implement
//! [`VaultBackend`]. The trait is object safe: the daemon holds `Box<dyn VaultBackend>`.

/// In-memory backend for tests.
#[cfg(any(test, feature = "mock"))]
pub mod mock;

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sesa_core::config::UnlockMethod;
use sesa_core::ids::AccountId;
use sesa_core::item_ref::{ItemRef, VaultScope};
use sesa_core::secret::{CustomFieldSpec, NewItemKind, UriSpec};
use sesa_core::selector::FieldSelector;
use uuid::Uuid;

/// Result type of backend operations.
pub type Result<T> = std::result::Result<T, BackendError>;

/// Part of the [`BackendError::SessionExpired`] message by which clients recognize it (the error
/// code stays `Locked` so that older clients still parse the answer).
pub const SESSION_EXPIRED_MARK: &str = "expired (the server refused the refresh token)";

/// Error of a vault backend. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// The account is locked or logged out.
    #[error("vault is not unlocked")]
    NotUnlocked,
    /// No such item.
    #[error("item not found")]
    NotFound,
    /// The item exists but the requested field cannot be read (never includes values).
    #[error("field \"{field}\" {reason}")]
    FieldUnavailable {
        /// Selector display form, e.g. `username` or `field:token`.
        field: String,
        /// Why it cannot be read.
        reason: FieldUnavailableReason,
    },
    /// Several items match a name; the caller must pick one.
    #[error("ambiguous item reference ({} candidates)", .0.len())]
    Ambiguous(Vec<ItemSummary>),
    /// The server or the backend refuses the operation.
    #[error("forbidden")]
    Forbidden,
    /// An attachment is larger than the configured limit (`[limits] attachment_max_bytes`).
    /// Attachment that was refused (sizes in bytes).
    #[error("attachment \"{field}\" is too large ({size} bytes, limit {max} bytes)")]
    TooLarge {
        /// Selector of the attachment.
        field: String,
        /// Its size in bytes.
        size: u64,
        /// Configured limit in bytes.
        max: u64,
    },
    /// The item changed on the server since it was read (revision mismatch).
    #[error("conflict (item changed)")]
    Conflict,
    /// A second factor is needed to log in.
    #[error("two-factor authentication required")]
    TwoFactorRequired,
    /// Login or unlock was rejected.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// The server refused the refresh token: only a new sign-in helps (not the same as locked).
    #[error(
        "the session of account {0} {SESSION_EXPIRED_MARK}: sign in again with `sesa login {0}` or in the sesa GUI, then retry"
    )]
    SessionExpired(String),
    /// The server could not be reached or the transfer failed.
    #[error("network error: {0}")]
    Network(String),
    /// The server throttles requests.
    #[error("rate limited")]
    RateLimited {
        /// Wait the server asked for, if it said.
        retry_after: Option<Duration>,
    },
    /// The backend cannot do this.
    #[error("not supported by this backend")]
    Unsupported,
    /// Unexpected failure inside the backend.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Why a field of an existing item cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldUnavailableReason {
    /// The item has no such field.
    Missing,
    /// The field exists but its value is the empty string.
    Empty,
}

impl std::fmt::Display for FieldUnavailableReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "does not exist",
            Self::Empty => "is empty",
        })
    }
}

/// Login/unlock state of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendStatus {
    /// No session; a login is needed.
    LoggedOut,
    /// Logged in, keys not available.
    Locked,
    /// Keys available, items can be read.
    Unlocked,
}

/// What a backend can do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools, reason = "independent capabilities")]
pub struct Capabilities {
    /// SSO login.
    pub sso: bool,
    /// Master password login.
    pub password: bool,
    /// API key login.
    pub api_key: bool,
    /// TOTP as second factor.
    pub totp_2fa: bool,
    /// Can write custom fields (needed for the grant mirror).
    pub write_fields: bool,
    /// Supports the agent-created secrets operations (P2.7a).
    #[serde(default)]
    pub create_items: bool,
    /// Emits [`BackendEvent`]s without polling.
    pub watch: bool,
    /// Can export the user key and unlock from it again ([`VaultBackend::export_user_key`]).
    #[serde(default)]
    pub quick_unlock: bool,
    /// Supports "login with device" ([`UnlockMethod::Device`]).
    #[serde(default)]
    pub device_login: bool,
    /// Can create and delete Bitwarden Sends (P2.12, ADR 0015).
    #[serde(default)]
    pub sends: bool,
}

/// Callbacks for interactive login; implemented by the daemon (prompting an approver).
#[async_trait]
pub trait LoginInteractor: Send + Sync {
    /// Asks for the account's master password.
    async fn master_password(&self, account: &AccountId) -> Result<SecretString>;
    /// Asks for a TOTP code.
    async fn totp_code(&self, account: &AccountId) -> Result<String>;
    /// Opens the SSO URL in the approver's browser.
    async fn open_browser(&self, url: &str) -> Result<()>;

    /// The approver behind this login is on another machine than the daemon (remote approver,
    /// ADR 0028 amendment) and catches the SSO redirect itself: the backend then does not wait
    /// on its own loopback port but for [`LoginInteractor::sso_callback`].
    fn sso_relay(&self) -> bool {
        false
    }
    /// Waits for the query string (`code=..&state=..`) of the SSO redirect relayed by the
    /// approver. The backend validates it exactly like a loopback redirect. Default: never.
    async fn sso_callback(&self) -> Result<String> {
        std::future::pending().await
    }

    /// Which of the allowed unlock methods to use now (only asked when `allowed` has more
    /// than one entry). Default: the first.
    async fn choose_unlock_method(
        &self,
        _account: &AccountId,
        allowed: &[UnlockMethod],
    ) -> Result<UnlockMethod> {
        allowed
            .first()
            .copied()
            .ok_or_else(|| BackendError::Auth("no unlock method allowed".into()))
    }
    /// "Login with device" request created: show the fingerprint phrase; the user compares it
    /// on the other device and approves there.
    async fn device_login_started(&self, _account: &AccountId, _fingerprint: &str) -> Result<()> {
        Ok(())
    }
    /// Polled while waiting for the other device; `true` aborts the login.
    fn device_login_cancelled(&self) -> bool {
        false
    }
    /// How long to wait for the other device.
    fn device_login_timeout(&self) -> Duration {
        Duration::from_secs(300)
    }
}

/// Vault item type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// Login item.
    Login,
    /// Secure note.
    SecureNote,
    /// Payment card.
    Card,
    /// Identity.
    Identity,
    /// SSH key.
    SshKey,
    /// Any type this build does not know.
    Other,
}

/// A selectable field of an item (no value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDescriptor {
    /// How to address the field.
    pub selector: FieldSelector,
    /// Name shown to the user.
    pub label: String,
    /// Value is sensitive (hidden in pickers by default).
    pub secret: bool,
    /// Set for a linked custom field (`field:<name>` resolves to this property of the item,
    /// shown as `linked -> password`): the selector of the property, e.g. `password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_to: Option<String>,
    /// Size in bytes (attachments only; never the content).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// Item metadata without any values. `agent_*` fields are never listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    /// Item id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// Personal vault or organization.
    pub scope: VaultScope,
    /// Item type.
    pub kind: ItemKind,
    /// Readable fields.
    pub fields: Vec<FieldDescriptor>,
    /// Item requires master password re-prompt.
    pub reprompt: bool,
    /// The account may write to the item (grant mirror possible).
    pub writable: bool,
    /// Server revision date.
    pub revision: DateTime<Utc>,
}

/// Custom field that marks sesa's host inventory notes (value `sesa-host/1`).
pub const HOST_INVENTORY_FIELD: &str = "inventory_format";

impl ItemSummary {
    /// One of sesa's host inventory notes: a secure note with the custom field
    /// [`HOST_INVENTORY_FIELD`] (by name; values are not part of a summary). It holds no
    /// credential, so pickers and item searches leave it out.
    #[must_use]
    pub fn is_host_inventory(&self) -> bool {
        self.kind == ItemKind::SecureNote
            && self.fields.iter().any(
                |f| matches!(&f.selector, FieldSelector::Custom(n) if n == HOST_INVENTORY_FIELD),
            )
    }
}

impl ItemMeta {
    /// Like [`ItemSummary::is_host_inventory`] (the field labels of metadata are the names).
    #[must_use]
    pub fn is_host_inventory(&self) -> bool {
        self.kind == ItemKind::SecureNote && self.fields.iter().any(|f| f == HOST_INVENTORY_FIELD)
    }
}

/// An attachment of an item (name and size only, never content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    /// File name.
    pub name: String,
    /// Size in bytes, if known.
    pub size: Option<u64>,
    /// Vaultwarden attachment id (`attachment#<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// One passkey (FIDO2 credential) of a login item, in the Bitwarden storage format (ADR 0046).
/// Used only inside the daemon: it holds the private key.
#[derive(Clone)]
pub struct Passkey {
    /// Bitwarden form of the credential id: a UUID, or `b64.<base64url>`.
    pub credential_id: String,
    /// `public-key`.
    pub key_type: String,
    /// `ECDSA`.
    pub key_algorithm: String,
    /// `P-256`.
    pub key_curve: String,
    /// The private key: base64url PKCS#8 DER. Never logged, never leaves the daemon.
    pub key_value: SecretString,
    /// Relying party id.
    pub rp_id: String,
    /// Relying party name.
    pub rp_name: Option<String>,
    /// User handle (base64url).
    pub user_handle: Option<SecretString>,
    /// User name.
    pub user_name: Option<String>,
    /// User display name.
    pub user_display_name: Option<String>,
    /// Signature counter (decimal).
    pub counter: String,
    /// `true` for a discoverable credential.
    pub discoverable: bool,
    /// Creation date.
    pub created: DateTime<Utc>,
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkey").field("rp_id", &self.rp_id).finish_non_exhaustive()
    }
}

/// Metadata of an item for the agent search scope (ADR 0011): placement, names of non-empty
/// fields, URIs (the daemon reduces them to hosts) and attachments. No values, no notes.
/// `agent_*` / `sesa_*` fields are never listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMeta {
    /// Item id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// Item type.
    pub kind: ItemKind,
    /// Personal folder.
    pub folder: Option<Uuid>,
    /// Organization of an organization item.
    pub org: Option<Uuid>,
    /// Collections that contain the item.
    pub collections: Vec<Uuid>,
    /// Labels of the non-empty fields (`Username`, `Password`, custom field names, ...).
    pub fields: Vec<String>,
    /// Raw URIs with their match types; callers must reduce them to hosts before showing
    /// them to an agent. Matching on them happens in the daemon (ADR 0013).
    pub uris: Vec<UriSpec>,
    /// Attachments (names and sizes).
    pub attachments: Vec<AttachmentMeta>,
    /// Creation date of the item when the backend knows it (the grant signing key item picks
    /// the oldest candidate, ADR 0039).
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
}

/// State of the live notifications connection (Vaultwarden websocket hub) of an account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationsState {
    /// Connected: changes arrive live.
    Connected,
    /// Unlocked, but the connection is down; a reconnect is scheduled.
    Reconnecting,
    /// No connection (locked, logged out, or the backend has none).
    #[default]
    Off,
}

/// Why live updates are not running, when there is more to say than the connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationsReason {
    /// The account is locked: they start again with the unlock.
    Locked,
    /// Not signed in: they start again with the sign-in.
    SignedOut,
    /// The server refused the refresh token: they start again with the sign-in.
    SessionExpired,
    /// The server keeps answering 404 on the notification hub path; retried hourly.
    NoHub,
}

/// How the cache of an account is kept fresh.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// The notification hub is connected: changes arrive live.
    Live,
    /// The hub is down: the server revision is polled (`[sync] poll_interval`).
    Polling,
    /// Locked, logged out, or the backend does not sync.
    #[default]
    Off,
}

/// Synchronisation state of an account for the status page. Never contains secrets.
///
/// Which kind of operation produced (or succeeded at) a sync error; an error is resolved only by
/// a success of the same kind, a successful full sync resolves every one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOrigin {
    /// Full `/api/sync`.
    FullSync,
    /// Server revision date check.
    RevisionCheck,
    /// Refresh of a single item.
    Item(uuid::Uuid),
}

/// The fields after `last_error` are additive (`serde(default)`); the counters count since the
/// account was unlocked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncInfo {
    /// Last successful full sync (unlock or resync).
    pub last_sync: Option<DateTime<Utc>>,
    /// State of the live notification connection.
    pub notifications: NotificationsState,
    /// Last sync / notification error (short, sanitized); cleared by the next success.
    pub last_error: Option<String>,
    /// Where `last_error` came from; local only (not sent over IPC).
    #[serde(skip)]
    pub last_error_origin: Option<SyncOrigin>,
    /// Last successful check of the server revision date (cheap change check).
    #[serde(default)]
    pub last_revision_check: Option<DateTime<Utc>>,
    /// Current freshness mechanism.
    #[serde(default)]
    pub mode: SyncMode,
    /// Full syncs (`/api/sync`) since unlock.
    #[serde(default)]
    pub full_syncs: u64,
    /// Single-item refreshes since unlock.
    #[serde(default)]
    pub item_refreshes: u64,
    /// Requests that failed with a server or network error since unlock.
    #[serde(default)]
    pub server_errors: u64,
    /// Consecutive failed notification hub handshakes (0 = connected or never failed).
    #[serde(default)]
    pub hub_failures: u32,
    /// Why the hub is not connected (short, sanitized); `None` while connected.
    #[serde(default)]
    pub hub_error: Option<String>,
    /// Poll interval in seconds while the hub is down; `None` when not applicable.
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
    /// The last error that has since been resolved (a later sync, revision check or websocket
    /// connect succeeded); shown as history, not as a current problem.
    #[serde(default)]
    pub recovered_error: Option<String>,
    /// When `recovered_error` was resolved.
    #[serde(default)]
    pub recovered_at: Option<DateTime<Utc>>,
    /// The refresh token was rejected; cleared by the next sign-in.
    #[serde(default)]
    pub session_expired: bool,
    /// Set by the backend for [`NotificationsReason::NoHub`]; the other reasons follow from the
    /// account state.
    #[serde(default)]
    pub notifications_reason: Option<NotificationsReason>,
    /// When the next connection attempt is due; `None` while connected, connecting or off.
    #[serde(default)]
    pub next_retry: Option<DateTime<Utc>>,
}

impl SyncInfo {
    /// A sync / revision request succeeded: the sync error is history now.
    pub fn resolve_sync_error(&mut self) {
        self.resolve_sync_error_of(SyncOrigin::FullSync);
    }

    /// An operation of kind `ok` succeeded: the sync error is history only if it came from the
    /// same kind of operation (an item refresh resolves just an error of that item, a revision
    /// check just a revision-check error); a successful full sync resolves everything.
    pub fn resolve_sync_error_of(&mut self, ok: SyncOrigin) {
        let matches = ok == SyncOrigin::FullSync
            || self.last_error_origin.is_none()
            || self.last_error_origin == Some(ok);
        if matches && let Some(e) = self.last_error.take() {
            self.last_error_origin = None;
            self.recovered_error = Some(e);
            self.recovered_at = Some(Utc::now());
        }
    }

    /// The notification hub connected: the live-updates error is history now.
    pub fn resolve_hub_error(&mut self) {
        self.hub_failures = 0;
        if let Some(e) = self.hub_error.take() {
            self.recovered_error = Some(e);
            self.recovered_at = Some(Utc::now());
        }
    }
}

/// Change notification of a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendEvent {
    /// One item changed or was added.
    ItemChanged(Uuid),
    /// One item was deleted.
    ItemDeleted(Uuid),
    /// The cache must be reloaded completely.
    FullSyncRequired,
    /// The server ended the session.
    LoggedOut,
    /// The account was locked.
    Locked,
}

/// A personal folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderInfo {
    /// Folder id.
    pub id: Uuid,
    /// Folder name (decrypted).
    pub name: String,
}

/// An organization the account belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgInfo {
    /// Organization id.
    pub id: Uuid,
    /// Organization name.
    pub name: String,
    /// The account may create collections in this organization (owner, admin, manager, or a
    /// custom role with "create new collections"; I1).
    #[serde(default)]
    pub can_create_collections: bool,
    /// Why not (`None` when it may).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_collections_reason: Option<String>,
}

/// A collection of an organization. `writable` = the user may add items to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionInfo {
    /// Collection id.
    pub id: Uuid,
    /// Owning organization.
    pub org_id: Uuid,
    /// Collection name (decrypted).
    pub name: String,
    /// The account may add items to it.
    pub writable: bool,
    /// Why the collection is not writable (`None` when it is).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// An item that carries a `sesa_secret_id` and/or `sesa_inbox` field (raw field text, no values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaItem {
    /// Item id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// Personal folder id (inbox detection), if any.
    pub folder: Option<Uuid>,
    /// Org id for organization items.
    pub org: Option<Uuid>,
    /// Raw text of the `sesa_secret_id` field.
    pub secret_ids: Option<String>,
    /// Raw text of the `sesa_inbox` field.
    pub inbox: Option<String>,
}

/// Data of a new item. The secret value goes to `secret_selector`; `meta` are the text fields
/// `sesa_secret_id` / `sesa_inbox`.
#[derive(Debug, Clone)]
pub struct CreateItem {
    /// Item name.
    pub name: String,
    /// Item type.
    pub kind: NewItemKind,
    /// Login user name.
    pub username: Option<String>,
    /// Login URIs.
    pub uris: Vec<UriSpec>,
    /// Notes.
    pub notes: Option<String>,
    /// Non-secret custom fields.
    pub fields: Vec<CustomFieldSpec>,
    /// Field that receives the secret value.
    pub secret_selector: FieldSelector,
    /// The secret itself.
    pub secret_value: SecretString,
    /// `(name, value)` text custom fields (only `sesa_secret_id`, `sesa_inbox` are accepted).
    pub meta: Vec<(String, String)>,
    /// Personal folder (only for personal items).
    pub folder: Option<Uuid>,
}

/// Edits of an existing item (`None` = unchanged). Secret fields are never touched.
#[derive(Debug, Clone, Default)]
pub struct UpdateItem {
    /// New name.
    pub name: Option<String>,
    /// New user name.
    pub username: Option<String>,
    /// New notes.
    pub notes: Option<String>,
    /// Replacement URI list.
    pub uris: Option<Vec<UriSpec>>,
    /// Non-secret custom fields to add or overwrite by name.
    pub set_fields: Vec<CustomFieldSpec>,
}

/// Where an item moves.
#[derive(Debug, Clone, Default)]
pub struct MoveItem {
    /// Share into this organization (re-encrypts with the org key); requires `collections`.
    pub org: Option<Uuid>,
    /// Target collections of `org`.
    pub collections: Vec<Uuid>,
    /// Folder of the user: `None` = leave unchanged, `Some(None)` = no folder (removes the item
    /// from its current folder), `Some(Some(id))` = that folder.
    pub folder: Option<Option<Uuid>>,
}

/// Content of a new Send (P2.12). Text sends carry the value, file sends the bytes of an
/// attachment; both are zeroized after use.
pub enum NewSendContent {
    /// Text Send.
    Text(SecretString),
    /// File Send.
    File {
        /// Name of the file as the recipient sees it.
        file_name: String,
        /// The plaintext bytes.
        content: zeroize::Zeroizing<Vec<u8>>,
    },
}

impl std::fmt::Debug for NewSendContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.debug_tuple("Text").finish_non_exhaustive(),
            Self::File { .. } => f.debug_struct("File").finish_non_exhaustive(),
        }
    }
}

/// A Send to create. `name`/`notes` are encrypted with the send key like the content and must
/// not contain secrets (the recipient sees the name).
pub struct NewSend {
    /// Name shown to the recipient.
    pub name: String,
    /// Note stored with the Send.
    pub notes: Option<String>,
    /// What is shared.
    pub content: NewSendContent,
    /// Number of accesses after which the Send closes.
    pub max_access_count: u32,
    /// Date after which the Send cannot be opened any more.
    pub expiration: DateTime<Utc>,
    /// Date at which the server deletes the Send (later than `expiration`).
    pub deletion: DateTime<Utc>,
    /// Plaintext access password (the backend hashes it for the server), if any.
    pub password: Option<SecretString>,
    /// Hide the sender's e-mail address from the recipient.
    pub hide_email: bool,
}

impl std::fmt::Debug for NewSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSend")
            .field("max_access_count", &self.max_access_count)
            .field("expiration", &self.expiration)
            .field("deletion", &self.deletion)
            .field("hide_email", &self.hide_email)
            .finish_non_exhaustive()
    }
}

/// A Send that was created on the server.
pub struct CreatedSend {
    /// Server id of the Send (used for `delete_send` / `send_statuses`).
    pub id: String,
    /// Access id (the public part of the URL).
    pub access_id: String,
    /// Full access URL `<web base>/#/send/<accessId>/<key>`; the fragment holds the key, so
    /// this is a secret: never log it.
    pub url: SecretString,
}

impl std::fmt::Debug for CreatedSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedSend").field("id", &self.id).finish_non_exhaustive()
    }
}

/// Server-side state of one of the user's Sends (no content, no key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendStatus {
    /// Server id.
    pub id: String,
    /// Accesses so far.
    pub access_count: u32,
    /// Access limit, if any.
    pub max_access_count: Option<u32>,
    /// Date after which it cannot be opened.
    pub expiration: Option<DateTime<Utc>>,
    /// Date at which the server deletes it.
    pub deletion: Option<DateTime<Utc>>,
    /// Disabled by its owner or the server.
    pub disabled: bool,
}

/// Access to one Vaultwarden account.
///
/// Write operations are restricted to the grant mirror: `upsert_text_field` and
/// `remove_field` accept only names starting with `agent_` (else `Forbidden`), and
/// `read_fields` refuses `agent_*` fields (`Forbidden`). Use `agent_fields` for those.
/// Merge function of `VaultBackend::merge_secret_fields`.
pub type SecretMerge = Box<
    dyn Fn(&std::collections::HashMap<String, String>) -> Vec<(String, Option<SecretString>)>
        + Send
        + Sync,
>;

/// Access to one Vaultwarden account.
///
/// The grant mirror writes (`upsert_text_field`, `remove_field`) accept only `agent_*` names,
/// and `read_fields` refuses those; both answer `Forbidden`.
#[async_trait]
pub trait VaultBackend: Send + Sync {
    /// Id of the account served.
    fn account(&self) -> &AccountId;
    /// What this backend can do.
    fn capabilities(&self) -> Capabilities;
    /// Current login/unlock state.
    async fn status(&self) -> BackendStatus;
    /// Logs in if needed and unlocks, prompting through `ui`.
    async fn login_and_unlock(&self, ui: &dyn LoginInteractor) -> Result<()>;
    /// Discards the keys and decrypted data.
    async fn lock(&self) -> Result<()>;
    /// Full sync with the server.
    async fn sync(&self) -> Result<()>;
    /// Connects the live updates now instead of at the next scheduled attempt. `Ok(false)` =
    /// already connected. [`BackendError::NotUnlocked`] and [`BackendError::SessionExpired`]
    /// say why they cannot run; the default is for backends without live updates.
    async fn reconnect_notifications(&self) -> Result<bool> {
        Err(BackendError::Unsupported)
    }
    /// Re-reads one item from the server into the cache (a cheap single read instead of a
    /// full sync). The default falls back to [`Self::sync`].
    async fn refresh_item(&self, _id: Uuid) -> Result<()> {
        self.sync().await
    }
    /// All items, without values.
    async fn list_items(&self) -> Result<Vec<ItemSummary>>;
    /// Resolves a full reference (by id or name) to exactly one item.
    async fn resolve(&self, r: &ItemRef) -> Result<ItemSummary>;
    /// Reads values. `All` expands to every non-`agent_*` field; the result lists
    /// the concrete selectors.
    async fn read_fields(
        &self,
        item_id: Uuid,
        sel: &[FieldSelector],
    ) -> Result<Vec<(FieldSelector, SecretString)>>;
    /// The passkeys of a login item (empty for other items). For the daemon only.
    async fn passkeys(&self, _item_id: Uuid) -> Result<Vec<Passkey>> {
        Ok(Vec::new())
    }
    /// Stores a passkey in a login item, replacing its previous passkeys (the Bitwarden
    /// clients keep one passkey per item).
    async fn set_passkey(&self, _item_id: Uuid, _passkey: Passkey) -> Result<()> {
        Err(BackendError::Unsupported)
    }
    /// Custom fields named `agent_*` as `(name, value)`.
    async fn agent_fields(&self, item_id: Uuid) -> Result<Vec<(String, String)>>;
    /// Creates or updates a non-hidden text custom field named `agent_*`.
    async fn upsert_text_field(&self, item_id: Uuid, name: &str, value: &str) -> Result<()>;
    /// Removes a custom field named `agent_*`.
    async fn remove_field(&self, item_id: Uuid, name: &str) -> Result<()>;
    /// Applies several `agent_*` field changes (removals first, then upserts) in one cipher
    /// update where the backend can (the grant mirror migration replaces one legacy field by
    /// several per-grant fields). Missing fields to remove are ignored. The default applies
    /// them one by one.
    async fn write_agent_fields(
        &self,
        item_id: Uuid,
        upserts: &[(String, String)],
        removes: &[String],
    ) -> Result<()> {
        for n in removes {
            match self.remove_field(item_id, n).await {
                Ok(()) | Err(BackendError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        for (n, v) in upserts {
            self.upsert_text_field(item_id, n, v).await?;
        }
        Ok(())
    }
    /// Stream of change notifications.
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<BackendEvent>;

    /// The daemon stops: keeps the server session of a signed-in account for `ttl` so that
    /// the next start needs no new sign-in (ADR 0042). `true` if something was kept.
    async fn keep_session_for_restart(&self, _ttl: std::time::Duration) -> Result<bool> {
        Ok(false)
    }

    /// The daemon started: reads what [`Self::keep_session_for_restart`] left and removes it;
    /// with `resume` the session is taken over. `true` if it was.
    async fn resume_kept_session(&self, _resume: bool) -> Result<bool> {
        Ok(false)
    }

    /// Drops the stored two-factor "remember" token (the account is removed).
    async fn forget_remember_token(&self) -> Result<()> {
        Ok(())
    }

    /// Sync and notification state for the status page (default: nothing known).
    async fn sync_info(&self) -> SyncInfo {
        SyncInfo::default()
    }

    // ---- agent-created secrets and inbox (P2.7a); defaults: `Unsupported` ----

    /// All items with a `sesa_secret_id` or `sesa_inbox` field (from the decrypted cache).
    async fn meta_items(&self) -> Result<Vec<MetaItem>> {
        Err(BackendError::Unsupported)
    }
    /// Metadata of all items for the agent search scope (no values). Default: `Unsupported`.
    async fn list_item_meta(&self) -> Result<Vec<ItemMeta>> {
        Err(BackendError::Unsupported)
    }
    /// Personal folders.
    async fn list_folders(&self) -> Result<Vec<FolderInfo>> {
        Err(BackendError::Unsupported)
    }
    /// Creates a personal folder.
    async fn create_folder(&self, _name: &str) -> Result<FolderInfo> {
        Err(BackendError::Unsupported)
    }
    /// Organizations of the account.
    async fn list_orgs(&self) -> Result<Vec<OrgInfo>> {
        Err(BackendError::Unsupported)
    }
    /// Creates a collection (encrypted name, org key) in an organization the account may create
    /// collections in; the creator can write to it right away. `Forbidden` otherwise.
    async fn create_collection(&self, _org: Uuid, _name: &str) -> Result<CollectionInfo> {
        Err(BackendError::Unsupported)
    }
    /// Raw text of the `sesa_policy` field of an item (from the decrypted cache, so it follows
    /// the item revision), `None` if the item has none. Never delivered to agents.
    async fn item_policy(&self, _id: Uuid) -> Result<Option<String>> {
        Ok(None)
    }
    /// Collections the user can see, with write permission.
    async fn list_collections(&self) -> Result<Vec<CollectionInfo>> {
        Err(BackendError::Unsupported)
    }
    /// Creates a personal item; returns its id. Emits `ItemChanged`.
    async fn create_item(&self, _item: CreateItem) -> Result<Uuid> {
        Err(BackendError::Unsupported)
    }
    /// Edits non-secret data of an item.
    async fn update_item(&self, _id: Uuid, _edit: UpdateItem) -> Result<()> {
        Err(BackendError::Unsupported)
    }
    /// Adds or overwrites a secret field (`password`, `username`, `totp`, `notes`,
    /// `field:<name>` = hidden custom field). A replaced password (or hidden field value) is
    /// appended to the password history like Bitwarden clients do. `agent_*`, `sesa_*`
    /// names give `Forbidden`.
    async fn write_secret_field(
        &self,
        _id: Uuid,
        _sel: &FieldSelector,
        _value: SecretString,
    ) -> Result<()> {
        Err(BackendError::Unsupported)
    }
    /// Sets (`Some`) or removes (`None`) several hidden custom fields (by name) in **one** item
    /// update (one cipher write). The default writes them one by one (a removal writes an empty
    /// value); backends override it.
    async fn write_secret_fields(
        &self,
        id: Uuid,
        fields: Vec<(String, Option<SecretString>)>,
    ) -> Result<()> {
        for (n, v) in fields {
            self.write_secret_field(
                id,
                &FieldSelector::Custom(n),
                v.unwrap_or_else(|| SecretString::from(String::new())),
            )
            .await?;
        }
        Ok(())
    }
    /// Read-modify-write of hidden custom fields in **one** item update. `merge` gets the
    /// current values of the named fields (a missing field is absent from the map) from the
    /// freshest copy of the item the backend has when it writes, and returns the changes in the
    /// form of `write_secret_fields`. The backend may call it again on a retry. The default reads
    /// the fields and then writes (not atomic); backends override it.
    async fn merge_secret_fields(
        &self,
        id: Uuid,
        names: Vec<String>,
        merge: SecretMerge,
    ) -> Result<()> {
        let mut cur = std::collections::HashMap::new();
        for n in names {
            match self.read_fields(id, &[FieldSelector::Custom(n.clone())]).await {
                Ok(v) => {
                    if let Some((_, s)) = v.into_iter().next() {
                        cur.insert(n, secrecy::ExposeSecret::expose_secret(&s).to_owned());
                    }
                }
                Err(BackendError::FieldUnavailable { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        let changes = merge(&cur);
        self.write_secret_fields(id, changes).await
    }
    /// Sets (`Some`) or removes (`None`) the text custom field `sesa_secret_id`, `sesa_inbox` or
    /// `sesa_policy`.
    async fn set_meta_field(&self, _id: Uuid, _name: &str, _value: Option<&str>) -> Result<()> {
        Err(BackendError::Unsupported)
    }
    /// Moves an item: share into an organization with collections and/or set the folder.
    async fn move_item(&self, _id: Uuid, _to: MoveItem) -> Result<()> {
        Err(BackendError::Unsupported)
    }
    /// Non-secret data of an item as a proposal (name, type, username, URIs, notes, text and
    /// boolean custom fields except `agent_*`/`sesa_*`; hidden fields and values are omitted).
    async fn read_proposal(&self, _id: Uuid) -> Result<sesa_core::secret::NewItemSpec> {
        Err(BackendError::Unsupported)
    }
    /// Content of one attachment (`attachment:<name>` or `attachment#<id>`), decrypted into
    /// zeroizing memory. `max_bytes` is checked against the announced size before the download
    /// and against the real size after it (`TooLarge`). Never logged.
    async fn read_attachment(
        &self,
        _item_id: Uuid,
        _sel: &FieldSelector,
        _max_bytes: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        Err(BackendError::Unsupported)
    }
    /// Uploads a new attachment (encrypted with a fresh attachment key) to an item the account
    /// may write to. An existing attachment of the same name is replaced.
    async fn add_attachment(
        &self,
        _item_id: Uuid,
        _file_name: &str,
        _content: &[u8],
    ) -> Result<()> {
        Err(BackendError::Unsupported)
    }
    /// Deletes an item permanently (not into the trash).
    async fn delete_item_permanent(&self, _id: Uuid) -> Result<()> {
        Err(BackendError::Unsupported)
    }

    // ---- Sends (P2.12, ADR 0015); defaults: `Unsupported` ----

    /// Creates a Send (text or file) with a fresh send key. Never logs content, key or URL.
    async fn create_send(&self, _send: NewSend) -> Result<CreatedSend> {
        Err(BackendError::Unsupported)
    }
    /// State of all Sends of the account (access counts come from the server).
    async fn send_statuses(&self) -> Result<Vec<SendStatus>> {
        Err(BackendError::Unsupported)
    }
    /// Deletes a Send on the server (the link stops working at once). A Send that no longer
    /// exists is not an error.
    async fn delete_send(&self, _id: &str) -> Result<()> {
        Err(BackendError::Unsupported)
    }

    // ---- quick unlock (P2.9, ADR 0010); defaults: `Unsupported` ----

    /// The decrypted user key (base64), for wrapping by the daemon while the account is
    /// unlocked. The caller must wrap it immediately and zeroize the copy.
    async fn export_user_key(&self) -> Result<SecretString> {
        Err(BackendError::Unsupported)
    }
    /// Unlocks a locked (but still logged-in) account from the user key without a master
    /// password and without a login request. `Auth` if the session or the key is not usable
    /// any more (a full unlock is needed then).
    async fn unlock_with_user_key(&self, _key: &SecretString) -> Result<()> {
        Err(BackendError::Unsupported)
    }

    // ---- approver presence (ADR 0023); default: `Unsupported` ----

    /// Checks the master password of an UNLOCKED account without changing any state (an
    /// unlock-equivalent check on a throw-away crypto instance). `Auth` if it is wrong.
    async fn verify_master_password(&self, _password: &SecretString) -> Result<()> {
        Err(BackendError::Unsupported)
    }
}

/// Error and recovery bookkeeping of [`SyncInfo`].
#[cfg(test)]
mod sync_info_tests {
    use super::SyncInfo;

    #[test]
    fn success_moves_the_sync_error_to_history() {
        let mut s =
            SyncInfo { last_error: Some("network error: timeout".into()), ..Default::default() };
        s.resolve_sync_error();
        assert_eq!(s.last_error, None);
        assert_eq!(s.recovered_error.as_deref(), Some("network error: timeout"));
        assert!(s.recovered_at.is_some());
        // A second success without a new error keeps the history untouched.
        let at = s.recovered_at;
        s.resolve_sync_error();
        assert_eq!(s.recovered_at, at);
    }

    #[test]
    fn only_a_success_of_the_same_kind_resolves_the_error() {
        use super::SyncOrigin::*;
        let (a, b) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        let failed = |o| SyncInfo {
            last_error: Some("boom".into()),
            last_error_origin: Some(o),
            ..Default::default()
        };
        // a revision check does not resolve a full sync error; neither does an item refresh
        let mut s = failed(FullSync);
        s.resolve_sync_error_of(RevisionCheck);
        s.resolve_sync_error_of(Item(a));
        assert_eq!(s.last_error.as_deref(), Some("boom"));
        s.resolve_sync_error_of(FullSync);
        assert_eq!(s.last_error, None);
        // an item refresh resolves only an error of the same item
        let mut s = failed(Item(a));
        s.resolve_sync_error_of(Item(b));
        s.resolve_sync_error_of(RevisionCheck);
        assert!(s.last_error.is_some());
        s.resolve_sync_error_of(Item(a));
        assert!(s.last_error.is_none() && s.recovered_error.as_deref() == Some("boom"));
        // a revision check resolves a revision-check error, a full sync everything
        let mut s = failed(RevisionCheck);
        s.resolve_sync_error_of(Item(a));
        assert!(s.last_error.is_some());
        s.resolve_sync_error_of(RevisionCheck);
        assert!(s.last_error.is_none());
        let mut s = failed(Item(a));
        s.resolve_sync_error_of(FullSync);
        assert!(s.last_error.is_none());
    }

    #[test]
    fn websocket_reconnect_clears_the_hub_error_and_counter() {
        // A transient reset of an established session: counter stays 0, error is remembered.
        let mut s = SyncInfo {
            hub_error: Some("websocket: IO error: Connection reset by peer".into()),
            ..Default::default()
        };
        s.resolve_hub_error();
        assert_eq!(s.hub_error, None);
        assert_eq!(s.hub_failures, 0);
        assert_eq!(
            s.recovered_error.as_deref(),
            Some("websocket: IO error: Connection reset by peer")
        );
        // Failed handshakes, then a connect.
        s.hub_failures = 4;
        s.hub_error = Some("websocket: HTTP error: 502 Bad Gateway".into());
        s.resolve_hub_error();
        assert_eq!(s.hub_failures, 0);
        assert_eq!(s.recovered_error.as_deref(), Some("websocket: HTTP error: 502 Bad Gateway"));
        // The hub error does not touch a sync error.
        s.last_error = Some("x".into());
        s.resolve_hub_error();
        assert_eq!(s.last_error.as_deref(), Some("x"));
    }
}
