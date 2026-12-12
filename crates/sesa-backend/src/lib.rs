//! `VaultBackend` trait, shared types and (feature `mock`) an in-memory mock.
//!
//! Real implementations (SDK, bw CLI, ...) live in separate crates/modules and implement
//! [`VaultBackend`]. The trait is object safe: the daemon holds `Box<dyn VaultBackend>`.

#[cfg(any(test, feature = "mock"))]
pub mod mock;

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::{ItemRef, VaultScope};
use sesa_core::selector::FieldSelector;
use uuid::Uuid;

/// Result type of backend operations.
pub type Result<T> = std::result::Result<T, BackendError>;

/// Error of a vault backend. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("vault is not unlocked")]
    NotUnlocked,
    #[error("item not found")]
    NotFound,
    /// The item exists but the requested field cannot be read (never includes values).
    #[error("field \"{field}\" {reason}")]
    FieldUnavailable {
        /// Selector display form, e.g. `username` or `field:token`.
        field: String,
        reason: FieldUnavailableReason,
    },
    /// Several items match a name; the caller must pick one.
    #[error("ambiguous item reference ({} candidates)", .0.len())]
    Ambiguous(Vec<ItemSummary>),
    #[error("forbidden")]
    Forbidden,
    /// The item changed on the server since it was read (revision mismatch).
    #[error("conflict (item changed)")]
    Conflict,
    #[error("two-factor authentication required")]
    TwoFactorRequired,
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("rate limited")]
    RateLimited { retry_after: Option<Duration> },
    #[error("not supported by this backend")]
    Unsupported,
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
    LoggedOut,
    Locked,
    Unlocked,
}

/// What a backend can do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub sso: bool,
    pub password: bool,
    pub api_key: bool,
    pub totp_2fa: bool,
    /// Can write custom fields (needed for the grant mirror).
    pub write_fields: bool,
    /// Emits [`BackendEvent`]s without polling.
    pub watch: bool,
}

/// Callbacks for interactive login; implemented by the daemon (prompting an approver).
#[async_trait]
pub trait LoginInteractor: Send + Sync {
    async fn master_password(&self, account: &AccountId) -> Result<SecretString>;
    async fn totp_code(&self, account: &AccountId) -> Result<String>;
    async fn open_browser(&self, url: &str) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    Other,
}

/// A selectable field of an item (no value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDescriptor {
    pub selector: FieldSelector,
    pub label: String,
    /// Value is sensitive (hidden in pickers by default).
    pub secret: bool,
}

/// Item metadata without any values. `agent_*` fields are never listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: Uuid,
    pub name: String,
    pub scope: VaultScope,
    pub kind: ItemKind,
    pub fields: Vec<FieldDescriptor>,
    /// Item requires master password re-prompt.
    pub reprompt: bool,
    /// The account may write to the item (grant mirror possible).
    pub writable: bool,
    pub revision: DateTime<Utc>,
}

/// Change notification of a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendEvent {
    ItemChanged(Uuid),
    ItemDeleted(Uuid),
    FullSyncRequired,
    LoggedOut,
    Locked,
}

/// Access to one Vaultwarden account.
///
/// Write operations are restricted to the grant mirror: `upsert_text_field` and
/// `remove_field` accept only names starting with `agent_` (else `Forbidden`), and
/// `read_fields` refuses `agent_*` fields (`Forbidden`). Use `agent_fields` for those.
#[async_trait]
pub trait VaultBackend: Send + Sync {
    fn account(&self) -> &AccountId;
    fn capabilities(&self) -> Capabilities;
    async fn status(&self) -> BackendStatus;
    async fn login_and_unlock(&self, ui: &dyn LoginInteractor) -> Result<()>;
    async fn lock(&self) -> Result<()>;
    async fn sync(&self) -> Result<()>;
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
    /// Custom fields named `agent_*` as `(name, value)`.
    async fn agent_fields(&self, item_id: Uuid) -> Result<Vec<(String, String)>>;
    /// Creates or updates a non-hidden text custom field named `agent_*`.
    async fn upsert_text_field(&self, item_id: Uuid, name: &str, value: &str) -> Result<()>;
    /// Removes a custom field named `agent_*`.
    async fn remove_field(&self, item_id: Uuid, name: &str) -> Result<()>;
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<BackendEvent>;
}
