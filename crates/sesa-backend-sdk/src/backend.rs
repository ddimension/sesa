//! `SdkBackend`: `VaultBackend` for Vaultwarden on top of the Bitwarden SDK.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bitwarden_api_api::models::{
    CipherDetailsResponseModel, CipherRequestModel, CollectionDetailsResponseModel,
    PrivateKeysResponseModel,
};
use bitwarden_collections::collection::Collection;
use bitwarden_collections::collection_client::CollectionsClient;
use bitwarden_core::key_management::MasterPasswordUnlockData;
use bitwarden_core::key_management::account_cryptographic_state::WrappedAccountCryptographicState;
use bitwarden_core::key_management::crypto::{
    InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest,
};
use bitwarden_core::{Client, ClientSettings, DeviceType, FromClient};
use bitwarden_crypto::{EncString, Kdf};
use bitwarden_vault::{Cipher, CipherView, FieldType, FieldView, Folder, VaultClientExt};
use futures_util::{SinkExt, StreamExt};
use reqwest::Method;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use sesa_backend::{
    BackendError, BackendEvent, BackendStatus, Capabilities, CollectionInfo, CreateItem,
    CreatedSend, FolderInfo, ItemSummary, LoginInteractor, MetaItem, MoveItem, NewSend,
    NotificationsReason, NotificationsState, OrgInfo, Result, SendStatus, SyncInfo, SyncMode,
    SyncOrigin, UpdateItem, VaultBackend,
};
use sesa_core::config::{AccountConfig, AuthMethod, InstanceConfig, UnlockMethod};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::{ItemKey, ItemRef};
use sesa_core::selector::FieldSelector;
use tokio::sync::{Mutex, Notify, broadcast};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::auth::{
    self, PROVIDER_REMEMBER, PROVIDER_TOTP, TokenFailure, TokenResponse, TokenResult, Tokens,
};
use crate::device::{DeviceState, SecretStore};
use crate::device_login;
use crate::http::{CLIENT_VERSION, Http, map_api_error};
use crate::model::{CollInfo, Ctx, ItemData};
use crate::restart;
use crate::sso;
use crate::sync::{HUB_RETRY_MAX, SyncCtl, SyncOps, hub_retry_delay};
use crate::watch::{self, Action};

/// Refresh the access token when it expires within this margin.
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// Maximum attempts for a field write on revision conflicts.
const MAX_WRITE_ATTEMPTS: usize = 3;
/// Maximum number of two-factor code prompts per login.
const MAX_TOTP_PROMPTS: usize = 3;
const WS_PING_INTERVAL: Duration = Duration::from_secs(15);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Limit of the websocket handshake.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Retry delay while the server has no notification hub.
const NO_HUB_RETRY: Duration = Duration::from_secs(3600);

/// Servers before Vaultwarden 1.38 may send only `privateKey`, which means V1 encryption.
fn account_state(profile: &Value) -> Result<WrappedAccountCryptographicState> {
    let keys = &profile["accountKeys"];
    if keys.is_null() {
        let private_key = profile["privateKey"]
            .as_str()
            .ok_or_else(|| internal("sync: profile.privateKey missing"))?
            .parse()
            .map_err(|_| internal("sync: profile.privateKey malformed"))?;
        return Ok(WrappedAccountCryptographicState::V1 { private_key });
    }
    let keys: PrivateKeysResponseModel = serde_json::from_value(keys.clone())
        .map_err(|_| internal("sync: profile.accountKeys malformed"))?;
    WrappedAccountCryptographicState::try_from(&keys)
        .map_err(|e| internal(format!("sync: profile.accountKeys: {e}")))
}

fn placeholder_kdf() -> Kdf {
    Kdf::PBKDF2 {
        iterations: std::num::NonZeroU32::new(600_000).expect("non-zero"),
    }
}

/// What unlocks the SDK crypto after the tokens are in place.
enum UnlockKey {
    Password(SecretString),
    /// Answer of an approved auth request: our request private key and the user key encrypted
    /// to it (both base64/EncString text).
    Device {
        private_key: SecretString,
        protected_key: SecretString,
    },
    /// The decrypted user key (base64), e.g. from a quick unlock.
    UserKey(SecretString),
}

/// Server ids that are safe to put into a URL path.
fn is_path_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// How long the start waits for the keyring (a locked one may show a prompt).
const KEYRING_TIMEOUT: Duration = Duration::from_secs(10);

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs a blocking keyring call on a thread of its own: it can hang on an unlock prompt, and
/// the runtime would wait for a `spawn_blocking` task when the daemon ends.
async fn off_runtime<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.await.map_err(|_| internal("keyring access failed"))
}

fn internal(e: impl std::fmt::Display) -> BackendError {
    BackendError::Internal(e.to_string())
}

#[derive(Default)]
struct Cache {
    items: HashMap<Uuid, ItemData>,
    ctx: Ctx,
}

struct Inner {
    account: AccountId,
    email: String,
    auth: AuthMethod,
    unlock: Vec<UnlockMethod>,
    remember_two_factor: bool,
    http: Http,
    device: Mutex<DeviceState>,
    tokens: Mutex<Option<Tokens>>,
    sdk: RwLock<Option<Client>>,
    cache: RwLock<Cache>,
    events: broadcast::Sender<BackendEvent>,
    watcher: StdMutex<Option<JoinHandle<()>>>,
    /// Cuts the wait before the next notification hub attempt short.
    reconnect: Notify,
    /// Sync / notification state for the status page.
    sync_state: StdMutex<SyncInfo>,
    /// Single-flight full syncs, change queue, revision of the last full sync.
    ctl: Arc<SyncCtl>,
    /// `[sync] poll_interval` in seconds.
    poll_secs: AtomicU64,
    login_lock: Mutex<()>,
    /// Encrypted organization keys (org id -> key) last loaded into the SDK; a sync that lists
    /// other keys (an organization joined or confirmed after the unlock) loads them again.
    org_keys: StdMutex<serde_json::Map<String, Value>>,
}

/// Vaultwarden backend based on the Bitwarden SDK (see `docs/vaultwarden-backends.md`).
pub struct SdkBackend {
    inner: Arc<Inner>,
}

impl Drop for SdkBackend {
    fn drop(&mut self) {
        if let Some(h) = self.inner.watcher.lock().ok().and_then(|mut w| w.take()) {
            h.abort();
        }
    }
}

impl SdkBackend {
    /// Creates the backend for one account. `state_dir` holds `devices/<account>.json`.
    pub fn new(
        instance: &InstanceConfig,
        account: &AccountConfig,
        state_dir: &Path,
    ) -> Result<Self> {
        Self::with_store(instance, account, state_dir, crate::device::default_store())
    }

    /// Like [`Self::new`] with an explicit store for the remember token (tests use an in-memory
    /// store so the real keyring is never touched).
    pub fn with_store(
        instance: &InstanceConfig,
        account: &AccountConfig,
        state_dir: &Path,
        store: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        let auth = account.auth.unwrap_or(if instance.sso {
            AuthMethod::Sso
        } else {
            AuthMethod::Password
        });
        let device = DeviceState::load_or_create_with(
            state_dir,
            instance.id.as_str(),
            account.id.as_str(),
            store,
        )?;
        let (events, _) = broadcast::channel(256);
        Ok(Self {
            inner: Arc::new(Inner {
                account: account.id.clone(),
                email: account.email.trim().to_lowercase(),
                remember_two_factor: account.remember_two_factor.unwrap_or(true),
                auth,
                unlock: if account.unlock.is_empty() {
                    vec![UnlockMethod::Password]
                } else {
                    account.unlock.clone()
                },
                http: Http::new(&instance.url, false)?,
                device: Mutex::new(device),
                tokens: Mutex::new(None),
                sdk: RwLock::new(None),
                cache: RwLock::new(Cache::default()),
                events,
                watcher: StdMutex::new(None),
                reconnect: Notify::new(),
                sync_state: StdMutex::new(SyncInfo::default()),
                ctl: Arc::new(SyncCtl::default()),
                poll_secs: AtomicU64::new(300),
                login_lock: Mutex::new(()),
                org_keys: StdMutex::new(serde_json::Map::new()),
            }),
        })
    }

    /// Sets the interval of the revision poll while the notification hub is not connected
    /// (`[sync] poll_interval`); read when an account is unlocked.
    pub fn set_poll_interval(&self, d: Duration) {
        self.inner
            .poll_secs
            .store(d.as_secs().max(1), Ordering::Relaxed);
    }

    /// Test support: length of the password history of an item (decrypts the cached cipher).
    #[doc(hidden)]
    pub async fn __password_history_len(&self, id: Uuid) -> Result<usize> {
        let sdk = self.inner.sdk()?;
        let raw = self.inner.with_item(id, |i| Ok(i.raw.clone()))?;
        let model: CipherDetailsResponseModel = serde_json::from_value(raw).map_err(internal)?;
        let cipher = Cipher::try_from(model).map_err(internal)?;
        let view = sdk
            .vault()
            .ciphers()
            .decrypt(cipher)
            .await
            .map_err(internal)?;
        Ok(view.password_history.map_or(0, |h| h.len()))
    }

    /// Test support: HTTP status of an authenticated `GET /api<path>` (e.g. 404 after a
    /// permanent delete; a trashed cipher would still answer 200).
    #[doc(hidden)]
    pub async fn __api_status(&self, path: &str) -> Result<u16> {
        Ok(self.inner.api(Method::GET, path, None).await?.0)
    }

    /// Test support: HTTP status of an authenticated `DELETE /api<path>` (cleanup of test
    /// folders and collections, which the backend trait cannot delete).
    #[doc(hidden)]
    pub async fn __api_delete(&self, path: &str) -> Result<u16> {
        Ok(self.inner.api(Method::DELETE, path, None).await?.0)
    }

    /// Test support: stops the notification watcher without locking.
    #[doc(hidden)]
    pub fn __stop_watcher(&self) {
        if let Some(h) = self.inner.watcher.lock().ok().and_then(|mut w| w.take()) {
            h.abort();
        }
    }

    /// Test support (Spike C): plays the approving device ("phone") of a login with device:
    /// lists the pending auth requests of the user and answers them (`approve`) with the user
    /// key encrypted to the requester's public key. Returns the fingerprint phrases handled and
    /// the key names of the first listed request (shape documentation, no values).
    #[doc(hidden)]
    pub async fn __answer_auth_requests(
        &self,
        approve: bool,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let i = &self.inner;
        let sdk = i.sdk()?;
        let text = i.api_ok(Method::GET, "/auth-requests", None).await?;
        let v: Value = serde_json::from_str(&text).map_err(internal)?;
        let shape = v["data"]
            .get(0)
            .and_then(Value::as_object)
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        let device_id = i.device.lock().await.device_id();
        let mut done = Vec::new();
        for r in device_login::parse_pending(&i.email, &v) {
            if r.answered {
                continue;
            }
            let pk: bitwarden_encoding::B64 = r.public_key.parse().map_err(internal)?;
            let key = if approve {
                let k = sdk.auth().approve_auth_request(pk).map_err(internal)?;
                serde_json::to_value(&k)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .ok_or_else(|| internal("approved key"))?
            } else {
                String::new()
            };
            let body = serde_json::json!({
                "deviceIdentifier": device_id.to_string(),
                "key": key,
                "requestApproved": approve,
            });
            i.api_ok(
                Method::PUT,
                &format!("/auth-requests/{}", r.id),
                Some(&body),
            )
            .await?;
            done.push(r.fingerprint);
        }
        Ok((done, shape))
    }

    /// Device id of this account (stable across restarts).
    pub async fn device_id(&self) -> Uuid {
        self.inner.device.lock().await.device_id()
    }
}

impl Inner {
    fn emit(&self, e: BackendEvent) {
        let _ = self.events.send(e);
    }

    fn set_sync_state(&self, f: impl FnOnce(&mut SyncInfo)) {
        if let Ok(mut s) = self.sync_state.lock() {
            f(&mut s);
        }
    }

    /// Counts a failed request (network trouble, 5xx, 429) for the status page.
    fn count_server_error(&self, e: &BackendError) {
        if matches!(
            e,
            BackendError::Network(_) | BackendError::RateLimited { .. }
        ) {
            self.set_sync_state(|s| s.server_errors += 1);
        }
    }

    fn poll_interval(&self) -> Duration {
        Duration::from_secs(self.poll_secs.load(Ordering::Relaxed))
    }

    fn note_error(&self, e: &BackendError, origin: SyncOrigin) {
        let msg = sanitize_error(&e.to_string());
        self.set_sync_state(|s| {
            s.last_error = Some(msg);
            s.last_error_origin = Some(origin);
        });
    }

    fn sdk(&self) -> Result<Client> {
        self.sdk
            .read()
            .map_err(|_| internal("poisoned"))?
            .clone()
            .ok_or(BackendError::NotUnlocked)
    }

    fn new_sdk(&self) -> Client {
        Client::new(Some(ClientSettings {
            identity_url: self.http.identity(""),
            api_url: self.http.api(""),
            user_agent: "sesa".into(),
            device_type: DeviceType::LinuxCLI,
            device_identifier: None,
            bitwarden_client_version: Some(CLIENT_VERSION.into()),
            bitwarden_package_type: None,
            ..Default::default()
        }))
    }

    // ---- tokens ----

    fn expired(&self) -> BackendError {
        BackendError::SessionExpired(self.account.to_string())
    }

    fn session_expired(&self) -> bool {
        self.sync_state.lock().is_ok_and(|s| s.session_expired)
    }

    async fn store_tokens(&self, t: &TokenResponse) -> Result<()> {
        *self.tokens.lock().await = Some(Tokens::from_response(t));
        self.set_sync_state(|s| s.session_expired = false);
        if let Some(rt) = &t.two_factor_token
            && self.remember_two_factor
        {
            self.device
                .lock()
                .await
                .set_remember_token(Some(rt.clone()))?;
            tracing::info!(account = %self.account, "two-factor remember token stored");
        }
        Ok(())
    }

    /// Refreshes with the stored refresh token (tokens guard must be held by the caller).
    async fn refresh_locked(&self, g: &mut Option<Tokens>) -> Result<()> {
        let rt = g
            .as_ref()
            .and_then(|t| t.refresh.clone())
            .ok_or_else(|| self.expired())?;
        match auth::refresh(&self.http, &rt).await {
            Ok(r) => {
                let mut t = Tokens::from_response(&r);
                if t.refresh.is_none() {
                    t.refresh = Some(rt);
                }
                *g = Some(t);
                tracing::debug!(account = %self.account, "access token refreshed");
                Ok(())
            }
            Err(BackendError::Auth(_)) => {
                *g = None;
                self.set_sync_state(|s| s.session_expired = true);
                tracing::warn!(account = %self.account, "session expired: the server refused the refresh token");
                Err(self.expired())
            }
            Err(e) => Err(e),
        }
    }

    async fn access_token(&self) -> Result<SecretString> {
        let mut g = self.tokens.lock().await;
        if g.is_none() {
            return Err(if self.session_expired() {
                self.expired()
            } else {
                BackendError::NotUnlocked
            });
        }
        if g.as_ref().is_some_and(|t| t.expires_within(REFRESH_MARGIN)) {
            self.refresh_locked(&mut g).await?;
        }
        g.as_ref()
            .map(|t| t.access.clone())
            .ok_or(BackendError::NotUnlocked)
    }

    /// After a 401: refresh unless somebody else already did.
    async fn refresh_after_401(&self, stale: &SecretString) -> Result<()> {
        let mut g = self.tokens.lock().await;
        if g.as_ref()
            .is_some_and(|t| t.access.expose_secret() != stale.expose_secret())
        {
            return Ok(());
        }
        if let Err(e) = self.refresh_locked(&mut g).await {
            drop(g);
            if matches!(e, BackendError::SessionExpired(_)) {
                self.teardown(Some(BackendEvent::LoggedOut)).await;
            }
            return Err(e);
        }
        Ok(())
    }

    /// Authenticated API call (`path` below `/api`). One retry after refreshing on 401.
    async fn api(&self, method: Method, path: &str, body: Option<&Value>) -> Result<(u16, String)> {
        let url = self.http.api(path);
        for attempt in 0..2 {
            let tok = self.access_token().await?;
            let resp = self
                .http
                .send(|c| {
                    let rb = c
                        .request(method.clone(), &url)
                        .bearer_auth(tok.expose_secret());
                    match body {
                        Some(b) => rb.json(b),
                        None => rb,
                    }
                })
                .await
                .inspect_err(|e| self.count_server_error(e))?;
            let status = resp.status().as_u16();
            if status == 401 && attempt == 0 {
                self.refresh_after_401(&tok).await?;
                continue;
            }
            if status >= 500 || status == 429 {
                self.set_sync_state(|s| s.server_errors += 1);
            }
            let text = resp
                .text()
                .await
                .map_err(|e| BackendError::Network(e.without_url().to_string()))?;
            return Ok((status, text));
        }
        Err(BackendError::Auth("unauthorized".into()))
    }

    async fn api_ok(&self, method: Method, path: &str, body: Option<&Value>) -> Result<String> {
        let (st, text) = self.api(method, path, body).await?;
        if (200..300).contains(&st) {
            Ok(text)
        } else {
            Err(map_api_error(st, &text, None))
        }
    }

    // ---- restart (ADR 0042) ----

    async fn keep_session(&self, ttl: Duration) -> Result<bool> {
        if ttl.is_zero() {
            return Ok(false);
        }
        let token = self
            .tokens
            .lock()
            .await
            .as_ref()
            .and_then(|t| t.refresh.clone());
        let Some(token) = token else {
            return Ok(false);
        };
        let mut device = self.device.lock().await;
        let value = restart::encode(
            restart::Binding {
                url: self.http.base(),
                email: &self.email,
                device_id: device.device_id(),
            },
            &token,
            unix_now().saturating_add(ttl.as_secs()),
        );
        let (store, key) = (device.secret_store(), device.restart_key().to_owned());
        // before the write: a half written entry is looked for and removed at the next start
        device.set_restart_pending(true)?;
        match off_runtime(move || restart::put(store.as_ref(), &key, &value)).await? {
            Ok(()) => {
                tracing::info!(account = %self.account, "refresh token kept in the keyring for the restart");
                Ok(true)
            }
            Err(e) => {
                tracing::info!(
                    account = %self.account,
                    "refresh token not kept across the restart: no keyring ({})", e.0
                );
                device.set_restart_pending(false)?;
                Ok(false)
            }
        }
    }

    async fn resume_session(&self, resume: bool) -> Result<bool> {
        // A sign-in that arrives meanwhile waits and then finds the session.
        let _g = self.login_lock.lock().await;
        let (value, device_id) = {
            let mut device = self.device.lock().await;
            if !device.restart_pending() {
                return Ok(false);
            }
            let (store, key) = (device.secret_store(), device.restart_key().to_owned());
            let read = tokio::time::timeout(
                KEYRING_TIMEOUT,
                off_runtime(move || restart::take(store.as_ref(), &key)),
            )
            .await;
            device.set_restart_pending(false)?;
            let value = match read {
                Ok(Ok(Ok(v))) => v,
                _ => {
                    tracing::info!(account = %self.account, "the kept refresh token cannot be read from the keyring");
                    None
                }
            };
            (value, device.device_id())
        };
        let Some(value) = value.filter(|_| resume) else {
            return Ok(false);
        };
        let binding = restart::Binding {
            url: self.http.base(),
            email: &self.email,
            device_id,
        };
        let token = match restart::decode(&value, binding, unix_now()) {
            Ok(t) => t,
            Err(why) => {
                tracing::info!(account = %self.account, ?why, "kept refresh token not used");
                return Ok(false);
            }
        };
        // Set before the refresh: a stop during the request keeps the token again. The empty
        // access token is already expired, so it is never sent.
        {
            let mut g = self.tokens.lock().await;
            if g.is_some() {
                return Ok(false);
            }
            *g = Some(Tokens {
                access: SecretString::from(String::new()),
                refresh: Some(token.clone()),
                expires_at: Instant::now(),
            });
        }
        match auth::refresh(&self.http, &token).await {
            Ok(r) => {
                let mut t = Tokens::from_response(&r);
                t.refresh.get_or_insert(token);
                *self.tokens.lock().await = Some(t);
            }
            // Refused: the ordinary sign-in follows, without an "expired" notice.
            Err(BackendError::Auth(_)) => {
                *self.tokens.lock().await = None;
                tracing::info!(account = %self.account, "the server refused the kept refresh token");
                return Ok(false);
            }
            // Server not reachable: the next use refreshes.
            Err(e) => {
                tracing::info!(account = %self.account, "kept session not refreshed yet: {e}");
            }
        }
        tracing::info!(account = %self.account, "session resumed after the restart");
        Ok(true)
    }

    // ---- login ----

    /// Token request with two-factor handling (remember token, then TOTP prompts).
    async fn token_flow(
        &self,
        http: &Http,
        ui: &dyn LoginInteractor,
        base: Vec<(&'static str, String)>,
        two_factor: bool,
    ) -> Result<()> {
        let remember = if two_factor && self.remember_two_factor {
            self.device.lock().await.remember_token()
        } else {
            None
        };
        let mut mode_remember = remember.is_some();
        let mut prompts = 0;
        let mut extra: Vec<(&'static str, String)> = match &remember {
            Some(t) => vec![
                ("two_factor_provider", PROVIDER_REMEMBER.into()),
                ("two_factor_token", t.expose_secret().to_owned()),
            ],
            None => vec![],
        };
        loop {
            let mut form = base.clone();
            form.extend(extra.iter().cloned());
            match auth::token_request(http, form).await? {
                TokenResult::Ok(t) => {
                    // Says why the next sign-in will ask for a code again.
                    if prompts > 0 && self.remember_two_factor && t.two_factor_token.is_none() {
                        tracing::info!(
                            account = %self.account,
                            "the server returned no remember token (disabled on the server?)"
                        );
                    }
                    return self.store_tokens(&t).await;
                }
                TokenResult::Failed(
                    f @ (TokenFailure::RateLimited | TokenFailure::InvalidCredentials),
                ) => {
                    return Err(f.into_error());
                }
                TokenResult::Failed(f) if !two_factor => return Err(f.into_error()),
                TokenResult::Failed(f) => {
                    if mode_remember {
                        // Remember token rejected: forget it and ask the server again without it.
                        tracing::info!(account = %self.account, "remember token rejected");
                        self.device.lock().await.set_remember_token(None)?;
                        mode_remember = false;
                        extra.clear();
                        continue;
                    }
                    match &f {
                        TokenFailure::TwoFactorRequired(p)
                            if !p.is_empty() && !p.iter().any(|x| x == PROVIDER_TOTP) =>
                        {
                            return Err(BackendError::Auth(
                                "only TOTP two-factor authentication is supported".into(),
                            ));
                        }
                        TokenFailure::TwoFactorRequired(_) | TokenFailure::InvalidTwoFactor => {}
                        _ => return Err(f.into_error()),
                    }
                    if prompts >= MAX_TOTP_PROMPTS {
                        return Err(BackendError::Auth(
                            "two-factor authentication failed".into(),
                        ));
                    }
                    prompts += 1;
                    // A code of an already used 30 s step is rejected as invalid: prompt again.
                    let code = ui.totp_code(&self.account).await?;
                    extra = auth::totp_fields(&code, self.remember_two_factor);
                }
            }
        }
    }

    async fn device_fields(&self) -> Vec<(&'static str, String)> {
        auth::device_fields(self.device.lock().await.device_id())
    }

    async fn password_login(&self, ui: &dyn LoginInteractor, pw: &SecretString) -> Result<()> {
        let kdf = auth::prelogin(&self.http, &self.email).await?;
        let (p, e) = (pw.clone(), self.email.clone());
        let hash = tokio::task::spawn_blocking(move || auth::server_password_hash(&p, &e, &kdf))
            .await
            .map_err(internal)??;
        let mut base = vec![
            ("grant_type", "password".to_owned()),
            ("username", self.email.clone()),
            ("password", hash.expose_secret().to_owned()),
            ("scope", "api offline_access".to_owned()),
            ("client_id", "cli".to_owned()),
        ];
        base.extend(self.device_fields().await);
        self.token_flow(&self.http, ui, base, true).await
    }

    async fn sso_login(&self, ui: &dyn LoginInteractor) -> Result<()> {
        // A relayed login (remote approver) is answered by the approver's machine: no listener
        // here, the redirect URI only names the port the approver has to catch it on.
        let lb = if ui.sso_relay() {
            None
        } else {
            Some(sso::Loopback::bind().await?)
        };
        let port = lb.as_ref().map_or(*sso::PORTS.start(), |l| l.port);
        let redirect = sso::redirect_uri(port);
        let pkce = sso::new_pkce();
        let state = sso::new_state();
        let url = sso::authorize_url(self.http.base(), &redirect, &state, &pkce.challenge)?;
        ui.open_browser(&url).await?;
        let code = match &lb {
            Some(lb) => {
                // Also ends when the login is cancelled (dialog closed): the listener and the
                // login lock must not stay held for the whole timeout.
                let cancelled = async {
                    while !ui.device_login_cancelled() {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                };
                tokio::select! {
                    r = lb.wait_for_code(&state, sso::TIMEOUT) => r?,
                    () = cancelled => return Err(BackendError::Auth("SSO login cancelled".into())),
                }
            }
            None => sso::wait_relayed(ui, &state, sso::TIMEOUT).await?,
        };
        drop(lb);
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.expose_secret().to_owned()),
            ("code_verifier", pkce.verifier.expose_secret().to_owned()),
            ("redirect_uri", redirect),
            ("client_id", "cli".to_owned()),
            ("scope", "api offline_access".to_owned()),
        ];
        form.extend(self.device_fields().await);
        // The code survives a two-factor challenge: Vaultwarden consumes it only when it
        // issues the tokens, so the same request is repeated with the second factor.
        let http = Http::new(self.http.base(), true)?;
        self.token_flow(&http, ui, form, true).await
    }

    // ---- unlock / sync ----

    /// `GET /api/accounts/revision-date`: epoch milliseconds of the last change of the vault.
    async fn revision_date(&self) -> Result<i64> {
        let text = self
            .api_ok(Method::GET, "/accounts/revision-date", None)
            .await?;
        let v: Value = serde_json::from_str(text.trim())
            .map_err(|_| internal("revision date: malformed answer"))?;
        let rev = v
            .as_i64()
            .or_else(|| v.as_f64().map(|f| f as i64))
            .ok_or_else(|| internal("revision date: not a number"))?;
        self.set_sync_state(|s| {
            s.last_revision_check = Some(chrono::Utc::now());
            s.resolve_sync_error_of(SyncOrigin::RevisionCheck);
        });
        Ok(rev)
    }

    /// Full sync response plus the server revision read just before it (a change during the
    /// download makes the next check see a newer revision, so nothing is missed). A failing
    /// revision request is not an error: the next check then simply syncs again.
    async fn fetch_sync(&self) -> Result<(Value, Option<i64>)> {
        let rev = self.revision_date().await.ok();
        let text = self
            .api_ok(Method::GET, "/sync?excludeDomains=true", None)
            .await?;
        let v = serde_json::from_str(&text).map_err(|e| internal(format!("sync response: {e}")))?;
        Ok((v, rev))
    }

    async fn unlock_crypto(&self, sdk: &Client, sync: &Value, key: UnlockKey) -> Result<()> {
        let p = &sync["profile"];
        let user_id =
            serde_json::from_value(p["id"].clone()).map_err(|_| internal("sync: profile id"))?;
        let enc = |k: &str| -> Result<EncString> {
            p[k].as_str()
                .ok_or_else(|| internal(format!("sync: profile.{k} missing")))?
                .parse()
                .map_err(|_| internal(format!("sync: profile.{k} malformed")))
        };
        let (kdf, method, fail_msg) = match key {
            UnlockKey::Password(pw) => {
                let kdf = auth::prelogin(&self.http, &self.email).await?;
                (
                    kdf.clone(),
                    InitUserCryptoMethod::MasterPasswordUnlock {
                        password: pw.expose_secret().to_owned(),
                        master_password_unlock: MasterPasswordUnlockData {
                            kdf: kdf as Kdf,
                            master_key_wrapped_user_key: enc("key")?,
                            salt: self.email.clone(),
                            contained_key_id: None,
                        },
                    },
                    "invalid master password",
                )
            }
            // The KDF parameters are only used for PIN unlocks; no prelogin round trip needed.
            UnlockKey::Device {
                private_key,
                protected_key,
            } => (
                placeholder_kdf(),
                auth_request_method(&private_key, &protected_key)?,
                "device login answer could not be decrypted",
            ),
            UnlockKey::UserKey(k) => (
                placeholder_kdf(),
                InitUserCryptoMethod::DecryptedKey {
                    decrypted_user_key: k.expose_secret().to_owned(),
                },
                "quick unlock key rejected",
            ),
        };
        let req = InitUserCryptoRequest {
            user_id: Some(user_id),
            kdf_params: kdf,
            email: self.email.clone(),
            account_cryptographic_state: account_state(p)?,
            method,
            upgrade_token: None,
        };
        sdk.crypto()
            .initialize_user_crypto(req)
            .await
            .map_err(|_| BackendError::Auth(fail_msg.into()))?;
        let keys = org_keys_of(sync);
        if !keys.is_empty() {
            Self::load_org_keys(sdk, &keys).await?;
        }
        if let Ok(mut k) = self.org_keys.lock() {
            *k = keys;
        }
        Ok(())
    }

    async fn load_org_keys(sdk: &Client, keys: &serde_json::Map<String, Value>) -> Result<()> {
        let organization_keys =
            serde_json::from_value(Value::Object(keys.clone())).map_err(internal)?;
        sdk.crypto()
            .initialize_org_crypto(InitOrgCryptoRequest { organization_keys })
            .await
            .map_err(|e| internal(format!("org keys: {e}")))
    }

    /// Loads the organization keys again when the sync lists others than the SDK has (an
    /// organization joined or confirmed after the unlock; without this its items and collection
    /// names stay undecryptable until the next unlock). Failures are logged; the sync goes on.
    async fn refresh_org_keys(&self, sdk: &Client, sync: &Value) {
        let keys = org_keys_of(sync);
        let changed = self.org_keys.lock().map(|k| *k != keys).unwrap_or(false);
        if !changed || keys.is_empty() {
            return;
        }
        match Self::load_org_keys(sdk, &keys).await {
            Ok(()) => {
                tracing::info!(account = %self.account, organizations = keys.len(), "organization keys reloaded after a membership change");
                if let Ok(mut k) = self.org_keys.lock() {
                    *k = keys;
                }
            }
            Err(e) => {
                tracing::warn!(account = %self.account, error = %e, "organization keys could not be reloaded");
            }
        }
    }

    /// Device login: creates the auth request, shows the fingerprint, waits for the approval
    /// and (unless `have_session`) performs the password-less token request.
    async fn device_login(
        &self,
        ui: &dyn LoginInteractor,
        have_session: bool,
    ) -> Result<UnlockKey> {
        let sdk = self.new_sdk();
        let device_id = self.device.lock().await.device_id();
        let req = device_login::create(&self.http, &sdk, &self.email, device_id).await?;
        ui.device_login_started(&self.account, &req.fingerprint)
            .await?;
        let protected = device_login::wait(&self.http, &req, ui.device_login_timeout(), || {
            ui.device_login_cancelled()
        })
        .await?;
        if !have_session {
            let mut base = vec![
                ("grant_type", "password".to_owned()),
                ("username", self.email.clone()),
                ("password", req.access_code.expose_secret().to_owned()),
                ("authRequest", req.id.to_string()),
                ("scope", "api offline_access".to_owned()),
                ("client_id", "cli".to_owned()),
            ];
            base.extend(self.device_fields().await);
            // The approval stays valid for a while (Vaultwarden: 15 min): if the login rate limit
            // hits now, wait instead of throwing the approval away.
            let mut attempt = 0;
            loop {
                match self.token_flow(&self.http, ui, base.clone(), true).await {
                    Err(BackendError::RateLimited { .. }) if attempt < 4 => {
                        attempt += 1;
                        tracing::warn!(account = %self.account, "login rate limit, retrying the device login token request");
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        if ui.device_login_cancelled() {
                            return Err(BackendError::Auth("device login cancelled".into()));
                        }
                    }
                    r => break r?,
                }
            }
        }
        Ok(UnlockKey::Device {
            private_key: req.private_key,
            protected_key: protected,
        })
    }

    fn build_ctx(sdk: &Client, sync: &Value) -> Ctx {
        let mut ctx = Ctx::default();
        for o in sync["profile"]["organizations"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let (Some(id), Some(name)) = (
                o["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()),
                o["name"].as_str(),
            ) {
                ctx.orgs.insert(id, name.to_owned());
                ctx.org_rules
                    .insert(id, crate::model::OrgRule::from_profile(o));
            }
        }
        let client = CollectionsClient::from_client(sdk);
        for c in sync["collections"].as_array().into_iter().flatten() {
            let Some(id) = c["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                continue;
            };
            let read_only = c["readOnly"].as_bool().unwrap_or(false);
            let name = decrypt_collection_name(&client, c.clone(), id);
            let org_id = c["organizationId"]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok());
            ctx.collections.insert(
                id,
                CollInfo {
                    name,
                    org_id,
                    read_only,
                    reason: read_only.then(|| "read-only access to this collection".to_owned()),
                },
            );
        }
        #[allow(deprecated)]
        for f in sync["folders"].as_array().into_iter().flatten() {
            let Some(id) = f["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                continue;
            };
            let name = serde_json::from_value::<Folder>(f.clone())
                .ok()
                .and_then(|fo| sdk.vault().folders().decrypt(fo).ok())
                .map(|v| v.name)
                .unwrap_or_else(|| id.to_string());
            ctx.folders.insert(id, name);
        }
        ctx
    }

    async fn decrypt_cipher(sdk: &Client, raw: &Value, ctx: &Ctx) -> Result<Option<ItemData>> {
        if !raw["deletedDate"].is_null() {
            return Ok(None);
        }
        let model: CipherDetailsResponseModel = serde_json::from_value(raw.clone())
            .map_err(|e| internal(format!("cipher json: {e}")))?;
        let cipher = Cipher::try_from(model).map_err(|e| internal(format!("cipher: {e}")))?;
        let view = sdk
            .vault()
            .ciphers()
            .decrypt(cipher)
            .await
            .map_err(|e| internal(format!("decrypt: {e}")))?;
        Ok(ItemData::from_view(&view, raw.clone(), ctx))
    }

    /// Organization owners/admins (and managers) may see and use collections that `/api/sync`
    /// does not list for them; merge `/api/organizations/{id}/collections`. Failures are
    /// logged and leave the sync data as it is.
    async fn merge_admin_collections(&self, sdk: &Client, sync: &Value, ctx: &mut Ctx) {
        let client = CollectionsClient::from_client(sdk);
        for o in sync["profile"]["organizations"]
            .as_array()
            .into_iter()
            .flatten()
        {
            // Organization user types: 0 owner, 1 admin, 2 user, 3 manager.
            let ty = o["type"].as_i64().unwrap_or(2);
            let Some(org) = o["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                continue;
            };
            let admin = ty <= 1;
            if !(admin || ty == 3 || o["permissions"]["editAnyCollection"].as_bool() == Some(true))
            {
                continue;
            }
            let (st, text) = match self
                .api(
                    Method::GET,
                    &format!("/organizations/{org}/collections"),
                    None,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(account = %self.account, "organization collections: {e}");
                    continue;
                }
            };
            if !(200..300).contains(&st) {
                tracing::debug!(account = %self.account, status = st, "organization collections not available");
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            for c in v["data"].as_array().into_iter().flatten() {
                let Some(id) = c["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                    continue;
                };
                if ctx.collections.contains_key(&id) {
                    continue;
                }
                // The admin listing has no per-user flags: owners and admins can write to
                // every collection, managers only to those the sync lists.
                let mut j = c.clone();
                j["readOnly"] = false.into();
                j["hidePasswords"] = false.into();
                j["manage"] = true.into();
                let name = decrypt_collection_name(&client, j, id);
                ctx.collections.insert(
                    id,
                    CollInfo {
                        name,
                        org_id: Some(org),
                        read_only: !admin,
                        reason: (!admin).then(|| {
                            "you are not assigned to this collection (organization manager)"
                                .to_owned()
                        }),
                    },
                );
            }
        }
    }

    async fn rebuild_cache(&self, sdk: &Client, sync: &Value, rev: Option<i64>) -> Result<()> {
        self.refresh_org_keys(sdk, sync).await;
        let mut ctx = Self::build_ctx(sdk, sync);
        self.merge_admin_collections(sdk, sync, &mut ctx).await;
        let mut items = HashMap::new();
        for raw in sync["ciphers"].as_array().into_iter().flatten() {
            match Self::decrypt_cipher(sdk, raw, &ctx).await {
                Ok(Some(i)) => {
                    items.insert(i.id, i);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(id = raw["id"].as_str().unwrap_or("?"), error = %e, "skipping undecryptable item")
                }
            }
        }
        let n = items.len();
        *self.cache.write().map_err(|_| internal("poisoned"))? = Cache { items, ctx };
        self.set_sync_state(|s| {
            s.last_sync = Some(chrono::Utc::now());
            s.resolve_sync_error();
            s.full_syncs += 1;
        });
        self.ctl.note_synced(rev);
        tracing::debug!(account = %self.account, items = n, "cache rebuilt");
        Ok(())
    }

    /// The full sync itself (no single-flight, no window): fetch and rebuild the cache.
    async fn resync(&self) -> Result<()> {
        let r = async {
            let sdk = self.sdk()?;
            let (sync, rev) = self.fetch_sync().await?;
            self.rebuild_cache(&sdk, &sync, rev).await
        }
        .await;
        if let Err(e) = &r {
            self.note_error(e, SyncOrigin::FullSync);
        }
        r
    }

    /// Re-fetches and re-decrypts one cipher into the cache. Returns the event to emit.
    async fn refresh_cipher(&self, id: Uuid) -> Result<BackendEvent> {
        let sdk = self.sdk()?;
        let (st, text) = self
            .api(Method::GET, &format!("/ciphers/{id}"), None)
            .await?;
        if st == 404 {
            self.remove_item(id);
            self.ctl.queue.remove(id);
            return Ok(BackendEvent::ItemDeleted(id));
        }
        if !(200..300).contains(&st) {
            return Err(map_api_error(st, &text, None));
        }
        let raw: Value = serde_json::from_str(&text).map_err(internal)?;
        // Clone (not take) the lookup tables: concurrent readers (list_orgs, list_collections,
        // folders) must never see an empty context while this decrypt awaits.
        let ctx = self
            .cache
            .read()
            .map_err(|_| internal("poisoned"))?
            .ctx
            .clone();
        let res = Self::decrypt_cipher(&sdk, &raw, &ctx).await;
        match res? {
            Some(item) => {
                self.cache
                    .write()
                    .map_err(|_| internal("poisoned"))?
                    .items
                    .insert(id, item);
                self.set_sync_state(|s| {
                    s.item_refreshes += 1;
                    s.resolve_sync_error_of(SyncOrigin::Item(id));
                });
                Ok(BackendEvent::ItemChanged(id))
            }
            None => {
                self.remove_item(id);
                Ok(BackendEvent::ItemDeleted(id))
            }
        }
    }

    fn remove_item(&self, id: Uuid) {
        if let Ok(mut c) = self.cache.write() {
            c.items.remove(&id);
        }
        // An earlier failed refresh of this item is moot once the item is gone.
        self.set_sync_state(|s| s.resolve_sync_error_of(SyncOrigin::Item(id)));
    }

    /// Drops keys, caches and (for logout) tokens; stops the watcher.
    async fn teardown(&self, event: Option<BackendEvent>) {
        if let Some(h) = self.watcher.lock().ok().and_then(|mut w| w.take()) {
            h.abort();
        }
        if let Ok(mut s) = self.sdk.write() {
            *s = None;
        }
        if let Ok(mut c) = self.cache.write() {
            *c = Cache::default();
        }
        self.ctl.reset();
        self.set_sync_state(|s| {
            s.notifications = NotificationsState::Off;
            s.notifications_reason = None;
            s.next_retry = None;
            s.last_revision_check = None;
            s.full_syncs = 0;
            s.item_refreshes = 0;
            s.server_errors = 0;
            s.hub_failures = 0;
            s.hub_error = None;
            s.recovered_error = None;
            s.recovered_at = None;
        });
        if matches!(event, Some(BackendEvent::LoggedOut)) {
            *self.tokens.lock().await = None;
        }
        if let Some(e) = event {
            self.emit(e);
        }
    }

    // ---- items ----

    fn with_item<T>(&self, id: Uuid, f: impl FnOnce(&ItemData) -> Result<T>) -> Result<T> {
        self.sdk()?;
        let c = self.cache.read().map_err(|_| internal("poisoned"))?;
        f(c.items.get(&id).ok_or(BackendError::NotFound)?)
    }

    // ---- field writes ----

    /// Revision-checked read-modify-write of one cipher. `change` edits the decrypted view and
    /// returns whether anything changed; `history` appends replaced passwords / hidden field
    /// values to the password history like Bitwarden clients do.
    async fn mutate_cipher(
        &self,
        id: Uuid,
        history: bool,
        change: impl Fn(&mut CipherView) -> Result<bool>,
    ) -> Result<()> {
        let sdk = self.sdk()?;
        self.with_item(id, |i| {
            if i.writable {
                Ok(())
            } else {
                Err(BackendError::Forbidden)
            }
        })?;
        // Always start from a fresh copy: Vaultwarden only rejects a stale `lastKnownRevisionDate`
        // when the server copy is more than ~1 s newer, so a cached copy could silently overwrite
        // a recent change of another client. The retry covers races between GET and PUT.
        for attempt in 0..MAX_WRITE_ATTEMPTS {
            let (raw, original) = self.fetch_view(&sdk, id).await?;
            let rev = raw["revisionDate"].clone();
            let mut view = original.clone();
            if !change(&mut view)? {
                return Ok(());
            }
            if history {
                crate::model::apply_history(&mut view, &original);
            }
            let ctx = sdk
                .vault()
                .ciphers()
                .encrypt(view)
                .await
                .map_err(internal)?;
            let req: CipherRequestModel = ctx.into();
            let mut body = serde_json::to_value(&req).map_err(internal)?;
            body["lastKnownRevisionDate"] = rev;
            match self
                .api_ok(Method::PUT, &format!("/ciphers/{id}"), Some(&body))
                .await
            {
                Ok(_) => {
                    let ev = self.refresh_cipher(id).await?;
                    self.emit(ev);
                    return Ok(());
                }
                Err(BackendError::Conflict) => {
                    tracing::debug!(%id, attempt, "stale revision, retrying with fresh copy");
                }
                Err(e) => return Err(e),
            }
        }
        Err(BackendError::Conflict)
    }

    /// Fresh `GET /ciphers/{id}`: the encrypted cipher and its decrypted view.
    async fn fetch_cipher(&self, sdk: &Client, id: Uuid) -> Result<(Cipher, CipherView)> {
        let text = self
            .api_ok(Method::GET, &format!("/ciphers/{id}"), None)
            .await?;
        let model: CipherDetailsResponseModel = serde_json::from_str(&text).map_err(internal)?;
        let cipher = Cipher::try_from(model).map_err(internal)?;
        let view = sdk
            .vault()
            .ciphers()
            .decrypt(cipher.clone())
            .await
            .map_err(internal)?;
        Ok((cipher, view))
    }

    /// Download URL of the attachment contents. Vaultwarden may announce its configured
    /// `DOMAIN`; when that origin differs from the instance URL the request goes to the
    /// instance with the announced path and query instead.
    fn attachment_url(&self, announced: &str) -> Result<String> {
        let a = url::Url::parse(announced).map_err(|_| internal("invalid attachment url"))?;
        let b = url::Url::parse(self.http.base()).map_err(internal)?;
        if a.origin() == b.origin() {
            return Ok(a.to_string());
        }
        let mut u = b;
        u.set_path(a.path());
        u.set_query(a.query());
        Ok(u.to_string())
    }

    async fn read_attachment(
        &self,
        item_id: Uuid,
        sel: &FieldSelector,
        max_bytes: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        use bitwarden_vault::AttachmentView;
        let sdk = self.sdk()?;
        let info = self.with_item(item_id, |i| {
            i.attachments
                .iter()
                .find(|a| match sel {
                    FieldSelector::Attachment(n) => &a.name == n,
                    FieldSelector::AttachmentId(x) => &a.id == x,
                    _ => false,
                })
                .cloned()
                .ok_or_else(|| BackendError::FieldUnavailable {
                    field: sel.to_string(),
                    reason: sesa_backend::FieldUnavailableReason::Missing,
                })
        })?;
        let too_large = |size: u64| BackendError::TooLarge {
            field: sel.to_string(),
            size,
            max: max_bytes,
        };
        if let Some(size) = info.size
            && size > max_bytes
        {
            return Err(too_large(size));
        }
        let (cipher, view) = self.fetch_cipher(&sdk, item_id).await?;
        let att: AttachmentView = view
            .attachments
            .iter()
            .flatten()
            .find(|a| a.id.as_deref() == Some(info.id.as_str()))
            .cloned()
            .ok_or(BackendError::NotFound)?;
        let text = self
            .api_ok(
                Method::GET,
                &format!("/ciphers/{item_id}/attachment/{}", info.id),
                None,
            )
            .await?;
        let v: Value = serde_json::from_str(&text).map_err(internal)?;
        let announced = v["url"]
            .as_str()
            .or_else(|| v["Url"].as_str())
            .ok_or_else(|| internal("attachment response without url"))?;
        let url = self.attachment_url(announced)?;
        let mut resp = self.http.send(|c| c.get(&url)).await?;
        let st = resp.status().as_u16();
        if !(200..300).contains(&st) {
            return Err(map_api_error(st, "", None));
        }
        // Ciphertext is larger than the plaintext by a small constant (IV, MAC, type byte).
        let cap = max_bytes.saturating_add(1024);
        if let Some(l) = resp.content_length()
            && l > cap
        {
            return Err(too_large(l));
        }
        let mut enc: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| BackendError::Network(e.without_url().to_string()))?
        {
            if enc.len() as u64 + chunk.len() as u64 > cap {
                return Err(too_large(enc.len() as u64 + chunk.len() as u64));
            }
            enc.extend_from_slice(&chunk);
        }
        let plain = sdk
            .vault()
            .attachments()
            .decrypt_buffer(cipher, att, &enc)
            .map_err(|_| internal("cannot decrypt attachment"))?;
        let plain = zeroize::Zeroizing::new(plain);
        if plain.len() as u64 > max_bytes {
            return Err(too_large(plain.len() as u64));
        }
        Ok(plain)
    }

    async fn add_attachment(&self, item_id: Uuid, file_name: &str, content: &[u8]) -> Result<()> {
        use bitwarden_vault::AttachmentView;
        let sdk = self.sdk()?;
        self.with_item(item_id, |i| {
            if i.writable {
                Ok(())
            } else {
                Err(BackendError::Forbidden)
            }
        })?;
        let (cipher, view) = self.fetch_cipher(&sdk, item_id).await?;
        // An existing attachment of the same name is replaced.
        let old: Vec<String> = view
            .attachments
            .iter()
            .flatten()
            .filter(|a| a.file_name.as_deref() == Some(file_name))
            .filter_map(|a| a.id.clone())
            .collect();
        let enc = sdk
            .vault()
            .attachments()
            .encrypt_buffer(
                cipher,
                AttachmentView {
                    id: None,
                    url: None,
                    size: None,
                    size_name: None,
                    file_name: Some(file_name.to_owned()),
                    key: None,
                },
                content,
            )
            .map_err(|_| internal("cannot encrypt attachment"))?;
        let rev = self
            .api_ok(Method::GET, &format!("/ciphers/{item_id}"), None)
            .await
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .map(|v| v["revisionDate"].clone())
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| Value::String(chrono::Utc::now().to_rfc3339()));
        let (Some(key), Some(fname)) = (&enc.attachment.key, &enc.attachment.file_name) else {
            return Err(internal("encrypted attachment without key or name"));
        };
        let body = serde_json::json!({
            "key": key.to_string(),
            "fileName": fname.to_string(),
            "fileSize": enc.contents.len(),
            "adminRequest": false,
            "lastKnownRevisionDate": rev,
        });
        let text = self
            .api_ok(
                Method::POST,
                &format!("/ciphers/{item_id}/attachment/v2"),
                Some(&body),
            )
            .await?;
        let resp: Value = serde_json::from_str(&text).map_err(internal)?;
        let att_id = resp["attachmentId"]
            .as_str()
            .or_else(|| resp["AttachmentId"].as_str())
            .ok_or_else(|| internal("attachment response without id"))?
            .to_owned();
        // Direct upload (0); Azure blob storage is not used by Vaultwarden.
        let ft = resp["fileUploadType"]
            .as_i64()
            .or_else(|| resp["FileUploadType"].as_i64())
            .unwrap_or(0);
        if ft != 0 {
            let _ = self
                .api(
                    Method::DELETE,
                    &format!("/ciphers/{item_id}/attachment/{att_id}"),
                    None,
                )
                .await;
            return Err(BackendError::Unsupported);
        }
        let up = self
            .upload_attachment_data(item_id, &att_id, fname.to_string().as_str(), &enc.contents)
            .await;
        if let Err(e) = up {
            let _ = self
                .api(
                    Method::DELETE,
                    &format!("/ciphers/{item_id}/attachment/{att_id}"),
                    None,
                )
                .await;
            return Err(e);
        }
        for o in old {
            let _ = self
                .api(
                    Method::DELETE,
                    &format!("/ciphers/{item_id}/attachment/{o}"),
                    None,
                )
                .await;
        }
        let ev = self.refresh_cipher(item_id).await?;
        self.emit(ev);
        Ok(())
    }

    /// `POST /ciphers/{id}/attachment/{attachmentId}` with a multipart body (field `data`).
    async fn upload_attachment_data(
        &self,
        item_id: Uuid,
        att_id: &str,
        enc_name: &str,
        data: &[u8],
    ) -> Result<()> {
        self.upload_multipart(
            &format!("/ciphers/{item_id}/attachment/{att_id}"),
            enc_name,
            data,
        )
        .await
    }

    /// Authenticated multipart `POST` (field `data`, file name = encrypted name) below `/api`.
    async fn upload_multipart(&self, path: &str, enc_name: &str, data: &[u8]) -> Result<()> {
        let boundary = format!("sesa{:032x}", rand::random::<u128>());
        let safe_name: String = enc_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '|' | '=' | '+' | '/'))
            .collect();
        let mut body: Vec<u8> = Vec::with_capacity(data.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{safe_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = self.http.api(path);
        for attempt in 0..2 {
            let tok = self.access_token().await?;
            let ct = format!("multipart/form-data; boundary={boundary}");
            let resp = self
                .http
                .send(|c| {
                    c.post(&url)
                        .bearer_auth(tok.expose_secret())
                        .header(reqwest::header::CONTENT_TYPE, ct.clone())
                        .body(body.clone())
                })
                .await?;
            let st = resp.status().as_u16();
            if st == 401 && attempt == 0 {
                self.refresh_after_401(&tok).await?;
                continue;
            }
            if (200..300).contains(&st) {
                return Ok(());
            }
            let text = resp.text().await.unwrap_or_default();
            return Err(map_api_error(st, &text, None));
        }
        Err(BackendError::Auth("unauthorized".into()))
    }

    /// Creates a Send on the server (P2.12); see `send.rs`. Never logs content, key or URL.
    async fn create_send(&self, send: NewSend) -> Result<CreatedSend> {
        let sdk = self.sdk()?;
        let built =
            crate::send::build(sdk.internal.get_key_store(), &send, crate::send::new_key())?;
        drop(send);
        let str_field = |v: &Value, a: &str| {
            v[a].as_str()
                .or_else(|| v[a[..1].to_uppercase() + &a[1..]].as_str())
                .map(str::to_owned)
        };
        let (id, access_id) = if built.is_file() {
            let text = self
                .api_ok(Method::POST, "/sends/file/v2", Some(&built.body))
                .await?;
            let resp: Value = serde_json::from_str(&text).map_err(internal)?;
            let sr = if resp["sendResponse"].is_object() {
                &resp["sendResponse"]
            } else {
                &resp["SendResponse"]
            };
            let id = str_field(sr, "id").ok_or_else(|| internal("send response without id"))?;
            let access_id = str_field(sr, "accessId")
                .ok_or_else(|| internal("send response without access id"))?;
            let file = if sr["file"].is_object() {
                &sr["file"]
            } else {
                &sr["File"]
            };
            let file_id = str_field(file, "id");
            let ft = resp["fileUploadType"]
                .as_i64()
                .or_else(|| resp["FileUploadType"].as_i64())
                .unwrap_or(0);
            let up = match (ft, file_id) {
                (0, Some(fid)) if is_path_id(&id) && is_path_id(&fid) => {
                    let name = built.body["file"]["fileName"].as_str().unwrap_or_default();
                    let data = built.file_data.as_deref().unwrap_or_default();
                    self.upload_multipart(&format!("/sends/{id}/file/{fid}"), name, data)
                        .await
                }
                _ => Err(BackendError::Unsupported),
            };
            if let Err(e) = up {
                let _ = self.delete_send(&id).await;
                return Err(e);
            }
            (id, access_id)
        } else {
            let text = self
                .api_ok(Method::POST, "/sends", Some(&built.body))
                .await?;
            let resp: Value = serde_json::from_str(&text).map_err(internal)?;
            (
                str_field(&resp, "id").ok_or_else(|| internal("send response without id"))?,
                str_field(&resp, "accessId")
                    .ok_or_else(|| internal("send response without access id"))?,
            )
        };
        let url = crate::send::access_url(self.http.base(), &access_id, &built.key);
        Ok(CreatedSend {
            id,
            access_id,
            url: SecretString::from(url),
        })
    }

    async fn send_statuses(&self) -> Result<Vec<SendStatus>> {
        let text = self.api_ok(Method::GET, "/sends", None).await?;
        let v: Value = serde_json::from_str(&text).map_err(internal)?;
        let list = v["data"].as_array().or_else(|| v["Data"].as_array());
        let get = |o: &Value, k: &str| -> Value {
            let alt = k[..1].to_uppercase() + &k[1..];
            if o[k].is_null() {
                o[alt.as_str()].clone()
            } else {
                o[k].clone()
            }
        };
        let date = |o: &Value, k: &str| {
            get(o, k)
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&chrono::Utc))
        };
        Ok(list
            .into_iter()
            .flatten()
            .filter_map(|o| {
                Some(SendStatus {
                    id: get(o, "id").as_str()?.to_owned(),
                    access_count: get(o, "accessCount").as_u64().unwrap_or(0) as u32,
                    max_access_count: get(o, "maxAccessCount").as_u64().map(|n| n as u32),
                    expiration: date(o, "expirationDate"),
                    deletion: date(o, "deletionDate"),
                    disabled: get(o, "disabled").as_bool().unwrap_or(false),
                })
            })
            .collect())
    }

    /// `DELETE /sends/{id}`; an unknown Send (404) counts as deleted.
    async fn delete_send(&self, id: &str) -> Result<()> {
        if !is_path_id(id) {
            return Err(BackendError::NotFound);
        }
        let (st, text) = self
            .api(Method::DELETE, &format!("/sends/{id}"), None)
            .await?;
        if st == 404 || (200..300).contains(&st) {
            Ok(())
        } else {
            Err(map_api_error(st, &text, None))
        }
    }

    /// Fresh `GET /ciphers/{id}`, decrypted. Returns the raw JSON and the view.
    async fn fetch_view(&self, sdk: &Client, id: Uuid) -> Result<(Value, CipherView)> {
        let text = self
            .api_ok(Method::GET, &format!("/ciphers/{id}"), None)
            .await?;
        let raw: Value = serde_json::from_str(&text).map_err(internal)?;
        let model: CipherDetailsResponseModel =
            serde_json::from_value(raw.clone()).map_err(internal)?;
        let cipher = Cipher::try_from(model).map_err(internal)?;
        let view = sdk
            .vault()
            .ciphers()
            .decrypt(cipher)
            .await
            .map_err(internal)?;
        Ok((raw, view))
    }

    async fn mutate_fields(
        &self,
        id: Uuid,
        change: impl Fn(&mut Vec<FieldView>) -> Result<bool>,
    ) -> Result<()> {
        self.mutate_cipher(id, false, |view| {
            let mut fields = view.fields.take().unwrap_or_default();
            let r = change(&mut fields);
            view.fields = Some(fields);
            r
        })
        .await
    }

    async fn mutate_agent_fields(
        &self,
        id: Uuid,
        name: &str,
        change: impl Fn(&mut Vec<FieldView>) -> Result<bool>,
    ) -> Result<()> {
        if !FieldSelector::is_agent_field(name) {
            return Err(BackendError::Forbidden);
        }
        self.mutate_fields(id, change).await
    }

    /// Encrypts `view` and sends it with `method` to `path`; `wrap` builds the body from the
    /// request model (e.g. the share envelope).
    async fn send_view(
        &self,
        sdk: &Client,
        view: CipherView,
        method: Method,
        path: &str,
        rev: Option<Value>,
        wrap: impl Fn(Value) -> Value,
    ) -> Result<String> {
        let ctx = sdk
            .vault()
            .ciphers()
            .encrypt(view)
            .await
            .map_err(internal)?;
        let req: CipherRequestModel = ctx.into();
        let mut body = serde_json::to_value(&req).map_err(internal)?;
        if let Some(r) = rev {
            body["lastKnownRevisionDate"] = r;
        }
        self.api_ok(method, path, Some(&wrap(body))).await
    }

    fn meta_name(name: &str) -> Result<&'static str> {
        if name.eq_ignore_ascii_case(sesa_core::secret::SECRET_ID_FIELD) {
            Ok(sesa_core::secret::SECRET_ID_FIELD)
        } else if name.eq_ignore_ascii_case(sesa_core::secret::INBOX_FIELD) {
            Ok(sesa_core::secret::INBOX_FIELD)
        } else if name.eq_ignore_ascii_case(sesa_core::item_policy::POLICY_FIELD) {
            Ok(sesa_core::item_policy::POLICY_FIELD)
        } else {
            Err(BackendError::Forbidden)
        }
    }

    // ---- watcher ----

    async fn handle_action(self: &Arc<Self>, a: Action) -> bool {
        match a {
            // Collected for a moment, then refreshed one by one (or one full sync).
            Action::Changed(id) => self.ctl.queue.add(id),
            Action::Deleted(id) => {
                self.ctl.queue.remove(id);
                self.remove_item(id);
                self.emit(BackendEvent::ItemDeleted(id));
            }
            Action::FullSync => self.ctl.request_full_sync(self, Vec::new()),
            Action::LoggedOut => {
                self.teardown(Some(BackendEvent::LoggedOut)).await;
                return false;
            }
            Action::Ignore => {}
        }
        true
    }

    /// Single-item refresh for the trait and the retry queue: re-read, update the cache, emit.
    async fn refresh_one(&self, id: Uuid) -> Result<()> {
        match self.refresh_cipher(id).await {
            Ok(ev) => {
                self.emit(ev);
                Ok(())
            }
            Err(e) => {
                self.note_error(&e, SyncOrigin::Item(id));
                Err(e)
            }
        }
    }

    /// One websocket session. `connected` tells the caller whether the handshake succeeded (an
    /// error before that is a failed connection attempt, e.g. a proxy answering 502).
    async fn watch_once(self: &Arc<Self>, connected: &mut bool) -> WatchResult {
        let token = self.access_token().await?;
        let url = self.http.ws_url(token.expose_secret())?;
        let tls = sesa_core::tls::websocket_client_config()
            .map_err(|e| BackendError::Internal(format!("tls configuration: {e}")))?;
        // Without a limit a handshake that is never answered would end the retries.
        let connect = tokio_tungstenite::connect_async_tls_with_config(
            url.as_str(),
            None,
            false,
            Some(tokio_tungstenite::Connector::Rustls(Arc::new(tls))),
        );
        let (mut ws, _) = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| BackendError::Network("websocket: handshake timed out".into()))?
            .map_err(|e| {
                use tokio_tungstenite::tungstenite::Error;
                let msg = format!("websocket: {e}");
                match e {
                    Error::Http(r) if r.status() == 404 => WatchError::NotFound(msg),
                    _ => WatchError::Backend(BackendError::Network(msg)),
                }
            })?;
        let net = |e: tokio_tungstenite::tungstenite::Error| {
            BackendError::Network(format!("websocket: {e}"))
        };
        ws.send(Message::text(watch::HANDSHAKE))
            .await
            .map_err(net)?;
        *connected = true;
        let failures = self
            .sync_state
            .lock()
            .map(|s| s.hub_failures)
            .unwrap_or_default();
        if failures > 0 {
            tracing::info!(account = %self.account, "notification hub connected again after {failures} failures");
        } else {
            tracing::debug!(account = %self.account, "notification hub connected");
        }
        self.set_sync_state(|s| {
            s.notifications = NotificationsState::Connected;
            s.notifications_reason = None;
            s.resolve_hub_error();
        });
        // Events may have been missed while no session existed: a cheap revision check,
        // a full sync only when the vault changed.
        self.ctl.spawn_check(self);
        let mut ping = tokio::time::interval(WS_PING_INTERVAL);
        ping.tick().await;
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    ws.send(Message::binary(watch::PING.to_vec())).await.map_err(net)?;
                }
                msg = tokio::time::timeout(WS_IDLE_TIMEOUT, ws.next()) => {
                    let Ok(msg) = msg else { return Ok(SessionEnd::Closed) };
                    match msg {
                        None | Some(Ok(Message::Close(_))) => return Ok(SessionEnd::Closed),
                        Some(Err(e)) => return Err(net(e).into()),
                        Some(Ok(Message::Binary(b))) => {
                            for n in watch::decode_frame(&b) {
                                if !self.handle_action(watch::action(&n)).await {
                                    return Ok(SessionEnd::LoggedOut);
                                }
                            }
                        }
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
    }

    /// A failed connection attempt: counts it, remembers the (sanitized) reason and returns the
    /// number of consecutive failures.
    fn note_hub_failure(&self, msg: &str) -> u32 {
        let mut n = 0;
        self.set_sync_state(|s| {
            s.hub_failures = s.hub_failures.saturating_add(1);
            s.hub_error = Some(msg.to_owned());
            n = s.hub_failures;
        });
        n
    }
}

#[async_trait]
impl SyncOps for Inner {
    async fn revision(&self) -> Result<i64> {
        self.revision_date()
            .await
            .inspect_err(|e| self.note_error(e, SyncOrigin::RevisionCheck))
    }
    async fn full_sync(&self) -> Result<()> {
        self.resync().await
    }
    async fn refresh_one(&self, id: Uuid) -> Result<()> {
        Inner::refresh_one(self, id).await
    }
    fn hub_connected(&self) -> bool {
        self.sync_state
            .lock()
            .map(|s| s.notifications == NotificationsState::Connected)
            .unwrap_or(false)
    }
    fn announce_full_sync(&self) {
        self.emit(BackendEvent::FullSyncRequired);
    }
}

/// The encrypted organization keys of a sync answer (`profile.organizations[].id/key`).
fn org_keys_of(sync: &Value) -> serde_json::Map<String, Value> {
    let mut keys = serde_json::Map::new();
    for o in sync["profile"]["organizations"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let (Some(id), Some(k)) = (o["id"].as_str(), o["key"].as_str()) {
            keys.insert(id.into(), k.into());
        }
    }
    keys
}

/// The SDK unlock method for an approved auth request (device login).
fn auth_request_method(
    private_key: &SecretString,
    protected_key: &SecretString,
) -> Result<InitUserCryptoMethod> {
    Ok(InitUserCryptoMethod::AuthRequest {
        request_private_key: private_key.expose_secret().parse().map_err(internal)?,
        protected_user_key: protected_key.expose_secret().parse().map_err(internal)?,
    })
}

/// Fills fields the SDK requires but Vaultwarden does not always send (`type` is missing in
/// `/api/organizations/{id}/collections` and in older `/api/sync` answers): without them the
/// conversion fails and the collection would be shown by its id.
fn complete_collection_json(c: &mut Value) {
    if c["type"].is_null() {
        // 0 = shared collection (the only kind older servers know)
        c["type"] = 0.into();
    }
}

/// The decrypted name of a collection, or its id (logged) when it cannot be decrypted.
fn decrypt_collection_name(client: &CollectionsClient, mut c: Value, id: Uuid) -> String {
    complete_collection_json(&mut c);
    let res = serde_json::from_value::<CollectionDetailsResponseModel>(c)
        .map_err(|e| format!("json: {e}"))
        .and_then(|m| Collection::try_from(m).map_err(|e| format!("parse: {e}")))
        .and_then(|col| client.decrypt(col).map_err(|e| format!("decrypt: {e}")));
    match res {
        Ok(v) => v.name,
        Err(e) => {
            tracing::warn!(collection = %id, error = %e, "collection name not decrypted, showing its id");
            id.to_string()
        }
    }
}

/// How one established notification hub session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    /// Connection closed or idle: connect again.
    Closed,
    /// The server said this device is logged out.
    LoggedOut,
}

#[derive(Debug)]
enum WatchError {
    /// HTTP 404 on the hub path (apart from the backend errors, where a 404 of the token refresh
    /// means a restarting server and not a missing hub).
    NotFound(String),
    Backend(BackendError),
}

impl From<BackendError> for WatchError {
    fn from(e: BackendError) -> Self {
        Self::Backend(e)
    }
}

type WatchResult = std::result::Result<SessionEnd, WatchError>;

/// What the watcher does after a session or a failed attempt.
#[derive(Debug, PartialEq, Eq)]
enum AfterWatch {
    /// Retrying is pointless until the next sign-in or unlock, which starts a new watcher.
    Stop,
    /// An established session ended.
    Reconnect,
    /// The attempt failed.
    Retry { not_found: bool },
}

fn after_watch(res: &WatchResult) -> AfterWatch {
    match res {
        Ok(SessionEnd::LoggedOut)
        | Err(WatchError::Backend(BackendError::NotUnlocked | BackendError::SessionExpired(_))) => {
            AfterWatch::Stop
        }
        Ok(SessionEnd::Closed) => AfterWatch::Reconnect,
        Err(WatchError::NotFound(_)) => AfterWatch::Retry { not_found: true },
        Err(WatchError::Backend(_)) => AfterWatch::Retry { not_found: false },
    }
}

/// Delay after the `failures`-th consecutive failed attempt, and whether the server is taken to
/// have no notification hub. A single 404 is not enough for that: proxies answer it while the
/// server behind them restarts.
fn failure_delay(failures: u32, not_found: bool) -> (Duration, bool) {
    let d = hub_retry_delay(failures);
    if not_found && d >= HUB_RETRY_MAX {
        (NO_HUB_RETRY, true)
    } else {
        (d, false)
    }
}

async fn watch_loop(inner: Arc<Inner>) {
    // Delay after a session that was connected and then ended.
    let mut backoff = Duration::from_secs(1);
    let mut last_hub_error: Option<String> = None;
    loop {
        let started = tokio::time::Instant::now();
        let mut connected = false;
        let res = inner.watch_once(&mut connected).await;
        let next = after_watch(&res);
        if next == AfterWatch::Stop {
            inner.set_sync_state(|s| {
                s.notifications = NotificationsState::Off;
                s.notifications_reason = None;
                s.next_retry = None;
                s.hub_failures = 0;
                s.hub_error = None;
            });
            return;
        }
        if connected {
            last_hub_error = None;
        }
        let failure = match res {
            Ok(_) => None,
            Err(WatchError::NotFound(msg)) => Some(msg),
            Err(WatchError::Backend(e)) => Some(e.to_string()),
        }
        .map(|m| sanitize_error(&m));
        let mut no_hub = false;
        let wait = match failure {
            Some(msg) if !connected => {
                // The handshake failed (proxy without websocket support: 502, overload: 503, ...).
                let n = inner.note_hub_failure(&msg);
                let (wait, gone) = failure_delay(n, next == AfterWatch::Retry { not_found: true });
                no_hub = gone;
                if last_hub_error.as_deref() == Some(msg.as_str()) {
                    tracing::debug!(account = %inner.account, error = %msg, failures = n, "notification hub still unavailable");
                } else {
                    tracing::warn!(account = %inner.account, error = %msg, "notification hub error, polling the server revision every {:?} until it is back", inner.poll_interval());
                }
                last_hub_error = Some(msg);
                wait
            }
            failure => {
                if let Some(msg) = failure {
                    // A reset of an established session is usually transient: only the
                    // live-updates error is remembered (not the sync error), the failure counter
                    // stays 0 and the next connect moves it to the history.
                    tracing::warn!(account = %inner.account, error = %msg, "notification hub session ended");
                    inner.set_sync_state(|s| s.hub_error = Some(msg));
                }
                if started.elapsed() > Duration::from_secs(30) {
                    backoff = Duration::from_secs(1);
                }
                let d = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(60));
                d
            }
        };
        inner.set_sync_state(|s| {
            s.notifications = NotificationsState::Reconnecting;
            s.notifications_reason = no_hub.then_some(NotificationsReason::NoHub);
            s.next_retry = chrono::Duration::from_std(wait)
                .ok()
                .map(|w| chrono::Utc::now() + w);
        });
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = inner.reconnect.notified() => {
                backoff = Duration::from_secs(1);
                last_hub_error = None;
            }
        }
        inner.set_sync_state(|s| s.next_retry = None);
    }
}

/// Notification hub, revision poll and refresh queue of one unlocked account; ends with the
/// hub loop (locked / logged out), and is aborted by `teardown`.
async fn background(inner: Arc<Inner>) {
    let interval = inner.poll_interval();
    tokio::select! {
        () = watch_loop(inner.clone()) => {}
        () = inner.ctl.clone().poll_loop(inner.clone(), interval) => {}
        () = inner.ctl.clone().refresh_worker(inner.clone()) => {}
    }
}

/// Short, secret-free error text for the status page: tokens in URLs are cut, length limited.
fn sanitize_error(msg: &str) -> String {
    let mut out = String::new();
    for word in msg.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        match word.find("access_token=") {
            Some(i) => {
                out.push_str(&word[..i]);
                out.push_str("access_token=<redacted>");
            }
            None => out.push_str(word),
        }
    }
    out.chars().take(200).collect()
}

/// (Re)starts the background tasks after a sign-in or unlock, with a fresh retry schedule.
fn start_watcher(inner: &Arc<Inner>) {
    inner.set_sync_state(|s| {
        s.notifications = NotificationsState::Reconnecting;
        s.notifications_reason = None;
        s.next_retry = None;
        s.hub_failures = 0;
    });
    let h = tokio::spawn(background(inner.clone()));
    if let Some(old) = inner.watcher.lock().ok().and_then(|mut w| w.replace(h)) {
        old.abort();
    }
}

#[async_trait]
impl VaultBackend for SdkBackend {
    fn account(&self) -> &AccountId {
        &self.inner.account
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            sso: true,
            password: true,
            api_key: false,
            totp_2fa: true,
            write_fields: true,
            create_items: true,
            watch: true,
            quick_unlock: true,
            device_login: true,
            sends: true,
        }
    }

    async fn status(&self) -> BackendStatus {
        let i = &self.inner;
        if i.sdk.read().map(|s| s.is_some()).unwrap_or(false) {
            BackendStatus::Unlocked
        } else if i.tokens.lock().await.is_some() {
            BackendStatus::Locked
        } else {
            BackendStatus::LoggedOut
        }
    }

    async fn login_and_unlock(&self, ui: &dyn LoginInteractor) -> Result<()> {
        let i = &self.inner;
        if i.auth == AuthMethod::ApiKey {
            // Phase 4: the client secret needs secure storage first.
            return Err(BackendError::Unsupported);
        }
        let _g = i.login_lock.lock().await;
        // Still unlocked with an expired session: a sign-in is the only way back.
        if i.sdk().is_ok() && !i.session_expired() {
            return Ok(());
        }
        // Reuse a refresh token kept across lock().
        let have_session = {
            let mut g = i.tokens.lock().await;
            if g.as_ref().is_some_and(|t| t.refresh.is_some()) {
                match i.refresh_locked(&mut g).await {
                    Ok(()) => true,
                    Err(BackendError::SessionExpired(_)) => false,
                    Err(e) => return Err(e),
                }
            } else {
                false
            }
        };
        let method = match i.unlock.as_slice() {
            [m] => *m,
            allowed => ui.choose_unlock_method(&i.account, allowed).await?,
        };
        if !i.unlock.contains(&method) {
            return Err(BackendError::Auth(
                "this unlock method is not allowed for the account".into(),
            ));
        }
        let key = match method {
            UnlockMethod::Password => {
                let mut password: Option<SecretString> = None;
                if !have_session {
                    match i.auth {
                        AuthMethod::Password => {
                            let pw = ui.master_password(&i.account).await?;
                            i.password_login(ui, &pw).await?;
                            password = Some(pw);
                        }
                        AuthMethod::Sso => i.sso_login(ui).await?,
                        AuthMethod::ApiKey => return Err(BackendError::Unsupported),
                    }
                }
                UnlockKey::Password(match password {
                    Some(p) => p,
                    None => ui.master_password(&i.account).await?,
                })
            }
            UnlockMethod::Device => i.device_login(ui, have_session).await?,
        };
        let (sync, rev) = i.fetch_sync().await?;
        let sdk = i.new_sdk();
        i.unlock_crypto(&sdk, &sync, key).await?;
        i.rebuild_cache(&sdk, &sync, rev).await?;
        *i.sdk.write().map_err(|_| internal("poisoned"))? = Some(sdk);
        start_watcher(i);
        tracing::info!(account = %i.account, "unlocked");
        Ok(())
    }

    async fn lock(&self) -> Result<()> {
        self.inner.teardown(Some(BackendEvent::Locked)).await;
        Ok(())
    }

    async fn keep_session_for_restart(&self, ttl: Duration) -> Result<bool> {
        self.inner.keep_session(ttl).await
    }

    async fn resume_kept_session(&self, resume: bool) -> Result<bool> {
        self.inner.resume_session(resume).await
    }

    async fn forget_remember_token(&self) -> Result<()> {
        self.inner.device.lock().await.set_remember_token(None)
    }

    async fn export_user_key(&self) -> Result<SecretString> {
        let sdk = self.inner.sdk()?;
        let k = sdk
            .crypto()
            .get_user_encryption_key()
            .await
            .map_err(|e| internal(format!("user key: {e}")))?;
        Ok(SecretString::from(k.to_string()))
    }

    /// Re-initializes the SDK crypto from the user key. Needs the tokens kept across `lock()`;
    /// the access token is only refreshed if it expired, so there is normally no token request.
    async fn unlock_with_user_key(&self, key: &SecretString) -> Result<()> {
        let i = &self.inner;
        let _g = i.login_lock.lock().await;
        if i.sdk().is_ok() {
            return Ok(());
        }
        if i.tokens.lock().await.is_none() {
            return Err(i.expired());
        }
        let (sync, rev) = i.fetch_sync().await?;
        let sdk = i.new_sdk();
        i.unlock_crypto(&sdk, &sync, UnlockKey::UserKey(key.clone()))
            .await?;
        // A wrong key would only fail later at decryption: make sure the account really opens.
        i.rebuild_cache(&sdk, &sync, rev).await?;
        *i.sdk.write().map_err(|_| internal("poisoned"))? = Some(sdk);
        start_watcher(i);
        tracing::info!(account = %i.account, "unlocked (quick unlock)");
        Ok(())
    }

    /// Unlock-equivalent check on a throw-away SDK instance (needs the server: prelogin and
    /// sync); the live session, cache and keys stay untouched.
    async fn verify_master_password(&self, password: &SecretString) -> Result<()> {
        let i = &self.inner;
        i.sdk()?;
        let (sync, _) = i.fetch_sync().await?;
        let sdk = i.new_sdk();
        i.unlock_crypto(&sdk, &sync, UnlockKey::Password(password.clone()))
            .await
    }

    async fn sync(&self) -> Result<()> {
        // Explicit request: immediate, but single-flight with the automatic syncs.
        self.inner.ctl.sync_now(self.inner.as_ref()).await
    }

    async fn reconnect_notifications(&self) -> Result<bool> {
        let i = &self.inner;
        i.sdk()?;
        if i.session_expired() {
            return Err(i.expired());
        }
        let ended = i
            .watcher
            .lock()
            .map_err(|_| internal("poisoned"))?
            .as_ref()
            .is_none_or(JoinHandle::is_finished);
        if ended {
            start_watcher(i);
            return Ok(true);
        }
        if i.hub_connected() {
            return Ok(false);
        }
        i.set_sync_state(|s| {
            s.notifications_reason = None;
            s.next_retry = None;
            s.hub_failures = 0;
        });
        i.reconnect.notify_one();
        Ok(true)
    }

    async fn refresh_item(&self, id: Uuid) -> Result<()> {
        self.inner.refresh_one(id).await
    }

    async fn list_items(&self) -> Result<Vec<ItemSummary>> {
        self.inner.sdk()?;
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        let mut v: Vec<ItemSummary> = c.items.values().map(ItemData::summary).collect();
        v.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(v)
    }

    async fn resolve(&self, r: &ItemRef) -> Result<ItemSummary> {
        self.inner.sdk()?;
        if r.account != self.inner.account {
            return Err(BackendError::NotFound);
        }
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        match &r.item {
            ItemKey::Id(id) => c
                .items
                .get(id)
                .map(ItemData::summary)
                .ok_or(BackendError::NotFound),
            ItemKey::Name(n) => {
                let in_scope: Vec<&ItemData> =
                    c.items.values().filter(|i| i.in_scope(&r.scope)).collect();
                let mut hits: Vec<&ItemData> =
                    in_scope.iter().copied().filter(|i| i.name == *n).collect();
                if hits.is_empty() {
                    hits = in_scope
                        .iter()
                        .copied()
                        .filter(|i| i.name.to_lowercase() == n.to_lowercase())
                        .collect();
                }
                match hits.len() {
                    0 => Err(BackendError::NotFound),
                    1 => Ok(hits[0].summary()),
                    _ => {
                        hits.sort_by_key(|i| i.id);
                        Err(BackendError::Ambiguous(
                            hits.into_iter().map(ItemData::summary).collect(),
                        ))
                    }
                }
            }
        }
    }

    async fn read_fields(
        &self,
        item_id: Uuid,
        sel: &[FieldSelector],
    ) -> Result<Vec<(FieldSelector, SecretString)>> {
        self.inner.with_item(item_id, |i| i.read_many(sel))
    }

    async fn agent_fields(&self, item_id: Uuid) -> Result<Vec<(String, String)>> {
        self.inner.with_item(item_id, |i| Ok(i.agent.clone()))
    }

    async fn upsert_text_field(&self, item_id: Uuid, name: &str, value: &str) -> Result<()> {
        self.inner
            .mutate_agent_fields(item_id, name, |fields| {
                if let Some(f) = fields.iter_mut().find(|f| f.name.as_deref() == Some(name)) {
                    if f.r#type == FieldType::Text && f.value.as_deref() == Some(value) {
                        return Ok(false);
                    }
                    f.value = Some(value.to_owned());
                    f.r#type = FieldType::Text;
                } else {
                    fields.push(FieldView {
                        name: Some(name.to_owned()),
                        value: Some(value.to_owned()),
                        r#type: FieldType::Text,
                        linked_id: None,
                    });
                }
                Ok(true)
            })
            .await
    }

    async fn write_agent_fields(
        &self,
        item_id: Uuid,
        upserts: &[(String, String)],
        removes: &[String],
    ) -> Result<()> {
        if upserts
            .iter()
            .map(|(n, _)| n)
            .chain(removes)
            .any(|n| !FieldSelector::is_agent_field(n))
        {
            return Err(BackendError::Forbidden);
        }
        self.inner
            .mutate_fields(item_id, |fields| {
                let mut changed = false;
                for n in removes {
                    let before = fields.len();
                    fields.retain(|f| f.name.as_deref() != Some(n.as_str()));
                    changed |= fields.len() != before;
                }
                for (name, value) in upserts {
                    if let Some(f) = fields
                        .iter_mut()
                        .find(|f| f.name.as_deref() == Some(name.as_str()))
                    {
                        if f.r#type == FieldType::Text && f.value.as_deref() == Some(value) {
                            continue;
                        }
                        f.value = Some(value.clone());
                        f.r#type = FieldType::Text;
                    } else {
                        fields.push(FieldView {
                            name: Some(name.clone()),
                            value: Some(value.clone()),
                            r#type: FieldType::Text,
                            linked_id: None,
                        });
                    }
                    changed = true;
                }
                Ok(changed)
            })
            .await
    }

    async fn remove_field(&self, item_id: Uuid, name: &str) -> Result<()> {
        self.inner
            .mutate_agent_fields(item_id, name, |fields| {
                let before = fields.len();
                fields.retain(|f| f.name.as_deref() != Some(name));
                if fields.len() == before {
                    Err(BackendError::NotFound)
                } else {
                    Ok(true)
                }
            })
            .await
    }

    fn subscribe(&self) -> broadcast::Receiver<BackendEvent> {
        self.inner.events.subscribe()
    }

    async fn sync_info(&self) -> SyncInfo {
        let mut info = self
            .inner
            .sync_state
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        info.mode = match info.notifications {
            NotificationsState::Connected => SyncMode::Live,
            NotificationsState::Reconnecting => SyncMode::Polling,
            NotificationsState::Off => SyncMode::Off,
        };
        info.poll_interval_secs =
            (info.mode == SyncMode::Polling).then(|| self.inner.poll_interval().as_secs());
        info
    }

    async fn meta_items(&self) -> Result<Vec<MetaItem>> {
        self.inner.sdk()?;
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        let mut v: Vec<MetaItem> = c
            .items
            .values()
            .filter(|i| i.secret_ids.is_some() || i.inbox.is_some())
            .map(|i| MetaItem {
                id: i.id,
                name: i.name.clone(),
                folder: i.folder_id,
                org: i.org_id,
                secret_ids: i.secret_ids.clone(),
                inbox: i.inbox.clone(),
            })
            .collect();
        v.sort_by_key(|m| m.id);
        Ok(v)
    }

    async fn list_item_meta(&self) -> Result<Vec<sesa_backend::ItemMeta>> {
        self.inner.sdk()?;
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        let mut v: Vec<sesa_backend::ItemMeta> = c.items.values().map(ItemData::meta).collect();
        v.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(v)
    }

    async fn list_folders(&self) -> Result<Vec<FolderInfo>> {
        self.inner.sdk()?;
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        let mut v: Vec<FolderInfo> = c
            .ctx
            .folders
            .iter()
            .map(|(id, name)| FolderInfo {
                id: *id,
                name: name.clone(),
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(v)
    }

    #[allow(deprecated)]
    async fn create_folder(&self, name: &str) -> Result<FolderInfo> {
        let sdk = self.inner.sdk()?;
        if name.trim().is_empty() || name.len() > 256 {
            return Err(BackendError::Internal("invalid folder name".into()));
        }
        let enc = sdk
            .vault()
            .folders()
            .encrypt(bitwarden_vault::FolderView {
                id: None,
                name: name.to_owned(),
                revision_date: chrono::Utc::now(),
            })
            .map_err(internal)?;
        let body = serde_json::json!({ "name": enc.name.to_string() });
        let text = self
            .inner
            .api_ok(Method::POST, "/folders", Some(&body))
            .await?;
        let v: Value = serde_json::from_str(&text).map_err(internal)?;
        let id = v["id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| internal("folder response without id"))?;
        self.inner
            .cache
            .write()
            .map_err(|_| internal("poisoned"))?
            .ctx
            .folders
            .insert(id, name.to_owned());
        Ok(FolderInfo {
            id,
            name: name.to_owned(),
        })
    }

    async fn list_orgs(&self) -> Result<Vec<OrgInfo>> {
        self.inner.sdk()?;
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        let mut v: Vec<OrgInfo> = c
            .ctx
            .orgs
            .iter()
            .map(|(id, name)| {
                let rule = c.ctx.org_rules.get(id);
                OrgInfo {
                    id: *id,
                    name: name.clone(),
                    can_create_collections: rule.is_some_and(|r| r.can_create_collections),
                    create_collections_reason: rule.and_then(|r| r.reason.clone()),
                }
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(v)
    }

    async fn create_collection(&self, org: Uuid, name: &str) -> Result<CollectionInfo> {
        let sdk = self.inner.sdk()?;
        let name = sesa_core::item_policy::validate_container_name(name)
            .map_err(|e| BackendError::Internal(format!("invalid collection name: {e}")))?;
        let rule = {
            let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
            if !c.ctx.orgs.contains_key(&org) {
                return Err(BackendError::NotFound);
            }
            c.ctx.org_rules.get(&org).cloned().unwrap_or_default()
        };
        if !rule.can_create_collections {
            return Err(BackendError::Forbidden);
        }
        let view: bitwarden_collections::collection::CollectionView =
            serde_json::from_value(serde_json::json!({
                "id": null,
                "organizationId": org,
                "name": name,
                "externalId": null,
                "hidePasswords": false,
                "readOnly": false,
                "manage": true,
                "type": 0,
            }))
            .map_err(|e| internal(format!("collection view: {e}")))?;
        let enc = CollectionsClient::from_client(&sdk)
            .encrypt(view)
            .map_err(internal)?;
        // Owners and admins can use every collection; a manager is assigned to the new
        // collection by the server (`post_organization_collections`), so the creator can place
        // items into it right away.
        let body = serde_json::json!({
            "name": enc.name.to_string(),
            "externalId": null,
            "groups": [],
            "users": [],
        });
        let text = self
            .inner
            .api_ok(
                Method::POST,
                &format!("/organizations/{org}/collections"),
                Some(&body),
            )
            .await?;
        let v: Value = serde_json::from_str(&text).map_err(internal)?;
        let id = v["id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| internal("collection response without id"))?;
        self.inner
            .cache
            .write()
            .map_err(|_| internal("poisoned"))?
            .ctx
            .collections
            .insert(
                id,
                CollInfo {
                    name: name.clone(),
                    org_id: Some(org),
                    read_only: false,
                    reason: None,
                },
            );
        Ok(CollectionInfo {
            id,
            org_id: org,
            name,
            writable: true,
            reason: None,
        })
    }

    async fn item_policy(&self, id: Uuid) -> Result<Option<String>> {
        self.inner.sdk()?;
        match self.inner.with_item(id, |it| Ok(it.policy.clone())) {
            Err(BackendError::NotFound) => Ok(None),
            r => r,
        }
    }

    async fn list_collections(&self) -> Result<Vec<CollectionInfo>> {
        self.inner.sdk()?;
        let c = self.inner.cache.read().map_err(|_| internal("poisoned"))?;
        let mut v: Vec<CollectionInfo> = c
            .ctx
            .collections
            .iter()
            .filter_map(|(id, i)| {
                Some(CollectionInfo {
                    id: *id,
                    org_id: i.org_id?,
                    name: i.name.clone(),
                    writable: !i.read_only,
                    reason: i.reason.clone().filter(|_| i.read_only),
                })
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(v)
    }

    async fn create_item(&self, item: CreateItem) -> Result<Uuid> {
        let i = &self.inner;
        let sdk = i.sdk()?;
        let json = crate::model::new_view_json(&item)?;
        let view: CipherView =
            serde_json::from_value(json).map_err(|e| internal(format!("new item view: {e}")))?;
        let ctx = sdk
            .vault()
            .ciphers()
            .encrypt(view)
            .await
            .map_err(internal)?;
        let req: CipherRequestModel = ctx.into();
        let body = serde_json::to_value(&req).map_err(internal)?;
        let text = i.api_ok(Method::POST, "/ciphers", Some(&body)).await?;
        let v: Value = serde_json::from_str(&text).map_err(internal)?;
        let id = v["id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| internal("cipher response without id"))?;
        let ev = i.refresh_cipher(id).await?;
        i.emit(ev);
        Ok(id)
    }

    async fn update_item(&self, id: Uuid, edit: UpdateItem) -> Result<()> {
        for f in &edit.set_fields {
            sesa_core::secret::validate_custom_name(&f.name)
                .map_err(|_| BackendError::Forbidden)?;
        }
        self.inner
            .mutate_cipher(id, false, |view| crate::model::apply_update(view, &edit))
            .await
    }

    async fn write_secret_field(
        &self,
        id: Uuid,
        sel: &FieldSelector,
        value: SecretString,
    ) -> Result<()> {
        if let FieldSelector::Custom(n) = sel
            && sesa_core::secret::is_reserved_field_name(n)
        {
            return Err(BackendError::Forbidden);
        }
        self.inner
            .mutate_cipher(id, true, |view| {
                crate::model::apply_secret(view, sel, value.expose_secret())
            })
            .await
    }

    async fn write_secret_fields(
        &self,
        id: Uuid,
        fields: Vec<(String, Option<SecretString>)>,
    ) -> Result<()> {
        if fields
            .iter()
            .any(|(n, _)| sesa_core::secret::is_reserved_field_name(n))
        {
            return Err(BackendError::Forbidden);
        }
        self.inner
            .mutate_cipher(id, false, |view| apply_field_changes(view, &fields))
            .await
    }

    async fn merge_secret_fields(
        &self,
        id: Uuid,
        names: Vec<String>,
        merge: sesa_backend::SecretMerge,
    ) -> Result<()> {
        self.inner
            .mutate_cipher(id, false, |view| {
                let cur: std::collections::HashMap<String, String> = view
                    .fields
                    .iter()
                    .flatten()
                    .filter(|f| f.r#type != FieldType::Linked)
                    .filter_map(|f| Some((f.name.clone()?, f.value.clone()?)))
                    .filter(|(n, _)| names.contains(n))
                    .collect();
                apply_field_changes(view, &merge(&cur))
            })
            .await
    }

    async fn set_meta_field(&self, id: Uuid, name: &str, value: Option<&str>) -> Result<()> {
        let name = Inner::meta_name(name)?;
        self.inner
            .mutate_fields(id, |fields| {
                let pos = fields.iter().position(|f| {
                    f.name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(name))
                });
                match (pos, value) {
                    (Some(p), Some(v)) => {
                        let f = &mut fields[p];
                        if f.r#type == FieldType::Text && f.value.as_deref() == Some(v) {
                            return Ok(false);
                        }
                        f.value = Some(v.to_owned());
                        f.r#type = FieldType::Text;
                        Ok(true)
                    }
                    (None, Some(v)) => {
                        fields.push(FieldView {
                            name: Some(name.to_owned()),
                            value: Some(v.to_owned()),
                            r#type: FieldType::Text,
                            linked_id: None,
                        });
                        Ok(true)
                    }
                    (Some(p), None) => {
                        fields.remove(p);
                        Ok(true)
                    }
                    (None, None) => Ok(false),
                }
            })
            .await
    }

    async fn move_item(&self, id: Uuid, to: MoveItem) -> Result<()> {
        let i = &self.inner;
        let sdk = i.sdk()?;
        i.with_item(id, |it| {
            if it.writable {
                Ok(())
            } else {
                Err(BackendError::Forbidden)
            }
        })?;
        if let Some(org) = to.org {
            if to.collections.is_empty() {
                return Err(BackendError::Internal(
                    "sharing into an organization needs at least one collection".into(),
                ));
            }
            let mut done = false;
            for attempt in 0..MAX_WRITE_ATTEMPTS {
                let (raw, mut view) = i.fetch_view(&sdk, id).await?;
                if view.organization_id.is_some() {
                    return Err(BackendError::Internal(
                        "item already belongs to an organization".into(),
                    ));
                }
                crate::model::prepare_share(&mut view, org, &to.collections)?;
                let cols = to.collections.clone();
                match i
                    .send_view(
                        &sdk,
                        view,
                        Method::PUT,
                        &format!("/ciphers/{id}/share"),
                        Some(raw["revisionDate"].clone()),
                        |cipher| serde_json::json!({ "cipher": cipher, "collectionIds": cols }),
                    )
                    .await
                {
                    Ok(_) => {
                        done = true;
                        break;
                    }
                    Err(BackendError::Conflict) => {
                        tracing::debug!(%id, attempt, "stale revision during share, retrying");
                    }
                    Err(e) => return Err(e),
                }
            }
            if !done {
                return Err(BackendError::Conflict);
            }
            let ev = i.refresh_cipher(id).await?;
            i.emit(ev);
        }
        if let Some(folder) = to.folder {
            let current = i.with_item(id, |it| Ok(it.folder_id))?;
            if current != folder {
                let body = serde_json::json!({ "folderId": folder, "favorite": false });
                i.api_ok(Method::PUT, &format!("/ciphers/{id}/partial"), Some(&body))
                    .await?;
                let ev = i.refresh_cipher(id).await?;
                i.emit(ev);
            }
        }
        Ok(())
    }

    async fn read_proposal(&self, id: Uuid) -> Result<sesa_core::secret::NewItemSpec> {
        let sdk = self.inner.sdk()?;
        let raw = self.inner.with_item(id, |i| Ok(i.raw.clone()))?;
        let model: CipherDetailsResponseModel = serde_json::from_value(raw).map_err(internal)?;
        let cipher = Cipher::try_from(model).map_err(internal)?;
        let view = sdk
            .vault()
            .ciphers()
            .decrypt(cipher)
            .await
            .map_err(internal)?;
        Ok(crate::model::proposal_of(&view))
    }

    async fn read_attachment(
        &self,
        item_id: Uuid,
        sel: &FieldSelector,
        max_bytes: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.inner.read_attachment(item_id, sel, max_bytes).await
    }

    async fn add_attachment(&self, item_id: Uuid, file_name: &str, content: &[u8]) -> Result<()> {
        self.inner.add_attachment(item_id, file_name, content).await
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

    async fn delete_item_permanent(&self, id: Uuid) -> Result<()> {
        let i = &self.inner;
        i.with_item(id, |it| {
            if it.writable {
                Ok(())
            } else {
                Err(BackendError::Forbidden)
            }
        })?;
        // DELETE /ciphers/{id} removes permanently; the trash is PUT /ciphers/{id}/delete.
        i.api_ok(Method::DELETE, &format!("/ciphers/{id}"), None)
            .await?;
        i.remove_item(id);
        i.emit(BackendEvent::ItemDeleted(id));
        Ok(())
    }
}

/// Applies `write_secret_fields` style changes to a cipher view; true if anything changed.
fn apply_field_changes(
    view: &mut CipherView,
    fields: &[(String, Option<SecretString>)],
) -> Result<bool> {
    let mut changed = false;
    for (n, v) in fields {
        match v {
            Some(v) => {
                changed |= crate::model::apply_secret(
                    view,
                    &FieldSelector::Custom(n.clone()),
                    v.expose_secret(),
                )?;
            }
            None => {
                if let Some(fs) = view.fields.as_mut() {
                    let before = fs.len();
                    fs.retain(|f| {
                        !(f.name.as_deref() == Some(n.as_str()) && f.r#type != FieldType::Linked)
                    });
                    changed |= fs.len() != before;
                }
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::TokenResponse;
    use crate::device::MemoryStore;

    #[test]
    fn account_state_reads_v1_with_and_without_account_keys() {
        const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|\
                           AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let old = serde_json::json!({ "privateKey": KEY });
        let new = serde_json::json!({ "privateKey": KEY, "accountKeys": {
            "publicKeyEncryptionKeyPair": { "publicKey": "AA==", "wrappedPrivateKey": KEY },
            "signatureKeyPair": null, "securityState": null,
        }});
        for p in [old, new] {
            let s = account_state(&p).unwrap();
            assert!(
                matches!(s, WrappedAccountCryptographicState::V1 { .. }),
                "{p}"
            );
        }
        assert!(account_state(&serde_json::json!({})).is_err());
        // A V2 signature next to a V1 key hints at a downgrade by the server.
        let mixed = serde_json::json!({ "accountKeys": {
            "publicKeyEncryptionKeyPair": { "publicKey": "AA==", "wrappedPrivateKey": KEY },
            "securityState": { "securityState": "AA==", "securityVersion": 2 },
        }});
        assert!(account_state(&mixed).is_err());
    }

    #[test]
    fn org_keys_of_lists_id_and_key() {
        let sync = serde_json::json!({"profile": {"organizations": [
            {"id": "org-a", "key": "4.AAAA"},
            {"id": "org-b"},
            {"id": "org-c", "key": "4.CCCC"},
        ]}});
        let k = org_keys_of(&sync);
        assert_eq!(k.len(), 2);
        assert_eq!(k["org-a"], "4.AAAA");
        assert!(!k.contains_key("org-b"));
        assert!(org_keys_of(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn auth_request_method_takes_the_stored_texts() {
        let key = SecretString::from("MIIB".to_owned());
        let shared = SecretString::from("4.AAAA".to_owned());
        assert!(matches!(
            auth_request_method(&key, &shared),
            Ok(InitUserCryptoMethod::AuthRequest { .. })
        ));
        assert!(auth_request_method(&key, &SecretString::from("x".to_owned())).is_err());
    }

    #[test]
    fn collection_without_type_converts() {
        // as Vaultwarden's /api/organizations/{id}/collections returns it: no `type`
        let mut c = serde_json::json!({
            "id": "6f1a3c1e-2b4d-4f6a-8c9e-0a1b2c3d4e5f",
            "organizationId": "1b2c3d4e-5f60-4718-9a0b-c1d2e3f40516",
            "name": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "externalId": null,
            "readOnly": false,
            "hidePasswords": false,
            "manage": true,
        });
        let m: CollectionDetailsResponseModel = serde_json::from_value(c.clone()).unwrap();
        assert!(
            Collection::try_from(m).is_err(),
            "the SDK rejects a missing type"
        );
        complete_collection_json(&mut c);
        let m: CollectionDetailsResponseModel = serde_json::from_value(c.clone()).unwrap();
        assert!(Collection::try_from(m).is_ok());
        // an existing type is kept
        let mut d = serde_json::json!({ "type": 1 });
        complete_collection_json(&mut d);
        assert_eq!(d["type"], 1);
    }

    /// Minimal HTTP server: `route(path)` gives `(status, body)`; counts requests per path.
    async fn serve(route: fn(&str) -> (u16, &'static str)) -> (String, Arc<StdMutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let s = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = l.accept().await else {
                    return;
                };
                let s = s.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = c.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or_default().to_owned();
                    s.lock().unwrap().push(path.clone());
                    let (st, body) = route(&path);
                    let resp = format!(
                        "HTTP/1.1 {st} X\r\nretry-after: 0\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = c.write_all(resp.as_bytes()).await;
                    let _ = c.shutdown().await;
                });
            }
        });
        (url, seen)
    }

    /// An unlocked-looking backend (tokens and an empty SDK client, no crypto) for `url`.
    async fn backend(url: &str) -> SdkBackend {
        let cfg = sesa_core::config::Config::from_toml_str(&format!(
            "[[instance]]\nid = \"t\"\nurl = \"{url}\"\n[[account]]\nid = \"a\"\ninstance = \"t\"\nemail = \"a@example.invalid\"\n"
        ))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let b = SdkBackend::with_store(
            &cfg.instances[0],
            &cfg.accounts[0],
            dir.path(),
            Arc::new(MemoryStore::new()),
        )
        .unwrap();
        let tok: TokenResponse =
            serde_json::from_str(r#"{"access_token":"dummy","expires_in":3600}"#).unwrap();
        *b.inner.tokens.lock().await = Some(Tokens::from_response(&tok));
        *b.inner.sdk.write().unwrap() = Some(b.inner.new_sdk());
        b
    }

    fn count(seen: &Arc<StdMutex<Vec<String>>>, prefix: &str) -> usize {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with(prefix))
            .count()
    }

    const ID: &str = "00000000-0000-0000-0000-000000000042";

    #[tokio::test]
    async fn revision_date_is_read_and_recorded() {
        let (url, seen) = serve(|p| {
            if p.ends_with("/accounts/revision-date") {
                (200, "1700000000123")
            } else {
                (404, "")
            }
        })
        .await;
        let b = backend(&url).await;
        assert_eq!(b.inner.revision_date().await.unwrap(), 1_700_000_000_123);
        assert_eq!(count(&seen, "/api/accounts/revision-date"), 1);
        assert!(b.sync_info().await.last_revision_check.is_some());
    }

    #[tokio::test]
    async fn refresh_of_a_vanished_item_removes_it_without_a_full_sync() {
        let (url, seen) = serve(|_| (404, "")).await;
        let b = backend(&url).await;
        let id = Uuid::parse_str(ID).unwrap();
        let mut rx = b.subscribe();
        b.refresh_item(id).await.unwrap();
        assert_eq!(rx.try_recv().unwrap(), BackendEvent::ItemDeleted(id));
        assert_eq!(count(&seen, "/api/sync"), 0);
        assert_eq!(count(&seen, "/api/ciphers/"), 1);
    }

    #[tokio::test]
    async fn a_refresh_error_of_a_deleted_item_is_resolved() {
        let (url, _seen) = serve(|_| (404, "")).await;
        let b = backend(&url).await;
        let id = Uuid::parse_str(ID).unwrap();
        let err = BackendError::Network("boom".into());
        b.inner.note_error(&err, SyncOrigin::Item(id));
        assert!(b.sync_info().await.last_error.is_some());
        // the item is gone on the server (404)
        b.refresh_item(id).await.unwrap();
        assert!(b.sync_info().await.last_error.is_none());
        // an error of another item stays; the deletion event of this one does not touch it
        let other = Uuid::new_v4();
        b.inner.note_error(&err, SyncOrigin::Item(other));
        b.inner.remove_item(id);
        assert!(b.sync_info().await.last_error.is_some());
        b.inner.handle_action(Action::Deleted(other)).await;
        assert!(b.sync_info().await.last_error.is_none());
    }

    #[tokio::test]
    async fn refresh_with_503_fails_without_a_full_sync_and_counts_the_error() {
        let (url, seen) = serve(|_| (503, "")).await;
        let b = backend(&url).await;
        let id = Uuid::parse_str(ID).unwrap();
        let e = b.refresh_item(id).await.unwrap_err();
        assert!(matches!(e, BackendError::Network(_)), "{e:?}");
        // the GET itself was retried twice by the HTTP layer
        assert_eq!(count(&seen, "/api/ciphers/"), 3);
        assert_eq!(count(&seen, "/api/sync"), 0);
        assert!(b.sync_info().await.server_errors >= 1);
    }

    #[tokio::test]
    async fn explicit_syncs_are_single_flight() {
        // A sync that fails at the first request still passes the gate once per burst.
        let (url, seen) = serve(|_| (500, "")).await;
        let b = backend(&url).await;
        let (x, y) = tokio::join!(b.sync(), b.sync());
        assert!(x.is_err() && y.is_err());
        // revision-date + sync once (a 500 is not retried), not twice
        assert_eq!(count(&seen, "/api/sync"), 1);
    }

    // ---- token endpoint: SSO with two-factor, session kept across a restart ----

    type Bodies = Arc<StdMutex<Vec<String>>>;

    /// Token endpoint that gives the `answers` in turn and records the form bodies.
    async fn token_server(answers: Vec<(u16, &'static str)>) -> (String, Bodies) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let seen: Bodies = Arc::default();
        let s = seen.clone();
        tokio::spawn(async move {
            let mut answers = answers.into_iter();
            while let Ok((mut c, _)) = l.accept().await {
                let mut req = Vec::new();
                let body = loop {
                    let mut buf = [0u8; 4096];
                    let n = c.read(&mut buf).await.unwrap_or(0);
                    req.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&req).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= len || n == 0 {
                            break body.to_owned();
                        }
                    } else if n == 0 {
                        break String::new();
                    }
                };
                s.lock().unwrap().push(body);
                let (st, body) = answers.next().unwrap_or((500, "{}"));
                let resp = format!(
                    "HTTP/1.1 {st} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
                let _ = c.shutdown().await;
            }
        });
        (url, seen)
    }

    const CHALLENGE: &str = r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#;
    const TOKENS: &str = r#"{"access_token":"dummy-access","refresh_token":"dummy-refresh-2","expires_in":3600,"TwoFactorToken":"dummy-remember"}"#;

    fn form(body: &str) -> HashMap<String, String> {
        url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect()
    }

    fn with_store(url: &str, dir: &Path, store: Arc<dyn SecretStore>, extra: &str) -> SdkBackend {
        let cfg = sesa_core::config::Config::from_toml_str(&format!(
            "[[instance]]\nid = \"t\"\nurl = \"{url}\"\nsso = true\n[[account]]\nid = \"a\"\ninstance = \"t\"\nemail = \"a@example.invalid\"\n{extra}"
        ))
        .unwrap();
        SdkBackend::with_store(&cfg.instances[0], &cfg.accounts[0], dir, store).unwrap()
    }

    /// The browser side of an SSO sign-in: answers with the state of the authorize URL.
    #[derive(Default)]
    struct SsoUi {
        state: StdMutex<String>,
        prompts: AtomicU64,
    }

    #[async_trait]
    impl LoginInteractor for SsoUi {
        async fn master_password(&self, _: &AccountId) -> Result<SecretString> {
            unreachable!()
        }
        async fn totp_code(&self, _: &AccountId) -> Result<String> {
            self.prompts.fetch_add(1, Ordering::SeqCst);
            Ok("123456".into())
        }
        async fn open_browser(&self, url: &str) -> Result<()> {
            let url = url::Url::parse(url).map_err(internal)?;
            let state = url.query_pairs().find(|(k, _)| k == "state");
            *self.state.lock().unwrap() = state.map(|(_, v)| v.into_owned()).unwrap_or_default();
            Ok(())
        }
        fn sso_relay(&self) -> bool {
            true
        }
        async fn sso_callback(&self) -> Result<String> {
            Ok(format!("code=C0DE&state={}", self.state.lock().unwrap()))
        }
    }

    #[tokio::test]
    async fn sso_two_factor_repeats_the_request_with_the_same_code() {
        let (url, seen) = token_server(vec![(400, CHALLENGE), (200, TOKENS)]).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::new());
        let b = with_store(&url, dir.path(), store.clone(), "");
        let ui = SsoUi::default();
        b.inner.sso_login(&ui).await.unwrap();
        assert_eq!(ui.prompts.load(Ordering::SeqCst), 1);
        let bodies = seen.lock().unwrap().clone();
        let (first, second) = (form(&bodies[0]), form(&bodies[1]));
        assert!(!first.contains_key("two_factor_token"));
        for k in ["grant_type", "code", "code_verifier", "redirect_uri"] {
            assert_eq!(first[k], second[k], "{k}");
        }
        assert_eq!(second["two_factor_token"], "123456");
        assert_eq!(second["two_factor_provider"], "0");
        assert_eq!(second["two_factor_remember"], "1");
        assert_eq!(
            store.get("remember-token:t:a").unwrap().as_deref(),
            Some("dummy-remember")
        );
    }

    #[tokio::test]
    async fn sso_sends_the_remember_token_first_and_asks_when_it_is_refused() {
        let (url, seen) =
            token_server(vec![(400, CHALLENGE), (400, CHALLENGE), (200, TOKENS)]).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::new());
        store.set("remember-token:t:a", "dummy-old").unwrap();
        let b = with_store(&url, dir.path(), store, "");
        b.inner.sso_login(&SsoUi::default()).await.unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(form(&bodies[0])["two_factor_provider"], "5");
        assert_eq!(form(&bodies[0])["two_factor_token"], "dummy-old");
        assert!(!form(&bodies[1]).contains_key("two_factor_token"));
        assert_eq!(form(&bodies[2])["two_factor_provider"], "0");
    }

    #[tokio::test]
    async fn sso_respects_remember_two_factor_off() {
        let (url, seen) = token_server(vec![(400, CHALLENGE), (200, TOKENS)]).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::new());
        store.set("remember-token:t:a", "dummy-old").unwrap();
        let b = with_store(
            &url,
            dir.path(),
            store.clone(),
            "remember_two_factor = false\n",
        );
        b.inner.sso_login(&SsoUi::default()).await.unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert!(!form(&bodies[0]).contains_key("two_factor_token"));
        assert!(!form(&bodies[1]).contains_key("two_factor_remember"));
        assert_eq!(
            store.get("remember-token:t:a").unwrap().as_deref(),
            Some("dummy-old")
        );
    }

    const KEY: &str = "restart-refresh-token:t:a";
    const TTL: Duration = Duration::from_secs(900);

    async fn signed_in(b: &SdkBackend) {
        let t: TokenResponse = serde_json::from_str(
            r#"{"access_token":"dummy","refresh_token":"dummy-refresh","expires_in":3600}"#,
        )
        .unwrap();
        b.inner.store_tokens(&t).await.unwrap();
    }

    #[tokio::test]
    async fn a_session_is_kept_for_one_start() {
        let (url, seen) = token_server(vec![(200, TOKENS)]).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::new());
        let old = with_store(&url, dir.path(), store.clone(), "");
        signed_in(&old).await;
        old.lock().await.unwrap();
        assert!(store.get(KEY).unwrap().is_none(), "a lock keeps nothing");
        assert!(old.keep_session_for_restart(TTL).await.unwrap());
        assert!(store.get(KEY).unwrap().is_some());

        let new = with_store(&url, dir.path(), store.clone(), "");
        assert!(new.resume_kept_session(true).await.unwrap());
        assert_eq!(new.status().await, BackendStatus::Locked);
        assert!(store.get(KEY).unwrap().is_none(), "read once");
        assert_eq!(
            form(&seen.lock().unwrap()[0])["refresh_token"],
            "dummy-refresh"
        );
        // nothing left for another start
        let third = with_store(&url, dir.path(), store, "");
        assert!(!third.resume_kept_session(true).await.unwrap());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_expired_refused_or_unwanted_entry_is_removed_without_a_session() {
        let (url, seen) = token_server(vec![(400, r#"{"error":"invalid_grant"}"#)]).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::new());
        for case in ["expired", "disabled", "refused"] {
            let old = with_store(&url, dir.path(), store.clone(), "");
            signed_in(&old).await;
            assert!(old.keep_session_for_restart(TTL).await.unwrap());
            if case == "expired" {
                let token = SecretString::from("dummy-refresh");
                let binding = restart::Binding {
                    url: &url,
                    email: "a@example.invalid",
                    device_id: old.device_id().await,
                };
                restart::put(store.as_ref(), KEY, &restart::encode(binding, &token, 1)).unwrap();
            }
            let new = with_store(&url, dir.path(), store.clone(), "");
            let resume = case != "disabled";
            assert!(!new.resume_kept_session(resume).await.unwrap(), "{case}");
            assert_eq!(new.status().await, BackendStatus::LoggedOut, "{case}");
            assert!(!new.inner.session_expired(), "{case}: silent");
            assert!(store.get(KEY).unwrap().is_none(), "{case}");
        }
        assert_eq!(seen.lock().unwrap().len(), 1, "only the refused one asked");
    }

    #[tokio::test]
    async fn nothing_is_kept_without_keyring_session_or_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let url = "http://127.0.0.1:9";
        let b = with_store(url, dir.path(), Arc::new(crate::device::NoStore), "");
        assert!(
            !b.keep_session_for_restart(TTL).await.unwrap(),
            "signed out"
        );
        signed_in(&b).await;
        assert!(
            !b.keep_session_for_restart(TTL).await.unwrap(),
            "no keyring"
        );
        assert!(!b.inner.device.lock().await.restart_pending());
        let file = std::fs::read_to_string(dir.path().join("devices/a.json")).unwrap();
        assert!(!file.contains("dummy-refresh"), "never a file fallback");

        let store = Arc::new(MemoryStore::new());
        let b = with_store(url, dir.path(), store.clone(), "");
        signed_in(&b).await;
        assert!(!b.keep_session_for_restart(Duration::ZERO).await.unwrap());
        assert!(store.get(KEY).unwrap().is_none());
    }

    #[test]
    fn watcher_stops_only_when_a_new_sign_in_is_needed() {
        let failed = |e: BackendError| -> WatchResult { Err(WatchError::Backend(e)) };
        for stop in [
            Ok(SessionEnd::LoggedOut),
            failed(BackendError::NotUnlocked),
            failed(BackendError::SessionExpired("alice".into())),
        ] {
            assert_eq!(after_watch(&stop), AfterWatch::Stop, "{stop:?}");
        }
        assert_eq!(after_watch(&Ok(SessionEnd::Closed)), AfterWatch::Reconnect);
        assert_eq!(
            after_watch(&Err(WatchError::NotFound("404".into()))),
            AfterWatch::Retry { not_found: true }
        );
        for e in [
            BackendError::Network("502".into()),
            BackendError::Auth("401".into()),
            BackendError::NotFound,
            BackendError::Internal("x".into()),
        ] {
            let r = failed(e);
            assert_eq!(
                after_watch(&r),
                AfterWatch::Retry { not_found: false },
                "{r:?}"
            );
        }
    }

    #[test]
    fn retries_every_five_minutes_and_hourly_without_a_hub() {
        let secs = Duration::from_secs;
        assert_eq!(failure_delay(1, false), (secs(1), false));
        assert_eq!(failure_delay(100, false), (secs(300), false));
        assert_eq!(failure_delay(1, true), (secs(1), false));
        assert_eq!(failure_delay(9, true), (secs(256), false));
        assert_eq!(failure_delay(10, true), (secs(3600), true));
        assert_eq!(failure_delay(1000, true), (secs(3600), true));
    }

    #[tokio::test]
    async fn a_failing_hub_is_retried_and_a_reconnect_cuts_the_wait_short() {
        let (url, seen) = token_server(vec![(404, ""); 3]).await;
        let dir = tempfile::tempdir().unwrap();
        let b = with_store(&url, dir.path(), Arc::new(MemoryStore::new()), "");
        signed_in(&b).await;
        let h = tokio::spawn(watch_loop(b.inner.clone()));
        let state = || b.inner.sync_state.lock().unwrap().clone();
        let attempts = async |n: usize| {
            tokio::time::timeout(Duration::from_secs(10), async {
                while seen.lock().unwrap().len() < n || state().next_retry.is_none() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        };
        attempts(1).await;
        let s = state();
        assert_eq!(s.notifications, NotificationsState::Reconnecting);
        assert_eq!((s.hub_failures, s.notifications_reason), (1, None));
        // Much later in the schedule: the hub is taken to be missing and retried hourly.
        b.inner.set_sync_state(|s| s.hub_failures = 20);
        b.inner.reconnect.notify_one();
        attempts(2).await;
        let s = state();
        assert_eq!(s.notifications_reason, Some(NotificationsReason::NoHub));
        assert!(s.next_retry.unwrap() > chrono::Utc::now() + chrono::Duration::minutes(59));
        // Signing out ends the watcher at the next attempt.
        *b.inner.tokens.lock().await = None;
        b.inner.reconnect.notify_one();
        tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .unwrap()
            .unwrap();
        let s = state();
        assert_eq!(s.notifications, NotificationsState::Off);
        assert_eq!((s.next_retry, s.notifications_reason), (None, None));
    }

    #[tokio::test]
    async fn a_locked_account_cannot_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::new());
        let b = with_store("http://127.0.0.1:9", dir.path(), store, "");
        assert!(matches!(
            b.reconnect_notifications().await,
            Err(BackendError::NotUnlocked)
        ));
    }
}
