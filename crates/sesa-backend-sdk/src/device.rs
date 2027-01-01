//! Per-account device state: stable device id and the two-factor "remember" token.
//!
//! The device id lives in `<state_dir>/devices/<account>.json` (file mode 0600, directories
//! 0700). The remember token lets the device skip TOTP on later logins (Vaultwarden validates
//! it together with the device id); it is kept in the Secret Service keyring (Windows: the
//! Credential Manager; service `sesa`, user `remember-token:<instance>:<account>`). Without a
//! usable keyring (headless host, no D-Bus session; Windows: no logon session) it falls back to the 0600 file and logs a warning. A token found in the file
//! is moved into the keyring on first use and removed from the file after a successful write.
//! Access to the keyring is lazy: nothing is read before a login actually needs the token, so
//! starting the daemon never pops up a keyring unlock prompt.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sesa_backend::{BackendError, Result};
use uuid::Uuid;

/// Why a secret store cannot be used (as opposed to "no entry").
#[derive(Debug)]
pub struct StoreUnavailable(pub String);

/// Storage for the remember token. Implementations never log values.
pub trait SecretStore: Send + Sync {
    /// `Ok(None)` = no entry; `Err` = the store is unusable (fall back to the file).
    ///
    /// # Errors
    /// The store is unusable.
    fn get(&self, key: &str) -> std::result::Result<Option<String>, StoreUnavailable>;
    /// Stores an entry.
    ///
    /// # Errors
    /// The store is unusable.
    fn set(&self, key: &str, value: &str) -> std::result::Result<(), StoreUnavailable>;
    /// Removing a missing entry is not an error.
    ///
    /// # Errors
    /// The store is unusable.
    fn delete(&self, key: &str) -> std::result::Result<(), StoreUnavailable>;
}

/// The system keyring: Secret Service over D-Bus, on macOS the login Keychain, on Windows the
/// Credential Manager.
///
/// The store crates are used directly: the `keyring` wrapper connects once per process, so a
/// keyring that was missing at the first access would stay unavailable until a restart.
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringStore;

/// Keyring service of all entries.
const KEYRING_SERVICE: &str = "sesa";

/// Runs `f` on the entry of `key` over a new connection.
fn with_entry<T: Send>(
    key: &str,
    f: impl FnOnce(&keyring_core::Entry) -> keyring_core::Result<T> + Send,
) -> std::result::Result<T, StoreUnavailable> {
    #[cfg(target_os = "macos")]
    use apple_native_keyring_store::keychain::Store;
    use keyring_core::api::CredentialStoreApi as _;
    #[cfg(windows)]
    use windows_native_keyring_store::Store;
    #[cfg(all(unix, not(target_os = "macos")))]
    use zbus_secret_service_keyring_store::Store;
    let access = || f(&Store::new()?.build(KEYRING_SERVICE, key, None)?);
    // A thread of its own: in the daemon zbus would use the current Tokio runtime, which is
    // blocked by this very call.
    std::thread::scope(|s| s.spawn(access).join())
        .map_err(|_| StoreUnavailable("keyring access failed".into()))?
        .map_err(|e| StoreUnavailable(e.to_string()))
}

impl SecretStore for KeyringStore {
    fn get(&self, key: &str) -> std::result::Result<Option<String>, StoreUnavailable> {
        with_entry(key, |e| match e.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(e),
        })
    }
    fn set(&self, key: &str, value: &str) -> std::result::Result<(), StoreUnavailable> {
        with_entry(key, |e| e.set_password(value))
    }
    fn delete(&self, key: &str) -> std::result::Result<(), StoreUnavailable> {
        with_entry(key, |e| match e.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(e) => Err(e),
        })
    }
}

/// Always unavailable: forces the 0600 file (used with `SESA_KEYRING=off` and in tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoStore;

impl SecretStore for NoStore {
    fn get(&self, _: &str) -> std::result::Result<Option<String>, StoreUnavailable> {
        Err(StoreUnavailable("keyring disabled".into()))
    }
    fn set(&self, _: &str, _: &str) -> std::result::Result<(), StoreUnavailable> {
        Err(StoreUnavailable("keyring disabled".into()))
    }
    fn delete(&self, _: &str) -> std::result::Result<(), StoreUnavailable> {
        Err(StoreUnavailable("keyring disabled".into()))
    }
}

/// In-memory store for tests (never touches the real keyring).
#[derive(Debug, Default)]
pub struct MemoryStore {
    /// Entries by key.
    map: Mutex<HashMap<String, String>>,
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemoryStore {
    fn get(&self, key: &str) -> std::result::Result<Option<String>, StoreUnavailable> {
        Ok(self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(key).cloned())
    }
    fn set(&self, key: &str, value: &str) -> std::result::Result<(), StoreUnavailable> {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }
    fn delete(&self, key: &str) -> std::result::Result<(), StoreUnavailable> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(key);
        Ok(())
    }
}

/// Store used by the daemon: the keyring, unless `SESA_KEYRING=off` (file only).
#[must_use]
pub fn default_store() -> Arc<dyn SecretStore> {
    match std::env::var("SESA_KEYRING").as_deref() {
        Ok("off" | "0" | "false" | "file") => Arc::new(NoStore),
        _ => Arc::new(KeyringStore),
    }
}

/// Content of the device file.
#[derive(Serialize, Deserialize)]
struct DeviceFile {
    /// Stable id sent to the server.
    device_id: Uuid,
    /// Remember token if no keyring holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remember_token: Option<String>,
    /// The last shutdown put a refresh token into the keyring (ADR 0042): only then does a
    /// start read it, so that an ordinary start never raises a keyring unlock prompt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    restart_token: bool,
}

/// Device id and remember token of one account.
pub struct DeviceState {
    /// Device file.
    path: PathBuf,
    /// Stable id sent to the server.
    device_id: Uuid,
    /// Keyring key of the remember token.
    key: String,
    /// Keyring key of the refresh token kept across a restart.
    restart_key: String,
    /// A refresh token was put into the keyring for the next start.
    restart_pending: bool,
    /// Where the remember token and the restart token are kept.
    store: Arc<dyn SecretStore>,
    /// Token from the file (legacy or fallback), until it was moved to the keyring.
    file_token: Option<SecretString>,
    /// Token as seen by the last keyring access / `set_remember_token`.
    token: Option<SecretString>,
    /// Whether the store was consulted already.
    loaded: bool,
}

impl std::fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceState")
            .field("device_id", &self.device_id)
            .field("remember_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

/// File name for an account id (only `[A-Za-z0-9._-]`, never starting with a dot).
#[must_use]
pub fn file_name(account: &str) -> String {
    let mut s: String = account
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '_' })
        .collect();
    if s.is_empty() || s.starts_with('.') {
        s.insert(0, '_');
    }
    format!("{s}.json")
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function, which passes the error by value"
)]
/// Wraps a device file I/O error.
fn io(e: std::io::Error) -> BackendError {
    BackendError::Internal(format!("device state: {e}"))
}

/// A new owner-only file (Windows: protected DACL). A leftover of an interrupted write is
/// removed first: its permissions would otherwise be kept.
fn open_private(p: &Path) -> std::io::Result<fs::File> {
    match fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    sesa_platform::fs::create_private_file(p)
}

impl DeviceState {
    /// File-only variant (no keyring), see [`Self::load_or_create_with`].
    ///
    /// # Errors
    /// The device file cannot be read or written.
    pub fn load_or_create(state_dir: &Path, account: &str) -> Result<Self> {
        Self::load_or_create_with(state_dir, "", account, Arc::new(NoStore))
    }

    /// Loads the device file of `account` or creates it with a fresh device id. `instance`
    /// scopes the keyring entry. The keyring is not touched here.
    ///
    /// # Errors
    /// The device file cannot be read or written.
    pub fn load_or_create_with(
        state_dir: &Path,
        instance: &str,
        account: &str,
        store: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        let dir = state_dir.join("devices");
        sesa_platform::fs::create_private_dir_all(&dir).map_err(io)?;
        let path = dir.join(file_name(account));
        let loaded = match fs::read(&path) {
            Ok(b) => serde_json::from_slice::<DeviceFile>(&b).ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io(e)),
        };
        let (device_id, token, restart_pending) = match loaded {
            Some(f) => (f.device_id, f.remember_token, f.restart_token),
            None => (Uuid::new_v4(), None, false),
        };
        let s = Self {
            path,
            device_id,
            key: format!("remember-token:{instance}:{account}"),
            restart_key: format!("restart-refresh-token:{instance}:{account}"),
            restart_pending,
            store,
            file_token: token.map(SecretString::from),
            token: None,
            loaded: false,
        };
        s.save()?;
        Ok(s)
    }

    /// Stable id sent to the server.
    #[must_use]
    pub const fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// The store of the remember token, also used for the restart token.
    pub(crate) fn secret_store(&self) -> Arc<dyn SecretStore> {
        self.store.clone()
    }

    /// Keyring key of the refresh token kept across a restart.
    pub(crate) fn restart_key(&self) -> &str {
        &self.restart_key
    }

    /// Whether the next start has to look for a kept refresh token.
    pub(crate) const fn restart_pending(&self) -> bool {
        self.restart_pending
    }

    /// Sets the restart marker and writes the device file.
    pub(crate) fn set_restart_pending(&mut self, pending: bool) -> Result<()> {
        self.restart_pending = pending;
        self.save()
    }

    /// The remember token: from the keyring if usable (moving a token found in the file there),
    /// else from the file.
    pub fn remember_token(&mut self) -> Option<SecretString> {
        if !self.loaded {
            self.loaded = true;
            match self.store.get(&self.key) {
                Ok(Some(v)) => {
                    self.token = Some(v.into());
                    if self.file_token.take().is_some() {
                        let _ = self.save(); // stale copy in the file
                    }
                }
                Ok(None) => {
                    if let Some(t) = self.file_token.clone() {
                        // Migration: file -> keyring; the file copy goes only after the write.
                        match self.store.set(&self.key, t.expose_secret()) {
                            Ok(()) => {
                                self.file_token = None;
                                if let Err(e) = self.save() {
                                    tracing::warn!("device file update failed: {e}");
                                }
                                tracing::info!("remember token moved from file to keyring");
                            }
                            Err(e) => tracing::warn!(
                                "keyring unavailable ({}), keeping the remember token in the 0600 device file",
                                e.0
                            ),
                        }
                        self.token = Some(t);
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "keyring unavailable ({}), using the 0600 device file for the remember token",
                        e.0
                    );
                    self.token = self.file_token.clone();
                }
            }
        }
        self.token.clone()
    }

    /// Replaces (or clears) the remember token: keyring first, file as fallback.
    ///
    /// # Errors
    /// The device file cannot be written.
    pub fn set_remember_token(&mut self, t: Option<SecretString>) -> Result<()> {
        self.loaded = true;
        self.token.clone_from(&t);
        if let Some(tok) = &t {
            match self.store.set(&self.key, tok.expose_secret()) {
                Ok(()) => self.file_token = None,
                Err(e) => {
                    tracing::warn!(
                        "keyring unavailable ({}), storing the remember token in the 0600 device file",
                        e.0
                    );
                    self.file_token = t;
                }
            }
        } else {
            self.file_token = None;
            if let Err(e) = self.store.delete(&self.key) {
                tracing::debug!("keyring delete skipped: {}", e.0);
            }
        }
        self.save()
    }

    /// Writes the device file atomically.
    fn save(&self) -> Result<()> {
        let f = DeviceFile {
            device_id: self.device_id,
            remember_token: self.file_token.as_ref().map(|t| t.expose_secret().to_owned()),
            restart_token: self.restart_pending,
        };
        let mut data =
            serde_json::to_vec_pretty(&f).map_err(|e| BackendError::Internal(e.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
        {
            let mut file = open_private(&tmp).map_err(io)?;
            file.write_all(&data).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        zeroize::Zeroize::zeroize(&mut data);
        fs::rename(&tmp, &self.path).map_err(io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_sanitized() {
        assert_eq!(file_name("alice"), "alice.json");
        assert_eq!(file_name("../etc/x"), "_.._etc_x.json");
        assert_eq!(file_name(""), "_.json");
    }

    #[test]
    fn device_id_is_stable_and_token_persists() {
        let d = tempfile::tempdir().unwrap();
        let mut a = DeviceState::load_or_create(d.path(), "alice").unwrap();
        let id = a.device_id();
        assert!(a.remember_token().is_none());
        a.set_remember_token(Some("tok".to_owned().into())).unwrap();
        let mut b = DeviceState::load_or_create(d.path(), "alice").unwrap();
        assert_eq!(b.device_id(), id);
        assert_eq!(b.remember_token().unwrap().expose_secret(), "tok");
        assert!(!format!("{b:?}").contains("tok\""));
        let c = DeviceState::load_or_create(d.path(), "bob").unwrap();
        assert_ne!(c.device_id(), id);
    }

    #[cfg(unix)]
    #[test]
    fn permissions_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let _ = DeviceState::load_or_create(d.path(), "alice").unwrap();
        let m = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(m(d.path().join("devices")), 0o700);
        assert_eq!(m(d.path().join("devices/alice.json")), 0o600);
    }

    /// Inside a runtime, as in the daemon. Dummy value, removed again.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    #[ignore = "needs a Secret Service (dbus-run-session with an unlocked gnome-keyring-daemon)"]
    async fn secret_service_round_trip() {
        let key = format!("remember-token:test:{}", Uuid::new_v4());
        assert_eq!(KeyringStore.get(&key).unwrap(), None);
        KeyringStore.set(&key, "dummy").unwrap();
        KeyringStore.set(&key, "dummy2").unwrap();
        assert_eq!(KeyringStore.get(&key).unwrap().as_deref(), Some("dummy2"));
        KeyringStore.delete(&key).unwrap();
        KeyringStore.delete(&key).unwrap();
        assert_eq!(KeyringStore.get(&key).unwrap(), None);
    }

    /// Dummy value, removed again.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs an unlocked login keychain"]
    fn keychain_round_trip() {
        let key = format!("remember-token:test:{}", Uuid::new_v4());
        assert_eq!(KeyringStore.get(&key).unwrap(), None);
        KeyringStore.set(&key, "dummy").unwrap();
        KeyringStore.set(&key, "dummy2").unwrap();
        assert_eq!(KeyringStore.get(&key).unwrap().as_deref(), Some("dummy2"));
        KeyringStore.delete(&key).unwrap();
        KeyringStore.delete(&key).unwrap();
        assert_eq!(KeyringStore.get(&key).unwrap(), None);
    }

    /// The value must outlive the store object. Dummy value, removed again.
    #[cfg(windows)]
    #[test]
    fn windows_keyring_is_persistent() {
        let key = format!("remember-token:test:{}", Uuid::new_v4());
        // e.g. a network logon has no credential store: the file fallback applies there
        if let Err(e) = KeyringStore.set(&key, "dummy") {
            eprintln!("skipped, no credential store: {}", e.0);
            return;
        }
        let got = KeyringStore.get(&key);
        let deleted = KeyringStore.delete(&key);
        assert_eq!(got.unwrap().as_deref(), Some("dummy"));
        deleted.unwrap();
        assert_eq!(KeyringStore.get(&key).unwrap(), None);
    }

    fn mem() -> Arc<MemoryStore> {
        Arc::new(MemoryStore::new())
    }

    fn file_has_token(dir: &Path) -> bool {
        let t = fs::read_to_string(dir.join("devices/alice.json")).unwrap();
        t.contains("remember_token")
    }

    #[cfg(windows)]
    #[test]
    fn device_file_is_owner_only() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("devices")).unwrap();
        // a leftover with inherited permissions must not survive as the new file
        fs::write(d.path().join("devices/alice.json.tmp"), "x").unwrap();
        let _ = DeviceState::load_or_create(d.path(), "alice").unwrap();
        sesa_platform::fs::check_private(&d.path().join("devices/alice.json")).unwrap();
    }

    #[test]
    fn leftover_tmp_file_is_replaced() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("devices")).unwrap();
        fs::write(d.path().join("devices/alice.json.tmp"), "x").unwrap();
        let _ = DeviceState::load_or_create(d.path(), "alice").unwrap();
        assert!(!d.path().join("devices/alice.json.tmp").exists());
    }

    #[test]
    fn token_goes_to_keyring_not_to_file() {
        let d = tempfile::tempdir().unwrap();
        let st = mem();
        let mut a = DeviceState::load_or_create_with(d.path(), "vw", "alice", st.clone()).unwrap();
        a.set_remember_token(Some("tok".to_owned().into())).unwrap();
        assert!(!file_has_token(d.path()));
        assert_eq!(st.get("remember-token:vw:alice").unwrap().as_deref(), Some("tok"));
        let mut b = DeviceState::load_or_create_with(d.path(), "vw", "alice", st.clone()).unwrap();
        assert_eq!(b.remember_token().unwrap().expose_secret(), "tok");
        // scoped by instance and account
        let mut c =
            DeviceState::load_or_create_with(d.path(), "other", "alice", st.clone()).unwrap();
        assert!(c.remember_token().is_none());
        b.set_remember_token(None).unwrap();
        assert!(st.get("remember-token:vw:alice").unwrap().is_none());
    }

    #[test]
    fn legacy_file_token_is_migrated() {
        let d = tempfile::tempdir().unwrap();
        let mut a = DeviceState::load_or_create(d.path(), "alice").unwrap();
        a.set_remember_token(Some("legacy".to_owned().into())).unwrap();
        assert!(file_has_token(d.path()));
        let st = mem();
        let mut b = DeviceState::load_or_create_with(d.path(), "vw", "alice", st.clone()).unwrap();
        assert_eq!(b.remember_token().unwrap().expose_secret(), "legacy");
        assert_eq!(st.get("remember-token:vw:alice").unwrap().as_deref(), Some("legacy"));
        assert!(!file_has_token(d.path()), "file copy removed after the keyring write");
        assert_eq!(b.device_id(), a.device_id());
    }

    #[test]
    fn file_fallback_without_keyring() {
        let d = tempfile::tempdir().unwrap();
        let mut a =
            DeviceState::load_or_create_with(d.path(), "vw", "alice", Arc::new(NoStore)).unwrap();
        a.set_remember_token(Some("tok".to_owned().into())).unwrap();
        assert!(file_has_token(d.path()));
        let mut b =
            DeviceState::load_or_create_with(d.path(), "vw", "alice", Arc::new(NoStore)).unwrap();
        assert_eq!(b.remember_token().unwrap().expose_secret(), "tok");
        b.set_remember_token(None).unwrap();
        assert!(!file_has_token(d.path()));
    }
}
