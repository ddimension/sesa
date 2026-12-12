//! Per-account device state: stable device id and the two-factor "remember" token.
//!
//! Stored in `<state_dir>/devices/<account>.json` (file mode 0600, directories 0700).
//! The remember token lets the device skip TOTP on later logins (Vaultwarden validates it
//! together with the device id). It is stored in plain text for now; moving it into the OS
//! keyring is a later hardening step (see `docs/security/threat-model.md`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sesa_backend::{BackendError, Result};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct DeviceFile {
    device_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remember_token: Option<String>,
}

/// Device id and remember token of one account.
pub struct DeviceState {
    path: PathBuf,
    device_id: Uuid,
    remember_token: Option<SecretString>,
}

impl std::fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceState")
            .field("device_id", &self.device_id)
            .field("remember_token", &self.remember_token.is_some())
            .finish()
    }
}

/// File name for an account id (only `[A-Za-z0-9._-]`, never starting with a dot).
pub fn file_name(account: &str) -> String {
    let mut s: String = account
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || s.starts_with('.') {
        s.insert(0, '_');
    }
    format!("{s}.json")
}

fn io(e: std::io::Error) -> BackendError {
    BackendError::Internal(format!("device state: {e}"))
}

#[cfg(unix)]
fn create_dir_private(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(p)
}
#[cfg(not(unix))]
fn create_dir_private(p: &Path) -> std::io::Result<()> {
    fs::create_dir_all(p)
}

#[cfg(unix)]
fn open_private(p: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
}
#[cfg(not(unix))]
fn open_private(p: &Path) -> std::io::Result<fs::File> {
    fs::File::create(p)
}

impl DeviceState {
    /// Loads the device file of `account` or creates it with a fresh device id.
    pub fn load_or_create(state_dir: &Path, account: &str) -> Result<Self> {
        let dir = state_dir.join("devices");
        create_dir_private(&dir).map_err(io)?;
        let path = dir.join(file_name(account));
        let loaded = match fs::read(&path) {
            Ok(b) => serde_json::from_slice::<DeviceFile>(&b).ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io(e)),
        };
        let (device_id, token) = match loaded {
            Some(f) => (f.device_id, f.remember_token),
            None => (Uuid::new_v4(), None),
        };
        let s = Self {
            path,
            device_id,
            remember_token: token.map(SecretString::from),
        };
        s.save()?;
        Ok(s)
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    pub fn remember_token(&self) -> Option<&SecretString> {
        self.remember_token.as_ref()
    }

    /// Replaces (or clears) the remember token and persists it.
    pub fn set_remember_token(&mut self, t: Option<SecretString>) -> Result<()> {
        self.remember_token = t;
        self.save()
    }

    fn save(&self) -> Result<()> {
        let f = DeviceFile {
            device_id: self.device_id,
            remember_token: self
                .remember_token
                .as_ref()
                .map(|t| t.expose_secret().to_owned()),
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
        let b = DeviceState::load_or_create(d.path(), "alice").unwrap();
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
}
