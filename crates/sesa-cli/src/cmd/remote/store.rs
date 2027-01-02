//! `<state dir>/remotes.json`: the remotes set up with `sesa remote add`.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// One remote set up from this desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_field_names, reason = "field names are the remotes.json format")]
pub struct Remote {
    /// Name used on the command line.
    pub name: String,
    /// Host as passed to ssh (alias or host name, without `user@`).
    pub ssh_host: String,
    /// Alternative ssh client configuration (`--ssh-config`), `None` = the default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_config: Option<PathBuf>,
    /// User on the remote.
    pub remote_user: String,
    /// Directory of the binaries on the remote.
    pub bin_dir: String,
    /// Directory of the forwarded sockets on the remote.
    pub forward_dir: String,
    /// Remote `sesad --version` text (build version), `None` when unknown.
    #[serde(default)]
    pub version: Option<String>,
    /// When `version` was read from the host; `None`: the version of the last install.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
    /// The host looks after its sesa itself (package or systemd): no upgrade from here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    /// A copy of the binaries lies next to the installation the managed host uses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale_bin_copy: bool,
    /// Agent id of the paired relay on this desktop.
    #[serde(default)]
    pub relay_id: Option<String>,
    /// When it was added.
    pub added_at: DateTime<Utc>,
    /// `stdio`: the daemon holds the link (ADR 0040 point 9); `None`: `RemoteForward`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

/// Content of `remotes.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Store {
    /// File format version.
    #[serde(default = "one")]
    version: u32,
    /// Known remotes.
    #[serde(default)]
    pub remotes: Vec<Remote>,
}

/// Version assumed for files without one.
const fn one() -> u32 {
    1
}

impl Default for Store {
    fn default() -> Self {
        Self { version: 1, remotes: Vec::new() }
    }
}

/// Location of `remotes.json`.
pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join("remotes.json")
}

impl Store {
    /// Loads the store; a missing file is empty.
    pub fn load(state_dir: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path(state_dir)) {
            Ok(s) => {
                serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path(state_dir).display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path(state_dir).display())),
        }
    }

    /// Writes the store, readable only by the owner.
    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::ctx::write_private(&path(state_dir), &json).map_err(|e| e.to_string())
    }

    /// Record by name.
    pub fn get(&self, name: &str) -> Option<&Remote> {
        self.remotes.iter().find(|r| r.name == name)
    }

    /// Inserts or replaces the record of the same name.
    pub fn upsert(&mut self, r: Remote) {
        match self.remotes.iter_mut().find(|x| x.name == r.name) {
            Some(x) => *x = r,
            None => self.remotes.push(r),
        }
    }

    /// Removes and returns a record.
    pub fn remove(&mut self, name: &str) -> Option<Remote> {
        let i = self.remotes.iter().position(|r| r.name == name)?;
        Some(self.remotes.remove(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn rec(name: &str) -> Remote {
        Remote {
            name: name.into(),
            ssh_host: "h".into(),
            ssh_config: None,
            remote_user: "u".into(),
            bin_dir: "/home/u/.local/bin".into(),
            forward_dir: "/tmp/sesa-u".into(),
            version: Some("0.0.1+a".into()),
            checked_at: None,
            managed: false,
            stale_bin_copy: false,
            relay_id: None,
            added_at: Utc::now(),
            link: None,
        }
    }

    #[cfg(unix)]
    #[test]
    #[expect(clippy::items_after_statements, reason = "Unix-only import next to its one use")]
    fn roundtrip_upsert_remove() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(Store::load(d.path()).unwrap().remotes.len(), 0);
        let mut s = Store::default();
        s.upsert(rec("a"));
        s.upsert(rec("b"));
        let mut a2 = rec("a");
        a2.version = Some("0.0.2".into());
        s.upsert(a2);
        s.save(d.path()).unwrap();
        let mut l = Store::load(d.path()).unwrap();
        assert_eq!(l.remotes.len(), 2);
        assert_eq!(l.get("a").unwrap().version.as_deref(), Some("0.0.2"));
        assert!(l.remove("a").is_some());
        assert!(l.remove("a").is_none());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path(d.path())).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(path(d.path()), "{nope").unwrap();
        assert!(Store::load(d.path()).is_err());
    }
}
