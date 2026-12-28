//! Profiles: a saved item reference + mapping in `<config dir>/profiles/<name>.toml`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sesa_core::item_ref::ItemRefInput;
use sesa_core::mapping::Mapping;

use crate::error::{Error, Result};
use crate::fsutil::write_private;

/// Saved item and mapping for a recurring run (no values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Item reference.
    pub item: String,
    /// Field mapping.
    pub map: String,
    /// Default reason shown to the approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Profile {
    /// Validates item and mapping syntax.
    ///
    /// # Errors
    ///
    /// Fails if item or mapping does not parse.
    pub fn validate(&self) -> Result<()> {
        self.item.parse::<ItemRefInput>().map_err(|e| Error::Config(e.to_string()))?;
        // Bare selectors need a prefix; any placeholder validates the syntax.
        Mapping::parse_with_prefix(&self.map, Some("X"))
            .map_err(|e| Error::Config(e.to_string()))?;
        Ok(())
    }

    /// TOML form of the profile.
    ///
    /// # Errors
    ///
    /// Fails if serialization fails.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
    }
}

/// No path separators or leading dot, so the name is safe as a file name.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// `<config dir>/profiles`.
#[must_use]
pub fn dir(config_dir: &Path) -> PathBuf {
    config_dir.join("profiles")
}

/// File of a profile.
///
/// # Errors
///
/// Fails if the name is invalid.
pub fn path(config_dir: &Path, name: &str) -> Result<PathBuf> {
    if !valid_name(name) {
        return Err(Error::Config(format!(
            "invalid profile name `{name}` (use letters, digits, `_`, `-`, `.`)"
        )));
    }
    Ok(dir(config_dir).join(format!("{name}.toml")))
}

/// Reads and validates a profile.
///
/// # Errors
///
/// Fails if it is missing or invalid.
pub fn load(config_dir: &Path, name: &str) -> Result<Profile> {
    let path = path(config_dir, name)?;
    let s = std::fs::read_to_string(&path).map_err(|e| {
        Error::Config(format!("cannot read profile `{name}` ({}): {e}", path.display()))
    })?;
    let p: Profile =
        toml::from_str(&s).map_err(|e| Error::Config(format!("invalid profile `{name}`: {e}")))?;
    p.validate()?;
    Ok(p)
}

/// Validates and writes the profile (mode 0600).
///
/// # Errors
///
/// Fails if the profile is invalid or cannot be written.
pub fn save(config_dir: &Path, name: &str, p: &Profile) -> Result<PathBuf> {
    p.validate()?;
    let path = path(config_dir, name)?;
    write_private(&path, p.to_toml()?.as_bytes())?;
    Ok(path)
}

/// Deletes a profile.
///
/// # Errors
///
/// Fails if the name is invalid or the file cannot be removed.
pub fn remove(config_dir: &Path, name: &str) -> Result<()> {
    let path = path(config_dir, name)?;
    std::fs::remove_file(&path)
        .map_err(|e| Error::Config(format!("cannot remove profile `{name}`: {e}")))
}

/// Sorted names of the saved profiles.
#[must_use]
pub fn list(config_dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir(config_dir))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_suffix(".toml").map(str::to_owned)
        })
        .filter(|n| valid_name(n))
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_list_remove() {
        let d = tempfile::tempdir().unwrap();
        let p = Profile {
            item: "vw://home/alice/personal/db".into(),
            map: "DB_USER=username,DB_PASS=password".into(),
            reason: Some("deploy".into()),
        };
        let path = save(d.path(), "db", &p).unwrap();
        sesa_platform::fs::check_private(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(load(d.path(), "db").unwrap(), p);
        assert_eq!(list(d.path()), ["db"]);
        remove(d.path(), "db").unwrap();
        assert_eq!(list(d.path()), [] as [std::string::String; 0]);
        assert!(save(d.path(), "../x", &p).is_err());
        let bad = Profile { map: "A=nonsense".into(), ..p };
        assert!(save(d.path(), "bad", &bad).is_err());
    }
}
