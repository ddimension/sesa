//! Profiles: a saved item reference + mapping in `<config dir>/profiles/<name>.toml`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sesa_core::item_ref::ItemRefInput;
use sesa_core::mapping::Mapping;

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub item: String,
    pub map: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Profile {
    /// Validates item and mapping syntax.
    pub fn validate(&self) -> Result<()> {
        self.item
            .parse::<ItemRefInput>()
            .map_err(|e| Error::Config(e.to_string()))?;
        // Bare selectors need a prefix; any placeholder validates the syntax.
        Mapping::parse_with_prefix(&self.map, Some("X"))
            .map_err(|e| Error::Config(e.to_string()))?;
        Ok(())
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
    }
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn dir(config_dir: &Path) -> PathBuf {
    config_dir.join("profiles")
}

pub fn path(config_dir: &Path, name: &str) -> Result<PathBuf> {
    if !valid_name(name) {
        return Err(Error::Config(format!(
            "invalid profile name `{name}` (use letters, digits, `_`, `-`, `.`)"
        )));
    }
    Ok(dir(config_dir).join(format!("{name}.toml")))
}

pub fn load(config_dir: &Path, name: &str) -> Result<Profile> {
    let path = path(config_dir, name)?;
    let s = std::fs::read_to_string(&path).map_err(|e| {
        Error::Config(format!(
            "cannot read profile `{name}` ({}): {e}",
            path.display()
        ))
    })?;
    let p: Profile =
        toml::from_str(&s).map_err(|e| Error::Config(format!("invalid profile `{name}`: {e}")))?;
    p.validate()?;
    Ok(p)
}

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
