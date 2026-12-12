//! Profiles: a saved item reference + mapping in `<config dir>/profiles/<name>.toml`.

use std::path::{Path, PathBuf};

use crate::ctx::{CliError, Res, write_private};

pub use sesa_client::profile::{Profile, dir, list};

fn path(config_dir: &Path, name: &str) -> Res<PathBuf> {
    Ok(sesa_client::profile::path(config_dir, name)?)
}

pub fn save(config_dir: &Path, name: &str, p: &Profile) -> Res<PathBuf> {
    p.validate()?;
    let path = path(config_dir, name)?;
    write_private(&path, p.to_toml()?.as_bytes())?;
    Ok(path)
}

pub fn load(config_dir: &Path, name: &str) -> Res<Profile> {
    Ok(sesa_client::profile::load(config_dir, name)?)
}

pub fn remove(config_dir: &Path, name: &str) -> Res<()> {
    let path = path(config_dir, name)?;
    std::fs::remove_file(&path)
        .map_err(|e| CliError::err(format!("cannot remove profile `{name}`: {e}")))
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
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load(d.path(), "db").unwrap(), p);
        assert_eq!(list(d.path()), ["db"]);
        remove(d.path(), "db").unwrap();
        assert!(list(d.path()).is_empty());
        assert!(save(d.path(), "../x", &p).is_err());
        let bad = Profile {
            map: "A=nonsense".into(),
            ..p
        };
        assert!(save(d.path(), "bad", &bad).is_err());
    }
}
