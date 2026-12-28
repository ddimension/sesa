//! Desktop identity (ADR 0018): a stable random id of this laptop daemon, persisted in the
//! state directory. A relay uses it to keep one key per desktop; it is not a secret.

use std::io::Write;
use std::path::{Path, PathBuf};

use rand::Rng;
use sesa_ipc::forward::valid_desktop_id;

use crate::error::Result;

/// File name below the state directory.
pub const FILE_NAME: &str = "desktop-id";

/// Path of the desktop id file in the state directory.
#[must_use]
pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(FILE_NAME)
}

/// Reads the desktop id, creating it (`desk-<16 hex digits>`) on first start. A malformed file
/// is replaced.
///
/// # Errors
///
/// If the file cannot be written.
pub fn load_or_create(state_dir: &Path) -> Result<String> {
    let p = path(state_dir);
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim().to_owned();
        if valid_desktop_id(&s) {
            return Ok(s);
        }
    }
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    #[expect(clippy::format_collect, reason = "a few bytes once per installation")]
    let id = format!("desk-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    let mut f = crate::os::private_options().write(true).create(true).truncate(true).open(&p)?;
    writeln!(f, "{id}")?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_created_once_and_stable() {
        let d = tempfile::tempdir().unwrap();
        let a = load_or_create(d.path()).unwrap();
        assert!(a.starts_with("desk-") && valid_desktop_id(&a), "{a}");
        assert_eq!(load_or_create(d.path()).unwrap(), a);
        // a malformed file is replaced
        std::fs::write(path(d.path()), "../evil\n").unwrap();
        let b = load_or_create(d.path()).unwrap();
        assert!(valid_desktop_id(&b));
        assert_ne!(a, b);
    }
}
