//! Approver secret: `state_dir/approver.key`, 32 random bytes (base64url), mode 0600, created
//! on first start. Local approver clients (CLI, GUI) read the same file.

use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;

use crate::error::{Error, Result};

/// File name below the state directory.
pub const FILE_NAME: &str = "approver.key";

/// Path of the secret file.
#[must_use]
pub fn key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(FILE_NAME)
}

/// Reads the approver secret, creating the file when missing.
///
/// # Errors
/// The secret cannot be read or created.
pub fn load_or_create(state_dir: &Path) -> Result<String> {
    let path = key_path(state_dir);
    match sesa_platform::fs::create_private_file(&path) {
        Ok(mut f) => {
            let mut bytes = [0u8; 32];
            rand::rng().fill_bytes(&mut bytes);
            let secret = URL_SAFE_NO_PAD.encode(bytes);
            f.write_all(secret.as_bytes())?;
            Ok(secret)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read(state_dir),
        Err(e) => Err(e.into()),
    }
}

/// Reads an existing approver secret (client side). Refuses files readable by others.
///
/// # Errors
///
/// If the file is missing, readable by others, unreadable or malformed.
pub fn read(state_dir: &Path) -> Result<String> {
    let path = key_path(state_dir);
    check_private(&path)?;
    let s = std::fs::read_to_string(&path)?.trim().to_owned();
    if s.len() < 32 {
        return Err(Error::Other(format!("{} is malformed", path.display())));
    }
    Ok(s)
}

/// Refuses a secret file with any group or other permission bit.
#[cfg(unix)]
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(Error::Other(format!(
            "{} must not be accessible by group/others (mode {:o})",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

/// Refuses a secret file that fails the platform's private-file check.
#[cfg(windows)]
fn check_private(path: &Path) -> Result<()> {
    sesa_platform::fs::check_private(path)
        .map_err(|e| Error::Other(format!("{}: {e}", path.display())))
}
