//! One daemon per state directory: `sesad` holds an exclusive lock on `<state>/sesad.lock` for
//! its lifetime. The socket it listens on is written next to it (a locked file cannot be read on
//! Windows), so that a client which looked elsewhere can say where the running daemon is.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// Lock file in the state directory.
pub const LOCK_FILE: &str = "sesad.lock";
/// Socket path of the lock holder.
pub const OWNER_FILE: &str = "sesad.lock.owner";
/// Exit status of `sesad` when another one holds the lock.
pub const EXIT_ALREADY_RUNNING: i32 = 3;

/// The held lock; released when dropped (and by the system when the process ends).
#[derive(Debug)]
pub struct StateLock {
    /// Keeps the lock.
    _file: File,
}

/// Takes the lock of `state_dir` (which must exist) without waiting and records `socket`.
/// `Ok(None)`: another process holds it, see [`owner_socket`].
///
/// # Errors
/// The lock or the owner file cannot be opened or written.
pub fn try_acquire(state_dir: &Path, socket: &Path) -> io::Result<Option<StateLock>> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(state_dir.join(LOCK_FILE))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    std::fs::write(state_dir.join(OWNER_FILE), socket.as_os_str().as_encoded_bytes())?;
    Ok(Some(StateLock { _file: file }))
}

/// The socket the holder of the lock recorded, if it can be read.
#[must_use]
pub fn owner_socket(state_dir: &Path) -> Option<PathBuf> {
    let s = std::fs::read_to_string(state_dir.join(OWNER_FILE)).ok()?;
    let s = s.trim_end_matches(['\r', '\n']);
    (!s.is_empty()).then(|| PathBuf::from(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_holder_per_directory() {
        let d = tempfile::tempdir().unwrap();
        let first = try_acquire(d.path(), Path::new("/a/sesad.sock")).unwrap().unwrap();
        assert!(try_acquire(d.path(), Path::new("/b/sesad.sock")).unwrap().is_none());
        assert_eq!(owner_socket(d.path()), Some(PathBuf::from("/a/sesad.sock")));
        drop(first);
        assert!(try_acquire(d.path(), Path::new("/b/sesad.sock")).unwrap().is_some());
        assert_eq!(owner_socket(d.path()), Some(PathBuf::from("/b/sesad.sock")));
    }
}
