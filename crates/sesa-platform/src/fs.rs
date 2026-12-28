//! Files and directories that only the current user can access.
//!
//! Unix: mode `0600` / `0700` and ownership by the effective uid. Windows: a protected (not
//! inheriting) DACL that grants full access to the current user's SID and to SYSTEM, the owner
//! being the current user. Windows has no other equivalent of the mode bits: an administrator
//! can take ownership, as root can on Unix.

use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};

/// Why [`check_private`] refused a path. Contains no file content.
#[derive(Debug)]
pub enum PrivacyError {
    /// The path could not be inspected.
    Io(io::Error),
    /// A symlink (or, on Windows, any reparse point such as a junction).
    Link,
    /// Owned by another account.
    Owner(String),
    /// Accessible by others (mode bits or a DACL entry).
    Access(String),
}

impl std::fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Link => f.write_str("is a symlink or reparse point"),
            Self::Owner(o) => write!(f, "belongs to another user ({o})"),
            Self::Access(a) => write!(f, "is accessible by others ({a})"),
        }
    }
}

impl std::error::Error for PrivacyError {}

impl From<io::Error> for PrivacyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// `std::fs::canonicalize` without the verbatim prefix that Windows adds to drive paths
/// (`\\?\C:\x` -> `C:\x`): canonical paths are compared with the working directories of other
/// processes, matched by policies and shown to people, none of which use that form.
///
/// # Errors
/// If `path` cannot be resolved.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let p = std::fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = p.components().next()
            && matches!(prefix.kind(), Prefix::VerbatimDisk(_))
            && let Some(rest) = p.to_str().and_then(|s| s.strip_prefix(r"\\?\"))
        {
            return Ok(PathBuf::from(rest));
        }
    }
    Ok(p)
}

/// True if `path` is `prefix` or lies below it, compared component by component. Windows file
/// names are matched without regard to case (and `/` equals `\\`); elsewhere this is
/// [`Path::starts_with`].
#[must_use]
pub fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut p = path.components();
        prefix.components().all(|want| p.next().is_some_and(|have| same_component(have, want)))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

/// True if both name the same path (Windows: without regard to case).
#[must_use]
pub fn path_eq(a: &Path, b: &Path) -> bool {
    path_starts_with(a, b) && path_starts_with(b, a)
}

/// Compares two path components without regard to case.
#[cfg(windows)]
fn same_component(a: std::path::Component<'_>, b: std::path::Component<'_>) -> bool {
    a.as_os_str().to_string_lossy().to_lowercase() == b.as_os_str().to_string_lossy().to_lowercase()
}

/// True for a symlink; on Windows also for any other reparse point (junctions, mount points).
/// `meta` must come from `symlink_metadata`.
#[must_use]
pub fn is_link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// Creates `dir` and its missing parents as private directories. Existing directories are left
/// as they are.
///
/// # Errors
/// If a directory cannot be created.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(windows)]
    {
        if dir.is_dir() {
            return Ok(());
        }
        if let Some(p) = dir.parent()
            && !p.as_os_str().is_empty()
        {
            create_private_dir_all(p)?;
        }
        match create_private_dir(dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
            r => r,
        }
    }
}

/// Creates one private directory; fails if it exists.
///
/// # Errors
/// If the path exists or the directory cannot be created.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(windows)]
    {
        crate::windows::create_directory(dir)
    }
}

/// Creates a new private file for writing; fails if the path exists (symlinks are not followed).
///
/// # Errors
/// If the path exists or the file cannot be created.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        crate::windows::create_file(path, false)
    }
}

/// Like [`create_private_file`] for short-lived content: on Windows the file is marked
/// `TEMPORARY` (the cache manager avoids writing it to disk when it can) and not content-indexed.
///
/// # Errors
/// If the path exists or the file cannot be created.
pub fn create_private_temp_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        create_private_file(path)
    }
    #[cfg(windows)]
    {
        crate::windows::create_file(path, true)
    }
}

/// Restricts an existing file or directory to the current user.
///
/// # Errors
/// If the path cannot be inspected or its permissions cannot be changed.
pub fn set_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if std::fs::metadata(path)?.is_dir() { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(windows)]
    {
        crate::windows::set_private(path)
    }
}

/// Verifies that `path` is not a link, belongs to the current user and grants nobody else access
/// (Windows: besides SYSTEM and Administrators).
///
/// # Errors
/// If the path cannot be inspected, is a link, or is owned by or accessible to others.
pub fn check_private(path: &Path) -> Result<(), PrivacyError> {
    let m = std::fs::symlink_metadata(path)?;
    if is_link(&m) {
        return Err(PrivacyError::Link);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if m.uid() != crate::user::current_uid() {
            return Err(PrivacyError::Owner(format!("uid {}", m.uid())));
        }
        if m.permissions().mode() & 0o077 != 0 {
            return Err(PrivacyError::Access(format!("mode {:o}", m.permissions().mode() & 0o777)));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::windows::check_private(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn path_prefixes() {
        let p = Path::new;
        assert!(path_starts_with(p("/a/b/c"), p("/a/b")));
        assert!(path_eq(p("/a/b"), p("/a/b")));
        assert!(!path_starts_with(p("/a/bc"), p("/a/b")));
        assert_eq!(path_starts_with(p("/A/b"), p("/a")), cfg!(windows));
        #[cfg(windows)]
        {
            assert!(path_starts_with(p(r"C:\Users\Me\x"), p(r"c:/users/me")));
            assert!(path_eq(p(r"C:\A"), p(r"c:\a\")));
            assert!(!path_starts_with(p(r"C:\Users\Meg"), p(r"C:\Users\Me")));
        }
    }

    #[test]
    fn private_dirs_and_files() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("a/b");
        create_private_dir_all(&d).unwrap();
        create_private_dir_all(&d).unwrap();
        assert!(create_private_dir(&d).is_err());
        check_private(&d).unwrap();
        check_private(d.parent().unwrap()).unwrap();
        let f = d.join("f");
        create_private_file(&f).unwrap().write_all(b"x").unwrap();
        assert!(create_private_file(&f).is_err());
        check_private(&f).unwrap();
        set_private(&f).unwrap();
        check_private(&f).unwrap();
        create_private_temp_file(&d.join("g")).unwrap();
        check_private(&d.join("g")).unwrap();
        assert!(matches!(check_private(&d.join("missing")), Err(PrivacyError::Io(_))));
    }

    #[cfg(unix)]
    #[test]
    fn check_refuses_open_modes_and_links() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("d");
        create_private_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(check_private(&d), Err(PrivacyError::Access(_))));
        set_private(&d).unwrap();
        check_private(&d).unwrap();
        let l = t.path().join("l");
        std::os::unix::fs::symlink(&d, &l).unwrap();
        assert!(matches!(check_private(&l), Err(PrivacyError::Link)));
    }

    #[cfg(windows)]
    #[test]
    fn canonical_paths_have_no_verbatim_prefix() {
        let t = tempfile::tempdir().unwrap();
        let c = canonicalize(t.path()).unwrap();
        assert!(!c.to_str().unwrap().starts_with(r"\\?\"), "{c:?}");
        assert!(c.is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn check_refuses_a_dacl_for_everyone() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        create_private_file(&f).unwrap();
        crate::windows::grant_everyone_for_test(&f).unwrap();
        let r = check_private(&f);
        assert!(matches!(r, Err(PrivacyError::Access(_))), "{r:?}");
        set_private(&f).unwrap();
        check_private(&f).unwrap();
    }
}
