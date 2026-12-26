//! Small file helpers.

/// Atomically writes `data` to `path` with mode 0600 (tmp file in the same directory + rename).
pub fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let name = path
        .file_name()
        .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// The path a write should go to: a symlink is followed (also a dangling one), so the link
/// itself stays in place instead of being replaced by a regular file.
fn resolve_link(path: &std::path::Path) -> std::path::PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
        && let Ok(t) = std::fs::read_link(path)
    {
        return path.parent().map_or_else(|| t.clone(), |p| p.join(&t));
    }
    path.to_path_buf()
}

/// Like [`write_private`], but an existing file keeps its permission bits (a new file gets
/// 0600). For files the user may have loosened on purpose, e.g. `config.toml`. A symlink at
/// `path` is written through (the link is kept).
pub fn write_keep_mode(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = resolve_link(path);
    let mode = std::fs::metadata(&path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777);
    write_private(&path, data)?;
    if let Some(m) = mode.filter(|m| *m != 0o600) {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m))?;
    }
    Ok(())
}

/// Like [`write_keep_mode`] for non-secret files (`CLAUDE.md`, `settings.json`): a new file
/// gets 0666 minus the umask (usually 0644) instead of 0600. A symlink at `path` is written
/// through.
pub fn write_shared(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = resolve_link(path);
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mode = std::fs::metadata(&path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777);
    let name = path
        .file_name()
        .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&tmp)?;
        f.write_all(data)?;
        if let Some(m) = mode {
            f.set_permissions(std::fs::Permissions::from_mode(m))?;
        }
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn symlinked_target_is_written_through() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("AGENTS.md");
        let link = t.path().join("CLAUDE.md");
        std::fs::write(&real, "old").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for f in [write_keep_mode, write_shared] {
            f(&link, b"new").unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
            assert_eq!(std::fs::read_to_string(&real).unwrap(), "new");
            std::fs::write(&real, "old").unwrap();
        }
        // dangling link: the target gets created, the link stays
        let dang = t.path().join("dangling");
        std::os::unix::fs::symlink(t.path().join("created"), &dang).unwrap();
        write_shared(&dang, b"x").unwrap();
        assert!(std::fs::symlink_metadata(&dang).unwrap().is_symlink());
        assert_eq!(
            std::fs::read_to_string(t.path().join("created")).unwrap(),
            "x"
        );
    }

    #[test]
    fn shared_files_are_not_private() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("sub/CLAUDE.md");
        write_shared(&f, b"a").unwrap();
        let m = std::fs::metadata(&f).unwrap().mode() & 0o777;
        assert_ne!(m & 0o044, 0, "readable by group/others (mode {m:o})");
        // an existing mode is kept
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_shared(&f, b"b").unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "b");
    }
}
