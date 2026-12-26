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

/// Lexically normalises `p` (removes `.` and resolves `..`), without touching the file system.
fn lexical(p: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Where a write to `path` goes when a symlink at `path` may only be followed to a target inside
/// one of `roots` (compared after resolving the roots; a dangling target is normalised
/// lexically). A plain file or a missing path is its own target. A link that leaves the roots is
/// refused with the resolved path in the message.
pub fn resolve_link_within(
    path: &std::path::Path,
    roots: &[&std::path::Path],
) -> std::io::Result<std::path::PathBuf> {
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    if !is_link {
        return Ok(path.to_path_buf());
    }
    let target = lexical(&resolve_link(path));
    let inside = roots.iter().any(|r| {
        let r = std::fs::canonicalize(r).unwrap_or_else(|_| lexical(r));
        target.starts_with(&r)
    });
    if inside {
        Ok(target)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} is a symlink to {}, which is outside {}; not writing through it",
                path.display(),
                target.display(),
                roots
                    .iter()
                    .map(|r| r.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" / ")
            ),
        ))
    }
}

/// [`write_shared`] that follows a symlink at `path` only when its target stays inside `roots`
/// (see [`resolve_link_within`]).
pub fn write_shared_within(
    path: &std::path::Path,
    data: &[u8],
    roots: &[&std::path::Path],
) -> std::io::Result<()> {
    let target = resolve_link_within(path, roots)?;
    write_shared(&target, data)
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
    fn links_leaving_the_roots_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("proj");
        let outside = t.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        // inside: followed
        std::fs::write(root.join("AGENTS.md"), "old").unwrap();
        std::os::unix::fs::symlink(root.join("AGENTS.md"), root.join("CLAUDE.md")).unwrap();
        write_shared_within(&root.join("CLAUDE.md"), b"in", &[&root]).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("AGENTS.md")).unwrap(),
            "in"
        );
        // outside (existing and dangling, also through `..`): refused, nothing created
        std::fs::write(outside.join("victim"), "keep").unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), root.join("a.md")).unwrap();
        std::os::unix::fs::symlink(outside.join("new/created"), root.join("b.md")).unwrap();
        std::os::unix::fs::symlink("sub/../../outside/c", root.join("c.md")).unwrap();
        for n in ["a.md", "b.md", "c.md"] {
            let e = write_shared_within(&root.join(n), b"x", &[&root]).unwrap_err();
            assert!(e.to_string().contains("outside"), "{e}");
        }
        assert_eq!(
            std::fs::read_to_string(outside.join("victim")).unwrap(),
            "keep"
        );
        assert!(!outside.join("new").exists() && !outside.join("c").exists());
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
