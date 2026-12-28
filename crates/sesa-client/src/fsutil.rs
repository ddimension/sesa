//! Small file helpers.

/// Why the secret file `path` (token, key) must not be used: `None` if only the current user
/// can access it (Unix: no group/other bits; Windows: owner-only DACL).
#[cfg(windows)]
pub(crate) fn private_file_problem(path: &std::path::Path) -> Option<String> {
    match sesa_platform::fs::check_private(path) {
        Ok(()) => None,
        Err(e) => Some(e.to_string()),
    }
}

/// Atomically writes `data` to `path` with mode 0600 (tmp file in the same directory + rename).
/// Windows: with an owner-only DACL.
///
/// # Errors
///
/// Fails if the directory, temporary file or rename fails.
pub fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(windows)]
        sesa_platform::fs::create_private_dir_all(dir)?;
    }
    let name = path.file_name().map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = sesa_platform::fs::create_private_file(&tmp)?;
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
    if let Ok(c) = sesa_platform::fs::canonicalize(path) {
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
///
/// # Errors
///
/// Fails if the file cannot be written or its mode restored.
#[cfg(unix)]
pub fn write_keep_mode(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = resolve_link(path);
    let mode = std::fs::metadata(&path).ok().map(|m| m.permissions().mode() & 0o7777);
    write_private(&path, data)?;
    if let Some(m) = mode.filter(|m| *m != 0o600) {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m))?;
    }
    Ok(())
}

/// Windows has no mode bits to keep: the new file is private like [`write_private`].
///
/// # Errors
///
/// Fails if the file cannot be written.
#[cfg(windows)]
pub fn write_keep_mode(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    write_private(&resolve_link(path), data)
}

/// Longest link chain [`resolve_fully`] follows.
const MAX_LINK_HOPS: usize = 40;

/// Path components as owned tokens (`/` for the root), for [`resolve_fully`].
fn tokens(p: &std::path::Path) -> Vec<std::ffi::OsString> {
    p.components().map(|c| c.as_os_str().to_owned()).collect()
}

/// `realpath` that tolerates missing files: every directory and link on the way is resolved
/// physically (`..` applies to the resolved path), links at any position (also dangling ones)
/// are followed at most [`MAX_LINK_HOPS`] times, components that do not exist are kept as they
/// are. `path` must be absolute.
fn resolve_fully(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    // stack of the components still to do, next one last
    let mut todo: Vec<std::ffi::OsString> = tokens(path);
    todo.reverse();
    let mut out = std::path::PathBuf::new();
    let mut hops = 0;
    while let Some(c) = todo.pop() {
        if cfg!(unix) && c == "/" {
            out = std::path::PathBuf::from("/");
        } else if c == "." {
        } else if c == ".." {
            out.pop();
        } else {
            let cand = out.join(&c);
            if std::fs::symlink_metadata(&cand).is_ok_and(|m| m.file_type().is_symlink()) {
                hops += 1;
                if hops > MAX_LINK_HOPS {
                    return Err(std::io::Error::other(format!(
                        "{}: too many levels of symbolic links",
                        path.display()
                    )));
                }
                let mut t = tokens(&std::fs::read_link(&cand)?);
                t.reverse();
                todo.extend(t);
            } else {
                out = cand;
            }
        }
    }
    Ok(out)
}

/// Where a write to `path` goes when links (a symlink at `path`, or a symlinked directory in
/// its parents) may only be followed to a target inside one of `roots` (compared after
/// resolving the roots). The path is made absolute and resolved fully (parents physically, the
/// final link chain hop by hop, also a dangling one). A path without any link is its own target
/// (returned as given). A target outside the roots is refused with the resolved path in the
/// message.
///
/// # Errors
///
/// Fails if resolution fails or the target lies outside `roots`.
pub fn resolve_link_within(
    path: &std::path::Path,
    roots: &[&std::path::Path],
) -> std::io::Result<std::path::PathBuf> {
    let abs =
        if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    let target = resolve_fully(&abs)?;
    // already canonical: no link anywhere on the way
    if target == abs {
        return Ok(path.to_path_buf());
    }
    let inside = roots.iter().any(|r| {
        let r = if r.is_absolute() {
            r.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| r.to_path_buf(), |c| c.join(r))
        };
        resolve_fully(&r).is_ok_and(|rr| target.starts_with(rr))
    });
    if inside {
        Ok(target)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} resolves to {}, which is outside {}; not writing through it",
                path.display(),
                target.display(),
                roots.iter().map(|r| r.display().to_string()).collect::<Vec<_>>().join(" / ")
            ),
        ))
    }
}

/// [`write_shared`] that follows a symlink at `path` only when its target stays inside `roots`
/// (see [`resolve_link_within`]).
///
/// # Errors
///
/// Fails as [`resolve_link_within`] or [`write_shared`] does.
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
///
/// # Errors
///
/// Fails if the directory, temporary file or rename fails.
pub fn write_shared(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = resolve_link(path);
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    let mode = std::fs::metadata(&path).ok().map(|m| m.permissions().mode() & 0o7777);
    let name = path.file_name().map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o666);
        let mut f = options.open(&tmp)?;
        f.write_all(data)?;
        #[cfg(unix)]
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

// Unix only: symlinks and mode bits.
#[cfg(all(test, unix))]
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
        assert_eq!(std::fs::read_to_string(t.path().join("created")).unwrap(), "x");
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
        assert_eq!(std::fs::read_to_string(root.join("AGENTS.md")).unwrap(), "in");
        // outside (existing and dangling, also through `..`): refused, nothing created
        std::fs::write(outside.join("victim"), "keep").unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), root.join("a.md")).unwrap();
        std::os::unix::fs::symlink(outside.join("new/created"), root.join("b.md")).unwrap();
        std::os::unix::fs::symlink("sub/../../outside/c", root.join("c.md")).unwrap();
        for n in ["a.md", "b.md", "c.md"] {
            let e = write_shared_within(&root.join(n), b"x", &[&root]).unwrap_err();
            assert!(e.to_string().contains("outside"), "{e}");
        }
        assert_eq!(std::fs::read_to_string(outside.join("victim")).unwrap(), "keep");
        assert!(!outside.join("new").exists() && !outside.join("c").exists());
    }

    #[test]
    fn link_chains_dir_symlinks_and_relative_roots_are_resolved() {
        let t = tempfile::tempdir().unwrap();
        let t = sesa_platform::fs::canonicalize(t.path()).unwrap();
        let root = t.join("proj");
        let outside = t.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        // a chain: inside link -> inside link -> dangling target outside
        std::os::unix::fs::symlink(outside.join("new"), root.join("hop2")).unwrap();
        std::os::unix::fs::symlink(root.join("hop2"), root.join("hop1")).unwrap();
        let e = resolve_link_within(&root.join("hop1"), &[&root]).unwrap_err();
        assert!(e.to_string().contains("outside"), "{e}");
        // a directory symlink in the parent escapes, the file itself is no link
        std::os::unix::fs::symlink(&outside, root.join("dir")).unwrap();
        for f in ["dir/x.md", "dir/sub/x.md"] {
            let e = resolve_link_within(&root.join(f), &[&root]).unwrap_err();
            assert!(e.to_string().contains("outside"), "{f}: {e}");
        }
        // ... and through a relative dangling link into such a directory
        std::os::unix::fs::symlink("dir/y.md", root.join("rel.md")).unwrap();
        assert!(resolve_link_within(&root.join("rel.md"), &[&root]).is_err());
        // a chain that stays inside is followed to its final target
        std::os::unix::fs::symlink("real.md", root.join("sub/l1")).unwrap();
        std::os::unix::fs::symlink("sub/l1", root.join("l2")).unwrap();
        assert_eq!(
            resolve_link_within(&root.join("l2"), &[&root]).unwrap(),
            root.join("sub/real.md")
        );
        // a loop is an error, not a hang
        std::os::unix::fs::symlink("loop2", root.join("loop1")).unwrap();
        std::os::unix::fs::symlink("loop1", root.join("loop2")).unwrap();
        assert!(resolve_link_within(&root.join("loop1"), &[&root]).is_err());
        // a plain path without any link is returned as given
        assert_eq!(
            resolve_link_within(&root.join("plain.md"), &[&root]).unwrap(),
            root.join("plain.md")
        );
    }

    #[test]
    fn relative_dangling_link_with_root_dot_is_followed() {
        // the only test that changes the working directory of this test binary
        let t = tempfile::tempdir().unwrap();
        let t = sesa_platform::fs::canonicalize(t.path()).unwrap();
        std::os::unix::fs::symlink("AGENTS.md", t.join("CLAUDE.md")).unwrap();
        let old = std::env::current_dir().unwrap();
        std::env::set_current_dir(&t).unwrap();
        let r =
            resolve_link_within(std::path::Path::new("CLAUDE.md"), &[std::path::Path::new(".")]);
        std::env::set_current_dir(old).unwrap();
        assert_eq!(r.unwrap(), t.join("AGENTS.md"));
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
