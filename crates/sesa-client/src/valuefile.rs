//! Reads a secret value from a file (`create_secret { value_file }`, `sesa secret new
//! --value-file`). The content goes straight to the daemon; only the path is ever reported.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use sesa_core::secret::MAX_SECRET_VALUE_BYTES;

use crate::SecretValue;

/// What to cut off the end of the file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Trim {
    /// Strip one trailing `\n` or `\r\n` (default).
    #[default]
    Newline,
    /// Keep the content as it is.
    None,
}

impl Trim {
    /// `None` for an unknown word.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "newline" => Some(Self::Newline),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// A value read from a file.
pub struct FileValue {
    /// The secret content.
    pub value: SecretValue,
    /// Path as shown to humans and recorded in the inbox: relative to the project root for
    /// project files, else as given.
    pub display_path: String,
    /// The file to delete for `remove_source` (the path itself, not a symlink target).
    pub source: PathBuf,
}

impl std::fmt::Debug for FileValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileValue")
            .field("display_path", &self.display_path)
            .finish_non_exhaustive()
    }
}

/// Reads a UTF-8 text value of at most `MAX_SECRET_VALUE_BYTES`.
fn read_limited(path: &Path, trim: Trim) -> Result<SecretValue, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("cannot open the file: {}", kind(&e)))?;
    let meta = f.metadata().map_err(|e| format!("cannot read the file: {}", kind(&e)))?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let mut buf = Vec::new();
    f.take(MAX_SECRET_VALUE_BYTES as u64 + 3)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read the file: {}", kind(&e)))?;
    let mut text = String::from_utf8(buf).map_err(|_| "the file is not valid UTF-8 text")?;
    if trim == Trim::Newline {
        if text.ends_with("\r\n") {
            text.truncate(text.len() - 2);
        } else if text.ends_with('\n') {
            text.truncate(text.len() - 1);
        }
    }
    if text.len() > MAX_SECRET_VALUE_BYTES {
        return Err(format!("the file is too large (limit {MAX_SECRET_VALUE_BYTES} bytes)"));
    }
    if text.is_empty() {
        return Err("the file is empty".into());
    }
    Ok(SecretValue::new(text))
}

/// Error kind only, so messages carry no file content.
fn kind(e: &std::io::Error) -> String {
    e.kind().to_string()
}

/// Confines `rel` to the project root: no `..`, no absolute path, and the canonical file
/// (symlinks resolved) and its directory must stay inside the canonical project root.
/// Returns `(lexical path, canonical path, canonical root)`.
fn confine(root: &Path, rel: &str) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let rel_path = Path::new(rel);
    if rel.trim().is_empty() {
        return Err("`value_file` is empty".into());
    }
    if rel_path.is_absolute()
        || rel_path.components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err("`value_file` must be a path relative to the project root without `..`".into());
    }
    let canon_root = sesa_platform::fs::canonicalize(root)
        .map_err(|e| format!("project root is not accessible: {}", kind(&e)))?;
    let lexical = canon_root.join(rel_path);
    let canon = sesa_platform::fs::canonicalize(&lexical)
        .map_err(|e| format!("cannot open the file: {}", kind(&e)))?;
    if !canon.starts_with(&canon_root) {
        return Err("`value_file` resolves to a path outside the project root".into());
    }
    // The directory that holds the file (for `remove_source`) must be inside as well.
    let parent = lexical
        .parent()
        .and_then(|p| sesa_platform::fs::canonicalize(p).ok())
        .ok_or("cannot resolve the directory of the file")?;
    if !parent.starts_with(&canon_root) {
        return Err("`value_file` resolves to a path outside the project root".into());
    }
    Ok((lexical, canon, canon_root))
}

/// Reads `rel` (relative to `root`) for the MCP tool: no `..`, no absolute path, and the
/// canonical file (symlinks resolved) must stay inside the canonical project root.
///
/// # Errors
///
/// Returns a message if the path escapes the root or the file is unusable.
pub fn read_project_file(root: &Path, rel: &str, trim: Trim) -> Result<FileValue, String> {
    let (lexical, canon, canon_root) = confine(root, rel)?;
    let value = read_limited(&canon, trim)?;
    let display_path =
        lexical.strip_prefix(&canon_root).map_or_else(|_| rel.to_owned(), relative_display);
    Ok(FileValue { value, display_path, source: lexical })
}

/// A path inside the project as it is shown (forward slashes on every platform).
fn relative_display(p: &std::path::Path) -> String {
    let s = p.display().to_string();
    if cfg!(windows) { s.replace('\\', "/") } else { s }
}

/// A binary file read for an attachment.
pub struct FileBytes {
    /// File content; zeroized.
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    /// Path as shown to humans.
    pub display_path: String,
    /// File to delete for `remove_source`.
    pub source: PathBuf,
}

impl std::fmt::Debug for FileBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileBytes")
            .field("display_path", &self.display_path)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl FileBytes {
    /// The content in wire form (standard base64) for `create_secret { binary: true }`.
    #[must_use]
    pub fn to_wire_value(&self) -> SecretValue {
        use base64::Engine as _;
        SecretValue::new(base64::engine::general_purpose::STANDARD.encode(self.bytes.as_slice()))
    }
}

/// Reads at most `max` bytes.
fn read_bytes_limited(path: &Path, max: u64) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("cannot open the file: {}", kind(&e)))?;
    let meta = f.metadata().map_err(|e| format!("cannot read the file: {}", kind(&e)))?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > max {
        return Err(format!("the file is too large (limit {max} bytes)"));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    f.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read the file: {}", kind(&e)))?;
    let buf = zeroize::Zeroizing::new(buf);
    if buf.len() as u64 > max {
        return Err(format!("the file is too large (limit {max} bytes)"));
    }
    if buf.is_empty() {
        return Err("the file is empty".into());
    }
    Ok(buf)
}

/// Reads the binary file `rel` inside the project root (same confinement as
/// [`read_project_file`]) for an attachment of at most `max` bytes.
///
/// # Errors
///
/// Returns a message if the path escapes the root or the file is unusable.
pub fn read_project_bytes(root: &Path, rel: &str, max: u64) -> Result<FileBytes, String> {
    let (lexical, canon, canon_root) = confine(root, rel)?;
    let bytes = read_bytes_limited(&canon, max)?;
    let display_path =
        lexical.strip_prefix(&canon_root).map_or_else(|_| rel.to_owned(), relative_display);
    Ok(FileBytes { bytes, display_path, source: lexical })
}

/// Reads any file the user can read as an attachment (CLI).
///
/// # Errors
///
/// Returns a message if the file is unreadable, empty or too large.
pub fn read_any_bytes(path: &Path, max: u64) -> Result<FileBytes, String> {
    let bytes = read_bytes_limited(path, max)?;
    Ok(FileBytes { bytes, display_path: path.display().to_string(), source: path.to_owned() })
}

/// Reads any file the user can read (CLI).
///
/// # Errors
///
/// Returns a message if the file is not a usable text value.
pub fn read_any_file(path: &Path, trim: Trim) -> Result<FileValue, String> {
    let value = read_limited(path, trim)?;
    Ok(FileValue { value, display_path: path.display().to_string(), source: path.to_owned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sesa-vf-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reads_and_trims() {
        let d = tmp("trim");
        std::fs::create_dir_all(d.join("secrets")).unwrap();
        std::fs::write(d.join("secrets/a"), "tok-123456\n").unwrap();
        std::fs::write(d.join("secrets/b"), "tok-123456\r\n").unwrap();
        let a = read_project_file(&d, "secrets/a", Trim::Newline).unwrap();
        assert_eq!(a.value.expose(), "tok-123456");
        assert_eq!(a.display_path, "secrets/a");
        let b = read_project_file(&d, "./secrets/b", Trim::Newline).unwrap();
        assert_eq!(b.value.expose(), "tok-123456");
        let n = read_project_file(&d, "secrets/a", Trim::None).unwrap();
        assert_eq!(n.value.expose(), "tok-123456\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    // Unix only: creating symlinks needs a privilege on Windows.
    #[cfg(unix)]
    #[test]
    fn confinement() {
        let d = tmp("conf");
        let outside = tmp("conf-out");
        std::fs::write(outside.join("x"), "outside-secret").unwrap();
        std::fs::create_dir_all(d.join("p")).unwrap();
        std::os::unix::fs::symlink(outside.join("x"), d.join("p/link")).unwrap();
        std::os::unix::fs::symlink(&outside, d.join("p/dirlink")).unwrap();
        let root = d.join("p");
        for bad in ["../x", "/etc/passwd", "link", "dirlink/x", "", "a/../../x"] {
            assert!(read_project_file(&root, bad, Trim::Newline).is_err(), "{bad}");
        }
        // every reader, every way out of the project; no message repeats what a file holds
        std::fs::write(root.join("inside"), "inside-secret").unwrap();
        let abs = outside.join("x");
        for bad in [
            "..",
            "../x",
            "./..",
            "a/../../x",
            "inside/../../x",
            "./../conf-out/x",
            "/etc/passwd",
            "//etc/passwd",
            "/proc/self/environ",
            abs.to_str().unwrap(),
            "link",
            "./link",
            "dirlink",
            "dirlink/x",
            "dirlink/../x",
            "",
            " ",
            ".",
            "missing",
            "inside/x",
        ] {
            let errors = [
                read_project_file(&root, bad, Trim::Newline).map(|_| ()),
                read_project_file(&root, bad, Trim::None).map(|_| ()),
                read_project_bytes(&root, bad, 1 << 20).map(|_| ()),
            ];
            for e in errors {
                let e = e.expect_err(bad);
                assert!(
                    !e.contains("outside-secret") && !e.contains("inside-secret"),
                    "{bad}: {e}"
                );
            }
        }
        assert!(read_project_bytes(&root, "inside", 4).is_err(), "size limit");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        assert!(read_project_file(&root, "sub", Trim::Newline).is_err());
        std::fs::write(root.join("empty"), "\n").unwrap();
        assert!(read_project_file(&root, "empty", Trim::Newline).is_err());
        std::fs::write(root.join("big"), vec![b'x'; MAX_SECRET_VALUE_BYTES + 10]).unwrap();
        assert!(read_project_file(&root, "big", Trim::Newline).is_err());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
