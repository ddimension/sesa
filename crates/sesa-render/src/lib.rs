//! Renders secret values into templates for `sesa run --render TEMPLATE[:TARGET]`.
//!
//! Template syntax: `{{ NAME }}` or `{{ NAME | json|yaml|shell|url }}`; `{{{{` and `}}}}` are
//! escapes for a literal `{{` and `}}`. `NAME` must be one of the environment targets of the
//! request. Rendered files live in a private directory below `$XDG_RUNTIME_DIR/sesa/render/`
//! (dir 0700, file 0600) and are removed on cleanup/drop. Values never appear in errors.
//! macOS has no `$XDG_RUNTIME_DIR` and no tmpfs: the directory is below
//! `~/.local/state/sesa/run`, on disk.
//!
//! # Windows
//!
//! The directory is below `%LOCALAPPDATA%\sesa\tmp`, with an owner-only DACL (current user and
//! SYSTEM) instead of the modes. The guarantees are weaker than on Linux:
//!
//! * There is no tmpfs: the files are on disk. They are marked temporary (kept in the cache when
//!   possible) and not content-indexed, but the content can reach the disk, and deleting does not
//!   overwrite it.
//! * `FILE_FLAG_DELETE_ON_CLOSE` is not used, because the command could not open such a file
//!   without asking for delete sharing. Files are deleted when the command has ended (with a few
//!   retries while a process still holds one open); what a killed `sesa` leaves behind is removed
//!   by [`sweep_stale`].
//! * A `TARGET` is a symbolic link, which Windows allows only with Developer Mode (or elevated);
//!   without it rendering with a target fails.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sesa_platform::fs as private;

/// Largest accepted template in bytes.
pub const MAX_TEMPLATE_BYTES: u64 = 1024 * 1024;

/// `statfs` magic of tmpfs.
const TMPFS_MAGIC: i64 = 0x0102_1994;
/// `statfs` magic of ramfs.
const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// Why rendering or file delivery failed.
#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    /// Message never contains secret values.
    #[error("{0}")]
    Msg(String),
}

/// Result with [`RenderError`].
pub type Result<T> = std::result::Result<T, RenderError>;

/// Shorthand for an `Err` with a message.
fn e<T>(m: impl Into<String>) -> Result<T> {
    Err(RenderError::Msg(m.into()))
}

/// One `--render TEMPLATE[:TARGET]` argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderSpec {
    /// Template file, relative to the command's working directory unless absolute.
    pub template: PathBuf,
    /// Path at which a symlink to the rendered file is created.
    pub target: Option<PathBuf>,
}

impl RenderSpec {
    /// Parses `TEMPLATE[:TARGET]`; split at the FIRST `:`. A trailing `:` with an empty target
    /// is treated as no target. Template paths containing `:` are not supported.
    ///
    /// # Errors
    /// If the template path is empty.
    pub fn parse(s: &str) -> Result<Self> {
        let (t, tg) = match split_spec(s) {
            Some((t, tg)) => (t, Some(tg).filter(|x| !x.is_empty())),
            None => (s, None),
        };
        if t.is_empty() {
            return e("--render needs a template path");
        }
        Ok(Self { template: PathBuf::from(t), target: tg.map(PathBuf::from) })
    }

    /// Name used by `{{file:NAME}}`: TARGET basename, else template basename.
    #[must_use]
    pub fn name(&self) -> String {
        base(self.target.as_deref().unwrap_or(&self.template))
    }
}

/// Splits `TEMPLATE:TARGET` at the first `:`; on Windows the colon of a leading drive letter of
/// the template (`C:\...`) does not split.
fn split_spec(s: &str) -> Option<(&str, &str)> {
    let skip = match s.as_bytes() {
        [d, b':', ..] if cfg!(windows) && d.is_ascii_alphabetic() => 2,
        _ => 0,
    };
    let i = skip + s[skip..].find(':')?;
    Some((&s[..i], &s[i + 1..]))
}

/// File name of `p`, empty if it has none.
fn base(p: &Path) -> String {
    p.file_name().map_or_default(|n| n.to_string_lossy().into_owned())
}

/// Template basenames (for the approval display and the audit log; no content).
#[must_use]
pub fn template_names(specs: &[RenderSpec]) -> Vec<String> {
    specs.iter().map(|s| base(&s.template)).collect()
}

/// Escaping applied to a placeholder's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    /// Value as is.
    Raw,
    /// Double-quoted JSON string.
    Json,
    /// Double-quoted YAML string, escaped like JSON.
    Yaml,
    /// Single-quoted POSIX shell word.
    Shell,
    /// Percent-encoding of all but unreserved characters.
    Url,
}

/// Template token.
#[derive(Debug)]
enum Tok {
    /// Text copied verbatim.
    Lit(String),
    /// `{{ NAME }}` value placeholder.
    Var {
        /// Environment target name.
        name: String,
        /// Escaping to apply.
        filter: Filter,
    },
    /// `{{file:NAME}}`: path of a delivered file (`sesa run --file NAME=...`).
    File(String),
}

/// Tokenizes a template; errors carry `label:line` and at most a short excerpt, never values.
fn parse(src: &str, label: &str) -> Result<Vec<Tok>> {
    let mut toks = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    let line_at = |pos: usize| src[..pos].matches('\n').count() + 1;
    while i < src.len() {
        let rest = &src[i..];
        if rest.starts_with("{{{{") {
            lit.push_str("{{");
            i += 4;
        } else if rest.starts_with("}}}}") {
            lit.push_str("}}");
            i += 4;
        } else if let Some(body) = rest.strip_prefix("{{") {
            let line = line_at(i);
            let Some(end) = body.find("}}") else {
                return e(format!("{label}:{line}: unterminated `{{{{`"));
            };
            let inner = &body[..end];
            if inner.contains('\n') {
                return e(format!("{label}:{line}: unterminated `{{{{`"));
            }
            let (name, filter) = match inner.split_once('|') {
                Some((n, f)) => {
                    let f = match f.trim() {
                        "json" => Filter::Json,
                        "yaml" => Filter::Yaml,
                        "shell" => Filter::Shell,
                        "url" => Filter::Url,
                        other => {
                            let shown: String = other.chars().take(20).collect();
                            return e(format!("{label}:{line}: unknown filter `{shown}`"));
                        }
                    };
                    (n.trim(), f)
                }
                None => (inner.trim(), Filter::Raw),
            };
            if let Some(fname) = name.strip_prefix("file:") {
                let fname = fname.trim();
                if !valid_name(fname) || filter != Filter::Raw {
                    let shown: String = name.chars().take(40).collect();
                    return e(format!("{label}:{line}: invalid placeholder `{shown}`"));
                }
                if !lit.is_empty() {
                    toks.push(Tok::Lit(std::mem::take(&mut lit)));
                }
                toks.push(Tok::File(fname.to_owned()));
                i += 2 + end + 2;
                continue;
            }
            if !valid_name(name) {
                let shown: String = name.chars().take(40).collect();
                return e(format!("{label}:{line}: invalid placeholder `{shown}`"));
            }
            if !lit.is_empty() {
                toks.push(Tok::Lit(std::mem::take(&mut lit)));
            }
            toks.push(Tok::Var { name: name.to_owned(), filter });
            i += 2 + end + 2;
        } else {
            let ch = rest.chars().next().unwrap_or('\0');
            lit.push(ch);
            i += ch.len_utf8();
        }
    }
    if !lit.is_empty() {
        toks.push(Tok::Lit(lit));
    }
    Ok(toks)
}

/// `[A-Za-z_][A-Za-z0-9_]*`.
fn valid_name(n: &str) -> bool {
    let mut c = n.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// Quotes and escapes as a JSON string, which YAML also accepts.
fn quote_dq(v: &str) -> String {
    use std::fmt::Write as _;
    let mut o = String::with_capacity(v.len() + 2);
    o.push('"');
    for c in v.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20
                || c == '\u{7f}'
                || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}') =>
            {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Escapes `v` for the filter's context.
fn apply(f: Filter, v: &str) -> String {
    use std::fmt::Write as _;
    match f {
        Filter::Raw => v.to_owned(),
        Filter::Json | Filter::Yaml => quote_dq(v),
        Filter::Shell => format!("'{}'", v.replace('\'', "'\\''")),
        Filter::Url => {
            let mut o = String::new();
            for b in v.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    o.push(char::from(b));
                } else {
                    let _ = write!(o, "%{b:02X}");
                }
            }
            o
        }
    }
}

/// Reads a UTF-8 template of at most [`MAX_TEMPLATE_BYTES`].
fn read_template(path: &Path) -> Result<String> {
    let f = fs::File::open(path).map_err(|x| {
        RenderError::Msg(format!("cannot read template {}: {}", path.display(), x.kind()))
    })?;
    let mut buf = Vec::new();
    f.take(MAX_TEMPLATE_BYTES + 1).read_to_end(&mut buf).map_err(|x| {
        RenderError::Msg(format!("cannot read template {}: {}", path.display(), x.kind()))
    })?;
    if buf.len() as u64 > MAX_TEMPLATE_BYTES {
        return e(format!("template {} is larger than 1 MiB", path.display()));
    }
    String::from_utf8(buf).or_else(|_| e(format!("template {} is not valid UTF-8", path.display())))
}

/// Parses a template and rejects placeholders that are not targets of the request.
fn load(path: &Path, allowed: &[String], files: &[String]) -> Result<Vec<Tok>> {
    let src = read_template(path)?;
    let label = path.display().to_string();
    let toks = parse(&src, &label)?;
    for t in &toks {
        let line_of = |name: &str| src.find(name).map_or(1, |p| src[..p].matches('\n').count() + 1);
        match t {
            Tok::Var { name, .. } if !allowed.iter().any(|a| a == name) => {
                let line = line_of(name);
                let hint = if files.iter().any(|f| f == name) {
                    " (it is a file target: use {{file:NAME}} to insert its path)"
                } else {
                    ""
                };
                return e(format!(
                    "{label}:~{line}: placeholder `{name}` is not a text target of this request{hint}"
                ));
            }
            Tok::File(name) if !files.iter().any(|a| a == name) => {
                let line = line_of(name);
                return e(format!(
                    "{label}:~{line}: file placeholder `{name}` is not a --file target of this request"
                ));
            }
            _ => {}
        }
    }
    Ok(toks)
}

/// Checks that every template is readable, parseable and uses only `allowed` target names.
///
/// # Errors
/// If a template cannot be loaded or two share a name.
pub fn check_templates(specs: &[RenderSpec], allowed: &[String]) -> Result<()> {
    let mut names = HashSet::new();
    for s in specs {
        load(&s.template, allowed, &[])?;
        if !names.insert(s.name()) {
            return e(format!("two --render files are both named `{}`", s.name()));
        }
    }
    Ok(())
}

/// Rendered files of one run; removed on [`Rendered::cleanup`] / drop.
#[derive(Debug)]
pub struct Rendered {
    /// Private render directory until cleanup.
    dir: Option<PathBuf>,
    /// `(NAME, rendered file path)`.
    files: Vec<(String, PathBuf)>,
    /// `(symlink at TARGET, rendered file)`.
    links: Vec<(PathBuf, PathBuf)>,
    /// Non-fatal findings to show the user.
    warnings: Vec<String>,
}

/// Directory that holds the per-run render directories.
pub(crate) fn render_base(runtime: &Path) -> PathBuf {
    runtime.join("sesa").join("render")
}

/// Whether `p` is on tmpfs or ramfs; `None` if unknown.
#[expect(unsafe_code, reason = "std has no statfs")]
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn statfs_is_memfs(p: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statfs` is plain data, so all zeroes is valid.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid NUL-terminated path and a zeroed out-struct.
    if unsafe { libc::statfs(c.as_ptr(), &raw mut s) } != 0 {
        return None;
    }
    Some(is_memfs_magic(s.f_type as i64))
}

/// Whether `p` is on a tmpfs mount (macOS names the file system, it has no magic numbers and
/// normally no tmpfs); `None` if unknown.
#[expect(unsafe_code, reason = "std has no statfs")]
#[cfg(target_os = "macos")]
pub(crate) fn statfs_is_memfs(p: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statfs` is plain data, so all zeroes is valid.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid NUL-terminated path and a zeroed out-struct.
    if unsafe { libc::statfs(c.as_ptr(), &raw mut s) } != 0 {
        return None;
    }
    // SAFETY: the kernel NUL-terminates the type name inside its array.
    let name = unsafe { std::ffi::CStr::from_ptr(s.f_fstypename.as_ptr()) };
    Some(name == c"tmpfs")
}

/// Windows has no memory file system.
#[cfg(windows)]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix version, which can fail")]
pub(crate) const fn statfs_is_memfs(_p: &Path) -> Option<bool> {
    Some(false)
}

/// The base directory when the caller gives none: `$XDG_RUNTIME_DIR`, on Linux else
/// `/run/user/<uid>` (`None` without both; macOS, which has neither: the private
/// `~/.local/state/sesa/run`).
#[cfg(not(windows))]
pub(crate) fn env_runtime_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(sesa_platform::dirs::system_runtime_dir)
        .or_else(|| {
            cfg!(target_os = "macos")
                .then(sesa_platform::dirs::standard_dirs)
                .flatten()
                .map(|d| d.runtime_dir)
        })
}

/// The base directory when the caller gives none: `%LOCALAPPDATA%\sesa\tmp`.
#[cfg(windows)]
pub(crate) fn env_runtime_dir() -> Option<PathBuf> {
    sesa_platform::dirs::standard_dirs().map(|d| d.temp_dir)
}

/// Windows: the base directory must be ours alone (no junction, no foreign DACL).
pub(crate) fn check_base(base: &Path) -> Result<()> {
    if cfg!(windows) {
        private::check_private(base)
            .map_err(|x| RenderError::Msg(format!("refusing to use {}: {x}", base.display())))?;
    }
    Ok(())
}

/// Removes a delivered file. On Windows a file that a process still holds open cannot be deleted,
/// so this retries for a short while.
pub(crate) fn remove_file_reliably(p: &Path) {
    let tries = if cfg!(windows) { 40 } else { 1 };
    for i in 1..=tries {
        match fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && i < tries => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => return,
        }
    }
}

/// Creates a symlink at `link` pointing to `target`.
#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Creates a symlink at `link` pointing to `target`.
#[cfg(windows)]
fn link_file(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

/// True for the `statfs` magic of tmpfs and ramfs.
#[must_use]
pub const fn is_memfs_magic(t: i64) -> bool {
    t == TMPFS_MAGIC || t == RAMFS_MAGIC
}

impl Rendered {
    /// Renders all templates. `runtime_dir` defaults to `$XDG_RUNTIME_DIR` (must be absolute).
    ///
    /// # Errors
    /// Invalid template or target, unusable runtime dir, or a file system failure.
    pub fn create(
        specs: &[RenderSpec],
        values: &[(String, String)],
        cwd: &Path,
        runtime_dir: Option<PathBuf>,
    ) -> Result<Self> {
        Self::create_with(specs, values, cwd, runtime_dir, &statfs_is_memfs)
    }

    /// Like [`Rendered::create`] with delivered files: `{{file:NAME}}` in a template becomes
    /// the path of the file `NAME` (see [`files::FileDelivery`]).
    ///
    /// # Errors
    /// As for [`Rendered::create`].
    pub fn create_with_files(
        specs: &[RenderSpec],
        values: &[(String, String)],
        file_paths: &[(String, PathBuf)],
        cwd: &Path,
        runtime_dir: Option<PathBuf>,
    ) -> Result<Self> {
        Self::create_full(specs, values, file_paths, cwd, runtime_dir, &statfs_is_memfs)
    }

    /// Like [`Rendered::create`] with an injectable "is tmpfs/ramfs" check (`None` = unknown).
    ///
    /// # Errors
    /// As for [`Rendered::create`].
    pub fn create_with(
        specs: &[RenderSpec],
        values: &[(String, String)],
        cwd: &Path,
        runtime_dir: Option<PathBuf>,
        memfs: &dyn Fn(&Path) -> Option<bool>,
    ) -> Result<Self> {
        Self::create_full(specs, values, &[], cwd, runtime_dir, memfs)
    }

    /// Common implementation of the `create*` constructors.
    fn create_full(
        specs: &[RenderSpec],
        values: &[(String, String)],
        file_paths: &[(String, PathBuf)],
        cwd: &Path,
        runtime_dir: Option<PathBuf>,
        memfs: &dyn Fn(&Path) -> Option<bool>,
    ) -> Result<Self> {
        let runtime = match runtime_dir {
            Some(r) => r,
            None => match env_runtime_dir() {
                Some(r) => r,
                None => return e("XDG_RUNTIME_DIR is not set; refusing to render files"),
            },
        };
        if !runtime.is_absolute() {
            return e("XDG_RUNTIME_DIR is not an absolute path; refusing to render files");
        }
        let allowed: Vec<String> = values.iter().map(|(n, _)| n.clone()).collect();
        let file_names: Vec<String> = file_paths.iter().map(|(n, _)| n.clone()).collect();
        let abs = |p: &Path| {
            if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) }
        };
        let mut parsed = Vec::new();
        let mut names = HashSet::new();
        for s in specs {
            parsed.push(load(&abs(&s.template), &allowed, &file_names)?);
            if !names.insert(s.name()) {
                return e(format!("two --render files are both named `{}`", s.name()));
            }
            if let Some(t) = &s.target {
                check_target(&abs(t), &render_base(&runtime))?;
            }
        }
        let rbase = render_base(&runtime);
        private::create_private_dir_all(&rbase).map_err(|x| {
            RenderError::Msg(format!("cannot create {}: {}", rbase.display(), x.kind()))
        })?;
        check_base(&rbase)?;
        let mut warnings = Vec::new();
        if memfs(&rbase) == Some(false) {
            warnings
                .push("runtime dir is not a tmpfs/ramfs; rendered files may reach disk".to_owned());
        }
        let id: u128 = rand::random();
        let dir = rbase.join(format!("{id:032x}"));
        private::create_private_dir(&dir)
            .map_err(|x| RenderError::Msg(format!("cannot create render dir: {}", x.kind())))?;
        let mut r = Self { dir: Some(dir.clone()), files: Vec::new(), links: Vec::new(), warnings };
        for (s, toks) in specs.iter().zip(&parsed) {
            let mut out = String::new();
            for t in toks {
                match t {
                    Tok::Lit(l) => out.push_str(l),
                    Tok::Var { name, filter } => {
                        let v = values.iter().find(|(n, _)| n == name).map_or("", |(_, v)| v);
                        out.push_str(&apply(*filter, v));
                    }
                    Tok::File(name) => {
                        let p = file_paths
                            .iter()
                            .find(|(n, _)| n == name)
                            .map_or_else(String::new, |(_, p)| p.to_string_lossy().into_owned());
                        out.push_str(&p);
                    }
                }
            }
            let fname = base(&s.template);
            files::check_file_name(&fname)?;
            let path = dir.join(&fname);
            let mut f = private::create_private_temp_file(&path).map_err(|x| {
                RenderError::Msg(format!("cannot create rendered file: {}", x.kind()))
            })?;
            r.files.push((s.name(), path.clone()));
            f.write_all(out.as_bytes()).map_err(|x| {
                RenderError::Msg(format!("cannot write rendered file: {}", x.kind()))
            })?;
            drop(f);
            if let Some(t) = &s.target {
                let link = abs(t);
                check_target(&link, &rbase)?;
                if fs::symlink_metadata(&link).is_ok() {
                    fs::remove_file(&link).map_err(|x| {
                        RenderError::Msg(format!("cannot replace {}: {}", link.display(), x.kind()))
                    })?;
                }
                link_file(&path, &link).map_err(|x| {
                    let hint = if cfg!(windows) {
                        " (a TARGET is a symbolic link; Windows needs Developer Mode for it)"
                    } else {
                        ""
                    };
                    RenderError::Msg(format!(
                        "cannot create {}: {}{hint}",
                        link.display(),
                        x.kind()
                    ))
                })?;
                r.links.push((link, path));
            }
        }
        Ok(r)
    }

    /// Non-fatal findings to show the user.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// `(NAME, path of the rendered file)`; NAME = TARGET basename or template basename.
    #[must_use]
    pub fn placeholders(&self) -> Vec<(String, PathBuf)> {
        self.files.clone()
    }

    /// Replaces `{{file:NAME}}` inside every argument by the rendered path (no shell expansion).
    #[must_use]
    pub fn substitute_argv(&self, argv: &[String]) -> Vec<String> {
        argv.iter()
            .map(|a| {
                let mut a = a.clone();
                for (n, p) in &self.files {
                    a = a.replace(&format!("{{{{file:{n}}}}}"), &p.to_string_lossy());
                }
                a
            })
            .collect()
    }

    /// Removes symlinks (if still ours), files and the directory. Idempotent.
    pub fn cleanup(&mut self) {
        for (link, file) in self.links.drain(..) {
            if fs::read_link(&link).is_ok_and(|t| t == file) {
                let _ = fs::remove_file(&link);
            }
        }
        for (_, f) in self.files.drain(..) {
            remove_file_reliably(&f);
        }
        if let Some(d) = self.dir.take() {
            let _ = fs::remove_dir(d);
        }
    }
}

impl Drop for Rendered {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// A TARGET may be absent, or an existing symlink into our render base (stale link of ours).
fn check_target(link: &Path, rbase: &Path) -> Result<()> {
    match fs::symlink_metadata(link) {
        Err(x) if x.kind() == std::io::ErrorKind::NotFound => match link.parent() {
            Some(p) if p.as_os_str().is_empty() || p.is_dir() => Ok(()),
            _ => e(format!("directory of target {} does not exist", link.display())),
        },
        Err(x) => e(format!("cannot inspect target {}: {}", link.display(), x.kind())),
        Ok(m) if m.file_type().is_symlink() => match fs::read_link(link) {
            Ok(t) if t.starts_with(rbase) => Ok(()),
            _ => e(format!(
                "target {} is a symlink that does not belong to sesa; refusing to replace it",
                link.display()
            )),
        },
        Ok(_) => e(format!(
            "target {} already exists and is not a symlink; refusing to overwrite it",
            link.display()
        )),
    }
}

/// Removes render directories older than `max_age` that belong to the current user.
/// Returns the number removed. Never follows symlinks.
#[expect(
    clippy::must_use_candidate,
    reason = "called for the cleanup; the count is only informative"
)]
pub fn sweep_stale(runtime_dir: &Path, max_age: Duration) -> usize {
    let base = render_base(runtime_dir);
    let Ok(rd) = fs::read_dir(&base) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut n = 0;
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(m) = fs::symlink_metadata(ent.path()) else {
            continue;
        };
        if !m.file_type().is_dir() || !is_own_dir(&ent.path(), &m) {
            continue;
        }
        let old = m
            .modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|a| a >= max_age);
        if old && fs::remove_dir_all(ent.path()).is_ok() {
            n += 1;
        }
    }
    let _ = private::set_private(&base);
    n
}

/// True if `m` is owned by the current user.
#[cfg(unix)]
fn is_own_dir(_p: &Path, m: &fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::uid(m) == sesa_platform::user::current_uid()
}

/// Windows: not a junction, owned by us and private.
#[cfg(windows)]
fn is_own_dir(p: &Path, m: &fs::Metadata) -> bool {
    !private::is_link(m) && private::check_private(p).is_ok()
}

pub mod files;

#[cfg(test)]
mod tests;
