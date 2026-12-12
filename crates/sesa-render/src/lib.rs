//! Renders secret values into templates for `sesa run --render TEMPLATE[:TARGET]`.
//!
//! Template syntax: `{{ NAME }}` or `{{ NAME | json|yaml|shell|url }}`; `{{{{` and `}}}}` are
//! escapes for a literal `{{` and `}}`. `NAME` must be one of the environment targets of the
//! request. Rendered files live in a private directory below `$XDG_RUNTIME_DIR/sesa/render/`
//! (dir 0700, file 0600) and are removed on cleanup/drop. Values never appear in errors.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Largest accepted template in bytes.
pub const MAX_TEMPLATE_BYTES: u64 = 1024 * 1024;

const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;

#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    /// Message never contains secret values.
    #[error("{0}")]
    Msg(String),
}

pub type Result<T> = std::result::Result<T, RenderError>;

fn e<T>(m: impl Into<String>) -> Result<T> {
    Err(RenderError::Msg(m.into()))
}

/// One `--render TEMPLATE[:TARGET]` argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderSpec {
    pub template: PathBuf,
    pub target: Option<PathBuf>,
}

impl RenderSpec {
    /// Parses `TEMPLATE[:TARGET]`; split at the FIRST `:`. A trailing `:` with an empty target
    /// is treated as no target. Template paths containing `:` are not supported.
    pub fn parse(s: &str) -> Result<Self> {
        let (t, tg) = match s.split_once(':') {
            Some((t, tg)) => (t, Some(tg).filter(|x| !x.is_empty())),
            None => (s, None),
        };
        if t.is_empty() {
            return e("--render needs a template path");
        }
        Ok(Self {
            template: PathBuf::from(t),
            target: tg.map(PathBuf::from),
        })
    }

    /// Name used by `{{file:NAME}}`: TARGET basename, else template basename.
    pub fn name(&self) -> String {
        base(self.target.as_deref().unwrap_or(&self.template))
    }
}

fn base(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Template basenames (for the approval display and the audit log; no content).
pub fn template_names(specs: &[RenderSpec]) -> Vec<String> {
    specs.iter().map(|s| base(&s.template)).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    Raw,
    Json,
    Yaml,
    Shell,
    Url,
}

#[derive(Debug)]
enum Tok {
    Lit(String),
    Var {
        name: String,
        filter: Filter,
    },
    /// `{{file:NAME}}`: path of a delivered file (`sesa run --file NAME=...`).
    File(String),
}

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
            toks.push(Tok::Var {
                name: name.to_owned(),
                filter,
            });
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

fn valid_name(n: &str) -> bool {
    let mut c = n.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

fn quote_dq(v: &str) -> String {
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
                o.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn apply(f: Filter, v: &str) -> String {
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
                    o.push_str(&format!("%{b:02X}"));
                }
            }
            o
        }
    }
}

fn read_template(path: &Path) -> Result<String> {
    let f = fs::File::open(path).map_err(|x| {
        RenderError::Msg(format!(
            "cannot read template {}: {}",
            path.display(),
            x.kind()
        ))
    })?;
    let mut buf = Vec::new();
    f.take(MAX_TEMPLATE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|x| {
            RenderError::Msg(format!(
                "cannot read template {}: {}",
                path.display(),
                x.kind()
            ))
        })?;
    if buf.len() as u64 > MAX_TEMPLATE_BYTES {
        return e(format!("template {} is larger than 1 MiB", path.display()));
    }
    String::from_utf8(buf).or_else(|_| e(format!("template {} is not valid UTF-8", path.display())))
}

fn load(path: &Path, allowed: &[String], files: &[String]) -> Result<Vec<Tok>> {
    let src = read_template(path)?;
    let label = path.display().to_string();
    let toks = parse(&src, &label)?;
    for t in &toks {
        let line_of = |name: &str| {
            src.find(name)
                .map_or(1, |p| src[..p].matches('\n').count() + 1)
        };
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
    dir: Option<PathBuf>,
    files: Vec<(String, PathBuf)>,
    links: Vec<(PathBuf, PathBuf)>,
    warnings: Vec<String>,
}

pub(crate) fn render_base(runtime: &Path) -> PathBuf {
    runtime.join("sesa").join("render")
}

pub(crate) fn statfs_is_memfs(p: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid NUL-terminated path and a zeroed out-struct.
    if unsafe { libc::statfs(c.as_ptr(), &raw mut s) } != 0 {
        return None;
    }
    Some(is_memfs_magic(s.f_type as i64))
}

/// True for the `statfs` magic of tmpfs and ramfs.
pub fn is_memfs_magic(t: i64) -> bool {
    t == TMPFS_MAGIC || t == RAMFS_MAGIC
}

impl Rendered {
    /// Renders all templates. `runtime_dir` defaults to `$XDG_RUNTIME_DIR` (must be absolute).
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
    pub fn create_with_files(
        specs: &[RenderSpec],
        values: &[(String, String)],
        file_paths: &[(String, PathBuf)],
        cwd: &Path,
        runtime_dir: Option<PathBuf>,
    ) -> Result<Self> {
        Self::create_full(
            specs,
            values,
            file_paths,
            cwd,
            runtime_dir,
            &statfs_is_memfs,
        )
    }

    /// Like [`Rendered::create`] with an injectable "is tmpfs/ramfs" check (`None` = unknown).
    pub fn create_with(
        specs: &[RenderSpec],
        values: &[(String, String)],
        cwd: &Path,
        runtime_dir: Option<PathBuf>,
        memfs: &dyn Fn(&Path) -> Option<bool>,
    ) -> Result<Self> {
        Self::create_full(specs, values, &[], cwd, runtime_dir, memfs)
    }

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
            None => match std::env::var_os("XDG_RUNTIME_DIR") {
                Some(r) if !r.is_empty() => PathBuf::from(r),
                _ => return e("XDG_RUNTIME_DIR is not set; refusing to render files"),
            },
        };
        if !runtime.is_absolute() {
            return e("XDG_RUNTIME_DIR is not an absolute path; refusing to render files");
        }
        let allowed: Vec<String> = values.iter().map(|(n, _)| n.clone()).collect();
        let file_names: Vec<String> = file_paths.iter().map(|(n, _)| n.clone()).collect();
        let abs = |p: &Path| {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            }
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
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&rbase)
            .map_err(|x| {
                RenderError::Msg(format!("cannot create {}: {}", rbase.display(), x.kind()))
            })?;
        let mut warnings = Vec::new();
        if memfs(&rbase) == Some(false) {
            warnings
                .push("runtime dir is not a tmpfs/ramfs; rendered files may reach disk".to_owned());
        }
        let id: u128 = rand::random();
        let dir = rbase.join(format!("{id:032x}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|x| RenderError::Msg(format!("cannot create render dir: {}", x.kind())))?;
        let mut r = Self {
            dir: Some(dir.clone()),
            files: Vec::new(),
            links: Vec::new(),
            warnings,
        };
        for (s, toks) in specs.iter().zip(&parsed) {
            let mut out = String::new();
            for t in toks {
                match t {
                    Tok::Lit(l) => out.push_str(l),
                    Tok::Var { name, filter } => {
                        let v = values
                            .iter()
                            .find(|(n, _)| n == name)
                            .map_or("", |(_, v)| v);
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
            let path = dir.join(&fname);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|x| {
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
                std::os::unix::fs::symlink(&path, &link).map_err(|x| {
                    RenderError::Msg(format!("cannot create {}: {}", link.display(), x.kind()))
                })?;
                r.links.push((link, path));
            }
        }
        Ok(r)
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// `(NAME, path of the rendered file)`; NAME = TARGET basename or template basename.
    pub fn placeholders(&self) -> Vec<(String, PathBuf)> {
        self.files.clone()
    }

    /// Replaces `{{file:NAME}}` inside every argument by the rendered path (no shell expansion).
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
            let _ = fs::remove_file(f);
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
            _ => e(format!(
                "directory of target {} does not exist",
                link.display()
            )),
        },
        Err(x) => e(format!(
            "cannot inspect target {}: {}",
            link.display(),
            x.kind()
        )),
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
pub fn sweep_stale(runtime_dir: &Path, max_age: Duration) -> usize {
    let base = render_base(runtime_dir);
    let Ok(rd) = fs::read_dir(&base) else {
        return 0;
    };
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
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
        if !m.file_type().is_dir() || m.uid() != uid {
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
    let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
    n
}

pub mod files;

#[cfg(test)]
mod tests;
