//! `ssh_copy` / `sesa scp` (ADR 0038, package X4): file transfers through the system `scp -s`
//! (or `scp -O`, the legacy protocol, on request).
//!
//! **Transport.** `scp -s` (the sftp protocol, OpenSSH 8.7+; the default since 9.0): the remote
//! path is a literal name for the server's sftp subsystem, no remote shell is involved, so no
//! shell expansion can happen on the remote side. (`sftp -b` would need a batch file with its
//! own quoting and forces `BatchMode`, which conflicts with password logins; the legacy scp
//! protocol hands the path to a remote shell and is refused by the version check.) The same
//! argv builder as `ssh_exec` supplies the options (identity agent socket, managed `known_hosts`,
//! askpass/sshpass, no forwarding, no multiplexing).
//!
//! **Legacy protocol.** `legacy_scp` (`sesa scp -O`) is for hosts without an sftp server
//! (dropbear, `OpenWrt`): `scp -O` hands the remote path to the remote user's shell, so sesa
//! escapes it for a POSIX shell ([`legacy_remote_path`]). The approved string is the same as
//! for sftp and shows the unescaped path; the audit event notes `scp_protocol=legacy`.
//!
//! **Approval.** The approved and grant-bound string is
//! `scp-up|scp-down [-p PORT] [user@]host:<remote path> <local path>` (the daemon inserts the
//! login markers `-i SHA256:...` / `--password <id>` after the verb, as for `ssh`). The local
//! path is canonical: relative to the agent's working directory (`./a/b`) when inside it, else
//! absolute; it is always inside the project directory.
//!
//! **Paths.** Remote: no glob characters (`*?[]{}`), no whitespace or control characters, no
//! leading `-`. Local: inside the project root, no `..`, no symlink that leaves it, downloads
//! never write through a symlink, directories only with `recursive`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::Client;
use crate::exec::{ExecError, ExecResult, ExecSpec};
use crate::ssh_exec::{Job, SshOptions, SshTarget, normalize_target};

/// Longest accepted path.
pub const MAX_PATH: usize = 4096;

/// Where local paths are allowed: the project root, and the directory relative paths start in.
#[derive(Debug, Clone)]
pub struct LocalScope {
    /// Local paths must stay inside this directory.
    pub root: PathBuf,
    /// Base of relative paths.
    pub workdir: PathBuf,
}

/// Transfer direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Local to remote.
    Upload,
    /// Remote to local.
    Download,
}

impl Direction {
    /// `None` for an unknown word.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "upload" | "up" => Some(Self::Upload),
            "download" | "down" => Some(Self::Download),
            _ => None,
        }
    }

    /// Verb in the approved command.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Upload => "scp-up",
            Self::Download => "scp-down",
        }
    }
}

/// One transfer.
#[derive(Debug, Clone)]
pub struct CopyRequest {
    /// Destination host and login.
    pub target: SshTarget,
    /// Upload or download.
    pub direction: Direction,
    /// Path on this machine (relative: to the working directory).
    pub local_path: String,
    /// Path on the remote host (literal, no globs).
    pub remote_path: String,
    /// Transfer a directory.
    pub recursive: bool,
    /// Use the legacy SCP protocol (`scp -O`) instead of sftp, for hosts without an sftp
    /// server.
    pub legacy_scp: bool,
}

/// Result of a transfer.
#[derive(Debug)]
pub struct CopyOutcome {
    /// Outcome of the scp run.
    pub result: ExecResult,
    /// Bytes of the transferred files, measured on the local side (only after a successful run).
    pub bytes: Option<u64>,
    /// The string that was approved (with the daemon's login markers when it ran).
    pub approved: String,
    /// The canonical local path.
    pub local: String,
}

/// Checks a remote path: literal, no shell or glob meaning.
///
/// # Errors
///
/// Returns a message for an empty, too long or non-literal path.
pub fn validate_remote_path(p: &str) -> Result<(), String> {
    if p.is_empty() {
        return Err("the remote path must not be empty".into());
    }
    if p.len() > MAX_PATH {
        return Err(format!("the remote path is longer than {MAX_PATH} bytes"));
    }
    if p.starts_with('-') {
        return Err("the remote path must not start with `-`".into());
    }
    if p.starts_with('~') {
        return Err("the remote path must not start with `~` (use an absolute path, or a path relative to the login directory)".into());
    }
    if p.contains('\\') {
        return Err("the remote path must not contain a backslash".into());
    }
    if p.split('/').any(|c| c == "..") {
        return Err("the remote path must not contain `..` components".into());
    }
    if let Some(c) = p.chars().find(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "the remote path must not contain whitespace or control characters (found {c:?})"
        ));
    }
    if let Some(c) = p.chars().find(|c| "*?[]{}".contains(*c)) {
        return Err(format!(
            "the remote path is literal: the glob character `{c}` is not allowed (name every file, or use recursive for a directory)"
        ));
    }
    Ok(())
}

/// The remote path as `scp -O` must get it: the legacy protocol passes it verbatim to the
/// remote user's POSIX shell, so every ASCII character with a possible meaning there is
/// escaped with a backslash. Not quotes: scp compares the names a download sends with the last
/// component of this argument through `fnmatch`, which reads a backslash escape like the shell
/// does but takes quotes literally. `windows`: Windows' scp turns every backslash of an
/// argument into `/`, so such a path is refused there.
///
/// # Errors
///
/// Returns a message on Windows for a path that would need escaping.
pub fn legacy_remote_path(path: &str, windows: bool) -> Result<String, String> {
    let special =
        |c: char| c.is_ascii() && !(c.is_ascii_alphanumeric() || "_-./:=,@%+".contains(c));
    if windows && let Some(c) = path.chars().find(|c| special(*c)) {
        return Err(format!(
            "with the legacy SCP protocol on Windows the remote path must not contain `{c}` (the remote shell would read it, and Windows' scp cannot pass an escaped path): rename the remote file or use sftp"
        ));
    }
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if special(c) {
            out.push('\\');
        }
        out.push(c);
    }
    Ok(out)
}

/// Added to a failed sftp transfer whose errors say that the server has no sftp server.
pub const NO_SFTP_HINT: &str =
    "the host may have no SFTP server (e.g. dropbear): retry with legacy_scp: true / `sesa scp -O`";

/// Whether the errors of a failed `scp -s` say that the remote cannot start an sftp server. A
/// bare `Connection closed` does not count: a refused login ends the same way.
#[must_use]
pub fn looks_like_no_sftp(stderr: &str) -> bool {
    stderr.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.contains("subsystem request failed")
            || l.contains("exec request failed")
            || (l.contains("sftp-server")
                && (l.contains("not found") || l.contains("no such file")))
    })
}

/// Splits a command line endpoint into `(user@host, path)` when it is a remote spec
/// `[user@]host:path` (a `:` before any `/`, like scp); `None` for a local path.
#[must_use]
pub fn split_remote(arg: &str) -> Option<(&str, &str)> {
    split_remote_for(arg, cfg!(windows))
}

/// [`split_remote`]; `windows`: `C:\file`, `C:/file` and a path with a `\` before the `:` are
/// local.
fn split_remote_for(arg: &str, windows: bool) -> Option<(&str, &str)> {
    if windows {
        let b = arg.as_bytes();
        let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
        if drive || arg.find(':').is_some_and(|i| arg[..i].contains('\\')) {
            return None;
        }
    }
    let colon = arg.find(':')?;
    if arg[..colon].contains('/') || colon == 0 {
        return None;
    }
    Some((&arg[..colon], &arg[colon + 1..]))
}

/// `sesa scp SRC DST`: exactly one side is remote. Returns the target (host, user), the
/// direction, the remote path and the local path.
///
/// # Errors
///
/// Fails unless exactly one side is remote.
pub fn parse_endpoints(
    src: &str,
    dst: &str,
) -> Result<(SshTarget, Direction, String, String), String> {
    let (remote, direction, local) = match (split_remote(src), split_remote(dst)) {
        (Some(_), Some(_)) => {
            return Err(
                "both sides are remote; copy through this machine with two transfers".into()
            );
        }
        (None, None) => {
            return Err("one side must be remote: `host:path` (or `user@host:path`)".into());
        }
        (Some(r), None) => (r, Direction::Download, dst),
        (None, Some(r)) => (r, Direction::Upload, src),
    };
    let target = SshTarget { host: remote.0.to_owned(), ..Default::default() };
    Ok((target, direction, remote.1.to_owned(), local.to_owned()))
}

/// Windows' scp reads `x:path` as a drive, not as the host `x`.
pub(crate) fn check_copy_host(t: &SshTarget, windows: bool) -> Result<(), String> {
    if windows && t.user.is_none() && t.host.len() == 1 {
        return Err(format!(
            "scp on Windows reads `{}:` as a drive letter: give a user (`user@{}`) or a longer alias",
            t.host, t.host
        ));
    }
    Ok(())
}

/// `[user@]host:path` as scp takes it.
#[must_use]
pub fn remote_spec(t: &SshTarget, remote_path: &str) -> String {
    match &t.user {
        Some(u) => format!("{u}@{}:{remote_path}", t.host),
        None => format!("{}:{remote_path}", t.host),
    }
}

/// The approved string: `scp-up|scp-down [-J HOPS] [-p PORT] [user@]host:<remote> <local>`.
#[must_use]
pub fn approved_copy_command(
    t: &SshTarget,
    direction: Direction,
    remote_path: &str,
    local: &str,
) -> String {
    let mut s = String::from(direction.word());
    s.push(' ');
    s.push_str(&crate::route::jump_marker(&t.jump));
    if let Some(p) = t.port {
        let _ = write!(s, "-p {p} ");
    }
    s.push_str(&sesa_core::proxy::marker(t.proxy.as_ref()));
    s.push_str(&remote_spec(t, remote_path));
    s.push(' ');
    s.push_str(local);
    s
}

/// Rejects local paths that cannot appear safely in the approved string.
fn bad_local(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err("the local path must not be empty".into());
    }
    if s.len() > MAX_PATH {
        return Err(format!("the local path is longer than {MAX_PATH} bytes"));
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "the local path must not contain whitespace or control characters (rename the file)"
                .into(),
        );
    }
    if Path::new(s).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err("the local path must not contain `..`".into());
    }
    Ok(())
}

/// The local side of a transfer after the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPaths {
    /// Passed to scp (absolute).
    pub pass: PathBuf,
    /// Where the transferred data is (to count bytes).
    pub measure: PathBuf,
    /// Canonical string in the approved command.
    pub display: String,
}

/// Walks `dir`: no symlink and no special file inside (a recursive upload must not follow a
/// link out of the project, a recursive download must not write through one).
fn check_tree(dir: &Path) -> Result<(), String> {
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {}", dir.display(), e.kind()))?;
    for e in rd.flatten() {
        let m = std::fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
        let t = m.file_type();
        if t.is_symlink() {
            return Err(format!(
                "{} is a symlink; refusing a recursive transfer through links",
                e.path().display()
            ));
        }
        if t.is_dir() {
            check_tree(&e.path())?;
        } else if !t.is_file() {
            return Err(format!("{} is not a regular file", e.path().display()));
        }
    }
    Ok(())
}

/// Sum of the sizes of the regular files below (or at) `p`; symlinks are not followed.
#[must_use]
pub fn tree_size(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    let t = m.file_type();
    if t.is_file() {
        return m.len();
    }
    if !t.is_dir() {
        return 0;
    }
    std::fs::read_dir(p).map_or(0, |rd| rd.flatten().map(|e| tree_size(&e.path())).sum())
}

/// Component-wise prefix test on canonical paths.
fn within(canon: &Path, root: &Path) -> bool {
    canon.starts_with(root)
}

/// Path as written into the approved string.
fn display_path(p: &Path, workdir: &Path) -> Result<String, String> {
    let s = match p.strip_prefix(workdir) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_owned(),
        // forward slashes on every platform: the string is approved and matched by grants
        Ok(rel) if cfg!(windows) => format!("./{}", rel.display()).replace('\\', "/"),
        Ok(rel) => format!("./{}", rel.display()),
        Err(_) => p.display().to_string(),
    };
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "the local path must not contain whitespace or control characters (rename the file)"
                .into(),
        );
    }
    Ok(s)
}

/// Name used when the local side is a directory.
fn remote_basename(remote: &str) -> Result<String, String> {
    let b = remote.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if b.is_empty() || b == "." || b == ".." {
        return Err(
            "give the remote path as a file or directory name (not `/`, `.` or `..`)".into()
        );
    }
    Ok(b.to_owned())
}

/// Confines the local side of a transfer to the project root (see the module docs).
///
/// # Errors
///
/// Fails if the path leaves the project root, passes a symlink or cannot be read.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
pub fn confine_local(
    scope: &LocalScope,
    input: &str,
    direction: Direction,
    recursive: bool,
    remote_path: &str,
) -> Result<LocalPaths, String> {
    bad_local(input)?;
    let root = sesa_platform::fs::canonicalize(&scope.root)
        .map_err(|e| format!("the project directory is not usable: {}", e.kind()))?;
    let workdir = sesa_platform::fs::canonicalize(&scope.workdir).unwrap_or_else(|_| root.clone());
    let outside = || {
        format!(
            "`{input}` is outside the project directory; local paths of ssh_copy must stay inside it (no `..`, no symlink out)"
        )
    };
    let base =
        if Path::new(input).is_absolute() { PathBuf::from(input) } else { workdir.join(input) };
    match direction {
        Direction::Upload => {
            let c = sesa_platform::fs::canonicalize(&base)
                .map_err(|e| format!("cannot read `{input}`: {}", e.kind()))?;
            if !within(&c, &root) {
                return Err(outside());
            }
            let m = std::fs::metadata(&c).map_err(|e| e.to_string())?;
            if m.is_dir() {
                if !recursive {
                    return Err(format!(
                        "`{input}` is a directory; set `recursive` (-r) to upload it"
                    ));
                }
                check_tree(&c)?;
            } else if !m.is_file() {
                return Err(format!("`{input}` is not a regular file"));
            } else if recursive {
                return Err(format!("`recursive` is for directories; `{input}` is a file"));
            }
            Ok(LocalPaths { display: display_path(&c, &workdir)?, measure: c.clone(), pass: c })
        }
        Direction::Download => {
            if let Ok(m) = std::fs::symlink_metadata(&base) {
                if m.file_type().is_symlink() {
                    return Err(format!(
                        "`{input}` is a symlink; downloads never write through links"
                    ));
                }
                let c = sesa_platform::fs::canonicalize(&base).map_err(|e| e.to_string())?;
                if !within(&c, &root) {
                    return Err(outside());
                }
                if m.is_dir() {
                    let fin = c.join(remote_basename(remote_path)?);
                    if let Ok(fm) = std::fs::symlink_metadata(&fin) {
                        if fm.file_type().is_symlink() {
                            return Err(format!(
                                "{} is a symlink; downloads never write through links",
                                fin.display()
                            ));
                        }
                        if fm.is_dir() {
                            if !recursive {
                                return Err(format!("{} is an existing directory", fin.display()));
                            }
                            check_tree(&fin)?;
                        }
                    }
                    Ok(LocalPaths { display: display_path(&c, &workdir)?, measure: fin, pass: c })
                } else if m.is_file() {
                    if recursive {
                        return Err(
                            "`recursive` copies into a directory; the local path is a file".into(),
                        );
                    }
                    Ok(LocalPaths {
                        display: display_path(&c, &workdir)?,
                        measure: c.clone(),
                        pass: c,
                    })
                } else {
                    Err(format!("`{input}` is not a regular file or directory"))
                }
            } else {
                // a new name: its directory must exist inside the project
                let name = base
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| format!("`{input}` has no file name"))?
                    .to_owned();
                let parent = base.parent().ok_or_else(|| format!("`{input}` has no directory"))?;
                let pc = sesa_platform::fs::canonicalize(parent).map_err(|e| {
                    format!(
                        "the directory of `{input}` does not exist ({}); create it first",
                        e.kind()
                    )
                })?;
                if !within(&pc, &root) {
                    return Err(outside());
                }
                if !std::fs::metadata(&pc).is_ok_and(|m| m.is_dir()) {
                    return Err(format!("the parent of `{input}` is not a directory"));
                }
                let fin = pc.join(name);
                Ok(LocalPaths {
                    display: display_path(&fin, &workdir)?,
                    measure: fin.clone(),
                    pass: fin,
                })
            }
        }
    }
}

/// `scp -s` exists since OpenSSH 8.7 (and is the default since 9.0).
#[must_use]
pub fn scp_sftp_supported(v: (u32, u32)) -> bool {
    v >= (8, 7)
}

/// Transfers one file or directory. `spec` carries the reason, `wait`, `capture` and the
/// timeout; it must hold no secret inputs.
///
/// # Errors
///
/// Fails for an invalid request, a daemon error or a failed spawn.
pub async fn ssh_copy(
    client: &Client,
    spec: ExecSpec,
    scope: &LocalScope,
    req: CopyRequest,
) -> Result<CopyOutcome, ExecError> {
    Box::pin(ssh_copy_with(client, spec, scope, req, SshOptions::default())).await
}

/// [`ssh_copy`] with overrides.
///
/// # Errors
///
/// Fails for an invalid request, a daemon error or a failed spawn.
pub async fn ssh_copy_with(
    client: &Client,
    spec: ExecSpec,
    scope: &LocalScope,
    req: CopyRequest,
    opts: SshOptions,
) -> Result<CopyOutcome, ExecError> {
    let usage = |m: String| ExecError::Usage(m);
    let mut target = normalize_target(&req.target).map_err(usage)?;
    crate::ssh_exec::apply_config_route(&mut target, &opts).await.map_err(usage)?;
    if target.host.contains([':', '/']) {
        return Err(usage(
            "invalid host for a transfer: it must not contain `:` or `/` (use a name from the ssh config)"
                .into(),
        ));
    }
    check_copy_host(&target, cfg!(windows)).map_err(usage)?;
    validate_remote_path(&req.remote_path).map_err(usage)?;
    if !spec.render.is_empty()
        || !spec.file_targets.is_empty()
        || !spec.capture_secrets.is_empty()
        || spec.pty
        || spec.item.is_some()
        || spec.grant.is_some()
        || !spec.parts.is_empty()
    {
        return Err(usage("ssh_copy takes no secret inputs, files or capture".into()));
    }
    let local =
        confine_local(scope, &req.local_path, req.direction, req.recursive, &req.remote_path)
            .map_err(usage)?;
    let scp_path = if req.legacy_scp {
        legacy_remote_path(&req.remote_path, cfg!(windows)).map_err(usage)?
    } else {
        req.remote_path.clone()
    };
    match crate::ssh_exec::local_ssh_version().await {
        Some(v) if !scp_sftp_supported(v) => {
            return Err(usage(format!(
                "ssh_copy needs OpenSSH 8.7 or newer for `scp -s` / `scp -O` (found {}.{}): older scp would pass the path through a remote shell",
                v.0, v.1
            )));
        }
        _ => {}
    }
    let approved = approved_copy_command(&target, req.direction, &req.remote_path, &local.display);
    let (mut result, bytes) = crate::ssh_exec::run_remote(
        client,
        spec,
        target,
        approved.clone(),
        Job::Copy {
            upload: req.direction == Direction::Upload,
            remote_path: scp_path,
            legacy: req.legacy_scp,
            local: local.pass,
            measure: local.measure,
            recursive: req.recursive,
        },
        opts,
    )
    .await?;
    if !req.legacy_scp
        && let ExecResult::Ran(o) = &mut result
        && o.unmasked_exit_code != 0
        && looks_like_no_sftp(&o.stderr)
    {
        o.warnings.push(NO_SFTP_HINT.to_owned());
    }
    Ok(CopyOutcome { result, bytes, approved, local: local.display })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    fn scope() -> (tempfile::TempDir, LocalScope) {
        let d = tempfile::tempdir().unwrap();
        let root = sesa_platform::fs::canonicalize(d.path()).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), "hello").unwrap();
        std::fs::write(root.join("sub/b.txt"), "bb").unwrap();
        let s = LocalScope { workdir: root.clone(), root };
        (d, s)
    }

    #[test]
    fn remote_paths_are_literal() {
        for ok in ["/var/backups/a.tar", "rel/file", "/tmp/a$b", "/a'b", "/a..b/c", "/a/..b"] {
            validate_remote_path(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "", "-rf", "~/x", "~root/x", "~", "/a/../b", "..", "../x", "/a/..", "/a\\b", "/a/*",
            "/a/b?", "/a/[x]", "/a/{x,y}", "/a b", "/a\nb", "/a\0b", "/a\tb",
        ] {
            assert!(validate_remote_path(bad).is_err(), "{bad:?}");
        }
    }

    /// Every character with a glob, shell or terminal meaning, at every position of a remote
    /// path, and every way to climb out of a directory.
    #[test]
    fn remote_path_matrix() {
        let mut accepted = Vec::new();
        for c in " \t\n\r\0*?[]{}\\\u{7}\u{1b}\u{a0}\u{2028}".chars() {
            for p in
                [format!("{c}/var/a"), format!("/var/a{c}b"), format!("/var/{c}"), format!("{c}")]
            {
                if validate_remote_path(&p).is_ok() {
                    accepted.push(p);
                }
            }
        }
        for p in [
            "-",
            "--",
            "-r",
            "-oProxyCommand=x",
            "-S/bin/sh",
            "~",
            "~/x",
            "~root/.ssh/id",
            "..",
            "../x",
            "a/..",
            "a/../b",
            "/a/../../etc/shadow",
            "/..",
            "",
        ] {
            if validate_remote_path(p).is_ok() {
                accepted.push(p.to_owned());
            }
        }
        assert!(validate_remote_path(&"a".repeat(MAX_PATH + 1)).is_err());
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
        // literal for the sftp server: no shell sees these
        for ok in [
            "/tmp/a$b", "/a'b", "/a\"b", "/a;b", "/a|b", "/a&b", "/a`b", "/a(b)", "a..b", "/a/...",
            "/a/~b", "/a/-b",
        ] {
            validate_remote_path(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    /// Local paths that leave the project, for both directions, with and without `recursive`.
    #[cfg(unix)]
    #[test]
    fn local_confinement_matrix() {
        let (_d, s) = scope();
        let out = tempfile::tempdir().unwrap();
        let outside = sesa_platform::fs::canonicalize(out.path()).unwrap();
        std::fs::write(outside.join("secret"), "outside-content").unwrap();
        symlink(outside.join("secret"), s.root.join("link")).unwrap();
        symlink(&outside, s.root.join("dirlink")).unwrap();
        symlink(outside.join("new"), s.root.join("dangling")).unwrap();
        let abs_file = outside.join("secret");
        let abs_new = outside.join("new2");
        let escapes = [
            "..",
            "../x",
            "sub/../../x",
            "./../x",
            "sub/..",
            "/etc/passwd",
            "/etc",
            "//etc/passwd",
            "/proc/self/environ",
            abs_file.to_str().unwrap(),
            abs_new.to_str().unwrap(),
            outside.to_str().unwrap(),
            "link",
            "./link",
            "dirlink",
            "dirlink/secret",
            "dirlink/new",
            "dangling",
            "",
            "a b",
            "a\nb",
            "a\0b",
            "~/.ssh/id_ed25519",
        ];
        let mut accepted = Vec::new();
        for p in escapes {
            for d in [Direction::Upload, Direction::Download] {
                for recursive in [false, true] {
                    if let Ok(l) = confine_local(&s, p, d, recursive, "/x/secret") {
                        accepted.push(format!(
                            "{p:?} {d:?} recursive={recursive} => {}",
                            l.pass.display()
                        ));
                    }
                }
            }
        }
        assert!(accepted.is_empty(), "accepted:\n{}", accepted.join("\n"));
        // nothing was written through a link
        assert_eq!(std::fs::read_to_string(outside.join("secret")).unwrap(), "outside-content");
        assert!(!outside.join("new").exists() && !outside.join("new2").exists());
        // inside the project
        for (p, d, r) in [
            ("a.txt", Direction::Upload, false),
            ("./sub/b.txt", Direction::Upload, false),
            ("sub", Direction::Upload, true),
            ("sub/new.txt", Direction::Download, false),
            ("sub", Direction::Download, false),
            ("a.txt", Direction::Download, false),
        ] {
            assert!(confine_local(&s, p, d, r, "/x/f").is_ok(), "{p} {d:?}");
        }
    }

    #[test]
    fn legacy_remote_paths_are_escaped_for_the_remote_shell() {
        for (path, escaped) in [
            ("/etc/config/network", "/etc/config/network"),
            ("/tmp/a b", r"/tmp/a\ b"),
            ("/tmp/*.log", r"/tmp/\*.log"),
            ("/tmp/$HOME", r"/tmp/\$HOME"),
            ("/tmp/it's", r"/tmp/it\'s"),
            ("/tmp/a;rm -rf /", r"/tmp/a\;rm\ -rf\ /"),
            ("/tmp/`id`$(id)", r"/tmp/\`id\`\$\(id\)"),
            ("/tmp/bäh", "/tmp/bäh"),
        ] {
            assert_eq!(legacy_remote_path(path, false).unwrap(), escaped, "{path}");
            // a real POSIX shell reads exactly the path again
            #[cfg(unix)]
            {
                let out = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(format!("printf %s {escaped}"))
                    .output()
                    .unwrap();
                assert_eq!(String::from_utf8_lossy(&out.stdout), path);
            }
        }
        // Windows' scp would turn the backslash into `/`
        assert_eq!(legacy_remote_path("/etc/a-b_c.d", true).unwrap(), "/etc/a-b_c.d");
        for bad in ["/tmp/$x", "/tmp/it's", "/tmp/a;b"] {
            assert!(legacy_remote_path(bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_missing_sftp_server_is_recognized() {
        for yes in [
            "subsystem request failed on channel 0\r\nscp: Connection closed",
            "ash: /usr/libexec/sftp-server: not found\nscp: Connection closed",
            "bash: /usr/lib/openssh/sftp-server: No such file or directory",
            "exec request failed on channel 0",
        ] {
            assert!(looks_like_no_sftp(yes), "{yes}");
        }
        for no in [
            "root@web1: Permission denied (publickey).\r\nscp: Connection closed",
            "scp: /etc/x: No such file or directory",
            "scp: stub failure",
            "",
        ] {
            assert!(!looks_like_no_sftp(no), "{no}");
        }
    }

    #[test]
    fn endpoints_are_split_like_scp() {
        let (t, d, r, l) = parse_endpoints("db1:/var/x", "./y").unwrap();
        assert_eq!(
            (t.host.as_str(), d, r.as_str(), l.as_str()),
            ("db1", Direction::Download, "/var/x", "./y")
        );
        let (t, d, r, l) = parse_endpoints("a.txt", "root@db1:/tmp/").unwrap();
        assert_eq!(
            (t.host.as_str(), d, r.as_str(), l.as_str()),
            ("root@db1", Direction::Upload, "/tmp/", "a.txt")
        );
        // a colon after a slash belongs to a local path
        assert!(parse_endpoints("./a:b", "/c").is_err());
        assert!(parse_endpoints("a:x", "b:y").is_err());
        assert!(parse_endpoints("a", "b").is_err());
    }

    #[test]
    fn windows_drive_letters_are_local() {
        for local in [r"C:\tmp\a", "c:/tmp/a", "D:", r".\a:b", r"dir\x:y"] {
            assert_eq!(split_remote_for(local, true), None, "{local}");
        }
        assert_eq!(split_remote_for("db1:/var/x", true), Some(("db1", "/var/x")));
        assert_eq!(split_remote_for("u@a:/x", true), Some(("u@a", "/x")));
        assert_eq!(split_remote_for(r"C:\tmp", false), Some(("C", r"\tmp")));
        let t = |host: &str, user: Option<&str>| SshTarget {
            host: host.into(),
            user: user.map(str::to_owned),
            ..Default::default()
        };
        assert!(check_copy_host(&t("a", None), true).is_err());
        assert!(check_copy_host(&t("a", Some("u")), true).is_ok());
        assert!(check_copy_host(&t("ab", None), true).is_ok());
        assert!(check_copy_host(&t("a", None), false).is_ok());
    }

    #[test]
    fn approved_strings() {
        let mut t = SshTarget { host: "db1".into(), ..Default::default() };
        assert_eq!(
            approved_copy_command(&t, Direction::Download, "/var/backups/x", "./backups/x"),
            "scp-down db1:/var/backups/x ./backups/x"
        );
        t.port = Some(2222);
        t.user = Some("root".into());
        assert_eq!(
            approved_copy_command(&t, Direction::Upload, "/tmp/y", "./y"),
            "scp-up -p 2222 root@db1:/tmp/y ./y"
        );
        assert_eq!(remote_spec(&t, "/p"), "root@db1:/p");
    }

    #[test]
    fn uploads_stay_inside_the_project() {
        let (_d, s) = scope();
        let p = confine_local(&s, "a.txt", Direction::Upload, false, "/r").unwrap();
        assert_eq!(p.display, "./a.txt");
        assert_eq!(p.pass, s.root.join("a.txt"));
        // absolute inside is fine, absolute outside and `..` are not
        let abs = s.root.join("sub/b.txt");
        assert_eq!(
            confine_local(&s, abs.to_str().unwrap(), Direction::Upload, false, "/r")
                .unwrap()
                .display,
            "./sub/b.txt"
        );
        for bad in ["/etc/passwd", "../x", "sub/../a.txt", "nope.txt", "a b"] {
            assert!(confine_local(&s, bad, Direction::Upload, false, "/r").is_err(), "{bad}");
        }
        // a directory needs `recursive`
        assert!(confine_local(&s, "sub", Direction::Upload, false, "/r").is_err());
        assert!(confine_local(&s, "sub", Direction::Upload, true, "/r").is_ok());
        assert!(confine_local(&s, "a.txt", Direction::Upload, true, "/r").is_err());
    }

    // Unix only: creating symlinks needs a privilege on Windows.
    #[cfg(unix)]
    #[test]
    fn symlinks_out_of_the_project_are_refused() {
        let (_d, s) = scope();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "x").unwrap();
        symlink(outside.path().join("secret"), s.root.join("link")).unwrap();
        symlink(outside.path(), s.root.join("dirlink")).unwrap();
        assert!(confine_local(&s, "link", Direction::Upload, false, "/r").is_err());
        assert!(confine_local(&s, "dirlink/secret", Direction::Upload, false, "/r").is_err());
        // a link inside a recursively uploaded directory
        symlink(outside.path().join("secret"), s.root.join("sub/inner")).unwrap();
        assert!(confine_local(&s, "sub", Direction::Upload, true, "/r").is_err());
        // downloads never write through a link, nor into a directory behind one
        assert!(confine_local(&s, "link", Direction::Download, false, "/x/f").is_err());
        assert!(confine_local(&s, "dirlink/new", Direction::Download, false, "/x/f").is_err());
        // a link to a file inside the project is still a link
        symlink(s.root.join("a.txt"), s.root.join("inlink")).unwrap();
        assert!(confine_local(&s, "inlink", Direction::Download, false, "/x/f").is_err());
        // an existing link as target below a directory
        symlink(outside.path().join("secret"), s.root.join("sub/f")).unwrap();
        assert!(confine_local(&s, "sub", Direction::Download, false, "/x/f").is_err());
    }

    #[test]
    fn downloads_resolve_like_scp() {
        let (_d, s) = scope();
        // a new name in an existing directory
        let p = confine_local(&s, "sub/new.txt", Direction::Download, false, "/x/f").unwrap();
        assert_eq!(p.display, "./sub/new.txt");
        assert_eq!(p.measure, s.root.join("sub/new.txt"));
        // an existing directory: the file lands inside it under the remote name
        let p = confine_local(&s, "sub", Direction::Download, false, "/x/f.log").unwrap();
        assert_eq!(p.pass, s.root.join("sub"));
        assert_eq!(p.measure, s.root.join("sub/f.log"));
        // an existing file is overwritten
        assert!(confine_local(&s, "a.txt", Direction::Download, false, "/x/f").is_ok());
        // missing directories are not created
        assert!(confine_local(&s, "nodir/x", Direction::Download, false, "/x/f").is_err());
        assert!(confine_local(&s, "../x", Direction::Download, false, "/x/f").is_err());
        assert!(
            confine_local(&s, "/tmp/zzz-not-here", Direction::Download, false, "/x/f").is_err()
        );
    }

    #[test]
    fn relative_to_the_workdir_and_absolute_outside_it() {
        let (_d, mut s) = scope();
        s.workdir = s.root.join("sub");
        let p = confine_local(&s, "b.txt", Direction::Upload, false, "/r").unwrap();
        assert_eq!(p.display, "./b.txt");
        // inside the project but outside the workdir: absolute
        let abs = s.root.join("a.txt");
        let p = confine_local(&s, abs.to_str().unwrap(), Direction::Upload, false, "/r").unwrap();
        assert_eq!(p.display, abs.display().to_string());
    }

    #[test]
    fn tree_size_counts_regular_files() {
        let (_d, s) = scope();
        assert_eq!(tree_size(&s.root), 7);
        assert_eq!(tree_size(&s.root.join("a.txt")), 5);
        assert_eq!(tree_size(&s.root.join("missing")), 0);
    }

    #[test]
    fn scp_version_gate() {
        assert!(!scp_sftp_supported((8, 6)));
        assert!(scp_sftp_supported((8, 7)));
        assert!(scp_sftp_supported((10, 0)));
    }
}
