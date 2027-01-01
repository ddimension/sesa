//! Forwards of a relay host (ADR 0018): discovery and validation of the forward directory,
//! mapping of an agent process to the desktop (forward) of its SSH session, key file paths.
//!
//! One remote account can serve several admins; every admin's `ssh -R` creates its own socket
//! `upstream-<id>.sock` in the forward directory. Which socket belongs to which caller is
//! decided from the session ancestry: the caller descends from the `sshd` session process of
//! its login, and the kernel reports that same process as the creator of the listening socket
//! of the forward (`SO_PEERCRED` of a connection to the socket returns the credentials of the
//! process that called `listen()`). `/proc/<pid>/fd` of the session process is not readable
//! (sshd marks it non-dumpable), the socket credentials are.
//!
//! All `/proc` and socket access goes through [`ProcEnv`] so that the logic is testable.
//!
//! The relay host is Linux (ADR 0040 point 9). On Windows the functions compile and keep their
//! privacy checks, but there are no socket files: [`discover`] finds nothing and
//! [`probe_listener`] never reports a stale socket.

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Prefix and suffix of a forward socket name in the forward directory.
pub const FORWARD_PREFIX: &str = "upstream-";
/// See [`FORWARD_PREFIX`].
pub const FORWARD_SUFFIX: &str = ".sock";

/// `RemoteForward` line recommended in the documentation (`%r` and `%C` are expanded by the
/// ssh client on the laptop; sshd expands nothing and needs an absolute path).
pub const RECOMMENDED_REMOTE_FORWARD: &str = "/tmp/sesa-%r/upstream-%C.sock";

/// Default forward directory of the relay user `user`: `/tmp/sesa-<user>`. It does not depend
/// on the remote uid; the relay checks owner and mode before it uses it.
#[must_use]
pub fn default_forward_dir(user: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/sesa-{user}"))
}

/// Expands `%r` (remote user) and `%C` (connection hash) like the ssh client does; only for the
/// documented example and its tests.
#[must_use]
pub fn expand_example(template: &str, remote_user: &str, conn_hash: &str) -> String {
    template.replace("%r", remote_user).replace("%C", conn_hash)
}

/// True if `name` has the form `upstream-<something>.sock`.
#[must_use]
pub fn is_forward_name(name: &str) -> bool {
    name.len() > FORWARD_PREFIX.len() + FORWARD_SUFFIX.len()
        && name.starts_with(FORWARD_PREFIX)
        && name.ends_with(FORWARD_SUFFIX)
        && !name.contains('/')
}

/// Checks the forward directory: a real directory (no symlink) owned by `uid` and not
/// accessible by group or others.
///
/// # Errors
/// If `dir` is missing, not a real directory, owned by another user or accessible to others.
#[cfg(unix)]
pub fn validate_forward_dir(dir: &Path, uid: u32) -> Result<(), String> {
    let m = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("forward directory {}: {e}", dir.display()))?;
    if !m.is_dir() {
        return Err(format!(
            "forward directory {} is not a directory (or a symlink)",
            dir.display()
        ));
    }
    if m.uid() != uid {
        return Err(format!(
            "forward directory {} belongs to another user (uid {}); refusing to use it",
            dir.display(),
            m.uid()
        ));
    }
    if m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "forward directory {} must not be accessible by group/others (mode {:o}; chmod 700)",
            dir.display(),
            m.permissions().mode() & 0o777
        ));
    }
    Ok(())
}

/// Windows: a real directory (no junction) with an owner-only DACL; `uid` is not used.
///
/// # Errors
/// If `dir` is missing, not a real directory or its DACL is not private.
#[cfg(windows)]
pub fn validate_forward_dir(dir: &Path, _uid: u32) -> Result<(), String> {
    let m = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("forward directory {}: {e}", dir.display()))?;
    if !m.is_dir() {
        return Err(format!(
            "forward directory {} is not a directory (or a symlink)",
            dir.display()
        ));
    }
    sesa_platform::fs::check_private(dir)
        .map_err(|e| format!("forward directory {} {e}", dir.display()))
}

/// Creates the forward directory with mode 0700 when missing, then validates it.
///
/// # Errors
/// If the directory cannot be created or fails [`validate_forward_dir`].
pub fn ensure_forward_dir(dir: &Path, uid: u32) -> Result<(), String> {
    if std::fs::symlink_metadata(dir).is_err() {
        sesa_platform::fs::create_private_dir_all(dir)
            .map_err(|e| format!("cannot create forward directory {}: {e}", dir.display()))?;
    }
    validate_forward_dir(dir, uid)
}

/// True if `path` is a forward socket of `dir`: directly inside it (no `..`), named
/// `upstream-*.sock`.
pub fn is_in_forward_dir(path: &Path, dir: &Path) -> bool {
    path.parent() == Some(dir)
        && path.file_name().and_then(|n| n.to_str()).is_some_and(is_forward_name)
        && !path.components().any(|c| matches!(c, std::path::Component::ParentDir))
}

/// The forward sockets in `dir` (sorted): sockets owned by `uid`, no symlinks. The directory
/// itself must pass [`validate_forward_dir`], else the result is empty.
#[cfg(unix)]
#[must_use]
pub fn discover(dir: &Path, uid: u32) -> Vec<PathBuf> {
    if validate_forward_dir(dir, uid).is_err() {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(is_forward_name))
        .filter(|e| is_own_socket(&e.path(), uid))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// True if `p` is a socket (not a symlink) owned by `uid`.
#[cfg(unix)]
fn is_own_socket(p: &Path, uid: u32) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket() && m.uid() == uid)
}

/// Windows has no socket files.
#[cfg(windows)]
const fn is_own_socket(_p: &Path, _uid: u32) -> bool {
    false
}

/// Windows has no socket files (see the module documentation).
#[cfg(windows)]
#[must_use]
pub const fn discover(_dir: &Path, _uid: u32) -> Vec<PathBuf> {
    Vec::new()
}

/// Result of a non-blocking connect to a socket file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// Somebody accepted the connection (or its backlog is full): the socket is alive.
    Alive,
    /// `ECONNREFUSED`: the file exists but nobody listens (stale).
    Refused,
    /// Anything else (EACCES, EAGAIN, ENOENT, ...): unknown, never treated as stale.
    Unknown,
}

/// Connects to the Unix socket at `path` without blocking (`SOCK_NONBLOCK`); the kernel answers a
/// local connect at once, so no timeout is needed. Only `ECONNREFUSED` means "nobody listens".
#[cfg(unix)]
#[expect(unsafe_code, reason = "std cannot connect a Unix socket without blocking")]
#[must_use]
#[allow(
    clippy::cast_possible_wrap,
    reason = "`c_char` is signed on some targets; path bytes keep their bit pattern"
)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "address family and address length are small constants"
)]
pub fn probe_listener(path: &Path) -> Listener {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: plain socket/connect/close calls on a descriptor owned here and a zeroed,
    // fully initialised sockaddr_un whose path is NUL-terminated and length-checked.
    unsafe {
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
            return Listener::Unknown;
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (d, b) in addr.sun_path.iter_mut().zip(bytes) {
            *d = *b as libc::c_char;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let fd = libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        );
        // macOS has no SOCK_NONBLOCK/SOCK_CLOEXEC: set both flags right after socket().
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let fd = {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            if fd >= 0
                && (libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    || libc::fcntl(
                        fd,
                        libc::F_SETFL,
                        libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK,
                    ) < 0)
            {
                libc::close(fd);
                -1
            } else {
                fd
            }
        };
        if fd < 0 {
            return Listener::Unknown;
        }
        let rc = libc::connect(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        let errno =
            if rc == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) };
        libc::close(fd);
        match errno {
            0 => Listener::Alive,
            libc::ECONNREFUSED => Listener::Refused,
            _ => Listener::Unknown,
        }
    }
}

/// Windows: opens the pipe of `path`. `Alive` if that works or all instances are busy, else
/// `Unknown`; a pipe without a server does not exist, so there is nothing stale.
#[cfg(windows)]
#[must_use]
pub fn probe_listener(path: &Path) -> Listener {
    const ERROR_PIPE_BUSY: i32 = 231;
    match open_pipe(path) {
        Ok(_) => Listener::Alive,
        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => Listener::Alive,
        Err(_) => Listener::Unknown,
    }
}

/// Opens the client end of the pipe of `path`, allowing the server to identify us only.
#[cfg(windows)]
fn open_pipe(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(crate::transport::pipe_name(path)?)
}

/// Removes stale forward sockets from `dir`: `upstream-*.sock` files that are sockets (checked
/// with `symlink_metadata`, symlinks are never followed), owned by `uid`, and whose connect fails
/// with `ECONNREFUSED`. The directory must pass [`validate_forward_dir`]. Returns the removed
/// paths (sorted) and the stale ones that could not be removed.
#[must_use]
pub fn prune_stale(dir: &Path, uid: u32) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for p in stale_forwards(dir, uid) {
        // Re-check right before unlinking: a live forward may have replaced the file.
        let still = is_own_socket(&p, uid) && probe_listener(&p) == Listener::Refused;
        if !still {
            continue;
        }
        match std::fs::remove_file(&p) {
            Ok(()) => removed.push(p),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => failed.push(p),
        }
    }
    (removed, failed)
}

/// The forward sockets of `dir` that currently refuse connections (see [`prune_stale`]).
#[must_use]
pub fn stale_forwards(dir: &Path, uid: u32) -> Vec<PathBuf> {
    discover(dir, uid).into_iter().filter(|p| probe_listener(p) == Listener::Refused).collect()
}

/// What the mapping needs to know about a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNode {
    /// Parent pid.
    pub ppid: u32,
    /// Owner uid.
    pub uid: u32,
    /// Process title (first `cmdline` entry; sshd sets `sshd-session: user@pts/0`).
    pub title: String,
}

/// Access to `/proc` and to the forward sockets (injectable for tests).
pub trait ProcEnv {
    /// Facts of `pid`, `None` if unreadable.
    fn node(&self, pid: u32) -> Option<ProcNode>;
    /// Pid of the process that created the listening socket at `path` (credentials of the
    /// socket owner as the kernel reports them to a connecting client); `None` if the socket
    /// does not answer.
    fn listener_pid(&self, path: &Path) -> Option<u32>;
}

/// The real system.
#[derive(Debug)]
pub struct RealProcEnv;

impl ProcEnv for RealProcEnv {
    #[cfg(any(windows, target_os = "macos"))]
    fn node(&self, pid: u32) -> Option<ProcNode> {
        let p = crate::peer::ProcessInfo::read(pid).ok()?;
        Some(ProcNode {
            ppid: p.ppid,
            uid: p.uid,
            title: p.cmdline.into_iter().next().unwrap_or_default(),
        })
    }

    #[cfg(windows)]
    fn listener_pid(&self, path: &Path) -> Option<u32> {
        let pipe = open_pipe(path).ok()?;
        crate::peer::PeerCred::from_server_pipe(&pipe)
            .ok()
            .map(|p| p.pid)
            .filter(|p| *p != std::process::id())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[expect(clippy::similar_names, reason = "`pid` and `ppid` are the usual names")]
    fn node(&self, pid: u32) -> Option<ProcNode> {
        let dir = format!("/proc/{pid}");
        let stat = std::fs::read_to_string(format!("{dir}/stat")).ok()?;
        let ppid = crate::peer::parse_stat(&stat).ok()?.ppid;
        let uid = std::fs::metadata(&dir).ok()?.uid();
        let title = std::fs::read(format!("{dir}/cmdline")).ok().map_or_default(|b| {
            let first = b.split(|&c| c == 0).next().unwrap_or_default();
            String::from_utf8_lossy(first).into_owned()
        });
        Some(ProcNode { ppid, uid, title })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn listener_pid(&self, path: &Path) -> Option<u32> {
        let s = std::os::unix::net::UnixStream::connect(path).ok()?;
        crate::peer::PeerCred::from_socket(&s)
            .ok()
            .map(|p| p.pid)
            .filter(|p| *p != std::process::id())
    }

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    fn listener_pid(&self, _path: &Path) -> Option<u32> {
        None
    }
}

/// True if `n` is the unprivileged session process of an ssh login of user `uid`
/// (`sshd: user@pts/0`, `sshd-session: user@notty`; not the root `[priv]` process).
#[must_use]
pub fn is_sshd_session(n: &ProcNode, uid: u32) -> bool {
    n.uid == uid && n.title.starts_with("sshd") && !n.title.contains("[priv]")
}

/// Nearest ancestor of `pid` (including `pid`) that is the sshd session process of `uid`.
pub fn find_sshd_session(env: &dyn ProcEnv, pid: u32, uid: u32) -> Option<u32> {
    let mut cur = pid;
    for _ in 0..crate::peer::MAX_CHAIN_DEPTH {
        if cur == 0 {
            break;
        }
        let n = env.node(cur)?;
        if is_sshd_session(&n, uid) {
            return Some(cur);
        }
        if cur == 1 {
            break;
        }
        cur = n.ppid;
    }
    None
}

/// Result of [`map_by_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMatch {
    /// Pid of the caller's sshd session process (`None` = the caller is not in an ssh session).
    pub sshd_pid: Option<u32>,
    /// Forward created by that same sshd process, if exactly one.
    pub forward: Option<PathBuf>,
}

/// Maps the caller `pid` to the forward held by its ssh session.
pub fn map_by_session(env: &dyn ProcEnv, pid: u32, uid: u32, forwards: &[PathBuf]) -> SessionMatch {
    let Some(sshd) = find_sshd_session(env, pid, uid) else {
        return SessionMatch { sshd_pid: None, forward: None };
    };
    let mut held = forwards.iter().filter(|f| env.listener_pid(f) == Some(sshd));
    let first = held.next().cloned();
    // Two forwards of one session are ambiguous.
    let forward = if held.next().is_some() { None } else { first };
    SessionMatch { sshd_pid: Some(sshd), forward }
}

/// Message for a caller whose desktop cannot be determined. `live` lists `(desktop name,
/// forward path)`; no secrets.
#[must_use]
pub fn ambiguous_message(live: &[(String, PathBuf)]) -> String {
    let mut m = String::from(
        "cannot tell which desktop this request belongs to; run inside the SSH session or set SESA_UPSTREAM=<path>",
    );
    if live.is_empty() {
        m.push_str(" (no live forward found)");
    } else {
        m.push_str("; live forwards: ");
        let l: Vec<String> = live.iter().map(|(n, p)| format!("{n} ({})", p.display())).collect();
        m.push_str(&l.join(", "));
    }
    m
}

/// True if `id` is usable as a desktop id in a file name.
#[must_use]
pub fn valid_desktop_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Directory with the per-desktop relay keys.
#[must_use]
pub fn relays_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("relays")
}

/// Key file of the pairing with desktop `desktop_id`; `None` for an unusable id.
#[must_use]
pub fn relay_key_path(config_dir: &Path, desktop_id: &str) -> Option<PathBuf> {
    valid_desktop_id(desktop_id).then(|| relays_dir(config_dir).join(format!("{desktop_id}.key")))
}

/// The key file of the single-desktop layout before ADR 0018.
#[must_use]
pub fn legacy_key_path(config_dir: &Path) -> PathBuf {
    config_dir.join("relay.key")
}

/// Moves the legacy `relay.key` to `relays/<desktop_id>.key` (mode and content unchanged).
/// Returns `Ok(false)` if there is nothing to move or the target exists.
///
/// # Errors
/// If the directory cannot be prepared or the key cannot be moved.
pub fn migrate_legacy_key(config_dir: &Path, desktop_id: &str) -> std::io::Result<bool> {
    let old = legacy_key_path(config_dir);
    let Some(new) = relay_key_path(config_dir, desktop_id) else {
        return Ok(false);
    };
    if !old.is_file() || new.exists() {
        return Ok(false);
    }
    ensure_private_dir(&relays_dir(config_dir))?;
    std::fs::rename(&old, &new)?;
    Ok(true)
}

/// Creates `dir` private to the user (mode 0700) and tightens an existing one.
///
/// # Errors
/// If the directory cannot be created or restricted.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    sesa_platform::fs::create_private_dir_all(dir)?;
    sesa_platform::fs::set_private(dir)
}

/// The key files of all desktops: `(desktop id, path)` from `relays/*.key`, sorted.
#[must_use]
pub fn list_relay_keys(config_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(relays_dir(config_dir)) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = rd
        .filter_map(std::result::Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_str()?.strip_suffix(".key")?.to_owned();
            valid_desktop_id(&name).then(|| (name, e.path()))
        })
        .collect();
    out.sort();
    out
}

#[cfg(all(test, windows))]
#[expect(clippy::assert_is_empty, reason = "emptiness is what these tests state")]
mod windows_tests {
    use super::*;

    #[test]
    fn private_dirs_keys_and_probe() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("fwd");
        ensure_forward_dir(&d, 0).unwrap();
        assert!(discover(&d, 0).is_empty());
        std::fs::write(legacy_key_path(t.path()), "dummy").unwrap();
        assert!(migrate_legacy_key(t.path(), "desk").unwrap());
        sesa_platform::fs::check_private(&relays_dir(t.path())).unwrap();
        assert_eq!(list_relay_keys(t.path()).len(), 1);
        assert_eq!(probe_listener(&d.join("upstream-x.sock")), Listener::Unknown);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::net::UnixListener;

    const UID: u32 = 1001;

    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn private_dir() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        t
    }

    #[test]
    fn prune_removes_only_stale_sockets() {
        let t = private_dir();
        let d = t.path();
        let live_path = d.join("upstream-live.sock");
        let _live = UnixListener::bind(&live_path).unwrap();
        let stale_path = d.join("upstream-stale.sock");
        drop(UnixListener::bind(&stale_path).unwrap());
        assert!(stale_path.exists());
        let regular = d.join("upstream-regular.sock");
        std::fs::write(&regular, b"x").unwrap();
        let target = d.join("target.sock");
        drop(UnixListener::bind(&target).unwrap());
        let link = d.join("upstream-link.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let other = d.join("other-stale.sock");
        drop(UnixListener::bind(&other).unwrap());

        assert_eq!(stale_forwards(d, own_uid()), vec![stale_path.clone()]);
        let (removed, failed) = prune_stale(d, own_uid());
        assert_eq!(removed, vec![stale_path.clone()]);
        assert_eq!(failed, [] as [std::path::PathBuf; 0]);
        assert!(!stale_path.exists());
        assert!(live_path.exists());
        assert!(regular.exists());
        assert!(std::fs::symlink_metadata(&link).is_ok());
        assert!(target.exists());
        assert!(other.exists());
        // Second run: nothing left to do.
        assert_eq!(prune_stale(d, own_uid()).0, [] as [std::path::PathBuf; 0]);
    }

    #[test]
    fn prune_refuses_foreign_uid_and_bad_dir() {
        let t = private_dir();
        let stale = t.path().join("upstream-stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        // Another uid owns nothing here: nothing is removed.
        assert_eq!(prune_stale(t.path(), own_uid() + 1).0, [] as [std::path::PathBuf; 0]);
        assert!(stale.exists());
        // A directory open to others is not used.
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(prune_stale(t.path(), own_uid()).0, [] as [std::path::PathBuf; 0]);
        assert!(stale.exists());
    }

    #[test]
    fn probe_listener_states() {
        let t = private_dir();
        let p = t.path().join("s.sock");
        let l = UnixListener::bind(&p).unwrap();
        assert_eq!(probe_listener(&p), Listener::Alive);
        drop(l);
        assert_eq!(probe_listener(&p), Listener::Refused);
        assert_eq!(probe_listener(&t.path().join("missing")), Listener::Unknown);
    }

    #[derive(Default)]
    struct Fake {
        procs: HashMap<u32, ProcNode>,
        listeners: HashMap<PathBuf, u32>,
    }

    impl Fake {
        #[expect(clippy::similar_names, reason = "`pid` and `ppid` are the usual names")]
        fn add(&mut self, pid: u32, ppid: u32, uid: u32, title: &str) {
            self.procs.insert(pid, ProcNode { ppid, uid, title: title.to_owned() });
        }
    }

    impl ProcEnv for Fake {
        fn node(&self, pid: u32) -> Option<ProcNode> {
            self.procs.get(&pid).cloned()
        }
        fn listener_pid(&self, path: &Path) -> Option<u32> {
            self.listeners.get(path).copied()
        }
    }

    /// Two admins on one account: sessions 200 (`pts/0`) and 300 (`pts/1`) under the root
    /// `[priv]` processes, shells and agents below them.
    fn two_sessions() -> (Fake, Vec<PathBuf>) {
        let mut f = Fake::default();
        f.add(1, 0, 0, "/sbin/init");
        f.add(100, 1, 0, "sshd: /usr/sbin/sshd -D [listener]");
        f.add(199, 100, 0, "sshd-session: alice [priv]");
        f.add(200, 199, UID, "sshd-session: alice@pts/0");
        f.add(210, 200, UID, "-bash");
        f.add(211, 210, UID, "sesa run");
        f.add(299, 100, 0, "sshd-session: alice [priv]");
        f.add(300, 299, UID, "sshd-session: alice@pts/1");
        f.add(310, 300, UID, "-bash");
        f.add(311, 310, UID, "tmux");
        f.add(312, 311, UID, "claude");
        // a process outside any ssh session (tmux server that outlived its login)
        f.add(400, 1, UID, "tmux: server");
        f.add(401, 400, UID, "sesa mcp");
        let a = PathBuf::from("/tmp/sesa-alice/upstream-aaa.sock");
        let b = PathBuf::from("/tmp/sesa-alice/upstream-bbb.sock");
        f.listeners.insert(a.clone(), 200);
        f.listeners.insert(b.clone(), 300);
        (f, vec![a, b])
    }

    #[test]
    fn session_ancestry_picks_the_forward_of_the_own_session() {
        let (f, fw) = two_sessions();
        let m = map_by_session(&f, 211, UID, &fw);
        assert_eq!(m.sshd_pid, Some(200));
        assert_eq!(m.forward.as_ref(), Some(&fw[0]));
        let m = map_by_session(&f, 312, UID, &fw);
        assert_eq!((m.sshd_pid, m.forward.as_ref()), (Some(300), Some(&fw[1])));
        // the sshd process itself and its direct child shell
        assert_eq!(map_by_session(&f, 200, UID, &fw).forward.as_ref(), Some(&fw[0]));
        assert_eq!(map_by_session(&f, 310, UID, &fw).forward.as_ref(), Some(&fw[1]));
    }

    #[test]
    fn no_session_means_no_match() {
        let (f, fw) = two_sessions();
        let m = map_by_session(&f, 401, UID, &fw);
        assert_eq!(m.sshd_pid, None);
        assert_eq!(m.forward, None);
        // unknown pid
        assert_eq!(map_by_session(&f, 9999, UID, &fw).sshd_pid, None);
    }

    #[test]
    fn session_without_its_own_forward_has_no_forward() {
        let (mut f, fw) = two_sessions();
        // a third login without -R, and a forward held by a separate `ssh -N` connection
        f.add(500, 199, UID, "sshd-session: alice@pts/2");
        f.add(510, 500, UID, "-bash");
        f.add(600, 100, UID, "sshd-session: alice");
        let mut fw = fw;
        let c = PathBuf::from("/tmp/sesa-alice/upstream-ccc.sock");
        f.listeners.insert(c.clone(), 600);
        fw.push(c);
        let m = map_by_session(&f, 510, UID, &fw);
        assert_eq!(m.sshd_pid, Some(500));
        assert_eq!(m.forward, None);
    }

    #[test]
    fn two_forwards_of_one_session_are_ambiguous_and_other_uids_ignored() {
        let (mut f, mut fw) = two_sessions();
        let d = PathBuf::from("/tmp/sesa-alice/upstream-ddd.sock");
        f.listeners.insert(d.clone(), 200);
        fw.push(d);
        assert_eq!(map_by_session(&f, 211, UID, &fw).forward, None);
        // a process that merely looks like sshd but belongs to another uid is no session
        let mut g = Fake::default();
        g.add(1, 0, 0, "init");
        g.add(2, 1, 4242, "sshd-session: mallory@pts/9");
        g.add(3, 2, UID, "sesa");
        assert_eq!(find_sshd_session(&g, 3, UID), None);
        // the root [priv] process is not the session either
        assert!(!is_sshd_session(
            &ProcNode { ppid: 1, uid: UID, title: "sshd: alice [priv]".into() },
            UID
        ));
    }

    #[test]
    fn old_openssh_title_is_recognised() {
        let n = ProcNode { ppid: 1, uid: UID, title: "sshd: alice@pts/3".into() };
        assert!(is_sshd_session(&n, UID));
    }

    #[test]
    fn ambiguous_message_lists_forwards_without_secrets() {
        let m = ambiguous_message(&[
            ("laptop-a".into(), "/tmp/sesa-x/upstream-1.sock".into()),
            ("laptop-b".into(), "/tmp/sesa-x/upstream-2.sock".into()),
        ]);
        assert!(m.starts_with("cannot tell which desktop this request belongs to"));
        assert!(m.contains("SESA_UPSTREAM=<path>"));
        assert!(m.contains("laptop-a (/tmp/sesa-x/upstream-1.sock)"));
        assert!(ambiguous_message(&[]).contains("no live forward"));
    }

    fn own_uid() -> u32 {
        sesa_platform::user::current_uid()
    }

    #[test]
    fn documented_remote_forward_matches_the_default_directory() {
        let p = expand_example(RECOMMENDED_REMOTE_FORWARD, "alice", "0123abcd");
        let p = PathBuf::from(p);
        assert_eq!(p, Path::new("/tmp/sesa-alice/upstream-0123abcd.sock"));
        assert!(is_in_forward_dir(&p, &default_forward_dir("alice")));
        assert!(!is_in_forward_dir(&p, &default_forward_dir("bob")));
        // the recommended path does not mention a uid
        assert!(!RECOMMENDED_REMOTE_FORWARD.contains("run/user"));
    }

    #[test]
    fn forward_names_and_paths_are_restricted() {
        assert!(is_forward_name("upstream-abc.sock"));
        assert!(!is_forward_name("upstream-.sock"));
        assert!(!is_forward_name("upstream.sock"));
        assert!(!is_forward_name("other-abc.sock"));
        let dir = Path::new("/tmp/sesa-a");
        assert!(is_in_forward_dir(&dir.join("upstream-x.sock"), dir));
        assert!(!is_in_forward_dir(Path::new("/tmp/sesa-a/sub/upstream-x.sock"), dir));
        assert!(!is_in_forward_dir(Path::new("/tmp/sesa-a/../upstream-x.sock"), dir));
        assert!(!is_in_forward_dir(Path::new("/etc/upstream-x.sock"), dir));
        assert!(!is_in_forward_dir(&dir.join("passwd"), dir));
    }

    #[test]
    fn directory_validation_checks_owner_and_mode() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("fw");
        // created with 0700 when missing
        ensure_forward_dir(&d, own_uid()).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        // group/other access is refused
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = validate_forward_dir(&d, own_uid()).unwrap_err();
        assert!(e.contains("must not be accessible by group/others"), "{e}");
        assert_eq!(discover(&d, own_uid()), [] as [std::path::PathBuf; 0]);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        // another owner is refused
        let e = validate_forward_dir(&d, own_uid() + 1).unwrap_err();
        assert!(e.contains("belongs to another user"), "{e}");
        // a symlink to a good directory is refused
        let l = t.path().join("link");
        std::os::unix::fs::symlink(&d, &l).unwrap();
        assert!(validate_forward_dir(&l, own_uid()).is_err());
        // missing
        assert!(validate_forward_dir(&t.path().join("none"), own_uid()).is_err());
    }

    #[test]
    fn discovery_lists_only_forward_sockets() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("fw");
        ensure_forward_dir(&d, own_uid()).unwrap();
        let _a = UnixListener::bind(d.join("upstream-b.sock")).unwrap();
        let _b = UnixListener::bind(d.join("upstream-a.sock")).unwrap();
        let _c = UnixListener::bind(d.join("other.sock")).unwrap();
        std::fs::write(d.join("upstream-file.sock"), b"x").unwrap();
        std::os::unix::fs::symlink(d.join("upstream-a.sock"), d.join("upstream-link.sock"))
            .unwrap();
        let found = discover(&d, own_uid());
        assert_eq!(found, vec![d.join("upstream-a.sock"), d.join("upstream-b.sock")]);
        // sockets of another owner are not listed
        assert_eq!(discover(&d, own_uid() + 1), [] as [std::path::PathBuf; 0]);
    }

    #[test]
    fn key_paths_and_migration() {
        let t = tempfile::tempdir().unwrap();
        let c = t.path();
        assert_eq!(relay_key_path(c, "desk-1").unwrap(), c.join("relays/desk-1.key"));
        assert!(relay_key_path(c, "../x").is_none());
        assert!(relay_key_path(c, "").is_none());
        assert!(!valid_desktop_id("a/b"));
        // nothing to migrate
        assert!(!migrate_legacy_key(c, "desk-1").unwrap());
        std::fs::write(legacy_key_path(c), b"seed\n").unwrap();
        std::fs::set_permissions(legacy_key_path(c), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        assert!(migrate_legacy_key(c, "desk-1").unwrap());
        assert!(!legacy_key_path(c).exists());
        let new = relay_key_path(c, "desk-1").unwrap();
        assert_eq!(std::fs::read(&new).unwrap(), b"seed\n");
        assert_eq!(std::fs::metadata(&new).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(relays_dir(c)).unwrap().permissions().mode() & 0o777, 0o700);
        // an existing target is never overwritten
        std::fs::write(legacy_key_path(c), b"other\n").unwrap();
        assert!(!migrate_legacy_key(c, "desk-1").unwrap());
        assert_eq!(std::fs::read(&new).unwrap(), b"seed\n");
        assert_eq!(list_relay_keys(c), vec![("desk-1".to_owned(), new)]);
    }
}
