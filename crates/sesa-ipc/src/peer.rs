//! Peer identification over Unix domain sockets (Linux, macOS) or named pipes (Windows) and
//! process tree analysis.
//!
//! The results serve as a binding and for display, **not** as sole
//! authentication (see `docs/spikes/spike-b-peer-identification.md`).
//! `/proc/<pid>/environ` (the environment block on Windows) is deliberately never read.

use std::io;
#[cfg(all(unix, not(target_os = "macos")))]
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;

/// Error of the peer identification.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    /// Platform is not (yet) supported.
    #[error("peer identification is not supported on this platform")]
    Unsupported,
    /// I/O error (socket option, `/proc`).
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// `/proc/<pid>/stat` could not be parsed.
    #[error("invalid stat format: {0}")]
    Parse(String),
}

impl PeerError {
    /// The peer already closed its end (`ENOTCONN`): macOS answers the socket options with that
    /// when a client connects and closes at once (a liveness probe); Linux still reports the
    /// credentials. Not worth a warning.
    #[must_use]
    #[cfg_attr(not(unix), expect(clippy::missing_const_for_fn, reason = "const only off Unix"))]
    pub fn is_peer_gone(&self) -> bool {
        #[cfg(unix)]
        return matches!(self, Self::Io(e) if e.raw_os_error() == Some(libc::ENOTCONN));
        #[cfg(not(unix))]
        false
    }
}

/// Logs a failed peer identification of an accepted connection: at debug level if the peer is
/// already gone ([`PeerError::is_peer_gone`]), else as a warning. `what` names the socket.
pub fn log_failure(what: &str, e: &PeerError) {
    if e.is_peer_gone() {
        tracing::debug!(
            "{what}peer identification skipped: the client already closed the connection"
        );
    } else {
        tracing::warn!("{what}peer identification failed: {e}");
    }
}

/// Credentials of the peer of a Unix socket or named pipe.
#[derive(Debug)]
pub struct PeerCred {
    /// Peer process id.
    pub pid: u32,
    /// Uid; on Windows [`sesa_platform::user::UserId::numeric`] of the token user (compare
    /// [`PeerCred::user`] or use [`PeerCred::is_current_user`] for decisions).
    pub uid: u32,
    /// Gid; 0 on Windows.
    pub gid: u32,
    /// Stable process handle (`SO_PEERPIDFD`, Linux >= 6.5), if available.
    #[cfg(all(unix, not(target_os = "macos")))]
    pub pidfd: Option<OwnedFd>,
    /// Audit token of the peer (`LOCAL_PEERTOKEN`): pid (word 5) and pid version (word 7),
    /// against pid reuse and for code-signature checks.
    #[cfg(target_os = "macos")]
    pub audit_token: Option<[u32; 8]>,
    /// Start time of the peer at accept time, as [`ProcessInfo::start_time_ticks`].
    #[cfg(target_os = "macos")]
    start: Option<u64>,
    /// SID of the token user.
    #[cfg(windows)]
    pub user: sesa_platform::user::UserId,
    /// Process handle opened at accept time; it keeps the pid from being reused.
    #[cfg(windows)]
    pub process: Option<std::os::windows::io::OwnedHandle>,
}

/// Information about a process from `/proc/<pid>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Owner uid.
    pub uid: u32,
    /// Executable, if readable.
    pub exe: Option<PathBuf>,
    /// Command line arguments.
    pub cmdline: Vec<String>,
    /// Working directory, if readable.
    pub cwd: Option<PathBuf>,
    /// Start time in clock ticks since boot (stat field 22), on Windows the creation FILETIME,
    /// on macOS microseconds since the epoch; protection against PID reuse.
    pub start_time_ticks: u64,
}

/// Relevant fields from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatFields {
    /// Parent process id.
    pub ppid: u32,
    /// Clock ticks since boot.
    pub start_time_ticks: u64,
}

/// Parses `/proc/<pid>/stat`. `comm` (field 2) may contain spaces and parentheses,
/// so the line is split after the **last** `)`.
///
/// # Errors
/// If the line has no `)`, parent pid or start time.
pub fn parse_stat(stat: &str) -> Result<StatFields, PeerError> {
    let err = |m: &str| PeerError::Parse(m.to_string());
    let rest = &stat[stat.rfind(')').ok_or_else(|| err("no ')'"))? + 1..];
    // rest starts at field 3 (state): field n is at index n-3.
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ppid = f.get(1).and_then(|s| s.parse().ok()).ok_or_else(|| err("ppid"))?;
    let start_time_ticks =
        f.get(19).and_then(|s| s.parse().ok()).ok_or_else(|| err("starttime"))?;
    Ok(StatFields { ppid, start_time_ticks })
}

/// Arguments in the buffer of the macOS sysctl `KERN_PROCARGS2`: `argc`, the path of the
/// executable padded with NULs to a multiple of 8 bytes, then `argc` NUL-terminated arguments,
/// then the environment. **Nothing after the last argument is read.** Empty arguments are
/// dropped, as on Linux.
///
/// The padding is skipped only up to its expected end, so that an empty first argument does
/// not shift an environment variable into the result.
#[cfg(any(target_os = "macos", test))]
fn parse_procargs2(buf: &[u8]) -> Vec<String> {
    let Some((argc, rest)) = buf.split_first_chunk::<4>() else {
        return Vec::new();
    };
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).unwrap_or(0);
    let Some(path_len) = rest.iter().position(|&c| c == 0) else {
        return Vec::new();
    };
    let padded = (path_len + 1).next_multiple_of(8).min(rest.len());
    let mut pos = path_len + 1;
    while pos < padded && rest[pos] == 0 {
        pos += 1;
    }
    let mut found = Vec::new();
    // `argc` may be absurd: the buffer bounds the loop
    for _ in 0..argc {
        let Some(tail) = rest.get(pos..).filter(|t| !t.is_empty()) else {
            break;
        };
        let len = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
        if len > 0 {
            found.push(String::from_utf8_lossy(&tail[..len]).into_owned());
        }
        pos += len + 1;
    }
    found
}

/// Largest `KERN_PROCARGS2` block that is read at all.
#[cfg(any(target_os = "macos", test))]
const PROCARGS_LIMIT: usize = 16 << 20;

/// Buffer size for a `KERN_PROCARGS2` block of which the size query reported `queried` bytes:
/// some room on top, so that a complete block never fills the buffer, but not more than the
/// kernel accepts (`arg_max` plus the leading `argc`). `None` above [`PROCARGS_LIMIT`].
#[cfg(any(target_os = "macos", test))]
fn procargs_capacity(queried: usize, arg_max: usize) -> Option<usize> {
    (queried <= PROCARGS_LIMIT)
        .then(|| (queried + 64).min(arg_max.saturating_add(size_of::<i32>())))
}

/// A `KERN_PROCARGS2` read that fills the buffer may be the tail of a larger block, that is the
/// environment instead of the arguments: it must be discarded.
#[cfg(any(target_os = "macos", test))]
const fn procargs_truncated(len: usize, capacity: usize) -> bool {
    len >= capacity
}

/// Kind of anchor rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    /// Known agent: name matches the exe basename or the argv[0]/argv[1] basename.
    Agent,
    /// Interpreter (`node`, `bun`, `python*`) whose argv[1] contains one of the words.
    Interpreter,
    /// Terminal/multiplexer/login service: the fallback anchor is the process directly below it.
    Terminal,
    /// Shell, only in the Windows defaults: without agent and terminal the outermost shell of the
    /// chain is the anchor (a console window is not an ancestor of its shell there).
    Shell,
}

/// Rule for detecting an anchor process.
///
/// Patterns: exact, `foo*` (prefix) or `*foo*` (contains), each case-sensitive. For processes
/// with a Windows path (drive letter or UNC) names are compared without `.exe` and without regard
/// to case.
/// For [`RuleKind::Interpreter`], `interpreters` are the interpreter patterns and
/// `patterns` are the words that must occur in the script path (argv[1]).
#[derive(Debug, Clone)]
pub struct AnchorRule {
    /// Name shown for a match.
    pub label: String,
    /// How the rule matches.
    pub kind: RuleKind,
    /// Name patterns or script words.
    pub patterns: Vec<String>,
    /// Interpreter name patterns.
    pub interpreters: Vec<String>,
}

impl AnchorRule {
    /// Rule for a known agent binary.
    fn agent(name: &str) -> Self {
        Self {
            label: name.into(),
            kind: RuleKind::Agent,
            patterns: vec![name.into()],
            interpreters: vec![],
        }
    }
    /// Rule for a terminal or login service.
    fn terminal(name: &str) -> Self {
        Self {
            label: name.trim_matches('*').into(),
            kind: RuleKind::Terminal,
            patterns: vec![name.into()],
            interpreters: vec![],
        }
    }

    /// Default rules for known agents and terminals.
    #[must_use]
    pub fn defaults() -> Vec<Self> {
        let agents = ["claude", "codex", "opencode", "gemini", "aider", "goose", "cursor", "code"];
        let mut v: Vec<_> = agents.iter().map(|n| Self::agent(n)).collect();
        v.push(Self {
            label: "script-agent".into(),
            kind: RuleKind::Interpreter,
            patterns: agents.iter().map(std::string::ToString::to_string).collect(),
            interpreters: vec!["node".into(), "bun".into(), "python*".into()],
        });
        for t in [
            "sshd",
            // The tmux server renames itself only on some platforms; on Linux its exe and
            // argv[0] stay `tmux`. A tmux *client* is never an ancestor of a pane process
            // (panes are children of the server), so the exe name alone is safe here.
            "tmux",
            "*-terminal*",
            "konsole",
            "alacritty",
            "kitty",
            "wezterm*",
            "foot",
            "xterm",
        ] {
            v.push(Self::terminal(t));
        }
        // macOS: Terminal.app (`.../MacOS/Terminal`), iTerm2 (`.../MacOS/iTerm2`), Ghostty.
        #[cfg(target_os = "macos")]
        for t in ["Terminal", "iTerm2", "ghostty"] {
            v.push(Self::terminal(t));
        }
        #[cfg(windows)]
        {
            // `explorer` starts the user's programs, like the login service on Linux.
            for t in ["windowsterminal", "openconsole", "conhost", "mintty", "explorer"] {
                v.push(Self::terminal(t));
            }
            for t in ["pwsh", "powershell", "cmd", "bash"] {
                v.push(Self {
                    label: t.into(),
                    kind: RuleKind::Shell,
                    patterns: vec![t.into()],
                    interpreters: vec![],
                });
            }
        }
        v
    }
}

/// Matches the pattern syntax of [`AnchorRule`].
fn pat_match(pat: &str, s: &str) -> bool {
    match (pat.strip_prefix('*'), pat.strip_suffix('*')) {
        (Some(_), Some(_)) if pat.len() > 1 => s.contains(&pat[1..pat.len() - 1]),
        (_, Some(p)) => s.starts_with(p),
        _ => s == pat,
    }
}

/// `C:\...` or `\\server\...`. No Linux path has this shape.
fn is_windows_path(s: &str) -> bool {
    matches!(s.as_bytes(), [d, b':', b'\\' | b'/', ..] if d.is_ascii_alphabetic())
        || s.starts_with(r"\\")
}

/// The process runs on Windows, judged by the shape of its paths.
fn windows_style(p: &ProcessInfo) -> bool {
    p.exe.as_ref().is_some_and(|e| is_windows_path(&e.to_string_lossy()))
        || p.cmdline.first().is_some_and(|a| is_windows_path(a))
}

/// The path separators of the platform.
const fn separators(windows: bool) -> &'static [char] {
    if windows { &['/', '\\'] } else { &['/'] }
}

/// Last path component; Windows: lower case without `.exe`.
fn basename(s: &str, windows: bool) -> String {
    let b = s.rsplit(separators(windows)).next().unwrap_or(s);
    if !windows {
        return b.to_owned();
    }
    let b = b.to_lowercase();
    b.strip_suffix(".exe").map_or_else(|| b.clone(), str::to_owned)
}

/// Name of a versioned install path `.../<name>/versions/<version>` (the native installer
/// layout of Claude Code, e.g. `~/.local/share/claude/versions/2.1.357`). Deliberately only
/// this shape: arbitrary path components would make `/home/x/code/...` look like `code`.
fn versioned_name(path: &str, windows: bool) -> Option<String> {
    let mut it = path.rsplit(separators(windows));
    let version = it.next()?;
    let dir = it.next()?;
    let name = it.next()?;
    let is_versions = dir == "versions" || (windows && dir.eq_ignore_ascii_case("versions"));
    (is_versions && !version.is_empty() && !name.is_empty())
        .then(|| if windows { name.to_lowercase() } else { name.to_owned() })
}

/// Candidate names of a process: exe basename, argv[0] basename, first token of argv[0],
/// plus the program name of a versioned install path (see [`versioned_name`]).
fn names(p: &ProcessInfo) -> Vec<String> {
    let w = windows_style(p);
    let mut v = Vec::new();
    if let Some(e) = &p.exe {
        let e = e.to_string_lossy();
        v.push(basename(&e, w));
        v.extend(versioned_name(&e, w));
    }
    if let Some(a0) = p.cmdline.first() {
        v.push(basename(a0, w));
        v.extend(versioned_name(a0, w));
        // Process titles (`sshd: ...`) are a Unix thing; `C:\Program Files\...` must not split.
        if !w && let Some(t) = a0.split_whitespace().next() {
            v.push(basename(t.trim_end_matches(':'), w));
        }
    }
    v
}

/// Whether the process satisfies the rule.
fn matches_rule(p: &ProcessInfo, r: &AnchorRule) -> bool {
    let n = names(p);
    let w = windows_style(p);
    match r.kind {
        RuleKind::Agent => {
            let mut cand = n;
            if let Some(a1) = p.cmdline.get(1) {
                cand.push(basename(a1, w));
            }
            cand.iter().any(|c| r.patterns.iter().any(|pt| pat_match(pt, c)))
        }
        RuleKind::Interpreter => {
            let is_interp = n.iter().any(|c| r.interpreters.iter().any(|pt| pat_match(pt, c)));
            let script = p.cmdline.get(1).map(|s| s.to_lowercase());
            is_interp && script.is_some_and(|s| r.patterns.iter().any(|w| s.contains(w.as_str())))
        }
        RuleKind::Terminal | RuleKind::Shell => {
            n.iter().any(|c| r.patterns.iter().any(|pt| pat_match(pt, c)))
        }
    }
}

/// Finds the anchor in a chain (`chain[0]` = peer, then upward to the parents).
///
/// 1. Nearest agent (agent/interpreter rule) from the peer upward.
/// 2. Otherwise: first terminal in the chain; the anchor is the process directly below it
///    (index - 1). If the peer itself is the terminal, there is no anchor.
/// 3. Otherwise (Windows defaults): the outermost shell.
#[must_use]
pub fn find_anchor(chain: &[ProcessInfo], known: &[AnchorRule]) -> Option<usize> {
    let rules = |kinds: &'static [RuleKind]| known.iter().filter(move |r| kinds.contains(&r.kind));
    let hit =
        |p: &ProcessInfo, kinds: &'static [RuleKind]| rules(kinds).any(|r| matches_rule(p, r));
    if let Some(i) = chain.iter().position(|p| hit(p, &[RuleKind::Agent, RuleKind::Interpreter])) {
        return Some(i);
    }
    match chain.iter().position(|p| hit(p, &[RuleKind::Terminal])) {
        Some(t) => t.checked_sub(1),
        None => chain.iter().rposition(|p| hit(p, &[RuleKind::Shell])),
    }
}

/// Label of the first matching rule for a process (display only).
#[must_use]
pub fn anchor_label(p: &ProcessInfo, known: &[AnchorRule]) -> Option<String> {
    known.iter().find(|r| matches_rule(p, r)).map(|r| r.label.clone())
}

/// Maximum depth of [`process_chain`].
pub const MAX_CHAIN_DEPTH: usize = 32;

/// Linux implementation.
#[cfg(target_os = "linux")]
mod linux {
    use super::{
        AsFd, OwnedFd, PeerCred, PeerError, ProcessInfo, io, parse_stat, verify_same_process,
    };
    use std::fs;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;

    /// `SO_PEERPIDFD` (Linux >= 6.5); the libc crate has no guaranteed constant (yet).
    const SO_PEERPIDFD: libc::c_int = 77;

    impl PeerCred {
        /// Determines the credentials of the peer of a connected Unix socket.
        ///
        /// # Errors
        /// If the socket options or the pidfd cannot be read.
        #[expect(unsafe_code, reason = "std has no access to peer credentials")]
        #[expect(clippy::cast_sign_loss, reason = "the kernel reports a non-negative pid")]
        #[expect(clippy::cast_possible_truncation, reason = "the size of a small C struct")]
        pub fn from_socket<S: AsFd>(sock: &S) -> Result<Self, PeerError> {
            let fd = sock.as_fd().as_raw_fd();
            let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
            let mut len = size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: cred/len point to valid memory of the right size; fd is open.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut cred).cast(),
                    &raw mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error().into());
            }
            let pidfd = peer_pidfd(fd)?;
            Ok(Self { pid: cred.pid as u32, uid: cred.uid, gid: cred.gid, pidfd })
        }

        /// The peer runs with the same effective uid as this process.
        #[must_use]
        pub fn is_current_user(&self) -> bool {
            self.uid == sesa_platform::user::current_uid()
        }

        /// Process is still alive (meaningful only with a pidfd; otherwise `true`).
        #[must_use]
        #[expect(unsafe_code, reason = "std cannot poll or signal a pidfd")]
        pub fn is_alive(&self) -> bool {
            let Some(fd) = &self.pidfd else { return true };
            let raw = fd.as_raw_fd();
            let mut p = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
            // SAFETY: p is a valid pollfd, count 1, timeout 0.
            let n = unsafe { libc::poll(&raw mut p, 1, 0) };
            if n > 0 && p.revents & libc::POLLIN != 0 {
                return false; // pidfd readable = process exited
            }
            // SAFETY: Signal 0 only checks existence; siginfo = NULL.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    raw,
                    0,
                    std::ptr::null::<libc::c_void>(),
                    0,
                )
            };
            !(rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH))
        }

        /// Checks that `info` is still the same process (start time) and alive (pidfd).
        #[must_use]
        pub fn verify(&self, info: &ProcessInfo) -> bool {
            info.pid == self.pid && self.is_alive() && verify_same_process(info)
        }
    }

    /// The pidfd of the peer, `None` where the kernel offers none.
    #[expect(unsafe_code, reason = "std has no access to the peer pidfd")]
    #[expect(clippy::cast_possible_truncation, reason = "the size of a C int")]
    fn peer_pidfd(fd: libc::c_int) -> Result<Option<OwnedFd>, PeerError> {
        let mut pidfd: libc::c_int = -1;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: pidfd/len valid; the kernel writes at most one int.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_PEERPIDFD,
                (&raw mut pidfd).cast(),
                &raw mut len,
            )
        };
        if rc == 0 {
            // SAFETY: the kernel returned a new fd that we own.
            return Ok(Some(unsafe { OwnedFd::from_raw_fd(pidfd) }));
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            // Kernel < 6.5 or socket without pidfd (e.g. peer already exited): continue without pidfd.
            Some(libc::EINVAL | libc::ENOPROTOOPT) => Ok(None),
            _ => Err(e.into()),
        }
    }

    impl ProcessInfo {
        /// Reads `/proc/<pid>/{stat,exe,cmdline,cwd}`; only `stat` is mandatory.
        ///
        /// # Errors
        /// If `/proc/<pid>` cannot be read or `stat` cannot be parsed.
        pub fn read(pid: u32) -> Result<Self, PeerError> {
            let dir = format!("/proc/{pid}");
            let st = parse_stat(&fs::read_to_string(format!("{dir}/stat"))?)?;
            let cmdline = fs::read(format!("{dir}/cmdline")).map_or_default(|b| {
                b.split(|&c| c == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect()
            });
            Ok(Self {
                pid,
                ppid: st.ppid,
                uid: fs::metadata(&dir)?.uid(),
                exe: fs::read_link(format!("{dir}/exe")).ok(),
                cmdline,
                cwd: fs::read_link(format!("{dir}/cwd")).ok(),
                start_time_ticks: st.start_time_ticks,
            })
        }
    }
}

/// Chain `pid`, parents, ... up to PID 1 or [`MAX_CHAIN_DEPTH`] levels.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[must_use]
pub fn process_chain(pid: u32) -> Vec<ProcessInfo> {
    let mut chain = Vec::new();
    let mut cur = pid;
    while chain.len() < MAX_CHAIN_DEPTH && cur != 0 {
        let Ok(info) = ProcessInfo::read(cur) else {
            break;
        };
        let next = info.ppid;
        chain.push(info);
        if cur == 1 {
            break;
        }
        cur = next;
    }
    chain
}

/// Re-reads the process and compares the start time (PID-reuse protection).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[must_use]
pub fn verify_same_process(info: &ProcessInfo) -> bool {
    ProcessInfo::read(info.pid).is_ok_and(|n| n.start_time_ticks == info.start_time_ticks)
}

#[cfg(all(unix, not(target_os = "macos")))]
impl PeerCred {
    /// Credentials of a child process of this one: the daemon's ssh, on whose behalf it takes
    /// the channels of a stdio link (ADR 0040 point 9).
    ///
    /// # Errors
    /// Never on Unix.
    pub fn of_child(pid: u32) -> Result<Self, PeerError> {
        Ok(Self { pid, uid: sesa_platform::user::current_uid(), gid: 0, pidfd: None })
    }
}

#[cfg(windows)]
#[path = "peer_windows.rs"]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{now_filetime, server_pid};
#[cfg(windows)]
pub use windows::{process_chain, standard_handles, verify_same_process};

#[cfg(target_os = "macos")]
#[path = "peer_macos.rs"]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::read_procargs;

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
mod other {
    use super::*;

    impl PeerCred {
        /// Not supported on this platform.
        pub fn from_socket<S: AsFd>(_sock: &S) -> Result<PeerCred, PeerError> {
            Err(PeerError::Unsupported)
        }
        pub fn is_current_user(&self) -> bool {
            false
        }
        pub fn is_alive(&self) -> bool {
            false
        }
        /// Always false here.
        pub fn verify(&self, _info: &ProcessInfo) -> bool {
            false
        }
    }

    impl ProcessInfo {
        /// Not supported on this platform.
        pub fn read(_pid: u32) -> Result<ProcessInfo, PeerError> {
            Err(PeerError::Unsupported)
        }
    }

    /// Always empty here.
    pub fn process_chain(_pid: u32) -> Vec<ProcessInfo> {
        Vec::new()
    }

    /// Always false here.
    pub fn verify_same_process(_info: &ProcessInfo) -> bool {
        false
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub use other::{process_chain, verify_same_process};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_simple() {
        let s = "1234 (bash) S 1 1234 1234 34816 1234 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 100 18446744073709551615";
        let f = parse_stat(s).unwrap();
        assert_eq!(f.ppid, 1);
        assert_eq!(f.start_time_ticks, 987_654);
    }

    #[test]
    fn stat_comm_with_spaces_and_parens() {
        let s = "1234 (a b) c) S 77 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 424242 1 1 0";
        let f = parse_stat(s).unwrap();
        assert_eq!(f.ppid, 77);
        assert_eq!(f.start_time_ticks, 424_242);
    }

    #[test]
    fn stat_invalid() {
        assert!(parse_stat("garbage").is_err());
        assert!(parse_stat("1 (x) S 1 2").is_err());
    }

    fn p(pid: u32, exe: &str, args: &[&str]) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: pid.saturating_sub(1),
            uid: 1000,
            exe: Some(exe.into()),
            cmdline: args.iter().map(std::string::ToString::to_string).collect(),
            cwd: None,
            start_time_ticks: 1,
        }
    }

    /// A `KERN_PROCARGS2` buffer: `argc`, the executable padded to 8 bytes, then `tail`.
    fn procargs(argc: i32, tail: &[u8]) -> Vec<u8> {
        let mut b = argc.to_ne_bytes().to_vec();
        b.extend_from_slice(b"/bin/x\0\0");
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn a_full_procargs_buffer_counts_as_truncated() {
        assert!(!procargs_truncated(99, 100));
        assert!(procargs_truncated(100, 100));
        assert!(procargs_truncated(101, 100));
        assert_eq!(procargs_capacity(1000, 1 << 20), Some(1064));
        assert_eq!(procargs_capacity(1 << 20, 1 << 20), Some((1 << 20) + 4));
        assert_eq!(procargs_capacity(PROCARGS_LIMIT + 1, 1 << 20), None);
    }

    #[test]
    fn procargs2_stops_at_argc() {
        let b = procargs(2, b"x\0-v\0SECRET=1\0");
        assert_eq!(parse_procargs2(&b), ["x", "-v"]);
        assert_eq!(parse_procargs2(&procargs(0, b"SECRET=1\0")), [] as [String; 0]);
        assert_eq!(parse_procargs2(&procargs(-1, b"SECRET=1\0")), [] as [String; 0]);
    }

    #[test]
    fn procargs2_empty_arguments_do_not_reveal_the_environment() {
        assert_eq!(parse_procargs2(&procargs(2, b"\0-v\0SECRET=1\0")), ["-v"]);
        assert_eq!(parse_procargs2(&procargs(1, b"\0SECRET=1\0")), [] as [String; 0]);
    }

    #[test]
    fn procargs2_broken_buffers() {
        assert_eq!(parse_procargs2(&[]), [] as [String; 0]);
        assert_eq!(parse_procargs2(&[1, 0]), [] as [String; 0]);
        assert_eq!(parse_procargs2(&1i32.to_ne_bytes()), [] as [String; 0]);
        let mut no_nul = 1i32.to_ne_bytes().to_vec();
        no_nul.extend_from_slice(b"/bin/x");
        assert_eq!(parse_procargs2(&no_nul), [] as [String; 0]);
        assert_eq!(parse_procargs2(&procargs(3, b"x\0-lon")), ["x", "-lon"]);
        assert_eq!(parse_procargs2(&procargs(i32::MAX, b"x\0")), ["x"]);
        let full = procargs(2, b"x\0y\0");
        for n in 0..full.len() {
            let _ = parse_procargs2(&full[..n]);
        }
    }

    #[test]
    fn anchor_agent_by_exe_and_argv() {
        let r = AnchorRule::defaults();
        let c = vec![
            p(5, "/usr/bin/sesa", &["sesa", "get"]),
            p(4, "/bin/bash", &["bash"]),
            p(3, "/home/u/.local/bin/claude", &["claude"]),
            p(2, "/usr/bin/konsole", &["konsole"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(2));
        let c = vec![
            p(3, "/usr/bin/sesa", &["sesa"]),
            p(2, "/usr/bin/node", &["node", "/opt/codex/bin/codex.js"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(1));
    }

    #[test]
    fn anchor_interpreter_script() {
        let r = AnchorRule::defaults();
        let c = vec![
            p(3, "/usr/bin/sesa", &["sesa"]),
            p(2, "/usr/bin/python3.12", &["python3", "/x/aider-wrapper.py"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(1));
        let c = vec![
            p(3, "/usr/bin/sesa", &["sesa"]),
            p(2, "/usr/bin/python3", &["python3", "/x/backup.py"]),
        ];
        assert_eq!(find_anchor(&c, &r), None);
    }

    #[test]
    fn anchor_terminal_fallback() {
        let r = AnchorRule::defaults();
        let c = vec![
            p(5, "/usr/bin/sesa", &["sesa"]),
            p(4, "/usr/bin/make", &["make"]),
            p(3, "/bin/zsh", &["zsh"]),
            p(2, "/usr/bin/kitty", &["kitty"]),
            p(1, "/sbin/init", &["init"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(2)); // zsh directly below kitty
        let c = vec![
            p(3, "/usr/bin/sesa", &["sesa"]),
            p(2, "/usr/bin/sshd-session", &["sshd-session: u@pts/0"]),
        ];
        assert_eq!(find_anchor(&c, &r), None); // sshd-session is not sshd
        let c = vec![p(3, "/bin/bash", &["bash"]), p(2, "/usr/sbin/sshd", &["sshd: u@pts/0"])];
        assert_eq!(find_anchor(&c, &r), Some(0));
        let c = vec![p(3, "/bin/bash", &["bash"]), p(2, "/usr/bin/tmux", &["tmux: server"])];
        assert_eq!(find_anchor(&c, &r), Some(0));
        let c = vec![
            p(3, "/bin/bash", &["bash"]),
            p(2, "/usr/bin/gnome-terminal-server", &["gnome-terminal-server"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(0));
    }

    #[test]
    fn anchor_versioned_claude_under_tmux() {
        let r = AnchorRule::defaults();
        let v = "/home/u/.local/share/claude/versions/2.1.357";
        let c = vec![
            p(3, "/usr/bin/sesa", &["sesa", "mcp", "--agent", "auto"]),
            p(2, v, &[v, "--resume"]),
            p(1, "/usr/bin/tmux", &["tmux", "new-session", "-A", "-s", "work"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(1));
        assert_eq!(anchor_label(&c[1], &r).as_deref(), Some("claude"));
    }

    #[test]
    fn anchor_windows_paths() {
        let r = AnchorRule::defaults();
        let c = vec![
            p(3, r"C:\x\sesa.exe", &["sesa"]),
            p(2, r"C:\Users\u\.local\bin\Claude.EXE", &["claude"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(1));
        let v = r"C:\Users\u\.local\share\claude\versions\2.1.357";
        assert_eq!(anchor_label(&p(2, v, &[v]), &r).as_deref(), Some("claude"));
        let node = p(
            2,
            r"C:\Program Files\nodejs\node.exe",
            &[
                r"C:\Program Files\nodejs\node.exe",
                r"C:\u\node_modules\@anthropic-ai\claude-code\cli.js",
            ],
        );
        assert_eq!(anchor_label(&node, &r).as_deref(), Some("script-agent"), "{node:?}");
        // A backslash in a Linux file name stays part of the name.
        let linux = p(2, "/tmp/a\\claude", &["x"]);
        assert_eq!(anchor_label(&linux, &r), None);
    }

    #[cfg(windows)]
    #[test]
    fn anchor_windows_terminals_and_shells() {
        let r = AnchorRule::defaults();
        let sys = |pid, exe: &str| p(pid, &format!(r"C:\Windows\{exe}"), &[exe]);
        let me = sys(9, "sesa.exe");
        // Windows Terminal: the process below it.
        let c = [me.clone(), sys(8, "pwsh.exe"), sys(7, "WindowsTerminal.exe")];
        assert_eq!(find_anchor(&c, &r), Some(1));
        // Classic console: conhost is not an ancestor; explorer started the shell.
        let c = [me.clone(), sys(8, "cmd.exe"), sys(7, "explorer.exe")];
        assert_eq!(find_anchor(&c, &r), Some(1));
        // Git Bash.
        let c = [me.clone(), sys(8, "bash.exe"), sys(7, "mintty.exe")];
        assert_eq!(find_anchor(&c, &r), Some(1));
        // The parent of the shell is gone: the outermost shell.
        let c = [me.clone(), sys(8, "cmd.exe"), sys(7, "powershell.exe")];
        assert_eq!(find_anchor(&c, &r), Some(2));
        // An agent wins over everything.
        let c = [me, sys(8, "cmd.exe"), sys(7, "claude.exe"), sys(6, "explorer.exe")];
        assert_eq!(find_anchor(&c, &r), Some(2));
    }

    #[test]
    fn anchor_not_arbitrary_path_component() {
        let r = AnchorRule::defaults();
        let t = p(2, "/home/x/code/project/bin/tool", &["tool"]);
        assert_eq!(anchor_label(&t, &r), None);
        let t = p(2, "/home/x/code/versions", &["versions"]);
        assert_eq!(anchor_label(&t, &r), None);
    }

    #[test]
    fn anchor_tmux_terminal_fallback() {
        let r = AnchorRule::defaults();
        let c = vec![
            p(4, "/usr/bin/sesa", &["sesa"]),
            p(3, "/opt/mytool/run", &["run"]),
            p(2, "/usr/bin/tmux", &["tmux", "new-session", "-A", "-s", "x"]),
        ];
        assert_eq!(find_anchor(&c, &r), Some(1));
    }

    #[test]
    fn anchor_none() {
        let r = AnchorRule::defaults();
        assert_eq!(find_anchor(&[p(2, "/bin/ls", &["ls"])], &r), None);
        assert_eq!(find_anchor(&[], &r), None);
    }
}
