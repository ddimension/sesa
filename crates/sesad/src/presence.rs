//! Approver presence (ADR 0023): classification of approver connections and CLI approver
//! sessions.
//!
//! Every approver connection is classified when it connects:
//!
//! * **GUI**: the peer executable is the installed `sesa-gui` (same file as a configured or
//!   sibling path, compared by device and inode; the file and its directory are not writable by
//!   others; no `LD_PRELOAD`-like variables in the process environment). The GUI is the trusted
//!   approver UI and needs no presence check.
//! * **CLI**: everything else. It needs an approver *session*: a presence check (PIN, master
//!   password, polkit, fingerprint) on a real terminal opens a session that is bound to the
//!   terminal (uid, session id, controlling tty). Requests from other terminals, from processes
//!   without a controlling terminal or from other sessions are refused with `presence_required`.
//!
//! Windows (`presence_windows.rs`): the GUI is compared by volume serial and file index and
//! must not be writable by other users; a "terminal" is the console of the peer (stdin and
//! stdout are console handles, in the daemon's or the active desktop session), and a session is
//! bound to that console and to the outermost ancestor of the peer attached to it (the shell).
//!
//! macOS (`presence_macos.rs`): the same rules with `libproc` and `sysctl` instead of `/proc`.
//! The GUI is recognised by the path of the peer executable (it must be the configured path
//! itself) and the file behind it; loader variables are the `DYLD_*` ones. On top, the running
//! process (by its audit token) must satisfy the code signing requirement of `gui_signature`.
//!
//! Nothing here handles secrets except the PIN / password in transit to the verifier.

#[cfg(all(unix, not(target_os = "macos")))]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;
use sesa_backend::{BackendError, BackendStatus};
use sesa_core::config::{ApproverConfig, CliPresence, PresenceMethod};
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_ipc::peer::PeerCred;
use sesa_ipc::proto::{
    ApproverClassInfo, ApproverPresenceInfo, ApproverReport, ApproverSessionInfo, ErrorCode,
    Request, Response, SecretValue,
};

use crate::quick::{AuthFail, PeerRef};
use crate::transport::Conn;
use crate::{Inner, err};

/// Failed presence attempts per window before further attempts are refused.
pub const MAX_FAILURES: usize = 5;
/// Window of [`MAX_FAILURES`] (also the lock-out time).
pub const FAILURE_WINDOW_SECS: i64 = 300;
/// Open sessions at most (one per terminal).
pub const MAX_SESSIONS: usize = 16;
/// Variables that load code into a process before its own code runs.
#[cfg(not(target_os = "macos"))]
pub const LD_VARS: [&str; 3] = ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"];
/// Variables that load code into a process before its own code runs.
#[cfg(target_os = "macos")]
pub const LD_VARS: [&str; 9] = DYLD_VARS;
/// The variables of `dyld` (macOS) that change which code a process loads.
#[cfg(any(target_os = "macos", test))]
const DYLD_VARS: [&str; 9] = [
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_VERSIONED_LIBRARY_PATH",
    "DYLD_VERSIONED_FRAMEWORK_PATH",
    "DYLD_IMAGE_SUFFIX",
    "DYLD_ROOT_PATH",
];

/// How an approver connection was classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The installed `sesa-gui`; remembered by the (device, inode) of its executable.
    Gui {
        /// Device of the executable.
        dev: u64,
        /// Its inode.
        ino: u64,
    },
    /// Any other local client.
    Cli,
    /// A remote approver on a hub's approver socket (ADR 0028): the human was checked on the
    /// desktop that holds the key.
    Remote,
}

impl Class {
    /// The class as reported to clients, without the identity details.
    #[must_use]
    pub const fn info(self) -> ApproverClassInfo {
        match self {
            Self::Gui { .. } => ApproverClassInfo::Gui,
            Self::Cli => ApproverClassInfo::Cli,
            Self::Remote => ApproverClassInfo::Remote,
        }
    }
}

/// Identity of a terminal session: the owner, the session id and the controlling terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermId {
    /// Owner.
    pub uid: u32,
    /// Session id.
    pub sid: u32,
    /// Controlling terminal number.
    pub tty_nr: u64,
}

/// Terminal facts of a process (`/proc/<pid>/stat`; macOS: `getsid` and `proc_bsdinfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcTerm {
    /// Session id.
    pub sid: u32,
    /// Controlling terminal number, `0` if there is none. Linux: the `tty_nr` encoding of
    /// `/proc`; macOS: the device number (`dev_t`).
    pub tty_nr: u64,
    /// Start time, guards against pid reuse. Linux: clock ticks since boot; macOS:
    /// microseconds since the epoch; Windows: the creation `FILETIME`.
    pub start_ticks: u64,
}

#[cfg(all(unix, not(target_os = "macos")))]
/// Parses `/proc/<pid>/stat` (session id, controlling tty, start time).
#[must_use]
pub fn parse_term(stat: &str) -> Option<ProcTerm> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // rest starts at field 3 (state): field n is at index n-3.
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some(ProcTerm {
        sid: f.get(3)?.parse().ok()?,
        tty_nr: f.get(4)?.parse().ok()?,
        start_ticks: f.get(19)?.parse().ok()?,
    })
}

/// Controlling terminal and session of a process from `/proc/<pid>/stat`; `None` if unreadable.
#[cfg(all(unix, not(target_os = "macos")))]
#[must_use]
pub fn read_term(pid: u32) -> Option<ProcTerm> {
    parse_term(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

#[cfg(all(unix, not(target_os = "macos")))]
/// Device major/minor of a kernel `tty_nr` (old 8+8 bit encoding with the high minor bits).
const fn tty_major_minor(tty_nr: u64) -> (u32, u32) {
    let major = ((tty_nr >> 8) & 0xfff) as u32;
    #[expect(clippy::cast_possible_truncation, reason = "the masked minor number fits in `u32`")]
    let minor = ((tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00)) as u32;
    (major, minor)
}

/// Major and minor number of a device id from `stat` (`st_rdev`).
#[cfg(unix)]
#[allow(
    clippy::unnecessary_cast,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::missing_const_for_fn,
    reason = "dev_t and the major/minor types differ between Linux and macOS"
)]
fn dev_major_minor(rdev: u64) -> (u32, u32) {
    let dev = rdev as libc::dev_t;
    (libc::major(dev) as u32, libc::minor(dev) as u32)
}

#[cfg(all(unix, not(target_os = "macos")))]
/// `pts/3`, `tty1`, ... for the controlling terminal number.
#[must_use]
pub fn tty_name(tty_nr: u64) -> String {
    let (major, minor) = tty_major_minor(tty_nr);
    match major {
        136..=143 => format!("pts/{}", minor + (major - 136) * 256),
        4 => format!("tty{minor}"),
        5 if minor == 0 => "tty".to_owned(),
        _ => format!("tty{major}:{minor}"),
    }
}

/// Why a calling process cannot be inspected on Windows.
#[cfg(windows)]
pub const PROC_INACCESSIBLE: &str = "sesad cannot inspect the calling process (is it elevated? run the approver in a terminal without administrator rights)";

/// Why a client cannot be inspected on macOS: it belongs to another user.
#[cfg(target_os = "macos")]
pub const PROC_INACCESSIBLE: &str = "sesad cannot inspect the calling process (not permitted: do sesad and the calling program run as the same user?)";

/// Why `/proc/<pid>/...` of a client cannot be inspected: a sandbox (a systemd *user* unit with
/// `PrivateTmp`/`ProtectSystem`/`ProtectHome` runs in a private user namespace) hides it.
#[cfg(all(unix, not(target_os = "macos")))]
pub const PROC_INACCESSIBLE: &str = "sesad cannot inspect the calling process (/proc/<pid> not accessible: is sesad running in a sandbox / user namespace, e.g. a systemd unit with PrivateTmp/ProtectHome?)";

/// True if `e` says that the kernel refused the access (not that the file is missing).
#[must_use]
pub fn is_denied(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    }
    #[cfg(windows)]
    {
        e.kind() == std::io::ErrorKind::PermissionDenied
    }
}

/// Result of [`stdio_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioState {
    /// Descriptors 0 and 1 are the terminal.
    Tty,
    /// They are not.
    NotTty,
    /// Looking at descriptor `n` is refused (EACCES/EPERM): the daemon cannot see the client.
    Inaccessible,
}

#[cfg(all(unix, not(target_os = "macos")))]
/// Whether file descriptors 0 and 1 of `pid` are the character device `tty_nr` (the controlling
/// terminal): a command that reads and writes on a real terminal.
#[must_use]
pub fn stdio_state(pid: u32, tty_nr: u64) -> StdioState {
    let (major, minor) = tty_major_minor(tty_nr);
    for fd in [0, 1] {
        match std::fs::metadata(format!("/proc/{pid}/fd/{fd}")) {
            Ok(m)
                if m.file_type().is_char_device()
                    && dev_major_minor(m.rdev()) == (major, minor) => {}
            #[expect(clippy::match_same_arms, reason = "the arms name separate cases")]
            Ok(_) => return StdioState::NotTty,
            Err(e) if is_denied(&e) => return StdioState::Inaccessible,
            Err(_) => return StdioState::NotTty,
        }
    }
    StdioState::Tty
}

/// True if file descriptors 0 and 1 of `pid` are the controlling terminal `tty_nr`.
#[must_use]
pub fn stdio_is_tty(pid: u32, tty_nr: u64) -> bool {
    stdio_state(pid, tty_nr) == StdioState::Tty
}

#[cfg(all(unix, not(target_os = "macos")))]
/// True if `gid` is a private group of the user `own_uid`: `/etc/group` lists no member other
/// than the owner (user private groups, the default on most distributions).
#[must_use]
pub fn group_is_private(gid: u32, owner_name: Option<&str>, group_txt: &str) -> bool {
    let Some(line) = group_txt.lines().find(|l| {
        let mut f = l.split(':');
        f.nth(2).and_then(|g| g.parse::<u32>().ok()) == Some(gid)
    }) else {
        return false;
    };
    let members = line.split(':').nth(3).unwrap_or("");
    members.split(',').filter(|m| !m.is_empty()).all(|m| Some(m) == owner_name)
}

/// Login name of `uid` in the text of a passwd file.
#[cfg(all(unix, not(target_os = "macos")))]
fn user_name(uid: u32, passwd_txt: &str) -> Option<String> {
    passwd_txt.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.nth(1)?.parse::<u32>().ok()? == uid).then(|| name.to_owned())
    })
}

#[cfg(unix)]
/// True if a file (or directory) can be modified by someone other than the owner or root:
/// world-writable, owned by another user, or group-writable by a group with other members.
#[must_use]
pub fn writable_by_others(m: &std::fs::Metadata, own_uid: u32) -> bool {
    if m.mode() & 0o002 != 0 || (m.uid() != own_uid && m.uid() != 0) {
        return true;
    }
    if m.mode() & 0o020 == 0 {
        return false;
    }
    !group_private_to(m.gid(), m.uid())
}

/// True if only the user `uid` is in the group `gid`, as `/etc/group` and `/etc/passwd` say.
#[cfg(all(unix, not(target_os = "macos")))]
fn group_private_to(gid: u32, uid: u32) -> bool {
    let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    group_is_private(gid, user_name(uid, &passwd).as_deref(), &group)
}

/// macOS has no private group per user (everyone's primary group is `staff`, whose members are
/// not listed in it). A group counts as private only if it bears the owner's name and lists
/// nobody else; anything else is shared.
#[cfg(any(target_os = "macos", test))]
fn named_group_is_private(owner: &str, group: &str, members: &[String]) -> bool {
    !owner.is_empty() && group == owner && members.iter().all(|m| m == owner)
}

/// True if a block of NUL separated `NAME=value` strings (`/proc/<pid>/environ`, on macOS
/// [`procargs_strings`]) contains one of [`LD_VARS`].
#[must_use]
pub fn has_ld_env(environ: &[u8]) -> bool {
    has_var(environ, &LD_VARS)
}

/// True if one of the NUL separated strings of `block` assigns one of `vars`.
fn has_var(block: &[u8], vars: &[&str]) -> bool {
    block.split(|b| *b == 0).any(|kv| {
        vars.iter()
            .any(|v| kv.strip_prefix(v.as_bytes()).is_some_and(|rest| rest.first() == Some(&b'=')))
    })
}

/// The strings of a `KERN_PROCARGS2` block (macOS): everything after the leading `argc`, that is
/// the executable path, the arguments and the environment. The arguments are deliberately not
/// skipped by `argc`: an empty first argument cannot be told apart from the padding before it,
/// and a miscount would hide the first variable. An argument that looks like a loader variable
/// is therefore refused as well. `None` if the block is too short.
#[cfg(any(target_os = "macos", test))]
fn procargs_strings(block: &[u8]) -> Option<&[u8]> {
    block.get(4..)
}

/// Why a peer was not classified as the GUI (for the log only).
#[derive(Debug, PartialEq, Eq)]
pub enum NotGui {
    /// No GUI path is known.
    NoGuiBinary,
    /// The executable is not the GUI.
    OtherExecutable,
    /// File or directory writable by others.
    Writable(PathBuf),
    /// Loader variables in the environment.
    LdEnv,
    /// Environment unreadable.
    EnvUnreadable,
    /// Inspecting the executable is refused (see [`PROC_INACCESSIBLE`]).
    ProcInaccessible,
    /// macOS: there is no audit token of the peer, so its code signature cannot be checked.
    NoAuditToken,
    /// macOS: the running process does not satisfy the code signing requirement (`OSStatus`).
    SignatureInvalid(i32),
    /// macOS: signed as required, but not for the hardened runtime.
    NoHardenedRuntime,
}

impl NotGui {
    /// The peer is (or may be) the installed GUI and was refused: worth an audit entry.
    const fn is_audited(&self) -> bool {
        !matches!(self, Self::NoGuiBinary | Self::OtherExecutable)
    }
}

/// What the code signature of a GUI peer is checked against (used on macOS only).
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct PeerCode {
    /// Audit token of the peer.
    pub audit_token: Option<[u32; 8]>,
    /// Requirement the running program has to satisfy.
    pub requirement: String,
}

#[cfg(unix)]
impl PeerCode {
    /// The token of `peer` with the configured or the built-in requirement.
    #[must_use]
    pub fn of(peer: &PeerCred, cfg: &ApproverConfig) -> Self {
        #[cfg(target_os = "macos")]
        let audit_token = peer.audit_token;
        #[cfg(not(target_os = "macos"))]
        let audit_token = {
            let _ = peer;
            None
        };
        let requirement = cfg
            .macos_gui_requirement
            .clone()
            .unwrap_or_else(crate::gui_signature::default_requirement);
        Self { audit_token, requirement }
    }
}

#[cfg(unix)]
/// Checks `candidates` (installed `sesa-gui` paths) against the executable of `pid`.
///
/// macOS: without a [`PeerCode`] nothing passes (see [`classify_gui_signed`]).
///
/// # Errors
///
/// If the process is not the installed GUI or cannot be inspected.
pub fn classify_gui(
    pid: u32,
    own_uid: u32,
    candidates: &[PathBuf],
    allow_ld_env: bool,
) -> Result<(u64, u64), NotGui> {
    classify_gui_signed(pid, own_uid, candidates, allow_ld_env, None)
}

/// [`classify_gui`] for a connected peer: on macOS its running program must also carry the
/// required code signature.
///
/// # Errors
///
/// As [`classify_gui`]; on macOS also if the signature check fails.
#[cfg(unix)]
pub fn classify_gui_signed(
    pid: u32,
    own_uid: u32,
    candidates: &[PathBuf],
    allow_ld_env: bool,
    code: Option<&PeerCode>,
) -> Result<(u64, u64), NotGui> {
    let (exe, exe_path) = peer_exe(pid).map_err(|e| {
        if is_denied(&e) { NotGui::ProcInaccessible } else { NotGui::OtherExecutable }
    })?;
    let mut saw_candidate = false;
    for c in candidates {
        let Ok(real) = std::fs::canonicalize(c) else {
            continue;
        };
        let Ok(m) = std::fs::metadata(&real) else {
            continue;
        };
        saw_candidate = true;
        // macOS reports the executable as a path: it has to be the candidate itself, not just
        // lead to the same file (a hard link put at the path of another program).
        if m.dev() != exe.dev()
            || m.ino() != exe.ino()
            || exe_path.as_ref().is_some_and(|p| *p != real)
        {
            continue;
        }
        if writable_by_others(&m, own_uid) {
            return Err(NotGui::Writable(real));
        }
        if let Some(dir) = real.parent()
            && std::fs::metadata(dir).is_ok_and(|d| writable_by_others(&d, own_uid))
        {
            return Err(NotGui::Writable(dir.to_owned()));
        }
        if !allow_ld_env {
            // The only place where the daemon reads a peer's environment: an environment that
            // loads libraries into the GUI is not trusted as approver UI. Unreadable
            // (non-dumpable) counts as untrusted.
            match peer_environ(pid) {
                Ok(env) if has_ld_env(&env) => return Err(NotGui::LdEnv),
                Ok(_) => {}
                Err(_) => return Err(NotGui::EnvUnreadable),
            }
        }
        // A path plus device and inode can be swapped by a same-user process that can write
        // the app directory: on macOS the signature of the running program decides.
        #[cfg(target_os = "macos")]
        {
            let code = code.ok_or(NotGui::NoAuditToken)?;
            crate::gui_signature::verify(code.audit_token, &code.requirement)?;
        }
        #[cfg(not(target_os = "macos"))]
        let _ = code;
        return Ok((exe.dev(), exe.ino()));
    }
    Err(if saw_candidate { NotGui::OtherExecutable } else { NotGui::NoGuiBinary })
}

/// The file the process `pid` runs, and its path where the system only knows it by path.
#[cfg(all(unix, not(target_os = "macos")))]
fn peer_exe(pid: u32) -> std::io::Result<(std::fs::Metadata, Option<PathBuf>)> {
    // `metadata` follows the magic link: the file the process really runs (even if it was
    // replaced on disk since).
    std::fs::metadata(format!("/proc/{pid}/exe")).map(|m| (m, None))
}

/// The environment of `pid` as NUL separated strings.
#[cfg(all(unix, not(target_os = "macos")))]
fn peer_environ(pid: u32) -> std::io::Result<Vec<u8>> {
    std::fs::read(format!("/proc/{pid}/environ"))
}

/// Identity of the executable the process `pid` runs ([`crate::os::file_identity`]).
pub(crate) fn peer_exe_identity(pid: u32) -> std::io::Result<(u64, u64)> {
    // `metadata` follows the magic link: the file the process really runs.
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        crate::os::file_identity(Path::new(&format!("/proc/{pid}/exe")))
    }
    #[cfg(target_os = "macos")]
    {
        // Looked up by path, see `classify_gui`.
        crate::os::file_identity(&mac::exe_path(pid)?)
    }
    #[cfg(windows)]
    {
        windows::exe_identity(pid)
    }
}

#[cfg(target_os = "macos")]
#[path = "presence_macos.rs"]
pub(crate) mod mac;
#[cfg(target_os = "macos")]
pub(crate) use mac::same_session;
#[cfg(target_os = "macos")]
use mac::{group_private_to, peer_environ, peer_exe};
#[cfg(target_os = "macos")]
pub use mac::{read_term, stdio_state, tty_name};

#[cfg(windows)]
#[path = "presence_windows.rs"]
mod windows;
#[cfg(windows)]
pub(crate) use windows::own_session_id;
#[cfg(windows)]
pub use windows::{classify_gui, read_term, stdio_state, tty_name};

/// Default installed GUI location: `sesa-gui` next to the running daemon. macOS: also the app in
/// `/Applications` and `~/Applications`, for a daemon that does not run from the app bundle.
#[must_use]
pub fn default_gui_paths(cfg: &ApproverConfig) -> Vec<PathBuf> {
    if let Some(p) = &cfg.gui_path {
        return vec![p.clone()];
    }
    let exe = std::env::current_exe().ok();
    // macOS reports the path that was started, which can be a symlink into the app bundle.
    #[cfg(target_os = "macos")]
    let exe = exe.map(|e| e.canonicalize().unwrap_or(e));
    let paths = exe.and_then(|e| e.parent().map(|d| d.join(crate::gui_launch::gui_name())));
    #[cfg(not(target_os = "macos"))]
    return paths.into_iter().collect();
    // The signature of the running GUI is checked besides the path (`gui_signature`).
    #[cfg(target_os = "macos")]
    paths.into_iter().chain(sesa_platform::app_bundle::installed_guis()).collect()
}

/// An open CLI approver session.
#[derive(Debug, Clone)]
pub struct Session {
    /// Terminal it is bound to.
    pub term: TermId,
    /// How presence was proven.
    pub method: PresenceMethod,
    /// Method name for audit.
    pub label: &'static str,
    /// Terminal name.
    pub tty: String,
    /// Process that opened it.
    pub pid: u32,
    /// Opening time.
    pub opened_at: DateTime<Utc>,
    /// Hard end of life.
    pub expires_at: DateTime<Utc>,
    /// Idle timeout in seconds.
    pub idle_secs: i64,
    /// Last request, for the idle timeout.
    pub last_used: DateTime<Utc>,
}

impl Session {
    /// When the session expires without further use.
    #[must_use]
    pub fn idle_expires_at(&self) -> DateTime<Utc> {
        self.last_used + Duration::seconds(self.idle_secs)
    }

    /// Neither expired nor idle.
    fn live(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at && now < self.idle_expires_at()
    }

    /// View for IPC.
    fn info(&self) -> ApproverSessionInfo {
        ApproverSessionInfo {
            method: self.method,
            tty: self.tty.clone(),
            pid: self.pid,
            opened_at: self.opened_at,
            expires_at: self.expires_at,
            idle_expires_at: self.idle_expires_at(),
        }
    }
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// Lifetime over.
    Expired,
    /// Idle timeout.
    Idle,
    /// Locked by the user.
    Locked,
    /// Vault locked.
    Vault,
    /// Configuration changed.
    Reconfigured,
}

impl EndReason {
    /// Reason for ending a session, as written to the audit log.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "lifetime over",
            Self::Idle => "idle timeout",
            Self::Locked => "locked by the user",
            Self::Vault => "vault locked",
            Self::Reconfigured => "approver configuration changed",
        }
    }
}

/// Session table and failure log (pure, clock passed in; unit tested).
#[derive(Default)]
pub struct Sessions {
    /// Open sessions.
    list: Vec<Session>,
    /// Times of recent failed attempts.
    failures: Vec<DateTime<Utc>>,
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sessions").finish_non_exhaustive()
    }
}

impl Sessions {
    /// Drops expired sessions and returns them with the reason.
    pub fn sweep(&mut self, now: DateTime<Utc>) -> Vec<(Session, EndReason)> {
        let mut ended = Vec::new();
        self.list.retain(|s| {
            if now >= s.expires_at {
                ended.push((s.clone(), EndReason::Expired));
                false
            } else if now >= s.idle_expires_at() {
                ended.push((s.clone(), EndReason::Idle));
                false
            } else {
                true
            }
        });
        ended
    }

    /// Looks up the live session of `term` and marks it used.
    pub fn touch(&mut self, term: TermId, now: DateTime<Utc>) -> Option<&Session> {
        let s = self.list.iter_mut().find(|s| s.term == term)?;
        if !s.live(now) {
            return None;
        }
        s.last_used = now;
        Some(s)
    }

    /// The live session of a terminal.
    #[must_use]
    pub fn get(&self, term: TermId, now: DateTime<Utc>) -> Option<&Session> {
        self.list.iter().find(|s| s.term == term && s.live(now))
    }

    /// Inserts (replacing the one of the same terminal). `false` if the table is full.
    pub fn open(&mut self, s: Session) -> bool {
        self.list.retain(|x| x.term != s.term);
        if self.list.len() >= MAX_SESSIONS {
            return false;
        }
        self.list.push(s);
        true
    }

    /// Removes a terminal's session.
    pub fn close(&mut self, term: TermId) -> Option<Session> {
        let i = self.list.iter().position(|s| s.term == term)?;
        Some(self.list.remove(i))
    }

    /// Removes all sessions.
    pub fn close_all(&mut self) -> Vec<Session> {
        std::mem::take(&mut self.list)
    }

    /// All live sessions.
    #[must_use]
    pub fn list(&self, now: DateTime<Utc>) -> Vec<&Session> {
        self.list.iter().filter(|s| s.live(now)).collect()
    }

    /// Seconds until another attempt is allowed (None = allowed now).
    pub fn locked_out(&mut self, now: DateTime<Utc>) -> Option<i64> {
        let from = now - Duration::seconds(FAILURE_WINDOW_SECS);
        self.failures.retain(|t| *t > from);
        if self.failures.len() >= MAX_FAILURES {
            let oldest = self.failures.first().copied().unwrap_or(now);
            Some((oldest + Duration::seconds(FAILURE_WINDOW_SECS) - now).num_seconds().max(1))
        } else {
            None
        }
    }

    /// Records a failed attempt.
    pub fn fail(&mut self, now: DateTime<Utc>) {
        self.failures.push(now);
    }

    /// Forgets failures after a success.
    pub fn clear_failures(&mut self) {
        self.failures.clear();
    }
}

/// Daemon state of the approver presence.
#[derive(Default)]
pub struct PresenceState {
    /// Sessions and failures.
    pub(crate) sessions: Mutex<Sessions>,
}

impl std::fmt::Debug for PresenceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresenceState").finish_non_exhaustive()
    }
}

impl PresenceState {
    /// Locks despite poisoning.
    fn lock(&self) -> std::sync::MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Per connection facts of an approver (set when it connects).
#[derive(Debug, Clone, Copy)]
pub struct ApproverConn {
    /// How the connection was classified.
    pub class: Class,
    /// Start time of the peer process (guards against pid reuse).
    pub start_ticks: u64,
}

/// Requests an approver may send without a session (they open or inspect one).
#[must_use]
pub const fn needs_no_session(req: &Request) -> bool {
    matches!(
        req,
        Request::ApproverPresence
            | Request::ApproverUnlock { .. }
            | Request::ApproverLock
            | Request::SelfCheck
            | Request::ReloadConfig
            | Request::Shutdown
            // The stdio links of `sesa remote` (ADR 0040 point 9): listing, removing and setting
            // an identical link again need no presence. A new or changed link is gated in
            // `stdiolink.rs` (presence or Windows Hello), which knows the stored records.
            | Request::RemoteLinkSet { .. }
            | Request::RemoteLinkRemove { .. }
            | Request::RemoteLinks
    )
}

/// `presence_required` error.
fn presence_required(msg: &str) -> Response {
    err(ErrorCode::PresenceRequired, msg)
}

impl Inner {
    /// Classifies a new approver connection (blocking process inspection).
    pub(crate) async fn classify_approver(&self, peer: &PeerCred) -> ApproverConn {
        let pid = peer.pid;
        let cfg = self.cfg();
        let own_uid = self.own_uid;
        let paths = default_gui_paths(&cfg.approver);
        let allow = cfg.approver.gui_allow_ld_env;
        #[cfg(unix)]
        let code = PeerCode::of(peer, &cfg.approver);
        let res = tokio::task::spawn_blocking(move || {
            let start = read_term(pid).map_or(0, |t| t.start_ticks);
            #[cfg(unix)]
            let class = classify_gui_signed(pid, own_uid, &paths, allow, Some(&code));
            #[cfg(windows)]
            let class = classify_gui(pid, own_uid, &paths, allow);
            (start, class)
        })
        .await;
        let (start_ticks, class) = match res {
            Ok((s, Ok((dev, ino)))) => (s, Class::Gui { dev, ino }),
            Ok((s, Err(why))) => {
                if why == NotGui::ProcInaccessible {
                    tracing::warn!("{PROC_INACCESSIBLE}");
                }
                if why.is_audited() {
                    let mut ev = self.ev(AuditKind::ApproverSessionDenied);
                    ev.detail = Some(format!(
                        "pid {pid} is sesa-gui but not trusted as GUI approver: {why:?}"
                    ));
                    self.audit.record(ev);
                }
                (s, Class::Cli)
            }
            Err(_) => (0, Class::Cli),
        };
        ApproverConn { class, start_ticks }
    }

    /// Terminal identity of the connection's peer if it still is the process that connected.
    #[expect(clippy::unused_self, reason = "kept as a method beside the other peer checks")]
    fn peer_term(&self, conn: &Conn, ac: &ApproverConn) -> Option<(TermId, ProcTerm)> {
        let t = read_term(conn.caller.pid)?;
        if t.start_ticks != ac.start_ticks || t.tty_nr == 0 {
            return None;
        }
        Some((TermId { uid: conn.caller.uid, sid: t.sid, tty_nr: t.tty_nr }, t))
    }

    /// Gate for every approver request except the presence requests. `Err` carries the answer.
    pub(crate) fn approver_gate(&self, conn: &Conn, req: &Request) -> Result<(), Response> {
        let Some(ac) = conn.approver else {
            return Ok(()); // not an approver connection
        };
        let cfg = self.cfg();
        if let Class::Gui { dev, ino } = ac.class {
            // Still the same executable (an exec after connecting changes it).
            let exe = peer_exe_identity(conn.caller.pid);
            // Windows has no `exec`, but pids are reused quickly: the start time counts too.
            // macOS looks the executable up by path, so the start time counts there as well.
            let same_process = !cfg!(any(windows, target_os = "macos"))
                || read_term(conn.caller.pid).is_some_and(|t| t.start_ticks == ac.start_ticks);
            if same_process && exe.as_ref().is_ok_and(|id| *id == (dev, ino)) {
                return Ok(());
            }
            if exe.as_ref().is_err_and(is_denied) {
                return Err(err(ErrorCode::Forbidden, PROC_INACCESSIBLE));
            }
            return Err(err(
                ErrorCode::Forbidden,
                "the GUI approver connection changed its executable",
            ));
        }
        if matches!(ac.class, Class::Remote) {
            return Ok(());
        }
        if !cfg.approver.cli {
            return Err(err(
                ErrorCode::Forbidden,
                "the CLI approver is disabled; use the sesa GUI",
            ));
        }
        if cfg.approver.cli_presence == CliPresence::Off {
            return Ok(());
        }
        let now = self.clock.now();
        let Some((term, _)) = self.peer_term(conn, &ac) else {
            return Err(presence_required(
                "the CLI approver needs a terminal: run `sesa approver unlock` on a terminal",
            ));
        };
        let mut s = self.presence.lock();
        let ended = s.sweep(now);
        let ok = s.touch(term, now).is_some();
        drop(s);
        self.audit_ended(ended);
        // A login on a terminal asks for the master password itself: it is the way to open the
        // first session of a locked vault without a PIN (and opens one when it succeeds).
        let login_on_tty = matches!(
            req,
            Request::LoginStart { .. } | Request::LoginInput { .. } | Request::LoginCancel { .. }
        ) && self.terminal_of(conn, &ac).is_ok();
        if ok || login_on_tty {
            Ok(())
        } else {
            Err(presence_required("presence required: run `sesa approver unlock` on this terminal"))
        }
    }

    /// Audits swept sessions.
    fn audit_ended(&self, ended: Vec<(Session, EndReason)>) {
        for (s, why) in ended {
            self.audit_closed(&s, why);
        }
    }

    /// Audits one ended session.
    fn audit_closed(&self, s: &Session, why: EndReason) {
        let mut ev = self.ev(AuditKind::ApproverSessionClosed);
        ev.detail =
            Some(format!("method={} tty={} pid={}: {}", s.label, s.tty, s.pid, why.as_str()));
        self.audit.record(ev);
    }

    /// Ends every session (vault locked, configuration changed).
    pub(crate) fn end_all_sessions(&self, why: EndReason) {
        let all = self.presence.lock().close_all();
        for s in all {
            self.audit_closed(&s, why);
        }
    }

    /// Periodic maintenance: ends expired sessions.
    pub(crate) fn sweep_sessions(&self) {
        let ended = self.presence.lock().sweep(self.clock.now());
        self.audit_ended(ended);
    }

    /// Methods usable right now, in the configured order.
    pub(crate) async fn presence_methods(&self) -> Vec<PresenceMethod> {
        let cfg = self.cfg();
        let mut out = Vec::new();
        for m in &cfg.approver.methods {
            let ok = match m {
                PresenceMethod::Pin => self.quick_has_pin().await,
                PresenceMethod::Password => {
                    let mut any = false;
                    for (_, e) in self.accounts.all() {
                        if e.backend.status().await == BackendStatus::Unlocked {
                            any = true;
                            break;
                        }
                    }
                    any
                }
                PresenceMethod::Polkit => {
                    self.quick.auth.check_available(sesa_core::config::QuickMethod::Polkit).is_ok()
                }
                PresenceMethod::Fprint => {
                    self.quick.auth.check_available(sesa_core::config::QuickMethod::Fprint).is_ok()
                }
            };
            if ok {
                out.push(*m);
            }
        }
        out
    }

    /// Presence state shown to the approver.
    async fn presence_info(&self, conn: &Conn, ac: &ApproverConn) -> ApproverPresenceInfo {
        let cfg = self.cfg();
        let now = self.clock.now();
        let session = self
            .peer_term(conn, ac)
            .and_then(|(t, _)| self.presence.lock().get(t, now).map(Session::info));
        ApproverPresenceInfo {
            class: ac.class.info(),
            cli_enabled: cfg.approver.cli,
            presence_off: cfg.approver.cli_presence == CliPresence::Off,
            methods: self.presence_methods().await,
            session,
        }
    }

    /// `ApproverPresence`.
    pub(crate) async fn approver_presence(&self, conn: &Conn) -> Response {
        let Some(ac) = conn.approver else {
            return err(ErrorCode::Forbidden, "approvers only");
        };
        self.sweep_sessions();
        Response::ApproverPresence { info: self.presence_info(conn, &ac).await }
    }

    /// `ApproverLock`: ends the session of the caller's terminal.
    pub(crate) async fn approver_lock(&self, conn: &Conn) -> Response {
        let Some(ac) = conn.approver else {
            return err(ErrorCode::Forbidden, "approvers only");
        };
        if let Some((term, _)) = self.peer_term(conn, &ac) {
            let s = self.presence.lock().close(term);
            if let Some(s) = s {
                self.audit_closed(&s, EndReason::Locked);
            }
        }
        Response::ApproverPresence { info: self.presence_info(conn, &ac).await }
    }

    /// Checks that the caller is a CLI process on a real terminal; returns its terminal.
    fn terminal_of(&self, conn: &Conn, ac: &ApproverConn) -> Result<(TermId, ProcTerm), Response> {
        let Some((term, t)) = self.peer_term(conn, ac) else {
            return Err(presence_required(
                "a presence check needs a terminal (no controlling terminal)",
            ));
        };
        match stdio_state(conn.caller.pid, t.tty_nr) {
            StdioState::Tty => {}
            StdioState::Inaccessible => {
                tracing::warn!("{PROC_INACCESSIBLE}");
                return Err(presence_required(PROC_INACCESSIBLE));
            }
            StdioState::NotTty => {
                return Err(presence_required(
                    "a presence check needs stdin and stdout on the terminal",
                ));
            }
        }
        Ok((term, t))
    }

    /// Audits a refused presence check.
    fn deny(&self, conn: &Conn, why: &str) {
        let mut ev = self.ev(AuditKind::ApproverSessionDenied);
        ev.detail = Some(format!("pid={} {why}", conn.caller.pid));
        self.audit.record(ev);
    }

    /// Opens (or renews) the session of `term` and audits it.
    pub(crate) fn open_session(
        &self,
        conn: &Conn,
        term: TermId,
        tty_nr: u64,
        method: PresenceMethod,
        label: &'static str,
    ) -> Result<(), Response> {
        let cfg = self.cfg();
        let (Ok(life), Ok(idle)) = (cfg.approver.session_secs(), cfg.approver.idle_secs()) else {
            return Err(err(ErrorCode::Internal, "invalid [approver] configuration"));
        };
        let now = self.clock.now();
        let s = Session {
            term,
            method,
            label,
            tty: tty_name(tty_nr),
            pid: conn.caller.pid,
            opened_at: now,
            expires_at: now + Duration::seconds(i64::try_from(life).unwrap_or(i64::MAX / 4)),
            idle_secs: i64::try_from(idle).unwrap_or(i64::MAX / 4),
            last_used: now,
        };
        let detail = format!("method={label} tty={} pid={}", s.tty, s.pid);
        let mut g = self.presence.lock();
        g.clear_failures();
        let ok = g.open(s);
        drop(g);
        if !ok {
            return Err(err(ErrorCode::RateLimited, "too many open approver sessions"));
        }
        let mut ev = self.ev(AuditKind::ApproverSessionOpened);
        ev.detail = Some(detail);
        self.audit.record(ev);
        Ok(())
    }

    /// Terminal check for a login that opens a session (`sesa login` on a terminal).
    pub(crate) fn login_terminal(&self, conn: &Conn) -> Option<(TermId, u64)> {
        let ac = conn.approver?;
        if !matches!(ac.class, Class::Cli) {
            return None;
        }
        let cfg = self.cfg();
        if !cfg.approver.cli || cfg.approver.cli_presence == CliPresence::Off {
            return None;
        }
        let (term, t) = self.terminal_of(conn, &ac).ok()?;
        Some((term, t.tty_nr))
    }

    /// `ApproverUnlock`.
    pub(crate) async fn approver_unlock(
        &self,
        conn: &Conn,
        method: PresenceMethod,
        secret: Option<SecretValue>,
        account: Option<AccountId>,
    ) -> Response {
        let Some(ac) = conn.approver else {
            return err(ErrorCode::Forbidden, "approvers only");
        };
        let cfg = self.cfg();
        if matches!(ac.class, Class::Cli) {
            if !cfg.approver.cli {
                return err(ErrorCode::Forbidden, "the CLI approver is disabled; use the sesa GUI");
            }
            if cfg.approver.cli_presence == CliPresence::Required
                && let Err(e) = self.unlock_cli(conn, &ac, method, secret, account).await
            {
                return e;
            }
        }
        Response::ApproverPresence { info: self.presence_info(conn, &ac).await }
    }

    /// Verifies presence and opens the session.
    async fn unlock_cli(
        &self,
        conn: &Conn,
        ac: &ApproverConn,
        method: PresenceMethod,
        secret: Option<SecretValue>,
        account: Option<AccountId>,
    ) -> Result<(), Response> {
        let cfg = self.cfg();
        let (term, t) = self.terminal_of(conn, ac).inspect_err(|_| {
            self.deny(conn, "no terminal");
        })?;
        if !cfg.approver.methods.contains(&method) {
            return Err(err(
                ErrorCode::BadRequest,
                format!("the method `{}` is not enabled", method.as_str()),
            ));
        }
        let now = self.clock.now();
        if let Some(wait) = self.presence.lock().locked_out(now) {
            self.deny(conn, "locked out after failed attempts");
            return Err(err(
                ErrorCode::RateLimited,
                format!("too many failed attempts; try again in {wait} s"),
            ));
        }
        let secret = secret.map(|s| SecretString::from(s.expose().to_owned()));
        let verdict = self.verify_presence(method, secret, account, conn.local_peer()).await?;
        if let Err(msg) = verdict {
            self.presence.lock().fail(self.clock.now());
            self.deny(conn, &format!("method={} failed", method.as_str()));
            return Err(err(ErrorCode::Unauthorized, msg));
        }
        self.open_session(conn, term, t.tty_nr, method, method.as_str())
    }

    /// `Ok(Ok(()))` = proven, `Ok(Err(msg))` = wrong / refused, `Err` = cannot be checked.
    async fn verify_presence(
        &self,
        method: PresenceMethod,
        secret: Option<SecretString>,
        account: Option<AccountId>,
        peer: Option<PeerRef>,
    ) -> Result<Result<(), String>, Response> {
        match method {
            PresenceMethod::Pin => {
                let Some(pin) = secret else {
                    return Err(err(ErrorCode::BadRequest, "a PIN is required"));
                };
                if !self.quick_has_pin().await {
                    return Err(err(ErrorCode::Unsupported, "no quick-unlock PIN is set"));
                }
                Ok(if self.quick_verify_pin(&pin, account.as_ref()).await {
                    Ok(())
                } else {
                    Err("wrong PIN".to_owned())
                })
            }
            PresenceMethod::Password => {
                let Some(pw) = secret else {
                    return Err(err(ErrorCode::BadRequest, "the master password is required"));
                };
                let mut tried = false;
                for (id, e) in self.accounts.all() {
                    if account.as_ref().is_some_and(|a| *a != id)
                        || e.backend.status().await != BackendStatus::Unlocked
                    {
                        continue;
                    }
                    tried = true;
                    match e.backend.verify_master_password(&pw).await {
                        Ok(()) => return Ok(Ok(())),
                        Err(BackendError::Auth(_)) => {}
                        Err(BackendError::Unsupported) => tried = false,
                        Err(e) => {
                            tracing::warn!("master password check failed: {e}");
                            return Err(err(
                                ErrorCode::Unavailable,
                                "the master password could not be checked (server unreachable?)",
                            ));
                        }
                    }
                }
                if !tried {
                    return Err(err(
                        ErrorCode::Locked,
                        "no unlocked account to check the master password against",
                    ));
                }
                Ok(Err("wrong master password".to_owned()))
            }
            PresenceMethod::Polkit | PresenceMethod::Fprint => {
                let qm = if method == PresenceMethod::Polkit {
                    sesa_core::config::QuickMethod::Polkit
                } else {
                    sesa_core::config::QuickMethod::Fprint
                };
                if let Err(m) = self.quick.auth.check_available(qm) {
                    return Err(err(ErrorCode::Unsupported, m));
                }
                let acct = account
                    .or_else(|| self.accounts.all().into_iter().next().map(|(id, _)| id))
                    .unwrap_or_else(|| AccountId::from("presence"));
                match self.quick.auth.authenticate(qm, &acct, peer).await {
                    Ok(()) => Ok(Ok(())),
                    Err(AuthFail::Denied(m)) => Ok(Err(m)),
                    Err(AuthFail::Unavailable(m)) => Err(err(ErrorCode::Unavailable, m)),
                }
            }
        }
    }

    /// Opens a session after a master-password login on a terminal (`sesa login`).
    pub(crate) fn session_after_login(&self, conn: &Conn, term: (TermId, u64)) {
        let _ = self.open_session(conn, term.0, term.1, PresenceMethod::Password, "login");
    }

    /// CLI approver state for the status report.
    pub(crate) fn approver_report(&self) -> ApproverReport {
        let cfg = self.cfg();
        let now = self.clock.now();
        self.sweep_sessions();
        let sessions = self.presence.lock().list(now).into_iter().map(Session::info).collect();
        ApproverReport {
            cli_enabled: cfg.approver.cli,
            presence_off: cfg.approver.cli_presence == CliPresence::Off,
            sessions,
            // filled by the status report: asking Windows Hello takes a moment
            hello_warning: None,
        }
    }

    /// Start-up (and reload) notice for the test mode `cli_presence = "off"`.
    pub(crate) fn announce_presence_mode(&self) {
        let cfg = self.cfg();
        if cfg.approver.cli_presence == CliPresence::Off {
            tracing::warn!(
                "[approver] cli_presence = \"off\": any process of this user holding approver.key \
                 can approve requests (test / automation mode)"
            );
            let mut ev = self.ev(AuditKind::ApproverPresenceOff);
            ev.detail = Some("CLI approver without presence check (cli_presence = off)".into());
            self.audit.record(ev);
        }
        if !cfg.approver.cli {
            tracing::info!("[approver] cli = false: only the sesa GUI may approve");
        }
    }
}

#[cfg(unix)]
/// Helper for tests: a path is a usable GUI candidate.
#[must_use]
pub fn is_trusted_binary(p: &Path, own_uid: u32) -> bool {
    std::fs::metadata(p).is_ok_and(|m| !writable_by_others(&m, own_uid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000 + s, 0).unwrap()
    }

    fn term(sid: u32, tty: u64) -> TermId {
        TermId { uid: 1000, sid, tty_nr: tty }
    }

    fn session(t: TermId, life: i64, idle: i64) -> Session {
        Session {
            term: t,
            method: PresenceMethod::Pin,
            label: "pin",
            tty: "pts/1".into(),
            pid: 1,
            opened_at: at(0),
            expires_at: at(life),
            idle_secs: idle,
            last_used: at(0),
        }
    }

    // Linux only: the format of `/proc/<pid>/stat`.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn parses_stat_with_odd_comm() {
        let stat = "123 (we) ird) S 1 123 456 34817 123 4194304 1 0 0 0 0 0 0 0 20 0 1 0 9999 1 1 18446744073709551615";
        let t = parse_term(stat).unwrap();
        assert_eq!(t.sid, 456);
        assert_eq!(t.tty_nr, 34817);
        assert_eq!(t.start_ticks, 9999);
    }

    // Linux only: the `tty_nr` encoding of `/proc`.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    #[expect(
        clippy::decimal_bitwise_operands,
        reason = "major and minor numbers read best in decimal"
    )]
    fn tty_names() {
        // pts/3 = major 136, minor 3
        assert_eq!(tty_name((136 << 8) | 3), "pts/3");
        assert_eq!(tty_name((4 << 8) | 1), "tty1");
        // pts/300 = major 137, minor 44
        assert_eq!(tty_name((137 << 8) | 44), "pts/300");
    }

    #[test]
    fn dyld_env_detection() {
        let found = |block: &[u8]| procargs_strings(block).map(|s| has_var(s, &DYLD_VARS));
        // argc, path, padding, arguments, environment
        let block =
            b"\x02\0\0\0/a/sesa-gui\0\0\0sesa-gui\0-x\0HOME=/x\0DYLD_INSERT_LIBRARIES=/e\0\0";
        assert_eq!(found(block), Some(true));
        // an empty first argument must not hide the first variable
        assert_eq!(found(b"\x01\0\0\0/a\0\0\0DYLD_LIBRARY_PATH=/x\0"), Some(true));
        assert_eq!(
            found(b"\x01\0\0\0/a\0a\0MY_DYLD_LIBRARY_PATH=1\0DYLD_LIBRARY_PATH\0"),
            Some(false)
        );
        // truncated or garbage blocks never panic
        assert_eq!(found(b"\x01\0"), None);
        assert_eq!(found(b"\xff\xff\xff\xff"), Some(false));
        assert_eq!(found(b"\xff\xff\xff\x7fDYLD_ROOT_PATH="), Some(true));
    }

    #[test]
    fn macos_groups_are_private_only_by_name_and_members() {
        let m = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(named_group_is_private("alice", "alice", &m(&[])));
        assert!(named_group_is_private("alice", "alice", &m(&["alice"])));
        assert!(!named_group_is_private("alice", "alice", &m(&["alice", "bob"])));
        // `staff` lists no members although every user is in it
        assert!(!named_group_is_private("alice", "staff", &m(&[])));
        assert!(!named_group_is_private("root", "admin", &m(&["root"])));
        assert!(!named_group_is_private("", "", &m(&[])));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn ld_env_detection() {
        assert!(has_ld_env(b"HOME=/x\0LD_PRELOAD=/tmp/e.so\0A=b\0"));
        assert!(has_ld_env(b"LD_LIBRARY_PATH=/x\0"));
        assert!(!has_ld_env(b"HOME=/x\0MY_LD_PRELOAD=1\0LD_PRELOAD_NOT\0"));
        assert!(!has_ld_env(b""));
    }

    #[test]
    fn session_binding_and_expiry() {
        let mut s = Sessions::default();
        let t = term(10, 100);
        assert!(s.open(session(t, 600, 120)));
        // same sid + tty ok, other sid or tty refused
        assert!(s.touch(t, at(10)).is_some());
        assert!(s.touch(term(11, 100), at(10)).is_none());
        assert!(s.touch(term(10, 101), at(10)).is_none());
        assert!(s.touch(TermId { uid: 1001, ..t }, at(10)).is_none());
        // idle: last use at 10, idle 120 -> alive at 100, over at 130
        assert!(s.touch(t, at(100)).is_some());
        assert!(s.touch(t, at(221)).is_none());
        let ended = s.sweep(at(221));
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].1, EndReason::Idle);
    }

    #[test]
    fn session_lifetime_is_absolute() {
        let mut s = Sessions::default();
        let t = term(10, 100);
        assert!(s.open(session(t, 300, 120)));
        for i in 1..=4 {
            assert!(s.touch(t, at(i * 60)).is_some(), "use {i}");
        }
        assert!(s.touch(t, at(300)).is_none(), "lifetime over despite use");
        assert_eq!(s.sweep(at(300))[0].1, EndReason::Expired);
    }

    #[test]
    fn lock_ends_sessions() {
        let mut s = Sessions::default();
        assert!(s.open(session(term(1, 1), 600, 120)));
        assert!(s.open(session(term(2, 2), 600, 120)));
        assert!(s.close(term(1, 1)).is_some());
        assert!(s.get(term(1, 1), at(1)).is_none());
        assert_eq!(s.close_all().len(), 1);
        assert!(s.list(at(1)).is_empty());
    }

    #[test]
    #[expect(clippy::cast_possible_wrap, reason = "small test constant")]
    fn failures_lock_out_then_recover() {
        let mut s = Sessions::default();
        for i in 0..MAX_FAILURES as i64 {
            assert!(s.locked_out(at(i)).is_none());
            s.fail(at(i));
        }
        let wait = s.locked_out(at(10)).unwrap();
        assert!(wait > 0 && wait <= FAILURE_WINDOW_SECS);
        assert!(s.locked_out(at(FAILURE_WINDOW_SECS + 10)).is_none());
        s.fail(at(0));
        s.clear_failures();
        assert!(s.locked_out(at(1)).is_none());
    }

    #[test]
    #[expect(clippy::cast_possible_truncation, reason = "small test constant")]
    fn table_is_bounded() {
        let mut s = Sessions::default();
        for i in 0..MAX_SESSIONS as u32 {
            assert!(s.open(session(term(i, 1), 600, 120)));
        }
        assert!(!s.open(session(term(999, 1), 600, 120)));
        // replacing the session of a terminal always works
        assert!(s.open(session(term(0, 1), 600, 120)));
    }

    // Unix only: ttys, modes and groups.
    #[cfg(unix)]
    /// A process in a container runs a binary from another file system: its `/proc/<pid>/exe`
    /// is a different (device, inode) than the installed GUI, or unreadable from the host. Both
    /// must classify as "not the GUI" (ADR 0031); the daemon also refuses the approver role
    /// from a container outright (tests/containers.rs).
    #[test]
    fn a_foreign_or_unreadable_executable_is_never_the_gui() {
        let own = unsafe_uid();
        let exe = std::env::current_exe().unwrap();
        // pid that does not exist (a container pid the host cannot resolve): fails safely
        assert_eq!(
            classify_gui(u32::MAX - 1, own, std::slice::from_ref(&exe), true),
            Err(NotGui::OtherExecutable)
        );
        // an unrelated binary (another device/inode) is not the candidate
        assert_eq!(
            classify_gui(std::process::id(), own, &[PathBuf::from("/bin/sh")], true),
            Err(NotGui::OtherExecutable)
        );
    }

    // Unix only: ttys, modes and groups.
    #[cfg(unix)]
    /// A refused `/proc/<pid>` (sandbox, other user) is told apart from "not a terminal".
    #[test]
    fn a_refused_proc_entry_is_reported_as_inaccessible() {
        assert!(is_denied(&std::io::Error::from_raw_os_error(libc::EACCES)));
        assert!(is_denied(&std::io::Error::from_raw_os_error(libc::EPERM)));
        assert!(!is_denied(&std::io::Error::from_raw_os_error(libc::ENOENT)));
        // a process that does not exist is "not a terminal", not "inaccessible"
        assert_eq!(stdio_state(u32::MAX - 1, 0), StdioState::NotTty);
        // pid 1 belongs to another user (unless this test runs as root): the kernel refuses
        #[cfg(target_os = "macos")]
        if unsafe_uid() != 0 {
            assert_eq!(stdio_state(1, 0), StdioState::Inaccessible);
        }
        #[cfg(not(target_os = "macos"))]
        if std::fs::metadata("/proc/1/fd/0").is_err_and(|e| is_denied(&e)) {
            assert_eq!(stdio_state(1, 0), StdioState::Inaccessible);
        }
        #[cfg(not(target_os = "macos"))]
        if std::fs::metadata("/proc/1/exe").is_err_and(|e| is_denied(&e)) {
            assert_eq!(
                classify_gui(1, unsafe_uid(), &[PathBuf::from("/bin/sh")], true),
                Err(NotGui::ProcInaccessible)
            );
        }
    }

    // Unix only: ttys, modes and groups.
    #[cfg(unix)]
    #[test]
    fn gui_classification_by_inode_and_mode() {
        #[cfg(not(target_os = "macos"))]
        use std::os::unix::fs::PermissionsExt;
        let me = std::process::id();
        let own = unsafe_uid();
        let exe = std::env::current_exe().unwrap();
        // a copy of the test binary is a different file (inode): not the GUI
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("sesa-gui");
        std::fs::copy(&exe, &copy).unwrap();
        assert_eq!(
            classify_gui(me, own, std::slice::from_ref(&copy), true),
            Err(NotGui::OtherExecutable)
        );
        assert_eq!(
            classify_gui(me, own, &[dir.path().join("missing")], true),
            Err(NotGui::NoGuiBinary)
        );
        // macOS: a hard link is the same file at another path, not the GUI
        #[cfg(target_os = "macos")]
        {
            let link = dir.path().join("link");
            if std::fs::hard_link(&exe, &link).is_ok() {
                assert_eq!(
                    classify_gui(me, own, std::slice::from_ref(&link), true),
                    Err(NotGui::OtherExecutable)
                );
            }
        }
        // a hard link is the same inode: the GUI (ld env allowed: the test run may set it)
        #[cfg(not(target_os = "macos"))]
        let link = dir.path().join("link");
        #[cfg(not(target_os = "macos"))]
        if std::fs::hard_link(&exe, &link).is_ok() {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let ok = classify_gui(me, own, std::slice::from_ref(&link), true);
            assert!(ok.is_ok(), "{ok:?}");
            // world-writable directory: refused
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o702)).unwrap();
            assert!(matches!(
                classify_gui(me, own, std::slice::from_ref(&link), true),
                Err(NotGui::Writable(_))
            ));
        }
        // the test binary itself, trusted directory expected (target dir is private)
        if let Ok(m) = std::fs::metadata(&exe)
            && !writable_by_others(&m, own)
            && is_trusted_binary(exe.parent().unwrap(), own)
        {
            let res = classify_gui(me, own, &[exe], true);
            // macOS: never the GUI without the audit token of a connected peer
            #[cfg(target_os = "macos")]
            assert_eq!(res, Err(NotGui::NoAuditToken));
            #[cfg(not(target_os = "macos"))]
            assert!(res.is_ok(), "{res:?}");
        }
    }

    // Linux only: the group and passwd files.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn private_groups() {
        let grp = "root:x:0:\nusers:x:100:alice,bob\nalice:x:1000:\nteam:x:1001:alice\nshared:x:1002:alice,carol\n";
        assert!(group_is_private(1000, Some("alice"), grp), "empty member list");
        assert!(group_is_private(1001, Some("alice"), grp), "only the owner");
        assert!(!group_is_private(1002, Some("alice"), grp), "another member");
        assert!(!group_is_private(100, Some("alice"), grp));
        assert!(!group_is_private(4242, Some("alice"), grp), "unknown group");
        let pw = "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
        assert_eq!(user_name(1000, pw).as_deref(), Some("alice"));
        assert_eq!(user_name(7, pw), None);
    }

    // Unix only: ttys, modes and groups.
    #[cfg(unix)]
    #[test]
    fn writable_file_is_not_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let own = unsafe_uid();
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("x");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!writable_by_others(&std::fs::metadata(&f).unwrap(), own));
        // group-writable counts unless the group is private to the owner
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o775)).unwrap();
        let g = std::fs::metadata(&f).unwrap().gid();
        let private = group_private_to(g, own);
        assert_eq!(writable_by_others(&std::fs::metadata(&f).unwrap(), own), !private);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(writable_by_others(&std::fs::metadata(&f).unwrap(), own));
    }

    // Unix only: ttys, modes and groups.
    #[cfg(unix)]
    fn unsafe_uid() -> u32 {
        sesa_platform::user::current_uid()
    }
}
