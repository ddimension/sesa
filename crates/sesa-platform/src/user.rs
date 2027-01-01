//! Identity of the current user and a few machine facts.

use std::fmt;
use std::io;

/// Opaque, comparable id of a user account: the uid on Unix, the SID string on Windows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    /// Wraps the textual form (uid in decimal, or a `S-1-...` SID).
    pub fn from_raw(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The textual form: uid in decimal or a `S-1-...` SID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 32-bit number used where the wire and process structures carry a `uid`: the uid
    /// itself on Unix, a hash of the SID on Windows (compare [`UserId`]s where it matters).
    #[must_use]
    #[expect(clippy::cast_possible_truncation, reason = "the hash is folded to 32 bits on purpose")]
    pub fn numeric(&self) -> u32 {
        self.0.parse().unwrap_or_else(|_| {
            let h = fnv1a(self.0.as_bytes());
            (h ^ (h >> 32)) as u32
        })
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The user this process runs as (effective uid / token user).
///
/// # Errors
/// Never on Unix.
#[cfg(unix)]
pub fn current_user_id() -> io::Result<UserId> {
    Ok(UserId(current_uid().to_string()))
}

/// The user this process runs as (effective uid / token user).
///
/// # Errors
/// If the token of the process cannot be read.
#[cfg(windows)]
pub fn current_user_id() -> io::Result<UserId> {
    crate::windows::current_user_sid().map(UserId)
}

/// [`UserId::numeric`] of the current user (`geteuid` on Unix).
#[cfg(unix)]
#[must_use]
pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    #[expect(unsafe_code, reason = "std has no geteuid")]
    unsafe {
        libc::geteuid()
    }
}

/// [`UserId::numeric`] of the current user; `u32::MAX` if the token cannot be read.
#[cfg(windows)]
#[must_use]
pub fn current_uid() -> u32 {
    current_user_id().map_or(u32::MAX, |u| u.numeric())
}

/// Short, stable hash of the current user (16 hex characters), for per-user object names.
/// Not a secret and not an authentication: access control is done by the object's permissions.
///
/// # Errors
/// If the current user cannot be determined.
pub fn user_hash() -> io::Result<String> {
    Ok(short_hash(current_user_id()?.as_str()))
}

/// An unguessable value of this user account, the same for every process: part of the names of
/// the named pipes, so that another user cannot create them first (ADR 0040 point 2). Created
/// on first use in `<profile>\AppData\Local\sesa\pipe-secret`, private to the user. The
/// profile comes from the system (`GetUserProfileDirectory`), not from the environment, so
/// that clients and daemon agree whatever their environment says.
///
/// # Errors
/// If the profile directory cannot be found or the secret cannot be read or created.
#[cfg(windows)]
pub fn pipe_secret() -> io::Result<String> {
    static SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(s) = SECRET.get() {
        return Ok(s.clone());
    }
    let dir = crate::windows::profile_directory()?.join("AppData").join("Local").join("sesa");
    let secret = secret_in(&dir)?;
    Ok(SECRET.get_or_init(|| secret).clone())
}

/// Reads or creates the secret file below `dir`.
#[cfg(windows)]
fn secret_in(dir: &std::path::Path) -> io::Result<String> {
    use std::io::Write;
    let file = dir.join("pipe-secret");
    let valid = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
    for _ in 0..8 {
        match std::fs::read_to_string(&file) {
            Ok(s) if valid(s.trim()) => return Ok(s.trim().to_owned()),
            // written by nobody but sesa, and atomically: a broken file is replaced
            Ok(_) => std::fs::remove_file(&file)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        crate::fs::create_private_dir_all(dir)?;
        let random = crate::windows::random_16()?;
        #[expect(clippy::format_collect, reason = "16 bytes, formatted once per profile")]
        let text: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = dir.join(format!("pipe-secret.{}.{}", std::process::id(), &text[..8]));
        crate::windows::create_file(&tmp, false)?.write_all(text.as_bytes())?;
        // fails if another process was faster: the next round reads its value
        let linked = std::fs::hard_link(&tmp, &file);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => return Ok(text),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("cannot create the pipe secret"))
}

/// FNV-1a 64 of `s` as 16 hex characters. Stable across processes and releases.
#[must_use]
pub fn short_hash(s: &str) -> String {
    format!("{:016x}", fnv1a(s.as_bytes()))
}

/// FNV-1a, 64 bit.
fn fnv1a(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, c| (h ^ u64::from(*c)).wrapping_mul(0x0100_0000_01b3))
}

/// Stable id of this machine: `/etc/machine-id` on Unix, `MachineGuid` on Windows.
#[must_use]
pub fn machine_id() -> Option<String> {
    #[cfg(unix)]
    let v = std::fs::read_to_string("/etc/machine-id").ok();
    #[cfg(windows)]
    let v = crate::windows::machine_guid();
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Host name: the kernel's on Linux and macOS, `%COMPUTERNAME%` on Windows.
#[must_use]
pub fn host_name() -> Option<String> {
    #[cfg(target_os = "macos")]
    let v = kernel_host_name();
    #[cfg(all(unix, not(target_os = "macos")))]
    let v = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    #[cfg(windows)]
    let v = std::env::var("COMPUTERNAME").ok();
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// `gethostname` (macOS has no `/proc/sys/kernel/hostname`).
#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "std has no gethostname")]
fn kernel_host_name() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer has the given size.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?;
    name.to_str().ok().map(str::to_owned)
}

/// Login name from the environment (`USER` / `USERNAME`).
#[must_use]
pub fn user_name() -> Option<String> {
    let k = if cfg!(windows) { "USERNAME" } else { "USER" };
    std::env::var(k).ok().filter(|u| !u.is_empty())
}

/// Windows: name of the logon task of `sesad` in the Task Scheduler library; one per user (the SID
/// keeps the tasks of several users apart). Shared by `sesad`, which registers it, and
/// `sesa doctor`, which checks it.
#[must_use]
pub fn logon_task_name(user_sid: &str) -> String {
    format!(r"\sesa\sesad-{user_sid}")
}

/// Windows: file in the default state directory (`%LOCALAPPDATA%\sesa`) saying that the logon
/// task of `sesad` was set up or removed for this user, so the GUI never sets it up again.
pub const LOGON_TASK_MARKER: &str = "logon-task";

/// Creates [`LOGON_TASK_MARKER`] in `state_dir`; keeps an existing one.
///
/// # Errors
/// If the directory or the marker cannot be created.
pub fn record_logon_task(state_dir: &std::path::Path) -> io::Result<()> {
    crate::fs::create_private_dir_all(state_dir)?;
    match crate::fs::create_private_file(&state_dir.join(LOGON_TASK_MARKER)) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn the_pipe_secret_is_created_once_and_kept() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sesa");
        let first = secret_in(&dir).unwrap();
        assert_eq!(first.len(), 32);
        assert_eq!(secret_in(&dir).unwrap(), first);
        crate::fs::check_private(&dir.join("pipe-secret")).unwrap();
        std::fs::write(dir.join("pipe-secret"), "short").unwrap();
        assert_eq!(secret_in(&dir).unwrap().len(), 32);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn the_logon_task_marker_is_written_once() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sesa");
        record_logon_task(&dir).unwrap();
        record_logon_task(&dir).unwrap();
        assert!(dir.join(LOGON_TASK_MARKER).is_file());
    }

    #[test]
    fn ids_and_hashes() {
        let me = current_user_id().unwrap();
        assert_eq!(me, current_user_id().unwrap());
        assert_eq!(me.numeric(), current_uid());
        assert_eq!(user_hash().unwrap().len(), 16);
        // Reference values of FNV-1a 64: the hash must never change between releases.
        assert_eq!(short_hash(""), "cbf29ce484222325");
        assert_eq!(short_hash("a"), "af63dc4c8601ec8c");
        assert_eq!(UserId::from_raw("1000").numeric(), 1000);
    }
}
