//! Process hardening: no core dumps, not ptrace-able / dumpable by same-uid processes. The
//! Windows counterpart (process and thread DACLs, no error reports, mitigation policies) is in
//! `hardening_windows.rs`.

use sesa_ipc::peer::PeerCred;

#[cfg(windows)]
#[path = "hardening_windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::{apply, early, protect_thread};

/// Nothing has to happen before the first thread on Unix.
#[cfg(not(windows))]
pub const fn early() {}

/// Nothing to do per thread on Unix (the process flags cover all of them).
#[cfg(not(windows))]
pub const fn protect_thread() {}

/// Applies `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`; logs a warning when not possible.
#[cfg(target_os = "linux")]
#[expect(unsafe_code, reason = "std has no prctl or setrlimit")]
pub fn apply() {
    // SAFETY: prctl with PR_SET_DUMPABLE and plain integer arguments has no memory effects.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        tracing::warn!("could not set PR_SET_DUMPABLE=0: {}", std::io::Error::last_os_error());
    }
    let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `lim` is a valid rlimit struct that outlives the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const lim) };
    if rc != 0 {
        tracing::warn!("could not set RLIMIT_CORE=0: {}", std::io::Error::last_os_error());
    }
}

/// macOS: no core dumps, and in release builds `PT_DENY_ATTACH`, so that no debugger can attach
/// with `ptrace`; logs a warning when not possible. Debug builds stay debuggable.
///
/// `PT_DENY_ATTACH` does not protect the task port: another program can still read the memory
/// through `task_for_pid` unless the binary is signed with the hardened runtime and without the
/// `get-task-allow` entitlement (release signing, M2). root can always read it.
#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "std has no ptrace or setrlimit")]
pub fn apply() {
    if !cfg!(debug_assertions) {
        // SAFETY: PT_DENY_ATTACH takes no process, address or data and has no memory effects.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if rc != 0 {
            tracing::warn!("could not set PT_DENY_ATTACH: {}", std::io::Error::last_os_error());
        }
    }
    let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `lim` is a valid rlimit struct that outlives the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const lim) };
    if rc != 0 {
        tracing::warn!("could not set RLIMIT_CORE=0: {}", std::io::Error::last_os_error());
    }
}

/// Other Unix systems: nothing is hardened.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn apply() {
    tracing::warn!("process hardening is only implemented on Linux and macOS");
}

/// Effective uid of this process (Windows: a number derived from the user's SID).
#[must_use]
pub fn own_uid() -> u32 {
    sesa_platform::user::current_uid()
}

/// Whether the other end of a local connection is the user the daemon runs as (the uid on
/// Unix, the SID on Windows).
#[cfg_attr(
    unix,
    expect(
        clippy::missing_const_for_fn,
        reason = "not const on Windows: calls a non-const function"
    )
)]
pub(crate) fn peer_allowed(peer: &PeerCred, own_uid: u32) -> bool {
    #[cfg(unix)]
    {
        uid_allowed(peer.uid, own_uid)
    }
    #[cfg(windows)]
    {
        let _ = own_uid;
        peer.is_current_user()
    }
}

/// Only peers with the daemon's own uid may connect.
#[must_use]
pub const fn uid_allowed(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_check() {
        assert!(uid_allowed(1000, 1000));
        assert!(!uid_allowed(1001, 1000));
        assert!(!uid_allowed(0, 1000));
    }
}
