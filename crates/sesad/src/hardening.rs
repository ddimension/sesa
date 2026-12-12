//! Process hardening: no core dumps, not ptrace-able / dumpable by same-uid processes.

/// Applies `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`; logs a warning when not possible.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn apply() {
    // SAFETY: prctl with PR_SET_DUMPABLE and plain integer arguments has no memory effects.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        tracing::warn!(
            "could not set PR_SET_DUMPABLE=0: {}",
            std::io::Error::last_os_error()
        );
    }
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid rlimit struct that outlives the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const lim) };
    if rc != 0 {
        tracing::warn!(
            "could not set RLIMIT_CORE=0: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply() {
    tracing::warn!("process hardening is only implemented on Linux");
}

/// Effective uid of this process.
#[allow(unsafe_code)]
pub fn own_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Only peers with the daemon's own uid may connect.
pub fn uid_allowed(peer_uid: u32, own_uid: u32) -> bool {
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
