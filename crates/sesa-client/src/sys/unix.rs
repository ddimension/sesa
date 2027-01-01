//! Unix: signals, process groups, `flock`, `setsid`.
#![expect(unsafe_code, reason = "std has no kill, signal, flock or setsid")]

/// A spawned command; on Unix its process group (if any) is all there is.
#[derive(Debug)]
pub struct Group;

/// Spawns `cmd`, with `new_group` as the leader of its own process group.
///
/// # Errors
///
/// Fails if the process cannot be spawned.
pub fn spawn(
    cmd: &mut tokio::process::Command,
    new_group: bool,
) -> std::io::Result<(tokio::process::Child, Group)> {
    if new_group {
        cmd.process_group(0);
    }
    Ok((cmd.spawn()?, Group))
}

/// Sends `sig` to process `pid`.
///
/// # Errors
///
/// Fails for a pid of 0 or out of range, or if `kill` fails.
pub fn signal_process(pid: u32, sig: i32) -> std::io::Result<()> {
    let pid = libc::pid_t::try_from(pid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "pid out of range"))?;
    if pid <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to signal pid <= 0",
        ));
    }
    // SAFETY: plain syscall with checked arguments (pid > 0).
    let rc = unsafe { libc::kill(pid, sig) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Sends `sig` to the process group `pgid` (the child must have been started as group leader).
///
/// # Errors
///
/// Fails for a group of 1 or less or out of range, or if `kill` fails.
pub fn signal_group(pgid: u32, sig: i32) -> std::io::Result<()> {
    let pgid = libc::pid_t::try_from(pgid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "pid out of range"))?;
    if pgid <= 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to signal pgid <= 1",
        ));
    }
    // SAFETY: plain syscall with checked arguments (pgid > 1, negated for the group).
    let rc = unsafe { libc::kill(-pgid, sig) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Restores the default action of `sig` and delivers it to this process (it normally ends the
/// process the way the signal would have without our handler). Does nothing if the signal is
/// ignored (inherited `SIG_IGN`): an ignored signal must never turn into a kill.
pub fn raise_default(sig: i32) {
    if sesa_pty::signal_ignored(sig) {
        return;
    }
    // SAFETY: plain syscalls; SIG_DFL is a valid disposition.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Asks the daemon with the given pid to reload its configuration (`SIGHUP`).
///
/// # Errors
///
/// Fails if the signal cannot be sent.
pub fn reload_daemon(pid: u32) -> std::io::Result<()> {
    signal_process(pid, libc::SIGHUP)
}

/// Advisory exclusive `flock` on a file; released when dropped (the file is closed).
#[derive(Debug)]
pub struct FileLock(
    #[expect(
        dead_code,
        reason = "held only so that dropping it closes the file and releases the lock"
    )]
    std::fs::File,
);

/// Tries to take an exclusive lock on `file` without blocking. `Ok(None)` if held elsewhere.
///
/// # Errors
///
/// Fails if `flock` fails for another reason than a held lock.
pub fn try_lock_exclusive(file: std::fs::File) -> std::io::Result<Option<FileLock>> {
    use std::os::fd::AsRawFd;
    // SAFETY: plain syscall on a valid, owned file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(Some(FileLock(file)));
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) }
}

/// Makes the child a detached daemon: new session (no controlling terminal), `umask 077`,
/// and every inherited descriptor above 2 marked close-on-exec.
pub fn detach_child(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure only calls async-signal-safe syscalls (setsid, umask, close_range)
    // and touches no memory shared with the parent.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::umask(0o077);
            // CLOSE_RANGE_CLOEXEC (kernel 5.11+): keeps std's own exec-status pipe intact.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32);
            // No close_range on macOS: mark each open descriptor close-on-exec (fcntl is
            // async-signal-safe), bounded by the descriptor limit.
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let max = libc::sysconf(libc::_SC_OPEN_MAX).clamp(64, 65_536);
                for fd in 3..max as libc::c_int {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
                        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                }
            }
            Ok(())
        });
    }
}

/// True if process `pid` exists and is not a zombie.
#[must_use]
pub fn process_alive(pid: u32) -> bool {
    let Ok(p) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if p <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks for existence/permission.
    let rc = unsafe { libc::kill(p, 0) };
    if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
        return false;
    }
    // A zombie (exited, not yet reaped) counts as gone.
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.rsplit_once(") ").map(|(_, rest)| rest.starts_with('Z')))
        != Some(true)
}
