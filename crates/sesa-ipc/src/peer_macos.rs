//! macOS implementation of [`crate::peer`]: `LOCAL_PEERCRED`, `LOCAL_PEERPID` and
//! `LOCAL_PEERTOKEN` for the peer of a socket, `libproc` and `sysctl` for processes, start
//! times against pid reuse. The environment of other processes is never read (see
//! [`ProcessInfo::read`]).
//!
//! Unlike `/proc` on Linux, command line and working directory of another user's process
//! (e.g. the root `login` of a terminal) are not available; they stay empty.

#![expect(unsafe_code, reason = "std has no peer credential or process query API")]

use std::ffi::OsStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use zeroize::Zeroizing;

use super::{
    PeerCred, PeerError, ProcessInfo, parse_procargs2, procargs_capacity, procargs_truncated,
    verify_same_process,
};

/// `proc_pidinfo` flavor of [`libc::proc_bsdshortinfo`], readable for every process.
const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;

/// `audit_token_t`: eight words; word 5 is the pid, word 7 the pid version.
type AuditToken = [u32; 8];
/// Index of the pid in an [`AuditToken`].
const TOKEN_PID: usize = 5;

impl PeerCred {
    /// Determines the credentials of the peer of a connected Unix socket.
    ///
    /// Pid and audit token are those of the process that last used the peer socket; uid and
    /// gid are those of the moment of the connection.
    ///
    /// # Errors
    /// If the credentials or the pid cannot be read. A missing audit token or start time (the
    /// peer has exited) is no error; [`PeerCred::is_alive`] is then `false`.
    pub fn from_socket<S: AsFd>(sock: &S) -> Result<Self, PeerError> {
        let fd = sock.as_fd().as_raw_fd();
        // SAFETY: xucred is a plain C struct, for which zero is valid.
        let cred: libc::xucred = unsafe { local_option(fd, libc::LOCAL_PEERCRED) }?;
        if cred.cr_version != libc::XUCRED_VERSION {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown xucred version").into());
        }
        // SAFETY: an integer.
        let pid: libc::pid_t = unsafe { local_option(fd, libc::LOCAL_PEERPID) }?;
        let pid = u32::try_from(pid)
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no peer pid"))?;
        // SAFETY: an array of integers.
        let audit_token = unsafe { local_option::<AuditToken>(fd, libc::LOCAL_PEERTOKEN) }.ok();
        let gid = if cred.cr_ngroups > 0 { cred.cr_groups[0] } else { 0 };
        let start = current_start(pid).ok();
        Ok(Self { pid, uid: cred.cr_uid, gid, audit_token, start })
    }

    /// Credentials of a child process of this one: the daemon's ssh, on whose behalf it takes
    /// the channels of a stdio link (ADR 0040 point 9).
    ///
    /// # Errors
    /// Never on macOS.
    pub fn of_child(pid: u32) -> Result<Self, PeerError> {
        let uid = sesa_platform::user::current_uid();
        Ok(Self { pid, uid, gid: 0, audit_token: None, start: current_start(pid).ok() })
    }

    /// The peer runs with the same effective uid as this process.
    #[must_use]
    pub fn is_current_user(&self) -> bool {
        self.uid == sesa_platform::user::current_uid()
    }

    /// The process seen at accept time still runs: same pid as in the audit token and same
    /// start time. `false` on any error.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        let Some(start) = self.start else { return false };
        if self.audit_token.is_some_and(|t| t[TOKEN_PID] != self.pid) {
            return false;
        }
        current_start(self.pid).is_ok_and(|now| now == start)
    }

    /// Checks that `info` is still the same process (start time) and the peer.
    #[must_use]
    pub fn verify(&self, info: &ProcessInfo) -> bool {
        info.pid == self.pid
            && self.start == Some(info.start_time_ticks)
            && self.is_alive()
            && verify_same_process(info)
    }
}

impl ProcessInfo {
    /// Reads parent, uid, start time, executable, arguments and working directory; only the
    /// first three are mandatory.
    ///
    /// The arguments come from `KERN_PROCARGS2`, whose buffer may also hold the environment:
    /// nothing after the last argument is ever read or kept, and the buffer is wiped.
    ///
    /// # Errors
    /// If the process does not exist (or is a zombie) or its start time cannot be read.
    pub fn read(pid: u32) -> Result<Self, PeerError> {
        let short = short_info(pid)?;
        let start_time_ticks = start_time_us(pid)?;
        Ok(Self {
            pid,
            ppid: short.pbsi_ppid,
            uid: short.pbsi_uid,
            exe: exe_path(pid),
            cmdline: cmdline(pid).unwrap_or_default(),
            cwd: cwd(pid),
            start_time_ticks,
        })
    }
}

/// Reads a `SOL_LOCAL` socket option of exactly the size of `T`.
///
/// # Safety
/// Every bit pattern, including all zero, must be a valid `T`.
unsafe fn local_option<T>(fd: libc::c_int, option: libc::c_int) -> io::Result<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    let size = libc::socklen_t::try_from(size_of::<T>()).map_err(io::Error::other)?;
    let mut len = size;
    // SAFETY: value/len point to valid memory of the given size.
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_LOCAL, option, value.as_mut_ptr().cast(), &raw mut len)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != size {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short socket option"));
    }
    // SAFETY: zero-initialised and filled by the kernel; the caller vouches for T.
    Ok(unsafe { value.assume_init() })
}

/// The pid as the C type; 0 (the kernel) is refused.
fn c_pid(pid: u32) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(pid)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "invalid pid"))
}

/// `proc_pidinfo` with a result of exactly the size of `T`.
///
/// # Safety
/// `T` must be the result type of `flavor`, and all zero must be a valid `T`.
unsafe fn pid_info<T>(pid: u32, flavor: libc::c_int) -> io::Result<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    let size = libc::c_int::try_from(size_of::<T>()).map_err(io::Error::other)?;
    // SAFETY: the buffer has `size` bytes.
    let n = unsafe { libc::proc_pidinfo(c_pid(pid)?, flavor, 0, value.as_mut_ptr().cast(), size) };
    if n != size {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zero-initialised and filled by the kernel; the caller vouches for T.
    Ok(unsafe { value.assume_init() })
}

/// Parent and uid; works for processes of other users, fails for zombies.
fn short_info(pid: u32) -> io::Result<libc::proc_bsdshortinfo> {
    // SAFETY: the flavor returns this plain C struct.
    unsafe { pid_info(pid, PROC_PIDT_SHORTBSDINFO) }
}

/// Start time in microseconds since the epoch.
///
/// From `KERN_PROC_PID`, which (unlike `PROC_PIDTBSDINFO`) also answers for processes of
/// other users. `struct kinfo_proc`, which libc lacks, starts with `p_starttime`.
fn start_time_us(pid: u32) -> io::Result<u64> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, c_pid(pid)?];
    let mut buf = [0u8; 1024];
    let len = sysctl_read(&mut mib, &mut buf)?;
    // struct timeval: 64-bit seconds, 32-bit microseconds
    let (sec, rest) = buf[..len]
        .split_first_chunk::<8>()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such process"))?;
    let usec = rest
        .first_chunk::<4>()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short kinfo_proc"))?;
    let usec = u64::from(u32::from_ne_bytes(*usec));
    Ok(u64::from_ne_bytes(*sec).saturating_mul(1_000_000).saturating_add(usec))
}

/// Start time of a running (not zombie) process.
fn current_start(pid: u32) -> io::Result<u64> {
    short_info(pid)?;
    start_time_us(pid)
}

/// Reads the value of `mib` into `buf` and returns its length.
fn sysctl_read(mib: &mut [libc::c_int], buf: &mut [u8]) -> io::Result<usize> {
    let count = libc::c_uint::try_from(mib.len()).map_err(io::Error::other)?;
    let mut len = buf.len();
    // SAFETY: mib has `count` entries, buf has `len` bytes, nothing is written to the kernel.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            count,
            buf.as_mut_ptr().cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(len.min(buf.len()))
}

/// Largest argument block the kernel hands out (`KERN_ARGMAX`).
fn arg_max() -> io::Result<usize> {
    // SAFETY: plain call.
    let max = unsafe { libc::sysconf(libc::_SC_ARG_MAX) };
    usize::try_from(max).map_err(io::Error::other)
}

/// The size the kernel expects for the value of `mib` (an upper bound for `KERN_PROCARGS2`).
fn sysctl_size(mib: &mut [libc::c_int]) -> io::Result<usize> {
    let count = libc::c_uint::try_from(mib.len()).map_err(io::Error::other)?;
    let mut len = 0;
    // SAFETY: mib has `count` entries; with a null buffer only `len` is written.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            count,
            std::ptr::null_mut(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(len)
}

/// The complete `KERN_PROCARGS2` block of `pid` (`argc`, executable path, arguments,
/// environment), wiped when dropped. Only for the argument list and the loader variable check
/// of the GUI: nothing else may keep the environment of a peer.
///
/// A buffer that is too small receives the **end** of the area, which is the environment, and
/// not an error. The size is therefore asked for first, and a result that fills the buffer
/// counts as truncated.
///
/// # Errors
/// If the process cannot be read, or its block is larger than the limit or did not fit.
pub fn read_procargs(pid: u32) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, c_pid(pid)?];
    let capacity = procargs_capacity(sysctl_size(&mut mib)?, arg_max()?)
        .ok_or_else(|| io::Error::other("the argument block is too large"))?;
    let mut buf = Zeroizing::new(vec![0u8; capacity]);
    let len = sysctl_read(&mut mib, &mut buf)?;
    if procargs_truncated(len, capacity) {
        return Err(io::Error::other("the argument block did not fit the buffer"));
    }
    buf.truncate(len);
    Ok(buf)
}

/// The arguments of a process of the same user.
fn cmdline(pid: u32) -> io::Result<Vec<String>> {
    Ok(parse_procargs2(&read_procargs(pid)?))
}

/// Path of the program.
fn exe_path(pid: u32) -> Option<PathBuf> {
    let mut buf = [0u8; 4096]; // PROC_PIDPATHINFO_MAXSIZE
    // SAFETY: the buffer has the given size.
    let n = unsafe { libc::proc_pidpath(c_pid(pid).ok()?, buf.as_mut_ptr().cast(), 4096) };
    let n = usize::try_from(n).ok().filter(|n| *n > 0)?;
    Some(PathBuf::from(OsStr::from_bytes(buf.get(..n)?)))
}

/// Working directory of a process of the same user.
fn cwd(pid: u32) -> Option<PathBuf> {
    // SAFETY: the flavor returns this plain C struct.
    let info: libc::proc_vnodepathinfo =
        unsafe { pid_info(pid, libc::PROC_PIDVNODEPATHINFO) }.ok()?;
    let path: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .as_flattened()
        .iter()
        .map(|c| c.cast_unsigned())
        .take_while(|c| *c != 0)
        .collect();
    (!path.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(&path)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code: a panic is the failure report")]

    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use super::*;

    #[test]
    fn own_process() {
        let me = ProcessInfo::read(std::process::id()).unwrap();
        assert_eq!(me.ppid, std::os::unix::process::parent_id());
        assert_eq!(me.uid, sesa_platform::user::current_uid());
        assert_eq!(me.cmdline, std::env::args().collect::<Vec<_>>());
        assert_eq!(me.cwd, std::env::current_dir().ok());
        assert!(me.exe.is_some());
        // checks the assumed layout of `kinfo_proc` against the typed structure
        // SAFETY: the flavor returns this plain C struct.
        let bsd: libc::proc_bsdinfo = unsafe { pid_info(me.pid, libc::PROC_PIDTBSDINFO) }.unwrap();
        assert_eq!(me.start_time_ticks, bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec);
    }

    #[test]
    fn chain_reaches_launchd_through_other_users() {
        let chain = super::super::process_chain(std::process::id());
        assert_eq!(chain.last().map(|p| p.pid), Some(1));
    }

    #[test]
    fn environment_is_not_part_of_the_arguments() {
        // /bin/sleep is a platform binary (the kernel omits its environment itself), so the
        // child is a copy of this test binary.
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg0("")
            .args(["--ignored", "--exact", "peer::macos::tests::sleeper"])
            .env("SESA_TEST_MARKER", "do-not-read")
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let info = ProcessInfo::read(child.id()).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(info.cmdline, ["--ignored", "--exact", "peer::macos::tests::sleeper"]);
    }

    #[test]
    #[ignore = "helper process of environment_is_not_part_of_the_arguments"]
    fn sleeper() {
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}
