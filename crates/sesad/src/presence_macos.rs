//! Approver presence on macOS (see the module documentation of `presence`): there is no
//! `/proc`, the facts of a process come from `libproc` and `sysctl`.
//!
//! **Executable.** The system reports the running binary as a path (`proc_pidpath`); its
//! identity is that of the file found there now, not necessarily of the one that was started
//! (`/proc/<pid>/exe` on Linux is the latter). Whoever can write the directory of the GUI can
//! put another program at that path, start it and restore the file. `classify_gui` therefore
//! also requires the path to be the configured one, which a program started elsewhere does not
//! have; the race inside that directory is closed by the code signature of the peer's audit
//! token (`gui_signature`), which identifies the running program itself.
//!
//! Every function answers "none" or "not permitted" when the system gives no answer, so that a
//! failed inspection never grants anything.

#![expect(unsafe_code, reason = "std has no libproc, sysctl or group database API")]

use std::ffi::{CStr, OsString};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;
use std::ptr::null_mut;

use super::{ProcTerm, StdioState, dev_major_minor, is_denied, named_group_is_private};

/// `PROC_PIDFDVNODEINFO` of `<sys/proc_info.h>`, which `libc` lacks.
const PROC_PIDFDVNODEINFO: libc::c_int = 1;
/// Largest buffer tried for a user or group record.
const MAX_RECORD: usize = 1 << 20;

/// `struct proc_fileinfo` of `<sys/proc_info.h>`.
#[repr(C)]
struct ProcFileInfo {
    /// Open flags.
    openflags: u32,
    /// Status flags.
    status: u32,
    /// File offset.
    offset: i64,
    /// Kind of file.
    kind: i32,
    /// Guard flags.
    guardflags: u32,
}

/// `struct vnode_fdinfo` of `<sys/proc_info.h>`.
#[repr(C)]
struct VnodeFdInfo {
    /// The open file.
    file: ProcFileInfo,
    /// The vnode behind it.
    vnode: libc::vnode_info,
}

/// `pid` as a process id of the system; `None` for 0 (the kernel, and "myself" for `getsid`).
fn os_pid(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|p| *p > 0)
}

/// `ESRCH` for a pid that cannot exist.
fn no_process() -> io::Error {
    io::Error::from_raw_os_error(libc::ESRCH)
}

/// Session of a process.
fn session_of(pid: u32) -> Option<u32> {
    let pid = os_pid(pid)?;
    // SAFETY: getsid takes no pointers.
    u32::try_from(unsafe { libc::getsid(pid) }).ok()
}

/// The process is in the session of the daemon. The session of `launchd` never counts: the jobs
/// it starts stay in it unless they make their own, so sharing it is no sign of anything.
pub fn same_session(pid: u32) -> bool {
    session_of(pid).is_some_and(|s| {
        s > 1 && session_of(1) != Some(s) && session_of(std::process::id()) == Some(s)
    })
}

/// The BSD facts of a process.
fn bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    let pid = os_pid(pid)?;
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = libc::c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: the buffer is valid for `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast(), size)
    };
    // SAFETY: zero is a valid value of every field, and the kernel filled the whole structure.
    (n == size).then(|| unsafe { info.assume_init() })
}

/// Controlling terminal, session and start time of a process; `None` if unreadable.
#[must_use]
pub fn read_term(pid: u32) -> Option<ProcTerm> {
    let info = bsd_info(pid)?;
    // `NODEV` (-1): no controlling terminal.
    let tty_nr = if info.e_tdev == u32::MAX { 0 } else { u64::from(info.e_tdev) };
    let start_ticks =
        info.pbi_start_tvsec.checked_mul(1_000_000)?.checked_add(info.pbi_start_tvusec)?;
    Some(ProcTerm { sid: session_of(pid)?, tty_nr, start_ticks })
}

/// `ttys003`, `console`, ... : the entry of `/dev` with this device number.
#[must_use]
pub fn tty_name(tty_nr: u64) -> String {
    let wanted = dev_major_minor(tty_nr);
    let found = std::fs::read_dir("/dev").ok().and_then(|dir| {
        dir.filter_map(Result::ok).find(|e| {
            e.metadata().is_ok_and(|m| {
                m.file_type().is_char_device() && dev_major_minor(m.rdev()) == wanted
            })
        })
    });
    found.map_or_else(
        || format!("tty{}:{}", wanted.0, wanted.1),
        |e| e.file_name().to_string_lossy().into_owned(),
    )
}

/// The vnode open as descriptor `fd` of `pid`; an error also for pipes and sockets.
fn fd_vnode(pid: u32, fd: libc::c_int) -> io::Result<libc::vnode_info> {
    let pid = os_pid(pid).ok_or_else(no_process)?;
    let mut info = MaybeUninit::<VnodeFdInfo>::zeroed();
    let size = libc::c_int::try_from(size_of::<VnodeFdInfo>()).map_err(io::Error::other)?;
    // SAFETY: the buffer is valid for `size` bytes.
    let n = unsafe {
        libc::proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEINFO, info.as_mut_ptr().cast(), size)
    };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    if n != size {
        return Err(io::Error::other("unexpected size of the descriptor information"));
    }
    // SAFETY: zero is a valid value of every field, and the kernel filled the whole structure.
    Ok(unsafe { info.assume_init() }.vnode)
}

/// Whether file descriptors 0 and 1 of `pid` are the character device `tty_nr` (the controlling
/// terminal): a command that reads and writes on a real terminal.
#[must_use]
pub fn stdio_state(pid: u32, tty_nr: u64) -> StdioState {
    for fd in [0, 1] {
        match fd_vnode(pid, fd) {
            Ok(v)
                if v.vi_stat.vst_mode & libc::S_IFMT == libc::S_IFCHR
                    && dev_major_minor(u64::from(v.vi_stat.vst_rdev))
                        == dev_major_minor(tty_nr) => {}
            #[expect(clippy::match_same_arms, reason = "the arms name separate cases")]
            Ok(_) => return StdioState::NotTty,
            Err(e) if is_denied(&e) => return StdioState::Inaccessible,
            Err(_) => return StdioState::NotTty,
        }
    }
    StdioState::Tty
}

/// Path of the executable of `pid`.
pub(super) fn exe_path(pid: u32) -> io::Result<PathBuf> {
    let pid = os_pid(pid).ok_or_else(no_process)?;
    let size = u32::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).map_err(io::Error::other)?;
    let mut buf = vec![0u8; size as usize];
    // SAFETY: the buffer is valid for `size` bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), size) };
    let len = usize::try_from(n).unwrap_or(0);
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

/// Ids of all processes; empty if the system gives no answer.
fn all_pids() -> Vec<u32> {
    // SAFETY: without a buffer only the number of processes is returned.
    let count = unsafe { libc::proc_listallpids(null_mut(), 0) };
    // room for processes started meanwhile
    let mut pids = vec![0 as libc::pid_t; usize::try_from(count).unwrap_or(0) + 64];
    let bytes = libc::c_int::try_from(size_of_val(pids.as_slice())).unwrap_or(0);
    // SAFETY: the buffer is valid for `bytes` bytes.
    let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    pids.truncate(usize::try_from(n).unwrap_or(0));
    pids.into_iter().filter_map(|p| u32::try_from(p).ok()).collect()
}

/// True if a process of the user `uid` runs one of `paths`. Only to decide whether to start the
/// GUI: it grants nothing.
pub fn runs_any(paths: &[PathBuf], uid: u32) -> bool {
    let wanted: Vec<PathBuf> = paths.iter().filter_map(|p| std::fs::canonicalize(p).ok()).collect();
    !wanted.is_empty()
        && all_pids().into_iter().any(|pid| {
            bsd_info(pid).is_some_and(|i| i.pbi_uid == uid)
                && exe_path(pid).is_ok_and(|exe| wanted.contains(&exe))
        })
}

/// The file the process `pid` runs and its path (see the module documentation).
pub(super) fn peer_exe(pid: u32) -> io::Result<(std::fs::Metadata, Option<PathBuf>)> {
    let path = exe_path(pid)?;
    Ok((std::fs::metadata(&path)?, Some(path)))
}

/// The arguments and environment of `pid` as NUL separated strings (`KERN_PROCARGS2`). Only for
/// the check of the GUI process: nothing else reads a peer's environment. A block that cannot be
/// read completely is an error, never a partial environment.
pub(super) fn peer_environ(pid: u32) -> io::Result<Vec<u8>> {
    let block = sesa_ipc::peer::read_procargs(pid)?;
    super::procargs_strings(&block)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::other("the argument block is too short"))
}

/// A C string of a user or group record.
///
/// # Safety
/// `p` is null or points to a NUL terminated string that lives during the call.
unsafe fn text(p: *const libc::c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: not null, and NUL terminated by the contract above.
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_owned)
}

/// Calls `lookup` with a growing buffer until the record fits.
fn with_buffer<T>(lookup: impl Fn(&mut [libc::c_char]) -> (libc::c_int, Option<T>)) -> Option<T> {
    let mut buf: Vec<libc::c_char> = vec![0; 4096];
    loop {
        match lookup(&mut buf) {
            (libc::ERANGE, _) if buf.len() < MAX_RECORD => buf.resize(buf.len() * 2, 0),
            (0, found) => return found,
            _ => return None,
        }
    }
}

/// Login name of `uid` (Directory Services; `/etc/passwd` does not list the users).
fn user_name(uid: u32) -> Option<String> {
    with_buffer(|buf| {
        let mut rec = MaybeUninit::<libc::passwd>::zeroed();
        let mut out: *mut libc::passwd = null_mut();
        // SAFETY: all pointers are valid, the buffer has the declared length.
        let rc = unsafe {
            libc::getpwuid_r(uid, rec.as_mut_ptr(), buf.as_mut_ptr(), buf.len(), &raw mut out)
        };
        if rc != 0 || out.is_null() {
            return (rc, None);
        }
        // SAFETY: `out` points to `rec`, whose strings live in `buf`.
        (0, unsafe { text((*out).pw_name) })
    })
}

/// Name and listed members of the group `gid`.
fn group(gid: u32) -> Option<(String, Vec<String>)> {
    with_buffer(|buf| {
        let mut rec = MaybeUninit::<libc::group>::zeroed();
        let mut out: *mut libc::group = null_mut();
        // SAFETY: all pointers are valid, the buffer has the declared length.
        let rc = unsafe {
            libc::getgrgid_r(gid, rec.as_mut_ptr(), buf.as_mut_ptr(), buf.len(), &raw mut out)
        };
        if rc != 0 || out.is_null() {
            return (rc, None);
        }
        // SAFETY: `out` points to `rec`, whose strings and member list live in `buf`.
        let (name, mut member) = unsafe { (text((*out).gr_name), (*out).gr_mem) };
        let mut members = Vec::new();
        while !member.is_null() {
            // SAFETY: the list is an array of pointers ended by a null pointer; it may be
            // unaligned within the buffer on macOS.
            let entry = unsafe { member.read_unaligned() };
            if entry.is_null() {
                break;
            }
            // SAFETY: a non-null entry is a NUL terminated string in `buf`. A name that is not
            // UTF-8 becomes a member that matches nobody.
            members.push(unsafe { text(entry) }.unwrap_or_default());
            // SAFETY: the terminating null pointer was not reached yet.
            member = unsafe { member.add(1) };
        }
        (0, name.map(|n| (n, members)))
    })
}

/// Gid of the group `name` through Directory Services (`getgrnam_r`); macOS keeps most groups
/// outside `/etc/group`.
pub fn gid_by_name(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    with_buffer(|buf| {
        let mut rec = MaybeUninit::<libc::group>::zeroed();
        let mut out: *mut libc::group = null_mut();
        // SAFETY: all pointers are valid, the name is NUL terminated, the buffer has the
        // declared length.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                rec.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out,
            )
        };
        if rc != 0 || out.is_null() {
            return (rc, None);
        }
        // SAFETY: `out` points to `rec`.
        (0, Some(unsafe { (*out).gr_gid }))
    })
}

/// True if only the user `uid` is in the group `gid` (`false` if either is unknown).
pub(super) fn group_private_to(gid: u32, uid: u32) -> bool {
    match (user_name(uid), group(gid)) {
        (Some(owner), Some((name, members))) => named_group_is_private(&owner, &name, &members),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::presence::has_ld_env;

    /// Kills the child when the test ends.
    struct Kill(Child);

    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A new pseudo terminal: (master, slave).
    fn pty() -> (OwnedFd, OwnedFd) {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: valid out pointers; name, settings and size are optional.
        let rc = unsafe {
            libc::openpty(&raw mut master, &raw mut slave, null_mut(), null_mut(), null_mut())
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        // SAFETY: both descriptors are new and owned by nobody else.
        unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
    }

    #[test]
    fn own_process_facts() {
        let me = std::process::id();
        let t = read_term(me).unwrap();
        // SAFETY: getsid(0) takes no pointers.
        assert_eq!(i64::from(t.sid), i64::from(unsafe { libc::getsid(0) }));
        assert!(t.start_ticks > 1_000_000_000_000_000, "{}", t.start_ticks);
        assert_eq!(read_term(me), Some(t));
        assert_eq!(read_term(0), None);
        assert_eq!(read_term(u32::MAX - 1), None);
        // a test runner started by launchd is in the session of launchd, which never counts
        let own = session_of(me).unwrap();
        assert_eq!(same_session(me), own > 1 && session_of(1) != Some(own));
        assert!(!same_session(1));
        assert!(!same_session(0));
        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(exe_path(me).unwrap(), exe);
        assert!(peer_environ(me).is_ok());
        assert!(user_name(sesa_platform::user::current_uid()).is_some());
        assert_eq!(group(0).map(|g| g.0).as_deref(), Some("wheel"));
    }

    #[test]
    fn a_running_program_is_found_by_its_path() {
        let uid = sesa_platform::user::current_uid();
        let exe = std::env::current_exe().unwrap();
        assert!(runs_any(std::slice::from_ref(&exe), uid));
        assert!(!runs_any(&[exe], uid + 1), "another user");
        assert!(!runs_any(&[PathBuf::from("/nonexistent/sesa-gui")], uid));
        assert!(!runs_any(&[], uid));
    }

    #[test]
    fn stdio_of_a_child() {
        let (_master, slave) = pty();
        let rdev = std::fs::File::from(slave.try_clone().unwrap()).metadata().unwrap().rdev();
        assert!(tty_name(rdev).starts_with("ttys"), "{}", tty_name(rdev));
        let child = Command::new("/bin/sleep")
            .arg("10")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave))
            .spawn()
            .unwrap();
        let child = Kill(child);
        assert_eq!(stdio_state(child.0.id(), rdev), StdioState::Tty);
        assert_eq!(stdio_state(child.0.id(), rdev + 1), StdioState::NotTty);
        let piped =
            Command::new("/bin/sleep").arg("10").stdin(Stdio::piped()).spawn().map(Kill).unwrap();
        assert_eq!(stdio_state(piped.0.id(), rdev), StdioState::NotTty);
    }

    /// Only a child of [`loader_variables_of_a_process_are_seen`].
    #[test]
    #[ignore = "helper process of another test"]
    fn sleeper() {
        std::thread::sleep(Duration::from_secs(10));
    }

    /// The check of the GUI environment is worthless if the system hides the variables.
    #[test]
    fn loader_variables_of_a_process_are_seen() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "presence::mac::tests::sleeper"])
            .env("DYLD_LIBRARY_PATH", "/nonexistent")
            .stdout(Stdio::null())
            .spawn()
            .map(Kill)
            .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !peer_environ(child.0.id()).is_ok_and(|e| has_ld_env(&e)) {
            assert!(Instant::now() < until, "DYLD_LIBRARY_PATH not visible");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
