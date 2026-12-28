//! Windows: every command runs in a Job Object with `KILL_ON_JOB_CLOSE`, which replaces
//! process groups and signals (ADR 0040 point 7). "Signalling" terminates the job (or the
//! process) with the exit code `128 + signal`.
#![expect(unsafe_code, reason = "std has no job objects, thread snapshots or handle flags")]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::ptr::null;
use std::sync::{Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    GetConsoleCP, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED, DETACHED_PROCESS, OpenProcess,
    OpenThread, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    ResumeThread, THREAD_SUSPEND_RESUME, TerminateProcess, WaitForSingleObject,
};

/// Unix number of `SIGKILL`, used by callers on both platforms.
const SIGKILL: i32 = 9;

/// Turns a `BOOL` result into the last OS error.
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Takes ownership of a handle that the API returned (null on failure).
fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a fresh handle that nobody else closes.
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }
}

/// Jobs of the running commands by the pid of their first process.
static JOBS: Mutex<Vec<(u32, OwnedHandle)>> = Mutex::new(Vec::new());

/// The locked job list; a poisoned lock is still usable.
fn jobs() -> MutexGuard<'static, Vec<(u32, OwnedHandle)>> {
    JOBS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The job of a spawned command. Dropping it ends every process that is still in it.
#[derive(Debug)]
pub struct Group(u32);

impl Drop for Group {
    fn drop(&mut self) {
        // closing the handle kills what is left (KILL_ON_JOB_CLOSE)
        jobs().retain(|(pid, _)| *pid != self.0);
    }
}

/// A job that kills its processes when its handle is closed.
#[expect(clippy::cast_possible_truncation, reason = "a struct size fits u32")]
fn new_job() -> io::Result<OwnedHandle> {
    // SAFETY: no name, default security.
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    // SAFETY: plain data of the size passed.
    unsafe {
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        ))?;
    }
    Ok(job)
}

/// Resumes the (only) thread of a process that was created suspended.
#[expect(clippy::cast_possible_truncation, reason = "a struct size fits u32")]
#[expect(clippy::borrow_as_ptr, reason = "the reference is valid for the whole call")]
fn resume(pid: u32) -> io::Result<()> {
    // SAFETY: plain call.
    let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) })?;
    // SAFETY: zero is valid for this plain struct.
    let mut e: THREADENTRY32 = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<THREADENTRY32>() as u32;
    // SAFETY: valid snapshot and a sized entry.
    let mut ok = unsafe { Thread32First(snapshot.as_raw_handle(), &mut e) };
    let mut resumed = false;
    while ok != 0 {
        if e.th32OwnerProcessID == pid {
            // SAFETY: plain call; a null handle is an error.
            let t = owned(unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, e.th32ThreadID) })?;
            // SAFETY: a valid thread handle.
            if unsafe { ResumeThread(t.as_raw_handle()) } == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            resumed = true;
        }
        // SAFETY: as above.
        ok = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut e) };
    }
    if resumed {
        Ok(())
    } else {
        Err(io::Error::other("cannot find the thread of the new process"))
    }
}

/// Highest handle value [`seal_inherited_handles`] looks at (handle values are small multiples
/// of 4, inherited ones keep the value they had in the parent).
const MAX_HANDLE_VALUE: usize = 0x1_0000;

/// Clears `HANDLE_FLAG_INHERIT` on every handle of this process. Call it first thing in `main`,
/// before anything is spawned.
///
/// Rust's `std` (and therefore tokio) starts children with `bInheritHandles = TRUE`, so every
/// inheritable handle of sesa reaches them: first of all the pipes of the agent harness (the
/// JSON-RPC stream of the MCP server, the captured output of `sesa run`), past the masker and
/// the output mode. `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` would limit them per child, but `std`
/// does not offer it on stable Rust. The handles a child is meant to have are not affected:
/// `std` hands it fresh inheritable duplicates (also for `Stdio::inherit()`).
pub fn seal_inherited_handles() {
    for value in (4..=MAX_HANDLE_VALUE).step_by(4) {
        // SAFETY: plain call; a value that is no handle only fails.
        unsafe { SetHandleInformation(value as HANDLE, HANDLE_FLAG_INHERIT, 0) };
    }
    clear_std_inherit();
}

/// The three standard handles are no longer inherited.
fn clear_std_inherit() {
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: plain calls; a null or invalid handle only fails.
        unsafe {
            let h = GetStdHandle(which);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Spawns `cmd` suspended, puts it into its own job and resumes it, so that no grandchild can
/// escape. With `new_group` it also gets its own console process group (our Ctrl+C does not
/// reach it).
///
/// # Errors
///
/// Fails if the job or process cannot be set up; the child is killed then.
pub fn spawn(
    cmd: &mut tokio::process::Command,
    new_group: bool,
) -> io::Result<(tokio::process::Child, Group)> {
    let mut flags = CREATE_SUSPENDED;
    if new_group {
        flags |= CREATE_NEW_PROCESS_GROUP;
    }
    // SAFETY: no memory effects; 0 means that this process has no console.
    if unsafe { GetConsoleCP() } == 0 {
        flags |= CREATE_NO_WINDOW;
    }
    cmd.creation_flags(flags);
    let job = new_job()?;
    let mut child = cmd.spawn()?;
    let (Some(pid), Some(process)) = (child.id(), child.raw_handle()) else {
        return Err(io::Error::other("the new process is gone"));
    };
    // SAFETY: two valid handles.
    let assigned = check(unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) });
    if let Err(e) = assigned.and_then(|()| {
        jobs().push((pid, job));
        resume(pid)
    }) {
        let _ = child.start_kill();
        jobs().retain(|(p, _)| *p != pid);
        return Err(e);
    }
    Ok((child, Group(pid)))
}

/// `128 + sig`, as a Unix shell reports it.
fn exit_code_for(sig: i32) -> u32 {
    128 + u32::try_from(sig).unwrap_or(0)
}

/// Terminates the job of the command `pid`; `false` if there is none.
fn terminate_job(pid: u32, sig: i32) -> io::Result<bool> {
    let jobs = jobs();
    let Some((_, job)) = jobs.iter().find(|(p, _)| *p == pid) else {
        return Ok(false);
    };
    // SAFETY: a valid job handle.
    check(unsafe { TerminateJobObject(job.as_raw_handle(), exit_code_for(sig)) })?;
    Ok(true)
}

/// Ends process `pid` (the whole job if it is a command of ours); Windows has no signals.
///
/// # Errors
///
/// Fails for pid 0 or if the process cannot be terminated.
pub fn signal_process(pid: u32, sig: i32) -> io::Result<()> {
    if pid == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "refusing to signal pid 0"));
    }
    if terminate_job(pid, sig)? {
        return Ok(());
    }
    // SAFETY: plain call; a null handle is an error.
    let h = owned(unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) })?;
    // SAFETY: a valid process handle.
    check(unsafe { TerminateProcess(h.as_raw_handle(), exit_code_for(sig)) })
}

/// Ends every process of the job of the command `pgid` (see [`spawn`]).
///
/// # Errors
///
/// Fails if there is no job for the process or it cannot be terminated.
pub fn signal_group(pgid: u32, sig: i32) -> io::Result<()> {
    if terminate_job(pgid, sig)? {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::NotFound, "no job for this process"))
    }
}

/// Ends this process as the console event would have without our handler. `sig` uses the Unix
/// numbers; the exit code is `128 + sig`.
pub fn raise_default(sig: i32) {
    if sig != SIGKILL {
        std::process::exit(128 + sig);
    }
}

/// Advisory exclusive lock (`LockFileEx`) on a file; released when dropped.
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
/// Fails if locking fails for another reason than a held lock.
pub fn try_lock_exclusive(file: std::fs::File) -> io::Result<Option<FileLock>> {
    match file.try_lock() {
        Ok(()) => Ok(Some(FileLock(file))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Makes the child a detached daemon: no console, its own process group, and our standard
/// handles are not inherited (a caller waiting for the end of our output must not wait for it).
pub fn detach_child(cmd: &mut std::process::Command) {
    clear_std_inherit();
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

/// True if process `pid` exists and has not exited.
#[must_use]
#[expect(clippy::cast_possible_wrap, reason = "Win32 error codes are small")]
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: plain call.
    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    match owned(h) {
        // SAFETY: a valid process handle.
        Ok(h) => unsafe { WaitForSingleObject(h.as_raw_handle(), 0) == WAIT_TIMEOUT },
        Err(e) => e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    /// `cmd` starts `ping` as a grandchild that holds our pipe: terminating the job ends both.
    #[tokio::test]
    async fn signalling_the_group_ends_the_grandchildren() {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/c", "ping -n 60 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let (mut child, _group) = spawn(&mut c, true).unwrap();
        let pid = child.id().unwrap();
        let mut out = child.stdout.take().unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(process_alive(pid));
        signal_group(pid, 15).unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), out.read_to_end(&mut rest))
            .await
            .expect("the grandchild is gone")
            .unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(status.code(), Some(128 + 15));
        assert!(!process_alive(pid));
    }

    #[tokio::test]
    async fn dropping_the_group_kills_the_command() {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/c", "ping -n 60 127.0.0.1 >NUL"]);
        let (mut child, group) = spawn(&mut c, false).unwrap();
        drop(group);
        tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("killed with the job")
            .unwrap();
        assert!(signal_group(child.id().unwrap_or(1), 9).is_err());
    }

    #[test]
    fn the_file_lock_is_exclusive() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        let open = || {
            std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&p).unwrap()
        };
        let first = try_lock_exclusive(open()).unwrap();
        assert!(first.is_some());
        assert!(try_lock_exclusive(open()).unwrap().is_none());
        drop(first);
        assert!(try_lock_exclusive(open()).unwrap().is_some());
    }
}
