//! Windows implementation of [`crate::peer`] (ADR 0040 point 3): named-pipe client/server pid,
//! Toolhelp snapshots for parent pids, creation times against pid reuse, and the command line and
//! working directory from the PEB of processes of the same user. The environment block of other
//! processes is never read.

#![expect(unsafe_code, reason = "std has no named pipe, Toolhelp or process query API")]

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::null_mut;

use sesa_platform::user::UserId;
use sesa_platform::windows::{current_user_sid, process_user_sid};
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use super::{MAX_CHAIN_DEPTH, PeerCred, PeerError, ProcessInfo};

/// Exit code that Windows reports for a running process.
const STILL_ACTIVE: u32 = 259;

/// Opens a process with the rights `access`.
fn open(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: plain call; a null handle is an error.
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a fresh handle that we own.
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }
}

impl PeerCred {
    /// Credentials of the client of a connected named-pipe **server** instance.
    ///
    /// # Errors
    /// If the client process of the pipe cannot be determined or opened.
    pub fn from_socket<S: AsRawHandle>(pipe: &S) -> Result<Self, PeerError> {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Self::from_pid(pid)
    }

    /// Credentials of the server process of a connected named-pipe **client**.
    ///
    /// # Errors
    /// If the server process of the pipe cannot be determined or opened.
    pub fn from_server_pipe<S: AsRawHandle>(pipe: &S) -> Result<Self, PeerError> {
        Self::from_pid(server_pid(pipe)?)
    }

    /// Refuses a process that was created after `at` (a `FILETIME`, when the connection was
    /// accepted): the pid of a client that has exited was reused.
    ///
    /// # Errors
    /// If the creation time cannot be read or lies after `at`.
    pub fn check_created_before(&self, at: u64) -> Result<(), PeerError> {
        let Some(h) = &self.process else {
            return Ok(());
        };
        if creation_time(h.as_raw_handle())? > at {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("pid {} was reused after the connection", self.pid),
            )
            .into());
        }
        Ok(())
    }

    /// Credentials of a child process of this one: the daemon's ssh, on whose behalf it takes
    /// the channels of a stdio link (ADR 0040 point 9).
    ///
    /// # Errors
    /// If the process or its user cannot be read.
    pub fn of_child(pid: u32) -> Result<Self, PeerError> {
        Self::from_pid(pid)
    }

    /// Opens the process and reads its token user; the handle keeps the pid from being reused.
    fn from_pid(pid: u32) -> Result<Self, PeerError> {
        let process = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        // SAFETY: a valid process handle.
        let user = UserId::from_raw(unsafe { process_user_sid(process.as_raw_handle()) }?);
        Ok(Self { pid, uid: user.numeric(), gid: 0, user, process: Some(process) })
    }

    /// The peer runs as the same user (SID) as this process.
    #[must_use]
    pub fn is_current_user(&self) -> bool {
        current_user_sid().is_ok_and(|me| me == self.user.as_str())
    }

    /// Process is still alive (without a handle: `true`).
    #[must_use]
    pub fn is_alive(&self) -> bool {
        let Some(h) = &self.process else { return true };
        let mut code = 0u32;
        // SAFETY: valid handle and out pointer.
        unsafe { GetExitCodeProcess(h.as_raw_handle(), &raw mut code) != 0 && code == STILL_ACTIVE }
    }

    /// Checks that `info` is still the same process (creation time) and alive (handle).
    #[must_use]
    pub fn verify(&self, info: &ProcessInfo) -> bool {
        info.pid == self.pid && self.is_alive() && verify_same_process(info)
    }
}

/// The process id of the server of a connected named-pipe client.
pub fn server_pid<S: AsRawHandle>(pipe: &S) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: valid pipe handle and out pointer.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// The system time as a `FILETIME` value, comparable with process creation times.
pub fn now_filetime() -> u64 {
    let mut t = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: valid out pointer.
    unsafe { GetSystemTimeAsFileTime(&raw mut t) };
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

/// `pid -> parent pid` of all processes.
#[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
fn parents() -> io::Result<HashMap<u32, u32>> {
    // SAFETY: plain call.
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle that we own.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(h) };
    let mut map = HashMap::new();
    // SAFETY: zero is valid for this plain struct.
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: valid snapshot and a sized entry.
    let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &raw mut e) };
    while ok != 0 {
        map.insert(e.th32ProcessID, e.th32ParentProcessID);
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &raw mut e) };
    }
    Ok(map)
}

/// Creation time as a FILETIME value (100 ns units).
fn creation_time(h: HANDLE) -> io::Result<u64> {
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: valid handle and out pointers.
    if unsafe {
        GetProcessTimes(h, &raw mut created, &raw mut exited, &raw mut kernel, &raw mut user)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Path of the program of the process behind `h`.
fn image_path(h: HANDLE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32768];
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the length of a fixed buffer of 32768 units"
    )]
    let mut len = buf.len() as u32;
    // SAFETY: the buffer has `len` elements.
    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut len) } == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

/// Splits a command line by the rules of the C runtime (`CommandLineToArgvW`).
fn split_command_line(line: &[u16]) -> Vec<String> {
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
    // An empty command line would make the API return the path of *this* executable.
    if line.is_empty() {
        return Vec::new();
    }
    let z: Vec<u16> = line.iter().copied().chain([0]).collect();
    let mut n = 0i32;
    // SAFETY: NUL-terminated input; the result is LocalFree'd below.
    let argv = unsafe { CommandLineToArgvW(z.as_ptr(), &raw mut n) };
    if argv.is_null() {
        return Vec::new();
    }
    let out = (0..usize::try_from(n).unwrap_or(0))
        .map(|i| {
            // SAFETY: `argv` has `n` NUL-terminated strings.
            unsafe {
                let p = *argv.add(i);
                #[expect(
                    clippy::maybe_infinite_iter,
                    reason = "ends at the terminating NUL of the string"
                )]
                let len = (0..).take_while(|j| *p.add(*j) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
            }
        })
        .collect();
    // SAFETY: allocated by CommandLineToArgvW.
    unsafe { LocalFree(argv.cast()) };
    out
}

/// Memory of another process (64-bit layout of its parameter block). Best effort.
#[cfg(target_pointer_width = "64")]
struct Parameters {
    /// Handle with read access to the memory.
    process: OwnedHandle,
    /// Address of `RTL_USER_PROCESS_PARAMETERS` in that process.
    at: usize,
}

#[cfg(target_pointer_width = "64")]
impl Parameters {
    /// Locates the parameter block of `pid`.
    #[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
    fn open(pid: u32) -> Option<Self> {
        use windows_sys::Wdk::System::Threading::{
            NtQueryInformationProcess, ProcessBasicInformation,
        };
        use windows_sys::Win32::System::Threading::{PROCESS_BASIC_INFORMATION, PROCESS_VM_READ};

        const PEB_PARAMETERS: usize = 0x20;

        let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ).ok()?;
        // SAFETY: zero is valid for this plain struct.
        let mut basic: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: valid handle; the buffer matches the information class.
        let status = unsafe {
            NtQueryInformationProcess(
                h.as_raw_handle(),
                ProcessBasicInformation,
                (&raw mut basic).cast(),
                size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if status != 0 || basic.PebBaseAddress.is_null() {
            return None;
        }
        let mut params = Self { process: h, at: 0 };
        let mut ptr = [0u8; 8];
        params.read_at(basic.PebBaseAddress as usize + PEB_PARAMETERS, &mut ptr)?;
        params.at = usize::from_ne_bytes(ptr);
        Some(params)
    }

    /// Fills `buf` from `addr` of that process; `None` on a short read.
    fn read_at(&self, addr: usize, buf: &mut [u8]) -> Option<()> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        let mut n = 0usize;
        // SAFETY: the destination has `buf.len()` bytes; the source is in the other process.
        let ok = unsafe {
            ReadProcessMemory(
                self.process.as_raw_handle(),
                addr as *const _,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &raw mut n,
            )
        };
        (ok != 0 && n == buf.len()).then_some(())
    }

    /// A `UNICODE_STRING` field: u16 length in bytes, u16 maximum, padding, u64 buffer.
    fn string(&self, offset: usize) -> Option<Vec<u16>> {
        let mut us = [0u8; 16];
        self.read_at(self.at + offset, &mut us)?;
        let len = usize::from(u16::from_ne_bytes([us[0], us[1]]));
        let at = usize::from_ne_bytes(us[8..16].try_into().ok()?);
        let mut bytes = vec![0u8; len & !1];
        if !bytes.is_empty() {
            self.read_at(at, &mut bytes)?;
        }
        Some(bytes.as_chunks::<2>().0.iter().map(|c| u16::from_ne_bytes(*c)).collect())
    }
}

/// The handle values of the standard input and output of `pid`, as that process sees them
/// (from its parameter block; 64-bit processes). `None` if it cannot be read.
#[cfg(target_pointer_width = "64")]
#[must_use]
pub fn standard_handles(pid: u32) -> Option<[usize; 2]> {
    const STANDARD_INPUT: usize = 0x20;
    const STANDARD_OUTPUT: usize = 0x28;
    let params = Parameters::open(pid)?;
    let handle = |offset: usize| {
        let mut b = [0u8; 8];
        params.read_at(params.at + offset, &mut b)?;
        Some(usize::from_ne_bytes(b))
    };
    Some([handle(STANDARD_INPUT)?, handle(STANDARD_OUTPUT)?])
}

/// See the 64-bit version.
#[cfg(not(target_pointer_width = "64"))]
pub fn standard_handles(_pid: u32) -> Option<[usize; 2]> {
    None
}

/// Command line and working directory from the PEB (64-bit layout). Best effort.
#[cfg(target_pointer_width = "64")]
fn peb_strings(pid: u32) -> Option<(Vec<String>, Option<PathBuf>)> {
    const CURRENT_DIRECTORY: usize = 0x38;
    const COMMAND_LINE: usize = 0x70;

    let params = Parameters::open(pid)?;
    let cmdline = params.string(COMMAND_LINE).map_or_default(|c| split_command_line(&c));
    let cwd = params.string(CURRENT_DIRECTORY).filter(|c| !c.is_empty()).map(|c| {
        let mut s = OsString::from_wide(&c).to_string_lossy().into_owned();
        // `C:\x\` -> `C:\x`, but `C:\` stays.
        if s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        PathBuf::from(s)
    });
    Some((cmdline, cwd))
}

#[cfg(not(target_pointer_width = "64"))]
fn peb_strings(_pid: u32) -> Option<(Vec<String>, Option<PathBuf>)> {
    None
}

/// Reads one process with the parent id the caller knows.
#[expect(clippy::similar_names, reason = "`pid`, `ppid` and `sid` are the usual names")]
fn read_with(pid: u32, ppid: u32) -> Result<ProcessInfo, PeerError> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let start_time_ticks = creation_time(h.as_raw_handle())?;
    // SAFETY: a valid process handle.
    let sid = unsafe { process_user_sid(h.as_raw_handle()) }.ok();
    let same_user = sid.is_some() && sid == current_user_sid().ok();
    let (cmdline, cwd) =
        if same_user { peb_strings(pid).unwrap_or_default() } else { (Vec::new(), None) };
    Ok(ProcessInfo {
        pid,
        ppid,
        uid: sid.map_or(u32::MAX, |s| UserId::from_raw(s).numeric()),
        exe: image_path(h.as_raw_handle()),
        cmdline,
        cwd,
        start_time_ticks,
    })
}

impl ProcessInfo {
    /// Reads one process. `start_time_ticks` is the creation time (FILETIME); command line and
    /// working directory only for processes of the same user.
    ///
    /// # Errors
    /// If the process cannot be listed or opened.
    #[expect(clippy::similar_names, reason = "`pid`, `ppid` and `sid` are the usual names")]
    pub fn read(pid: u32) -> Result<Self, PeerError> {
        let ppid = parents()?.get(&pid).copied().unwrap_or(0);
        read_with(pid, ppid)
    }
}

/// Chain `pid`, parents, ... up to [`MAX_CHAIN_DEPTH`] levels. It ends at a parent that has
/// exited, cannot be opened, or was created after its child (its pid was reused).
#[must_use]
pub fn process_chain(pid: u32) -> Vec<ProcessInfo> {
    let Ok(parents) = parents() else {
        return Vec::new();
    };
    walk(pid, |p| read_with(p, parents.get(&p).copied().unwrap_or(0)).ok())
}

/// [`process_chain`] with an injectable reader.
fn walk(pid: u32, read: impl Fn(u32) -> Option<ProcessInfo>) -> Vec<ProcessInfo> {
    let mut chain: Vec<ProcessInfo> = Vec::new();
    let mut cur = pid;
    while chain.len() < MAX_CHAIN_DEPTH && cur != 0 && chain.iter().all(|p| p.pid != cur) {
        let Some(info) = read(cur) else { break };
        if chain.last().is_some_and(|child| info.start_time_ticks > child.start_time_ticks) {
            break;
        }
        cur = info.ppid;
        chain.push(info);
    }
    chain
}

/// Re-reads the creation time (pid-reuse protection).
#[must_use]
pub fn verify_same_process(info: &ProcessInfo) -> bool {
    open(info.pid, PROCESS_QUERY_LIMITED_INFORMATION)
        .and_then(|h| creation_time(h.as_raw_handle()))
        .is_ok_and(|t| t == info.start_time_ticks)
}

#[cfg(test)]
#[expect(clippy::assert_is_empty, reason = "emptiness is what these tests state")]
mod tests {
    use super::*;

    #[expect(clippy::similar_names, reason = "`pid`, `ppid` and `sid` are the usual names")]
    fn p(pid: u32, ppid: u32, start: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            uid: 1,
            exe: None,
            cmdline: Vec::new(),
            cwd: None,
            start_time_ticks: start,
        }
    }

    #[test]
    fn walk_stops_at_a_reused_parent_pid_and_at_cycles() {
        let table = |pid: u32| match pid {
            10 => Some(p(10, 9, 300)),
            9 => Some(p(9, 8, 200)),
            // created after its "child": pid 8 was reused
            8 => Some(p(8, 7, 250)),
            20 => Some(p(20, 21, 5)),
            21 => Some(p(21, 20, 5)),
            _ => None,
        };
        let pids = |v: Vec<ProcessInfo>| v.iter().map(|p| p.pid).collect::<Vec<_>>();
        assert_eq!(pids(walk(10, table)), [10, 9]);
        assert_eq!(pids(walk(20, table)), [20, 21]);
        assert!(walk(1, table).is_empty());
    }

    #[test]
    fn a_process_younger_than_the_connection_is_refused() {
        let me = PeerCred::from_pid(std::process::id()).unwrap();
        me.check_created_before(now_filetime()).unwrap();
        assert!(me.check_created_before(1).is_err());
    }

    #[test]
    fn own_process_and_parent() {
        let me = ProcessInfo::read(std::process::id()).unwrap();
        assert!(verify_same_process(&me));
        assert_eq!(me.uid, sesa_platform::user::current_uid());
        let exe = me.exe.unwrap();
        assert_eq!(exe.file_name(), std::env::current_exe().unwrap().file_name());
        assert!(!process_chain(std::process::id()).is_empty());
    }

    #[test]
    fn command_line_and_cwd_of_a_child() {
        // `ping` waits a few seconds; wine and Windows both have it.
        let dir = std::env::temp_dir();
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 4 127.0.0.1 >NUL"])
            .current_dir(&dir)
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let chain = process_chain(child.id());
        let _ = child.kill();
        let _ = child.wait();
        let info = chain.first().unwrap();
        assert!(info.cmdline.iter().any(|a| a == "/c"), "{:?}", info.cmdline);
        assert!(info.cwd.is_some());
        assert_eq!(chain[1].pid, std::process::id());
    }

    #[test]
    fn splitting_like_the_c_runtime() {
        let w: Vec<u16> =
            r#""C:\Program Files\nodejs\node.exe" cli.js --x "a b""#.encode_utf16().collect();
        assert_eq!(
            split_command_line(&w),
            [r"C:\Program Files\nodejs\node.exe", "cli.js", "--x", "a b"]
        );
        assert!(split_command_line(&[]).is_empty());
    }
}
