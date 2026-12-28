//! Approver presence on Windows (ADR 0040; see the module documentation of `presence`).
//!
//! **Terminal.** The counterpart of the controlling terminal is the console of the process: it
//! must have one with a window handle (classic console or the pseudo console of Windows
//! Terminal, VS Code, ssh), its standard input and output must be console handles of it, and it
//! must run in the daemon's session or in the active console session. The daemon has no console
//! of its own and attaches to the peer's for the moment of the check.
//!
//! **Session binding.** A console has no session leader, and any process of the user could
//! attach to it. The session is therefore bound to the console *and* to the outermost ancestor
//! of the approver process that is attached to that console (the shell it was typed in): a
//! process that merely attached has no such ancestor. A same-user process can still forge its
//! parent at process creation, so the CLI approver is weaker here than on Linux (threat model);
//! `[approver] cli = false`, the default on Windows, leaves the GUI only.

#![expect(unsafe_code, reason = "std has no console, session or handle duplication API")]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::Mutex;

use sesa_ipc::peer::{ProcessInfo, process_chain, standard_handles};
use sesa_platform::windows::check_not_writable_by_others;
use sesa_platform::windows_image::{
    check_plain_path, global_nt_path, process_image_nt, same_nt_path,
};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, HANDLE,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, FreeConsole, GetConsoleMode, GetConsoleProcessList, GetConsoleWindow,
    SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::{NotGui, ProcTerm, StdioState};

/// Attaching is state of the whole process: one probe at a time.
static CONSOLE: Mutex<()> = Mutex::new(());

/// Session of a process.
#[expect(clippy::borrow_as_ptr, reason = "plain out-parameter of the Win32 call")]
fn session_of(pid: u32) -> Option<u32> {
    let mut id = 0u32;
    // SAFETY: valid out pointer.
    (unsafe { ProcessIdToSessionId(pid, &mut id) } != 0).then_some(id)
}

/// Session the daemon runs in.
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) fn own_session_id() -> Option<u32> {
    session_of(std::process::id())
}

/// The process runs where the user sits: the daemon's session or the active console session.
fn in_user_session(pid: u32) -> bool {
    // SAFETY: plain call.
    let active = unsafe { WTSGetActiveConsoleSessionId() };
    session_of(pid).is_some_and(|s| Some(s) == own_session_id() || s == active)
}

/// The processes attached to the console of this process; empty without a console.
fn attached() -> Vec<u32> {
    let mut list = vec![0u32; 64];
    loop {
        // SAFETY: the buffer has `len` elements.
        #[expect(clippy::cast_possible_truncation, reason = "the list length is small")]
        let n = unsafe { GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32) } as usize;
        if n <= list.len() {
            list.truncate(n);
            return list;
        }
        list.resize(n + 8, 0);
    }
}

/// What the console of a process tells.
struct Console {
    /// Console window handle.
    window: u64,
    /// Ids of the processes attached to the console.
    members: Vec<u32>,
    /// What standard input and output of the process are.
    stdio: StdioState,
}

/// Whether standard input and output of `pid` are handles of the console this process is
/// attached to (which must be the console of `pid`).
#[expect(clippy::borrow_as_ptr, reason = "plain out-parameters of the Win32 calls")]
#[expect(clippy::cast_possible_wrap, reason = "small Win32 error code")]
fn stdio_of(pid: u32) -> StdioState {
    // SAFETY: plain call.
    let process =
        unsafe { OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return if io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            StdioState::Inaccessible
        } else {
            StdioState::NotTty
        };
    }
    // SAFETY: a fresh handle that we own.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let Some(handles) = standard_handles(pid) else {
        return StdioState::Inaccessible;
    };
    for theirs in handles {
        let mut ours: HANDLE = null_mut();
        // SAFETY: valid process handles; an invalid source handle only fails.
        let ok = unsafe {
            DuplicateHandle(
                process.as_raw_handle(),
                theirs as HANDLE,
                GetCurrentProcess(),
                &mut ours,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 || ours.is_null() {
            return StdioState::NotTty;
        }
        // SAFETY: a fresh handle that we own.
        let ours = unsafe { OwnedHandle::from_raw_handle(ours) };
        let mut mode = 0u32;
        // SAFETY: valid handle and out pointer; fails for files and pipes.
        if unsafe { GetConsoleMode(ours.as_raw_handle(), &mut mode) } == 0 {
            return StdioState::NotTty;
        }
    }
    StdioState::Tty
}

/// Reads the console this process is attached to, on behalf of `pid`.
fn inspect(pid: u32, members: Vec<u32>) -> Option<Console> {
    // SAFETY: plain call.
    let window = unsafe { GetConsoleWindow() } as usize as u64;
    (window != 0).then(|| Console { window, stdio: stdio_of(pid), members })
}

/// The console of `pid`, found by attaching to it; `None` if it has none or it cannot be read.
fn console_of(pid: u32) -> Option<Console> {
    let _one = CONSOLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let own = attached();
    if !own.is_empty() {
        // Started in a terminal: the daemon keeps its console and only knows that one.
        if !own.contains(&pid) {
            tracing::debug!(
                "sesad is attached to a console of its own; start it in the background to use \
                 the CLI approver from other terminals"
            );
            return None;
        }
        return inspect(pid, own);
    }
    // While attached, Ctrl+C typed there must not end the daemon.
    // SAFETY: plain calls.
    unsafe { SetConsoleCtrlHandler(None, 1) };
    // SAFETY: plain call; fails for a process without a console.
    let found = if unsafe { AttachConsole(pid) } != 0 {
        let me = std::process::id();
        let members = attached().into_iter().filter(|p| *p != me).collect();
        let found = inspect(pid, members);
        // SAFETY: plain call.
        unsafe { FreeConsole() };
        found
    } else {
        None
    };
    // SAFETY: plain call.
    unsafe { SetConsoleCtrlHandler(None, 0) };
    found
}

/// The "session id" of a console session: the outermost process of `chain` (peer first) that is
/// attached to the console, identified by pid and creation time.
fn session_leader(chain: &[ProcessInfo], members: &[u32]) -> Option<u32> {
    let leader = chain.iter().rev().find(|p| members.contains(&p.pid))?;
    let hash =
        sesa_platform::user::short_hash(&format!("{}:{}", leader.pid, leader.start_time_ticks));
    u32::from_str_radix(&hash[..8], 16).ok()
}

/// Terminal facts of `pid`: `tty_nr` is the console window (0: no terminal of the user), `sid`
/// the console session leader, `start_ticks` the creation time of the process.
#[must_use]
pub fn read_term(pid: u32) -> Option<ProcTerm> {
    let chain = process_chain(pid);
    let start_ticks = chain.first()?.start_time_ticks;
    let console = in_user_session(pid).then(|| console_of(pid)).flatten();
    let (sid, tty_nr) = console
        .and_then(|c| Some((session_leader(&chain, &c.members)?, c.window)))
        .unwrap_or((0, 0));
    Some(ProcTerm { sid, tty_nr, start_ticks })
}

/// Display name of a console.
#[must_use]
pub fn tty_name(tty_nr: u64) -> String {
    format!("console {tty_nr:x}")
}

/// Whether standard input and output of `pid` are the console `tty_nr`.
#[must_use]
pub fn stdio_state(pid: u32, tty_nr: u64) -> StdioState {
    match console_of(pid) {
        Some(c) if c.window == tty_nr => c.stdio,
        _ => StdioState::NotTty,
    }
}

/// Path of the executable of a process.
fn image_of(pid: u32) -> io::Result<PathBuf> {
    ProcessInfo::read(pid)
        .map_err(|e| match e {
            sesa_ipc::peer::PeerError::Io(e) => e,
            e => io::Error::other(e.to_string()),
        })?
        .exe
        .ok_or_else(|| io::Error::other("the image path of the process is unknown"))
}

/// File identity of the executable of a process.
pub(super) fn exe_identity(pid: u32) -> io::Result<(u64, u64)> {
    crate::os::file_identity(&image_of(pid)?)
}

/// Checks `candidates` (installed `sesa-gui.exe` paths) against the executable of `pid`. The
/// environment of the process is never read (ADR 0040 point 3): `allow_ld_env` has no meaning.
///
/// The image of the process is compared as a native path with the candidate in the global
/// namespace ([`sesa_platform::windows_image`]): a redirected drive letter, a renamed image or
/// a junction cannot make another program look like the installed GUI.
///
/// # Errors
///
/// If the process is not the installed GUI or cannot be inspected.
pub fn classify_gui(
    pid: u32,
    _own_uid: u32,
    candidates: &[PathBuf],
    _allow_ld_env: bool,
) -> Result<(u64, u64), NotGui> {
    let denied = |e: &io::Error| {
        if super::is_denied(e) { NotGui::ProcInaccessible } else { NotGui::OtherExecutable }
    };
    let image = process_image_nt(pid).map_err(|e| denied(&e))?;
    let mut saw_candidate = false;
    for c in candidates {
        let Ok(trusted) = global_nt_path(c) else {
            continue;
        };
        if std::fs::symlink_metadata(c).is_err() {
            continue;
        }
        saw_candidate = true;
        if !same_nt_path(&image, &trusted) {
            continue;
        }
        // No junction, link or second name; and neither the program nor its directory may be
        // replaceable by another user. (Debug builds: cargo hard-links its results.)
        if check_plain_path(c, cfg!(debug_assertions)).is_err() {
            return Err(NotGui::Writable(c.clone()));
        }
        for p in [Some(c.as_path()), c.parent()].into_iter().flatten() {
            if check_not_writable_by_others(p).is_err() {
                return Err(NotGui::Writable(p.to_owned()));
            }
        }
        return exe_identity(pid).map_err(|e| denied(&e));
    }
    Err(if saw_candidate { NotGui::OtherExecutable } else { NotGui::NoGuiBinary })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, start: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: 0,
            uid: 1,
            exe: None,
            cmdline: Vec::new(),
            cwd: None,
            start_time_ticks: start,
        }
    }

    #[test]
    fn a_session_belongs_to_the_shell_of_the_console() {
        // approver (30) <- shell (20) <- terminal (10, not attached to the console)
        let chain = [p(30, 3), p(20, 2), p(10, 1)];
        let shell = session_leader(&chain, &[30, 20]).unwrap();
        // the next command of the same shell
        assert_eq!(session_leader(&[p(31, 9), p(20, 2), p(10, 1)], &[31, 20]), Some(shell));
        // a process that only attached to the console has no ancestor there
        assert_ne!(session_leader(&[p(99, 9), p(98, 8)], &[99, 20]), Some(shell));
        // a reused pid of the shell is another session
        assert_ne!(session_leader(&[p(32, 9), p(20, 7)], &[32, 20]), Some(shell));
        assert_eq!(session_leader(&chain, &[1]), None);
    }

    #[test]
    fn redirected_output_is_no_terminal() {
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 3 127.0.0.1"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let t = read_term(child.id()).unwrap();
        assert!(t.start_ticks > 0);
        assert_ne!(stdio_state(child.id(), t.tty_nr), StdioState::Tty);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn the_gui_is_recognised_by_its_file() {
        let exe = std::env::current_exe().unwrap();
        let me = std::process::id();
        let d = tempfile::tempdir().unwrap();
        let copy = d.path().join("sesa-gui.exe");
        std::fs::copy(&exe, &copy).unwrap();
        assert_eq!(
            classify_gui(me, 0, std::slice::from_ref(&copy), false),
            Err(NotGui::OtherExecutable)
        );
        assert_eq!(
            classify_gui(me, 0, &[d.path().join("missing")], false),
            Err(NotGui::NoGuiBinary)
        );
        assert_eq!(exe_identity(me).unwrap(), crate::os::file_identity(&exe).unwrap());
        // a build directory that others may write (CI runners) is refused
        let trusted = [Some(exe.as_path()), exe.parent()]
            .into_iter()
            .flatten()
            .all(|p| check_not_writable_by_others(p).is_ok());
        match classify_gui(me, 0, std::slice::from_ref(&exe), false) {
            Ok(id) => assert_eq!(id, exe_identity(me).unwrap()),
            r => assert!(!trusted && matches!(r, Err(NotGui::Writable(_))), "{r:?}"),
        }
        // an installed program: running from a private directory, whatever the case of the
        // configured path. (Canonical: the temporary directory may be given in 8.3 form.)
        let private = sesa_platform::fs::canonicalize(d.path()).unwrap().join("installed");
        sesa_platform::fs::create_private_dir_all(&private).unwrap();
        let installed = private.join("sesa-gui.exe");
        let cmd = sesa_platform::windows::system_directory().unwrap().join("cmd.exe");
        std::fs::copy(cmd, &installed).unwrap();
        let mut child = std::process::Command::new(&installed)
            .args(["/c", "ping -n 30 127.0.0.1"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let upper = PathBuf::from(installed.to_str().unwrap().replace("sesa-gui", "SESA-GUI"));
        let found = classify_gui(child.id(), 0, &[upper], false);
        let id = exe_identity(child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(found, Ok(id.unwrap()));
    }
}
