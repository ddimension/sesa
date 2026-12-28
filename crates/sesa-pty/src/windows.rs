//! Windows backend: `ConPTY` and Job Objects (see the crate docs for the differences to Unix).

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::signal::windows::{CtrlBreak, CtrlC, CtrlClose, ctrl_break, ctrl_c, ctrl_close};
use tokio::sync::{mpsc, oneshot};
use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, COORD, ClosePseudoConsole, CreatePseudoConsole,
    DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle,
    HPCON, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW, ResizePseudoConsole, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE, SetConsoleCP, SetConsoleMode, SetConsoleOutputCP,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, SetEvent, TerminateProcess, UpdateProcThreadAttribute, WaitForMultipleObjects,
    WaitForSingleObject,
};

use crate::cmdline::{self, KeyDecoder};
use crate::{PtyCommand, PtyError, PtyOutcome, program_of};

/// Exit codes for a job ended by sesa, as a Unix signal would give them.
const EXIT_TIMEOUT: u32 = 128 + 9;
/// Ctrl+Break.
const EXIT_BREAK: u32 = 128 + 15;
/// The console was closed.
const EXIT_CLOSE: u32 = 128 + 1;
/// Exit code of a process that Ctrl+C ended.
const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;
/// The UTF-8 code page.
const CP_UTF8: u32 = 65001;
/// How often the size of our console is compared with that of the pseudo console.
const RESIZE_POLL: Duration = Duration::from_millis(200);
/// How long to wait for the rest of the output after the command ended.
const DRAIN_LIMIT: Duration = Duration::from_secs(5);

/// Turns the `BOOL` of a Win32 call into a result, with the last OS error.
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Takes ownership of a handle that the API returned (null on failure).
#[expect(unsafe_code, reason = "std cannot adopt a raw handle without unsafe")]
fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a fresh, valid handle that nobody else closes.
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }
}

/// The standard handle `which`; not owned.
#[expect(unsafe_code, reason = "std does not take a standard handle id")]
fn std_handle(which: u32) -> HANDLE {
    // SAFETY: no memory effects.
    unsafe { GetStdHandle(which) }
}

/// Console mode of `h`; `None` if it is not a console.
#[expect(unsafe_code, reason = "std has no console API")]
fn console_mode(h: HANDLE) -> Option<u32> {
    let mut mode = 0;
    // SAFETY: mode is a valid out pointer; a non-console handle only fails.
    (unsafe { GetConsoleMode(h, &raw mut mode) } != 0).then_some(mode)
}

/// True if both stdin and stdout are consoles.
#[must_use]
pub fn stdio_are_ttys() -> bool {
    console_mode(std_handle(STD_INPUT_HANDLE)).is_some()
        && console_mode(std_handle(STD_OUTPUT_HANDLE)).is_some()
}

/// Listeners for the console events that stand in for the Unix signals: `int` is Ctrl+C,
/// `term` is Ctrl+Break, `hup` is the closing of the console.
#[derive(Debug)]
pub struct PtySignals {
    /// Ctrl+C.
    pub int: CtrlC,
    /// Ctrl+Break.
    pub term: CtrlBreak,
    /// The console is being closed.
    pub hup: CtrlClose,
}

impl PtySignals {
    /// Registers the handlers (must run inside a tokio runtime).
    ///
    /// # Errors
    /// If a console event handler cannot be registered.
    pub fn install() -> io::Result<Self> {
        Ok(Self { int: ctrl_c()?, term: ctrl_break()?, hup: ctrl_close()? })
    }
}

/// Windows has no inherited signal dispositions: nothing is ever ignored.
#[must_use]
pub const fn signal_ignored(_sig: i32) -> bool {
    false
}

/// No-op on Windows, see [`signal_ignored`].
pub const fn keep_ignored(_sig: i32) {}

/// Raw, UTF-8, VT mode of our console; restores modes and code pages on drop.
struct RawGuard {
    /// Console input handle.
    input: HANDLE,
    /// Console output handle.
    output: HANDLE,
    /// Input mode to restore.
    in_mode: u32,
    /// Output mode to restore.
    out_mode: u32,
    /// Input code page to restore.
    in_cp: u32,
    /// Output code page to restore.
    out_cp: u32,
}

// SAFETY: the handles are process-wide console handles, usable from any thread.
#[expect(unsafe_code, reason = "console handles are raw pointers, which are not Send")]
unsafe impl Send for RawGuard {}

impl RawGuard {
    /// Switches the console to raw UTF-8 VT mode until the guard is dropped.
    #[expect(unsafe_code, reason = "std has no console API")]
    fn enter() -> io::Result<Self> {
        let (input, output) = (std_handle(STD_INPUT_HANDLE), std_handle(STD_OUTPUT_HANDLE));
        let (Some(in_mode), Some(out_mode)) = (console_mode(input), console_mode(output)) else {
            return Err(io::Error::last_os_error());
        };
        // SAFETY: plain console queries.
        let (in_cp, out_cp) = unsafe { (GetConsoleCP(), GetConsoleOutputCP()) };
        let guard = Self { input, output, in_mode, out_mode, in_cp, out_cp };
        let raw_in = (in_mode & !(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT))
            | ENABLE_VIRTUAL_TERMINAL_INPUT;
        let vt_out = out_mode
            | ENABLE_PROCESSED_OUTPUT
            | ENABLE_VIRTUAL_TERMINAL_PROCESSING
            | DISABLE_NEWLINE_AUTO_RETURN;
        // SAFETY: valid console handles.
        unsafe {
            check(SetConsoleMode(input, raw_in))?;
            check(SetConsoleMode(output, vt_out))?;
            check(SetConsoleCP(CP_UTF8))?;
            check(SetConsoleOutputCP(CP_UTF8))?;
        }
        Ok(guard)
    }
}

impl Drop for RawGuard {
    #[expect(unsafe_code, reason = "std has no console API")]
    fn drop(&mut self) {
        // SAFETY: restoring the saved state.
        unsafe {
            SetConsoleMode(self.input, self.in_mode);
            SetConsoleMode(self.output, self.out_mode);
            SetConsoleCP(self.in_cp);
            SetConsoleOutputCP(self.out_cp);
        }
    }
}

/// Size of the visible window of our console.
#[expect(unsafe_code, reason = "std has no console API")]
fn console_size() -> Option<(i16, i16)> {
    // SAFETY: info is plain data and a valid out pointer.
    unsafe {
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(std_handle(STD_OUTPUT_HANDLE), &raw mut info) == 0 {
            return None;
        }
        let w = info.srWindow;
        Some(((w.Right - w.Left + 1).max(1), (w.Bottom - w.Top + 1).max(1)))
    }
}

/// A job that takes every process of the command with it when closed.
struct Job(OwnedHandle);

impl Job {
    /// Creates a job with `KILL_ON_JOB_CLOSE`.
    #[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
    #[expect(unsafe_code, reason = "std has no job objects")]
    fn new() -> io::Result<Self> {
        // SAFETY: no name, default security.
        let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
        // SAFETY: info is plain data of the size passed.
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
        Ok(Self(job))
    }

    /// Puts `process` into the job.
    #[expect(unsafe_code, reason = "std has no job objects")]
    fn assign(&self, process: &OwnedHandle) -> io::Result<()> {
        // SAFETY: two valid handles.
        check(unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process.as_raw_handle()) })
    }

    /// Ends every process of the job with exit code `code`.
    #[expect(unsafe_code, reason = "std has no job objects")]
    fn terminate(&self, code: u32) {
        // SAFETY: a valid job handle; failure (already empty) does not matter.
        unsafe {
            TerminateJobObject(self.0.as_raw_handle(), code);
        }
    }
}

/// Owned pseudo console handle, closed on drop.
struct PseudoConsole(HPCON);

impl PseudoConsole {
    /// Sets the size in character cells, columns and rows.
    #[expect(unsafe_code, reason = "std has no ConPTY")]
    fn resize(&self, (x, y): (i16, i16)) {
        // SAFETY: a valid pseudo console.
        unsafe {
            ResizePseudoConsole(self.0, COORD { X: x, Y: y });
        }
    }
}

impl Drop for PseudoConsole {
    #[expect(unsafe_code, reason = "std has no ConPTY")]
    fn drop(&mut self) {
        // SAFETY: closed exactly once. Before Windows 11 24H2 this blocks until the output is
        // read or its read end is closed.
        unsafe {
            ClosePseudoConsole(self.0);
        }
    }
}

/// Anonymous pipe as (read end, write end).
#[expect(unsafe_code, reason = "std pipes are not available as raw ConPTY handles")]
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w) = (null_mut(), null_mut());
    // SAFETY: valid out pointers; the handles are not inheritable.
    check(unsafe { CreatePipe(&raw mut r, &raw mut w, null(), 0) })?;
    Ok((owned(r)?, owned(w)?))
}

/// Attribute list that carries the pseudo console into `CreateProcessW`.
struct Attributes(Vec<usize>);

impl Attributes {
    /// Builds the list for one attribute, the pseudo console.
    #[expect(unsafe_code, reason = "std cannot set process thread attributes")]
    fn new(console: &PseudoConsole) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: the first call only reports the size.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &raw mut size) };
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: buf is aligned and at least `size` bytes.
        check(unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), 1, 0, &raw mut size)
        })?;
        let mut list = Self(buf);
        // SAFETY: the value of this attribute is the HPCON itself, not a pointer to it.
        check(unsafe {
            UpdateProcThreadAttribute(
                list.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console.0 as *const c_void,
                size_of::<HPCON>(),
                null_mut(),
                null(),
            )
        })?;
        Ok(list)
    }

    /// The list pointer for the Win32 calls.
    const fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for Attributes {
    #[expect(unsafe_code, reason = "std cannot set process thread attributes")]
    fn drop(&mut self) {
        // SAFETY: the list was initialised.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) }
    }
}

/// NUL-terminated UTF-16; an embedded NUL is refused.
fn wide(s: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut v: Vec<u16> = s.as_ref().encode_wide().collect();
    if v.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in string"));
    }
    v.push(0);
    Ok(v)
}

/// Finds the program like a shell does, but never in the current directory implicitly (which
/// `CreateProcessW` would do on its own).
fn resolve(program: &str, path: Option<&str>, cwd: Option<&Path>) -> io::Result<PathBuf> {
    let found = |base: PathBuf| -> Option<PathBuf> {
        if base.extension().is_some() && base.is_file() {
            return Some(base);
        }
        ["com", "exe", "bat", "cmd"].iter().find_map(|ext| {
            let mut name = base.clone().into_os_string();
            name.push(".");
            name.push(ext);
            let p = PathBuf::from(name);
            p.is_file().then_some(p)
        })
    };
    let hit = if program.contains(['\\', '/', ':']) {
        let p = Path::new(program);
        let p = match cwd {
            Some(d) => d.join(p),
            None => p.to_path_buf(),
        };
        found(p.clone()).or_else(|| p.is_file().then_some(p))
    } else {
        std::env::split_paths(path.unwrap_or_default())
            .filter(|d| d.is_absolute())
            .find_map(|d| found(d.join(program)))
    };
    let hit = hit.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "program not found"))?;
    std::path::absolute(hit)
}

/// Path of `cmd.exe` in the system directory, not taken from the environment.
#[expect(unsafe_code, reason = "std cannot ask for the system directory")]
fn system_cmd() -> io::Result<PathBuf> {
    let mut buf = [0u16; 260];
    // SAFETY: buf is valid for its length.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the length of a fixed buffer of 260 units"
    )]
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])).join("cmd.exe"))
}

/// A command running on a pseudo console.
struct Session {
    /// Holds every process of the command.
    job: Job,
    /// The command itself.
    process: Arc<OwnedHandle>,
    /// Write end of the console input.
    input: File,
    /// Read end of the console output. Declared before `console`: it must be closed first if
    /// nobody drains it.
    output: File,
    /// Owns the terminal the command runs in.
    console: PseudoConsole,
}

impl Session {
    /// Starts `cmd` suspended on a new pseudo console of `size`, puts it into a job, then resumes it.
    #[expect(unsafe_code, reason = "std has no ConPTY")]
    #[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
    fn spawn(cmd: &PtyCommand, size: (i16, i16)) -> Result<Self, PtyError> {
        let program = program_of(cmd)?;
        if !cmd.inherit_fds.is_empty() {
            return Err(PtyError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "inherited descriptors are not supported on Windows",
            )));
        }
        let spawn_error = |source| PtyError::Spawn { program: program.clone(), source };
        let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());

        let base = std::env::vars_os()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()));
        // Values that are not valid Unicode are passed on lossily.
        let env = cmdline::merge_env(base, &cmd.env, &cmd.env_remove)
            .map_err(|m| spawn_error(invalid(m)))?;
        let path =
            env.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str());
        let file = resolve(&program, path, cmd.cwd.as_deref()).map_err(spawn_error)?;
        let name = file.to_string_lossy();
        let (application, line) = if cmdline::is_batch_file(&name) {
            (system_cmd().map_err(spawn_error)?, cmdline::batch_command_line(&name, &cmd.argv[1..]))
        } else {
            (file.clone(), cmdline::command_line(&cmd.argv, cmd.quote_args))
        };
        let line = line.map_err(|m| spawn_error(invalid(m)))?;
        let application = wide(application).map_err(spawn_error)?;
        let mut line = wide(line).map_err(spawn_error)?;
        let cwd = cmd.cwd.as_ref().map(wide).transpose().map_err(spawn_error)?;

        let (input_read, input_write) = pipe()?;
        let (output_read, output_write) = pipe()?;
        let mut hpc: HPCON = 0;
        // SAFETY: valid pipe handles and out pointer.
        let hr = unsafe {
            CreatePseudoConsole(
                COORD { X: size.0, Y: size.1 },
                input_read.as_raw_handle(),
                output_write.as_raw_handle(),
                0,
                &raw mut hpc,
            )
        };
        if hr < 0 {
            return Err(PtyError::Io(io::Error::other(format!(
                "cannot create a pseudo console (HRESULT {hr:#010x})"
            ))));
        }
        let console = PseudoConsole(hpc);
        // from here on an early return closes `output` before `console`
        let output = File::from(output_read);
        let input = File::from(input_write);
        let job = Job::new()?;
        let mut attributes = Attributes::new(&console)?;

        let mut block: Vec<u16> = Vec::new();
        for (k, v) in &env {
            block.extend(k.encode_utf16());
            block.push(u16::from(b'='));
            block.extend(v.encode_utf16());
            block.push(0);
        }
        block.extend([0, 0]);

        // SAFETY: STARTUPINFOEXW and PROCESS_INFORMATION are plain data.
        let (mut si, mut pi): (STARTUPINFOEXW, PROCESS_INFORMATION) =
            unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        // Null standard handles: otherwise redirected handles of ours would reach the child
        // instead of the pseudo console.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.lpAttributeList = attributes.ptr();
        // SAFETY: all strings are NUL terminated and outlive the call; `line` is writable.
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                block.as_ptr().cast(),
                cwd.as_ref().map_or(null(), Vec::as_ptr),
                &raw const si.StartupInfo,
                &raw mut pi,
            )
        };
        let created = check(ok);
        block.fill(0); // held the secrets
        created.map_err(spawn_error)?;
        let process = Arc::new(owned(pi.hProcess)?);
        let thread = owned(pi.hThread)?;
        // Suspended until it is in the job, so no grandchild can escape it.
        if let Err(e) = job.assign(&process) {
            // SAFETY: our own, still suspended child.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return Err(e.into());
        }
        // SAFETY: the main thread of our child.
        if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { job, process, input, output, console })
    }
}

/// Reports the end of the process.
#[expect(unsafe_code, reason = "std has no wait for a shared process handle")]
fn watch_exit(process: Arc<OwnedHandle>) -> oneshot::Receiver<io::Result<u32>> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let mut code = 0;
        // SAFETY: the handle lives as long as the Arc; code is a valid out pointer.
        #[expect(clippy::if_not_else, reason = "the failure is handled first")]
        let r = unsafe {
            if WaitForSingleObject(process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
                Err(io::Error::last_os_error())
            } else {
                check(GetExitCodeProcess(process.as_raw_handle(), &raw mut code)).map(|()| code)
            }
        };
        let _ = tx.send(r);
    });
    rx
}

/// Forwards the output pipe to a channel until it breaks.
fn read_output(mut output: File) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match output.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// Thread that turns the events of our console into terminal input of the child.
struct InputThread {
    /// Event that asks the thread to end.
    stop: Arc<OwnedHandle>,
    /// Taken for joining.
    thread: Option<std::thread::JoinHandle<()>>,
}

impl InputThread {
    /// Starts forwarding console input to `input`.
    #[expect(unsafe_code, reason = "std has no console input events")]
    fn start(input: Arc<Mutex<File>>) -> io::Result<Self> {
        // SAFETY: manual-reset event, initially unset.
        let stop = Arc::new(owned(unsafe { CreateEventW(null(), 1, 0, null()) })?);
        let stop2 = stop.clone();
        let thread = std::thread::spawn(move || {
            let console = std_handle(STD_INPUT_HANDLE);
            let handles = [stop2.as_raw_handle(), console];
            let mut decoder = KeyDecoder::default();
            let mut bytes = Vec::new();
            loop {
                // SAFETY: two valid handles.
                let w = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                if w != WAIT_OBJECT_0 + 1 {
                    break; // stop requested (or the wait failed)
                }
                // SAFETY: records is a valid buffer of the given length.
                let mut records: [INPUT_RECORD; 128] = unsafe { std::mem::zeroed() };
                let mut n = 0;
                if unsafe { ReadConsoleInputW(console, records.as_mut_ptr(), 128, &raw mut n) } == 0
                {
                    break;
                }
                bytes.clear();
                for r in &records[..n as usize] {
                    if u32::from(r.EventType) == KEY_EVENT {
                        // SAFETY: the event type selects the union member.
                        let (k, unit) = unsafe {
                            let k = r.Event.KeyEvent;
                            (k, k.uChar.UnicodeChar)
                        };
                        decoder.push(
                            k.bKeyDown != 0,
                            k.wVirtualKeyCode,
                            unit,
                            k.wRepeatCount,
                            &mut bytes,
                        );
                    }
                }
                // A child that already exited makes the write fail; ignore it.
                if !bytes.is_empty() {
                    let mut i = input.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = i.write_all(&bytes);
                }
            }
        });
        Ok(Self { stop, thread: Some(thread) })
    }

    /// Signals the thread to end without waiting for it.
    #[expect(unsafe_code, reason = "std has no Win32 events")]
    fn request_stop(&self) {
        // SAFETY: a valid event handle.
        unsafe {
            SetEvent(self.stop.as_raw_handle());
        }
    }
}

impl Drop for InputThread {
    fn drop(&mut self) {
        self.request_stop();
        // Not joined on the error paths: the thread may be blocked writing to a console that is
        // only closed after this guard.
        drop(self.thread.take());
    }
}

/// Exit code in the range callers know from Unix, never turning a failure into success.
#[expect(clippy::cast_possible_wrap, reason = "the value is masked to one byte")]
#[expect(clippy::verbose_bit_mask, reason = "the mask says that the low byte is zero")]
const fn exit_code(code: u32) -> i32 {
    match code {
        STATUS_CONTROL_C_EXIT => 130,
        0 => 0,
        c if c & 0xff == 0 => 1,
        c => (c & 0xff) as i32,
    }
}

/// Runs `cmd` on a pseudo console. Requires stdin and stdout to be consoles
/// ([`PtyError::NotATty`]).
///
/// `filter` receives each chunk read from the pseudo console and appends what may be shown to
/// the output buffer; `finish` appends the filter's remaining tail at the end.
///
/// # Errors
/// If stdin or stdout is not a console, the command cannot be started, or console or pipe I/O fails.
pub async fn run_pty(
    cmd: PtyCommand,
    filter: impl FnMut(&[u8], &mut Vec<u8>) + Send + 'static,
    finish: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Result<PtyOutcome, PtyError> {
    let mut sigs = PtySignals::install()?;
    run_pty_with(cmd, &mut sigs, filter, finish).await
}

/// [`run_pty`] with event listeners created by the caller (before the command exists).
///
/// # Errors
/// As for [`run_pty`], minus the registration of the handlers.
#[expect(unsafe_code, reason = "std cannot borrow the stdout handle as a File")]
pub async fn run_pty_with(
    cmd: PtyCommand,
    sigs: &mut PtySignals,
    mut filter: impl FnMut(&[u8], &mut Vec<u8>) + Send + 'static,
    finish: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Result<PtyOutcome, PtyError> {
    if console_mode(std_handle(STD_INPUT_HANDLE)).is_none() {
        return Err(PtyError::NotATty { which: "stdin" });
    }
    if console_mode(std_handle(STD_OUTPUT_HANDLE)).is_none() {
        return Err(PtyError::NotATty { which: "stdout" });
    }
    let mut size = console_size().unwrap_or((80, 24));
    // Before the spawn: the child's first terminal queries are answered through our console.
    let guard = RawGuard::enter()?;
    let Session { job, process, input, output, console } = Session::spawn(&cmd, size)?;

    let mut output = read_output(output);
    let mut exited = watch_exit(process);
    let input = Arc::new(Mutex::new(input));
    let mut keys = InputThread::start(input.clone())?;

    // SAFETY: our stdout handle, borrowed (never closed).
    let mut stdout =
        ManuallyDrop::new(unsafe { File::from_raw_handle(std_handle(STD_OUTPUT_HANDLE)) });
    let mut out = Vec::with_capacity(64 * 1024);
    let mut show = |chunk: Option<&[u8]>, out: &mut Vec<u8>| -> io::Result<()> {
        out.clear();
        if let Some(c) = chunk {
            filter(c, out);
        }
        stdout.write_all(out)
    };

    let deadline = cmd.timeout.map(|t| tokio::time::Instant::now() + t);
    let timeout = async {
        match deadline {
            Some(d) => tokio::time::sleep_until(d).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(timeout);
    let mut tick = tokio::time::interval(RESIZE_POLL);
    let mut output_open = true;
    let mut timed_out = false;

    let status = loop {
        tokio::select! {
            st = &mut exited => break st.map_err(io::Error::other)??,
            chunk = output.recv(), if output_open => match chunk {
                Some(c) => show(Some(&c), &mut out)?,
                None => output_open = false,
            },
            _ = tick.tick() => {
                if let Some(s) = console_size()
                    && s != size
                {
                    size = s;
                    console.resize(s);
                }
            }
            _ = sigs.int.recv() => {
                // Only an externally generated event arrives here (raw mode delivers the key as
                // input); pass it on the same way. Skipped while the input thread is writing.
                if let Ok(mut i) = input.try_lock() {
                    let _ = i.write_all(b"\x03");
                }
            }
            _ = sigs.term.recv() => job.terminate(EXIT_BREAK),
            _ = sigs.hup.recv() => job.terminate(EXIT_CLOSE),
            () = &mut timeout, if !timed_out => {
                timed_out = true;
                job.terminate(EXIT_TIMEOUT);
            }
        }
    };

    keys.request_stop();
    // Closing flushes the remaining output; it may block until that is read, so it gets its own
    // thread while we drain.
    let closer = std::thread::spawn(move || drop(console));
    while output_open {
        match tokio::time::timeout(DRAIN_LIMIT, output.recv()).await {
            Ok(Some(c)) => show(Some(&c), &mut out)?,
            Ok(None) => output_open = false,
            // Something of the command still holds the console.
            Err(_) => break,
        }
    }
    drop(output);
    job.terminate(1); // whatever the command left behind
    let _ = closer.join();
    if let Some(t) = keys.thread.take() {
        let _ = t.join();
    }
    out.clear();
    finish(&mut out);
    stdout.write_all(&out)?;
    drop(guard);
    Ok(PtyOutcome { exit_code: exit_code(status), timed_out })
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;
