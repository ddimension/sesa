//! Unix backend: `openpty` and process groups.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Stdio;

use tokio::io::unix::AsyncFd;
use tokio::signal::unix::{SignalKind, signal};

use crate::{PtyCommand, PtyError, PtyOutcome, program_of};

/// True if both stdin and stdout are terminals.
#[must_use]
#[expect(
    unsafe_code,
    reason = "std cannot test a raw descriptor number without OwnedFd or BorrowedFd"
)]
pub fn stdio_are_ttys() -> bool {
    // SAFETY: isatty has no memory effects.
    unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 }
}

/// Turns the `-1` of a libc call into the last OS error.
fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// One `read(2)` on `fd`.
#[expect(unsafe_code, reason = "std has no read on a borrowed raw descriptor")]
#[expect(clippy::cast_sign_loss, reason = "`n` is not negative here")]
fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// One `write(2)` on `fd`.
#[expect(unsafe_code, reason = "std has no write on a borrowed raw descriptor")]
#[expect(clippy::cast_sign_loss, reason = "`n` is not negative here")]
fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// Sets or clears `O_NONBLOCK` on the open file description of `fd`.
#[expect(unsafe_code, reason = "std has no fcntl")]
fn set_nonblocking(fd: RawFd, on: bool) -> io::Result<()> {
    // SAFETY: plain fcntl calls.
    unsafe {
        let fl = cvt(libc::fcntl(fd, libc::F_GETFL))?;
        let nf = if on { fl | libc::O_NONBLOCK } else { fl & !libc::O_NONBLOCK };
        if nf != fl {
            cvt(libc::fcntl(fd, libc::F_SETFL, nf))?;
        }
    }
    Ok(())
}

/// Window size of the terminal on `fd`, if it is one.
#[expect(unsafe_code, reason = "std has no terminal ioctls")]
fn get_winsize(fd: RawFd) -> Option<libc::winsize> {
    // SAFETY: ws is a valid out pointer.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        (libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0).then_some(ws)
    }
}

/// Sets the window size of the terminal on `fd`; errors are ignored.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the reference is passed to ioctl as a pointer"
)]
#[expect(unsafe_code, reason = "std has no terminal ioctls")]
fn set_winsize(fd: RawFd, ws: &libc::winsize) {
    // SAFETY: ws is a valid pointer.
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ, ws);
    }
}

/// Raw mode on our terminal; restores termios and the file status flags on drop.
struct RawGuard {
    /// Terminal attributes as found, written back on drop.
    saved: libc::termios,
    /// Duplicate of stdin made non-blocking for the async reader.
    dup: OwnedFd,
}

impl RawGuard {
    /// Puts stdin into raw mode until the guard is dropped.
    #[expect(unsafe_code, reason = "std has no termios")]
    fn enter() -> io::Result<Self> {
        // SAFETY: termios is plain data; dup returns a fresh fd that we own.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            cvt(libc::tcgetattr(0, &raw mut t))?;
            let dup = OwnedFd::from_raw_fd(cvt(libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3))?);
            let g = Self { saved: t, dup };
            let mut raw = t;
            libc::cfmakeraw(&raw mut raw);
            cvt(libc::tcsetattr(0, libc::TCSANOW, &raw const raw))?;
            // The flags live on the open file description shared with fd 0 (and usually fd 1);
            // `Drop` clears the flag again.
            set_nonblocking(g.dup.as_raw_fd(), true)?;
            Ok(g)
        }
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let _ = set_nonblocking(self.dup.as_raw_fd(), false);
        // SAFETY: restoring the saved attributes.
        #[expect(unsafe_code, reason = "std has no termios")]
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &raw const self.saved);
        }
    }
}

/// Kills the child's process group unless disarmed (child reaped).
struct KillGroup {
    /// Process id of the child, which leads its own group.
    pid: i32,
    /// Cleared once the child is reaped, so that a reused id is never signaled.
    armed: bool,
}

impl KillGroup {
    /// Sends `sig` to the process group.
    #[expect(unsafe_code, reason = "std cannot signal a process group")]
    fn signal(&self, sig: libc::c_int) {
        // SAFETY: signalling our own child's group.
        unsafe {
            libc::kill(-self.pid, sig);
        }
    }
}

impl Drop for KillGroup {
    fn drop(&mut self) {
        if self.armed {
            self.signal(libc::SIGKILL);
        }
    }
}

/// Hands `fd` to the tokio reactor.
#[expect(unsafe_code, reason = "AsyncFd::register is unsafe")]
fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: the fd is owned by the AsyncFd and stays open as long as it is registered.
    unsafe { AsyncFd::register(fd) }.map_err(|e| e.into_parts().1)
}

/// Reads once from `fd` as soon as it is readable.
async fn read_async(fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut g = fd.readable().await?;
        if let Ok(r) = g.try_io(|i| read_fd(i.as_raw_fd(), buf)) {
            return r;
        }
    }
}

/// Writes all of `data` to the non-blocking `fd`.
async fn write_all_async(fd: &AsyncFd<OwnedFd>, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let mut g = fd.writable().await?;
        match g.try_io(|i| write_fd(i.as_raw_fd(), data)) {
            Ok(Ok(n)) => data = &data[n..],
            Ok(Err(e)) => return Err(e),
            Err(_) => {}
        }
    }
    Ok(())
}

/// Blocking write that tolerates a non-blocking description (fd 1 may share it with stdin).
#[expect(unsafe_code, reason = "std has no poll")]
fn write_all_stdout(mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match write_fd(1, data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut p = libc::pollfd { fd: 1, events: libc::POLLOUT, revents: 0 };
                // SAFETY: p is a valid pollfd.
                unsafe {
                    libc::poll(&raw mut p, 1, 100);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// True if `e` is the `EIO` that the master reports once the child side is closed.
fn is_eof(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EIO)
}

/// Shell-style exit code: the low byte, or `128 + n` after signal `n`.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.code().map(|c| c & 0xff).or_else(|| status.signal().map(|s| 128 + s)).unwrap_or(1)
}

/// Listeners for the signals that are forwarded to the command. A caller that created them
/// before the command was spawned hands them to [`run_pty_with`], so a signal that arrived in
/// between is queued and forwarded instead of being lost.
#[derive(Debug)]
pub struct PtySignals {
    /// SIGINT.
    pub int: tokio::signal::unix::Signal,
    /// SIGTERM.
    pub term: tokio::signal::unix::Signal,
    /// SIGHUP.
    pub hup: tokio::signal::unix::Signal,
}

impl PtySignals {
    /// Registers the handlers (must run inside a tokio runtime). A signal that was ignored
    /// (`SIG_IGN`, e.g. `nohup`) when we started stays ignored: tokio's handler would override
    /// that, so the disposition is restored right after the registration and the listener of
    /// that signal never fires.
    ///
    /// # Errors
    /// If a signal handler cannot be registered.
    pub fn install() -> io::Result<Self> {
        let ignored = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP].map(signal_ignored);
        let s = Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
        };
        for (sig, ign) in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP].into_iter().zip(ignored) {
            if ign {
                keep_ignored(sig);
            }
        }
        Ok(s)
    }
}

/// True if the current disposition of `sig` is `SIG_IGN`.
#[must_use]
pub fn signal_ignored(sig: i32) -> bool {
    // SAFETY: sigaction with a null new action only reads the current disposition into a
    // zero-initialised struct.
    #[expect(unsafe_code, reason = "std cannot query signal dispositions")]
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &raw mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Sets the disposition of `sig` back to `SIG_IGN`.
pub fn keep_ignored(sig: i32) {
    // SAFETY: SIG_IGN is a valid disposition for these signals.
    #[expect(unsafe_code, reason = "std cannot set signal dispositions")]
    unsafe {
        libc::signal(sig, libc::SIG_IGN);
    }
}

/// Runs `cmd` on a PTY. Requires stdin and stdout to be terminals ([`PtyError::NotATty`]).
///
/// `filter` receives each chunk read from the master and appends what may be shown to the
/// output buffer; `finish` appends the filter's remaining tail at the end.
///
/// # Errors
/// Like [`run_pty_with`], and if the signal handlers cannot be registered.
pub async fn run_pty(
    cmd: PtyCommand,
    filter: impl FnMut(&[u8], &mut Vec<u8>) + Send + 'static,
    finish: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Result<PtyOutcome, PtyError> {
    let mut sigs = PtySignals::install()?;
    run_pty_with(cmd, &mut sigs, filter, finish).await
}

/// [`run_pty`] with signal listeners created by the caller (before the command exists).
///
/// # Errors
/// If stdin or stdout is not a terminal, the command cannot be started, or PTY or terminal I/O fails.
#[expect(unsafe_code, reason = "std has no PTY, controlling terminal or pre-exec without unsafe")]
#[expect(clippy::too_many_lines, reason = "one event loop over shared state")]
pub async fn run_pty_with(
    cmd: PtyCommand,
    sigs: &mut PtySignals,
    mut filter: impl FnMut(&[u8], &mut Vec<u8>) + Send + 'static,
    finish: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Result<PtyOutcome, PtyError> {
    // SAFETY: isatty has no memory effects.
    unsafe {
        if libc::isatty(0) != 1 {
            return Err(PtyError::NotATty { which: "stdin" });
        }
        if libc::isatty(1) != 1 {
            return Err(PtyError::NotATty { which: "stdout" });
        }
    }
    let program = program_of(&cmd)?;
    let ws = get_winsize(1).or_else(|| get_winsize(0));
    let (master, slave) = {
        let (mut m, mut s) = (0, 0);
        // SAFETY: out pointers are valid; ws (if any) outlives the call.
        unsafe {
            // macOS declares both pointers `*mut`, Linux `*const` (a `*mut` coerces); the call
            // only reads them.
            let wsp =
                ws.as_ref().map_or(std::ptr::null_mut(), |w| std::ptr::from_ref(w).cast_mut());
            let tp = std::ptr::null_mut::<libc::termios>();
            cvt(libc::openpty(&raw mut m, &raw mut s, std::ptr::null_mut(), tp, wsp))?;
            (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
        }
    };
    // SAFETY: setting close-on-exec on the master so the child does not inherit it.
    unsafe {
        cvt(libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
        cvt(libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
    }
    set_nonblocking(master.as_raw_fd(), true)?;

    let mut c = tokio::process::Command::new(&program);
    c.args(&cmd.argv[1..]);
    for (k, v) in &cmd.env {
        c.env(k, v);
    }
    for k in &cmd.env_remove {
        c.env_remove(k);
    }
    if let Some(d) = &cmd.cwd {
        c.current_dir(d);
    }
    let dup = |s: &OwnedFd| s.try_clone().map(Stdio::from);
    c.stdin(dup(&slave)?).stdout(dup(&slave)?).stderr(dup(&slave)?);
    c.kill_on_drop(true);
    let inherit = cmd.inherit_fds.clone();
    // SAFETY: only async-signal-safe calls (setsid, ioctl, fcntl) between fork and exec.
    unsafe {
        c.pre_exec(move || {
            for &fd in &inherit {
                let fl = libc::fcntl(fd, libc::F_GETFD);
                if fl < 0 || libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(target_os = "macos")]
            let request = libc::c_ulong::from(libc::TIOCSCTTY);
            #[cfg(not(target_os = "macos"))]
            let request = libc::TIOCSCTTY as _;
            if libc::ioctl(0, request, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c.spawn().map_err(|source| PtyError::Spawn { program, source })?;
    drop(c);
    drop(slave);
    #[expect(clippy::cast_possible_wrap, reason = "process ids fit in i32")]
    let pid = child.id().map_or(0, |p| p as i32);
    let mut kg = KillGroup { pid, armed: true };

    let guard = RawGuard::enter()?;
    let stdin_fd = register(guard.dup.try_clone()?)?;
    let master_fd = register(master)?;
    let mut winch = signal(SignalKind::window_change())?;

    let deadline = cmd.timeout.map(|t| tokio::time::Instant::now() + t);
    let timeout = async {
        match deadline {
            Some(d) => tokio::time::sleep_until(d).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(timeout);

    let mut master_open = true;
    let mut stdin_open = true;
    let mut timed_out = false;
    let mut ibuf = [0u8; 4096];
    let mut mbuf = vec![0u8; 64 * 1024];
    let mut out = Vec::with_capacity(64 * 1024);
    let show = |out: &[u8]| -> io::Result<()> {
        if out.is_empty() { Ok(()) } else { write_all_stdout(out) }
    };
    let status = loop {
        tokio::select! {
            st = child.wait() => break st?,
            r = read_async(&master_fd, &mut mbuf), if master_open => match r {
                Ok(0) => master_open = false,
                Ok(n) => {
                    out.clear();
                    filter(&mbuf[..n], &mut out);
                    show(&out)?;
                }
                Err(e) if is_eof(&e) => master_open = false,
                Err(e) => return Err(e.into()),
            },
            r = read_async(&stdin_fd, &mut ibuf), if stdin_open => match r {
                Ok(0) => stdin_open = false,
                Ok(n) => {
                    // A child that already exited makes the write fail; ignore it.
                    let _ = write_all_async(&master_fd, &ibuf[..n]).await;
                }
                Err(e) => return Err(e.into()),
            },
            _ = winch.recv() => {
                if let Some(ws) = get_winsize(1).or_else(|| get_winsize(0)) {
                    set_winsize(master_fd.as_raw_fd(), &ws);
                }
            }
            _ = sigs.int.recv() => kg.signal(libc::SIGINT),
            _ = sigs.term.recv() => kg.signal(libc::SIGTERM),
            _ = sigs.hup.recv() => kg.signal(libc::SIGHUP),
            () = &mut timeout => {
                timed_out = true;
                kg.signal(libc::SIGKILL);
                break child.wait().await?;
            }
        }
    };
    kg.armed = false;
    // Drain what the child wrote before exiting (non-blocking: stop at EAGAIN/EIO/EOF).
    {
        loop {
            match read_fd(master_fd.as_raw_fd(), &mut mbuf) {
                Ok(0) => break,
                Ok(n) => {
                    out.clear();
                    filter(&mbuf[..n], &mut out);
                    show(&out)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
    out.clear();
    finish(&mut out);
    show(&out)?;
    drop(stdin_fd);
    drop(guard);
    Ok(PtyOutcome { exit_code: exit_code(status), timed_out })
}
