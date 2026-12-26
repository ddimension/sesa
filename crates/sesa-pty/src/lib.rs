//! Runs a command on a pseudo terminal (PTY) for `sesa run --pty`.
//!
//! The child gets the PTY slave as stdin, stdout and stderr and as its controlling terminal
//! (new session, `TIOCSCTTY`). Our own terminal is put into raw mode (restored by a guard on
//! every exit path, including panics). Output from the PTY master passes through a caller
//! supplied filter (the secret masker) before it reaches our stdout; input from our stdin is
//! forwarded to the master unfiltered. stdout and stderr of the child are merged by the PTY.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::signal::unix::{SignalKind, signal};

/// What to run.
#[derive(Debug, Clone, Default)]
pub struct PtyCommand {
    /// Program and arguments (executed directly, no shell).
    pub argv: Vec<String>,
    /// Environment variables to set.
    pub env: Vec<(String, String)>,
    /// Environment variables to remove.
    pub env_remove: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// Kill the process group after this long.
    pub timeout: Option<Duration>,
    /// Descriptors (close-on-exec in this process) that the child inherits (`sesa run --file`
    /// memfds).
    pub inherit_fds: Vec<RawFd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyOutcome {
    /// Exit code, `128 + n` after a signal.
    pub exit_code: i32,
    pub timed_out: bool,
}

#[derive(Debug)]
pub enum PtyError {
    /// stdin or stdout of this process is not a terminal.
    NotATty {
        which: &'static str,
    },
    Spawn {
        program: String,
        source: io::Error,
    },
    Io(io::Error),
}

impl std::fmt::Display for PtyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotATty { which } => write!(f, "--pty needs a terminal on {which}"),
            Self::Spawn { program, source } => write!(f, "cannot run `{program}`: {source}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for PtyError {}

impl From<io::Error> for PtyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl PtyError {
    /// Shell-style exit code for spawn failures (127 not found, 126 otherwise).
    pub fn spawn_exit_code(&self) -> Option<u8> {
        match self {
            Self::Spawn { source, .. } => Some(if source.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            }),
            _ => None,
        }
    }
}

/// True if both stdin and stdout are terminals.
pub fn stdio_are_ttys() -> bool {
    // SAFETY: isatty has no memory effects.
    unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 }
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn set_nonblocking(fd: RawFd, on: bool) -> io::Result<()> {
    // SAFETY: plain fcntl calls.
    unsafe {
        let fl = cvt(libc::fcntl(fd, libc::F_GETFL))?;
        let nf = if on {
            fl | libc::O_NONBLOCK
        } else {
            fl & !libc::O_NONBLOCK
        };
        if nf != fl {
            cvt(libc::fcntl(fd, libc::F_SETFL, nf))?;
        }
    }
    Ok(())
}

fn get_winsize(fd: RawFd) -> Option<libc::winsize> {
    // SAFETY: ws is a valid out pointer.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        (libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0).then_some(ws)
    }
}

fn set_winsize(fd: RawFd, ws: &libc::winsize) {
    // SAFETY: ws is a valid pointer.
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ, ws);
    }
}

/// Raw mode on our terminal; restores termios and the file status flags on drop.
struct RawGuard {
    saved: libc::termios,
    /// Duplicate of stdin made non-blocking for the async reader.
    dup: OwnedFd,
}

impl RawGuard {
    fn enter() -> io::Result<Self> {
        // SAFETY: termios is plain data; dup returns a fresh fd that we own.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            cvt(libc::tcgetattr(0, &mut t))?;
            let dup = OwnedFd::from_raw_fd(cvt(libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3))?);
            let g = Self { saved: t, dup };
            let mut raw = t;
            libc::cfmakeraw(&mut raw);
            cvt(libc::tcsetattr(0, libc::TCSANOW, &raw))?;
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
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.saved);
        }
    }
}

/// Kills the child's process group unless disarmed (child reaped).
struct KillGroup {
    pid: i32,
    armed: bool,
}

impl KillGroup {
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

fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: the fd is owned by the AsyncFd and stays open as long as it is registered.
    unsafe { AsyncFd::register(fd) }.map_err(|e| e.into_parts().1)
}

async fn read_async(fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut g = fd.readable().await?;
        if let Ok(r) = g.try_io(|i| read_fd(i.as_raw_fd(), buf)) {
            return r;
        }
    }
}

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
fn write_all_stdout(mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match write_fd(1, data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut p = libc::pollfd {
                    fd: 1,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: p is a valid pollfd.
                unsafe {
                    libc::poll(&mut p, 1, 100);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn is_eof(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EIO)
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .map(|c| c & 0xff)
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

/// Listeners for the signals that are forwarded to the command. A caller that created them
/// before the command was spawned hands them to [`run_pty_with`], so a signal that arrived in
/// between is queued and forwarded instead of being lost.
pub struct PtySignals {
    pub int: tokio::signal::unix::Signal,
    pub term: tokio::signal::unix::Signal,
    pub hup: tokio::signal::unix::Signal,
}

impl PtySignals {
    /// Registers the handlers (must run inside a tokio runtime). A signal that was ignored
    /// (`SIG_IGN`, e.g. `nohup`) when we started stays ignored: tokio's handler would override
    /// that, so the disposition is restored right after the registration and the listener of
    /// that signal never fires.
    pub fn install() -> io::Result<Self> {
        let ignored = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP].map(signal_ignored);
        let s = Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
        };
        for (sig, ign) in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]
            .into_iter()
            .zip(ignored)
        {
            if ign {
                keep_ignored(sig);
            }
        }
        Ok(s)
    }
}

/// True if the current disposition of `sig` is `SIG_IGN`.
pub fn signal_ignored(sig: i32) -> bool {
    // SAFETY: sigaction with a null new action only reads the current disposition into a
    // zero-initialised struct.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &raw mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Sets the disposition of `sig` back to `SIG_IGN`.
pub fn keep_ignored(sig: i32) {
    // SAFETY: SIG_IGN is a valid disposition for these signals.
    unsafe {
        libc::signal(sig, libc::SIG_IGN);
    }
}

/// Runs `cmd` on a PTY. Requires stdin and stdout to be terminals ([`PtyError::NotATty`]).
///
/// `filter` receives each chunk read from the master and appends what may be shown to the
/// output buffer; `finish` appends the filter's remaining tail at the end.
pub async fn run_pty(
    cmd: PtyCommand,
    filter: impl FnMut(&[u8], &mut Vec<u8>) + Send + 'static,
    finish: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Result<PtyOutcome, PtyError> {
    let mut sigs = PtySignals::install()?;
    run_pty_with(cmd, &mut sigs, filter, finish).await
}

/// [`run_pty`] with signal listeners created by the caller (before the command exists).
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
    let Some(program) = cmd.argv.first().cloned() else {
        return Err(PtyError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty command",
        )));
    };
    let ws = get_winsize(1).or_else(|| get_winsize(0));
    let (master, slave) = {
        let (mut m, mut s) = (0, 0);
        // SAFETY: out pointers are valid; ws (if any) outlives the call.
        unsafe {
            let wsp = ws.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
            cvt(libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null(),
                wsp,
            ))?;
            (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
        }
    };
    // SAFETY: setting close-on-exec on the master so the child does not inherit it.
    unsafe {
        cvt(libc::fcntl(
            master.as_raw_fd(),
            libc::F_SETFD,
            libc::FD_CLOEXEC,
        ))?;
        cvt(libc::fcntl(
            slave.as_raw_fd(),
            libc::F_SETFD,
            libc::FD_CLOEXEC,
        ))?;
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
    c.stdin(dup(&slave)?)
        .stdout(dup(&slave)?)
        .stderr(dup(&slave)?);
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
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c
        .spawn()
        .map_err(|source| PtyError::Spawn { program, source })?;
    drop(c);
    drop(slave);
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
        if out.is_empty() {
            Ok(())
        } else {
            write_all_stdout(out)
        }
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
    Ok(PtyOutcome {
        exit_code: exit_code(status),
        timed_out,
    })
}
