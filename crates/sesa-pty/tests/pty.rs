//! Unix end-to-end tests (Windows: `src/windows_tests.rs`).
//! Runs `examples/pty_runner` under a test-allocated PTY so that its stdin/stdout are TTYs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
#![cfg(unix)]

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Searched upwards: the depth of the test binary below the profile directory depends on the
/// Cargo version (new layout in 1.101).
fn runner_path() -> std::path::PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .map(|d| d.join("examples/pty_runner"))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("build the example first (searched above {})", exe.display()))
}

struct Session {
    master: OwnedFd,
    slave: OwnedFd,
    child: Child,
    out: String,
}

impl Session {
    fn start(args: &[&str], envs: &[(&str, &str)], rows: u16, cols: u16) -> Self {
        let mut c = Command::new(runner_path());
        c.args(args);
        Self::spawn(c, envs, rows, cols)
    }

    /// Like `start`, but a shell leads the session and outlives the runner: macOS revokes a
    /// terminal when its session leader exits, so its settings could not be read afterwards.
    /// Returns once the runner has ended.
    fn run_held(args: &[&str]) -> Self {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "\"$0\" \"$@\"; echo \"RUNNER rc=$?.\"; exec sleep 30"])
            .arg(runner_path())
            .args(args);
        let mut s = Self::spawn(c, &[], 24, 80);
        s.wait_for("RUNNER rc=");
        while !s.out.split_once("RUNNER rc=").is_some_and(|(_, rest)| rest.contains('.')) {
            std::thread::sleep(Duration::from_millis(20));
            s.pump();
        }
        s
    }

    /// Ends the shell of `run_held`.
    fn release(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    #[expect(unsafe_code, reason = "std has no PTY")]
    fn spawn(mut c: Command, envs: &[(&str, &str)], rows: u16, cols: u16) -> Self {
        let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        let (mut m, mut s) = (0, 0);
        let (master, slave) = unsafe {
            assert_eq!(
                libc::openpty(
                    &raw mut m,
                    &raw mut s,
                    std::ptr::null_mut(),
                    // Mutable pointers: macOS declares them `*mut`, Linux `*const` (coerces).
                    std::ptr::null_mut::<libc::termios>(),
                    (&raw const ws).cast_mut()
                ),
                0
            );
            (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
        };
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        for (k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                #[cfg(target_os = "macos")]
                let request = libc::c_ulong::from(libc::TIOCSCTTY);
                #[cfg(not(target_os = "macos"))]
                let request = libc::TIOCSCTTY as _;
                libc::ioctl(0, request, 0);
                Ok(())
            });
        }
        let child = c.spawn().unwrap();
        Self { master, slave, child, out: String::new() }
    }

    #[expect(clippy::cast_sign_loss, reason = "`n` is positive here")]
    #[expect(unsafe_code, reason = "std has no read on a borrowed descriptor")]
    fn pump(&mut self) {
        let mut buf = [0u8; 4096];
        loop {
            let n =
                unsafe { libc::read(self.master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            self.out.push_str(&String::from_utf8_lossy(&buf[..n as usize]));
        }
    }

    fn wait_for(&mut self, needle: &str) {
        let t = Instant::now();
        while !self.out.contains(needle) {
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "timeout waiting for {needle:?}; got {:?}",
                self.out
            );
            std::thread::sleep(Duration::from_millis(20));
            self.pump();
        }
    }

    #[expect(clippy::cast_sign_loss, reason = "a failed write fails the assertion either way")]
    #[expect(unsafe_code, reason = "std has no write on a borrowed descriptor")]
    fn send(&self, s: &str) {
        let n = unsafe { libc::write(self.master.as_raw_fd(), s.as_ptr().cast(), s.len()) };
        assert_eq!(n as usize, s.len());
    }

    fn finish(&mut self) -> (i32, String) {
        let t = Instant::now();
        let st = loop {
            self.pump();
            if let Some(st) = self.child.try_wait().unwrap() {
                break st;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "runner hangs; got {:?}", self.out);
            std::thread::sleep(Duration::from_millis(20));
        };
        self.pump();
        (st.code().unwrap_or(-1), self.out.clone())
    }

    #[expect(unsafe_code, reason = "std has no termios")]
    fn termios(&self) -> libc::termios {
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(self.slave.as_raw_fd(), &raw mut t), 0);
            t
        }
    }
}

fn result_code(out: &str) -> i32 {
    let l = out.lines().find(|l| l.contains("RESULT code=")).expect("RESULT line");
    l.trim().split("code=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap()
}

#[test]
#[expect(unsafe_code, reason = "std has no fcntl")]
fn tty_and_masking_and_raw_restore() {
    let mut s = Session::run_held(&["sh", "-c", "test -t 1 && echo tty; echo $DB_PASS"]);
    let out = s.out.clone();
    assert!(out.contains("RUNNER rc=0."), "{out}");
    assert!(out.contains("tty"), "{out}");
    assert!(out.contains("<concealed by sesa>"), "{out}");
    assert!(!out.contains("dummy-pty-secret-123"), "{out}");
    assert_eq!(result_code(&out), 0);
    let t = s.termios();
    assert!(t.c_lflag & libc::ICANON != 0 && t.c_lflag & libc::ECHO != 0, "terminal not restored");
    assert!(t.c_oflag & libc::OPOST != 0);
    // The stdin flag cleared again: the description is blocking.
    let fl = unsafe { libc::fcntl(s.slave.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(fl & libc::O_NONBLOCK, 0);
    s.release();
}

#[test]
fn exit_code_propagates() {
    let mut s = Session::start(&["sh", "-c", "exit 7"], &[], 24, 80);
    let (code, out) = s.finish();
    assert_eq!(code, 0);
    assert_eq!(result_code(&out), 7, "{out}");
}

#[test]
fn signal_exit_code() {
    let mut s = Session::start(&["sh", "-c", "kill -TERM $$"], &[], 24, 80);
    let (_, out) = s.finish();
    assert_eq!(result_code(&out), 143, "{out}");
}

#[test]
fn spawn_failure_reported() {
    let mut s = Session::run_held(&["/nonexistent/prog"]);
    let out = s.out.clone();
    assert!(out.contains("RUNNER rc=2."), "{out}");
    assert!(out.contains("Spawn"), "{out}");
    let t = s.termios();
    assert!(t.c_lflag & libc::ICANON != 0);
    s.release();
}

#[test]
fn not_a_tty_without_terminal_stdin() {
    let o = Command::new(runner_path()).args(["true"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("NotATty"));
}

#[test]
fn timeout_kills_group() {
    let mut s = Session::start(&["sleep", "30"], &[("PTY_RUNNER_TIMEOUT_MS", "300")], 24, 80);
    let (_, out) = s.finish();
    assert!(out.contains("timed_out=true"), "{out}");
    assert_eq!(result_code(&out), 137);
}

#[test]
fn window_size_copied() {
    let mut s = Session::start(&["sh", "-c", "stty size"], &[], 31, 97);
    let (_, out) = s.finish();
    assert!(out.contains("31 97"), "{out}");
}

#[test]
fn input_forwarded_unmasked_and_raw_while_running() {
    let mut s = Session::start(&["sh", "-c", "echo ready; read l; echo got:$l"], &[], 24, 80);
    s.wait_for("ready");
    let t = s.termios();
    assert_eq!(t.c_lflag & libc::ICANON, 0, "our terminal should be raw while running");
    s.send("dummy-pty-secret-123\n");
    // The child received the real value (input is unmasked); its echo/output is masked.
    s.wait_for("got:<concealed by sesa>");
    let (_, out) = s.finish();
    assert_eq!(result_code(&out), 0, "{out}");
    let _ = std::io::stdout().flush();
}
