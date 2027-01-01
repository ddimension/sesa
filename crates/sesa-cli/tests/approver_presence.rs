//! CLI approver presence (ADR 0023) with the built `sesa` binary on real pseudo terminals
//! against an in-process `sesad` (mock backend, presence check REQUIRED). Dummy data only.
//!
//! The test process itself is the "GUI": the daemon is configured with `gui_path` = this test
//! binary, so the test can set up state (PIN, ...) the way the GUI would.

// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unsafe_code,
    reason = "test code: a panic is the failure report"
)]
// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sesa_client::Client;
use sesa_client::proto::ClientKind;
use sesa_core::config::Config;
use sesa_core::model::AuditKind;
use sesad::accounts::MockFactory;
use sesad::{Daemon, DaemonOptions};

const PIN: &str = "2468";
const MASTER: &str = "mock-master-password";

fn config(extra: &str) -> String {
    let me = std::env::current_exe().unwrap();
    // the CLI approver is off by default on Windows
    let cli = if extra.contains("cli =") { "" } else { "cli = true\n" };
    format!(
        r#"
[[instance]]
id = "home"
url = "https://vault.home.example"

[[account]]
id = "alice"
instance = "home"
email = "alice@home.example"
auth = "password"
default = true

[quick_unlock]
enabled = true
method = "pin"

[approver]
gui_path = "{}"
gui_allow_ld_env = true
methods = ["pin", "password"]
{cli}{extra}
"#,
        me.display()
    )
}

struct Env {
    daemon: Daemon,
    dir: tempfile::TempDir,
}

impl Env {
    async fn start(extra: &str, factory: MockFactory) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(&config(extra)).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            Arc::new(factory),
        );
        opts.pairing_min_interval = Duration::ZERO;
        opts.session_source = None;
        opts.quick_kdf = sesad::quick::KdfParams::light();
        Self { daemon: Daemon::start(opts).await.unwrap(), dir }
    }

    /// The test process: classified as the GUI approver.
    async fn gui(&self) -> Client {
        Client::connect_approver(
            self.daemon.socket_path(),
            self.daemon.state_dir(),
            ClientKind::Gui,
        )
        .await
        .unwrap()
    }

    async fn set_pin(&self) {
        let gui = self.gui().await;
        gui.set_quick_unlock(
            "alice".into(),
            true,
            None,
            Some(sesa_client::SecretValue::new(PIN)),
            None,
        )
        .await
        .unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sesa"));
        c.env_clear()
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("TERM", "xterm")
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_SOCKET", self.daemon.socket_path())
            .env("SESA_STATE_DIR", self.daemon.state_dir())
            .args(args)
            .stdin(Stdio::null());
        c
    }

    async fn out(&self, args: &[&str]) -> Output {
        let mut c = self.cmd(args);
        tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap()
    }

    fn audit_kinds(&self) -> Vec<AuditKind> {
        self.daemon.audit_tail(200).into_iter().map(|e| e.kind).collect()
    }

    /// Runs `script` (sh) on a new terminal: new session, controlling tty, stdio = the tty.
    fn terminal(&self, script: &str) -> Terminal {
        let (master, slave) = open_pty();
        let mut c = self.cmd(&["-c", script]);
        // `cmd` builds a `sesa` command; reuse its environment for sh
        let envs: Vec<_> =
            c.get_envs().filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned()))).collect();
        let mut sh = Command::new("sh");
        sh.env_clear().args(["-c", script]).env("SESA", env!("CARGO_BIN_EXE_sesa"));
        for (k, v) in envs {
            sh.env(k, v);
        }
        let _ = &mut c;
        sh.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        unsafe {
            sh.pre_exec(|| {
                libc::setsid();
                #[cfg(target_os = "macos")]
                let request = libc::c_ulong::from(libc::TIOCSCTTY);
                #[cfg(not(target_os = "macos"))]
                let request = libc::TIOCSCTTY as _;
                libc::ioctl(0, request, 0);
                Ok(())
            });
        }
        let child = sh.spawn().unwrap();
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        Terminal { master, _slave: slave, child, out: String::new() }
    }
}

fn open_pty() -> (OwnedFd, OwnedFd) {
    let ws = libc::winsize { ws_row: 24, ws_col: 200, ws_xpixel: 0, ws_ypixel: 0 };
    let (mut m, mut s) = (0, 0);
    unsafe {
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
    }
}

struct Terminal {
    master: OwnedFd,
    _slave: OwnedFd,
    child: std::process::Child,
    out: String,
}

impl Terminal {
    fn drain(&mut self) {
        let mut buf = [0u8; 4096];
        loop {
            let n =
                unsafe { libc::read(self.master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            self.out.push_str(&String::from_utf8_lossy(&buf[..usize::try_from(n).unwrap()]));
        }
    }

    /// Waits until the output contains `needle` (since the last `expect`).
    async fn expect(&mut self, needle: &str) {
        let start = Instant::now();
        loop {
            self.drain();
            if let Some(i) = self.out.find(needle) {
                self.out.drain(..i + needle.len());
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "waiting for {needle:?}, got {:?}",
                self.out
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    fn send(&mut self, s: &str) {
        let n = unsafe { libc::write(self.master.as_raw_fd(), s.as_ptr().cast(), s.len()) };
        assert_eq!(usize::try_from(n).unwrap(), s.len());
    }

    /// Waits for the shell to end; returns the remaining output.
    async fn finish(mut self) -> String {
        let start = Instant::now();
        loop {
            self.drain();
            if self.child.try_wait().unwrap().is_some() {
                self.drain();
                return self.out;
            }
            if start.elapsed() > Duration::from_secs(20) {
                let _ = self.child.kill();
                panic!("terminal command did not finish: {:?}", self.out);
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_terminal_every_approver_command_needs_presence() {
    let env = Env::start("", MockFactory::new().unlocked()).await;
    env.set_pin().await;
    for args in [
        &["pending"][..],
        &["decide", "00000000-0000-0000-0000-000000000000", "--deny"][..],
        &["agents"][..],
        &["status"][..],
        &["approver", "unlock"][..],
    ] {
        let o = env.out(args).await;
        assert_eq!(o.status.code(), Some(5), "{args:?}: {}", text(&o.stderr));
        let e = text(&o.stderr);
        assert!(e.contains("terminal"), "{args:?}: {e}");
    }
    // `approver status` works and says what is missing
    let o = env.out(&["approver", "status", "--json"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["class"], "cli");
    assert!(v["session"].is_null());
    assert_eq!(v["methods"][0], "pin");
    let kinds = env.audit_kinds();
    assert!(!kinds.contains(&AuditKind::ApproverSessionOpened));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::many_single_char_names, reason = "short-lived local names")]
async fn pin_session_is_bound_to_the_terminal_and_lock_ends_it() {
    let env = Env::start("", MockFactory::new().unlocked()).await;
    env.set_pin().await;

    // Terminal A: wrong PIN is refused, the right one opens the session for later commands.
    let mut a = env.terminal(
        "$SESA approver unlock; echo unlock=$?; $SESA pending; echo pending=$?; \
         $SESA approver status; $SESA approver lock; echo locked=$?; sleep 30",
    );
    a.expect("Quick-unlock PIN").await;
    a.send("0000\r");
    a.expect("try again").await;
    a.expect("Quick-unlock PIN").await;
    a.send(&format!("{PIN}\r"));
    a.expect("unlock=0").await;
    a.expect("pending=0").await;
    a.expect("session          open on pts/").await;
    a.expect("via pin").await;
    a.expect("locked=0").await;
    a.kill();
    assert!(env.audit_kinds().contains(&AuditKind::ApproverSessionOpened));
    assert!(env.audit_kinds().contains(&AuditKind::ApproverSessionClosed));

    // Terminal B opens a session; terminal C (other session id and tty) does not share it.
    let mut b = env.terminal("$SESA approver unlock; echo unlock=$?; sleep 30");
    b.expect("Quick-unlock PIN").await;
    b.send(&format!("{PIN}\r"));
    b.expect("unlock=0").await;
    let mut c = env.terminal("$SESA pending; echo pending=$?; sleep 30");
    c.expect("presence check").await;
    c.expect("Quick-unlock PIN").await; // asks again: no session on this terminal
    c.kill();
    // a process without terminal is refused although a session exists elsewhere
    let o = env.out(&["pending"]).await;
    assert_eq!(o.status.code(), Some(5), "{}", text(&o.stderr));
    // the vault lock ends every session
    env.gui().await.lock(None).await.unwrap();
    let mut b2 = env.terminal("$SESA approver status; sleep 30");
    b2.expect("session          none").await;
    b.kill();
    b2.kill();
    // status report lists no session; presence is not off
    let r = env.gui().await.status_report(None).await.unwrap();
    assert_eq!(r.approver.sessions, [] as [sesa_client::proto::ApproverSessionInfo; 0]);
    assert!(r.approver.cli_enabled && !r.approver.presence_off);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn master_password_session_and_rate_limit() {
    let env = Env::start("", MockFactory::new().unlocked()).await;
    // no PIN set: the master password of the unlocked account is the method
    let mut t = env
        .terminal("$SESA approver unlock; echo unlock=$?; $SESA agents; echo agents=$?; sleep 30");
    t.expect("Master password").await;
    t.send(&format!("{MASTER}\r"));
    t.expect("unlock=0").await;
    t.expect("agents=0").await;
    t.kill();

    // five wrong attempts lock further attempts out for a while
    for _ in 0..5 {
        let mut w = env.terminal("$SESA approver unlock --method password; echo rc=$?");
        w.expect("Master password").await;
        w.send("wrong-password-1\r");
        w.expect("try again").await;
        w.expect("Master password").await;
        w.send("wrong-password-2\r");
        w.expect("try again").await;
        w.expect("Master password").await;
        w.send("wrong-password-3\r");
        w.expect("rc=").await;
        let _ = w.finish().await;
        // the lock-out starts after five failures in total
        if env
            .daemon
            .audit_tail(500)
            .iter()
            .filter(|e| e.kind == AuditKind::ApproverSessionDenied)
            .count()
            >= 5
        {
            break;
        }
    }
    let mut l = env.terminal("$SESA approver unlock --method password; echo rc=$?");
    l.expect("Master password").await;
    l.send(&format!("{MASTER}\r"));
    l.expect("too many failed attempts").await;
    let _ = l.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_on_a_terminal_opens_the_first_session() {
    // locked vault, no PIN: no presence method yet; `sesa login` proves presence itself
    let env = Env::start("", MockFactory::new()).await;
    let mut t = env.terminal(
        "$SESA approver unlock; echo unlock=$?; $SESA login alice; echo login=$?; \
         $SESA pending; echo pending=$?; sleep 30",
    );
    t.expect("no presence method is available").await;
    t.expect("unlock=").await;
    t.expect("Master password for alice").await;
    t.send(&format!("{MASTER}\r"));
    t.expect("login=0").await;
    t.expect("pending=0").await;
    t.kill();
    let kinds = env.audit_kinds();
    assert!(kinds.contains(&AuditKind::ApproverSessionOpened));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_disabled_and_presence_off() {
    let env = Env::start("cli = false", MockFactory::new().unlocked()).await;
    env.set_pin().await; // the GUI still works
    let mut t = env.terminal("$SESA pending; echo pending=$?; $SESA approver unlock; echo u=$?");
    t.expect("the CLI approver is disabled; use the sesa GUI").await;
    t.expect("pending=5").await;
    t.expect("u=1").await;
    let _ = t.finish().await;
    let r = env.gui().await.status_report(None).await.unwrap();
    assert!(!r.approver.cli_enabled);

    let env = Env::start("cli_presence = \"off\"", MockFactory::new().unlocked()).await;
    let o = env.out(&["pending"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env.out(&["status"]).await;
    assert!(text(&o.stderr).contains("presence check is OFF"), "{}", text(&o.stderr));
    let o = env.out(&["status", "--verbose"]).await;
    assert!(text(&o.stdout).contains("presence check is OFF"));
    assert!(env.audit_kinds().contains(&AuditKind::ApproverPresenceOff));
}
