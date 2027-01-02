//! Daemon autostart, version check and stop/start with the real `sesad` binary. Everything
//! lives in temp dirs; spawned daemons are killed by pid (guard) at the end of each test.
// Unix only: signals, `/proc` and process groups (the Windows logon task is tested in `src/autostart.rs`).
#![cfg(unix)]
// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use sesa_client::daemon::{self, Autostart};
use sesa_client::proto::ClientKind;
use sesa_client::{Client, Resolved};

const SESAD: &str = env!("CARGO_BIN_EXE_sesad");

struct Env {
    dir: tempfile::TempDir,
    pids: Vec<u32>,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for d in ["config", "state", "run"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        Self { dir, pids: vec![] }
    }

    fn resolved(&self, extra: &[(&str, &str)]) -> Resolved {
        let root = self.dir.path().display().to_string();
        let extra: Vec<(String, String)> =
            extra.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        sesa_client::resolve(None, None, move |k| {
            if let Some((_, v)) = extra.iter().find(|(n, _)| n == k) {
                return Some(v.clone());
            }
            match k {
                "HOME" => Some(root.clone()),
                "XDG_CONFIG_HOME" => Some(format!("{root}/config")),
                "XDG_STATE_HOME" => Some(format!("{root}/state")),
                "XDG_RUNTIME_DIR" => Some(format!("{root}/run")),
                _ => None,
            }
        })
        .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for pid in &self.pids {
            let _ = sesa_client::sys::signal_process(*pid, libc::SIGTERM);
        }
        for pid in &self.pids {
            for _ in 0..100 {
                if !sesa_client::sys::process_alive(*pid) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if sesa_client::sys::process_alive(*pid) {
                let _ = sesa_client::sys::signal_process(*pid, libc::SIGKILL);
            }
        }
    }
}

#[tokio::test]
async fn autostart_spawns_once_and_logs() {
    let mut env = Env::new();
    let r = env.resolved(&[]);
    assert!(r.autostart);
    assert!(!daemon::reachable(&r.socket).await);
    let Autostart::Spawned(pid) = daemon::ensure_running_with(&r, Some(SESAD)).await.unwrap()
    else {
        panic!("expected a spawn");
    };
    env.pids.push(pid);
    assert!(daemon::reachable(&r.socket).await);
    assert_eq!(
        daemon::ensure_running_with(&r, Some(SESAD)).await.unwrap(),
        Autostart::AlreadyRunning
    );
    // The daemon runs in its own session, detached from this process group, umask 077.
    let c = Client::connect_pairing(&r.socket, "t", ClientKind::Cli).await.unwrap();
    assert_eq!(c.daemon_pid(), Some(pid));
    assert_eq!(c.daemon_version(), Some(sesa_core::version::build_version().as_str()));
    assert!(c.version_warning().is_none());
    let log = daemon::log_path(&r.state_dir);
    assert!(log.exists(), "sesad.log is written");
    // `/proc` only: macOS has none.
    #[cfg(not(target_os = "macos"))]
    {
        let sid = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .unwrap()
            .rsplit_once(") ")
            .map(|(_, rest)| rest.split(' ').nth(3).unwrap().to_owned())
            .unwrap();
        assert_eq!(sid, pid.to_string(), "daemon is a session leader");
    }
}

/// A client that looks at another socket (no `XDG_RUNTIME_DIR`) does not get a second daemon
/// for the same state directory; it learns where the first one listens.
#[tokio::test]
async fn one_daemon_per_state_directory() {
    let mut env = Env::new();
    let first = env.resolved(&[]);
    let Autostart::Spawned(pid) = daemon::ensure_running_with(&first, Some(SESAD)).await.unwrap()
    else {
        panic!("expected a spawn");
    };
    env.pids.push(pid);
    let other = env.dir.path().join("other/sesad.sock");
    let second = env.resolved(&[("SESA_SOCKET", other.to_str().unwrap())]);
    let err = daemon::ensure_running_with(&second, Some(SESAD)).await.unwrap_err().to_string();
    assert!(err.contains("another sesad already runs"), "{err}");
    assert!(err.contains(first.socket.to_str().unwrap()), "{err}");
    assert!(err.contains(other.to_str().unwrap()), "{err}");
    assert!(!other.exists(), "the second daemon opened nothing");
    assert!(daemon::reachable(&first.socket).await);
    let log = std::fs::read_to_string(daemon::log_path(&first.state_dir)).unwrap();
    assert!(log.contains("another sesad already runs"), "{log}");

    // once the first one is gone, the state directory is free again
    sesa_client::sys::signal_process(pid, libc::SIGTERM).unwrap();
    assert!(daemon::wait_gone(&first.socket, Some(pid), Duration::from_secs(5)).await);
    let Autostart::Spawned(pid) = daemon::ensure_running_with(&second, Some(SESAD)).await.unwrap()
    else {
        panic!("expected a spawn");
    };
    env.pids.push(pid);
}

#[tokio::test]
async fn concurrent_starters_create_one_daemon() {
    let mut env = Env::new();
    let r = env.resolved(&[]);
    let mut tasks = vec![];
    for _ in 0..8 {
        let r = r.clone();
        tasks.push(tokio::spawn(async move {
            daemon::ensure_running_with(&r, Some(SESAD)).await.unwrap()
        }));
    }
    let mut spawned = vec![];
    for t in tasks {
        if let Autostart::Spawned(p) = t.await.unwrap() {
            spawned.push(p);
        }
    }
    env.pids.extend(&spawned);
    assert_eq!(spawned.len(), 1, "exactly one starter wins: {spawned:?}");
    let c = Client::connect_pairing(&r.socket, "t", ClientKind::Cli).await.unwrap();
    assert_eq!(c.daemon_pid(), Some(spawned[0]));
}

#[tokio::test]
async fn second_daemon_on_the_same_socket_is_refused() {
    let mut env = Env::new();
    let r = env.resolved(&[]);
    let Autostart::Spawned(pid) = daemon::start_with(&r, Some(SESAD)).await.unwrap() else {
        panic!("expected a spawn");
    };
    env.pids.push(pid);
    let out = Command::new(SESAD)
        .args(["--foreground", "--socket"])
        .arg(&r.socket)
        .arg("--state-dir")
        .arg(&r.state_dir)
        .arg("--config")
        .arg(&r.config_file)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success(), "second instance must refuse to start");
}

#[tokio::test]
async fn autostart_can_be_disabled() {
    let env = Env::new();
    // By environment.
    let r = env.resolved(&[("SESA_NO_AUTOSTART", "1")]);
    assert!(!r.autostart);
    assert_eq!(daemon::ensure_running_with(&r, Some(SESAD)).await.unwrap(), Autostart::Disabled);
    assert!(!daemon::reachable(&r.socket).await);
    // By config.
    std::fs::create_dir_all(r.config_file.parent().unwrap()).unwrap();
    std::fs::write(&r.config_file, "autostart_daemon = false\n").unwrap();
    let r = env.resolved(&[]);
    assert!(!r.autostart);
    assert_eq!(daemon::ensure_running_with(&r, Some(SESAD)).await.unwrap(), Autostart::Disabled);
    assert!(!daemon::reachable(&r.socket).await);
    // `0` does not disable.
    std::fs::remove_file(&r.config_file).unwrap();
    assert!(env.resolved(&[("SESA_NO_AUTOSTART", "0")]).autostart);
}

#[tokio::test]
async fn missing_binary_is_an_error_not_a_hang() {
    let env = Env::new();
    let r = env.resolved(&[]);
    let e = daemon::ensure_running_with(&r, Some("/nonexistent/sesad")).await.unwrap_err();
    assert!(e.to_string().contains("cannot start"), "{e}");
}

fn spawn_with_version(env: &mut Env, r: &Resolved, version: &str) -> u32 {
    let child = Command::new(SESAD)
        .args(["--foreground", "--socket"])
        .arg(&r.socket)
        .arg("--state-dir")
        .arg(&r.state_dir)
        .arg("--config")
        .arg(&r.config_file)
        .env("SESA_TEST_VERSION", version)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    env.pids.push(pid);
    // Reaped by the Drop guard through kill; avoid zombies lingering as "alive".
    std::thread::spawn(move || {
        let mut c = child;
        let _ = c.wait();
    });
    pid
}

async fn wait_reachable(socket: &Path) {
    for _ in 0..100 {
        if daemon::reachable(socket).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("daemon did not come up");
}

#[tokio::test]
async fn version_mismatch_is_reported() {
    let mut env = Env::new();
    let r = env.resolved(&[]);
    spawn_with_version(&mut env, &r, "0.0.1+old");
    wait_reachable(&r.socket).await;
    let c = Client::connect_pairing(&r.socket, "t", ClientKind::Cli).await.unwrap();
    assert_eq!(c.daemon_version(), Some("0.0.1+old"));
    let w = c.version_warning().expect("mismatch warning");
    assert!(w.contains("0.0.1+old"), "{w}");
    assert!(w.contains(&sesa_core::version::build_version()), "{w}");
    assert!(w.contains("sesa daemon restart"), "{w}");
}

#[tokio::test]
async fn stop_and_restart_with_the_installed_version() {
    let mut env = Env::new();
    let r = env.resolved(&[]);
    let old = spawn_with_version(&mut env, &r, "0.0.1+old");
    wait_reachable(&r.socket).await;
    let approver =
        Client::connect_approver(&r.socket, &r.state_dir, ClientKind::Cli).await.unwrap();
    assert_eq!(approver.daemon_pid(), Some(old));
    approver.stop_daemon().unwrap();
    assert!(daemon::wait_gone(&r.socket, Some(old), Duration::from_secs(10)).await);
    assert!(!r.socket.exists(), "socket removed on graceful stop");
    // Start again: now the installed version.
    let Autostart::Spawned(new) = daemon::start_with(&r, Some(SESAD)).await.unwrap() else {
        panic!("expected a spawn");
    };
    env.pids.push(new);
    assert_ne!(new, old);
    let c = Client::connect_pairing(&r.socket, "t", ClientKind::Cli).await.unwrap();
    assert!(c.version_warning().is_none());
}

#[tokio::test]
async fn autostart_starts_a_relay_when_the_config_has_a_relay_section() {
    let mut env = Env::new();
    let cfg = env.dir.path().join("config/sesa");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("config.toml"), "[relay]\nhost = \"build-1\"\n").unwrap();
    let r = env.resolved(&[]);
    let Autostart::Spawned(pid) = daemon::ensure_running_with(&r, Some(SESAD)).await.unwrap()
    else {
        panic!("expected a spawn");
    };
    env.pids.push(pid);
    assert!(daemon::reachable(&r.socket).await);
    // A relay without an upstream answers every agent with a clear message...
    // `allow`, not `expect`: the lint fires only once `Client` implements `Debug`.
    let err =
        Client::connect_pairing(&r.socket, "t", ClientKind::Cli).await.expect_err("no upstream");
    assert!(err.to_string().contains("no upstream"), "{err}");
    // ...and holds no vault state: no store, no approver secret.
    assert!(!r.state_dir.join("sesa.db").exists());
    assert!(!r.state_dir.join("approver.key").exists());
}
