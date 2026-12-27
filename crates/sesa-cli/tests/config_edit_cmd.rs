//! `sesa config get|set|unset` against an in-process `sesad` (ADR 0025).
//!
//! `config set` sends SIGHUP to the daemon, whose pid is this test process: a handler turns the
//! signal into `reload_config` (so this is the only test of the binary).

// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use sesa_core::config::Config;
use sesad::accounts::MockFactory;
use sesad::{Daemon, DaemonOptions};

const CONFIG: &str = "[approver]\ncli = true\ncli_presence = \"off\"\n";

struct Env {
    daemon: Arc<Daemon>,
    dir: tempfile::TempDir,
}

impl Env {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, CONFIG).unwrap();
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(CONFIG).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            Arc::new(MockFactory::new().unlocked()),
        );
        opts.config_path = Some(path);
        opts.pairing_min_interval = Duration::ZERO;
        opts.session_source = None;
        opts.quick_kdf = sesad::quick::KdfParams::light();
        let daemon = Arc::new(Daemon::start(opts).await.unwrap());
        let mut hup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap();
        let d = daemon.clone();
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                let _ = d.reload_config().await;
            }
        });
        Self { daemon, dir }
    }

    async fn out(&self, args: &[&str]) -> Output {
        let home: &Path = self.dir.path();
        let mut c = Command::new(env!("CARGO_BIN_EXE_sesa"));
        c.env_clear()
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_CONFIG", home.join("config.toml"))
            .env("SESA_SOCKET", self.daemon.socket_path())
            .env("SESA_STATE_DIR", self.daemon.state_dir())
            .args(args)
            .stdin(Stdio::null());
        tokio::task::spawn_blocking(move || c.output().unwrap())
            .await
            .unwrap()
    }

    async fn wait(&self, ok: impl Fn(&Daemon) -> bool) {
        for _ in 0..60 {
            if ok(&self.daemon) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the daemon did not reload in time");
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_set_unset() {
    let env = Env::start().await;
    let cfg_path = env.dir.path().join("config.toml");
    let o = env.out(&["config", "get", "policy.require_reason"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout).trim(), "true");

    // stricter: applied at once, comment layout kept
    std::fs::write(&cfg_path, format!("# keep me\n{CONFIG}")).unwrap();
    let o = env
        .out(&["config", "set", "policy.allow_reveal", "false"])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env
        .out(&["config", "set", "lock.idle_lock_secs", "15m"])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let file = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        file.contains("# keep me") && file.contains("idle_lock_secs = 900"),
        "{file}"
    );
    let o = env.out(&["config", "get", "lock.idle_lock_secs"]).await;
    assert_eq!(text(&o.stdout).trim(), "900 (15m)");
    let o = env
        .out(&["--json", "config", "get", "lock.idle_lock_secs"])
        .await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        (&v["value"], &v["set"], &v["guarded"]),
        (&900.into(), &true.into(), &true.into())
    );
    // the daemon reloads on SIGHUP: wait for it
    env.wait(|d| d.config().lock.idle_lock_secs == 900).await;
    assert_eq!(env.daemon.config().lock.idle_lock_secs, 900);

    // weaker: held, reported in the output
    let o = env
        .out(&["config", "set", "policy.allow_reveal", "true"])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("policy.allow_reveal = true"), "{out}");
    env.wait(|d| d.config_pending().is_some()).await;
    assert!(!env.daemon.config().policy.allow_reveal);

    // unset returns to the default (stricter again, nothing is held any more)
    let o = env.out(&["config", "unset", "policy.allow_reveal"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let file = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        !file.contains("allow_reveal") && file.contains("# keep me"),
        "{file}"
    );

    // errors name the key and write nothing
    let before = std::fs::read_to_string(&cfg_path).unwrap();
    let o = env
        .out(&["config", "set", "policy.verify_max_per_hour", "500"])
        .await;
    assert!(!o.status.success());
    assert!(
        text(&o.stderr).contains("policy.verify_max_per_hour"),
        "{}",
        text(&o.stderr)
    );
    let o = env.out(&["config", "set", "policy.nonsense", "1"]).await;
    assert!(!o.status.success() && text(&o.stderr).contains("unknown setting"));
    let o = env
        .out(&["config", "set", "policy.allow_reveal", "maybe"])
        .await;
    assert!(!o.status.success());
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), before);

    // the list shows every setting with its source
    let o = env.out(&["config", "get"]).await;
    let out = text(&o.stdout);
    assert!(
        out.contains("lock.idle_lock_secs") && out.contains("file"),
        "{out}"
    );
}
