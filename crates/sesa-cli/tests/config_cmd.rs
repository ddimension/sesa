//! `sesa config pending|accept|reject` against an in-process `sesad` (ADR 0024).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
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
    daemon: Daemon,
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
        Self { daemon: Daemon::start(opts).await.unwrap(), dir }
    }

    async fn out(&self, args: &[&str]) -> Output {
        let home: &Path = self.dir.path();
        let mut c = Command::new(env!("CARGO_BIN_EXE_sesa"));
        c.env_clear()
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_SOCKET", self.daemon.socket_path())
            .env("SESA_STATE_DIR", self.daemon.state_dir())
            .args(args)
            .stdin(Stdio::null());
        tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap()
    }

    async fn write_and_reload(&self, text: &str) {
        std::fs::write(self.dir.path().join("config.toml"), text).unwrap();
        self.daemon.reload_config().await.unwrap();
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_accept_and_reject() {
    let env = Env::start().await;
    let o = env.out(&["config", "pending"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("no configuration change"));

    env.write_and_reload(&format!("{CONFIG}[policy]\nallow_reveal = true\n")).await;
    let o = env.out(&["config", "pending"]).await;
    let out = text(&o.stdout);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(out.contains("policy.allow_reveal"), "{out}");
    assert!(out.contains("false") && out.contains("true"), "{out}");
    let o = env.out(&["--json", "config", "pending"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["pending"]["weakenings"][0]["key"], "policy.allow_reveal");

    // without a terminal and without --yes the accept is refused
    let o = env.out(&["config", "accept"]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("--yes"), "{}", text(&o.stderr));
    assert!(!env.daemon.config().policy.allow_reveal);

    // reject keeps the strict value
    let o = env.out(&["config", "reject"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(env.daemon.config_pending().is_none());
    assert!(!env.daemon.config().policy.allow_reveal);

    // a new edit, accepted with --yes
    env.write_and_reload(&format!(
        "{CONFIG}[policy]\nallow_reveal = true\nallow_unlimited = true\n"
    ))
    .await;
    let o = env.out(&["config", "accept", "--yes"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(env.daemon.config().policy.allow_reveal);
    assert!(env.daemon.config_pending().is_none());
}
