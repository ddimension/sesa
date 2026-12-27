//! `sesa export` and `sesa import` against an in-process `sesad` (ADR 0034).
//!
//! An import sends SIGHUP to the daemon, whose pid is this test process: a handler turns the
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

const EXPORT: &str = "[sesa_export]\nformat = 1\nsesa_version = \"0.2.3\"\nhost = \"laptop\"\n\n[[instance]]\nid = \"home\"\nurl = \"https://vw.example\"\n\n[[account]]\nid = \"alice\"\ninstance = \"home\"\nemail = \"alice@example.org\"\n\n[policy]\nallow_reveal = true\n\n[lock]\nidle_lock_secs = 600\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_and_import_merge_with_preview_backup_and_guard() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::start().await;
    let cfg_path = env.dir.path().join("config.toml");
    let file = env.dir.path().join("settings.toml");
    std::fs::write(&file, EXPORT).unwrap();
    let f = file.to_str().unwrap();

    // dry run: preview only, nothing written
    let o = env.out(&["import", f, "--dry-run"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(
        out.contains("export from laptop") && out.contains("home") && out.contains("alice"),
        "{out}"
    );
    assert!(
        out.contains("policy.allow_reveal") && out.contains("false -> true"),
        "{out}"
    );
    assert!(out.contains("dry run: nothing was written"), "{out}");
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), CONFIG);

    // no terminal and no --yes: refused, nothing written
    let o = env.out(&["import", f]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("--yes"), "{}", text(&o.stderr));
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), CONFIG);

    // a file with unknown keys is refused as a whole, unless they are ignored
    let bad = format!("{EXPORT}\n[policy2]\nx = 1\n");
    let badf = env.dir.path().join("bad.toml");
    std::fs::write(&badf, bad).unwrap();
    let o = env.out(&["import", badf.to_str().unwrap(), "--yes"]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("policy2.x"), "{}", text(&o.stderr));
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), CONFIG);

    // import: backup, merged file, next steps; the weakening is held by the daemon
    let o = env.out(&["import", f, "--yes"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(
        out.contains("backup of the old file") && out.contains("sesa login alice"),
        "{out}"
    );
    let merged = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        merged.contains("allow_reveal = true") && merged.contains("idle_lock_secs = 600"),
        "{merged}"
    );
    let backups: Vec<_> = std::fs::read_dir(env.dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains("config.toml.bak-"))
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(std::fs::read_to_string(&backups[0]).unwrap(), CONFIG);
    assert_eq!(
        std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );
    env.wait(|d| d.config_pending().is_some()).await;
    assert!(
        !env.daemon.config().policy.allow_reveal,
        "held until confirmed"
    );

    // importing the same file again changes nothing
    let o = env.out(&["import", f, "--yes"]).await;
    assert!(
        text(&o.stdout).contains("nothing to change"),
        "{}",
        text(&o.stdout)
    );

    // export: TOML with header on stdout, 0600 file, JSON
    let o = env.out(&["export"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(
        out.starts_with("# sesa settings export (format 1)")
            && out.contains("[sesa_export]")
            && out.contains("allow_reveal = true")
            && out.contains("alice@example.org"),
        "{out}"
    );
    let outfile = env.dir.path().join("out.toml");
    let o = env.out(&["export", "-o", outfile.to_str().unwrap()]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(
        std::fs::metadata(&outfile).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(&outfile)
            .unwrap()
            .split_once("\n\n")
            .unwrap()
            .1,
        out.split_once("\n\n").unwrap().1
    );
    let o = env.out(&["--json", "export"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["format"], 1);
    assert_eq!(v["servers"][0]["id"], "home");
    assert_eq!(v["settings"]["lock.idle_lock_secs"], 600);
}
