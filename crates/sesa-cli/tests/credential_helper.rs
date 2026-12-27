//! The built `sesa` binary used as `docker-credential-sesa` / `git-credential-sesa` (argv0
//! dispatch) against an in-process `sesad` with the mock backend. Dummy data only.

// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use sesa_backend::mock::MockItem;
use sesa_client::Client;
use sesa_client::proto::ClientKind;
use sesa_core::config::Config;
use sesa_core::ids::AccountId;
use sesad::accounts::MockFactory;
use sesad::{Daemon, DaemonOptions};

const CONFIG: &str = r#"
[[instance]]
id = "home"
url = "https://vault.home.example"

[[account]]
id = "alice"
instance = "home"
email = "alice@home.example"
auth = "password"
default = true

[policy]
require_reason = true
allow_unlimited = true

[approver]
# the default is off on Windows
cli = true
cli_presence = "off"
"#;

const PW: &str = "dummy-helper-pass-1";

struct Env {
    daemon: Daemon,
    dir: tempfile::TempDir,
    bin: PathBuf,
}

impl Env {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let factory = Arc::new(MockFactory::new().unlocked());
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(CONFIG).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            factory.clone(),
        );
        opts.pairing_min_interval = Duration::ZERO;
        opts.session_source = None;
        opts.quick_kdf = sesad::quick::KdfParams::light();
        let daemon = Daemon::start(opts).await.unwrap();
        let b = factory.backend(&AccountId::from("alice")).unwrap();
        b.add_item(MockItem::login("registry", "dummy-user", PW).with_uri(
            "https://registry.example.org",
            Some(sesa_core::secret::UriMatch::Host),
        ));
        b.add_item(MockItem::login("git host", "gituser", PW).with_uri(
            "https://git.example.org",
            Some(sesa_core::secret::UriMatch::Host),
        ));
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for n in ["docker-credential-sesa", "git-credential-sesa"] {
            symlink(env!("CARGO_BIN_EXE_sesa"), bin.join(n)).unwrap();
        }
        Self { daemon, dir, bin }
    }

    fn env(&self, c: &mut Command) {
        let home = self.dir.path();
        c.env_clear()
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_SOCKET", self.daemon.socket_path())
            .env("SESA_STATE_DIR", self.daemon.state_dir())
            .current_dir(home);
    }

    /// Runs a helper link with `stdin`.
    async fn helper(&self, name: &str, action: &str, stdin: &str) -> Output {
        let mut c = Command::new(self.bin.join(name));
        self.env(&mut c);
        c.arg(action)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let input = stdin.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut child = c.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap()
    }

    async fn approve_next(&self, duration: &str) {
        let c = Client::connect_approver(
            self.daemon.socket_path(),
            self.daemon.state_dir(),
            ClientKind::Cli,
        )
        .await
        .unwrap();
        for _ in 0..200 {
            if let Some(p) = c.list_pending().await.unwrap().first() {
                let id = p.id.to_string();
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_sesa"));
                self.env(&mut cmd);
                cmd.args(["decide", &id, "--approve", "--duration", duration]);
                let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
                    .await
                    .unwrap();
                assert!(o.status.success(), "{}", text(&o.stderr));
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no pending request appeared");
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn docker_helper_get_store_erase_list() {
    let env = Env::start().await;
    // get: approval needed; the JSON carries the credential on stdout only
    let get = env.helper(
        "docker-credential-sesa",
        "get",
        "https://registry.example.org\n",
    );
    let (o, ()) = tokio::join!(get, env.approve_next("1h"));
    assert!(o.status.success(), "{}", text(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["Username"], "dummy-user");
    assert_eq!(v["Secret"], PW);
    assert_eq!(v["ServerURL"], "https://registry.example.org");
    assert!(!text(&o.stderr).contains(PW));
    // served again from the grant
    let o = env
        .helper("docker-credential-sesa", "get", "registry.example.org")
        .await;
    assert!(o.status.success());
    // unknown registry
    let o = env
        .helper("docker-credential-sesa", "get", "unknown.example.invalid")
        .await;
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        text(&o.stdout).trim(),
        "credentials not found in native keychain"
    );
    // store of what was served: no inbox entry; a new credential: inbox
    let same = format!(
        r#"{{"ServerURL":"registry.example.org","Username":"dummy-user","Secret":"{PW}"}}"#
    );
    assert!(
        env.helper("docker-credential-sesa", "store", &same)
            .await
            .status
            .success()
    );
    let new =
        r#"{"ServerURL":"https://new.example.org","Username":"nu","Secret":"dummy-new-secret"}"#;
    let o = env.helper("docker-credential-sesa", "store", new).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let c = Client::connect_approver(
        env.daemon.socket_path(),
        env.daemon.state_dir(),
        ClientKind::Cli,
    )
    .await
    .unwrap();
    let inbox = c
        .call(sesa_client::proto::Request::InboxList)
        .await
        .unwrap();
    let sesa_client::proto::Response::Inbox { entries } = inbox else {
        panic!()
    };
    assert_eq!(entries.len(), 1);
    // erase and list
    assert!(
        env.helper("docker-credential-sesa", "erase", "registry.example.org")
            .await
            .status
            .success()
    );
    let o = env.helper("docker-credential-sesa", "list", "").await;
    assert_eq!(text(&o.stdout).trim(), "{}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_helper_get_and_not_found_exit_zero() {
    let env = Env::start().await;
    let input = "protocol=https\nhost=git.example.org\npath=g/r.git\n\n";
    let (o, ()) = tokio::join!(
        env.helper("git-credential-sesa", "get", input),
        env.approve_next("1h")
    );
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(
        text(&o.stdout),
        format!("username=gituser\npassword={PW}\n")
    );
    // nothing for this host: no output, exit 0 (git goes on)
    let o = env
        .helper(
            "git-credential-sesa",
            "get",
            "protocol=https\nhost=nothing.example.invalid\n\n",
        )
        .await;
    assert!(o.status.success());
    assert!(o.stdout.is_empty());
    // http is not served
    let o = env
        .helper(
            "git-credential-sesa",
            "get",
            "protocol=http\nhost=git.example.org\n\n",
        )
        .await;
    assert!(o.status.success() && o.stdout.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_credential_fill_uses_the_helper() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("git not available, skipped");
        return;
    }
    let env = Env::start().await;
    let gitconfig: PathBuf = env.dir.path().join("gitconfig");
    let helper = env.bin.join("git-credential-sesa");
    std::fs::write(
        &gitconfig,
        format!("[credential]\n\thelper = {}\n", helper.display()),
    )
    .unwrap();
    let mut c = Command::new("git");
    env.env(&mut c);
    c.env("GIT_CONFIG_GLOBAL", &gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["credential", "fill"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let fill = tokio::task::spawn_blocking(move || {
        let mut child = c.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"protocol=https\nhost=git.example.org\n\n")
            .unwrap();
        child.wait_with_output().unwrap()
    });
    let (o, ()) = tokio::join!(async { fill.await.unwrap() }, env.approve_next("1h"));
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("username=gituser"), "{out}");
    assert!(out.contains(&format!("password={PW}")), "{out}");
    let _: &Path = env.dir.path();
}
