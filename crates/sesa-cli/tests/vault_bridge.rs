//! `sesa run --vault-tcp` (ADR 0026) with the built `sesa` binary against an in-process `sesad`
//! (mock backend, Vault API enabled, no daemon TCP listener). The command reads through the
//! ephemeral loopback bridge. Dummy data only.

// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use sesa_backend::mock::MockItem;
use sesa_client::proto::{ClientKind, Event, HelperKind, PendingKind};
use sesa_client::{Client, DecideParams, PairOutcome};
use sesa_core::config::Config;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesad::accounts::MockFactory;
use sesad::{Daemon, DaemonOptions};

const PW: &str = "dummy-bridge-pass-1";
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
allow_unlimited = true
require_reason = true
default_renew_secs = 3600
approval_timeout_secs = 120

[approver]
# the default is off on Windows
cli = true
cli_presence = "off"

[vault_api]
enabled = true
"#;

struct Env {
    daemon: Daemon,
    dir: tempfile::TempDir,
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
        let daemon = Daemon::start(opts).await.unwrap();
        factory
            .backend(&AccountId::from("alice"))
            .expect("backend")
            .add_item(MockItem::login("tf-db", "tfuser", PW));
        Self { daemon, dir }
    }

    async fn approver(&self) -> Client {
        let c = Client::connect_approver(
            self.daemon.socket_path(),
            self.daemon.state_dir(),
            ClientKind::Cli,
        )
        .await
        .unwrap();
        c.subscribe().await.unwrap();
        c
    }

    /// Pairs an agent (approved right away) and writes its token file.
    async fn pair(&self, ap: &Client) -> std::path::PathBuf {
        let mut rx = ap.events();
        let p = Client::connect_pairing(self.daemon.socket_path(), "bridge-agent", ClientKind::Cli)
            .await
            .unwrap();
        let (rid, _) = p.pair_start("bridge-agent").await.unwrap();
        loop {
            if let Event::NewApprovalRequest { pending } = rx.recv().await.unwrap()
                && pending.id == rid
            {
                break;
            }
        }
        let mut d = DecideParams::deny(rid);
        d.approve = true;
        d.duration = GrantDuration::Once;
        d.renew_secs = Some(3600);
        ap.decide(d).await.unwrap();
        let PairOutcome::Paired { token, .. } = p.pair_wait(rid).await.unwrap() else {
            panic!("not paired")
        };
        let f = self.dir.path().join("agent.token");
        std::fs::write(&f, token.unwrap().expose()).unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        f
    }

    fn sesa(&self, token: &std::path::Path, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sesa"));
        c.env_clear()
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_SOCKET", self.daemon.socket_path())
            .env("SESA_STATE_DIR", self.daemon.state_dir())
            .env("SESA_TOKEN_FILE", token)
            .args(args)
            .stdin(Stdio::null());
        c
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn config_file(env: &Env) {
    let d = env.dir.path().join("config/sesa");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("config.toml"), CONFIG).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vault_tcp_bridges_while_the_child_runs_and_names_the_sesa_process() {
    let env = Env::start().await;
    config_file(&env);
    let ap = env.approver().await;
    let token = env.pair(&ap).await;
    let mut rx = ap.events();

    // The child reads the item through VAULT_ADDR (http://127.0.0.1:PORT) and prints the port.
    let script = r#"echo "addr=$VAULT_ADDR"; case "$VAULT_ADDR" in http://127.0.0.1:*) ;; *) exit 9;; esac
printf 'X-Vault-Token: %s\n' "$VAULT_TOKEN" | curl -s -H @- -o /dev/null -w 'status=%{http_code}\n' "$VAULT_ADDR/v1/sesa/data/home/alice/personal/tf-db"
curl -s -o /dev/null -w 'notoken=%{http_code}\n' "$VAULT_ADDR/v1/sesa/data/home/alice/personal/tf-db""#;
    // `--vault-tcp` alone implies `--vault`.
    let mut cmd = env.sesa(&token, &["run", "--vault-tcp", "--", "sh", "-c", script]);
    let child = tokio::task::spawn_blocking(move || cmd.output().unwrap());

    let pending = loop {
        let ev = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await;
        let Ok(ev) = ev else {
            let o = child.await.unwrap();
            panic!("no pending: {} {}", text(&o.stdout), text(&o.stderr));
        };
        if let Event::NewApprovalRequest { pending } = ev.unwrap()
            && matches!(&pending.kind, PendingKind::Access { helper: Some(h), .. } if h.helper == HelperKind::Vault)
        {
            break pending;
        }
    };
    let PendingKind::Access { helper, .. } = &pending.kind else {
        unreachable!()
    };
    let chain = &helper.as_ref().unwrap().process_chain;
    // the daemon sees the `sesa run` process (Unix peer credentials), not an anonymous TCP peer
    assert!(
        !chain
            .iter()
            .any(|c| c.contains("process unknown") || c.contains("tcp")),
        "{chain:?}"
    );
    assert!(chain.iter().any(|c| c.contains("sesa")), "{chain:?}");
    let mut d = DecideParams::deny(pending.id);
    d.approve = true;
    d.duration = GrantDuration::Once;
    ap.decide(d).await.unwrap();

    let out: Output = child.await.unwrap();
    let o = text(&out.stdout);
    assert!(out.status.success(), "{o} {}", text(&out.stderr));
    assert!(o.contains("status=200"), "{o}");
    // without the token the bridge forwards, the daemon refuses
    assert!(o.contains("notoken=403"), "{o}");
    assert!(!o.contains(PW) && !text(&out.stderr).contains(PW));

    // the bridge is gone with the child
    let port: u16 = o
        .lines()
        .find_map(|l| l.strip_prefix("addr=http://127.0.0.1:"))
        .unwrap()
        .parse()
        .unwrap();
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .unwrap();
    assert!(r.is_err(), "the bridge must close when the child exits");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vault_tcp_without_the_vault_api_is_refused() {
    let env = Env::start().await;
    let d = env.dir.path().join("config/sesa");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("config.toml"),
        CONFIG.replace("enabled = true", "enabled = false"),
    )
    .unwrap();
    let ap = env.approver().await;
    let token = env.pair(&ap).await;
    let mut cmd = env.sesa(&token, &["run", "--vault-tcp", "--", "true"]);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("not enabled"),
        "{}",
        text(&out.stderr)
    );
}
