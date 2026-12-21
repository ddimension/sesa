//! `ssh_exec` against a REAL OpenSSH server (ADR 0038, X1): the system `ssh` client, a vault key
//! offered through the daemon's one-shot agent socket (`IdentitiesOnly`, `IdentityAgent`,
//! `IdentityFile=<public key>`), the session-bind host-key check against `known_hosts` and
//! secrets delivered over stdin. Ignored by default; run it where an sshd is reachable:
//!
//! ```text
//! SESA_REAL_SSH_HOST=<ssh alias or host> SESA_REAL_SSH_AUTH=<authorized_keys file of the server>
//! cargo test -p sesa-client --test ssh_exec_real -- --ignored
//! ```
//!
//! The host must be in the user's `known_hosts`; the test writes the public half of a fresh
//! throwaway key to `SESA_REAL_SSH_AUTH`. Dummy data only.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sesa_backend::mock::MockItem;
use sesa_client::exec::{ExecCommand, ExecResult, ExecSpec};
use sesa_client::proto::{ClientKind, PendingKind};
use sesa_client::ssh_exec::{SshTarget, ssh_exec};
use sesa_client::{Client, DecideParams, Event, PairOutcome};
use sesa_core::config::Config;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesad::accounts::{MockFactory, secrets};
use sesad::{Daemon, DaemonOptions, TestClock};
use ssh_key::{Algorithm, LineEnding, PrivateKey};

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
allow_reveal = true

[approver]
cli_presence = "off"
"#;

struct H {
    daemon: Daemon,
    _dir: tempfile::TempDir,
}

impl H {
    async fn start(factory: Arc<MockFactory>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, CONFIG).unwrap();
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(CONFIG).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            factory,
        );
        opts.clock = Arc::new(TestClock::new(Utc::now()));
        opts.config_path = Some(cfg_path);
        opts.pairing_min_interval = Duration::ZERO;
        opts.login_timeout = Duration::from_secs(5);
        opts.session_source = None;
        Self {
            daemon: Daemon::start(opts).await.unwrap(),
            _dir: dir,
        }
    }

    async fn approver(&self) -> Client {
        Client::connect_approver(
            self.daemon.socket_path(),
            self.daemon.state_dir(),
            ClientKind::Cli,
        )
        .await
        .unwrap()
    }

    async fn agent(&self, approver: &Client, name: &str) -> Client {
        let p = Client::connect_pairing(self.daemon.socket_path(), name, ClientKind::Cli)
            .await
            .unwrap();
        let (rid, _) = p.pair_start(name).await.unwrap();
        let mut d = DecideParams::deny(rid);
        d.approve = true;
        d.renew_secs = Some(3600);
        approver.decide(d).await.unwrap();
        let PairOutcome::Paired { token, .. } = p.pair_wait(rid).await.unwrap() else {
            panic!("not paired")
        };
        Client::connect_agent(
            self.daemon.socket_path(),
            &token.unwrap().expose().to_owned().into(),
            ClientKind::Cli,
        )
        .await
        .unwrap()
    }
}

fn target(host: &str, key: Option<&str>) -> SshTarget {
    SshTarget {
        host: host.into(),
        key: key.map(str::to_owned),
        ..Default::default()
    }
}

fn spec_secret() -> ExecSpec {
    let mut s = ExecSpec::new(
        "demo-login".into(),
        "DB_PASS=password".into(),
        "check the host".into(),
        ExecCommand::Shell(String::new()),
    );
    s.capture = true;
    s
}

/// Approves the next request of any kind with `duration` and `pattern`; returns the pending.
async fn approve_next(
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    duration: GrantDuration,
    pattern: Option<&str>,
) -> sesa_client::proto::PendingApproval {
    let pending = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && !matches!(pending.kind, PendingKind::Pairing { .. })
            {
                break pending;
            }
        }
    })
    .await
    .expect("approval request");
    let mut d = DecideParams::deny(pending.id);
    d.approve = true;
    d.duration = duration;
    d.command_pattern = pattern.map(str::to_owned);
    approver.decide(d).await.unwrap();
    *pending
}

#[tokio::test]
#[ignore = "needs a real sshd: SESA_REAL_SSH_HOST and SESA_REAL_SSH_AUTH"]
async fn real_openssh_with_a_vault_key_and_a_secret() {
    let host = std::env::var("SESA_REAL_SSH_HOST").expect("SESA_REAL_SSH_HOST");
    let auth = std::env::var("SESA_REAL_SSH_AUTH").expect("SESA_REAL_SSH_AUTH");
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    std::fs::write(&auth, key.public_key().to_openssh().unwrap() + "\n").unwrap();
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(factory.clone()).await;
    factory
        .backend(&AccountId::new("alice"))
        .expect("backend")
        .add_item(MockItem::ssh_key(
            "deploy key",
            &key.to_openssh(LineEnding::LF).unwrap(),
            &key.public_key().to_openssh().unwrap(),
        ));
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "real-ssh").await;
    // the remote command sees the secret (checked remotely, never printed) and runs remotely
    let cmd = format!(
        "test \"$DB_PASS\" = '{}' && echo secret-ok; echo \"remote=$(id -un)\"",
        secrets::PASSWORD
    );
    let a = agent.clone();
    let (h2, c2) = (host.clone(), cmd.clone());
    let t = tokio::spawn(async move {
        ssh_exec(&a, spec_secret(), target(&h2, Some("deploy key")), c2).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let fp = key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let PendingKind::Access { command, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(
        command.as_deref(),
        Some(format!("ssh -i {fp} {host} {cmd}").as_str())
    );
    let r = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("ssh finished")
        .unwrap()
        .unwrap();
    let ExecResult::Ran(o) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        o.exit_code, 0,
        "stdout {:?} stderr {:?}",
        o.stdout, o.stderr
    );
    assert!(
        o.stdout.contains("secret-ok"),
        "{:?} {:?}",
        o.stdout,
        o.stderr
    );
    assert!(o.stdout.contains("remote="), "{:?}", o.stdout);
    assert!(!o.stdout.contains(secrets::PASSWORD) && !o.stderr.contains(secrets::PASSWORD));
    // the daemon signed with the vault key for exactly this run
    let signed = h.daemon.audit_tail(1000).into_iter().any(|e| {
        e.detail
            .as_deref()
            .is_some_and(|d| d.contains("outcome=signed") && d.contains(&fp))
    });
    assert!(signed, "no signature by the one-shot agent");
}
