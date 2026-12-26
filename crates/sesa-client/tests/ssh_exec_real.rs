//! `ssh_exec` against a REAL OpenSSH server (ADR 0038, X1 and X2): the system `ssh` client, a
//! vault key offered through the daemon's one-shot agent socket (`IdentitiesOnly`,
//! `IdentityAgent`, `IdentityFile=<public key>`), secrets delivered over stdin, and the host
//! inventory: the first contact (real `ssh-keyscan`, approval with the daemon's host line), the
//! sesa-managed known_hosts with the session-bind host-key check against the inventory, the
//! recorded key and the facts collected from the real system. Ignored by default; run it where
//! an sshd is reachable (`scripts/test-ssh-real.sh` does that in a throwaway container):
//!
//! ```text
//! SESA_REAL_SSH_HOST=<ssh alias or host> SESA_REAL_SSH_AUTH=<authorized_keys file of the server>
//! cargo test -p sesa-client --test ssh_exec_real -- --ignored
//! ```
//!
//! The user's `known_hosts` is not used (the host is learned through the first-contact
//! approval); the test writes the public half of a fresh throwaway key to
//! `SESA_REAL_SSH_AUTH`. Dummy data only.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sesa_backend::mock::MockItem;
use sesa_client::exec::{ExecCommand, ExecResult, ExecSpec};
use sesa_client::proto::{ClientKind, PendingKind};
use sesa_client::ssh_exec::{SshOptions, SshTarget, ssh_exec, ssh_exec_with};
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
    // an unbound grant never serves an ssh/scp string: default to "this host"
    let host_pattern = match &pending.kind {
        PendingKind::Access {
            command: Some(c), ..
        } => sesa_core::model::ssh_host_pattern(c),
        _ => None,
    };
    d.command_pattern = pattern.map(str::to_owned).or(host_pattern);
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
    let PendingKind::Access {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(
        command.as_deref(),
        Some(format!("ssh -i {fp} {host} {cmd}").as_str())
    );
    // first contact: the daemon names the destination and the scanned host key
    let line = context.as_deref().unwrap_or_default();
    assert!(
        line.contains(&format!("new host {host} (")) && line.contains("host keys "),
        "{line}"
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
    // the inventory entry of the approved first contact, with the real server's facts
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts.len(), 1, "{hosts:?}");
    let x = &hosts[0];
    assert_eq!(x.name, host);
    assert!(!x.host_keys.is_empty() && x.host_keys[0].fingerprint.starts_with("SHA256:"));
    assert_eq!(x.key_item.as_deref(), Some("deploy key"));
    assert_eq!(x.key_fingerprint.as_deref(), Some(fp.as_str()));
    let f = x
        .facts
        .as_ref()
        .unwrap_or_else(|| panic!("no facts: {x:?}"));
    assert!(
        f.uname.as_deref().is_some_and(|u| u.starts_with("Linux")),
        "{f:?}"
    );
    assert!(f.os_id.is_some() && f.hostname.is_some(), "{f:?}");
    // a second run: the host is known (no first-contact line) and the managed known_hosts holds
    let a = agent.clone();
    let h3 = host.clone();
    let t = tokio::spawn(async move {
        ssh_exec(
            &a,
            plain(),
            target(&h3, Some("deploy key")),
            "echo second".into(),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert!(!context.as_deref().unwrap_or_default().contains("new host"));
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("ssh finished")
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(o.stdout.trim(), "second", "{:?}", o.stderr);
    // forgetting the host makes the next call a first contact again
    approver.host_forget(host.clone()).await.unwrap();
    assert!(approver.hosts_list(None).await.unwrap().is_empty());
}

/// Runs one approved `ssh_copy` and returns the outcome.
async fn copy_once(
    agent: &Client,
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    scope: &sesa_client::ssh_copy::LocalScope,
    req: sesa_client::ssh_copy::CopyRequest,
) -> (String, sesa_client::ssh_copy::CopyOutcome) {
    let (a, sc) = (agent.clone(), scope.clone());
    let t =
        tokio::spawn(async move { sesa_client::ssh_copy::ssh_copy(&a, plain(), &sc, req).await });
    let p = approve_next(approver, events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    let command = command.clone();
    let out = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("scp finished")
        .unwrap()
        .unwrap();
    (command, out)
}

/// Runs one approved `ssh_exec` (no secrets) and returns its output.
async fn exec_once(
    agent: &Client,
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    host: &str,
    cmd: &str,
) -> sesa_client::exec::ExecOutcome {
    let (a, h, c) = (agent.clone(), host.to_owned(), cmd.to_owned());
    let t =
        tokio::spawn(async move { ssh_exec(&a, plain(), target(&h, Some("deploy key")), c).await });
    approve_next(approver, events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("ssh finished")
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    *o
}

/// Transfers (`scp -s`) and `files` against a real sshd with a vault key (ADR 0038, X4): an
/// upload and a download of a file, a recursive round trip, a remote path with a `$` that must
/// stay literal (no remote shell expansion), and `ssh_exec` with `files` (private 0700
/// directory, 0600 file, removed afterwards).
#[tokio::test]
#[ignore = "needs a real sshd: SESA_REAL_SSH_HOST and SESA_REAL_SSH_AUTH"]
async fn real_openssh_transfers_and_files() {
    use sesa_client::ssh_copy::{CopyRequest, Direction, LocalScope};
    let host = std::env::var("SESA_REAL_SSH_HOST").expect("SESA_REAL_SSH_HOST");
    let auth = std::env::var("SESA_REAL_SSH_AUTH").expect("SESA_REAL_SSH_AUTH");
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    std::fs::write(&auth, key.public_key().to_openssh().unwrap() + "\n").unwrap();
    let fp = key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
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
    let agent = h.agent(&approver, "real-scp").await;
    // the project: a directory with a file and a small tree
    let proj = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(proj.path()).unwrap();
    std::fs::write(root.join("up.txt"), "payload-1\n").unwrap();
    std::fs::create_dir_all(root.join("tree/sub")).unwrap();
    std::fs::write(root.join("tree/one"), "1").unwrap();
    std::fs::write(root.join("tree/sub/two"), "22").unwrap();
    std::fs::create_dir_all(root.join("dl")).unwrap();
    let scope = LocalScope {
        workdir: root.clone(),
        root: root.clone(),
    };
    let req = |dir, local: &str, remote: &str, recursive| CopyRequest {
        target: target(&host, Some("deploy key")),
        direction: dir,
        local_path: local.into(),
        remote_path: remote.into(),
        recursive,
    };
    let rdir = format!("/tmp/sesa-real-{}", std::process::id());

    // the first contact of the host is part of the first approval (an ssh_exec)
    let o = exec_once(
        &agent,
        &approver,
        &mut events,
        &host,
        &format!("mkdir -p {rdir}"),
    )
    .await;
    assert_eq!(o.exit_code, 0, "{:?}", o.stderr);

    // upload: the remote name contains `$HOME`, which must stay literal
    let remote = format!("{rdir}/lit$HOME.txt");
    let (command, out) = copy_once(
        &agent,
        &approver,
        &mut events,
        &scope,
        req(Direction::Upload, "up.txt", &remote, false),
    )
    .await;
    assert_eq!(command, format!("scp-up -i {fp} {host}:{remote} ./up.txt"));
    let ExecResult::Ran(o) = &out.result else {
        panic!("{:?}", out.result)
    };
    assert_eq!(o.exit_code, 0, "stderr {:?}", o.stderr);
    assert_eq!(out.bytes, Some(10));
    let o = exec_once(
        &agent,
        &approver,
        &mut events,
        &host,
        &format!("ls {rdir}; cat '{remote}'"),
    )
    .await;
    assert_eq!(o.stdout, "lit$HOME.txt\npayload-1\n", "{:?}", o.stderr);

    // download the same file under another name
    let (command, out) = copy_once(
        &agent,
        &approver,
        &mut events,
        &scope,
        req(Direction::Download, "dl/back.txt", &remote, false),
    )
    .await;
    assert_eq!(
        command,
        format!("scp-down -i {fp} {host}:{remote} ./dl/back.txt")
    );
    let ExecResult::Ran(o) = &out.result else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{:?}", o.stderr);
    assert_eq!(out.bytes, Some(10));
    assert_eq!(
        std::fs::read_to_string(root.join("dl/back.txt")).unwrap(),
        "payload-1\n"
    );

    // a directory round trip (recursive), into an existing directory
    let (_, out) = copy_once(
        &agent,
        &approver,
        &mut events,
        &scope,
        req(Direction::Upload, "tree", &format!("{rdir}/tree"), true),
    )
    .await;
    let ExecResult::Ran(o) = &out.result else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{:?}", o.stderr);
    assert_eq!(out.bytes, Some(3));
    let (_, out) = copy_once(
        &agent,
        &approver,
        &mut events,
        &scope,
        req(Direction::Download, "dl", &format!("{rdir}/tree"), true),
    )
    .await;
    let ExecResult::Ran(o) = &out.result else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{:?}", o.stderr);
    assert_eq!(
        std::fs::read_to_string(root.join("dl/tree/sub/two")).unwrap(),
        "22"
    );
    assert_eq!(out.bytes, Some(3));

    // ssh_exec with `files`: the template is rendered locally and arrives in a private remote
    // directory over the same connection (no second approval), removed afterwards
    let tpl = root.join("app.conf");
    std::fs::write(&tpl, "db_password={{ DB_PASS }}\n").unwrap();
    let mut spec = spec_secret();
    spec.render = vec![sesa_render::RenderSpec {
        template: tpl,
        target: None,
    }];
    // the remote side compares the file with its own copy of the value (never in the command)
    let cmd = format!(
        "test \"$(cat {{{{file:app.conf}}}})\" = \"db_password=$DB_PASS\" && echo content-ok; stat -c '%a' {{{{file:app.conf}}}} \"$SESA_FILES\"; echo \"$SESA_FILES\" > {rdir}/where"
    );
    let (a, h2, c2) = (agent.clone(), host.clone(), cmd.clone());
    let t =
        tokio::spawn(async move { ssh_exec(&a, spec, target(&h2, Some("deploy key")), c2).await });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::Access { command, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(
        command.as_deref(),
        Some(format!("ssh -i {fp} {host} {cmd}").as_str())
    );
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("ssh finished")
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{:?} {:?}", o.stdout, o.stderr);
    assert_eq!(
        o.stdout.lines().collect::<Vec<_>>(),
        ["content-ok", "600", "700"]
    );
    assert!(!o.stdout.contains(secrets::PASSWORD) && !o.stderr.contains(secrets::PASSWORD));
    let o = exec_once(
        &agent,
        &approver,
        &mut events,
        &host,
        &format!("d=$(cat {rdir}/where); test ! -e \"$d\" && echo gone; rm -rf {rdir}"),
    )
    .await;
    assert_eq!(o.stdout.trim(), "gone", "{:?}", o.stderr);
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(audit.contains("bytes=10") && !audit.contains("payload-1"));
    assert!(!audit.contains(secrets::PASSWORD));
}

fn plain() -> ExecSpec {
    let mut s = ExecSpec::capture_only("check the host".into(), ExecCommand::Shell(String::new()));
    s.capture = true;
    s
}

/// Password login through sesa's askpass helper (ADR 0038, X3): a user with a dummy password
/// and a mock login item `ssh://...`; OpenSSH asks the helper (`SSH_ASKPASS_REQUIRE=force`), the
/// helper asks the daemon's one-shot socket, the password never appears in argv or output.
#[tokio::test]
#[ignore = "needs a real sshd with PasswordAuthentication for SESA_REAL_PW_USER and the sesa binary"]
async fn real_openssh_password_login_through_the_askpass_helper() {
    let host = std::env::var("SESA_REAL_SSH_HOST").expect("SESA_REAL_SSH_HOST");
    let user = std::env::var("SESA_REAL_PW_USER").expect("SESA_REAL_PW_USER");
    let password = std::env::var("SESA_REAL_PW").expect("SESA_REAL_PW");
    let helper = std::env::var("SESA_REAL_ASKPASS").expect("SESA_REAL_ASKPASS");
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(factory.clone()).await;
    factory
        .backend(&AccountId::new("alice"))
        .expect("backend")
        .add_item(
            MockItem::login("pw host login", &user, &password)
                .with_uri("ssh://127.0.0.1:2222", None),
        );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "real-ssh-pw").await;
    let opts = SshOptions {
        askpass_program: Some(helper.into()),
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Askpass)),
    };
    let a = agent.clone();
    let h2 = host.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(
            &a,
            plain(),
            target(&h2, None),
            "echo \"remote=$(id -un)\"".into(),
            opts,
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let context = match &p.kind {
        PendingKind::Access { context, .. } | PendingKind::CaptureCommand { context, .. } => {
            context.clone().unwrap_or_default()
        }
        other => panic!("{other:?}"),
    };
    assert!(
        context.contains("password: pw host login from the vault"),
        "{context}"
    );
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("ssh finished")
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        o.exit_code, 0,
        "stdout {:?} stderr {:?}",
        o.stdout, o.stderr
    );
    assert_eq!(o.stdout.trim(), format!("remote={user}"), "{:?}", o.stderr);
    assert!(!o.stdout.contains(&password) && !o.stderr.contains(&password));
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(audit.contains("event=password outcome=served kind=password"));
    assert!(!audit.contains(&password));
    // a transfer with the same password login (askpass through `scp -s`), relative remote path
    let proj = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(proj.path()).unwrap();
    std::fs::write(root.join("pw.txt"), "via-password").unwrap();
    let scope = sesa_client::ssh_copy::LocalScope {
        workdir: root.clone(),
        root,
    };
    let opts = SshOptions {
        askpass_program: Some(std::env::var("SESA_REAL_ASKPASS").unwrap().into()),
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Askpass)),
    };
    let (a, sc) = (agent.clone(), scope.clone());
    let req = sesa_client::ssh_copy::CopyRequest {
        target: target(&host, None),
        direction: sesa_client::ssh_copy::Direction::Upload,
        local_path: "pw.txt".into(),
        remote_path: "sesa-pw-up.txt".into(),
        recursive: false,
    };
    let t = tokio::spawn(async move {
        sesa_client::ssh_copy::ssh_copy_with(&a, plain(), &sc, req, opts).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert!(
        command.starts_with("scp-up --password ")
            && command.ends_with(&format!("{host}:sesa-pw-up.txt ./pw.txt")),
        "{command}"
    );
    let out = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("scp finished")
        .unwrap()
        .unwrap();
    let ExecResult::Ran(o) = &out.result else {
        panic!("{:?}", out.result)
    };
    assert_eq!(o.exit_code, 0, "{:?}", o.stderr);
    assert_eq!(out.bytes, Some(12));
    // the login is remembered for the host
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(
        hosts[0].password_item.as_deref(),
        Some("pw host login"),
        "{hosts:?}"
    );
}
