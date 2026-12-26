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
        opts.su_client_exe = std::env::current_exe().ok();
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

/// ssh + su against the real sshd (ADR 0038, S1): the ssh login is a password login of one
/// user (askpass helper), the command runs as ANOTHER user through the real `su` on a remote
/// pseudo terminal (`ssh -tt`); the su password comes from a second login item and is typed into
/// su's prompt once. Neither password appears in the output or the audit; a wrong su password
/// is reported by su itself, and a missing item fails with the clear message.
#[tokio::test]
#[ignore = "needs a real sshd with two users (SESA_REAL_PW_USER, SESA_REAL_SU_USER) and the sesa binary"]
async fn real_openssh_su_as_another_user_with_the_password_from_the_vault() {
    let host = std::env::var("SESA_REAL_SSH_HOST").expect("SESA_REAL_SSH_HOST");
    let user = std::env::var("SESA_REAL_PW_USER").expect("SESA_REAL_PW_USER");
    let password = std::env::var("SESA_REAL_PW").expect("SESA_REAL_PW");
    let su_user = std::env::var("SESA_REAL_SU_USER").expect("SESA_REAL_SU_USER");
    let su_pw = std::env::var("SESA_REAL_SU_PW").expect("SESA_REAL_SU_PW");
    let helper = std::env::var("SESA_REAL_ASKPASS").expect("SESA_REAL_ASKPASS");
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(factory.clone()).await;
    let backend = factory.backend(&AccountId::new("alice")).expect("backend");
    backend.add_item(
        MockItem::login("ssh login", &user, &password).with_uri("ssh://127.0.0.1:2222", None),
    );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "real-ssh-su").await;
    let opts = || SshOptions {
        askpass_program: Some(helper.clone().into()),
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Askpass)),
    };
    let run = |cmd: &'static str, su: String| {
        let (a, hst, o) = (agent.clone(), host.clone(), opts());
        tokio::spawn(async move {
            sesa_client::ssh_exec::ssh_su_exec_with(
                &a,
                plain(),
                target(&hst, None),
                su,
                cmd.into(),
                o,
            )
            .await
        })
    };
    // 1. no su item: su asks for a password, sesa has none: a clear error, the host is unharmed
    let t = run("id -un", su_user.clone());
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let e = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("finished")
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(e.contains("su asked for a password"), "{e}");
    // 2. with the su login item: the command runs as the su user
    backend.add_item(
        MockItem::login("su login", &su_user, &su_pw).with_uri("ssh://127.0.0.1:2222", None),
    );
    let t = run(
        "echo \"remote=$(id -un) home=$HOME\"; echo to-stderr >&2",
        su_user.clone(),
    );
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert!(command.starts_with("ssh-su --password "), "{command}");
    assert!(
        command.contains(&format!(" --su {su_user} --su-password ")),
        "{command}"
    );
    let c = context.as_deref().unwrap_or_default();
    assert!(c.contains(&format!("runs as {su_user} via su")), "{c}");
    assert!(c.contains("su password: su login from the vault"), "{c}");
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("finished")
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
    assert!(
        o.stdout
            .contains(&format!("remote={su_user} home=/home/{su_user}")),
        "{:?}",
        o.stdout
    );
    assert!(
        o.stdout.contains("to-stderr"),
        "merged stderr: {:?}",
        o.stdout
    );
    for text in [&o.stdout, &o.stderr] {
        assert!(
            !text.contains(&su_pw) && !text.contains(&password) && !text.contains("SESA-SU"),
            "{text:?}"
        );
        assert!(!text.to_lowercase().contains("password"), "{text:?}");
    }
    // 3. the exit code of the command comes back
    let t = run("exit 7", su_user.clone());
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(60), t)
        .await
        .expect("finished")
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(o.exit_code, 7, "{:?}", o.stdout);
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(audit.contains("ssh_su_exec") && audit.contains(&format!("su_user={su_user}")));
    assert!(audit.contains("su_password=served"));
    assert!(!audit.contains(&su_pw) && !audit.contains(&password));
}

/// ssh + su with secrets and a rendered file against the real sshd (ADR 0038, S1b): the values
/// reach the su user's command through a private remote directory made readable for that user
/// only (real `setfacl`), a third user cannot read it, the su terminal never carries a value
/// and the directory is gone afterwards.
#[tokio::test]
#[ignore = "needs a real sshd with the users SESA_REAL_PW_USER, SESA_REAL_SU_USER, `sesaother` and the acl package; runs as root"]
async fn real_openssh_su_with_secrets_and_files_uses_an_acl_directory() {
    let host = std::env::var("SESA_REAL_SSH_HOST").expect("SESA_REAL_SSH_HOST");
    let user = std::env::var("SESA_REAL_PW_USER").expect("SESA_REAL_PW_USER");
    let password = std::env::var("SESA_REAL_PW").expect("SESA_REAL_PW");
    let su_user = std::env::var("SESA_REAL_SU_USER").expect("SESA_REAL_SU_USER");
    let su_pw = std::env::var("SESA_REAL_SU_PW").expect("SESA_REAL_SU_PW");
    let helper = std::env::var("SESA_REAL_ASKPASS").expect("SESA_REAL_ASKPASS");
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(factory.clone()).await;
    let backend = factory.backend(&AccountId::new("alice")).expect("backend");
    backend.add_item(
        MockItem::login("ssh login", &user, &password).with_uri("ssh://127.0.0.1:2222", None),
    );
    backend.add_item(
        MockItem::login("su login", &su_user, &su_pw).with_uri("ssh://127.0.0.1:2222", None),
    );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "real-ssh-su-secrets").await;
    let tmp = tempfile::tempdir().unwrap();
    let tpl = tmp.path().join("app.conf");
    std::fs::write(&tpl, "db_password={{ DB_PASS }}\nmode=prod\n").unwrap();
    let mut spec = spec_secret();
    spec.render = vec![sesa_render::RenderSpec {
        template: tpl,
        target: None,
    }];
    let _ = std::fs::remove_file("/tmp/su-real-dir");
    let _ = std::fs::remove_file("/tmp/su-real-ready");
    let cmd = "echo \"me=$(id -un)\"; echo \"$SESA_FILES\" > /tmp/su-real-dir; \
               echo \"conf-bytes=$(wc -c < {{file:app.conf}})\"; \
               echo \"pw=$DB_PASS\"; \
               ls -ld \"$SESA_FILES\" \"$SESA_FILES\"/app.conf \"$SESA_FILES\"/.sesa-env; \
               touch /tmp/su-real-ready; sleep 5; echo done";
    let (a, hst, c) = (agent.clone(), host.clone(), cmd.to_owned());
    let su = su_user.clone();
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec_with(
            &a,
            spec,
            target(&hst, None),
            su,
            c,
            SshOptions {
                askpass_program: Some(helper.into()),
                delivery: Some(Some(sesa_client::proto::PasswordDelivery::Askpass)),
            },
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::Access {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert!(
        command
            .as_deref()
            .unwrap()
            .contains(&format!(" --su {su_user} "))
    );
    let c = context.as_deref().unwrap_or_default();
    assert!(
        c.contains(&format!(
            "secrets delivered to {su_user} through a private remote directory (ACL"
        )),
        "{c}"
    );
    // while the command sleeps: a third user cannot read the directory, the su user can
    for _ in 0..200 {
        if std::path::Path::new("/tmp/su-real-ready").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let dir = std::fs::read_to_string("/tmp/su-real-dir").expect("the command ran");
    let dir = dir.trim().to_owned();
    assert!(dir.starts_with('/'), "{dir}");
    let as_user = |u: &str, script: &str| {
        std::process::Command::new("su")
            .args(["-s", "/bin/sh", u, "-c", script])
            .output()
            .unwrap()
    };
    let other = as_user("sesaother", &format!("cat '{dir}/app.conf'"));
    assert!(!other.status.success(), "a third user read the file");
    let other = as_user("sesaother", &format!("ls '{dir}'"));
    assert!(!other.status.success(), "a third user listed the directory");
    let owner = as_user(&su_user, &format!("cat '{dir}/app.conf' '{dir}/.sesa-env'"));
    assert!(
        owner.status.success(),
        "{}",
        String::from_utf8_lossy(&owner.stderr)
    );
    let text = String::from_utf8_lossy(&owner.stdout);
    assert!(
        text.contains(secrets::PASSWORD),
        "the su user sees the value"
    );
    // the su user cannot change or remove anything in the directory
    let rm = as_user(
        &su_user,
        &format!("rm -f '{dir}/app.conf'; test -e '{dir}/app.conf'"),
    );
    assert!(rm.status.success(), "the su user removed a file");
    let ExecResult::Ran(o) = tokio::time::timeout(Duration::from_secs(90), t)
        .await
        .expect("finished")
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
    assert!(
        o.stdout.contains(&format!("me={su_user}")),
        "{:?}",
        o.stdout
    );
    assert!(o.stdout.contains("conf-bytes="), "{:?}", o.stdout);
    assert!(
        o.stdout.contains("pw=<concealed by sesa>"),
        "{:?}",
        o.stdout
    );
    assert!(o.stdout.contains("done"));
    // owner is the ssh user, nothing readable for others
    for l in o
        .stdout
        .lines()
        .filter(|l| l.starts_with(['d', '-']) && l.contains('/'))
    {
        assert!(l.contains(&user), "{l}");
        assert_eq!(&l[7..10], "---", "{l}");
    }
    for text in [&o.stdout, &o.stderr] {
        assert!(
            !text.contains(secrets::PASSWORD)
                && !text.contains(&su_pw)
                && !text.contains(&password),
            "{text:?}"
        );
    }
    assert!(
        o.warnings
            .iter()
            .all(|w| !w.contains("could not be removed")),
        "{:?}",
        o.warnings
    );
    // the directory is gone
    assert!(!std::path::Path::new(&dir).exists(), "{dir} is still there");
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(
        audit.contains("note=su_secrets=staged cleanup=ok"),
        "{audit}"
    );
    assert!(!audit.contains(secrets::PASSWORD) && !audit.contains(&su_pw));
}

/// The stage connection of ssh + su with secrets (ADR 0038, S1b) against the real sshd: the
/// remote directory exists while the connection is open and is removed by the remote script
/// when the client says `done` AND when the client dies between stage and run (ssh killed
/// without any further login).
#[tokio::test]
#[ignore = "needs a real sshd: SESA_REAL_SSH_HOST and SESA_REAL_SSH_AUTH"]
async fn real_openssh_stage_connection_removes_the_directory_when_the_client_dies() {
    use std::io::{BufRead, Write};
    let host = std::env::var("SESA_REAL_SSH_HOST").expect("SESA_REAL_SSH_HOST");
    let auth = std::env::var("SESA_REAL_SSH_AUTH").expect("SESA_REAL_SSH_AUTH");
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    std::fs::write(&auth, key.public_key().to_openssh().unwrap() + "\n").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("id");
    std::fs::write(
        &key_path,
        key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let payload =
        sesa_client::su_secrets::stage_payload(&[("K".into(), "dummy".into())], &[]).unwrap();
    for how in ["done", "kill"] {
        let mut child = std::process::Command::new("ssh")
            .args(["-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"])
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
            ])
            .arg("-i")
            .arg(&key_path)
            .arg(&host)
            .arg(sesa_client::su_secrets::stage_command("root"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(&payload).unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let dir = sesa_client::su_secrets::parse_stage_output(&line).expect("a directory");
        assert!(
            std::path::Path::new(&dir).join(".sesa-env").exists(),
            "{how}"
        );
        // the connection is idle but open: the directory stays
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            std::path::Path::new(&dir).exists(),
            "{how}: removed too early"
        );
        if how == "done" {
            child.stdin.as_mut().unwrap().write_all(b"done\n").unwrap();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        } else {
            // the client dies: no `done`, no second login
            child.kill().unwrap();
            let _ = child.wait();
        }
        let mut gone = false;
        for _ in 0..100 {
            if !std::path::Path::new(&dir).exists() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "{how}: {dir} is still there");
    }
}
