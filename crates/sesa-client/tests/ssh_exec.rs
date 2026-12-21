//! `ssh_exec` against an in-process `sesad` with a stub `ssh` on PATH (ADR 0038, X1): the stub
//! answers `ssh -G`, records its argv and runs the remote command locally with `sh`, standing in
//! for the remote side. Proves the approval/command binding, argv, secret delivery over stdin
//! (never argv or environment), masking and the one-shot agent socket lifecycle.
#![allow(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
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

/// A stub `ssh` first on PATH; its log is `$STUB_DIR/log`.
fn stub() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("sesa-ssh-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = r#"#!/bin/sh
dir="$(dirname "$0")"
if [ "$1" = "-G" ]; then
  printf 'host web1\nuser root\nhostname web1.example.org\nport 22\n'
  exit 0
fi
n=$(ls "$dir"/run-* 2>/dev/null | wc -l)
run="$dir/run-$$"
: > "$run"
for a in "$@"; do printf '%s\n' "$a" >> "$run"; done
printf 'ENV_HAS_DB_PASS=%s\n' "$(env | grep -c '^DB_PASS=')" >> "$run"
# files named by the options exist while ssh runs
for a in "$@"; do
  case "$a" in
    IdentityAgent=*) [ -S "${a#IdentityAgent=}" ] && echo AGENT_SOCKET_EXISTS >> "$run";;
    IdentityFile=*) [ -f "${a#IdentityFile=}" ] && echo IDENTITY_FILE_EXISTS >> "$run";;
  esac
done
for last; do :; done
exec sh -c "$last"
"#;
        let path = dir.join("ssh");
        std::fs::write(&path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old = std::env::var("PATH").unwrap_or_default();
        // SAFETY: set once, before any test spawns a child; tests of this file share it.
        unsafe { std::env::set_var("PATH", format!("{}:{old}", dir.display())) };
        dir
    })
}

/// Tests share the stub's log directory: run them one at a time.
async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

fn runs() -> Vec<Vec<String>> {
    let mut v: Vec<(std::time::SystemTime, Vec<String>)> = std::fs::read_dir(stub())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("run-"))
        .map(|e| {
            (
                e.metadata().unwrap().modified().unwrap(),
                std::fs::read_to_string(e.path())
                    .unwrap()
                    .lines()
                    .map(str::to_owned)
                    .collect(),
            )
        })
        .collect();
    v.sort_by_key(|(t, _)| *t);
    v.into_iter().map(|(_, l)| l).collect()
}

fn clear_runs() {
    for e in std::fs::read_dir(stub()).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("run-") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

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

fn spec_plain() -> ExecSpec {
    let mut s = ExecSpec::capture_only("check the host".into(), ExecCommand::Shell(String::new()));
    s.capture = true;
    s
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
async fn command_without_secrets_is_approved_as_ssh_host_command() {
    stub();
    let _serial = serial().await;
    clear_runs();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-1").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec(
            &a,
            spec_plain(),
            target("web1", None),
            "echo hello from remote".into(),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command,
        captures,
        context,
        ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command, "ssh web1 echo hello from remote");
    assert!(captures.is_empty());
    assert!(
        context
            .as_deref()
            .unwrap()
            .contains("local ssh-agent (not from the vault)")
    );
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.exit_code, 0);
    assert_eq!(o.stdout.trim(), "hello from remote");
    // the argv ssh got: fixed options, `--` before the destination, the command as ONE word
    let r = &runs()[0];
    assert_eq!(r[0], "-T");
    for o in [
        "BatchMode=yes",
        "ControlMaster=no",
        "ControlPath=none",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "StrictHostKeyChecking=yes",
    ] {
        assert!(r.iter().any(|w| w == o), "{o} in {r:?}");
    }
    let i = r.iter().position(|w| w == "--").unwrap();
    assert_eq!(r[i + 1], "web1");
    assert_eq!(r[i + 2], "echo hello from remote");
    assert!(!r.iter().any(|w| w.starts_with("IdentityAgent")));
    // audit: host, resolved destination, key = local-agent, exit code; no output
    let ev = h.daemon.audit_tail(1000);
    let done = ev
        .iter()
        .find(|e| {
            e.kind == sesa_core::model::AuditKind::SshExec
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("event=done"))
        })
        .expect("audit");
    let d = done.detail.as_deref().unwrap();
    assert!(
        d.contains("command=ssh web1 echo hello from remote")
            && d.contains("hostname=web1.example.org")
            && d.contains("key=local-agent")
            && d.contains("exit=0"),
        "{d}"
    );
    assert!(
        !serde_json::to_string(&ev)
            .unwrap()
            .contains("hello from remote\n")
    );
}

#[tokio::test]
async fn a_command_pattern_grant_covers_matching_commands_only() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-2").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec(&a, spec_plain(), target("web1", None), "echo one".into()).await
    });
    approve_next(
        &approver,
        &mut events,
        GrantDuration::For(3600),
        Some("ssh web1 echo *"),
    )
    .await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // covered: no prompt
    let ExecResult::Ran(o) = ssh_exec(
        &agent,
        spec_plain(),
        target("web1", None),
        "echo two".into(),
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert_eq!(o.stdout.trim(), "two");
    // another host or another command: approval needed again
    for (host, cmd) in [("web2", "echo two"), ("web1", "cat /etc/passwd")] {
        let mut s = spec_plain();
        s.wait = false;
        let r = ssh_exec(&agent, s, target(host, None), cmd.into())
            .await
            .unwrap();
        assert!(
            matches!(r, ExecResult::Pending { .. }),
            "{host} {cmd}: {r:?}"
        );
    }
}

#[tokio::test]
async fn secrets_reach_the_remote_command_over_stdin_only() {
    stub();
    let _serial = serial().await;
    clear_runs();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-3").await;
    let a = agent.clone();
    let cmd = r#"printf 'len=%s\n' "$(printf %s "$DB_PASS" | wc -c)"; echo "$DB_PASS"; echo "$DB_PASS" >&2"#;
    let t =
        tokio::spawn(
            async move { ssh_exec(&a, spec_secret(), target("web1", None), cmd.into()).await },
        );
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::Access { command, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command.as_deref(), Some(format!("ssh web1 {cmd}").as_str()));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.exit_code, 0);
    assert!(
        o.stdout
            .contains(&format!("len={}", secrets::PASSWORD.len())),
        "{}",
        o.stdout
    );
    // masked everywhere
    assert!(!o.stdout.contains(secrets::PASSWORD) && !o.stderr.contains(secrets::PASSWORD));
    assert!(o.stdout.contains("<concealed by sesa>"));
    // never in argv, never in the local ssh environment
    let r = &runs()[0];
    let all = r.join("\n");
    assert!(!all.contains(secrets::PASSWORD), "value leaked into argv");
    assert!(r.iter().any(|l| l == "ENV_HAS_DB_PASS=0"), "{r:?}");
    // the remote command is the fixed bootstrap, with the agent's command as an argument
    assert!(all.contains("sesa-ssh"));
}

#[tokio::test]
async fn vault_key_is_offered_through_a_one_shot_socket_that_ends_with_the_run() {
    stub();
    let _serial = serial().await;
    clear_runs();
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(factory.clone()).await;
    let b = factory.backend(&AccountId::new("alice")).expect("backend");
    b.add_item(MockItem::ssh_key(
        "deploy key",
        &key.to_openssh(LineEnding::LF).unwrap(),
        &key.public_key().to_openssh().unwrap(),
    ));
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-4").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec(
            &a,
            spec_plain(),
            target("web1", Some("deploy key")),
            "echo vault".into(),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        context, command, ..
    } = &p.kind
    else {
        panic!()
    };
    assert!(context.as_deref().unwrap().contains("deploy key"));
    // the key is part of the approved (and grant-bound) command
    let fp = key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    assert_eq!(command, &format!("ssh -i {fp} web1 echo vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.stdout.trim(), "vault");
    let r = &runs()[0];
    for want in [
        "IdentitiesOnly=yes",
        "AGENT_SOCKET_EXISTS",
        "IDENTITY_FILE_EXISTS",
    ] {
        assert!(r.iter().any(|w| w == want), "{want} in {r:?}");
    }
    let sock = r
        .iter()
        .find_map(|w| w.strip_prefix("IdentityAgent="))
        .unwrap();
    let pubfile = r
        .iter()
        .find_map(|w| w.strip_prefix("IdentityFile="))
        .unwrap();
    // everything is gone afterwards
    assert!(!std::path::Path::new(sock).exists());
    assert!(!std::path::Path::new(pubfile).exists());
}
