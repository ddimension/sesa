//! `ssh_exec` against an in-process `sesad` with a stub `ssh` and a stub `ssh-keyscan` on PATH
//! (ADR 0038, X1 and X2): the stub `ssh` answers `ssh -G`, records its argv and runs the remote
//! command locally with `sh`, standing in for the remote side; the stub `ssh-keyscan` prints
//! the host keys listed in `$STUB_DIR/scan-keys`. Proves the approval/command binding, argv,
//! secret delivery over stdin (never argv or environment), the one-shot agent socket lifecycle
//! and the host inventory (first contact, managed known_hosts, changed keys, facts).
#![allow(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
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

/// A stub `ssh` first on PATH; its log is `$STUB_DIR/log`.
fn stub() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("sesa-ssh-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = r##"#!/bin/sh
dir="$(dirname "$0")"
if [ "$(basename "$0")" = ssh-keyscan ]; then
  [ -e "$dir/scan-fail" ] && { echo "ssh-keyscan: connection refused" >&2; exit 1; }
  echo x >> "$dir/scan-count"
  for last; do :; done
  echo "# $last:22 SSH-2.0-stub" >&2
  if [ -f "$dir/scan-keys" ]; then
    while read -r t k; do echo "$last $t $k"; done < "$dir/scan-keys"
  else
    echo "$last ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
  fi
  exit 0
fi
if [ "$(basename "$0")" = sshpass ]; then
  printf '%s\n' "$@" > "$dir/sshpass-argv"
  [ "$1" = -e ] && shift
  exec "$@"
fi
if [ "$1" = "-V" ]; then
  echo "OpenSSH_9.6p1 Ubuntu-stub, OpenSSL 3.0.13" >&2
  exit 0
fi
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
    UserKnownHostsFile=*) [ -f "${a#UserKnownHostsFile=}" ] && cp "${a#UserKnownHostsFile=}" "$run.kh";;
  esac
done
env | sed 's/=.*//' > "$run.envnames"
printf '%s\n' "$SSH_ASKPASS_REQUIRE" > "$run.askpass-require"
# password auth (the prompts of a real ssh): through SSH_ASKPASS, or sshpass' SSHPASS
case " $* " in
  *PreferredAuthentications=*)
    if [ -n "${SSH_ASKPASS:-}" ]; then
      u=root; prev=; for a in "$@"; do [ "$prev" = -l ] && u=$a; prev=$a; done
      pw="$("$SSH_ASKPASS" "$u@web1.example.org's password: " 2>"$run.askpass-err")" || { cat "$run.askpass-err" >&2; exit 255; }
      printf '%s' "$pw" > "$run.askpass"
      if [ -f "$dir/ask-otp" ]; then
        otp="$("$SSH_ASKPASS" "Verification code: " 2>"$run.otp-err")" || { cat "$run.otp-err" >&2; exit 255; }
        printf '%s' "$otp" > "$run.otp"
      fi
      if [ -f "$dir/ask-passphrase" ]; then
        "$SSH_ASKPASS" "Enter passphrase for key '/x': " >/dev/null 2>"$run.pass-err" && echo PASSPHRASE_SERVED >> "$run"
      fi
    elif [ -n "${SSHPASS:-}" ]; then
      printf '%s' "$SSHPASS" > "$run.sshpass"
    fi;;
esac
if [ "$(basename "$0")" = scp ]; then
  # stands in for `scp -s`: the remote side is the directory $dir/remote
  [ -e "$dir/scp-fail" ] && { echo "scp: stub failure" >&2; exit 1; }
  src=; dst=
  for a in "$@"; do src=$dst; dst=$a; done
  rem() { case "$1" in /*|./*) printf '%s\n' "$1";; *:*) printf '%s\n' "$dir/remote${1#*:}";; *) printf '%s\n' "$1";; esac; }
  mkdir -p "$dir/remote"
  to="$(rem "$dst")"
  mkdir -p "$(dirname "$to")" 2>/dev/null
  exec cp -r "$(rem "$src")" "$to"
fi
for last; do :; done
exec sh -c "$last"
"##;
        let path = dir.join("ssh");
        std::fs::write(&path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        for n in ["ssh-keyscan", "sshpass", "scp"] {
            let _ = std::fs::remove_file(dir.join(n));
            std::os::unix::fs::symlink(&path, dir.join(n)).unwrap();
        }
        // the askpass helper of sesa, speaking its protocol (python3 stands in for the binary)
        let helper = r#"#!/usr/bin/env python3
import os, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(os.environ["SESA_ASKPASS_SOCKET"])
s.sendall(sys.argv[1].encode())
s.shutdown(socket.SHUT_WR)
d = b""
while True:
    c = s.recv(4096)
    if not c:
        break
    d += c
if d.startswith(b"OK\n"):
    sys.stdout.write(d[3:].decode() + "\n")
    sys.exit(0)
sys.stderr.write(d[4:].decode())
sys.exit(1)
"#;
        let hp = dir.join("askpass-helper");
        std::fs::write(&hp, helper).unwrap();
        std::fs::set_permissions(&hp, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old = std::env::var("PATH").unwrap_or_default();
        // SAFETY: set once, before any test spawns a child; tests of this file share it.
        unsafe { std::env::set_var("PATH", format!("{}:{old}", dir.display())) };
        dir
    })
}

/// Tests share the stub's log directory: run them one at a time (each starts from a clean
/// stub: no logs, the default host key, no scan failure).
async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    let g = LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    clear_runs();
    for f in [
        "scan-keys",
        "scan-fail",
        "scan-count",
        "ask-otp",
        "ask-passphrase",
        "sshpass-argv",
        "scp-fail",
    ] {
        let _ = std::fs::remove_file(stub().join(f));
    }
    let _ = std::fs::remove_dir_all(stub().join("remote"));
    g
}

fn scan_count() -> usize {
    std::fs::read_to_string(stub().join("scan-count")).map_or(0, |t| t.lines().count())
}

fn runs() -> Vec<Vec<String>> {
    let mut v: Vec<(std::time::SystemTime, Vec<String>)> = std::fs::read_dir(stub())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("run-") && !n.contains('.')
        })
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

// ---------------------------------------------------------------- host inventory (X2)

/// Approves the next request (a first contact or a plain approval) and runs `ssh_exec` to the end.
async fn run_once(
    h: &H,
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    agent: &Client,
    cmd: &str,
) -> sesa_client::proto::PendingApproval {
    let a = agent.clone();
    let c = cmd.to_owned();
    let t = tokio::spawn(async move { ssh_exec(&a, spec_plain(), target("web1", None), c).await });
    let p = approve_next(approver, events, GrantDuration::Once, None).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    let _ = h;
    p
}

fn context_of(p: &sesa_client::proto::PendingApproval) -> String {
    match &p.kind {
        PendingKind::CaptureCommand { context, .. } => context.clone().unwrap_or_default(),
        PendingKind::Access { context, .. } => context.clone().unwrap_or_default(),
        k => panic!("{k:?}"),
    }
}

#[tokio::test]
async fn first_contact_is_approved_then_recorded_with_facts_and_a_managed_known_hosts() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-5").await;
    assert!(approver.hosts_list(None).await.unwrap().is_empty());
    let p = run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    // the approver line comes from the daemon: destination, scanned key, the user's known_hosts
    let c = context_of(&p);
    assert!(
        c.contains("new host web1 (web1.example.org:22), host keys ssh-ed25519 SHA256:")
            && c.contains("known_hosts of the user says:"),
        "{c}"
    );
    // the entry exists after the approval, with who/when, the key and the system facts
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts.len(), 1, "{hosts:?}");
    let x = &hosts[0];
    assert_eq!(
        (x.name.as_str(), x.hostname.as_str(), x.port),
        ("web1", "web1.example.org", 22)
    );
    assert_eq!(x.user.as_deref(), Some("root"));
    assert!(x.local_agent && x.key_item.is_none());
    assert!(x.host_keys[0].fingerprint.starts_with("SHA256:"));
    assert_eq!(x.first_seen.as_ref().unwrap().agent, "ssh-5");
    let f = x.facts.as_ref().expect("facts collected by sesa");
    assert!(f.uname.is_some() && f.hostname.is_some(), "{f:?}");
    assert!(x.facts_error.is_none());
    // ssh used the managed file (not the user's), with the scanned key, and it is gone now
    let r = runs();
    assert_eq!(r.len(), 2, "the command and the facts probe: {r:?}");
    for run in &r {
        let kh = run
            .iter()
            .find_map(|w| w.strip_prefix("UserKnownHostsFile="))
            .expect("UserKnownHostsFile");
        assert!(!std::path::Path::new(kh).exists());
        assert!(run.iter().any(|w| w == "GlobalKnownHostsFile=/dev/null"));
        assert!(run.iter().any(|w| w == "StrictHostKeyChecking=yes"));
    }
    // the probe is the fixed read-only command
    assert_eq!(
        r[1].iter().rev().nth(1).map(String::as_str),
        Some(sesa_ipc_facts_command())
    );
    let kh_copy = std::fs::read_dir(stub())
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().ends_with(".kh"))
        .expect("known_hosts copy");
    let text = std::fs::read_to_string(kh_copy.path()).unwrap();
    assert!(
        text.contains("web1.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"),
        "{text}"
    );
    // second use: known host, no first-contact line, facts are not collected again
    let p = run_once(&h, &approver, &mut events, &agent, "echo again").await;
    assert!(!context_of(&p).contains("new host"));
    assert_eq!(runs().len(), 3);
    assert_eq!(scan_count(), 2);
    // audit: the host was added (no secrets), facts recorded
    let ev = h.daemon.audit_tail(1000);
    assert!(
        ev.iter()
            .any(|e| e.kind == sesa_core::model::AuditKind::SshHostAdded
                && e.detail.as_deref().is_some_and(|d| d.contains("host=web1")))
    );
    assert!(
        ev.iter()
            .any(|e| e.kind == sesa_core::model::AuditKind::SshFactsCollected)
    );
}

fn sesa_ipc_facts_command() -> &'static str {
    sesa_client::proto::hosts::FACTS_COMMAND
}

#[tokio::test]
async fn a_grant_never_skips_the_first_contact() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-6").await;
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
    // covered by the grant now
    assert!(matches!(
        ssh_exec(
            &agent,
            spec_plain(),
            target("web1", None),
            "echo two".into()
        )
        .await
        .unwrap(),
        ExecResult::Ran(_)
    ));
    // the host is forgotten: the same covered command is a first contact again and prompts
    approver.host_forget("web1".into()).await.unwrap();
    assert!(approver.hosts_list(None).await.unwrap().is_empty());
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec(&agent, s, target("web1", None), "echo three".into())
        .await
        .unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
    let p = loop {
        if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
            && !matches!(pending.kind, PendingKind::Pairing { .. })
        {
            break *pending;
        }
    };
    assert!(context_of(&p).contains("new host web1"), "{p:?}");
    let ev = h.daemon.audit_tail(1000);
    assert!(
        ev.iter()
            .any(|e| e.kind == sesa_core::model::AuditKind::SshHostForgotten)
    );
}

#[tokio::test]
async fn a_changed_host_key_fails_hard_until_an_approver_rekeys() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-7").await;
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    let old = approver.hosts_list(None).await.unwrap()[0]
        .host_keys
        .clone();
    let before = runs().len();
    // the server presents another key
    std::fs::write(
        stub().join("scan-keys"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJnQZ4uVfjVZMV8Mm3NWgyvbqbJ6U3uuuZ0d3xzjkpg\n",
    )
    .unwrap();
    let e = ssh_exec(&agent, spec_plain(), target("web1", None), "echo hi".into())
        .await
        .unwrap_err();
    let m = e.to_string();
    assert!(
        m.contains("HOST KEY CHANGED") && m.contains(&old[0].fingerprint) && m.contains("SHA256:"),
        "{m}"
    );
    assert_eq!(runs().len(), before, "ssh was not run");
    let ev = h.daemon.audit_tail(1000);
    let changed = ev
        .iter()
        .find(|e| e.kind == sesa_core::model::AuditKind::SshHostkeyChanged)
        .expect("audit");
    assert!(changed.detail.as_deref().unwrap().contains("old="));
    // the desktop is told
    let notice = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Event::SecurityNotice { message, .. } = events.recv().await.unwrap() {
                break message;
            }
        }
    })
    .await
    .expect("notice");
    assert!(notice.contains("web1"), "{notice}");
    // rekey: a preview changes nothing; a confirmation of other keys is refused
    let pv = approver.host_rekey_preview("web1".into()).await.unwrap();
    assert_eq!(pv.old, old);
    assert_ne!(pv.new, old);
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].host_keys, old);
    assert!(
        approver
            .host_rekey("web1".into(), vec!["SHA256:wrong".into()])
            .await
            .is_err()
    );
    let confirmed: Vec<String> = pv.new.iter().map(|k| k.fingerprint.clone()).collect();
    approver.host_rekey("web1".into(), confirmed).await.unwrap();
    assert_eq!(
        approver.hosts_list(None).await.unwrap()[0].host_keys,
        pv.new
    );
    // works again, without a first-contact line
    let p = run_once(&h, &approver, &mut events, &agent, "echo back").await;
    assert!(!context_of(&p).contains("new host"));
    assert!(
        h.daemon
            .audit_tail(1000)
            .iter()
            .any(|e| e.kind == sesa_core::model::AuditKind::SshHostRekeyed)
    );
}

#[tokio::test]
async fn scan_failures_block_new_hosts_but_not_known_ones() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-8").await;
    std::fs::write(stub().join("scan-fail"), "").unwrap();
    let e = ssh_exec(&agent, spec_plain(), target("web1", None), "echo hi".into())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("cannot learn the host key"), "{e}");
    assert!(approver.hosts_list(None).await.unwrap().is_empty());
    // known host: ssh itself still checks the stored keys
    std::fs::remove_file(stub().join("scan-fail")).unwrap();
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    std::fs::write(stub().join("scan-fail"), "").unwrap();
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
}

#[tokio::test]
async fn list_hosts_hides_references_and_people_from_agents() {
    stub();
    let _serial = serial().await;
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
    let agent = h.agent(&approver, "ssh-9").await;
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
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    let seen = agent.list_hosts(Some("WEB".into())).await.unwrap();
    assert_eq!(seen.len(), 1);
    let x = &seen[0];
    assert_eq!(x.key_item.as_deref(), Some("deploy key"));
    assert!(!x.local_agent);
    assert!(x.key_ref.is_none() && x.first_seen.is_none() && x.last_seen.is_none());
    assert!(x.account.is_none() && x.item_id.is_none());
    assert!(
        agent
            .list_hosts(Some("nomatch".into()))
            .await
            .unwrap()
            .is_empty()
    );
    // the approver's view is complete
    let full = &approver.hosts_list(None).await.unwrap()[0];
    assert!(full.key_ref.is_some() && full.last_seen.is_some() && full.item_id.is_some());
    // an agent cannot use the approver requests
    assert!(agent.hosts_list(None).await.is_err());
    assert!(agent.host_forget("web1".into()).await.is_err());
}

#[tokio::test]
async fn probe_runs_the_facts_command_with_the_remembered_identity() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-10").await;
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    let before = runs().len();
    sesa_client::ssh_exec::probe_host(&approver, "web1")
        .await
        .unwrap();
    let r = runs();
    assert_eq!(r.len(), before + 1);
    let last = r.last().unwrap();
    assert!(last.iter().any(|w| w.starts_with("UserKnownHostsFile=")));
    assert_eq!(
        last.iter().rev().nth(1).map(String::as_str),
        Some(sesa_ipc_facts_command())
    );
    assert!(approver.hosts_list(None).await.unwrap()[0].facts.is_some());
    // an agent may not open a probe, and an unknown host is a clear error
    assert!(agent.host_probe_open("web1".into()).await.is_err());
    assert!(
        sesa_client::ssh_exec::probe_host(&approver, "nope")
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------- key choice and password logins (X3)

const PW1: &str = "dummy-ssh-pw-one";
const PW2: &str = "dummy-ssh-pw-two";

fn python_ok() -> bool {
    std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn askpass_opts() -> SshOptions {
    SshOptions {
        askpass_program: Some(stub().join("askpass-helper")),
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Askpass)),
    }
}

fn add_login(f: &MockFactory, name: &str, user: &str, pw: &str, uri: &str) {
    f.backend(&AccountId::new("alice"))
        .expect("backend")
        .add_item(MockItem::login(name, user, pw).with_uri(uri, None));
}

fn add_key(f: &MockFactory, name: &str, hosts: Option<&str>) -> String {
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    let mut it = MockItem::ssh_key(
        name,
        &key.to_openssh(LineEnding::LF).unwrap(),
        &key.public_key().to_openssh().unwrap(),
    );
    if let Some(h) = hosts {
        it = it.with_custom("ssh_hosts", h, false);
    }
    f.backend(&AccountId::new("alice"))
        .expect("backend")
        .add_item(it);
    key.public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string()
}

fn run_file(suffix: &str) -> Option<String> {
    let mut v: Vec<_> = std::fs::read_dir(stub())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(suffix))
        .map(|e| (e.metadata().unwrap().modified().unwrap(), e.path()))
        .collect();
    v.sort();
    v.last().and_then(|(_, p)| std::fs::read_to_string(p).ok())
}

async fn spawn_exec(
    agent: &Client,
    opts: SshOptions,
    spec: ExecSpec,
    cmd: &str,
) -> tokio::task::JoinHandle<Result<ExecResult, sesa_client::exec::ExecError>> {
    let a = agent.clone();
    let c = cmd.to_owned();
    tokio::spawn(async move { ssh_exec_with(&a, spec, target("web1", None), c, opts).await })
}

#[tokio::test]
async fn password_login_goes_through_the_askpass_helper_and_is_remembered() {
    stub();
    if !python_ok() {
        eprintln!("python3 missing: skipped");
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-1").await;
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo hi").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    // the daemon names the login source in the approved string and in the context line
    let c = context.as_deref().unwrap();
    assert!(c.contains("password: web1 root from the vault"), "{c}");
    assert!(!c.contains("key:"), "{c}");
    assert!(
        command.starts_with("ssh --password ") && command.ends_with(" root@web1 echo hi"),
        "{command}"
    );
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.exit_code, 0);
    // ssh got the password from the helper (once), never in argv or in the environment
    assert_eq!(run_file(".askpass").as_deref(), Some(PW1));
    let r = &runs()[0];
    assert!(!r.join("\n").contains(PW1));
    for want in [
        "BatchMode=no",
        "NumberOfPasswordPrompts=1",
        "PreferredAuthentications=keyboard-interactive,password",
        "PubkeyAuthentication=no",
        "-l",
        "root",
    ] {
        assert!(r.iter().any(|w| w == want), "{want} in {r:?}");
    }
    assert!(!r.iter().any(|w| w == "BatchMode=yes"));
    assert_eq!(run_file(".askpass-require").as_deref(), Some("force\n"));
    let names = run_file(".envnames").unwrap();
    assert!(names.lines().any(|l| l == "SESA_ASKPASS_SOCKET"));
    assert!(!names.lines().any(|l| l == "SSHPASS"));
    // the successful password login is remembered for the host
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].password_item.as_deref(), Some("web1 root"));
    assert!(hosts[0].password_ref.is_some() && hosts[0].key_item.is_none());
    // the audit names the item, never the value
    let ev = h.daemon.audit_tail(1000);
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains(PW1));
    assert!(ev.iter().any(|e| {
        e.detail
            .as_deref()
            .is_some_and(|d| d.contains("event=password outcome=served kind=password"))
    }));
    assert!(ev.iter().any(|e| {
        e.detail
            .as_deref()
            .is_some_and(|d| d.contains("event=done") && d.contains("key=password"))
    }));
    // the daemon reports the same through list_hosts for agents (name only)
    let l = agent.list_hosts(None).await.unwrap();
    assert_eq!(l[0].password_item.as_deref(), Some("web1 root"));
    assert!(l[0].password_ref.is_none());
}

#[tokio::test]
async fn a_vault_key_is_tried_before_the_password_and_both_are_named() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let fp = add_key(&f, "web key", Some("web*, db1"));
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-2").await;
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo hi").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!()
    };
    let c = context.as_deref().unwrap();
    assert!(
        c.contains("key: web key") && c.contains("password: web1 root"),
        "{c}"
    );
    assert!(
        command.starts_with(&format!("ssh -i {fp} --password ")),
        "{command}"
    );
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    let r = &runs()[0];
    // key first (the one-shot agent), the password after it
    assert!(r.iter().any(|w| w.starts_with("IdentityAgent=")));
    assert!(
        r.iter()
            .any(|w| w == "PreferredAuthentications=publickey,keyboard-interactive,password")
    );
    // ssh never asked for a password in the stub's key path? it does (stub asks whenever the
    // option is present); what matters: the key link is remembered, not the password
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].key_item.as_deref(), Some("web key"));
}

#[tokio::test]
async fn ssh_hosts_and_ssh_user_select_the_key() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let mut keys = Vec::new();
    for (name, hosts, user) in [
        ("deploy key", "web*", Some("deploy")),
        ("root key", "web1, *.example.org", Some("root, admin")),
        ("db key", "db*", None),
    ] {
        let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let mut it = MockItem::ssh_key(
            name,
            &key.to_openssh(LineEnding::LF).unwrap(),
            &key.public_key().to_openssh().unwrap(),
        )
        .with_custom("ssh_hosts", hosts, false);
        if let Some(u) = user {
            it = it.with_custom("ssh_user", u, false);
        }
        f.backend(&AccountId::new("alice")).unwrap().add_item(it);
        keys.push(
            key.public_key()
                .fingerprint(ssh_key::HashAlg::Sha256)
                .to_string(),
        );
    }
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-key-1").await;
    // the resolved remote user is `root`: only `root key` fits host AND user
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo hi").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command, &format!("ssh -i {} web1 echo hi", keys[1]));
    assert!(context.as_deref().unwrap().contains("key: root key"));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(
        approver.hosts_list(None).await.unwrap()[0]
            .key_item
            .as_deref(),
        Some("root key")
    );
}

#[tokio::test]
async fn several_matching_keys_become_a_pick_and_the_choice_is_remembered() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let fp1 = add_key(&f, "key one", Some("web*"));
    let _fp2 = add_key(&f, "key two", Some("web1*"));
    let _fp3 = add_key(&f, "other key", Some("db*"));
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-key-2").await;
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo hi").await;
    // 1. the picker: only the two matching keys are candidates; the daemon wrote the context
    let pick = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && matches!(pending.kind, PendingKind::PickItem { .. })
            {
                break pending;
            }
        }
    })
    .await
    .expect("pick request");
    let PendingKind::PickItem {
        candidates,
        context,
        targets,
        ..
    } = &pick.kind
    else {
        unreachable!()
    };
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert!(context.as_deref().unwrap().contains("2 SSH keys"));
    assert_eq!(targets[0].target, "SSH_KEY");
    // an item outside the candidates is refused
    let mut bad = DecideParams::deny(pick.id);
    bad.approve = true;
    bad.item = Some("other key".into());
    bad.mapping = Some("SSH_KEY=ssh.private_key".into());
    assert!(approver.decide(bad).await.is_err());
    // pick the first candidate that is "key one"
    let mut chosen = None;
    for c in candidates {
        let mut d = DecideParams::deny(pick.id);
        d.approve = true;
        d.item = Some(c.clone());
        d.mapping = Some("SSH_KEY=ssh.private_key".into());
        if approver.decide(d).await.is_ok() {
            chosen = Some(c.clone());
            break;
        }
    }
    assert!(chosen.is_some());
    // 2. the command approval follows, with the picked key bound in
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert!(command.starts_with("ssh -i SHA256:"), "{command}");
    assert!(context.as_deref().unwrap().contains("key: "));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // 3. remembered in the inventory: the next call needs no pick
    let hosts = approver.hosts_list(None).await.unwrap();
    let remembered = hosts[0].key_item.clone().expect("key remembered");
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo again").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(
        matches!(p.kind, PendingKind::CaptureCommand { .. }),
        "{:?}",
        p.kind
    );
    assert!(context_of(&p).contains(&remembered));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    let _ = fp1;
}

#[tokio::test]
async fn several_matching_logins_become_a_pick_and_the_picked_password_is_used() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    add_login(&f, "web1 admin", "admin", PW2, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-3").await;
    // without `wait` the call returns pending with the request of the picker
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec_with(
        &agent,
        s,
        target("web1", None),
        "echo hi".into(),
        askpass_opts(),
    )
    .await
    .unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
    let pick = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && matches!(pending.kind, PendingKind::PickItem { .. })
            {
                break pending;
            }
        }
    })
    .await
    .unwrap();
    let PendingKind::PickItem {
        candidates,
        targets,
        ..
    } = &pick.kind
    else {
        unreachable!()
    };
    assert_eq!(candidates.len(), 2);
    assert_eq!(targets[0].target, "SSH_PASSWORD");
    // choose "web1 admin" (the candidate whose item has that name)
    let items = approver.list_items(None).await.unwrap();
    let admin = items.iter().find(|i| i.item.name == "web1 admin").unwrap();
    let cand = candidates
        .iter()
        .find(|c| c.ends_with(&admin.item.id.to_string()))
        .unwrap()
        .clone();
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(cand);
    d.mapping = Some("SSH_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    // the repeated call uses the pick: command approval names admin as the user
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo hi").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert!(command.ends_with(" admin@web1 echo hi"), "{command}");
    assert!(context.as_deref().unwrap().contains("password: web1 admin"));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(run_file(".askpass").as_deref(), Some(PW2));
    assert_eq!(
        approver.hosts_list(None).await.unwrap()[0]
            .password_item
            .as_deref(),
        Some("web1 admin")
    );
    // the agent-given user narrows the candidates: `root@web1` only matches the root login
    let mut t2 = target("web1", None);
    t2.user = Some("root".into());
    let a = agent.clone();
    let task = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), t2, "echo hi".into(), askpass_opts()).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(
        context_of(&p).contains("password: web1 root"),
        "{}",
        context_of(&p)
    );
    assert!(matches!(task.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(run_file(".askpass").as_deref(), Some(PW1));
}

#[tokio::test]
async fn one_time_codes_come_from_the_totp_and_other_prompts_are_refused() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    f.backend(&AccountId::new("alice")).unwrap().add_item(
        MockItem::login("web1 root", "root", PW1)
            .with_uri("ssh://web1.example.org", None)
            .with_value(sesa_core::selector::FieldSelector::Totp, "654321"),
    );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-4").await;
    std::fs::write(stub().join("ask-otp"), "").unwrap();
    std::fs::write(stub().join("ask-passphrase"), "").unwrap();
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo hi").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(run_file(".askpass").as_deref(), Some(PW1));
    // the code prompt was answered (some numeric code), the passphrase prompt was not
    assert_eq!(run_file(".otp").as_deref(), Some("654321"));
    let otp = "654321";
    let r = &runs()[0];
    assert!(!r.iter().any(|l| l == "PASSPHRASE_SERVED"), "{r:?}");
    let ev = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(ev.contains("kind=otp") && ev.contains("not_a_password_or_code_prompt"));
    assert!(!ev.contains(otp));
}

#[tokio::test]
async fn a_code_prompt_without_totp_fails_with_a_clear_message() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-5").await;
    std::fs::write(stub().join("ask-otp"), "").unwrap();
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo hi").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.exit_code, 255);
    assert!(o.stderr.contains("no TOTP"), "{}", o.stderr);
}

#[tokio::test]
async fn sshpass_is_the_fallback_for_old_openssh_and_the_password_is_masked() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-6").await;
    let opts = SshOptions {
        askpass_program: None,
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Sshpass)),
    };
    // the stub runs the "remote" command locally, so it can print SSHPASS: that output is masked
    let cmd = "echo \"$SSHPASS\"; echo ok";
    let t = spawn_exec(&agent, opts, spec_plain(), cmd).await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.exit_code, 0);
    assert!(!o.stdout.contains(PW1), "{}", o.stdout);
    assert!(o.stdout.contains("<concealed by sesa>") && o.stdout.contains("ok"));
    // SSHPASS reached the ssh child; sshpass was run with -e and the password is in no argv
    assert_eq!(run_file(".sshpass").as_deref(), Some(PW1));
    let argv = std::fs::read_to_string(stub().join("sshpass-argv")).unwrap();
    assert!(argv.starts_with("-e\nssh\n"), "{argv}");
    assert!(!argv.contains(PW1));
    assert!(!runs()[0].join("\n").contains(PW1));
    // single use: no facts probe for this host after the run
    assert_eq!(runs().len(), 1);
}

#[tokio::test]
async fn a_client_that_cannot_hand_over_passwords_says_so() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let agent = h.agent(&approver, "ssh-pw-7").await;
    let opts = SshOptions {
        askpass_program: None,
        delivery: Some(None),
    };
    let e = ssh_exec_with(
        &agent,
        spec_plain(),
        target("web1", None),
        "echo hi".into(),
        opts,
    )
    .await
    .unwrap_err();
    let m = e.to_string();
    assert!(
        m.contains("no login for") && m.contains("OpenSSH 8.4"),
        "{m}"
    );
}

/// Announces a password execution (no approval yet) and returns it.
async fn open_pw(
    agent: &Client,
    delivery: sesa_client::proto::PasswordDelivery,
) -> sesa_client::SshExecAgent {
    let r = agent
        .ssh_exec_open(sesa_client::SshExecOpenParams {
            key: None,
            command: "ssh web1 echo hi".into(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: Some("web1".into()),
            wait: true,
            local_agent: true,
            delivery: Some(delivery),
        })
        .await
        .unwrap();
    let sesa_client::SshExecOpen::Open(a) = r else {
        panic!("{r:?}")
    };
    a
}

/// Approves `command` for the agent through the capture-command path.
async fn approve_command(
    agent: &Client,
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    command: &str,
) {
    let a = agent.clone();
    let c = command.to_owned();
    let t = tokio::spawn(async move {
        a.capture_command_blocking(c, None, Vec::new(), "check".into())
            .await
    });
    approve_next(approver, events, GrantDuration::Once, None).await;
    assert!(matches!(
        t.await.unwrap().unwrap(),
        sesa_client::CaptureApproval::Approved
    ));
}

async fn askpass_ask(sock: &std::path::Path, prompt: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::UnixStream::connect(sock).await.unwrap();
    s.write_all(prompt.as_bytes()).await.unwrap();
    s.shutdown().await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn the_askpass_socket_answers_only_after_the_approval_a_few_times_and_only_for_password_prompts()
 {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-8").await;
    let a = open_pw(&agent, sesa_client::proto::PasswordDelivery::Askpass).await;
    let sock = a.askpass_socket.clone().expect("askpass socket");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // not approved yet
    let r = askpass_ask(&sock, "root@web1.example.org's password: ").await;
    assert!(r.starts_with("ERR\n") && !r.contains(PW1), "{r}");
    // an approval of another command does not arm it
    approve_command(&agent, &approver, &mut events, "ssh web1 reboot").await;
    assert!(askpass_ask(&sock, "Password: ").await.starts_with("ERR\n"));
    // the approval of exactly the announced command does
    approve_command(
        &agent,
        &approver,
        &mut events,
        a.command.as_deref().unwrap(),
    )
    .await;
    assert_eq!(
        askpass_ask(&sock, "root@web1.example.org's password: ").await,
        format!("OK\n{PW1}")
    );
    // the password prompt of a jump host, or of another user, is never answered (S6)
    for p in [
        "root@jump.example.org's password: ",
        "bob@web1.example.org's password: ",
    ] {
        let r = askpass_ask(&sock, p).await;
        assert!(r.starts_with("ERR\n") && !r.contains(PW1), "{p:?}: {r}");
    }
    // prompts that are neither a password nor a code are never answered
    for p in [
        "Enter passphrase for key '/x': ",
        "Are you sure (yes/no)? ",
        "",
    ] {
        let r = askpass_ask(&sock, p).await;
        assert!(r.starts_with("ERR\n") && !r.contains(PW1), "{p:?}: {r}");
    }
    // no TOTP in the item: a code prompt fails with the reason
    let r = askpass_ask(&sock, "Verification code: ").await;
    assert!(r.starts_with("ERR\n") && r.contains("no TOTP"), "{r}");
    // a few password prompts per execution, then no more
    assert!(askpass_ask(&sock, "Password: ").await.starts_with("OK\n"));
    assert!(askpass_ask(&sock, "Password: ").await.starts_with("OK\n"));
    let r = askpass_ask(&sock, "Password: ").await;
    assert!(r.starts_with("ERR\n") && !r.contains(PW1), "{r}");
    // closing removes the socket
    agent.ssh_exec_close(a.id.clone()).await.unwrap();
    eventually(|| !sock.exists()).await;
    let all = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(!all.contains(PW1));
}

async fn eventually(mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn a_process_outside_the_client_gets_no_password() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-9").await;
    let a = open_pw(&agent, sesa_client::proto::PasswordDelivery::Askpass).await;
    approve_command(
        &agent,
        &approver,
        &mut events,
        a.command.as_deref().unwrap(),
    )
    .await;
    // an orphan (its parent exits at once): it is not below the announcing client
    let out = stub().join("orphan.out");
    let err = stub().join("orphan.err");
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&err);
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "( \"{}\" 'Password: ' >\"{}\" 2>\"{}\" & )",
            stub().join("askpass-helper").display(),
            out.display(),
            err.display()
        ))
        .env("SESA_ASKPASS_SOCKET", a.askpass_socket.as_ref().unwrap())
        .status()
        .unwrap();
    assert!(status.success());
    eventually(|| std::fs::metadata(&err).is_ok_and(|m| m.len() > 0)).await;
    let (o, e) = (
        std::fs::read_to_string(&out).unwrap_or_default(),
        std::fs::read_to_string(&err).unwrap(),
    );
    assert!(!o.contains(PW1) && !e.contains(PW1), "{o} {e}");
    assert!(e.contains("not a process of the client"), "{e}");
    // the real client still gets it
    assert_eq!(
        askpass_ask(a.askpass_socket.as_ref().unwrap(), "Password: ").await,
        format!("OK\n{PW1}")
    );
}

#[tokio::test]
async fn the_sshpass_password_is_released_once_after_the_approval_to_the_owner_only() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-10").await;
    let other = h.agent(&approver, "ssh-pw-11").await;
    let a = open_pw(&agent, sesa_client::proto::PasswordDelivery::Sshpass).await;
    assert!(a.askpass_socket.is_none());
    assert!(
        agent.ssh_exec_password(a.id.clone()).await.is_err(),
        "not approved"
    );
    approve_command(
        &agent,
        &approver,
        &mut events,
        a.command.as_deref().unwrap(),
    )
    .await;
    assert!(
        other.ssh_exec_password(a.id.clone()).await.is_err(),
        "another agent"
    );
    assert_eq!(
        agent
            .ssh_exec_password(a.id.clone())
            .await
            .unwrap()
            .expose(),
        PW1
    );
    assert!(
        agent.ssh_exec_password(a.id.clone()).await.is_err(),
        "only once"
    );
    // an askpass execution does not hand the password over this way
    let b = open_pw(&agent, sesa_client::proto::PasswordDelivery::Askpass).await;
    approve_command(
        &agent,
        &approver,
        &mut events,
        b.command.as_deref().unwrap(),
    )
    .await;
    assert!(agent.ssh_exec_password(b.id.clone()).await.is_err());
}

#[tokio::test]
async fn markers_cannot_be_claimed_and_grants_do_not_cross_logins() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    let _fp = add_key(&f, "other key", Some("nothing-matches"));
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-pw-12").await;
    // an agent cannot announce a login marker itself
    for cmd in [
        "ssh --password 6f2b0d9c-0000-4000-8000-000000000000 web1 uptime",
        "ssh -i SHA256:abc web1 uptime",
        "ssh -p 22 -i SHA256:abc web1 uptime",
    ] {
        let r = agent
            .ssh_exec_open(sesa_client::SshExecOpenParams {
                key: None,
                command: cmd.into(),
                hostname: Some("web1.example.org".into()),
                port: Some(22),
                user: Some("root".into()),
                name: Some("web1".into()),
                wait: true,
                local_agent: true,
                delivery: Some(sesa_client::proto::PasswordDelivery::Askpass),
            })
            .await;
        assert!(r.is_err(), "{cmd}: {r:?}");
    }
    // a grant for the password login covers that login only
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo one").await;
    approve_next(&approver, &mut events, GrantDuration::For(3600), None).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // same command, same login: covered, no prompt
    let ExecResult::Ran(o) = ssh_exec_with(
        &agent,
        spec_plain(),
        target("web1", None),
        "echo one".into(),
        askpass_opts(),
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert_eq!(o.stdout.trim(), "one");
    // the same command with an explicit KEY login is another string: approval needed again
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec_with(
        &agent,
        s,
        target("web1", Some("other key")),
        "echo one".into(),
        askpass_opts(),
    )
    .await
    .unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
}

#[tokio::test]
async fn the_remembered_key_wins_over_ssh_hosts() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let _by_hosts = add_key(&f, "by hosts", Some("web1"));
    let remembered = add_key(&f, "remembered", None);
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-key-3").await;
    // the agent names a key explicitly: it works and is remembered
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec(
            &a,
            spec_plain(),
            target("web1", Some("remembered")),
            "echo one".into(),
        )
        .await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(
        approver.hosts_list(None).await.unwrap()[0]
            .key_item
            .as_deref(),
        Some("remembered")
    );
    // without `key`: the remembered key, although `ssh_hosts` names another one
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo two").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, .. } = &p.kind else {
        panic!()
    };
    assert_eq!(command, &format!("ssh -i {remembered} web1 echo two"));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
}

#[tokio::test]
async fn without_any_vault_login_the_local_agent_is_used() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "ssh-none").await;
    // default: the user's own ssh-agent
    let mut s = spec_plain();
    s.wait = false;
    assert!(matches!(
        ssh_exec(&agent, s, target("web1", None), "echo hi".into())
            .await
            .unwrap(),
        ExecResult::Pending { .. }
    ));
}

// ---------------------------------------------------------------- transfers and files (X4)

use sesa_client::ssh_copy::{CopyRequest, Direction, LocalScope, ssh_copy};

/// A project directory with a file `a.txt` (5 bytes) and the scope of an agent working in it.
fn project() -> (tempfile::TempDir, LocalScope) {
    let d = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(d.path()).unwrap();
    std::fs::write(root.join("a.txt"), "hello").unwrap();
    std::fs::create_dir_all(root.join("backups")).unwrap();
    let s = LocalScope {
        workdir: root.clone(),
        root,
    };
    (d, s)
}

fn copy_req(
    host: &str,
    direction: Direction,
    local: &str,
    remote: &str,
    key: Option<&str>,
) -> CopyRequest {
    CopyRequest {
        target: target(host, key),
        direction,
        local_path: local.into(),
        remote_path: remote.into(),
        recursive: false,
    }
}

fn remote_file(p: &str) -> PathBuf {
    stub().join("remote").join(p.trim_start_matches('/'))
}

#[tokio::test]
async fn an_upload_is_approved_as_scp_up_and_runs_scp_with_the_sftp_protocol() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "scp-1").await;
    let (_d, scope) = project();
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_copy(
            &a,
            spec_plain(),
            &scope,
            copy_req("web1", Direction::Upload, "a.txt", "/tmp/a.txt", None),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command, "scp-up web1:/tmp/a.txt ./a.txt");
    assert!(
        context
            .as_deref()
            .unwrap()
            .contains("local ssh-agent (not from the vault)")
    );
    let out = t.await.unwrap().unwrap();
    let ExecResult::Ran(o) = out.result else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    assert_eq!(out.bytes, Some(5));
    assert_eq!(
        std::fs::read_to_string(remote_file("/tmp/a.txt")).unwrap(),
        "hello"
    );
    // argv: the sftp protocol, the fixed options, `--`, then the absolute local path and the spec
    let r = &runs()[0];
    assert_eq!(&r[..2], ["-s", "-q"]);
    for o in [
        "BatchMode=yes",
        "ControlMaster=no",
        "ControlPath=none",
        "ClearAllForwardings=yes",
        "StrictHostKeyChecking=yes",
    ] {
        assert!(r.iter().any(|w| w == o), "{o} in {r:?}");
    }
    let i = r.iter().position(|w| w == "--").unwrap();
    assert!(r[i + 1].ends_with("/a.txt") && r[i + 1].starts_with('/'));
    // the user is the one ssh resolved (as `-l` for ssh)
    assert_eq!(r[i + 2], "root@web1:/tmp/a.txt");
    // audit: its own kind, paths and bytes, never content
    let ev = h.daemon.audit_tail(1000);
    let done = ev
        .iter()
        .find(|e| e.kind == sesa_core::model::AuditKind::SshCopy)
        .expect("audit");
    let d = done.detail.as_deref().unwrap();
    assert!(
        d.contains("command=scp-up web1:/tmp/a.txt ./a.txt")
            && d.contains("bytes=5")
            && d.contains("exit=0")
            && d.contains("hostname=web1.example.org"),
        "{d}"
    );
    assert!(!serde_json::to_string(&ev).unwrap().contains("hello"));
}

#[tokio::test]
async fn a_download_with_a_vault_key_binds_the_key_into_the_approved_string() {
    stub();
    let _serial = serial().await;
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(factory.clone()).await;
    let b = factory.backend(&AccountId::new("alice")).expect("backend");
    b.add_item(MockItem::ssh_key(
        "deploy key",
        &key.to_openssh(LineEnding::LF).unwrap(),
        &key.public_key().to_openssh().unwrap(),
    ));
    std::fs::create_dir_all(remote_file("/var/backups")).unwrap();
    std::fs::write(remote_file("/var/backups/db.sql"), "dump-data").unwrap();
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "scp-2").await;
    let (d, scope) = project();
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_copy(
            &a,
            spec_plain(),
            &scope,
            copy_req(
                "web1",
                Direction::Download,
                "backups/db.sql",
                "/var/backups/db.sql",
                Some("deploy key"),
            ),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand {
        command, context, ..
    } = &p.kind
    else {
        panic!()
    };
    let fp = key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    assert_eq!(
        command,
        &format!("scp-down -i {fp} web1:/var/backups/db.sql ./backups/db.sql")
    );
    assert!(context.as_deref().unwrap().contains("deploy key"));
    let out = t.await.unwrap().unwrap();
    let ExecResult::Ran(o) = out.result else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    assert_eq!(out.bytes, Some(9));
    assert_eq!(
        std::fs::read_to_string(d.path().join("backups/db.sql")).unwrap(),
        "dump-data"
    );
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
    assert!(!std::path::Path::new(sock).exists());
}

#[tokio::test]
async fn a_scp_down_pattern_covers_matching_paths_only() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "scp-3").await;
    let (_d, scope) = project();
    std::fs::create_dir_all(remote_file("/var/backups")).unwrap();
    for f in ["one", "two"] {
        std::fs::write(remote_file(&format!("/var/backups/{f}")), f).unwrap();
    }
    std::fs::write(remote_file("/etc-passwd"), "x").unwrap();
    let (a, sc) = (agent.clone(), scope.clone());
    let t = tokio::spawn(async move {
        ssh_copy(
            &a,
            spec_plain(),
            &sc,
            copy_req(
                "web1",
                Direction::Download,
                "backups/one",
                "/var/backups/one",
                None,
            ),
        )
        .await
    });
    approve_next(
        &approver,
        &mut events,
        GrantDuration::For(3600),
        Some("scp-down web1:/var/backups/* ./backups/*"),
    )
    .await;
    assert!(matches!(
        t.await.unwrap().unwrap().result,
        ExecResult::Ran(_)
    ));
    // covered: no prompt
    let out = ssh_copy(
        &agent,
        spec_plain(),
        &scope,
        copy_req(
            "web1",
            Direction::Download,
            "backups/two",
            "/var/backups/two",
            None,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(out.result, ExecResult::Ran(_)));
    // another remote path, another host, the other direction, an ssh command: approval needed
    let mut cases = vec![
        ("web1", Direction::Download, "backups/x", "/etc-passwd"),
        ("web2", Direction::Download, "backups/x", "/var/backups/one"),
        ("web1", Direction::Upload, "a.txt", "/var/backups/new"),
    ];
    for (host, dir, local, remote) in cases.drain(..) {
        let mut s = spec_plain();
        s.wait = false;
        let out = ssh_copy(&agent, s, &scope, copy_req(host, dir, local, remote, None))
            .await
            .unwrap();
        assert!(
            matches!(out.result, ExecResult::Pending { .. }),
            "{host} {remote}: {:?}",
            out.result
        );
    }
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec(
        &agent,
        s,
        target("web1", None),
        "cat /var/backups/one".into(),
    )
    .await
    .unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }));
}

#[tokio::test]
async fn bad_paths_fail_before_any_approval_or_ssh_run() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "scp-4").await;
    let (d, scope) = project();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("s"), "x").unwrap();
    std::os::unix::fs::symlink(outside.path().join("s"), d.path().join("link")).unwrap();
    for (dir, local, remote) in [
        (Direction::Upload, "../x", "/tmp/x"),
        (Direction::Upload, "/etc/passwd", "/tmp/x"),
        (Direction::Upload, "link", "/tmp/x"),
        (Direction::Download, "link", "/tmp/x"),
        (Direction::Download, "nodir/x", "/tmp/x"),
        (Direction::Upload, "a.txt", "/tmp/*"),
        (Direction::Upload, "a.txt", "/tmp/a b"),
        (Direction::Upload, "a.txt", "-oProxyCommand=x"),
        (Direction::Upload, "a.txt", "/tmp/{a,b}"),
    ] {
        let mut s = spec_plain();
        s.wait = false;
        let r = ssh_copy(
            &agent,
            s,
            &scope,
            copy_req("web1", dir, local, remote, None),
        )
        .await;
        assert!(
            matches!(r, Err(sesa_client::exec::ExecError::Usage(_))),
            "{local} {remote}: {r:?}"
        );
    }
    assert!(runs().is_empty(), "nothing ran");
    // a directory needs `recursive`
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_copy(
        &agent,
        s,
        &scope,
        copy_req("web1", Direction::Upload, "backups", "/tmp/b", None),
    )
    .await;
    assert!(matches!(r, Err(sesa_client::exec::ExecError::Usage(m)) if m.contains("recursive")));
}

#[tokio::test]
async fn a_failed_transfer_reports_the_exit_code_and_no_bytes() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "scp-5").await;
    let (_d, scope) = project();
    std::fs::write(stub().join("scp-fail"), "").unwrap();
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_copy(
            &a,
            spec_plain(),
            &scope,
            copy_req("web1", Direction::Upload, "a.txt", "/tmp/a.txt", None),
        )
        .await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let out = t.await.unwrap().unwrap();
    let ExecResult::Ran(o) = out.result else {
        panic!()
    };
    assert_eq!(o.exit_code, 1);
    assert!(o.stderr.contains("stub failure"));
    assert_eq!(out.bytes, None);
}

#[tokio::test]
async fn files_of_ssh_exec_travel_in_the_same_connection_and_are_removed() {
    stub();
    let _serial = serial().await;
    clear_runs();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-files").await;
    let tmp = tempfile::tempdir().unwrap();
    let tpl = tmp.path().join("app.conf");
    std::fs::write(&tpl, "db_password={{ DB_PASS }}\nmode=prod\n").unwrap();
    let mut spec = spec_secret();
    spec.render = vec![sesa_render::RenderSpec {
        template: tpl,
        target: None,
    }];
    let rec = stub().join("recorded");
    let cmd = format!(
        "echo \"$SESA_FILES\" > {rec}; cp {{{{file:app.conf}}}} {rec}.copy; stat -c %a {{{{file:app.conf}}}} \"$SESA_FILES\"; grep -c mode=prod {{{{file:app.conf}}}}",
        rec = rec.display()
    );
    let a = agent.clone();
    let c2 = cmd.clone();
    let t = tokio::spawn(async move { ssh_exec(&a, spec, target("web1", None), c2).await });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    // the approval is for the ssh string with the placeholder, exactly one prompt
    let PendingKind::Access { command, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command.as_deref(), Some(format!("ssh web1 {cmd}").as_str()));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(&lines[..2], ["600", "700"], "{}", o.stdout);
    assert_eq!(lines[2], "1");
    // the file content reached the remote side, with the real value
    let copy = std::fs::read_to_string(format!("{}.copy", rec.display())).unwrap();
    assert_eq!(
        copy,
        format!("db_password={}\nmode=prod\n", secrets::PASSWORD)
    );
    // the private remote directory is gone
    let dir = std::fs::read_to_string(&rec).unwrap();
    assert!(!std::path::Path::new(dir.trim()).exists(), "{dir}");
    // no secret in argv, local environment or the output; no second upload connection (the
    // only other ssh run is the facts probe of the first contact)
    let rs = runs();
    assert!(
        rs.iter().all(|r| !r.iter().any(|w| w == "-s")),
        "no scp run"
    );
    for r in &rs {
        assert!(
            !r.join("\n").contains(secrets::PASSWORD),
            "value leaked into argv"
        );
        assert!(r.iter().any(|l| l == "ENV_HAS_DB_PASS=0"));
    }
    assert!(!o.stdout.contains(secrets::PASSWORD) && !o.stderr.contains(secrets::PASSWORD));
    // targets and files without secrets are refused up front
    let mut bad = spec_secret();
    bad.render = vec![sesa_render::RenderSpec {
        template: tmp.path().join("app.conf"),
        target: Some(tmp.path().join("t")),
    }];
    let r = ssh_exec(&agent, bad, target("web1", None), "true".into()).await;
    assert!(matches!(r, Err(sesa_client::exec::ExecError::Usage(m)) if m.contains("target")));
    let _ = std::fs::remove_file(&rec);
    let _ = std::fs::remove_file(format!("{}.copy", rec.display()));
}
