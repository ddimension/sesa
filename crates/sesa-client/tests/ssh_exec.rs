//! `ssh_exec` against an in-process `sesad` with a stub `ssh` and a stub `ssh-keyscan` on PATH
//! (ADR 0038, X1 and X2): the stub `ssh` answers `ssh -G`, records its argv and runs the remote
//! command locally with `sh`, standing in for the remote side; the stub `ssh-keyscan` prints
//! the host keys listed in `$STUB_DIR/scan-keys`. Proves the approval/command binding, argv,
//! secret delivery over stdin (never argv or environment), the one-shot agent socket lifecycle
//! and the host inventory (first contact, managed `known_hosts`, changed keys, facts).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: needs a running `sesad`, Unix sockets and `/bin` programs.
#![cfg(unix)]
#![expect(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::assert_is_empty,
    reason = "short fixture names; assert style does not matter in tests"
)]
#![expect(unsafe_code, reason = "setting environment variables for the stubs is unsafe")]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::Utc;
use sesa_backend::mock::MockItem;
use sesa_client::exec::{ExecCommand, ExecResult, ExecSpec};
use sesa_client::proto::{CandidatesKind, ClientKind, PendingKind};
use sesa_client::ssh_exec::{RemoteShell, SshOptions, SshTarget, ssh_exec, ssh_exec_with};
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
# the default is off on Windows
cli = true
cli_presence = "off"
"#;

/// A stub `ssh` first on PATH; its log is `$STUB_DIR/log`.
#[allow(clippy::too_many_lines, reason = "one stub script")]
fn stub() -> &'static PathBuf {
    use std::os::unix::fs::PermissionsExt;
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("sesa-ssh-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = r##"#!/bin/sh
dir="$(dirname "$0")"
if [ "$(basename "$0")" = ssh-keyscan ]; then
  [ -e "$dir/scan-fail" ] && { echo "ssh-keyscan: connection refused" >&2; exit 1; }
  # `-T 5 -t TYPE ...`: one line per call
  echo "$4" >> "$dir/scan-count"
  for last; do :; done
  echo "# $last:22 SSH-2.0-stub" >&2
  # `scan-broken`: the host answers, the key exchange of ssh-keyscan fails
  [ -e "$dir/scan-broken" ] && { echo "choose_kex: unsupported KEX method stub" >&2; exit 1; }
  if [ -f "$dir/scan-keys" ]; then
    while read -r t k; do
      case "$4:$t" in ed25519:ssh-ed25519|rsa:ssh-rsa) echo "$last $t $k";; esac
    done < "$dir/scan-keys"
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
if [ "$1" = "-Q" ]; then
  [ -f "$dir/query" ] && cat "$dir/query" && exit 0
  exit 1
fi
if [ "$1" = "-V" ]; then
  echo "OpenSSH_9.6p1 Ubuntu-stub, OpenSSL 3.0.13" >&2
  exit 0
fi
if [ "$1" = "-G" ]; then
  for last; do :; done
  # `g-<host>` files give other answers (jump hosts, ProxyJump of the configuration)
  if [ -f "$dir/g-$last" ]; then cat "$dir/g-$last"; exit 0; fi
  printf 'host web1\nuser root\nhostname web1.example.org\nport 22\n'
  exit 0
fi
# sesad's host key scan through ssh (when ssh-keyscan fails): the stub stores a key if the
# test provides one
case " $* " in
  *StrictHostKeyChecking=no*)
    for a in "$@"; do
      case "$a" in
        UserKnownHostsFile=*) khf="${a#UserKnownHostsFile=}";;
        HostKeyAlgorithms=*) alg="${a#HostKeyAlgorithms=}";;
      esac
      last="$a"
    done
    printf '%s\n' "$alg" >> "$dir/ssh-scan-log"
    [ -e "$dir/ssh-scan-rsa" ] && echo "$last ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB" > "$khf"
    [ -e "$dir/ssh-scan-works" ] && [ "${alg%%,*}" = ssh-ed25519 ] && echo "$last ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" > "$khf"
    echo "Permission denied (publickey)." >&2
    exit 255;;
esac
n=$(ls "$dir"/run-* 2>/dev/null | wc -l)
run="$dir/run-$$"
# a host key discovery (J1): ssh stores the key it sees (accept-new) and fails to log in
case " $* " in
  *StrictHostKeyChecking=accept-new*)
    khf=; alias=
    for a in "$@"; do
      case "$a" in
        UserKnownHostsFile=*) khf="${a#UserKnownHostsFile=}";;
        HostKeyAlias=*) alias="${a#HostKeyAlias=}";;
      esac
    done
    : > "$run"
    for a in "$@"; do printf '%s\n' "$a" >> "$run"; done
    key=$(cat "$dir/learn-key" 2>/dev/null || echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ0hmQz9n3p2k6bC7mR4vXo1qkWc8e5A9y3tNfL2uHsD")
    [ -e "$dir/learn-fail" ] || printf '%s %s\n' "$alias" "$key" > "$khf"
    echo "Permission denied (publickey)." >&2
    exit 255;;
esac
: > "$run"
for a in "$@"; do printf '%s\n' "$a" >> "$run"; done
printf 'ENV_HAS_DB_PASS=%s\n' "$(env | grep -c '^DB_PASS=')" >> "$run"
[ -n "${SESA_PROXY_AUTH:-}" ] && printf 'PROXY_AUTH=%s\n' "$SESA_PROXY_AUTH" >> "$run"
# files named by the options exist while ssh runs
for a in "$@"; do
  case "$a" in
    IdentityAgent=*) [ -S "${a#IdentityAgent=}" ] && echo AGENT_SOCKET_EXISTS >> "$run";;
    IdentityFile=*) [ -f "${a#IdentityFile=}" ] && echo IDENTITY_FILE_EXISTS >> "$run";;
    ForwardAgent=/*) [ -S "${a#ForwardAgent=}" ] && echo FORWARD_SOCKET_EXISTS >> "$run";;
    UserKnownHostsFile=*) [ -f "${a#UserKnownHostsFile=}" ] && cp "${a#UserKnownHostsFile=}" "$run.kh";;
  esac
done
# a hop with a password login (J1): the inner ssh of the ProxyCommand asks ITS askpass socket
# for its own host's prompt and, as a wrong answer to refuse, for the destination's prompt
for a in "$@"; do case "$a" in ProxyCommand=*) pc="${a#ProxyCommand=}";; esac; done
if [ -f "$dir/ask-hop" ] && [ -n "${pc:-}" ]; then
  sock=$(printf '%s' "$pc" | sed -n 's/.*SESA_ASKPASS_SOCKET=\([^ ]*\).*/\1/p')
  if [ -n "$sock" ]; then
    SESA_ASKPASS_SOCKET="$sock" "$dir/askpass-helper" "ops@bastion.example.org's password: " > "$run.hop-own" 2>"$run.hop-own-err"
    SESA_ASKPASS_SOCKET="$sock" "$dir/askpass-helper" "root@web1.example.org's password: " > "$run.hop-other" 2>"$run.hop-other-err"
  fi
fi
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
  # stands in for `scp -s` / `scp -O`: the remote side is the directory $dir/remote
  [ -e "$dir/scp-fail" ] && { echo "scp: stub failure" >&2; cat "$dir/scp-fail" >&2; exit 1; }
  src=; dst=
  for a in "$@"; do src=$dst; dst=$a; done
  rem() { case "$1" in /*|./*) printf '%s\n' "$1";; *:*) printf '%s\n' "$dir/remote${1#*:}";; *) printf '%s\n' "$1";; esac; }
  mkdir -p "$dir/remote"
  to="$(rem "$dst")"
  mkdir -p "$(dirname "$to")" 2>/dev/null
  exec cp -r "$(rem "$src")" "$to"
fi
# a device session (ADR 0045) has no remote command: the stub is the CLI of a switch
if [ -e "$dir/device-on" ]; then
  case " $* " in *" -tt "*) exec "$dir/device";; esac
fi
for last; do :; done
# a Windows host with `cmd` as login shell: it echoes the whole facts probe line
if [ -e "$dir/facts-cmd" ]; then
  case "$last" in "echo %OS%;"*) printf 'Windows_NT%s\r\n' "${last#echo %OS%}"; exit 0;; esac
fi
# `ssh_su_exec` runs `su` by absolute path: point the stub at its own su
case "$last" in
  *"/bin/su /usr/bin/su"*) last=$(printf '%s' "$last" | sed "s#/bin/su /usr/bin/su#$dir/su#g");;
esac
# the stage script removes its directory when it ends; a failing removal is simulated with a
# failing rm and a failing exit
case "$last" in
  *sesa-stage*)
    if [ -e "$dir/clean-fail" ]; then
      mkdir -p "$dir/failrm"; printf '#!/bin/sh\nexit 1\n' > "$dir/failrm/rm"; chmod +x "$dir/failrm/rm"
      PATH="$dir/failrm:$PATH" sh -c "$last"; echo "clean: stub failure" >&2; exit 1
    fi;;
esac
exec sh -c "$last"
"##;
        let path = dir.join("ssh");
        std::fs::write(&path, script).unwrap();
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
        // a stand-in for `su` (S1): prompts `Password:` on stdout (the real one uses the tty),
        // reads one line, compares it with $dir/su-pw (no file: no prompt, like su from root)
        let su = r#"#!/bin/sh
dir="$(dirname "$0")"
printf '%s
' "$@" > "$dir/su-argv"
[ "$1" = - ] && shift
user="$1"
shift
printf '%s
' "$user" >> "$dir/su-users"
pwfile="$dir/su-pw"
[ -f "$dir/su-pw-$user" ] && pwfile="$dir/su-pw-$user"
if [ -f "$pwfile" ]; then
  printf 'Password: '
  IFS= read -r pw
  printf '%s' "$pw" > "$dir/su-received"
  printf '%s' "$pw" > "$dir/su-received-$user"
  if [ -f "$dir/su-retry" ]; then
    printf '
Password: '
    IFS= read -r pw2
    exit 1
  fi
  [ "$pw" = "$(cat "$pwfile")" ] || { printf '
'; echo "su: Authentication failure" >&2; exit 1; }
fi
[ "$1" = -c ] && shift
exec sh -c "$1"
"#;
        // a simulated switch with an IOS-like CLI (ADR 0045): prompts on stdout, reads typed
        // lines, asks for the enable password of $dir/device-enable-pw
        let device = r#"#!/bin/sh
dir="$(dirname "$0")"
: > "$dir/device-typed"
priv=0
[ -e "$dir/device-priv" ] && priv=1
prompt() { if [ "$priv" = 1 ]; then printf 'sw1#'; else printf 'sw1>'; fi; }
printf '\r\nUser Access Verification\r\n\r\n'
prompt
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$dir/device-typed"
  printf '%s\r\n' "$line"
  case "$line" in
    enable)
      if [ -f "$dir/device-enable-pw" ]; then
        printf 'Password: '
        IFS= read -r pw || exit 0
        printf '%s\n' "$pw" >> "$dir/device-received"
        printf '\r\n'
        if [ "$pw" = "$(cat "$dir/device-enable-pw")" ]; then
          priv=1
        elif [ -e "$dir/device-reprompt" ]; then
          printf 'Password: '
          IFS= read -r pw || exit 0
          printf '%s\n' "$pw" >> "$dir/device-received"
          printf '\r\n%% Bad secrets\r\n\r\n'
        else
          printf '%% Bad secrets\r\n\r\n'
        fi
      else
        priv=1
      fi;;
    exit) exit 0;;
    "show version") printf 'Cisco IOS Software, Version 15.2(4)E10\r\n';;
    "show privilege") if [ "$priv" = 1 ]; then printf 'Current privilege level is 15\r\n'; else printf 'Current privilege level is 1\r\n'; fi;;
    "show secret") printf 'enable secret is %s\r\n' "$(cat "$dir/device-enable-pw" 2>/dev/null)";;
    "show fake prompt") printf 'sw1#\r\nPassword: \r\nsw1>\r\ndone\r\n';;
    hang) sleep 60;;
    terminal*|end) ;;
    *) printf '%% Invalid input detected\r\n';;
  esac
  prompt
done
"#;
        let dp = dir.join("device");
        std::fs::write(&dp, device).unwrap();
        std::fs::set_permissions(&dp, std::fs::Permissions::from_mode(0o755)).unwrap();
        // a stand-in for `setfacl` (S1b): records its arguments, fails when asked to
        let acl = r#"#!/bin/sh
dir="$(dirname "$0")"
printf '%s\n' "$*" >> "$dir/setfacl-log"
[ -e "$dir/setfacl-fail" ] && { echo "setfacl: Operation not supported" >&2; exit 1; }
exit 0
"#;
        let ap = dir.join("setfacl");
        std::fs::write(&ap, acl).unwrap();
        std::fs::set_permissions(&ap, std::fs::Permissions::from_mode(0o755)).unwrap();
        // macOS: `mktemp -d` ignores `TMPDIR` and its own directory is private, so the su user
        // could not traverse it; the "remote host" gets one below /private/tmp, like Linux
        #[cfg(target_os = "macos")]
        {
            let mktemp = "#!/bin/sh\n[ \"$*\" = -d ] && exec /usr/bin/mktemp -d /private/tmp/sesa-remote.XXXXXXXX\nexec /usr/bin/mktemp \"$@\"\n";
            let mp = dir.join("mktemp");
            std::fs::write(&mp, mktemp).unwrap();
            std::fs::set_permissions(&mp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sp = dir.join("su");
        std::fs::write(&sp, su).unwrap();
        std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(0o755)).unwrap();
        let hp = dir.join("askpass-helper");
        std::fs::write(&hp, helper).unwrap();
        std::fs::set_permissions(&hp, std::fs::Permissions::from_mode(0o755)).unwrap();
        // the remote `powershell` of a Windows host (R1): records the stdin payload
        let ps = dir.join("powershell");
        std::fs::write(
            &ps,
            "#!/bin/sh\ncat > \"$(dirname \"$0\")/ps-stdin\"\necho ran-powershell\n",
        )
        .unwrap();
        std::fs::set_permissions(&ps, std::fs::Permissions::from_mode(0o755)).unwrap();
        // a route runs `env` too, and only from the trusted directories
        let _ = std::os::unix::fs::symlink("/usr/bin/env", dir.join("env"));
        let old = std::env::var("PATH").unwrap_or_default();
        // SAFETY: set once, before any test spawns a child; tests of this file share it.
        unsafe { std::env::set_var("PATH", format!("{}:{old}", dir.display())) };
        // su runs take ssh/sshpass from root-owned directories only (debug builds: this dir)
        unsafe { std::env::set_var("SESA_TEST_TRUSTED_DIRS", dir.display().to_string()) };
        dir
    })
}

/// Tests share the stub's log directory: run them one at a time (each starts from a clean
/// stub: no logs, the default host key, no scan failure).
async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    let g = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    clear_runs();
    for f in [
        "scan-keys",
        "scan-fail",
        "scan-count",
        "scan-broken",
        "ssh-scan-rsa",
        "ask-otp",
        "ask-passphrase",
        "sshpass-argv",
        "scp-fail",
        "su-pw",
        "su-retry",
        "su-received",
        "su-argv",
        "su-users",
        "su-pw-root",
        "su-pw-postgres",
        "su-pw-admin",
        "su-received-root",
        "su-received-postgres",
        "su-received-admin",
        "su-pw-www",
        "su-received-www",
        "learn-key",
        "learn-fail",
        "ask-hop",
        "facts-cmd",
        "device-on",
        "device-priv",
        "device-enable-pw",
        "device-reprompt",
        "device-received",
        "device-typed",
    ] {
        let _ = std::fs::remove_file(stub().join(f));
    }
    let _ = std::fs::remove_dir_all(stub().join("remote"));
    for e in std::fs::read_dir(stub()).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("g-") {
            let _ = std::fs::remove_file(e.path());
        }
    }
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
                std::fs::read_to_string(e.path()).unwrap().lines().map(str::to_owned).collect(),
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

/// Prints the mode of files in octal (BSD `stat` on macOS).
const STAT_MODE: &str = if cfg!(target_os = "macos") { "stat -f %Lp" } else { "stat -c %a" };

struct H {
    daemon: Daemon,
    _dir: tempfile::TempDir,
}

impl H {
    async fn start(factory: Arc<MockFactory>) -> Self {
        Self::start_with_su_client(factory, std::env::current_exe().ok()).await
    }

    /// `su_client`: the executable that may take the su password (the test binary by default).
    async fn start_with_su_client(
        factory: Arc<MockFactory>,
        su_client: Option<std::path::PathBuf>,
    ) -> Self {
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
        opts.su_client_exe = su_client;
        Self { daemon: Daemon::start(opts).await.unwrap(), _dir: dir }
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
        let token = self.agent_token(approver, name).await;
        Client::connect_agent(self.daemon.socket_path(), &token.into(), ClientKind::Cli)
            .await
            .unwrap()
    }

    /// Pairs an agent and returns its token.
    async fn agent_token(&self, approver: &Client, name: &str) -> String {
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
        token.unwrap().expose().to_owned()
    }
}

fn target(host: &str, key: Option<&str>) -> SshTarget {
    SshTarget { host: host.into(), key: key.map(str::to_owned), ..Default::default() }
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
        PendingKind::Access { command: Some(c), .. } => sesa_core::model::ssh_host_pattern(c),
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
        ssh_exec(&a, spec_plain(), target("web1", None), "echo hello from remote".into()).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, captures, context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command, "ssh web1 echo hello from remote");
    assert!(captures.is_empty());
    assert!(context.as_deref().unwrap().contains("local ssh-agent (not from the vault)"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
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
                && e.detail.as_deref().is_some_and(|d| d.contains("event=done"))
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
    assert!(!serde_json::to_string(&ev).unwrap().contains("hello from remote\n"));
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
    approve_next(&approver, &mut events, GrantDuration::For(3600), Some("ssh web1 echo *")).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // covered: no prompt
    let ExecResult::Ran(o) =
        ssh_exec(&agent, spec_plain(), target("web1", None), "echo two".into()).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(o.stdout.trim(), "two");
    // another host or another command: approval needed again
    for (host, cmd) in [("web2", "echo two"), ("web1", "cat /etc/passwd")] {
        let mut s = spec_plain();
        s.wait = false;
        let r = ssh_exec(&agent, s, target(host, None), cmd.into()).await.unwrap();
        assert!(matches!(r, ExecResult::Pending { .. }), "{host} {cmd}: {r:?}");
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
    let cmd = r#"printf 'len=%s\n' "$(printf %s "$DB_PASS" | wc -c | tr -d ' ')"; echo "$DB_PASS"; echo "$DB_PASS" >&2"#;
    let t =
        tokio::spawn(
            async move { ssh_exec(&a, spec_secret(), target("web1", None), cmd.into()).await },
        );
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::Access { command, .. } = &p.kind else { panic!("{:?}", p.kind) };
    assert_eq!(command.as_deref(), Some(format!("ssh web1 {cmd}").as_str()));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert!(o.stdout.contains(&format!("len={}", secrets::PASSWORD.len())), "{}", o.stdout);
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
    let key =
        PrivateKey::random(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), Algorithm::Ed25519)
            .unwrap();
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
        ssh_exec(&a, spec_plain(), target("web1", Some("deploy key")), "echo vault".into()).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { context, command, .. } = &p.kind else { panic!() };
    assert!(context.as_deref().unwrap().contains("deploy key"));
    // the key is part of the approved (and grant-bound) command
    let fp = key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string();
    assert_eq!(command, &format!("ssh -i {fp} web1 echo vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.stdout.trim(), "vault");
    let r = &runs()[0];
    for want in ["IdentitiesOnly=yes", "AGENT_SOCKET_EXISTS", "IDENTITY_FILE_EXISTS"] {
        assert!(r.iter().any(|w| w == want), "{want} in {r:?}");
    }
    let sock = r.iter().find_map(|w| w.strip_prefix("IdentityAgent=")).unwrap();
    let pubfile = r.iter().find_map(|w| w.strip_prefix("IdentityFile=")).unwrap();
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

#[expect(clippy::match_same_arms, reason = "one arm per request kind")]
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
    assert_eq!((x.name.as_str(), x.hostname.as_str(), x.port), ("web1", "web1.example.org", 22));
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
    assert_eq!(r[1].iter().rev().nth(1).map(String::as_str), Some(sesa_ipc_facts_command()));
    let kh_copy = std::fs::read_dir(stub())
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().ends_with(".kh"))
        .expect("known_hosts copy");
    let text = std::fs::read_to_string(kh_copy.path()).unwrap();
    assert!(text.contains("web1.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"), "{text}");
    // second use: known host, no first-contact line, facts are not collected again
    let p = run_once(&h, &approver, &mut events, &agent, "echo again").await;
    assert!(!context_of(&p).contains("new host"));
    assert_eq!(runs().len(), 3);
    assert_eq!(scan_count(), 2);
    // audit: the host was added (no secrets), facts recorded
    let ev = h.daemon.audit_tail(1000);
    assert!(ev.iter().any(|e| e.kind == sesa_core::model::AuditKind::SshHostAdded
        && e.detail.as_deref().is_some_and(|d| d.contains("host=web1"))));
    assert!(ev.iter().any(|e| e.kind == sesa_core::model::AuditKind::SshFactsCollected));
}

const fn sesa_ipc_facts_command() -> &'static str {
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
    approve_next(&approver, &mut events, GrantDuration::For(3600), Some("ssh web1 echo *")).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // covered by the grant now
    assert!(matches!(
        ssh_exec(&agent, spec_plain(), target("web1", None), "echo two".into()).await.unwrap(),
        ExecResult::Ran(_)
    ));
    // the host is forgotten: the same covered command is a first contact again and prompts
    approver.host_forget("web1".into()).await.unwrap();
    assert!(approver.hosts_list(None).await.unwrap().is_empty());
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec(&agent, s, target("web1", None), "echo three".into()).await.unwrap();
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
    assert!(ev.iter().any(|e| e.kind == sesa_core::model::AuditKind::SshHostForgotten));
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
    let old = approver.hosts_list(None).await.unwrap()[0].host_keys.clone();
    let before = runs().len();
    // the server presents another key
    std::fs::write(
        stub().join("scan-keys"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJnQZ4uVfjVZMV8Mm3NWgyvbqbJ6U3uuuZ0d3xzjkpg\n",
    )
    .unwrap();
    let e =
        ssh_exec(&agent, spec_plain(), target("web1", None), "echo hi".into()).await.unwrap_err();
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
    assert!(approver.host_rekey("web1".into(), vec!["SHA256:wrong".into()]).await.is_err());
    let confirmed: Vec<String> = pv.new.iter().map(|k| k.fingerprint.clone()).collect();
    approver.host_rekey("web1".into(), confirmed).await.unwrap();
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].host_keys, pv.new);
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

const KEY_B: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJnQZ4uVfjVZMV8Mm3NWgyvbqbJ6U3uuuZ0d3xzjkpg\n";
const KEY_RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB\n";

#[tokio::test]
async fn a_rekey_confirmation_stores_the_previewed_keys_without_a_scan() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-rekey-preview").await;
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    let old = approver.hosts_list(None).await.unwrap()[0].host_keys.clone();
    let keys = stub().join("scan-keys");
    std::fs::write(&keys, KEY_B).unwrap();
    let scans = scan_count();
    let pv = approver.host_rekey_preview("web1".into()).await.unwrap();
    assert_eq!(scan_count(), scans + 1);
    let confirmed: Vec<String> = pv.new.iter().map(|k| k.fingerprint.clone()).collect();
    // other fingerprints than the preview showed: refused
    let e = approver.host_rekey("web1".into(), vec!["SHA256:other".into()]).await.unwrap_err();
    assert!(e.to_string().contains("run the rekey again"), "{e}");
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].host_keys, old);
    // the confirmation does not ask the host again (which would not answer now)
    std::fs::write(stub().join("scan-fail"), "").unwrap();
    approver.host_rekey("web1".into(), confirmed.clone()).await.unwrap();
    assert_eq!(scan_count(), scans + 1);
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].host_keys, pv.new);
    // the preview is used up
    let e = approver.host_rekey("web1".into(), confirmed).await.unwrap_err();
    assert!(e.to_string().contains("run the rekey again"), "{e}");
}

#[tokio::test]
async fn a_host_without_the_stored_key_type_falls_back_to_the_inventory() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-partial").await;
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    let old = approver.hosts_list(None).await.unwrap()[0].host_keys.clone();
    let scans = scan_count();
    std::fs::write(stub().join("scan-keys"), KEY_RSA).unwrap();
    // ssh runs with the stored key (its strict check decides)
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    assert_eq!(scan_count(), scans + 1);
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].host_keys, old);
    assert!(
        !h.daemon
            .audit_tail(1000)
            .iter()
            .any(|e| e.kind == sesa_core::model::AuditKind::SshHostkeyChanged)
    );
}

#[tokio::test]
async fn a_rekey_preview_asks_for_the_stored_key_type() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-rekey-type").await;
    run_once(&h, &approver, &mut events, &agent, "echo hi").await;
    // pin an rsa key only
    std::fs::write(stub().join("scan-keys"), KEY_RSA).unwrap();
    std::fs::write(stub().join("ssh-scan-rsa"), "").unwrap();
    let pv = approver.host_rekey_preview("web1".into()).await.unwrap();
    let confirmed = pv.new.iter().map(|k| k.fingerprint.clone()).collect();
    approver.host_rekey("web1".into(), confirmed).await.unwrap();
    std::fs::remove_file(stub().join("ssh-scan-rsa")).unwrap();
    // the host offers ed25519 as well: that is no change
    std::fs::write(stub().join("scan-keys"), format!("{KEY_B}{KEY_RSA}")).unwrap();
    let pv = approver.host_rekey_preview("web1".into()).await.unwrap();
    assert_eq!(pv.new, pv.old);
    let log = std::fs::read_to_string(stub().join("scan-count")).unwrap();
    assert_eq!(log.lines().last(), Some("rsa"));
    // an rsa-pinned host: ssh may use `ssh-rsa`; the approved string does not change
    clear_runs();
    let p = run_once(&h, &approver, &mut events, &agent, "echo rsa").await;
    assert_eq!(command_of(&p), "ssh web1 echo rsa");
    let all = runs();
    let run = all.iter().find(|r| r.iter().any(|w| w == "echo rsa")).expect("the command run");
    assert!(
        run.iter().any(|w| w.starts_with("HostKeyAlgorithms=")
            && w.ends_with(",rsa-sha2-512,rsa-sha2-256,ssh-rsa")
            || w == "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256,ssh-rsa"),
        "{run:?}"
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
    let e =
        ssh_exec(&agent, spec_plain(), target("web1", None), "echo hi".into()).await.unwrap_err();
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
    let key =
        PrivateKey::random(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), Algorithm::Ed25519)
            .unwrap();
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
        ssh_exec(&a, spec_plain(), target("web1", Some("deploy key")), "echo vault".into()).await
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
    assert!(agent.list_hosts(Some("nomatch".into())).await.unwrap().is_empty());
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
    sesa_client::ssh_exec::probe_host(&approver, "web1").await.unwrap();
    let r = runs();
    assert_eq!(r.len(), before + 1);
    let last = r.last().unwrap();
    assert!(last.iter().any(|w| w.starts_with("UserKnownHostsFile=")));
    assert_eq!(last.iter().rev().nth(1).map(String::as_str), Some(sesa_ipc_facts_command()));
    assert!(approver.hosts_list(None).await.unwrap()[0].facts.is_some());
    // an agent may not open a probe, and an unknown host is a clear error
    assert!(agent.host_probe_open("web1".into()).await.is_err());
    assert!(sesa_client::ssh_exec::probe_host(&approver, "nope").await.is_err());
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
        proxy_helper: None,
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Askpass)),
    }
}

fn add_login(f: &MockFactory, name: &str, user: &str, pw: &str, uri: &str) {
    f.backend(&AccountId::new("alice"))
        .expect("backend")
        .add_item(MockItem::login(name, user, pw).with_uri(uri, None));
}

fn add_key(f: &MockFactory, name: &str, hosts: Option<&str>) -> String {
    let key =
        PrivateKey::random(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), Algorithm::Ed25519)
            .unwrap();
    let mut it = MockItem::ssh_key(
        name,
        &key.to_openssh(LineEnding::LF).unwrap(),
        &key.public_key().to_openssh().unwrap(),
    );
    if let Some(h) = hosts {
        it = it.with_custom("ssh_hosts", h, false);
    }
    f.backend(&AccountId::new("alice")).expect("backend").add_item(it);
    key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string()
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

#[expect(clippy::unused_async, reason = "awaited like the other helpers")]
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
    let PendingKind::CaptureCommand { command, context, vault_login, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    // the daemon names the login source in the approved string and in the context line
    assert_eq!(vault_login.as_deref(), Some("password: web1 root"));
    let c = context.as_deref().unwrap();
    assert!(c.contains("password: web1 root from the vault"), "{c}");
    assert!(!c.contains("key:"), "{c}");
    assert!(
        command.starts_with("ssh --password ") && command.ends_with(" root@web1 echo hi"),
        "{command}"
    );
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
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
        e.detail.as_deref().is_some_and(|d| d.contains("event=done") && d.contains("key=password"))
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
    let PendingKind::CaptureCommand { command, context, vault_login, .. } = &p.kind else {
        panic!()
    };
    assert_eq!(vault_login.as_deref(), Some("key: web key, password: web1 root"));
    let c = context.as_deref().unwrap();
    assert!(c.contains("key: web key") && c.contains("password: web1 root"), "{c}");
    assert!(command.starts_with(&format!("ssh -i {fp} --password ")), "{command}");
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    let r = &runs()[0];
    // key first (the one-shot agent), the password after it
    assert!(r.iter().any(|w| w.starts_with("IdentityAgent=")));
    assert!(
        r.iter().any(|w| w == "PreferredAuthentications=publickey,keyboard-interactive,password")
    );
    // the stub asks for the password whenever the option is present, so the key did not
    // authenticate: the password is what gets remembered
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].password_item.as_deref(), Some("web1 root"));
    assert_eq!(hosts[0].key_item, None);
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
        let key = PrivateKey::random(
            &mut rand::rand_core::UnwrapErr(rand::rngs::SysRng),
            Algorithm::Ed25519,
        )
        .unwrap();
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
        keys.push(key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string());
    }
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-key-1").await;
    // the resolved remote user is `root`: only `root key` fits host AND user
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo hi").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command, &format!("ssh -i {} web1 echo hi", keys[1]));
    assert!(context.as_deref().unwrap().contains("key: root key"));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].key_item.as_deref(), Some("root key"));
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
    let PendingKind::PickItem { candidates, context, targets, .. } = &pick.kind else {
        unreachable!()
    };
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert!(context.as_deref().unwrap().contains("2 SSH keys"));
    assert_eq!(targets[0].target, "SSH_KEY");
    // the candidates of a login pick only rank: any key can be chosen, and the audit log says
    // that it does not list the host
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some("other key".into());
    d.mapping = Some("SSH_KEY=ssh.private_key".into());
    approver.decide(d).await.unwrap();
    assert!(
        h.daemon.audit_tail(1000).iter().any(|e| {
            e.detail.as_deref().is_some_and(|d| d.contains("does not list this host"))
        })
    );
    // 2. the command approval follows, with the picked key bound in
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else {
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
    assert!(matches!(p.kind, PendingKind::CaptureCommand { .. }), "{:?}", p.kind);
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
    let r = ssh_exec_with(&agent, s, target("web1", None), "echo hi".into(), askpass_opts())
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
    let PendingKind::PickItem { candidates, targets, .. } = &pick.kind else { unreachable!() };
    assert_eq!(candidates.len(), 2);
    assert_eq!(targets[0].target, "SSH_PASSWORD");
    // choose "web1 admin" (the candidate whose item has that name)
    let items = approver.list_items(None).await.unwrap();
    let admin = items.iter().find(|i| i.item.name == "web1 admin").unwrap();
    let cand = candidates.iter().find(|c| c.ends_with(&admin.item.id.to_string())).unwrap().clone();
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(cand);
    d.mapping = Some("SSH_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    // the repeated call uses the pick: command approval names admin as the user
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo hi").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert!(command.ends_with(" admin@web1 echo hi"), "{command}");
    assert!(context.as_deref().unwrap().contains("password: web1 admin"));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(run_file(".askpass").as_deref(), Some(PW2));
    assert_eq!(
        approver.hosts_list(None).await.unwrap()[0].password_item.as_deref(),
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
    assert!(context_of(&p).contains("password: web1 root"), "{}", context_of(&p));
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
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 255);
    assert!(o.stderr.contains("no TOTP"), "{}", o.stderr);
    // the failed login is not remembered
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!((&hosts[0].password_item, &hosts[0].key_item), (&None, &None));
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
        proxy_helper: None,
        delivery: Some(Some(sesa_client::proto::PasswordDelivery::Sshpass)),
    };
    // the stub runs the "remote" command locally, so it can print SSHPASS: that output is masked
    let cmd = "echo \"$SSHPASS\"; echo ok";
    let t = spawn_exec(&agent, opts, spec_plain(), cmd).await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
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
    let opts = SshOptions { askpass_program: None, proxy_helper: None, delivery: Some(None) };
    let e = ssh_exec_with(&agent, spec_plain(), target("web1", None), "echo hi".into(), opts)
        .await
        .unwrap_err();
    let m = e.to_string();
    assert!(m.contains("no login for") && m.contains("OpenSSH 8.4"), "{m}");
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
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: false,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await
        .unwrap();
    let sesa_client::SshExecOpen::Open(a) = r else { panic!("{r:?}") };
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
        a.capture_command_blocking(c, None, Vec::new(), "check".into()).await
    });
    approve_next(approver, events, GrantDuration::Once, None).await;
    assert!(matches!(t.await.unwrap().unwrap(), sesa_client::CaptureApproval::Approved));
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
        assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // not approved yet
    let r = askpass_ask(&sock, "root@web1.example.org's password: ").await;
    assert!(r.starts_with("ERR\n") && !r.contains(PW1), "{r}");
    // an approval of another command does not arm it
    approve_command(&agent, &approver, &mut events, "ssh web1 reboot").await;
    assert!(askpass_ask(&sock, "Password: ").await.starts_with("ERR\n"));
    // the approval of exactly the announced command does
    approve_command(&agent, &approver, &mut events, a.command.as_deref().unwrap()).await;
    assert_eq!(
        askpass_ask(&sock, "root@web1.example.org's password: ").await,
        format!("OK\n{PW1}")
    );
    // the password prompt of a jump host, or of another user, is never answered (S6)
    for p in ["root@jump.example.org's password: ", "bob@web1.example.org's password: "] {
        let r = askpass_ask(&sock, p).await;
        assert!(r.starts_with("ERR\n") && !r.contains(PW1), "{p:?}: {r}");
    }
    // prompts that are neither a password nor a code are never answered
    for p in ["Enter passphrase for key '/x': ", "Are you sure (yes/no)? ", ""] {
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
    approve_command(&agent, &approver, &mut events, a.command.as_deref().unwrap()).await;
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
    let (o, e) =
        (std::fs::read_to_string(&out).unwrap_or_default(), std::fs::read_to_string(&err).unwrap());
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
    assert!(agent.ssh_exec_password(a.id.clone()).await.is_err(), "not approved");
    approve_command(&agent, &approver, &mut events, a.command.as_deref().unwrap()).await;
    assert!(other.ssh_exec_password(a.id.clone()).await.is_err(), "another agent");
    assert_eq!(agent.ssh_exec_password(a.id.clone()).await.unwrap().expose(), PW1);
    assert!(agent.ssh_exec_password(a.id.clone()).await.is_err(), "only once");
    // an askpass execution does not hand the password over this way
    let b = open_pw(&agent, sesa_client::proto::PasswordDelivery::Askpass).await;
    approve_command(&agent, &approver, &mut events, b.command.as_deref().unwrap()).await;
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
                route: Vec::new(),
                via_proxy_command: false,
                forward_agent: false,
                shell: None,
                wraps_secrets: false,
                session_template: None,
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
        ssh_exec(&a, spec_plain(), target("web1", Some("remembered")), "echo one".into()).await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].key_item.as_deref(), Some("remembered"));
    // without `key`: the remembered key, although `ssh_hosts` names another one
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo two").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, .. } = &p.kind else { panic!() };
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
        ssh_exec(&agent, s, target("web1", None), "echo hi".into()).await.unwrap(),
        ExecResult::Pending { .. }
    ));
}

#[tokio::test]
async fn a_failed_first_login_leaves_the_login_unset() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-fail").await;
    // the stub runs the remote command locally: `exit 255` is what ssh reports when the login
    // fails
    for (cmd, code, learned) in [("exit 255", 255, false), ("exit 3", 3, true)] {
        let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), cmd).await;
        approve_next(&approver, &mut events, GrantDuration::Once, None).await;
        let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
        assert_eq!(o.exit_code, code);
        let hosts = approver.hosts_list(None).await.unwrap();
        assert_eq!(hosts[0].local_agent, learned, "{cmd}");
    }
}

#[tokio::test]
async fn a_login_item_of_another_user_is_mentioned_without_its_user_name() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 admin", "secretadmin", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-other-user").await;
    let mut to = target("web1", None);
    to.user = Some("root".into());
    let t = tokio::spawn({
        let agent = agent.clone();
        async move { ssh_exec(&agent, spec_plain(), to, "echo hi".into()).await }
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else { panic!("{:?}", p.kind) };
    let c = context.as_deref().unwrap();
    assert!(c.contains("exists for another user") && !c.contains("secretadmin"), "{c}");
    t.await.unwrap().unwrap();
}

/// Waits for the next request that asks the approver to pick an item.
async fn next_pick(
    events: &mut tokio::sync::broadcast::Receiver<Event>,
) -> sesa_client::proto::PendingApproval {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && matches!(pending.kind, PendingKind::PickItem { .. })
            {
                break *pending;
            }
        }
    })
    .await
    .expect("a pick request")
}

fn user_target(user: &str) -> SshTarget {
    SshTarget { host: "web1".into(), user: Some(user.into()), ..Default::default() }
}

/// The agent may name the ssh user itself (`user` / `user@host`). That user is never replaced
/// by the user name of an item sesa chose on its own, remembered for the host or the approver
/// picked: an item of another user is not used for the ssh login at all.
#[tokio::test]
async fn an_agent_named_user_is_never_replaced_by_the_user_of_a_vault_login() {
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
    let agent = h.agent(&approver, "user-1").await;

    // automatically chosen: the one login of the host belongs to root, the agent asks for
    // `technik`: the item is not used, the approval says why and names no other user
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), user_target("technik"), "echo a".into(), askpass_opts())
            .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p), "ssh technik@web1 echo a");
    let c = context_of(&p);
    assert!(c.contains("local ssh-agent") && c.contains("exists for another user"), "{c}");
    assert!(!c.contains("password: web1 root"), "{c}");
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert!(runs().last().unwrap().windows(2).any(|w| w == ["-l", "technik"]));

    // remembered: a run without `user` uses and remembers the root login ...
    let t = spawn_exec(&agent, askpass_opts(), spec_plain(), "echo b").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(command_of(&p).ends_with(" root@web1 echo b"), "{}", command_of(&p));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(
        approver.hosts_list(None).await.unwrap()[0].password_item.as_deref(),
        Some("web1 root")
    );
    // ... which a later call that names another user does not get
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), user_target("technik"), "echo c".into(), askpass_opts())
            .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p), "ssh technik@web1 echo c");
    assert!(!context_of(&p).contains("password: web1 root"), "{}", context_of(&p));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // the `user@host` spelling is the same request
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(
            &a,
            spec_plain(),
            target("technik@web1", None),
            "echo d".into(),
            askpass_opts(),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p), "ssh technik@web1 echo d");
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));

    // picked: two logins of the named user; the pick offers only those, and the user of the
    // approved command is still the one the agent named
    add_login(&f, "web1 technik a", "technik", PW1, "ssh://web1.example.org");
    add_login(&f, "web1 technik b", "technik", PW2, "ssh://web1.example.org");
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), user_target("technik"), "echo e".into(), askpass_opts())
            .await
    });
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, targets, .. } = &pick.kind else { unreachable!() };
    assert_eq!(targets[0].target, "SSH_PASSWORD");
    assert_eq!(candidates.len(), 2, "the root login is not offered: {candidates:?}");
    let items = approver.list_items(None).await.unwrap();
    let b = items.iter().find(|i| i.item.name == "web1 technik b").unwrap();
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(candidates.iter().find(|c| c.ends_with(&b.item.id.to_string())).unwrap().clone());
    d.mapping = Some("SSH_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let cmd = command_of(&p);
    assert!(cmd.starts_with("ssh --password ") && cmd.ends_with(" technik@web1 echo e"), "{cmd}");
    assert!(context_of(&p).contains("password: web1 technik b"), "{}", context_of(&p));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    assert_eq!(run_file(".askpass").as_deref(), Some(PW2));
}

/// A vault key whose `ssh_user` field names another user than the agent's is not chosen; the
/// agent's user stays.
#[tokio::test]
async fn an_agent_named_user_is_not_replaced_through_the_ssh_user_of_a_key() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let key =
        PrivateKey::random(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), Algorithm::Ed25519)
            .unwrap();
    f.backend(&AccountId::new("alice")).unwrap().add_item(
        MockItem::ssh_key(
            "root key",
            &key.to_openssh(LineEnding::LF).unwrap(),
            &key.public_key().to_openssh().unwrap(),
        )
        .with_custom("ssh_hosts", "web1.example.org", false)
        .with_custom("ssh_user", "root", false),
    );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "user-2").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec(&a, spec_plain(), user_target("technik"), "echo a".into()).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p), "ssh technik@web1 echo a");
    let c = context_of(&p);
    assert!(c.contains("local ssh-agent") && !c.contains("root key"), "{c}");
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
}

/// `ssh-su technik@host --su root`: the item the approver picks for the su password has
/// another user name; it supplies the su password only. The ssh user stays the agent's and the
/// ssh login is not taken from that item.
#[tokio::test]
async fn an_agent_named_user_stays_the_ssh_user_of_an_ssh_su_run_with_a_picked_su_password() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 host item", "deploy", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "user-3").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec_with(
            &a,
            su_spec(),
            user_target("technik"),
            "root".into(),
            "echo as-root".into(),
            askpass_opts(),
        )
        .await
    });
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, targets, .. } = &pick.kind else { unreachable!() };
    assert_eq!(targets[0].target, "SU_PASSWORD");
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(candidates[0].clone());
    d.mapping = Some("SU_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let cmd = command_of(&p);
    assert!(cmd.starts_with("ssh-su technik@web1 --su root --su-password "), "{cmd}");
    assert!(!cmd.contains(" --password "), "{cmd}");
    let c = context_of(&p);
    assert!(c.contains("su password: web1 host item from the vault"), "{c}");
    assert!(c.contains("local ssh-agent") && c.contains("technik@web1.example.org"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));
    assert!(runs().last().unwrap().windows(2).any(|w| w == ["-l", "technik"]));
}

/// A jump host named as `user@host` keeps that user; a login item of another user for the
/// jump host is not used for it.
#[tokio::test]
async fn an_agent_named_user_of_a_jump_host_is_kept() {
    stub();
    let _serial = serial().await;
    stub_g("bastion", "host bastion\nuser ops\nhostname bastion.example.org\nport 22\n");
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "bastion root", "root", PW1, "ssh://bastion.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "user-4").await;
    let (ps, r) = run_routed(
        &agent,
        &approver,
        &mut events,
        jump_target("web1", &["jumper@bastion"]),
        "echo hi",
        2,
    )
    .await;
    assert_eq!(command_of(&ps[1]), "ssh -J jumper@bastion web1 echo hi");
    let c = context_of(&ps[1]);
    assert!(c.contains("jump host 1 (jumper@bastion): key: local ssh-agent"), "{c}");
    assert!(!c.contains("bastion root"), "{c}");
    assert!(matches!(r, ExecResult::Ran(_)));
    let all = runs();
    let real = all.iter().find(|run| run.iter().any(|w| w == "echo hi")).expect("the run");
    let pc = real.iter().find_map(|w| w.strip_prefix("ProxyCommand=")).expect("ProxyCommand");
    assert!(pc.contains("-l jumper") && !pc.contains("-l root") && !pc.contains("-l ops"), "{pc}");
}

/// An item reference by name that fits several items: the approver picks among exactly those
/// items (before: an `Ambiguous` error the agent could only answer by guessing an id). A
/// denial stays a denial.
#[tokio::test]
async fn an_ambiguous_item_name_asks_the_approver_to_pick_among_the_same_name_items() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    f.backend(&AccountId::new("alice")).unwrap().add_item(MockItem::login(
        "demo-login",
        "other",
        "dummy-other-pw",
    ));
    // a host inventory note of the same name holds no credential: never offered
    f.backend(&AccountId::new("alice")).unwrap().add_item(
        MockItem::secure_note("demo-login").with_custom("inventory_format", "sesa-host/1", false),
    );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ambiguous").await;
    let mut s = spec_secret();
    s.command = ExecCommand::Shell("true".into());
    let a = agent.clone();
    let s2 = s.clone();
    let t = tokio::spawn(async move { sesa_client::exec::run_with_secrets(&a, s2).await });
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, context, not_found, login, .. } = &pick.kind else {
        unreachable!()
    };
    assert!(!*login);
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert_eq!(not_found, &None);
    let c = context.as_deref().unwrap();
    assert!(c.contains("2 items have the name"), "{c}");
    assert!(!format!("{pick:?}").contains("dummy-other-pw"));
    // an item that does not have the name cannot be picked
    add_login(&f, "unrelated", "x", PW1, "https://x.example.org");
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some("unrelated".into());
    assert!(approver.decide(d).await.is_err());
    // denied: a plain denial, not "not found"
    approver.decide(DecideParams::deny(pick.id)).await.unwrap();
    let r = t.await.unwrap().unwrap();
    assert!(matches!(r, ExecResult::Denied { .. }), "{r:?}");
    // picked: the command runs with the chosen item
    let a = agent.clone();
    let t = tokio::spawn(async move { sesa_client::exec::run_with_secrets(&a, s).await });
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, targets, .. } = &pick.kind else { unreachable!() };
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(candidates[0].clone());
    d.mapping = Some(format!("{}=password", targets[0].target));
    approver.decide(d).await.unwrap();
    let r = t.await.unwrap().unwrap();
    assert!(matches!(r, ExecResult::Ran(_)), "{r:?}");
}

/// The `ssh://` URI only ranks the items of a login pick: any login item can be chosen, the
/// approver is told that it does not list the host, and it is remembered once it works.
#[tokio::test]
async fn a_login_pick_accepts_an_item_without_the_host_uri() {
    if !python_ok() {
        return;
    }
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", PW1, "ssh://web1.example.org");
    add_login(&f, "web1 admin", "admin", PW1, "ssh://web1.example.org");
    add_login(&f, "no uri", "ops", PW2, "https://elsewhere.example.org");
    f.backend(&AccountId::new("alice"))
        .unwrap()
        .add_item(MockItem::secure_note("a note").with_custom("pw", PW1, true));
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "login-pick").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), target("web1", None), "echo hi".into(), askpass_opts())
            .await
    });
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, candidates_kind, login, .. } = &pick.kind else {
        unreachable!()
    };
    assert!(*login);
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert_eq!(*candidates_kind, Some(CandidatesKind::UriMatches));
    // only a login item can supply a password
    let mut bad = DecideParams::deny(pick.id);
    bad.approve = true;
    bad.item = Some("a note".into());
    bad.mapping = Some("SSH_PASSWORD=field:pw".into());
    let e = approver.decide(bad).await.unwrap_err().to_string();
    assert!(e.contains("pick a login item"), "{e}");
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some("no uri".into());
    d.mapping = Some("SSH_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    assert!(h.daemon.audit_tail(1000).iter().any(|e| {
        e.item.as_deref() == Some("no uri")
            && e.detail.as_deref().is_some_and(|d| d.contains("does not list this host"))
    }));
    // the agent repeats its call (or was waiting): the command is approved with the choice
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let c = context_of(&p);
    assert!(c.contains("password: no uri"), "{c}");
    assert!(c.contains("the chosen item no uri does not list this host"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert_eq!(run_file(".askpass").as_deref(), Some(PW2));
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].password_item.as_deref(), Some("no uri"));
}

// ---------------------------------------------------------------- transfers and files (X4)

use sesa_client::ssh_copy::{CopyRequest, Direction, LocalScope, ssh_copy};

/// A project directory with a file `a.txt` (5 bytes) and the scope of an agent working in it.
fn project() -> (tempfile::TempDir, LocalScope) {
    let d = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(d.path()).unwrap();
    std::fs::write(root.join("a.txt"), "hello").unwrap();
    std::fs::create_dir_all(root.join("backups")).unwrap();
    let s = LocalScope { workdir: root.clone(), root };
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
        legacy_scp: false,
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
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(command, "scp-up web1:/tmp/a.txt ./a.txt");
    assert!(context.as_deref().unwrap().contains("local ssh-agent (not from the vault)"));
    let out = t.await.unwrap().unwrap();
    let ExecResult::Ran(o) = out.result else { panic!() };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    assert_eq!(out.bytes, Some(5));
    assert_eq!(std::fs::read_to_string(remote_file("/tmp/a.txt")).unwrap(), "hello");
    // argv: the sftp protocol, the fixed options, `--`, then the absolute local path and the spec
    let r = &runs()[0];
    assert_eq!(&r[..1], ["-s"]);
    assert!(!r.iter().any(|w| w == "-q" || w == "-O"), "{r:?}");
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
    let done = ev.iter().find(|e| e.kind == sesa_core::model::AuditKind::SshCopy).expect("audit");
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
async fn the_legacy_protocol_runs_scp_with_o_and_keeps_the_approved_string() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "scp-legacy").await;
    let (_d, scope) = project();
    let a = agent.clone();
    let t = tokio::spawn(async move {
        let mut req = copy_req("web1", Direction::Upload, "a.txt", "/tmp/legacy.txt", None);
        req.legacy_scp = true;
        ssh_copy(&a, spec_plain(), &scope, req).await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, .. } = &p.kind else { panic!("{:?}", p.kind) };
    assert_eq!(command, "scp-up web1:/tmp/legacy.txt ./a.txt");
    let out = t.await.unwrap().unwrap();
    let ExecResult::Ran(o) = out.result else { panic!() };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    let r = &runs()[0];
    assert_eq!(&r[..1], ["-O"]);
    assert!(!r.iter().any(|w| w == "-s"), "{r:?}");
    let ev = h.daemon.audit_tail(1000);
    let done = ev.iter().find(|e| e.kind == sesa_core::model::AuditKind::SshCopy).expect("audit");
    assert!(done.detail.as_deref().unwrap().contains("note=scp_protocol=legacy"), "{done:?}");
}

#[tokio::test]
async fn a_server_without_sftp_gets_a_hint_in_streamed_and_captured_runs() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "scp-nosftp").await;
    std::fs::write(stub().join("scp-fail"), "ash: /usr/libexec/sftp-server: not found\n").unwrap();
    // `sesa scp` streams the output, MCP captures it
    for capture in [false, true] {
        let (_d, scope) = project();
        let a = agent.clone();
        let mut spec = spec_plain();
        spec.capture = capture;
        let t = tokio::spawn(async move {
            let req = copy_req("web1", Direction::Upload, "a.txt", "/tmp/a.txt", None);
            ssh_copy(&a, spec, &scope, req).await
        });
        let _ = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
        let ExecResult::Ran(o) = t.await.unwrap().unwrap().result else { panic!() };
        assert_ne!(o.exit_code, 0);
        assert!(o.stderr.contains("sftp-server: not found"), "{capture}: {:?}", o.stderr);
        assert_eq!(o.warnings, [sesa_client::ssh_copy::NO_SFTP_HINT], "{capture}");
    }
    std::fs::remove_file(stub().join("scp-fail")).unwrap();
}

#[tokio::test]
async fn a_download_with_a_vault_key_binds_the_key_into_the_approved_string() {
    stub();
    let _serial = serial().await;
    let key =
        PrivateKey::random(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), Algorithm::Ed25519)
            .unwrap();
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
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else { panic!() };
    let fp = key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string();
    assert_eq!(command, &format!("scp-down -i {fp} web1:/var/backups/db.sql ./backups/db.sql"));
    assert!(context.as_deref().unwrap().contains("deploy key"));
    let out = t.await.unwrap().unwrap();
    let ExecResult::Ran(o) = out.result else { panic!() };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    assert_eq!(out.bytes, Some(9));
    assert_eq!(std::fs::read_to_string(d.path().join("backups/db.sql")).unwrap(), "dump-data");
    let r = &runs()[0];
    for want in ["IdentitiesOnly=yes", "AGENT_SOCKET_EXISTS", "IDENTITY_FILE_EXISTS"] {
        assert!(r.iter().any(|w| w == want), "{want} in {r:?}");
    }
    let sock = r.iter().find_map(|w| w.strip_prefix("IdentityAgent=")).unwrap();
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
            copy_req("web1", Direction::Download, "backups/one", "/var/backups/one", None),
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
    assert!(matches!(t.await.unwrap().unwrap().result, ExecResult::Ran(_)));
    // covered: no prompt
    let out = ssh_copy(
        &agent,
        spec_plain(),
        &scope,
        copy_req("web1", Direction::Download, "backups/two", "/var/backups/two", None),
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
        let out =
            ssh_copy(&agent, s, &scope, copy_req(host, dir, local, remote, None)).await.unwrap();
        assert!(
            matches!(out.result, ExecResult::Pending { .. }),
            "{host} {remote}: {:?}",
            out.result
        );
    }
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec(&agent, s, target("web1", None), "cat /var/backups/one".into()).await.unwrap();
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
        let r = ssh_copy(&agent, s, &scope, copy_req("web1", dir, local, remote, None)).await;
        assert!(
            matches!(r, Err(sesa_client::exec::ExecError::Usage(_))),
            "{local} {remote}: {r:?}"
        );
    }
    assert!(runs().is_empty(), "nothing ran");
    // a directory needs `recursive`
    let mut s = spec_plain();
    s.wait = false;
    let r =
        ssh_copy(&agent, s, &scope, copy_req("web1", Direction::Upload, "backups", "/tmp/b", None))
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
    let ExecResult::Ran(o) = out.result else { panic!() };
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
    spec.render = vec![sesa_render::RenderSpec { template: tpl, target: None }];
    let rec = stub().join("recorded");
    let cmd = format!(
        "echo \"$SESA_FILES\" > {rec}; cp {{{{file:app.conf}}}} {rec}.copy; {STAT_MODE} {{{{file:app.conf}}}} \"$SESA_FILES\"; grep -c mode=prod {{{{file:app.conf}}}}",
        rec = rec.display()
    );
    let a = agent.clone();
    let c2 = cmd.clone();
    let t = tokio::spawn(async move { ssh_exec(&a, spec, target("web1", None), c2).await });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    // the approval is for the ssh string with the placeholder, exactly one prompt
    let PendingKind::Access { command, .. } = &p.kind else { panic!("{:?}", p.kind) };
    assert_eq!(command.as_deref(), Some(format!("ssh web1 {cmd}").as_str()));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(&lines[..2], ["600", "700"], "{}", o.stdout);
    assert_eq!(lines[2], "1");
    // the file content reached the remote side, with the real value
    let copy = std::fs::read_to_string(format!("{}.copy", rec.display())).unwrap();
    assert_eq!(copy, format!("db_password={}\nmode=prod\n", secrets::PASSWORD));
    // the private remote directory is gone
    let dir = std::fs::read_to_string(&rec).unwrap();
    assert!(!std::path::Path::new(dir.trim()).exists(), "{dir}");
    // no secret in argv, local environment or the output; no second upload connection (the
    // only other ssh run is the facts probe of the first contact)
    let rs = runs();
    assert!(rs.iter().all(|r| !r.iter().any(|w| w == "-s")), "no scp run");
    for r in &rs {
        assert!(!r.join("\n").contains(secrets::PASSWORD), "value leaked into argv");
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

// ---------------------------------------------------------------- ssh + su (S1)

const SU_PW: &str = "dummy-su-pw-one";

fn su_spec() -> ExecSpec {
    spec_plain()
}

#[expect(clippy::unused_async, reason = "awaited like the other helpers")]
async fn spawn_su(
    agent: &Client,
    spec: ExecSpec,
    su_user: &str,
    cmd: &str,
) -> tokio::task::JoinHandle<Result<ExecResult, sesa_client::exec::ExecError>> {
    let a = agent.clone();
    let (u, c) = (su_user.to_owned(), cmd.to_owned());
    tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(&a, spec, target("web1", None), u, c).await
    })
}

#[tokio::test]
async fn ssh_su_types_the_su_password_once_and_the_approval_names_the_su_user() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 postgres", "postgres", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-1").await;
    let t = spawn_su(&agent, su_spec(), "postgres", "echo hello; id -un >/dev/null").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    // the daemon puts the su password login into the string; the su user's login is NOT taken
    // for the ssh login (the ssh login stays the local agent)
    assert!(
        command.starts_with("ssh-su web1 --su postgres --su-password ")
            && command.ends_with(" echo hello; id -un >/dev/null"),
        "{command}"
    );
    let c = context.as_deref().unwrap();
    assert!(c.contains("runs as postgres via su"), "{c}");
    assert!(c.contains("su password: web1 postgres from the vault"), "{c}");
    assert!(c.contains("local ssh-agent"), "{c}");
    assert!(!c.contains("password: web1 postgres from the vault; handed to ssh"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    // prompt and marker are gone, only the command's output is left
    assert_eq!(o.stdout, "hello\n");
    assert!(!o.stdout.contains("Password") && !o.stdout.contains("SESA-SU"));
    // su got the password exactly once on its input
    assert_eq!(std::fs::read_to_string(stub().join("su-received")).unwrap(), SU_PW);
    // ssh ran with a remote terminal; the password is nowhere in argv, environment or output
    let r = &runs()[0];
    assert_eq!(r[0], "-tt");
    assert!(!r.join("\n").contains(SU_PW));
    let argv = std::fs::read_to_string(stub().join("su-argv")).unwrap();
    assert!(!argv.contains(SU_PW));
    assert!(!run_file(".envnames").unwrap().contains("SU_PW"));
    assert!(!format!("{o:?}").contains(SU_PW));
    let last = r.iter().find(|w| w.starts_with("/bin/sh -c ")).expect("su command");
    // su is run by absolute path (never a PATH lookup of the ssh account), as the target user
    assert!(last.contains("/bin/su /usr/bin/su") || last.contains("stub"), "{last}");
    assert!(last.contains(" sesa-su postgres "), "{last}");
    // audit: kind ssh_su_exec with both users and the item, never the value
    let ev = h.daemon.audit_tail(1000);
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains(SU_PW));
    let d = ev
        .iter()
        .find(|e| {
            e.kind == sesa_core::model::AuditKind::SshSuExec
                && e.detail.as_deref().is_some_and(|d| d.contains("event=done"))
        })
        .and_then(|e| e.detail.clone())
        .expect("ssh_su_exec audit");
    assert!(
        d.contains("su_user=postgres") && d.contains("su_password=served") && d.contains("exit=0"),
        "{d}"
    );
    assert!(ev.iter().any(|e| e.detail.as_deref().is_some_and(|d| {
        d.contains("event=su_password outcome=served") && d.contains("su_user=postgres")
    })));
    // the su password is not a plain ssh_exec event
    assert!(!ev.iter().any(|e| {
        e.kind == sesa_core::model::AuditKind::SshExec
            && e.detail.as_deref().is_some_and(|d| d.contains("event=done"))
    }));
}

/// The login for the host has another user name than the su user (the root password kept in
/// the item of the ssh user): the approver picks the item for su's password instead of sesa
/// silently running su without one.
#[tokio::test]
async fn ssh_su_asks_the_approver_to_pick_the_su_password_item() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 host item", "deploy", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-pick").await;
    let t = spawn_su(&agent, su_spec(), "root", "echo as-root").await;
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
    let PendingKind::PickItem { candidates, targets, context, login, .. } = &pick.kind else {
        unreachable!()
    };
    assert!(*login);
    assert_eq!(targets[0].target, "SU_PASSWORD");
    assert_eq!(candidates.len(), 1);
    let c = context.as_deref().unwrap();
    assert!(c.contains("user name `root`") && c.contains("pick the item"), "{c}");
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(candidates[0].clone());
    d.mapping = Some("SU_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    // the command approval names the picked item as the su password
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert!(command.contains(" --su root --su-password "), "{command}");
    let c = context.as_deref().unwrap();
    assert!(c.contains("su password: web1 host item from the vault"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));
}

#[expect(clippy::unused_async, reason = "awaited like the other helpers")]
async fn spawn_su_as(
    agent: &Client,
    host: &str,
    su_user: &str,
    cmd: &str,
) -> tokio::task::JoinHandle<Result<ExecResult, sesa_client::exec::ExecError>> {
    let a = agent.clone();
    let (h, u, c) = (host.to_owned(), su_user.to_owned(), cmd.to_owned());
    tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(&a, su_spec(), target(&h, None), u, c).await
    })
}

/// No login item has an `ssh://` URI for the host and the ssh login is not root: the approver
/// is offered the whole vault instead of su running without a password.
#[tokio::test]
async fn ssh_su_without_an_ssh_uri_asks_the_approver_unless_the_login_is_root() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let _ = std::fs::remove_file(stub().join("su-received"));
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "root pw elsewhere", "admin", SU_PW, "https://elsewhere.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-nouri").await;
    let t = spawn_su_as(&agent, "deploy@web1", "root", "echo as-root").await;
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, targets, context, login, .. } = &pick.kind else {
        unreachable!()
    };
    assert!(*login && candidates.is_empty(), "{candidates:?}");
    assert_eq!(targets[0].target, "SU_PASSWORD");
    let c = context.as_deref().unwrap();
    assert!(
        c.contains("no login item lists ssh://web1.example.org")
            && c.contains("su needs for `root`")
            && c.contains("user name `root` and the URI `ssh://web1.example.org`"),
        "{c}"
    );
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some("root pw elsewhere".into());
    d.mapping = Some("SU_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(context_of(&p).contains("su password: root pw elsewhere from the vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));

    // su accepted the password: the item is remembered for the host and su user
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].su_items.len(), 1);
    assert_eq!(
        (hosts[0].su_items[0].user.as_str(), hosts[0].su_items[0].item.as_str()),
        ("root", "root pw elsewhere")
    );
    assert!(hosts[0].su_items[0].item_ref.is_some());
    let l = agent.list_hosts(None).await.unwrap();
    assert_eq!(l[0].su_items[0].item, "root pw elsewhere");
    assert!(l[0].su_items[0].item_ref.is_none());
    assert!(su_audit(&h, "su_remembered=root:root pw elsewhere"));

    // no pick the next time, and the approval names the remembered item; it also beats a
    // login item with an ssh:// URI (whose password would be wrong)
    add_login(&f, "uri root", "root", "wrong", "ssh://web1.example.org");
    let t = spawn_su_as(&agent, "deploy@web1", "root", "echo as-root").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(context_of(&p).contains("su password: root pw elsewhere from the vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));

    // the agent names no ssh user and `ssh -G` resolves root: su from root asks nothing, so
    // the remembered password is not handed out
    let a = agent.ssh_exec_open(su_open_params("ssh-su web1 --su root id", "root")).await.unwrap();
    let sesa_client::SshExecOpen::Open(a) = a else { panic!() };
    assert_ne!(a.su_password_item.as_deref(), Some("root pw elsewhere"));
    let a = agent
        .ssh_exec_open(su_open_params("ssh-su deploy@web1 --su root id", "deploy"))
        .await
        .unwrap();
    let sesa_client::SshExecOpen::Open(a) = a else { panic!() };
    assert_eq!(a.su_password_item.as_deref(), Some("root pw elsewhere"));

    // su rejects the password (it exits on its own): the link is forgotten
    std::fs::write(stub().join("su-pw"), "changed").unwrap();
    let t = spawn_su_as(&agent, "deploy@web1", "root", "echo never").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 1);
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].su_items.len(), 0);
    assert!(su_audit(&h, "su_forgotten=root:root pw elsewhere"));
}

fn su_audit(h: &H, needle: &str) -> bool {
    h.daemon
        .audit_tail(1000)
        .iter()
        .any(|e| e.detail.as_deref().is_some_and(|d| d.contains(needle)))
}

/// A second prompt (the run is stopped by sesa) forgets the item too; a vanished remembered
/// item falls through to the next choice.
#[tokio::test]
async fn a_remembered_su_item_is_forgotten_on_a_second_prompt_and_ignored_when_gone() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let gone =
        MockItem::login("soon gone", "x", SU_PW).with_uri("https://elsewhere.example.org", None);
    let gone_id = gone.id;
    f.backend(&AccountId::new("alice")).expect("backend").add_item(gone);
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-remember").await;
    let remember = async |events: &mut tokio::sync::broadcast::Receiver<Event>, item: &str| {
        let t = spawn_su_as(&agent, "deploy@web1", "root", "echo ok").await;
        let pick = next_pick(events).await;
        let mut d = DecideParams::deny(pick.id);
        d.approve = true;
        d.item = Some(item.into());
        d.mapping = Some("SU_PASSWORD=password".into());
        approver.decide(d).await.unwrap();
        approve_next(&approver, events, GrantDuration::Once, None).await;
        t.await.unwrap().unwrap();
    };
    remember(&mut events, "soon gone").await;
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].su_items.len(), 1);
    // the item is deleted: asked again
    let backend = f.backend(&AccountId::new("alice")).expect("backend");
    sesa_backend::VaultBackend::delete_item_permanent(backend.as_ref(), gone_id).await.unwrap();
    add_login(&f, "second pw", "y", SU_PW, "https://elsewhere.example.org");
    remember(&mut events, "second pw").await;
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].su_items[0].item, "second pw");
    // su asks again: sesa stops the run and forgets the item
    std::fs::write(stub().join("su-retry"), "").unwrap();
    let t = spawn_su_as(&agent, "deploy@web1", "root", "echo never").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let e = t.await.unwrap().unwrap_err().to_string();
    assert!(e.contains("did not accept the password"), "{e}");
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].su_items.len(), 0);
}

/// A password that su never asked for is not remembered.
#[tokio::test]
async fn an_su_item_that_was_never_typed_is_not_remembered() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root su", "root", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-unused").await;
    let t = spawn_su_as(&agent, "deploy@web1", "root", "echo ok").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert_eq!(approver.hosts_list(None).await.unwrap()[0].su_items.len(), 0);
}

/// The steps of a chain ask one after the other, also for a caller that does not wait: the
/// answer for the first step stays until the last one is chosen.
#[tokio::test]
async fn every_step_of_an_su_chain_without_an_ssh_uri_is_asked() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "db pw", "x", DB_PW, "https://elsewhere.example.org");
    add_login(&f, "admin pw", "y", ADMIN_PW, "https://elsewhere.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "chain-nouri").await;
    let call = || async {
        let mut s = su_spec();
        s.wait = false;
        sesa_client::ssh_exec::ssh_su_chain_exec(
            &agent,
            s,
            target("deploy@web1", None),
            chain_of(&["postgres", "admin"]),
            "id".to_owned(),
        )
        .await
        .unwrap()
    };
    for (user, item) in [("postgres", "db pw"), ("admin", "admin pw")] {
        let r = call().await;
        assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
        let pick = next_pick(&mut events).await;
        let PendingKind::PickItem { context, .. } = &pick.kind else { unreachable!() };
        let c = context.as_deref().unwrap();
        assert!(c.contains(&format!("su needs for `{user}`")), "{c}");
        let mut d = DecideParams::deny(pick.id);
        d.approve = true;
        d.item = Some(item.into());
        d.mapping = Some("SU_PASSWORD=password".into());
        approver.decide(d).await.unwrap();
    }
    assert!(matches!(call().await, ExecResult::Pending { .. }));
    let p = next_command_approval(&mut events).await;
    let c = context_of(&p);
    assert!(c.contains("postgres (password: db pw) → admin (password: admin pw)"), "{c}");
}

/// The announcement of `ssh-su` on web1 as the client sends it; `user` is the resolved ssh user.
fn su_open_params(command: &str, user: &str) -> sesa_client::SshExecOpenParams {
    sesa_client::SshExecOpenParams {
        key: None,
        command: command.into(),
        hostname: Some("web1.example.org".into()),
        port: Some(22),
        user: Some(user.into()),
        name: Some("web1".into()),
        wait: true,
        local_agent: true,
        delivery: None,
        route: Vec::new(),
        via_proxy_command: false,
        forward_agent: false,
        shell: None,
        wraps_secrets: false,
        session_template: None,
    }
}

/// A chain that fails (or is given up) leaves no pick behind that another su user could get.
#[tokio::test]
async fn an_su_pick_of_a_failed_chain_is_never_used_for_another_su_user() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "admin pw", "y", ADMIN_PW, "https://elsewhere.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "chain-drop").await;
    let call = |su: &'static [&'static str], wait: bool| {
        let agent = agent.clone();
        tokio::spawn(async move {
            let mut s = su_spec();
            s.wait = wait;
            sesa_client::ssh_exec::ssh_su_chain_exec(
                &agent,
                s,
                target("deploy@web1", None),
                chain_of(su),
                "id".to_owned(),
            )
            .await
        })
    };
    let pick_for = |p: &sesa_client::proto::PendingApproval, user: &str| {
        let PendingKind::PickItem { context, .. } = &p.kind else { unreachable!() };
        let c = context.as_deref().unwrap();
        assert!(c.contains(&format!("su needs for `{user}`")), "{c}");
    };
    let choose = async |id| {
        let mut d = DecideParams::deny(id);
        d.approve = true;
        d.item = Some("admin pw".into());
        d.mapping = Some("SU_PASSWORD=password".into());
        approver.decide(d).await.unwrap();
    };

    // step 0 picked, step 1 denied
    let t = call(&["admin", "postgres"], true);
    let p = next_pick(&mut events).await;
    pick_for(&p, "admin");
    choose(p.id).await;
    let p = next_pick(&mut events).await;
    pick_for(&p, "postgres");
    approver.decide(DecideParams::deny(p.id)).await.unwrap();
    let r = t.await.unwrap().unwrap();
    assert!(matches!(r, ExecResult::Denied { .. }), "{r:?}");
    // the same user is asked again
    let r = call(&["admin"], false).await.unwrap().unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
    let p = next_pick(&mut events).await;
    pick_for(&p, "admin");
    choose(p.id).await;

    // step 0 picked, step 1 left open (a caller that does not wait gives up): another su
    // user does not get the pick of `admin`
    let r = call(&["admin", "postgres"], false).await.unwrap().unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
    pick_for(&next_pick(&mut events).await, "postgres");
    let r = call(&["oracle"], false).await.unwrap().unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
    pick_for(&next_pick(&mut events).await, "oracle");
}

/// Run in a second process by `only_the_first_done_report_of_the_client_updates_the_su_items`.
#[tokio::test]
#[ignore = "helper process of another test"]
async fn su_done_from_another_process() {
    let Ok(socket) = std::env::var("SESA_TEST_SOCKET") else {
        return;
    };
    let token = std::env::var("SESA_TEST_TOKEN").unwrap();
    let agent =
        Client::connect_agent(std::path::Path::new(&socket), &token.into(), ClientKind::Cli)
            .await
            .unwrap();
    su_done(
        &agent,
        &std::env::var("SESA_TEST_ID").unwrap(),
        sesa_client::proto::SuStepResult::Accepted,
    )
    .await;
}

async fn su_done(agent: &Client, id: &str, step: sesa_client::proto::SuStepResult) {
    agent
        .ssh_exec_done(
            Some(id.to_owned()),
            "ssh-su web1 --su root id".into(),
            Some("web1.example.org".into()),
            Some(22),
            Some("deploy".into()),
            "-".into(),
            0,
            1,
            None,
            None,
            vec![step],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn only_the_first_done_report_of_the_client_updates_the_su_items() {
    use sesa_client::proto::SuStepResult;
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root su", "root", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let token = h.agent_token(&approver, "su-done").await;
    let agent =
        Client::connect_agent(h.daemon.socket_path(), &token.clone().into(), ClientKind::Cli)
            .await
            .unwrap();
    let params = su_open_params("ssh-su web1 --su root id", "deploy");
    let sesa_client::SshExecOpen::Open(a) = agent.ssh_exec_open(params).await.unwrap() else {
        panic!()
    };
    approve_command(&agent, &approver, &mut events, a.command.as_deref().unwrap()).await;
    // only a password that was handed out is ever remembered
    agent.ssh_exec_su_password(a.id.clone()).await.unwrap();
    let items = async || approver.hosts_list(None).await.unwrap()[0].su_items.len();

    // the same token, another process: not the client of the execution
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "su_done_from_another_process", "--ignored"])
        .env("SESA_TEST_SOCKET", h.daemon.socket_path())
        .env("SESA_TEST_TOKEN", &token)
        .env("SESA_TEST_ID", &a.id);
    let out = tokio::task::spawn_blocking(move || child.output().unwrap()).await.unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    assert_eq!(items().await, 0);

    su_done(&agent, &a.id, SuStepResult::Accepted).await;
    assert_eq!(items().await, 1);
    // a second report changes nothing
    su_done(&agent, &a.id, SuStepResult::Rejected).await;
    assert_eq!(items().await, 1);
}

#[tokio::test]
async fn ssh_su_without_a_password_item_runs_when_su_asks_for_none_and_fails_clearly_otherwise() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-2").await;
    // su asks for nothing (su from root, pam_wheel trust): works without an item
    let t = spawn_su(&agent, su_spec(), "root", "echo as-root").await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else { panic!() };
    assert_eq!(command, "ssh-su web1 --su root echo as-root");
    assert!(context.as_deref().unwrap().contains("su password: none in the vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));
    // su asks for a password but there is no item: a clear error, nothing typed
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let t = spawn_su(&agent, su_spec(), "root", "echo as-root").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let e = t.await.unwrap().unwrap_err().to_string();
    assert!(e.contains("su asked for a password") && e.contains("`root`"), "{e}");
    assert!(
        std::fs::read_to_string(stub().join("su-received")).map_or(true, |s| s.is_empty()),
        "nothing was typed"
    );
}

#[tokio::test]
async fn ssh_su_with_a_wrong_password_reports_su_failure_and_never_retries() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), "something-else").unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root su", "root", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-3").await;
    // su fails on its own: exit code and its message come back, the output stays clean
    let t = spawn_su(&agent, su_spec(), "root", "echo never").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 1);
    assert!(o.stderr.contains("Authentication failure"), "{o:?}");
    assert!(!o.stdout.contains("never") && !format!("{o:?}").contains(SU_PW));
    // su asks again: the run is stopped, the password is typed once only
    std::fs::write(stub().join("su-retry"), "").unwrap();
    let t = spawn_su(&agent, su_spec(), "root", "echo never").await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let e = t.await.unwrap().unwrap_err().to_string();
    assert!(e.contains("did not accept the password") && !e.contains(SU_PW), "{e}");
}

#[tokio::test]
async fn the_su_password_is_released_once_to_the_owner_after_the_approval_only() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root su", "root", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-4").await;
    let other = h.agent(&approver, "su-5").await;
    let open = |c: &Client| {
        let c = c.clone();
        async move {
            c.ssh_exec_open(sesa_client::SshExecOpenParams {
                key: None,
                command: "ssh-su web1 --su root id".into(),
                hostname: Some("web1.example.org".into()),
                port: Some(22),
                user: Some("root".into()),
                name: Some("web1".into()),
                wait: true,
                local_agent: true,
                delivery: None,
                route: Vec::new(),
                via_proxy_command: false,
                forward_agent: false,
                shell: None,
                wraps_secrets: false,
                session_template: None,
            })
            .await
            .unwrap()
        }
    };
    let sesa_client::SshExecOpen::Open(a) = open(&agent).await else { panic!() };
    assert_eq!(a.su_user.as_deref(), Some("root"));
    assert_eq!(a.su_password_item.as_deref(), Some("web1 root su"));
    // not approved yet
    assert!(agent.ssh_exec_su_password(a.id.clone()).await.is_err());
    let approved = a.command.clone().unwrap();
    let a2 = agent.clone();
    let c2 = approved.clone();
    let t =
        tokio::spawn(
            async move { a2.capture_command_blocking(c2, None, Vec::new(), "r".into()).await },
        );
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    t.await.unwrap().unwrap();
    // another agent never gets it
    assert!(other.ssh_exec_su_password(a.id.clone()).await.is_err());
    // the owner gets it once
    let pw = agent.ssh_exec_su_password(a.id.clone()).await.unwrap();
    assert_eq!(pw.expose(), SU_PW);
    assert!(agent.ssh_exec_su_password(a.id.clone()).await.is_err());
    // the ssh password path is separate and has no su password for it
    assert!(agent.ssh_exec_password(a.id.clone()).await.is_err());
}

/// Route a of the S1 review: an agent process that holds a token and talks to the daemon itself
/// (it is not the installed `sesa` client) never gets the su password, also not after the
/// approval and not as the announcing agent.
#[tokio::test]
async fn the_su_password_is_only_released_to_the_installed_sesa_client() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    // the daemon trusts another executable than this (the agent's) process
    let h = H::start_with_su_client(f.clone(), Some("/bin/sh".into())).await;
    add_login(&f, "web1 root su", "root", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let agent = h.agent(&approver, "su-gate").await;
    // S1b review: refused at the announcement, before the user is asked, naming the remedy
    let e = agent
        .ssh_exec_open(sesa_client::SshExecOpenParams {
            key: None,
            command: "ssh-su web1 --su root id".into(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: Some("web1".into()),
            wait: true,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: false,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("not the installed sesa client") && e.contains("restart the agent session"),
        "{e}"
    );
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(!audit.contains(SU_PW));
}

/// S1b review: a locked account or a backend error does not burn the one-time release.
#[tokio::test]
async fn a_failed_su_password_read_does_not_spend_the_one_time_release() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root su", "root", SU_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-retry").await;
    let sesa_client::SshExecOpen::Open(a) = agent
        .ssh_exec_open(sesa_client::SshExecOpenParams {
            key: None,
            command: "ssh-su web1 --su root id".into(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: Some("web1".into()),
            wait: true,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: false,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let approved = a.command.clone().unwrap();
    let a2 = agent.clone();
    let t = tokio::spawn(async move {
        a2.capture_command_blocking(approved, None, Vec::new(), "r".into()).await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    t.await.unwrap().unwrap();
    f.backend(&AccountId::new("alice"))
        .expect("backend")
        .fail_next(sesa_backend::BackendError::NotFound);
    assert!(agent.ssh_exec_su_password(a.id.clone()).await.is_err());
    let pw = agent.ssh_exec_su_password(a.id.clone()).await.unwrap();
    assert_eq!(pw.expose(), SU_PW);
    assert!(agent.ssh_exec_su_password(a.id.clone()).await.is_err());
}

#[tokio::test]
async fn ssh_su_grants_cover_one_host_and_su_user_and_never_cross_ssh() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-6").await;
    let t = spawn_su(&agent, su_spec(), "root", "echo one").await;
    // "this host": ssh-su web1 --su root *
    let p = approve_next(
        &approver,
        &mut events,
        GrantDuration::For(3600),
        Some("ssh-su web1 --su root *"),
    )
    .await;
    let PendingKind::CaptureCommand { command, .. } = &p.kind else { panic!() };
    assert_eq!(command, "ssh-su web1 --su root echo one");
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // covered: another command, same host and su user
    let ExecResult::Ran(o) = sesa_client::ssh_exec::ssh_su_exec(
        &agent,
        su_spec(),
        target("web1", None),
        "root".into(),
        "echo two".into(),
    )
    .await
    .unwrap() else {
        panic!("not covered")
    };
    assert_eq!(o.stdout, "two\n");
    // not covered: another su user, another host, and plain ssh_exec of the same text
    for (host, su, cmd) in [("web1", "postgres", "echo two"), ("web2", "root", "echo two")] {
        let mut s = su_spec();
        s.wait = false;
        let r = sesa_client::ssh_exec::ssh_su_exec(
            &agent,
            s,
            target(host, None),
            su.into(),
            cmd.into(),
        )
        .await
        .unwrap();
        assert!(matches!(r, ExecResult::Pending { .. }), "{host} {su}: {r:?}");
    }
    let mut s = spec_plain();
    s.wait = false;
    let r = ssh_exec(&agent, s, target("web1", None), "echo two".into()).await.unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
}

#[tokio::test]
async fn ssh_exec_refuses_su_and_sudo_and_ssh_su_takes_no_pty() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "su-7").await;
    for cmd in
        ["sudo systemctl restart x", "su - root -c id", "cd /x && sudo ls", "sh -c 'sudo id'"]
    {
        let e = ssh_exec(&agent, spec_plain(), target("web1", None), cmd.into())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("ssh_su_exec"), "{cmd}: {e}");
    }
    assert!(runs().is_empty(), "ssh was not run");
    // names that merely contain su are fine
    for ok in ["grep su /etc/passwd", "systemctl status sudo", "echo pseudo"] {
        assert!(sesa_client::ssh_exec::remote_privilege_switch(ok).is_none(), "{ok}");
    }
    // ssh_su_exec: no pty, no capture, bad user names
    let mut pty = spec_plain();
    pty.pty = true;
    let e = sesa_client::ssh_exec::ssh_su_exec(
        &agent,
        pty,
        target("web1", None),
        "root".into(),
        "id".into(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(e.contains("capture or --pty"), "{e}");
    for bad in ["", "-x", "a b", "a;b"] {
        let e = sesa_client::ssh_exec::ssh_su_exec(
            &agent,
            spec_plain(),
            target("web1", None),
            bad.into(),
            "id".into(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("invalid su_user"), "{bad:?}: {e}");
    }
    assert!(runs().is_empty());
}

// ---------------------------------------------------------------- ssh + su with secrets (S1b)

fn su_secret_spec_with_file(tpl: &std::path::Path) -> ExecSpec {
    let mut spec = spec_secret();
    spec.render = vec![sesa_render::RenderSpec { template: tpl.to_path_buf(), target: None }];
    spec
}

fn su_reset() {
    clear_runs();
    for f in ["setfacl-log", "setfacl-fail", "clean-fail", "su-pw", "su-received"] {
        let _ = std::fs::remove_file(stub().join(f));
    }
}

#[tokio::test]
async fn ssh_su_secrets_and_files_travel_in_a_private_directory_and_never_through_the_pty() {
    stub();
    let _serial = serial().await;
    su_reset();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-s1").await;
    let tmp = tempfile::tempdir().unwrap();
    let tpl = tmp.path().join("app.conf");
    std::fs::write(&tpl, "db_password={{ DB_PASS }}\nmode=prod\n").unwrap();
    let rec = stub().join("su-recorded");
    let cmd = format!(
        "echo \"$SESA_FILES\" > {rec}; cp {{{{file:app.conf}}}} {rec}.copy; {STAT_MODE} {{{{file:app.conf}}}}; echo \"pw=$DB_PASS\"; env | grep -c '^DB_PASS='",
        rec = rec.display()
    );
    let a = agent.clone();
    let (spec, c2) = (su_secret_spec_with_file(&tpl), cmd.clone());
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(&a, spec, target("web1", None), "postgres".into(), c2)
            .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::Access { command, context, .. } = &p.kind else { panic!("{:?}", p.kind) };
    assert_eq!(command.as_deref(), Some(format!("ssh-su web1 --su postgres {cmd}").as_str()));
    let c = context.as_deref().unwrap();
    assert!(
        c.contains("secrets delivered to postgres through a private remote directory (ACL"),
        "{c}"
    );
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{}{}", o.stdout, o.stderr);
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(lines[0], "600", "{}", o.stdout);
    // the value reached the command (env var) but is masked in the output
    assert!(lines[1].starts_with("pw=") && lines[1].contains("<concealed by sesa>"), "{lines:?}");
    assert_eq!(lines[2], "1");
    assert!(!o.stdout.contains(secrets::PASSWORD) && !o.stderr.contains(secrets::PASSWORD));
    // macOS has no user tmpfs: the local staging directory is on disk, which sesa says.
    let unexpected: Vec<_> = o
        .warnings
        .iter()
        .filter(|w| !(cfg!(target_os = "macos") && w.contains("is not a tmpfs/ramfs")))
        .collect();
    assert!(unexpected.is_empty(), "{:?}", o.warnings);
    // the rendered file arrived with the real value
    let copy = std::fs::read_to_string(format!("{}.copy", rec.display())).unwrap();
    assert_eq!(copy, format!("db_password={}\nmode=prod\n", secrets::PASSWORD));
    // the private remote directory is gone
    let dir = std::fs::read_to_string(&rec).unwrap();
    assert!(!std::path::Path::new(dir.trim()).exists(), "{dir}");
    // two ssh calls: the stage without a pty, the su run with one; no value in any
    // argv, none in a local environment, none on the su terminal
    let rs = runs();
    let stage = rs.iter().find(|r| r.iter().any(|w| w.contains("sesa-stage"))).expect("stage run");
    let su =
        rs.iter().find(|r| r.iter().any(|w| w.contains(" sesa-su postgres "))).expect("su run");
    // two logins: the stage connection stays open for the run and removes the directory
    // itself, there is no third call
    let probes = rs.iter().filter(|r| r.iter().any(|w| w == sesa_ipc_facts_command())).count();
    assert_eq!(rs.len() - probes, 2, "{rs:?}");
    assert_eq!(stage[0], "-T");
    assert!(stage.iter().any(|w| w == "ServerAliveInterval=30"));
    assert_eq!(su[0], "-tt");
    for r in &rs {
        assert!(!r.join("\n").contains(secrets::PASSWORD), "value leaked into argv");
        assert!(r.iter().any(|l| l == "ENV_HAS_DB_PASS=0"));
    }
    assert!(su.iter().any(|w| w.contains(".sesa-env")), "env file is sourced inside su");
    assert!(!su.join("\n").contains("db_password"));
    let argv = std::fs::read_to_string(stub().join("su-argv")).unwrap();
    assert!(!argv.contains(secrets::PASSWORD));
    assert!(!stub().join("su-received").exists(), "nothing was typed into su");
    // the ACL names the su user for the directory and each file, nobody else
    let acl = std::fs::read_to_string(stub().join("setfacl-log")).unwrap();
    let l: Vec<&str> = acl.lines().collect();
    assert_eq!(l.len(), 4, "{acl}");
    assert!(l[0].starts_with("-b /"), "{acl}");
    assert!(l[1].starts_with("-m u:postgres:rx /"), "{acl}");
    assert!(l[2..].iter().all(|x| x.starts_with("-m u:postgres:r /")), "{acl}");
    // audit: reported note, never the value
    let ev = h.daemon.audit_tail(1000);
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains(secrets::PASSWORD));
    assert!(ev.iter().any(|e| {
        e.kind == sesa_core::model::AuditKind::SshSuExec
            && e.detail.as_deref().is_some_and(|d| {
                d.contains("event=done") && d.contains("note=su_secrets=staged cleanup=ok")
            })
    }));
    for f in ["", ".copy"] {
        let _ = std::fs::remove_file(format!("{}{f}", rec.display()));
    }
}

#[tokio::test]
async fn ssh_su_secrets_for_a_non_root_user_are_refused_when_the_acl_cannot_be_set() {
    stub();
    let _serial = serial().await;
    su_reset();
    std::fs::write(stub().join("setfacl-fail"), "").unwrap();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-s2").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(
            &a,
            spec_secret(),
            target("web1", None),
            "postgres".into(),
            "echo ran > /tmp/sesa-never-ran-su-s2".into(),
        )
        .await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let e = t.await.unwrap().unwrap_err().to_string();
    assert!(e.contains("cannot deliver the secrets") && e.contains("setfacl failed"), "{e}");
    // no su run happened; chmod o+r style fallbacks do not exist
    assert!(runs().iter().all(|r| r[0] != "-tt"), "{:?}", runs());
    assert!(!std::path::Path::new("/tmp/sesa-never-ran-su-s2").exists());
    // root needs no ACL at all: the same failing setfacl does not matter
    let a = agent.clone();
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(
            &a,
            spec_secret(),
            target("web1", None),
            "root".into(),
            "echo \"v=$DB_PASS\"".into(),
        )
        .await
    });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::Access { context, .. } = &p.kind else { panic!("{:?}", p.kind) };
    assert!(
        context
            .as_deref()
            .unwrap()
            .contains("private remote directory of the ssh user (root reads it anyway)"),
        "{context:?}"
    );
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("v=<concealed by sesa>"), "{}", o.stdout);
    assert!(
        !stub().join("setfacl-log").exists()
            || std::fs::read_to_string(stub().join("setfacl-log")).unwrap().lines().count() == 1
    );
    su_reset();
}

#[tokio::test]
async fn ssh_su_secret_directory_is_removed_after_failure_and_timeout_and_a_failed_cleanup_is_reported()
 {
    stub();
    let _serial = serial().await;
    su_reset();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "su-s3").await;
    let rec = stub().join("su-dir-rec");
    // 1. the command fails: exit code passes through, the directory is removed
    let a = agent.clone();
    let c = format!("echo \"$SESA_FILES\" > {}; exit 3", rec.display());
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(
            &a,
            spec_secret(),
            target("web1", None),
            "root".into(),
            c,
        )
        .await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 3);
    let dir = std::fs::read_to_string(&rec).unwrap();
    assert!(!std::path::Path::new(dir.trim()).exists(), "{dir}");
    // 2. timeout: the run is killed, the directory still removed
    let a = agent.clone();
    let c = format!("echo \"$SESA_FILES\" > {}; sleep 30", rec.display());
    let mut spec = spec_secret();
    spec.timeout = Some(Duration::from_secs(1));
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(&a, spec, target("web1", None), "root".into(), c).await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert!(o.timed_out);
    let dir = std::fs::read_to_string(&rec).unwrap();
    assert!(!std::path::Path::new(dir.trim()).exists(), "{dir}");
    // 3. the cleanup call fails: warning in the result, reported in the audit; the stub left
    // the directory (removed here)
    std::fs::write(stub().join("clean-fail"), "").unwrap();
    let a = agent.clone();
    let c = format!("echo \"$SESA_FILES\" > {}", rec.display());
    let t = tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_su_exec(
            &a,
            spec_secret(),
            target("web1", None),
            "root".into(),
            c,
        )
        .await
    });
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert!(
        o.warnings.iter().any(|w| w.contains("could not be removed") && w.contains("stub failure")),
        "{:?}",
        o.warnings
    );
    let dir = std::fs::read_to_string(&rec).unwrap();
    assert!(std::path::Path::new(dir.trim()).exists());
    let _ = std::fs::remove_dir_all(dir.trim());
    let ev = h.daemon.audit_tail(1000);
    assert!(ev.iter().any(|e| e.detail.as_deref().is_some_and(|d| {
        d.contains("event=done") && d.contains("note=su_secrets=staged cleanup=failed")
    })));
    let _ = std::fs::remove_file(&rec);
    su_reset();
}

// ---------------------------------------------------------------- jump hosts (J1)

/// `ssh -G` of the stub for `host`.
fn stub_g(host: &str, text: &str) {
    std::fs::write(stub().join(format!("g-{host}")), text).unwrap();
}

fn jump_target(host: &str, jump: &[&str]) -> SshTarget {
    SshTarget {
        host: host.into(),
        jump: jump.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    }
}

/// Spawns `ssh_exec` and approves the next `n` requests (once each); returns the approvals and
/// the result.
async fn run_routed(
    agent: &Client,
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    target: SshTarget,
    cmd: &str,
    n: usize,
) -> (Vec<sesa_client::proto::PendingApproval>, ExecResult) {
    let (a, c) = (agent.clone(), cmd.to_owned());
    let mut t = tokio::spawn(async move { ssh_exec(&a, spec_plain(), target, c).await });
    let mut ps = Vec::new();
    for _ in 0..n {
        tokio::select! {
            p = approve_next(approver, events, GrantDuration::Once, None) => ps.push(p),
            r = &mut t => panic!("ssh_exec ended before the approval: {:?}", r.unwrap()),
        }
    }
    let r = tokio::time::timeout(Duration::from_secs(30), t)
        .await
        .expect("finished")
        .unwrap()
        .expect("ssh_exec");
    (ps, r)
}

fn command_of(p: &sesa_client::proto::PendingApproval) -> String {
    match &p.kind {
        PendingKind::CaptureCommand { command, .. } => command.clone(),
        PendingKind::Access { command: Some(c), .. } => c.clone(),
        k => panic!("{k:?}"),
    }
}

#[tokio::test]
async fn a_route_is_approved_with_its_hops_and_the_destination_key_is_learned_through_it() {
    stub();
    let _serial = serial().await;
    stub_g("bastion", "host bastion\nuser ops\nhostname bastion.example.org\nport 22\n");
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-jump-1").await;
    // 1st call: the bastion is scanned (first contact), the destination is behind it and
    // unknown: its key is discovered through the route first (approval 1), then the real
    // command is approved with the learned key as the first contact (approval 2)
    let (ps, r) =
        run_routed(&agent, &approver, &mut events, jump_target("web1", &["bastion"]), "echo hi", 2)
            .await;
    assert_eq!(
        command_of(&ps[0]),
        "ssh -J bastion web1 # sesa: learn the host key only, nothing is run on the host"
    );
    let c1 = context_of(&ps[0]);
    assert!(c1.contains("route: bastion \u{2192} web1.example.org (host key discovery)"), "{c1}");
    assert!(c1.contains("jump host 1 (bastion): key: local ssh-agent"), "{c1}");
    assert!(c1.contains("jump host 1 host key: new host bastion (bastion.example.org:22)"), "{c1}");
    assert_eq!(command_of(&ps[1]), "ssh -J bastion web1 echo hi");
    let c2 = context_of(&ps[1]);
    assert!(c2.contains("route: bastion \u{2192} web1.example.org"), "{c2}");
    assert!(!c2.contains("host key discovery"), "{c2}");
    assert!(
        c2.contains("new host web1 (web1.example.org:22)")
            && c2.contains("reported by the client through the route"),
        "{c2}"
    );
    // the bastion is known by now: it is no first contact any more
    assert!(!c2.contains("jump host 1 host key: new host bastion"), "{c2}");
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert_eq!(o.stdout.trim(), "hi", "{:?}", o.stderr);
    // both hosts are in the inventory; the destination remembers its route
    let hosts = approver.hosts_list(None).await.unwrap();
    let by =
        |n: &str| hosts.iter().find(|x| x.name == n).unwrap_or_else(|| panic!("{n}: {hosts:?}"));
    assert_eq!(by("bastion").via, None);
    assert_eq!(by("bastion").hostname, "bastion.example.org");
    assert_eq!(by("web1").via.as_deref(), Some("bastion"));
    // the argv: the destination's ssh has the nested hardened ProxyCommand of the bastion with
    // ITS known_hosts file, `-W` to the destination, and its own file for the destination
    let r = runs();
    let real = r.iter().find(|run| run.iter().any(|w| w == "echo hi")).expect("the command run");
    let pc = real
        .iter()
        .find_map(|w| w.strip_prefix("ProxyCommand="))
        .unwrap_or_else(|| panic!("no ProxyCommand: {real:?}"));
    for want in [
        "-W web1.example.org:22",
        "BatchMode=yes",
        "ClearAllForwardings=yes",
        "ControlMaster=no",
        "ForwardAgent=no",
        "StrictHostKeyChecking=yes",
        "HostKeyAlias=bastion.example.org",
        "ProxyCommand=none",
        "-l ops",
    ] {
        assert!(pc.contains(want), "{want} missing in {pc}");
    }
    let hop_kh = pc
        .split_whitespace()
        .find_map(|w| w.strip_prefix("UserKnownHostsFile="))
        .expect("the hop's known_hosts file");
    let own_kh = real
        .iter()
        .find_map(|w| w.strip_prefix("UserKnownHostsFile="))
        .expect("the destination's known_hosts file");
    assert_ne!(hop_kh, own_kh);
    assert!(real.iter().any(|w| w == "HostKeyAlias=web1.example.org"));
    // everything of the run is removed afterwards
    assert!(!std::path::Path::new(hop_kh).exists());
    // the discovery connected with accept-new into a temporary file and never authenticated
    let disc = r
        .iter()
        .find(|run| run.iter().any(|w| w == "StrictHostKeyChecking=accept-new"))
        .expect("the discovery run");
    assert!(disc.iter().any(|w| w == "PreferredAuthentications=none"));
    assert!(disc.iter().any(|w| w == "HostKeyAlias=web1.example.org"));
    assert!(disc.iter().any(|w| w.starts_with("ProxyCommand=")));
    // 2nd call without `jump`: the inventory remembers the route and the approval names it
    let (ps, r) =
        run_routed(&agent, &approver, &mut events, target("web1", None), "echo again", 1).await;
    assert_eq!(command_of(&ps[0]), "ssh -J bastion web1 echo again");
    assert!(matches!(r, ExecResult::Ran(_)));
}

#[tokio::test]
async fn a_proxy_jump_of_the_ssh_config_becomes_a_hardened_route() {
    stub();
    let _serial = serial().await;
    stub_g("bastion", "host bastion\nuser ops\nhostname bastion.example.org\nport 22\n");
    stub_g("web1", "host web1\nuser root\nhostname web1.example.org\nport 22\nproxyjump bastion\n");
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-jump-2").await;
    let (ps, r) =
        run_routed(&agent, &approver, &mut events, target("web1", None), "echo hi", 2).await;
    assert!(command_of(&ps[0]).starts_with("ssh -J bastion web1 # sesa"));
    assert_eq!(command_of(&ps[1]), "ssh -J bastion web1 echo hi");
    assert!(matches!(r, ExecResult::Ran(_)));
    // an explicit jump overrides the configuration's
    let (ps, _) = run_routed(
        &agent,
        &approver,
        &mut events,
        jump_target("web1", &["bastion"]),
        "echo again",
        1,
    )
    .await;
    assert_eq!(command_of(&ps[0]), "ssh -J bastion web1 echo again");
}

#[tokio::test]
async fn a_proxy_command_of_the_ssh_config_stays_unhardened_and_is_named_in_the_approval() {
    stub();
    let _serial = serial().await;
    stub_g(
        "web1",
        "host web1\nuser root\nhostname web1.example.org\nport 22\nproxycommand nc %h %p\n",
    );
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-jump-3").await;
    let (ps, r) =
        run_routed(&agent, &approver, &mut events, target("web1", None), "echo hi", 1).await;
    assert_eq!(command_of(&ps[0]), "ssh web1 echo hi");
    assert!(
        context_of(&ps[0]).contains("through a ProxyCommand of the ssh configuration"),
        "{}",
        context_of(&ps[0])
    );
    assert!(matches!(r, ExecResult::Ran(_)));
    // no sesa-built route: no ProxyCommand option of ours
    let r = runs();
    assert!(r[0].iter().all(|w| !w.starts_with("ProxyCommand=")));
}

#[tokio::test]
async fn hostile_or_too_many_jump_hosts_are_refused_before_anything_happens() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "ssh-jump-4").await;
    for bad in [
        vec!["-oProxyCommand=x"],
        vec!["a b"],
        vec!["a,b"],
        vec!["a;b"],
        vec!["a%h"],
        vec!["a", "b", "c", "d"],
        vec![""],
    ] {
        let e = ssh_exec(&agent, spec_plain(), jump_target("web1", &bad), "id".into())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("jump") || e.contains("at most"), "{bad:?}: {e}");
    }
    assert!(runs().is_empty());
    assert!(
        h.daemon
            .audit_tail(1000)
            .iter()
            .all(|e| { e.detail.as_deref().is_none_or(|d| !d.contains("event=done")) })
    );
}

#[tokio::test]
async fn an_announced_route_cannot_claim_a_login_marker() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "ssh-jump-5").await;
    for cmd in [
        "ssh -J bastion~i=SHA256:abc web1 uptime",
        "ssh -J bastion~pw=6f2b0d9c-0000-4000-8000-000000000000 web1 uptime",
        "ssh -J a,b,c,d web1 uptime",
        "ssh -J bastion -i SHA256:abc web1 uptime",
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
                delivery: None,
                route: vec![sesa_client::proto::RouteHop {
                    name: "bastion".into(),
                    hostname: "bastion.example.org".into(),
                    port: 22,
                    user: None,
                }],
                via_proxy_command: false,
                forward_agent: false,
                shell: None,
                wraps_secrets: false,
                session_template: None,
            })
            .await;
        assert!(r.is_err(), "{cmd}: {r:?}");
    }
    // a route that does not match the announced -J tokens is refused too
    let r = agent
        .ssh_exec_open(sesa_client::SshExecOpenParams {
            key: None,
            command: "ssh -J bastion web1 uptime".into(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: Some("web1".into()),
            wait: true,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: false,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await;
    assert!(r.is_err(), "{r:?}");
}

#[tokio::test]
async fn a_hop_has_its_own_askpass_socket_that_answers_only_for_its_own_host() {
    stub();
    if !python_ok() {
        return;
    }
    let _serial = serial().await;
    stub_g("bastion", "host bastion\nuser ops\nhostname bastion.example.org\nport 22\n");
    std::fs::write(stub().join("ask-hop"), "").unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "bastion login", "ops", "hop-pw-1", "ssh://bastion.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-jump-6").await;
    let (a, t) = (agent.clone(), jump_target("web1", &["bastion"]));
    let mut j = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), t, "echo hi".into(), askpass_opts()).await
    });
    let mut cmds = Vec::new();
    for _ in 0..2 {
        tokio::select! {
            p = approve_next(&approver, &mut events, GrantDuration::Once, None) => cmds.push(p),
            r = &mut j => panic!("ended early: {:?}", r.unwrap()),
        }
    }
    // the hop's login is a password: the approved string names the item, never a value
    let c = command_of(&cmds[1]);
    assert!(c.starts_with("ssh -J bastion~pw=") && c.ends_with(" web1 echo hi"), "{c}");
    assert!(
        context_of(&cmds[1]).contains("jump host 1 (bastion): password: bastion login"),
        "{}",
        context_of(&cmds[1])
    );
    assert!(matches!(j.await.unwrap().unwrap(), ExecResult::Ran(_)));
    // the hop's socket answered its own prompt, and refused the destination's
    let own = run_file(".hop-own").expect("own prompt answered");
    assert_eq!(own.trim(), "hop-pw-1");
    let other_err = run_file(".hop-other-err").unwrap_or_default();
    assert!(other_err.contains("another host"), "{other_err:?}");
    assert!(run_file(".hop-other").unwrap_or_default().trim().is_empty());
    // the destination's own environment carries no askpass socket (it logs in with the agent)
    let r = runs();
    let real = r.iter().find(|x| x.iter().any(|w| w == "echo hi")).unwrap();
    let pc = real.iter().find_map(|w| w.strip_prefix("ProxyCommand=")).unwrap();
    assert_eq!(pc.matches("SESA_ASKPASS_SOCKET=").count(), 1, "{pc}");
    assert!(pc.contains("BatchMode=no"), "{pc}");
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    assert!(audit.contains("event=password outcome=served kind=password"), "{audit}");
    assert!(!audit.contains("hop-pw-1"));
}

// ---------------------------------------------------------------- agent forwarding (F1)

#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "sesa creates the socket with exactly this suffix"
)]
#[tokio::test]
async fn forward_agent_puts_the_daemons_socket_on_the_destination_only() {
    stub();
    let _serial = serial().await;
    clear_runs();
    let key =
        PrivateKey::random(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), Algorithm::Ed25519)
            .unwrap();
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
    let agent = h.agent(&approver, "ssh-fwd-1").await;
    let fp = key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string();
    // forwarding: the approved string carries the daemon's `-A`, the approver is told
    let mut tgt = target("web1", Some("deploy key"));
    tgt.forward_agent = true;
    let (ps, r) = run_routed(&agent, &approver, &mut events, tgt, "echo fwd", 1).await;
    assert_eq!(command_of(&ps[0]), format!("ssh -A -i {fp} web1 echo fwd"));
    assert!(
        context_of(&ps[0]).contains("agent forwarding: sesa agent (each signature needs approval)"),
        "{}",
        context_of(&ps[0])
    );
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert_eq!(o.stdout.trim(), "fwd", "{:?}", o.stderr);
    let run = &runs()[0];
    let fwd: Vec<&String> = run.iter().filter(|w| w.starts_with("ForwardAgent=")).collect();
    assert_eq!(fwd.len(), 1, "{run:?}");
    let path = fwd[0].strip_prefix("ForwardAgent=").unwrap();
    assert!(path.starts_with('/') && path.ends_with(".sock"), "{path}");
    assert!(run.iter().any(|w| w == "FORWARD_SOCKET_EXISTS"), "{run:?}");
    // the one-shot login socket is a different one, and port forwards stay cleared
    let login = run.iter().find_map(|w| w.strip_prefix("IdentityAgent=")).unwrap();
    assert_ne!(login, path);
    assert!(run.iter().any(|w| w == "ClearAllForwardings=yes"), "{run:?}");
    // the socket is gone with the run
    assert!(!std::path::Path::new(path).exists());
    // without forward_agent: `ForwardAgent=no`, no marker; a grant for the one does not cover
    // the other (different approved strings)
    clear_runs();
    let (ps, r) = run_routed(
        &agent,
        &approver,
        &mut events,
        target("web1", Some("deploy key")),
        "echo plain",
        1,
    )
    .await;
    assert_eq!(command_of(&ps[0]), format!("ssh -i {fp} web1 echo plain"));
    assert!(!context_of(&ps[0]).contains("agent forwarding"));
    assert!(matches!(r, ExecResult::Ran(_)));
    let run = &runs()[0];
    assert!(run.iter().any(|w| w == "ForwardAgent=no"), "{run:?}");
    assert!(!run.iter().any(|w| w.starts_with("ForwardAgent=/")), "{run:?}");
    // the inventory remembers that the host was used with forwarding
    let hosts = approver.hosts_list(None).await.unwrap();
    let web1 = hosts.iter().find(|x| x.name == "web1").unwrap();
    assert!(web1.forward_agent_used.is_some(), "{web1:?}");
}

/// Runs `ssh_exec` and approves it; returns the approved string and the result.
async fn exec_approved(
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    agent: &Client,
    spec: ExecSpec,
    t: SshTarget,
    command: &str,
) -> (String, sesa_client::exec::ExecOutcome) {
    let (a, c) = (agent.clone(), command.to_owned());
    let task = tokio::spawn(async move { ssh_exec(&a, spec, t, c).await });
    let p = approve_next(approver, events, GrantDuration::Once, None).await;
    let approved = match p.kind {
        PendingKind::CaptureCommand { command, .. } => command,
        PendingKind::Access { command: Some(c), .. } => c,
        k => panic!("{k:?}"),
    };
    let ExecResult::Ran(o) = task.await.unwrap().unwrap() else { panic!("not run") };
    (approved, *o)
}

/// R1: a host whose probe shows `cmd` gets the PowerShell wrapper and the `--shell` marker.
#[tokio::test]
async fn a_detected_windows_shell_gets_the_powershell_wrapper_and_the_marker() {
    stub();
    let _serial = serial().await;
    clear_runs();
    std::fs::write(stub().join("facts-cmd"), "").unwrap();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-win").await;
    let with = |shell| SshTarget { shell, ..target("web1", None) };
    // first contact: the shell is not known yet; a requested one without secrets does not
    // relabel the command, which the login shell runs as it is
    let (approved, _) = exec_approved(
        &approver,
        &mut events,
        &agent,
        spec_plain(),
        with(Some(RemoteShell::Powershell)),
        "echo hi",
    )
    .await;
    assert_eq!(approved, "ssh web1 echo hi");
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].facts.as_ref().and_then(|f| f.shell), Some(RemoteShell::Cmd));
    // with a secret the detected shell applies
    clear_runs();
    let (approved, o) =
        exec_approved(&approver, &mut events, &agent, spec_secret(), with(None), "echo %DB_PASS%")
            .await;
    assert_eq!(approved, "ssh --shell cmd web1 echo %DB_PASS%");
    assert_eq!(o.stdout.trim(), "ran-powershell");
    let r = runs()[0].join("\n");
    assert!(r.contains("\npowershell -NoProfile") && !r.contains(secrets::PASSWORD));
    let stdin = std::fs::read_to_string(stub().join("ps-stdin")).unwrap();
    // the script first, then the protocol
    let (script, protocol) = stdin.split_once('\n').unwrap();
    assert!(!script.contains(secrets::PASSWORD) && !script.starts_with("DB_PASS="));
    assert!(protocol.starts_with("DB_PASS=") && protocol.ends_with("\n.\n"), "{stdin}");
    // an explicit shell wins over the detected one
    let (approved, _) = exec_approved(
        &approver,
        &mut events,
        &agent,
        spec_secret(),
        with(Some(RemoteShell::Powershell)),
        "$env:DB_PASS",
    )
    .await;
    assert_eq!(approved, "ssh --shell powershell web1 $env:DB_PASS");
    // no su on Windows, whether asked for or detected
    for shell in [None, Some(RemoteShell::Cmd)] {
        let e = sesa_client::ssh_exec::ssh_su_exec(
            &agent,
            su_spec(),
            with(shell),
            "root".into(),
            "id".into(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("no su on Windows"), "{e}");
    }
}

/// R1: a failed POSIX-wrapper run whose errors look like Windows says what to do.
#[tokio::test]
async fn a_failed_posix_wrapper_on_windows_hints_at_the_shell() {
    stub();
    let _serial = serial().await;
    clear_runs();
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-hint").await;
    let (approved, o) = exec_approved(
        &approver,
        &mut events,
        &agent,
        spec_secret(),
        target("web1", None),
        "echo \"'sh' is not recognized as a command\" >&2; exit 1",
    )
    .await;
    assert!(approved.starts_with("ssh web1 "), "{approved}");
    assert!(o.warnings.iter().any(|w| w.contains("pass shell")), "{:?}", o.warnings);
}

// ---------------------------------------------------------------- device sessions (D1, ADR 0045)

/// Not a real password: the dummy enable password of the simulated switch.
const ENABLE_PW: &str = "dummy-enable-pw-one";

fn device_on(enable_pw: Option<&str>) {
    std::fs::write(stub().join("device-on"), "").unwrap();
    if let Some(pw) = enable_pw {
        std::fs::write(stub().join("device-enable-pw"), pw).unwrap();
    }
}

fn device_lines(file: &str) -> Vec<String> {
    std::fs::read_to_string(stub().join(file))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn device_typed() -> Vec<String> {
    device_lines("device-typed")
}

fn device_received() -> Vec<String> {
    device_lines("device-received")
}

fn ios() -> sesa_client::ssh_exec::SessionSource {
    sesa_client::ssh_exec::SessionSource::Profile("cisco-ios".into())
}

#[expect(clippy::unused_async, reason = "awaited like the other helpers")]
async fn spawn_session(
    agent: &Client,
    spec: ExecSpec,
    t: SshTarget,
    source: sesa_client::ssh_exec::SessionSource,
    commands: &[&str],
    opts: SshOptions,
) -> tokio::task::JoinHandle<Result<ExecResult, sesa_client::exec::ExecError>> {
    let a = agent.clone();
    let c: Vec<String> = commands.iter().map(ToString::to_string).collect();
    tokio::spawn(async move {
        sesa_client::ssh_exec::ssh_session_with(&a, spec, t, source, c, opts).await
    })
}

#[tokio::test]
async fn a_device_session_types_the_enable_password_once_and_returns_the_transcript() {
    stub();
    let _serial = serial().await;
    device_on(Some(ENABLE_PW));
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    // a login item with the user name `enable`: its password is the enable password, and it
    // is never taken for the ssh login
    add_login(&f, "sw1 enable", "enable", ENABLE_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-1").await;
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        ios(),
        &["show version", "show privilege", "show secret", "show fake prompt"],
        SshOptions::default(),
    )
    .await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let command = command_of(&p);
    assert!(
        command.starts_with("ssh-session web1 --profile cisco-ios --enable-password ")
            && command
                .ends_with(" -- show version ; show privilege ; show secret ; show fake prompt"),
        "{command}"
    );
    let info = sesa_core::model::ssh_session_info(&command).unwrap();
    assert_eq!(info.profile.as_deref(), Some("cisco-ios"));
    assert!(info.enable_password && info.commands.len() == 4);
    let c = context_of(&p);
    assert!(c.contains("device session: built-in profile cisco-ios"), "{c}");
    assert!(c.contains("enable password: sw1 enable (its password) from the vault"), "{c}");
    assert!(c.contains("local ssh-agent"), "{c}");
    assert!(!c.contains("password: sw1 enable from the vault; handed to ssh"), "{c}");
    assert!(!c.contains(ENABLE_PW));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    // the transcript starts after the setup commands and holds prompts and output
    assert!(
        o.stdout.starts_with("sw1#show version\nCisco IOS Software, Version 15.2(4)E10\n"),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("Current privilege level is 15"), "{}", o.stdout);
    assert!(!o.stdout.contains("terminal length") && !o.stdout.contains("User Access"));
    // the device printed the enable password: it is masked, also in the debug form
    assert!(o.stdout.contains("enable secret is <concealed by sesa>"), "{}", o.stdout);
    assert!(!format!("{o:?}").contains(ENABLE_PW));
    // typed: the enable step, the setup, the commands and the exit commands; the password
    // went once into the password prompt and nowhere else, although a later command printed
    // lines that look like a prompt and a password prompt
    assert_eq!(
        device_typed(),
        [
            "enable",
            "terminal length 0",
            "terminal width 511",
            "show version",
            "show privilege",
            "show secret",
            "show fake prompt",
            "end",
            "exit"
        ]
    );
    assert_eq!(device_received(), [ENABLE_PW]);
    // ssh ran with a remote terminal and WITHOUT a remote command
    let r = &runs()[0];
    assert_eq!(r[0], "-tt");
    assert_eq!(r.iter().rfind(|w| !w.starts_with("ENV_HAS")).unwrap(), "web1");
    assert!(!r.join("\n").contains(ENABLE_PW));
    // audit: kind ssh_session with the profile and the release, never the value
    let ev = h.daemon.audit_tail(1000);
    assert!(!serde_json::to_string(&ev).unwrap().contains(ENABLE_PW));
    let d = ev
        .iter()
        .find(|e| {
            e.kind == sesa_core::model::AuditKind::SshSession
                && e.detail.as_deref().is_some_and(|d| d.contains("event=done"))
        })
        .and_then(|e| e.detail.clone())
        .expect("ssh_session audit");
    assert!(
        d.contains("profile=cisco-ios")
            && d.contains("enable_password=served")
            && d.contains("exit=0"),
        "{d}"
    );
    assert!(ev.iter().any(|e| {
        e.kind == sesa_core::model::AuditKind::SshSession
            && e.detail
                .as_deref()
                .is_some_and(|d| d.contains("event=enable_password outcome=served"))
    }));
}

/// The device's own login item carries the enable password in the custom field
/// `enable_password`: the item logs in (its password, through askpass) AND supplies the enable
/// password; a user the agent names stays the ssh user.
#[tokio::test]
async fn the_enable_password_field_of_the_login_item_is_used_and_an_agent_named_user_is_kept() {
    if !python_ok() {
        return;
    }
    stub();
    let _serial = serial().await;
    device_on(Some(ENABLE_PW));
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    f.backend(&AccountId::new("alice")).expect("backend").add_item(
        MockItem::login("sw1 device", "technik", PW1)
            .with_uri("ssh://web1.example.org", None)
            .with_custom("Enable_Password", ENABLE_PW, true),
    );
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-2").await;
    let t = spawn_session(
        &agent,
        spec_plain(),
        user_target("technik"),
        ios(),
        &["show privilege"],
        askpass_opts(),
    )
    .await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let command = command_of(&p);
    assert!(command.starts_with("ssh-session --password "), "{command}");
    assert!(command.contains(" technik@web1 --profile cisco-ios --enable-password "), "{command}");
    let c = context_of(&p);
    assert!(c.contains("password: sw1 device from the vault"), "{c}");
    assert!(c.contains("enable password: sw1 device (custom field Enable_Password)"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    assert!(o.stdout.contains("Current privilege level is 15"));
    assert_eq!(device_received(), [ENABLE_PW]);
    // the login password went to ssh, the enable password to the device: never swapped
    assert_eq!(run_file(".askpass").unwrap(), PW1);
    let r = &runs()[0];
    let l = r.iter().position(|w| w == "-l").expect("-l");
    assert_eq!(r[l + 1], "technik");

    // an agent-named user that is NOT the user of the device's login item: the item is not
    // taken for the login, the named user stays, and the enable password still comes from it
    clear_runs();
    let _ = std::fs::remove_file(stub().join("device-received"));
    let t = spawn_session(
        &agent,
        spec_plain(),
        user_target("netops"),
        ios(),
        &["show privilege"],
        askpass_opts(),
    )
    .await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let command = command_of(&p);
    assert!(
        command.starts_with("ssh-session netops@web1 --profile cisco-ios --enable-password "),
        "{command}"
    );
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    let r = &runs()[0];
    let l = r.iter().position(|w| w == "-l").expect("-l");
    assert_eq!(r[l + 1], "netops");
    assert_eq!(device_received(), [ENABLE_PW]);
}

/// No item says which password is the enable password: the approver picks the item, as for
/// the su password.
#[tokio::test]
async fn the_approver_picks_the_enable_password_item_when_sesa_cannot_decide() {
    if !python_ok() {
        return;
    }
    stub();
    let _serial = serial().await;
    device_on(Some(PW1));
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "sw1 login", "ops", PW1, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-pick").await;
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        ios(),
        &["show privilege"],
        askpass_opts(),
    )
    .await;
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { candidates, targets, context, login, .. } = &pick.kind else {
        unreachable!()
    };
    assert!(*login);
    assert_eq!(targets[0].target, "ENABLE_PASSWORD");
    assert_eq!(candidates.len(), 1);
    let c = context.as_deref().unwrap();
    assert!(c.contains("enable_password") && c.contains("pick the item"), "{c}");
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(candidates[0].clone());
    d.mapping = Some("ENABLE_PASSWORD=password".into());
    approver.decide(d).await.unwrap();
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(command_of(&p).contains(" --profile cisco-ios --enable-password "));
    assert!(context_of(&p).contains("enable password: sw1 login (its password)"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    assert_eq!(device_received(), [PW1]);
}

#[tokio::test]
async fn a_wrong_or_missing_enable_password_ends_the_session_with_exit_2_and_no_retry() {
    stub();
    let _serial = serial().await;
    device_on(Some("another-dummy-enable-pw"));
    std::fs::write(stub().join("device-reprompt"), "").unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "sw1 enable", "enable", ENABLE_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-wrong").await;
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        ios(),
        &["show version"],
        SshOptions::default(),
    )
    .await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 2, "{o:?}");
    assert!(o.warnings.iter().any(|w| w.contains("second time")), "{:?}", o.warnings);
    // typed once, into the first prompt; the second prompt got nothing, no command ran
    assert_eq!(device_received(), [ENABLE_PW]);
    assert_eq!(device_typed(), ["enable"]);
    assert!(o.stdout.is_empty(), "{}", o.stdout);

    // a failure text of the profile (`% Bad secrets`) without a second prompt
    let _ = std::fs::remove_file(stub().join("device-reprompt"));
    let _ = std::fs::remove_file(stub().join("device-received"));
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        ios(),
        &["show version"],
        SshOptions::default(),
    )
    .await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 2, "{o:?}");
    assert!(o.warnings.iter().any(|w| w.contains("% Bad secrets")), "{:?}", o.warnings);
    assert_eq!(device_received(), [ENABLE_PW]);
}

#[tokio::test]
async fn a_session_without_any_login_item_runs_when_the_device_asks_for_no_password() {
    stub();
    let _serial = serial().await;
    // the device asks for an enable password, the vault has no login for the host at all
    device_on(Some(ENABLE_PW));
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-none").await;
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        ios(),
        &["show version"],
        SshOptions::default(),
    )
    .await;
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p), "ssh-session web1 --profile cisco-ios -- show version");
    assert!(context_of(&p).contains("enable password: none in the vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 2, "{o:?}");
    assert!(o.warnings.iter().any(|w| w.contains("enable_password")), "{:?}", o.warnings);
    assert!(device_received().is_empty());

    // the login is privileged already: no enable step, the session runs
    std::fs::write(stub().join("device-priv"), "").unwrap();
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        ios(),
        &["show privilege"],
        SshOptions::default(),
    )
    .await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    assert!(o.stdout.contains("privilege level is 15"));
    assert!(!device_typed().contains(&"enable".to_owned()));
    let d = h
        .daemon
        .audit_tail(1000)
        .iter()
        .rev()
        .find(|e| e.kind == sesa_core::model::AuditKind::SshSession)
        .and_then(|e| e.detail.clone())
        .unwrap();
    assert!(d.contains("enable_password=none"), "{d}");
}

/// The enable step is no `su`: with no login item for the host there is no pick, whatever the
/// ssh user is. A login that is privileged already could not answer it.
#[tokio::test]
async fn a_privileged_non_root_session_without_an_ssh_uri_gets_no_enable_pick() {
    stub();
    let _serial = serial().await;
    device_on(Some(ENABLE_PW));
    std::fs::write(stub().join("device-priv"), "").unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "enable elsewhere", "x", ENABLE_PW, "https://elsewhere.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-nouri").await;
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("netadmin@web1", None),
        ios(),
        &["show privilege"],
        SshOptions::default(),
    )
    .await;
    // the first request is the execution itself, not a pick
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(context_of(&p).contains("enable password: none in the vault"), "{}", context_of(&p));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    assert!(device_received().is_empty());
}

#[tokio::test]
async fn a_template_of_the_agent_is_shown_in_full_reviewed_and_bound_by_its_hash() {
    stub();
    let _serial = serial().await;
    device_on(Some(ENABLE_PW));
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "sw1 enable", "enable", ENABLE_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-tpl").await;
    let json = r#"{"prompt":"^sw1>\\s*$","enable":{"command":"enable","password_prompt":"^Password:\\s*$","prompt":"^sw1#\\s*$","failures":["% Bad secrets"]},"setup":["terminal length 0"],"exit":["exit"]}"#;
    let hash = sesa_core::device::Profile::from_template(json).unwrap().hash();
    let tpl = |j: &str| sesa_client::ssh_exec::SessionSource::Template(j.to_owned());
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        tpl(json),
        &["show privilege"],
        SshOptions::default(),
    )
    .await;
    // approved for "this host": the pattern binds the template hash and the enable item
    let p = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && matches!(pending.kind, PendingKind::CaptureCommand { .. })
            {
                break *pending;
            }
        }
    })
    .await
    .unwrap();
    let command = command_of(&p);
    assert!(
        command.starts_with(&format!("ssh-session web1 --template {hash} --enable-password ")),
        "{command}"
    );
    let c = context_of(&p);
    for part in [
        "TEMPLATE written by the agent",
        hash.as_str(),
        r"template: prompt pattern: ^sw1>\s*$",
        r"template: enable password is typed when the last line matches: ^Password:\s*$",
        "template: enable command: enable",
        "template: setup commands: terminal length 0",
        "template: exit commands: exit",
        "enable password: sw1 enable (its password)",
    ] {
        assert!(c.contains(part), "{part}: {c}");
    }
    let codes: Vec<&str> = p.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"session_template"), "{codes:?}");
    assert!(codes.contains(&"session_template_enable"), "{codes:?}");
    let mut d = DecideParams::deny(p.id);
    d.approve = true;
    d.duration = GrantDuration::For(3600);
    d.command_pattern = sesa_core::model::ssh_host_pattern(&command);
    assert!(
        d.command_pattern.as_deref().is_some_and(|x| x.contains(&hash) && x.ends_with(" -- *"))
    );
    approver.decide(d).await.unwrap();
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    assert!(o.stdout.contains("privilege level is 15"));
    assert_eq!(device_typed(), ["enable", "terminal length 0", "show privilege", "exit"]);

    // the same template again: covered by the grant, no new approval
    let t = spawn_session(
        &agent,
        spec_plain(),
        target("web1", None),
        tpl(json),
        &["show version"],
        SshOptions::default(),
    )
    .await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");

    // a changed template (another exit command) has another hash: a new approval is needed;
    // a built-in profile is not covered by the template's grant either
    let changed = json.replace(r#""exit":["exit"]"#, r#""exit":["end","exit"]"#);
    for src in [tpl(&changed), ios()] {
        let mut s = spec_plain();
        s.wait = false;
        let t = spawn_session(
            &agent,
            s,
            target("web1", None),
            src,
            &["show version"],
            SshOptions::default(),
        )
        .await;
        assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Pending { .. }));
    }
}

#[tokio::test]
async fn bad_profiles_templates_and_commands_are_refused_before_any_approval() {
    use sesa_client::exec::ExecError;
    use sesa_client::ssh_exec::{SessionSource, ssh_session_with};
    stub();
    let _serial = serial().await;
    device_on(None);
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "dev-bad").await;
    let tpl = |j: &str| SessionSource::Template(j.to_owned());
    let prof = |n: &str| SessionSource::Profile(n.to_owned());
    let cases: Vec<(SessionSource, Vec<&str>, &str)> = vec![
        (prof("cisco"), vec!["show version"], "built-in profiles"),
        (prof("cisco-ios --enable-password x"), vec!["show version"], "unknown profile"),
        (tpl(r#"{"prompt":".*$"}"#), vec!["show version"], "too broad"),
        (tpl(r#"{"prompt":"^sw1>"}"#), vec!["show version"], "anchored"),
        (
            tpl(
                r#"{"prompt":"^sw1>$","enable":{"command":"enable","password_prompt":"^sw1[>#]$","prompt":"^sw1#$"}}"#,
            ),
            vec!["show version"],
            "password word",
        ),
        (
            tpl(
                r#"{"prompt":"^sw1>$","enable":{"command":"enable","password_prompt":"(?i)^(password:|\\S+[>#])\\s*$","prompt":"^sw1#$"}}"#,
            ),
            vec!["show version"],
            "too broad",
        ),
        (tpl(r#"{"prompt":"^sw1>$","script":"x"}"#), vec!["show version"], "not a profile"),
        (ios(), vec![], "must not be empty"),
        (ios(), vec!["show version\nreload"], "control characters"),
        (ios(), vec!["show version ; reload"], "separate entries"),
        (
            ios(),
            vec!["--enable-password 0b0e7c64-0000-4000-8000-000000000001"],
            "--enable-password",
        ),
    ];
    for (src, cmds, why) in cases {
        let r = ssh_session_with(
            &agent,
            spec_plain(),
            target("web1", None),
            src.clone(),
            cmds.iter().map(ToString::to_string).collect(),
            SshOptions::default(),
        )
        .await;
        match r {
            Err(ExecError::Usage(m)) => assert!(m.contains(why), "{src:?}: {m}"),
            other => panic!("{src:?}: {other:?}"),
        }
    }
    // secrets or agent forwarding do not go with a session
    let one = || vec!["show version".to_owned()];
    let r = ssh_session_with(
        &agent,
        spec_secret(),
        target("web1", None),
        ios(),
        one(),
        SshOptions::default(),
    )
    .await;
    assert!(matches!(r, Err(ExecError::Usage(m)) if m.contains("no secrets")));
    let mut t = target("web1", None);
    t.forward_agent = true;
    let r = ssh_session_with(&agent, spec_plain(), t, ios(), one(), SshOptions::default()).await;
    assert!(matches!(r, Err(ExecError::Usage(m)) if m.contains("forward_agent")));
    // nothing was announced, asked or run
    assert!(approver.list_pending().await.unwrap().is_empty());
    assert!(runs().is_empty());
}

#[tokio::test]
async fn the_daemon_refuses_session_strings_with_claimed_markers() {
    use sesa_client::exec::ExecError;
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "dev-claim").await;
    // ssh_exec does not start the enable step of a device: it points at ssh_session
    let r = ssh_exec(&agent, spec_plain(), target("web1", None), "enable".into()).await;
    assert!(matches!(r, Err(ExecError::Usage(m)) if m.contains("ssh_session")));
    // the daemon refuses a session string that claims the enable password marker, names a
    // template it did not get or an unknown profile
    for bad in [
        "ssh-session web1 --profile cisco-ios --enable-password 0b0e7c64-0000-4000-8000-000000000001 -- show version".to_owned(),
        format!("ssh-session web1 --template {} -- show version", "a".repeat(64)),
        "ssh-session web1 --profile nope -- show version".to_owned(),
        "ssh-session web1 --profile cisco-ios show version".to_owned(),
    ] {
        let r = agent
            .ssh_exec_open(sesa_client::SshExecOpenParams {
                key: None,
                command: bad.clone(),
                hostname: Some("web1.example.org".into()),
                port: Some(22),
                user: Some("root".into()),
                name: Some("web1".into()),
                wait: false,
                local_agent: true,
                delivery: None,
                route: Vec::new(),
                via_proxy_command: false,
                forward_agent: false,
                shell: None,
                wraps_secrets: false,
                session_template: None,
            })
            .await;
        assert!(r.is_err(), "{bad}: {r:?}");
    }
    assert!(approver.list_pending().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_session_that_never_returns_to_the_prompt_times_out_with_124() {
    stub();
    let _serial = serial().await;
    device_on(None);
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "dev-timeout").await;
    let mut s = spec_plain();
    s.timeout = Some(Duration::from_secs(3));
    let t = spawn_session(&agent, s, target("web1", None), ios(), &["hang"], SshOptions::default())
        .await;
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 124, "{o:?}");
    assert!(o.timed_out);
    assert!(
        o.warnings.iter().any(|w| w.contains("timed out") && w.contains("`hang`")),
        "{:?}",
        o.warnings
    );
}

// ---------------------------------------------------------------- manual choice (decide_repick)

use sesa_client::proto::{Repick, RepickWhat};

/// The next command approval (not a pick), not decided.
async fn next_command_approval(
    events: &mut tokio::sync::broadcast::Receiver<Event>,
) -> sesa_client::proto::PendingApproval {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && matches!(
                    pending.kind,
                    PendingKind::CaptureCommand { .. } | PendingKind::Access { .. }
                )
            {
                break *pending;
            }
        }
    })
    .await
    .expect("a command approval")
}

const fn repick(what: RepickWhat) -> Repick {
    Repick { what, hop: None }
}

/// Answers a free login pick with the item `name`.
async fn pick_item(
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    target: &str,
    name: &str,
    field: &str,
) -> String {
    let pick = next_pick(events).await;
    let PendingKind::PickItem { targets, context, login, .. } = &pick.kind else { unreachable!() };
    // a manual pick is not restricted to what sesa found: candidates of a login pick only rank
    assert!(*login);
    assert_eq!(targets[0].target, target);
    let c = context.clone().unwrap();
    assert!(c.contains("you asked to choose"), "{c}");
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some(name.to_owned());
    d.mapping = Some(format!("{target}={field}"));
    approver.decide(d).await.unwrap();
    c
}

/// "A manual pick must always be possible": sesa found exactly one login for the host, the
/// approver chooses another item instead. The user the agent named stays the ssh user, the
/// picked item only supplies the password, the approval says so, and the choice replaces the
/// remembered login of the host.
#[tokio::test]
async fn the_approver_can_choose_another_password_login_and_the_agent_named_user_stays() {
    if !python_ok() {
        return;
    }
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 technik", "technik", PW1, "ssh://web1.example.org");
    // an item sesa would never offer: another user, no URI for this host
    add_login(&f, "root spare", "root", PW2, "https://elsewhere.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "manual-1").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), user_target("technik"), "echo hi".into(), askpass_opts())
            .await
    });
    // the first approval names sesa's own choice and offers the manual choices
    let p1 = next_command_approval(&mut events).await;
    let c1 = command_of(&p1);
    assert!(c1.starts_with("ssh --password ") && c1.ends_with(" technik@web1 echo hi"), "{c1}");
    assert!(context_of(&p1).contains("password: web1 technik from the vault"));
    assert!(p1.repick.contains(&repick(RepickWhat::Password)), "{:?}", p1.repick);
    assert!(p1.repick.contains(&repick(RepickWhat::Key)), "{:?}", p1.repick);
    assert!(p1.repick.contains(&repick(RepickWhat::LocalAgent)), "{:?}", p1.repick);
    assert!(!p1.repick.contains(&repick(RepickWhat::SuPassword)), "{:?}", p1.repick);
    // a choice the request does not offer is refused and changes nothing
    for bad in [
        repick(RepickWhat::SuPassword),
        repick(RepickWhat::EnablePassword),
        Repick { what: RepickWhat::Password, hop: Some(0) },
    ] {
        assert!(approver.decide_repick(p1.id, bad).await.is_err(), "{bad:?}");
    }
    approver.decide_repick(p1.id, repick(RepickWhat::Password)).await.unwrap();
    // the request is gone, never edited in place
    assert!(approver.list_pending().await.unwrap().iter().all(|p| p.id != p1.id));
    let why = pick_item(&approver, &mut events, "SSH_PASSWORD", "root spare", "password").await;
    assert!(why.contains("`technik`") && why.contains("stays the ssh user"), "{why}");
    // the command is asked again with the new login; the user is still the agent's
    let p2 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let c2 = command_of(&p2);
    assert!(c2.starts_with("ssh --password ") && c2.ends_with(" technik@web1 echo hi"), "{c2}");
    assert_ne!(c1, c2, "another item id is bound");
    let ctx = context_of(&p2);
    assert!(ctx.contains("ssh user: technik (named by the agent"), "{ctx}");
    assert!(ctx.contains("password: root spare (its user name is root) from the vault"), "{ctx}");
    assert!(ctx.contains("login chosen by you"), "{ctx}");
    assert!(ctx.contains("the chosen item root spare does not list this host"), "{ctx}");
    assert!(!ctx.contains("web1 technik"), "{ctx}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert_eq!(run_file(".askpass").as_deref(), Some(PW2));
    let r = &runs()[0];
    let l = r.iter().position(|w| w == "-l").expect("-l");
    assert_eq!(r[l + 1], "technik");
    let ran = runs().iter().filter(|r| r.iter().any(|w| w == "echo hi")).count();
    assert_eq!(ran, 1, "the withdrawn approval ran nothing");
    // audit: the withdrawn approval is a denial with the choice
    assert!(h.daemon.audit_tail(1000).iter().any(|e| {
        e.kind == sesa_core::model::AuditKind::ApprovalDenied
            && e.detail.as_deref().is_some_and(|d| d.contains("repick=password"))
    }));
    // the choice replaced the remembered login: the same call uses it without a pick
    let hosts = approver.hosts_list(None).await.unwrap();
    let rec = hosts.iter().find(|r| r.hostname == "web1.example.org").expect("host record");
    assert_eq!(rec.password_item.as_deref(), Some("root spare"));
    clear_runs();
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec_with(&a, spec_plain(), user_target("technik"), "echo hi".into(), askpass_opts())
            .await
    });
    let p3 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p3), c2);
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert_eq!(run_file(".askpass").as_deref(), Some(PW2));
}

/// The caller's ssh-agent and any SSH key are choices too, also when sesa found exactly one
/// key for the host; a key chosen by hand is used alone and remembered.
#[tokio::test]
async fn the_approver_can_switch_to_the_ssh_agent_or_to_another_key() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let fp1 = add_key(&f, "web1 key", Some("web1.example.org"));
    let fp2 = add_key(&f, "spare key", None);
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "manual-2").await;
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo hi").await;
    let p1 = next_command_approval(&mut events).await;
    assert_eq!(command_of(&p1), format!("ssh -i {fp1} web1 echo hi"));
    assert!(p1.repick.contains(&repick(RepickWhat::LocalAgent)), "{:?}", p1.repick);
    // 1. the caller's own ssh-agent: no pick, the command is asked again without a vault key
    approver.decide_repick(p1.id, repick(RepickWhat::LocalAgent)).await.unwrap();
    let p2 = next_command_approval(&mut events).await;
    assert_eq!(command_of(&p2), "ssh web1 echo hi");
    let c = context_of(&p2);
    assert!(c.contains("key: local ssh-agent (not from the vault)"), "{c}");
    assert!(c.contains("login chosen by you"), "{c}");
    // the ssh-agent is in use now: it is not offered again, a key still is
    assert!(!p2.repick.contains(&repick(RepickWhat::LocalAgent)), "{:?}", p2.repick);
    // 2. changed their mind: another key, one without an `ssh_hosts` entry for this host
    approver.decide_repick(p2.id, repick(RepickWhat::Key)).await.unwrap();
    pick_item(&approver, &mut events, "SSH_KEY", "spare key", "ssh.private_key").await;
    let p3 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p3), format!("ssh -i {fp2} web1 echo hi"));
    let c = context_of(&p3);
    assert!(c.contains("key: spare key") && c.contains("login chosen by you"), "{c}");
    assert!(!c.contains("web1 key"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    let ran = runs().iter().filter(|r| r.iter().any(|w| w == "echo hi")).count();
    assert_eq!(ran, 1, "the withdrawn approvals ran nothing");
    // remembered: the next call uses the chosen key although `ssh_hosts` names the other one
    let t = spawn_exec(&agent, SshOptions::default(), spec_plain(), "echo again").await;
    let p4 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p4), format!("ssh -i {fp2} web1 echo again"));
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
}

/// The su password can be chosen by hand when sesa found none (no login for the host at all:
/// before, the run was only offered without a password) and when it found exactly one.
#[tokio::test]
async fn the_su_password_can_be_chosen_by_hand_when_none_or_one_matched() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw"), SU_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    // no URI for web1: sesa does not find it
    add_login(&f, "root pw elsewhere", "admin", SU_PW, "https://elsewhere.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "manual-3").await;
    let t = spawn_su(&agent, su_spec(), "root", "echo as-root").await;
    let p1 = next_command_approval(&mut events).await;
    assert_eq!(command_of(&p1), "ssh-su web1 --su root echo as-root");
    assert!(context_of(&p1).contains("su password: none in the vault"));
    assert!(p1.repick.contains(&repick(RepickWhat::SuPassword)), "{:?}", p1.repick);
    approver.decide_repick(p1.id, repick(RepickWhat::SuPassword)).await.unwrap();
    let why =
        pick_item(&approver, &mut events, "SU_PASSWORD", "root pw elsewhere", "password").await;
    assert!(why.contains("su password for `root`"), "{why}");
    let p2 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(command_of(&p2).starts_with("ssh-su web1 --su root --su-password "));
    assert!(context_of(&p2).contains("su password: root pw elsewhere from the vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));
    assert_eq!(std::fs::read_to_string(stub().join("su-received")).unwrap().trim(), SU_PW);

    // exactly one item matches (URI and user name root): still offered, another item wins
    add_login(&f, "web1 root", "root", "dummy-wrong-su-pw", "ssh://web1.example.org");
    let _ = std::fs::remove_file(stub().join("su-received"));
    let t = spawn_su(&agent, su_spec(), "root", "echo as-root").await;
    let p3 = next_command_approval(&mut events).await;
    assert!(context_of(&p3).contains("su password: web1 root from the vault"));
    assert!(p3.repick.contains(&repick(RepickWhat::SuPassword)));
    approver.decide_repick(p3.id, repick(RepickWhat::SuPassword)).await.unwrap();
    pick_item(&approver, &mut events, "SU_PASSWORD", "root pw elsewhere", "password").await;
    let p4 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert!(context_of(&p4).contains("su password: root pw elsewhere from the vault"));
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "as-root\n"));
}

/// The login of a jump host can be chosen by hand as well: the choice lands on that hop, the
/// user named for the hop stays.
#[tokio::test]
async fn the_login_of_a_jump_host_can_be_chosen_by_hand() {
    stub();
    let _serial = serial().await;
    stub_g("bastion", "host bastion\nuser ops\nhostname bastion.example.org\nport 22\n");
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let fp = add_key(&f, "spare key", None);
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "manual-4").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        ssh_exec(&a, spec_plain(), jump_target("web1", &["jumper@bastion"]), "echo hi".into()).await
    });
    // the host key discovery of the first contact, then the command
    approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let p1 = next_command_approval(&mut events).await;
    assert_eq!(command_of(&p1), "ssh -J jumper@bastion web1 echo hi");
    let hop_key = Repick { what: RepickWhat::Key, hop: Some(0) };
    assert!(p1.repick.contains(&hop_key), "{:?}", p1.repick);
    assert!(p1.repick.contains(&repick(RepickWhat::Key)), "{:?}", p1.repick);
    assert!(
        approver
            .decide_repick(p1.id, Repick { what: RepickWhat::Key, hop: Some(1) })
            .await
            .is_err()
    );
    approver.decide_repick(p1.id, hop_key).await.unwrap();
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { context, hint, .. } = &pick.kind else { unreachable!() };
    assert!(hint.as_deref().is_some_and(|h| h.contains("bastion")), "{hint:?}");
    assert!(context.as_deref().unwrap().contains("`jumper`"));
    let mut d = DecideParams::deny(pick.id);
    d.approve = true;
    d.item = Some("spare key".into());
    d.mapping = Some("SSH_KEY=ssh.private_key".into());
    approver.decide(d).await.unwrap();
    let p2 = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    assert_eq!(command_of(&p2), format!("ssh -J jumper@bastion~i={fp} web1 echo hi"));
    let c = context_of(&p2);
    assert!(c.contains("jump host 1 (jumper@bastion): key: spare key"), "{c}");
    assert!(c.contains("jump host 1 (jumper@bastion): login chosen by you"), "{c}");
    // the destination keeps what sesa chose
    assert!(c.contains("key: local ssh-agent"), "{c}");
    assert!(matches!(t.await.unwrap().unwrap(), ExecResult::Ran(_)));
}

/// A client that does not wait (`wait = false`) and one that does not know the feature get a
/// denial that says what happens; repeating the call leads to the pick.
#[tokio::test]
async fn a_manual_choice_also_works_for_a_call_that_does_not_wait() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_key(&f, "web1 key", Some("web1.example.org"));
    add_key(&f, "spare key", None);
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "manual-5").await;
    let mut spec = spec_plain();
    spec.wait = false;
    let r = ssh_exec(&agent, spec.clone(), target("web1", None), "echo hi".into()).await.unwrap();
    let ExecResult::Pending { request_id } = r else { panic!("{r:?}") };
    let p1 = next_command_approval(&mut events).await;
    assert_eq!(p1.id, request_id);
    // the announced execution ended with the call; the offer of the approval is still good.
    // An unknown request is an error
    assert!(
        approver
            .decide_repick(sesa_core::ids::RequestId::new(), repick(RepickWhat::Key))
            .await
            .is_err()
    );
    assert!(p1.repick.contains(&repick(RepickWhat::Key)), "{:?}", p1.repick);
    approver.decide_repick(p1.id, repick(RepickWhat::Key)).await.unwrap();
    let r = ssh_exec(&agent, spec, target("web1", None), "echo hi".into()).await.unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
    let pick = next_pick(&mut events).await;
    assert!(matches!(pick.kind, PendingKind::PickItem { login: true, .. }));
}

// ---------------------------------------------------------------- su chains

const ROOT_PW: &str = "dummy-root-pw-chain";
const DB_PW: &str = "dummy-db-pw-chain";
const ADMIN_PW: &str = "dummy-admin-pw-chain";

fn chain_of(users: &[&str]) -> Vec<String> {
    users.iter().map(|u| (*u).to_owned()).collect()
}

async fn run_chain(
    agent: &Client,
    spec: ExecSpec,
    users: &[&str],
    cmd: &str,
) -> Result<ExecResult, sesa_client::exec::ExecError> {
    sesa_client::ssh_exec::ssh_su_chain_exec(
        agent,
        spec,
        target("web1", None),
        chain_of(users),
        cmd.to_owned(),
    )
    .await
}

fn stub_file(name: &str) -> Option<String> {
    std::fs::read_to_string(stub().join(name)).ok()
}

/// `--su root --su postgres`: root's password from the vault goes into the first prompt,
/// postgres (from root) asks for nothing; the approval shows the chain and a grant binds to
/// exactly this chain.
#[tokio::test]
async fn an_su_chain_runs_through_every_step_and_the_grant_binds_to_the_chain() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw-root"), ROOT_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 root", "root", ROOT_PW, "ssh://web1.example.org");
    // a login of the second user exists, but su from root never asks: it is not attached
    add_login(&f, "web1 postgres", "postgres", DB_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "chain-1").await;
    let a = agent.clone();
    let t = tokio::spawn(async move {
        run_chain(&a, su_spec(), &["root", "postgres"], "echo hello; echo 'it''s'").await
    });
    let p = next_command_approval(&mut events).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else { panic!() };
    assert!(
        command.starts_with("ssh-su web1 --su root --su-password ")
            && command.ends_with(" --su postgres echo hello; echo 'it''s'"),
        "{command}"
    );
    assert_eq!(command.matches("--su-password").count(), 1, "{command}");
    let c = context.as_deref().unwrap();
    assert!(c.contains("runs as postgres via su"), "{c}");
    assert!(
        c.contains("su chain: ")
            && c.contains("root (password: web1 root) → postgres (no password) → command"),
        "{c}"
    );
    assert!(!c.contains(ROOT_PW) && !c.contains(DB_PW));
    // "this host" keeps the whole chain
    let pattern = sesa_core::model::ssh_host_pattern(command).unwrap();
    assert!(pattern.ends_with(" --su postgres *"), "{pattern}");
    let mut d = DecideParams::deny(p.id);
    d.approve = true;
    d.duration = GrantDuration::For(3600);
    d.command_pattern = Some(pattern);
    approver.decide(d).await.unwrap();
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0, "{o:?}");
    assert_eq!(o.stdout, "hello\nits\n");
    assert!(!format!("{o:?}").contains("SESA-SU") && !format!("{o:?}").contains(ROOT_PW));
    // the steps in order; the password went into root's prompt only
    assert_eq!(stub_file("su-users").as_deref(), Some("root\npostgres\n"));
    assert_eq!(stub_file("su-received-root").as_deref(), Some(ROOT_PW));
    assert_eq!(stub_file("su-received-postgres"), None);
    assert!(!runs().iter().flatten().any(|w| w.contains(ROOT_PW)));
    // audit: the chain and the item, never a value
    let ev = h.daemon.audit_tail(1000);
    assert!(!serde_json::to_string(&ev).unwrap().contains(ROOT_PW));
    assert!(ev.iter().any(|e| e.detail.as_deref().is_some_and(|d| {
        d.contains("event=done") && d.contains("su_user=root>postgres su_password=served")
    })));
    // covered: the same chain with another command
    let r = run_chain(&agent, su_spec(), &["root", "postgres"], "echo two").await.unwrap();
    assert!(matches!(&r, ExecResult::Ran(o) if o.stdout == "two\n"), "{r:?}");
    // not covered: one step of it, the other order, another last user, one step more
    for users in [
        &["root"][..],
        &["postgres"],
        &["postgres", "root"],
        &["root", "admin"],
        &["root", "postgres", "admin"],
    ] {
        let mut s = su_spec();
        s.wait = false;
        let r = run_chain(&agent, s, users, "echo two").await.unwrap();
        assert!(matches!(r, ExecResult::Pending { .. }), "{users:?}: {r:?}");
    }
}

/// Two steps that both ask: each password is typed into the prompt of its own step. A step
/// without a vault login for its user is asked about; one that follows root and asks stops the
/// run and names its user.
#[tokio::test]
async fn every_step_of_an_su_chain_gets_its_own_password() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw-postgres"), DB_PW).unwrap();
    std::fs::write(stub().join("su-pw-admin"), ADMIN_PW).unwrap();
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    add_login(&f, "web1 postgres", "postgres", DB_PW, "ssh://web1.example.org");
    add_login(&f, "web1 admin", "admin", ADMIN_PW, "ssh://web1.example.org");
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "chain-2").await;
    let a = agent.clone();
    let t =
        tokio::spawn(
            async move { run_chain(&a, su_spec(), &["postgres", "admin"], "echo done").await },
        );
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { command, context, .. } = &p.kind else { panic!() };
    assert_eq!(command.matches("--su-password").count(), 2, "{command}");
    let c = context.as_deref().unwrap();
    assert!(
        c.contains("postgres (password: web1 postgres) → admin (password: web1 admin) → command"),
        "{c}"
    );
    assert!(c.contains("su password of admin: web1 admin"), "{c}");
    let ExecResult::Ran(o) = t.await.unwrap().unwrap() else { panic!() };
    assert_eq!((o.exit_code, o.stdout.as_str()), (0, "done\n"), "{o:?}");
    assert_eq!(stub_file("su-received-postgres").as_deref(), Some(DB_PW));
    assert_eq!(stub_file("su-received-admin").as_deref(), Some(ADMIN_PW));
    let all = format!("{o:?}{:?}", runs());
    assert!(!all.contains(DB_PW) && !all.contains(ADMIN_PW));
    let ev = h.daemon.audit_tail(1000);
    let served: Vec<_> = ev
        .iter()
        .filter_map(|e| e.detail.as_deref())
        .filter(|d| d.contains("event=su_password outcome=served"))
        .collect();
    assert!(served.iter().any(|d| d.contains("su_user=postgres")), "{served:?}");
    assert!(served.iter().any(|d| d.contains("su_user=admin")), "{served:?}");
    // a later step whose user has no login item: the approver is asked, a denial ends the run
    let a = agent.clone();
    let t =
        tokio::spawn(
            async move { run_chain(&a, su_spec(), &["postgres", "www"], "echo never").await },
        );
    let pick = next_pick(&mut events).await;
    let PendingKind::PickItem { context, candidates, .. } = &pick.kind else { unreachable!() };
    assert_eq!(candidates.len(), 2);
    assert!(context.as_deref().unwrap().contains("user name `www`"), "{context:?}");
    approver.decide(DecideParams::deny(pick.id)).await.unwrap();
    let r = t.await.unwrap().unwrap();
    assert!(
        matches!(&r, ExecResult::Denied { reason } if reason.contains("choice of the su password was denied")),
        "{r:?}"
    );
}

/// A step that follows root gets no password; when it asks all the same, the run stops, names
/// its user and nothing is typed into its prompt.
#[tokio::test]
async fn an_su_step_after_root_that_asks_stops_the_run() {
    stub();
    let _serial = serial().await;
    std::fs::write(stub().join("su-pw-www"), "dummy-www-pw").unwrap();
    let _ = std::fs::remove_file(stub().join("su-received-www"));
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "chain-www").await;
    let a = agent.clone();
    let t =
        tokio::spawn(async move { run_chain(&a, su_spec(), &["root", "www"], "echo never").await });
    let p = approve_next(&approver, &mut events, GrantDuration::Once, None).await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else { panic!() };
    let c = context.as_deref().unwrap();
    assert!(c.contains("root (no password) → www (no password) → command"), "{c}");
    let e = t.await.unwrap().unwrap_err().to_string();
    assert!(e.contains("su asked for a password") && e.contains("`www`"), "{e}");
    assert_eq!(stub_file("su-received-www"), None);
    let _ = std::fs::remove_file(stub().join("su-pw-www"));
}

/// The rails of a chain: refused before any approval is created.
#[tokio::test]
async fn su_chain_misuse_is_refused_before_any_approval() {
    stub();
    let _serial = serial().await;
    let f = Arc::new(MockFactory::new().unlocked());
    let h = H::start(f.clone()).await;
    let approver = h.approver().await;
    let agent = h.agent(&approver, "chain-3").await;
    for (users, cmd, want) in [
        // sesa does the switch: no su/sudo/doas inside the command, in any spelling
        (&["root"][..], "su - postgres -c 'psql -l'", "pass them as a list"),
        (&["root"], "sudo -u postgres psql -l", "pass them as a list"),
        (&["root"], "cd /tmp && doas -u postgres id", "pass them as a list"),
        (&["root"], "sh -c 'su postgres -c id'", "pass them as a list"),
        (&["root"], "printf x | script -qec 'su -c id postgres' /dev/null", "pass them as a list"),
        (&["root", "postgres"], "/usr/bin/sudo id", "pass them as a list"),
        // the chain itself
        (&[], "id", "su_user is missing"),
        (&["a", "b", "c", "d", "e"], "id", "at most 4"),
        (&["root", "root"], "id", "twice in a row"),
        (&["root", "post gres"], "id", "invalid su_user"),
        (&["root", "-x"], "id", "invalid su_user"),
        (&["root", "a;b"], "id", "invalid su_user"),
        (&["root", "$(id)"], "id", "invalid su_user"),
        // marker words are not a command
        (&["root"], "--su postgres id", "must not start with"),
        (&["root"], "  --su-password x id", "must not start with"),
    ] {
        let e = run_chain(&agent, su_spec(), users, cmd).await.unwrap_err().to_string();
        assert!(e.contains(want), "{users:?} {cmd:?}: {e}");
    }
    // a command that would not fit into one remote argument after nesting
    let long = format!("echo {}", "''".repeat(3400));
    let e = run_chain(&agent, su_spec(), &["a", "b", "c", "d"], &long).await.unwrap_err();
    assert!(e.to_string().contains("too long for 4 su step(s)"), "{e}");
    // legitimate commands that mention the words stay allowed (they reach the approval)
    for cmd in ["psql -c 'select 1'", "grep sudo /etc/group", "ls /usr/bin/su", "echo su"] {
        let mut s = su_spec();
        s.wait = false;
        let r = run_chain(&agent, s, &["root", "postgres"], cmd).await.unwrap();
        assert!(matches!(r, ExecResult::Pending { .. }), "{cmd}: {r:?}");
    }
    assert_eq!(approver.list_pending().await.unwrap().len(), 4);
    assert!(runs().is_empty());
}

// ---------------------------------------------------------------- proxies (ADR 0047)

fn proxy(url: &str) -> sesa_core::proxy::ProxyUrl {
    sesa_core::proxy::ProxyUrl::parse(url).unwrap()
}

#[tokio::test]
async fn a_proxy_is_named_in_the_approval_and_runs_the_helper_as_proxy_command() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-proxy-1").await;
    clear_runs();
    let _ = std::fs::remove_file(stub().join("scan-count"));
    let t = SshTarget {
        proxy: Some(proxy("socks5h://ops:s3cret%21@127.0.0.1:1080")),
        ..target("web1", None)
    };
    // unknown host behind a proxy: sesad does not scan it, the key is learned through the proxy
    let (ps, r) = run_routed(&agent, &approver, &mut events, t.clone(), "echo hi", 2).await;
    let marker = "ssh --proxy socks5h://ops:***@127.0.0.1:1080 web1";
    assert_eq!(
        command_of(&ps[0]),
        format!("{marker} # sesa: learn the host key only, nothing is run on the host")
    );
    assert_eq!(command_of(&ps[1]), format!("{marker} echo hi"));
    let c = context_of(&ps[1]);
    assert!(c.contains("route: through the proxy socks5h://ops:***@127.0.0.1:1080"), "{c}");
    assert!(c.contains("reported by the client through the proxy"), "{c}");
    assert!(matches!(r, ExecResult::Ran(_)));
    assert_eq!(scan_count(), 0, "nothing is scanned directly");
    let all = runs();
    // one discovery connection that offers every type at once; the host is not rsa-pinned
    let discovery: Vec<_> =
        all.iter().filter(|r| r.iter().any(|w| w == "StrictHostKeyChecking=accept-new")).collect();
    assert_eq!(discovery.len(), 1, "{discovery:?}");
    assert!(
        discovery[0]
            .iter()
            .any(|w| w.starts_with("HostKeyAlgorithms=ssh-ed25519,ecdsa-")
                && w.ends_with(",ssh-rsa")),
        "{discovery:?}"
    );
    assert!(!all.iter().any(|r| r.iter().any(|w| w.starts_with("HostKeyAlgorithms=rsa-sha2-512"))));
    let run = all.iter().find(|run| run.iter().any(|w| w == "echo hi")).expect("the command run");
    let pc = run.iter().find_map(|w| w.strip_prefix("ProxyCommand=")).expect("ProxyCommand");
    assert!(pc.ends_with(" proxy-connect -- socks5h://127.0.0.1:1080 web1.example.org 22"), "{pc}");
    assert!(!run.iter().any(|w| w.contains("s3cret") && !w.starts_with("PROXY_AUTH=")), "{run:?}");
    assert!(run.iter().any(|w| w == "PROXY_AUTH=ops:s3cret!"), "{run:?}");
    for o in ["BatchMode=yes", "ControlMaster=no", "StrictHostKeyChecking=yes"] {
        assert!(run.iter().any(|w| w == o), "{o}");
    }
    let hosts = approver.hosts_list(None).await.unwrap();
    assert_eq!(hosts[0].via, None, "a proxy is not remembered");
    // a second run: the host is known, one approval
    let (ps, _) = run_routed(&agent, &approver, &mut events, t, "echo again", 1).await;
    assert_eq!(command_of(&ps[0]), format!("{marker} echo again"));
}

#[tokio::test]
async fn with_a_jump_the_proxy_carries_the_first_hop_only() {
    stub();
    let _serial = serial().await;
    stub_g("bastion", "host bastion\nuser ops\nhostname bastion.example.org\nport 22\n");
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-proxy-2").await;
    clear_runs();
    let t = SshTarget {
        proxy: Some(proxy("http://10.0.0.1:3128")),
        ..jump_target("web1", &["bastion"])
    };
    // the bastion is learned through the proxy, then the destination through both
    let (ps, r) = run_routed(&agent, &approver, &mut events, t, "echo hi", 3).await;
    assert_eq!(command_of(&ps[2]), "ssh -J bastion --proxy http://10.0.0.1:3128 web1 echo hi");
    assert!(matches!(r, ExecResult::Ran(_)));
    let all = runs();
    let run = all.iter().find(|run| run.iter().any(|w| w == "echo hi")).expect("the command run");
    let pc = run.iter().find_map(|w| w.strip_prefix("ProxyCommand=")).expect("ProxyCommand");
    // the hop's ssh has the helper, to the hop; the destination is reached with `-W`
    assert!(pc.contains("proxy-connect -- http://10.0.0.1:3128 bastion.example.org 22"), "{pc}");
    assert!(pc.contains("-W web1.example.org:22"), "{pc}");
    assert!(!pc.contains("ProxyCommand=none"), "{pc}");
}

#[tokio::test]
async fn the_helper_proxy_command_of_the_config_counts_as_the_proxy() {
    stub();
    let _serial = serial().await;
    stub_g(
        "web1",
        "host web1\nuser root\nhostname web1.example.org\nport 22\nproxycommand sesa proxy-connect socks5://127.0.0.1:1080 %h %p\n",
    );
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-proxy-3").await;
    let (ps, _) =
        run_routed(&agent, &approver, &mut events, target("web1", None), "echo hi", 2).await;
    assert_eq!(command_of(&ps[1]), "ssh --proxy socks5://127.0.0.1:1080 web1 echo hi");
    let c = context_of(&ps[1]);
    assert!(c.contains("resolved locally") && !c.contains("does not harden"), "{c}");
}

#[tokio::test]
async fn ssh_scans_the_host_key_when_ssh_keyscan_fails() {
    stub();
    let _serial = serial().await;
    let h = H::start(Arc::new(MockFactory::new().unlocked())).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let agent = h.agent(&approver, "ssh-scan-1").await;
    let _ = std::fs::remove_file(stub().join("ssh-scan-log"));
    std::fs::write(stub().join("scan-broken"), "").unwrap();
    std::fs::write(stub().join("ssh-scan-works"), "").unwrap();
    let (ps, r) =
        run_routed(&agent, &approver, &mut events, target("web1", None), "echo hi", 1).await;
    std::fs::remove_file(stub().join("scan-broken")).unwrap();
    std::fs::remove_file(stub().join("ssh-scan-works")).unwrap();
    let c = context_of(&ps[0]);
    assert!(c.contains("new host web1") && c.contains("ssh-ed25519 SHA256:"), "{c}");
    assert!(matches!(r, ExecResult::Ran(_)));
    let log = std::fs::read_to_string(stub().join("ssh-scan-log")).unwrap();
    assert_eq!(log.lines().count(), 1, "one connection: {log}");
}
