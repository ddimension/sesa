//! `sesa remote add|list|status|upgrade|remove` against a fake `ssh` (a shell script that runs the
//! remote command locally in a temporary "remote home") and fake remote `sesa`/`sesad` binaries.
//! The real thing (sshd container, static binaries, relay pairing) is covered by the relay section
//! of `scripts/e2e-testenv.sh`. Everything lives in a temporary directory (HOME, ssh config,
//! forward directory); nothing outside it is touched. The fake remote has stubs for `pgrep` and
//! `systemctl` first in its PATH, so an upgrade never signals a real process or sees a real unit.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use sha2::{Digest, Sha256};

const FAKE_SSH: &str = r#"#!/bin/bash
# Fake ssh: [-F cfg] [-o x]... -- host command...  ->  runs the command locally as the "remote".
while [ $# -gt 0 ]; do case "$1" in -F | -o) shift 2 ;; --) shift; break ;; *) shift ;; esac; done
echo "$1" >> "$FAKE_SSH_LOG"
shift
if [ -n "${FAKE_SSH_FAIL:-}" ]; then echo "ssh: connect to host fake port 22: Connection refused" >&2; exit 255; fi
export HOME="$FAKE_REMOTE_HOME"
# only the linked system tools: a sesa of the machine that runs the tests must not look installed
export PATH="$FAKE_REMOTE_HOME/stubs:$FAKE_REMOTE_HOME/.local/bin:$FAKE_REMOTE_HOME/tools"
export SESA_PKG_SESAD="${FAKE_PKG_SESAD:-/nonexistent/sesad}"
unset XDG_CONFIG_HOME
exec bash -c "$*"
"#;

/// macOS runner: the "remote" is a Linux host, so `uname` answers like one.
const STUB_UNAME: &str = "#!/bin/sh\ncase \"$1\" in -s) echo Linux ;; -m) echo x86_64 ;; *) exec /usr/bin/uname \"$@\" ;; esac\n";

/// What the scripts run on the "remote" call.
const SYSTEM_TOOLS: [&str; 23] = [
    "bash",
    "sh",
    "id",
    "uname",
    "cat",
    "sed",
    "head",
    "cut",
    "grep",
    "tr",
    "sha256sum",
    "shasum",
    "mkdir",
    "chmod",
    "mv",
    "cp",
    "rm",
    "rmdir",
    "ps",
    "readlink",
    "touch",
    "dirname",
    "env",
];

/// Records the search of the relay restart and finds nothing.
const STUB_PGREP: &str = "#!/bin/sh\necho \"$*\" >> \"$HOME/pgrep.log\"\nexit 1\n";

/// No systemd user unit on the fake remote.
const STUB_SYSTEMCTL: &str = "#!/bin/sh\n[ -e \"$HOME/.unit\" ] || exit 1\necho active\n";

fn fake_sesad(version: &str) -> String {
    format!("#!/bin/sh\n[ \"$1\" = \"--version\" ] && echo 'sesad {version}'\nexit 0\n")
}

fn fake_sesa(version: &str) -> String {
    format!(
        r#"#!/bin/sh
case "$*" in
  --version) echo 'sesa {version}'; exit 0 ;;
  "--json relay pair")
    echo 'Relay pairing request r1' >&2
    if [ -e "$HOME/.paired" ]; then echo 'already paired' >&2; exit 1; fi
    touch "$HOME/.paired"
    echo '{{"relay_id":"11111111-2222-3333-4444-555555555555","desktop":"fake-laptop","fingerprint":"SHA256:x"}}'
    exit 0 ;;
  "--json relay status")
    if [ -e "$HOME/.paired" ]; then
      echo '{{"desktops":[{{"this_session":true,"paired":true,"forward_live":true,"relay_id":"11111111-2222-3333-4444-555555555555","trust":"shared","desktop":"fake-laptop","key_file":"'"$HOME"'/.config/sesa/relays/desk-1.key"}}]}}'
    else
      echo '{{"desktops":[]}}'
    fi
    exit 0 ;;
esac
exit 0
"#
    )
}

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        // macOS: `$TMPDIR` is too long for the `ControlPath` and the forward sockets
        let dir = if cfg!(target_os = "macos") {
            tempfile::tempdir_in("/private/tmp").unwrap()
        } else {
            tempfile::tempdir().unwrap()
        };
        let f = Self { dir };
        for d in ["home", "remote/stubs", "state", "run"] {
            std::fs::create_dir_all(f.p(d)).unwrap();
        }
        let mut stubs = vec![("fakessh", FAKE_SSH), ("remote/stubs/pgrep", STUB_PGREP)];
        stubs.push(("remote/stubs/systemctl", STUB_SYSTEMCTL));
        if cfg!(target_os = "macos") {
            stubs.push(("remote/stubs/uname", STUB_UNAME));
        }
        for (name, body) in stubs {
            std::fs::write(f.p(name), body).unwrap();
            std::fs::set_permissions(f.p(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::create_dir_all(f.p("remote/tools")).unwrap();
        for t in SYSTEM_TOOLS {
            let found =
                ["/usr/bin", "/bin"].iter().map(|d| Path::new(d).join(t)).find(|p| p.exists());
            if let Some(real) = found {
                std::os::unix::fs::symlink(real, f.p("remote/tools").join(t)).unwrap();
            }
        }
        f.source("0.0.1+fake1");
        f
    }

    fn p(&self, s: &str) -> PathBuf {
        self.dir.path().join(s)
    }

    /// (Re)creates the source directory with fake static binaries of `version`.
    #[expect(
        clippy::format_collect,
        clippy::format_push_string,
        reason = "test fixture; clarity over allocations"
    )]
    fn source(&self, version: &str) {
        let d = self.p("src");
        std::fs::create_dir_all(&d).unwrap();
        let mut sums = String::new();
        for (name, body) in [("sesa", fake_sesa(version)), ("sesad", fake_sesad(version))] {
            std::fs::write(d.join(name), &body).unwrap();
            std::fs::set_permissions(d.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
            let h: String =
                Sha256::digest(body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
            sums.push_str(&format!("{h}  {name}\n"));
        }
        std::fs::write(d.join("SHA256SUMS"), sums).unwrap();
    }

    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sesa"));
        c.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", self.p("home"))
            .env("XDG_CONFIG_HOME", self.p("home/config"))
            .env("SESA_STATE_DIR", self.p("state"))
            .env("SESA_SOCKET", self.p("run/sesad.sock"))
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_REMOTE_SSH", self.p("fakessh"))
            .env("FAKE_SSH_LOG", self.p("ssh.log"))
            .env("FAKE_REMOTE_HOME", self.p("remote"))
            .env("SESA_REMOTE_BIN_DIR", self.p("nonexistent"))
            .arg("--json")
            .arg("remote")
            .stdin(Stdio::null());
        c
    }

    fn remote(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> serde_json::Value {
        let o = self.remote(args);
        assert!(
            o.status.success(),
            "{args:?} failed: {}\n{}",
            String::from_utf8_lossy(&o.stderr),
            String::from_utf8_lossy(&o.stdout)
        );
        serde_json::from_slice(&o.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stdout)))
    }

    fn src_arg(&self) -> String {
        self.p("src").display().to_string()
    }

    /// Forward directory pattern inside the temp dir (the real /tmp/sesa-<user> stays untouched).
    fn fwd_arg(&self) -> String {
        self.p("fwd/sesa-%r").display().to_string()
    }

    fn fwd_dir(&self) -> PathBuf {
        let user =
            String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap();
        self.p(&format!("fwd/sesa-{}", user.trim()))
    }

    /// `sesa remote add fakehost --forward-dir <tmp> --source <src> ...`
    fn add(&self, extra: &[&str]) -> Output {
        let (s, w) = (self.src_arg(), self.fwd_arg());
        let mut a = vec!["add", "fakehost", "--forward-dir", &w, "--source", &s];
        a.extend_from_slice(extra);
        self.remote(&a)
    }

    fn add_ok(&self, extra: &[&str]) -> serde_json::Value {
        let o = self.add(extra);
        assert!(
            o.status.success(),
            "add {extra:?} failed: {}\n{}",
            String::from_utf8_lossy(&o.stderr),
            String::from_utf8_lossy(&o.stdout)
        );
        serde_json::from_slice(&o.stdout).unwrap()
    }
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn step<'a>(v: &'a serde_json::Value, id: &str) -> Option<&'a serde_json::Value> {
    v["steps"].as_array()?.iter().find(|s| s["id"] == id)
}

fn baks(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".sesa-bak-"))
        .count()
}

#[test]
fn dry_run_changes_nothing() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.p("home/.ssh")).unwrap();
    std::fs::write(f.p("home/.ssh/config"), "Host *\n    ForwardAgent no\n").unwrap();
    let v = f.add_ok(&["--dry-run"]);
    assert_eq!(v["dry_run"], true);
    assert_eq!(step(&v, "install").unwrap()["state"], "planned");
    let inc = step(&v, "ssh_include").unwrap();
    assert!(inc["detail"].as_str().unwrap().contains("+ Include config.d/sesa"));
    assert!(
        step(&v, "ssh_managed").unwrap()["detail"].as_str().unwrap().contains("RemoteForward ")
    );
    assert!(step(&v, "remote_config").unwrap()["detail"].as_str().unwrap().contains("+ [relay]"));
    // Nothing was written, locally or remotely.
    assert_eq!(read(&f.p("home/.ssh/config")), "Host *\n    ForwardAgent no\n");
    assert!(!f.p("home/.ssh/config.d/sesa").exists());
    assert!(!f.p("state/remotes.json").exists());
    assert!(!f.p("remote/.local/bin/sesa").exists());
    assert!(!f.p("remote/.config/sesa/config.toml").exists());
    assert!(!f.p("fwd").exists());
}

#[test]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
#[expect(clippy::assert_is_empty, reason = "the assertion reads as intended")]
fn add_list_status_upgrade_remove() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.p("home/.ssh")).unwrap();
    let original = "# mine\nHost *\n    ForwardAgent no\n";
    std::fs::write(f.p("home/.ssh/config"), original).unwrap();

    // Headless without --yes: refuses before changing anything.
    assert!(!f.add(&[]).status.success());
    assert!(!f.p("remote/.local/bin/sesa").exists());
    assert_eq!(read(&f.p("home/.ssh/config")), original);

    let v = f.add_ok(&["--yes"]);
    assert_eq!(v["status"], "ok");
    assert_eq!(v["relay_id"], "11111111-2222-3333-4444-555555555555");
    assert_eq!(v["trust"], "shared");
    // Binaries installed atomically with mode 0755, no temp files left.
    let bin = f.p("remote/.local/bin");
    for n in ["sesa", "sesad"] {
        assert_eq!(std::fs::metadata(bin.join(n)).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(read(&bin.join(n)), read(&f.p("src").join(n)));
    }
    assert_eq!(std::fs::read_dir(&bin).unwrap().count(), 2);
    // Remote forward dir (0700) and relay config.
    let fwd = f.fwd_dir();
    assert_eq!(std::fs::metadata(&fwd).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(
        read(&f.p("remote/.config/sesa/config.toml"))
            .contains(&format!("[relay]\nforward_dir = \"{}\"", fwd.display()))
    );
    // Managed ssh config and the Include as the first line; other content untouched; backup kept.
    let cfg = read(&f.p("home/.ssh/config"));
    assert!(cfg.starts_with("Include config.d/sesa\n"));
    assert!(cfg.ends_with(original));
    let managed = read(&f.p("home/.ssh/config.d/sesa"));
    assert!(managed.contains("Host fakehost"));
    assert!(managed.contains(&format!(
        "RemoteForward {}/upstream-%C.sock {}",
        f.fwd_arg(),
        f.p("run/sesad.sock").display()
    )));
    // Connection multiplexing in a private directory.
    assert!(managed.contains(&format!(
        "ControlMaster auto\n    ControlPath {}/%C\n    ControlPersist 10m",
        f.p("home/.ssh/sesa-cm").display()
    )));
    assert_eq!(
        std::fs::metadata(f.p("home/.ssh/sesa-cm")).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(baks(&f.p("home/.ssh")), 1);
    let bak = std::fs::read_dir(f.p("home/.ssh"))
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_string_lossy().starts_with("config.sesa-bak-"))
        .unwrap();
    assert_eq!(read(&bak.path()), original);
    // Record.
    let rec: serde_json::Value = serde_json::from_str(&read(&f.p("state/remotes.json"))).unwrap();
    assert_eq!(rec["remotes"][0]["name"], "fakehost");
    assert_eq!(rec["remotes"][0]["version"], "0.0.1+fake1");

    // Idempotent: a second add changes nothing and finds the relay paired.
    let before = (read(&f.p("home/.ssh/config")), managed.clone());
    let v = f.add_ok(&["--yes"]);
    assert_eq!(v["already_paired"], true);
    assert_eq!((read(&f.p("home/.ssh/config")), read(&f.p("home/.ssh/config.d/sesa"))), before);
    assert_eq!(baks(&f.p("home/.ssh")), 1);
    assert!(!f.p("remote/pgrep.log").exists(), "no relay restart without an upgrade");

    // list / status.
    let l = f.ok(&["list"]);
    assert_eq!(l["daemon"], false);
    assert_eq!(l["remotes"][0]["name"], "fakehost");
    let o = f
        .command()
        .env("SESA_REMOTE_BIN_DIR", f.src_arg())
        .args(["status", "fakehost"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let s: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(s["remotes"][0]["reachable"], true);
    assert_eq!(s["remotes"][0]["relation"], "same");
    assert_eq!(s["remotes"][0]["forward_live"], true);

    // Upgrade without a newer source is a no-op; with one it copies and updates the record.
    let src = f.src_arg();
    let u = f.ok(&["upgrade", "--all", "--yes", "--source", &src]);
    assert_eq!(u["remotes"][0]["upgraded"], false);
    f.source("0.0.2+fake2");
    let u = f.ok(&["upgrade", "fakehost", "--dry-run", "--source", &src]);
    assert_eq!(u["remotes"][0]["planned"], true);
    assert!(read(&bin.join("sesad")).contains("0.0.1+fake1"));
    let u = f.ok(&["upgrade", "fakehost", "--yes", "--source", &src]);
    assert_eq!(u["remotes"][0]["upgraded"], true);
    assert!(read(&bin.join("sesad")).contains("0.0.2+fake2"));
    assert!(read(&f.p("remote/pgrep.log")).contains("-x sesad"), "relay restarted");
    let rec: serde_json::Value = serde_json::from_str(&read(&f.p("state/remotes.json"))).unwrap();
    assert_eq!(rec["remotes"][0]["version"], "0.0.2+fake2");

    // Remove with --uninstall: block, record, binaries, [relay] section, key.
    std::fs::create_dir_all(f.p("remote/.config/sesa/relays")).unwrap();
    std::fs::write(f.p("remote/.config/sesa/relays/desk-1.key"), "k").unwrap();
    let r = f.ok(&["remove", "fakehost", "--uninstall", "--yes"]);
    assert_eq!(r["status"], "ok");
    assert!(!f.p("home/.ssh/config.d/sesa").exists());
    assert!(!bin.join("sesad").exists());
    assert!(!f.p("remote/.config/sesa/relays/desk-1.key").exists());
    assert!(!read(&f.p("remote/.config/sesa/config.toml")).contains("[relay]"));
    assert!(f.ok(&["list"])["remotes"].as_array().unwrap().is_empty());
}

#[test]
fn custom_ssh_config_uses_an_absolute_include() {
    let f = Fixture::new();
    let cfg = f.p("custom/ssh_config");
    let v = f.add_ok(&["--yes", "--ssh-config", cfg.to_str().unwrap(), "--name", "custom"]);
    assert_eq!(v["name"], "custom");
    let text = read(&cfg);
    assert_eq!(
        text.lines().next().unwrap(),
        format!("Include {}", f.p("custom/config.d/sesa").display())
    );
    assert!(read(&f.p("custom/config.d/sesa")).contains("Host fakehost"));
    // The user's real ssh config was not touched.
    assert!(!f.p("home/.ssh").exists());
}

#[test]
fn an_existing_forward_in_the_user_config_is_not_duplicated() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.p("home/.ssh")).unwrap();
    let mine = "Host fakehost\n    RemoteForward /tmp/sesa-%r/upstream-mine.sock /run/user/1000/sesa/sesad.sock\n";
    std::fs::write(f.p("home/.ssh/config"), mine).unwrap();
    let v = f.add_ok(&["--yes"]);
    assert_eq!(step(&v, "ssh_config").unwrap()["state"], "warning");
    assert_eq!(read(&f.p("home/.ssh/config")), mine);
    assert!(!f.p("home/.ssh/config.d/sesa").exists());
}

#[test]
fn unreachable_host_and_bad_input_fail_cleanly() {
    let f = Fixture::new();
    let mut c = f.command();
    c.env("FAKE_SSH_FAIL", "1").args(["add", "down", "--yes", "--source", &f.src_arg()]);
    let o = c.output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("ssh could not connect"));
    assert!(!f.p("home/.ssh").exists());
    assert!(!f.remote(&["add", "bad@host", "--yes"]).status.success());
    assert!(!f.remote(&["add", "-oProxyCommand=x", "--yes"]).status.success());
    let o = f.remote(&["remove", "nope", "--yes"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("no remote named nope"));
}

#[test]
fn user_multiplexing_settings_are_not_overridden() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.p("home/.ssh")).unwrap();
    std::fs::write(
        f.p("home/.ssh/config"),
        "Host *\n    ControlMaster auto\n    ControlPath ~/.ssh/cm-%C\n",
    )
    .unwrap();
    let v = f.add_ok(&["--yes"]);
    assert_eq!(step(&v, "ssh_control").unwrap()["state"], "warning");
    let managed = read(&f.p("home/.ssh/config.d/sesa"));
    assert!(managed.contains("RemoteForward"));
    assert!(!managed.contains("Control"));
    assert!(!f.p("home/.ssh/sesa-cm").exists());
}

#[test]
fn upgrade_refuses_a_managed_host_and_a_downgrade() {
    let f = Fixture::new();
    f.add_ok(&["--yes"]);
    let (src, bin) = (f.src_arg(), f.p("remote/.local/bin"));
    let stored = || -> serde_json::Value {
        serde_json::from_str(&read(&f.p("state/remotes.json"))).unwrap()
    };

    // The host got a newer sesa in the meantime: never copy the older one over it.
    std::fs::write(bin.join("sesad"), fake_sesad("0.0.9+host")).unwrap();
    let o = f.remote(&["upgrade", "fakehost", "--yes", "--source", &src]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not downgrading"));
    assert!(read(&bin.join("sesad")).contains("0.0.9+host"));
    assert_eq!(stored()["remotes"][0]["version"], "0.0.9+host");
    let u = f.ok(&["upgrade", "--all", "--yes", "--source", &src]);
    assert_eq!(u["remotes"][0]["upgraded"], false);

    // A systemd unit looks after sesad there.
    std::fs::write(f.p("remote/.unit"), "").unwrap();
    f.source("0.1.0+fake3");
    let o = f.remote(&["upgrade", "fakehost", "--yes", "--source", &src]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("package manager"));
    let u = f.ok(&["upgrade", "--all", "--yes", "--source", &src]);
    assert_eq!(u["remotes"][0]["managed"], true);
    assert!(read(&bin.join("sesad")).contains("0.0.9+host"));
    assert!(!f.p("remote/pgrep.log").exists());
    assert_eq!(stored()["remotes"][0]["managed"], true);
    assert_eq!(f.ok(&["list"])["remotes"][0]["upgrade_available"], false);
}

#[test]
fn add_keeps_the_sesa_of_a_managed_host() {
    let f = Fixture::new();
    let (pkg, bin) = (f.p("remote/pkg"), f.p("remote/.local/bin"));
    std::fs::create_dir_all(&pkg).unwrap();
    for (n, body) in [("sesa", fake_sesa("0.0.5+pkg")), ("sesad", fake_sesad("0.0.5+pkg"))] {
        std::fs::write(pkg.join(n), body).unwrap();
        std::fs::set_permissions(pkg.join(n), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (src, fwd) = (f.src_arg(), f.fwd_arg());
    let run = |args: &[&str]| -> serde_json::Value {
        let o = f.command().env("FAKE_PKG_SESAD", pkg.join("sesad")).args(args).output().unwrap();
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let add = |extra: &[&str]| {
        let mut a = vec!["add", "fakehost", "--forward-dir", &fwd, "--source", &src, "--yes"];
        a.extend_from_slice(extra);
        run(&a)
    };
    let stored = || -> serde_json::Value {
        serde_json::from_str(&read(&f.p("state/remotes.json"))).unwrap()
    };

    // `--yes` alone copies nothing; the host's own sesa is paired and recorded.
    let v = add(&[]);
    assert_eq!(step(&v, "install").unwrap()["state"], "warning");
    assert_eq!(v["version"], "0.0.5+pkg");
    assert!(!bin.join("sesad").exists());
    assert_eq!(stored()["remotes"][0]["bin_dir"], pkg.to_str().unwrap());
    assert_eq!(stored()["remotes"][0]["managed"], true);

    // `--install` with a newer host: a warning, not an error.
    let v = add(&["--install"]);
    assert!(step(&v, "install").unwrap()["title"].as_str().unwrap().contains("not downgrading"));
    assert!(!bin.join("sesad").exists());

    // `--install` with newer binaries insists.
    f.source("0.1.0+fake2");
    let v = add(&["--install"]);
    assert_eq!(step(&v, "managed").unwrap()["state"], "warning");
    assert!(read(&bin.join("sesad")).contains("0.1.0+fake2"));

    // The version in use is the packaged one; the copy is reported.
    let s = run(&["status", "fakehost"]);
    assert_eq!(s["remotes"][0]["remote_version"], "0.0.5+pkg");
    assert_eq!(s["remotes"][0]["stale_bin_copy"], true);
    assert_eq!(run(&["list"])["remotes"][0]["stale_bin_copy"], true);

    // Uninstall removes the copy, and never the host's own sesa.
    run(&["remove", "fakehost", "--uninstall", "--yes"]);
    assert!(!bin.join("sesad").exists());
    add(&[]);
    run(&["remove", "fakehost", "--uninstall", "--yes"]);
    assert!(pkg.join("sesad").exists() && pkg.join("sesa").exists());
}
