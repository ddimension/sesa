//! `sesa hub gateway add|list|remove`, `sesa hub key` without a daemon (ADR 0027). `ssh-keyscan`
//! is replaced by a script in front of `PATH` that prints a real host key line.

// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Env {
    dir: tempfile::TempDir,
    fingerprint: String,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        // a throwaway host key (generated here, never used for anything else)
        let key = dir.path().join("hostkey");
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .expect("ssh-keygen is needed for the hub CLI tests");
        assert!(st.success());
        let pubkey = std::fs::read_to_string(dir.path().join("hostkey.pub")).unwrap();
        let mut it = pubkey.split_whitespace();
        let (kind, blob) = (it.next().unwrap(), it.next().unwrap());
        let fp = Command::new("ssh-keygen")
            .arg("-lf")
            .arg(dir.path().join("hostkey.pub"))
            .output()
            .unwrap();
        let fingerprint = String::from_utf8_lossy(&fp.stdout)
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_owned();
        let scan = bin.join("ssh-keyscan");
        // prints `<last argument> <key>` like ssh-keyscan (host or [host]:port)
        std::fs::write(
            &scan,
            format!(
                "#!/bin/sh\nfor a; do last=$a; done\nport=22\nwhile [ $# -gt 0 ]; do [ \"$1\" = -p ] && port=$2; shift; done\nif [ \"$port\" = 22 ]; then echo \"$last {kind} {blob}\"; else echo \"[$last]:$port {kind} {blob}\"; fi\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&scan, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("config.toml"), "[hub]\n# my hub\n").unwrap();
        Self { dir, fingerprint }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn run(&self, args: &[&str]) -> Output {
        let home: &Path = self.dir.path();
        Command::new(env!("CARGO_BIN_EXE_sesa"))
            .env_clear()
            .env("HOME", home)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    home.join("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_SOCKET", home.join("run/none.sock"))
            .env("SESA_STATE_DIR", self.state())
            .arg("--config")
            .arg(home.join("config.toml"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn gateway_add_list_remove() {
    let e = Env::new();
    // a wrong fingerprint changes nothing
    let o = e.run(&[
        "hub",
        "gateway",
        "add",
        "gw1",
        "--ssh",
        "sesa@runner-1.example.org",
        "--known-host-fingerprint",
        "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ]);
    assert!(!o.status.success());
    assert!(
        text(&o.stderr).contains("does not match"),
        "{}",
        text(&o.stderr)
    );
    assert!(!e.state().join("hub/known_hosts").exists());
    assert_eq!(
        std::fs::read_to_string(e.dir.path().join("config.toml")).unwrap(),
        "[hub]\n# my hub\n"
    );
    // no terminal and no fingerprint: refused, with the way out
    let o = e.run(&["hub", "gateway", "add", "gw1", "--ssh", "sesa@runner-1"]);
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("--known-host-fingerprint"));
    // unsafe input is refused before anything is written
    for args in [
        vec!["--ssh", "-oProxyCommand=x"],
        vec!["--ssh", "sesa@h", "--ssh-option", "ProxyCommand=x"],
        vec!["--ssh", "sesa@h", "--ssh-option", "Port"],
    ] {
        let mut a = vec!["hub", "gateway", "add", "bad"];
        a.extend(args);
        let fp = e.fingerprint.clone();
        a.extend(["--known-host-fingerprint", &fp]);
        let o = e.run(&a);
        assert!(!o.status.success(), "{a:?}");
    }
    assert!(!e.state().join("hub/known_hosts").exists());

    // the right fingerprint: host key stored (0600), entry written, comments kept
    let fp = e.fingerprint.clone();
    let o = e.run(&[
        "hub",
        "gateway",
        "add",
        "gw1",
        "--ssh",
        "sesa@runner-1.example.org",
        "--ssh-option",
        "Port=2222",
        "--trust",
        "personal",
        "--known-host-fingerprint",
        &fp,
    ]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let kh = e.state().join("hub/known_hosts");
    let known = std::fs::read_to_string(&kh).unwrap();
    assert!(
        known.starts_with("[runner-1.example.org]:2222 ssh-ed25519 "),
        "{known}"
    );
    assert_eq!(
        std::fs::metadata(&kh).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let cfg = std::fs::read_to_string(e.dir.path().join("config.toml")).unwrap();
    assert!(
        cfg.contains("# my hub") && cfg.contains("[[hub.gateway]]"),
        "{cfg}"
    );
    let parsed = sesa_core::config::Config::from_toml_str(&cfg).unwrap();
    let g = &parsed.hub_gateways()[0];
    assert_eq!(g.name, "gw1");
    assert_eq!(g.ssh, "sesa@runner-1.example.org");
    assert_eq!(g.ssh_options, ["Port=2222"]);
    assert_eq!(g.trust, sesa_core::model::RelayTrust::Personal);
    // a second add with the same name is refused
    let o = e.run(&[
        "hub",
        "gateway",
        "add",
        "gw1",
        "--ssh",
        "sesa@other",
        "--known-host-fingerprint",
        &fp,
    ]);
    assert!(!o.status.success());

    // list (text and json)
    let o = e.run(&["hub", "gateway", "list"]);
    let out = text(&o.stdout);
    assert!(
        o.status.success() && out.contains("gw1") && out.contains("personal"),
        "{out}"
    );
    let o = e.run(&["--json", "hub", "gateway", "list"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["gateways"][0]["name"], "gw1");

    // the key command prints the restricted authorized_keys line
    let o = e.run(&["hub", "key"]);
    let out = text(&o.stdout);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        out.contains("restrict,port-forwarding,command=\"/bin/false\" ssh-ed25519 "),
        "{out}"
    );
    assert_eq!(
        std::fs::metadata(e.state().join("hub/id_ed25519"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // remove, forgetting the host key
    let o = e.run(&["hub", "gateway", "remove", "gw1", "--forget-host-key"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let cfg = std::fs::read_to_string(e.dir.path().join("config.toml")).unwrap();
    assert!(!cfg.contains("gw1") && cfg.contains("# my hub"), "{cfg}");
    assert!(
        !std::fs::read_to_string(&kh)
            .unwrap_or_default()
            .contains("runner-1")
    );
    let o = e.run(&["hub", "gateway", "remove", "gw1"]);
    assert!(!o.status.success());
    // the status needs a running daemon
    assert!(!e.run(&["hub", "status"]).status.success());
}
