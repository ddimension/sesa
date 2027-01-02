//! Runs the built `sesa` binary against an in-process `sesad` (mock backend) and a fake
//! Vaultwarden HTTP server.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use sesa_client::Client;
use sesa_client::proto::ClientKind;
use sesa_core::config::Config;
use sesad::accounts::{MockFactory, secrets};
use sesad::{Daemon, DaemonOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

[approver]
# the default is off on Windows
cli = true
cli_presence = "off"
"#;

struct Env {
    daemon: Daemon,
    dir: tempfile::TempDir,
}

impl Env {
    async fn start() -> Self {
        Self::start_version(None).await
    }

    /// `version`: version the daemon reports (default: the build version).
    async fn start_version(version: Option<&str>) -> Self {
        Self::start_with(version, MockFactory::new().unlocked()).await
    }

    async fn start_with(version: Option<&str>, factory: MockFactory) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(CONFIG).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            Arc::new(factory),
        );
        opts.pairing_min_interval = Duration::ZERO;
        opts.session_source = None;
        opts.quick_kdf = sesad::quick::KdfParams::light();
        if let Some(v) = version {
            opts.version = v.to_owned();
        }
        Self { daemon: Daemon::start(opts).await.unwrap(), dir }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        cmd_in(
            self.dir.path(),
            Some(self.daemon.socket_path()),
            Some(self.daemon.state_dir()),
            args,
        )
    }

    async fn out(&self, args: &[&str]) -> Output {
        let mut c = self.cmd(args);
        tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap()
    }

    fn token(&self) -> PathBuf {
        self.dir.path().join("agent.token")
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

    /// Waits for a pending request and approves it through the CLI (`sesa decide`).
    async fn approve_next(&self, extra: &[&str]) {
        let c = self.approver().await;
        for _ in 0..200 {
            if let Some(p) = c.list_pending().await.unwrap().first() {
                let id = p.id.to_string();
                let mut args = vec!["decide", id.as_str(), "--approve"];
                args.extend_from_slice(extra);
                let o = self.out(&args).await;
                assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no pending request appeared");
    }
}

fn cmd_in(home: &Path, sock: Option<&Path>, state: Option<&Path>, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sesa"));
    c.env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        // Never start a real daemon from these tests (they run their own in-process daemon).
        .env("SESA_NO_AUTOSTART", "1")
        .args(args)
        .stdin(Stdio::null());
    if let Some(s) = sock {
        c.env("SESA_SOCKET", s);
    } else {
        c.env("SESA_SOCKET", home.join("none.sock"));
    }
    if let Some(s) = state {
        c.env("SESA_STATE_DIR", s);
    }
    c
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_with_key_by_default_and_use_via_agent() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::start().await;
    let mut pair: Child =
        env.cmd(&["pair", "--name", "keyed"]).stderr(Stdio::null()).spawn().unwrap();
    env.approve_next(&["--renew", "1h"]).await;
    assert!(tokio::task::spawn_blocking(move || pair.wait().unwrap()).await.unwrap().success());
    let key = env.dir.path().join("config/sesa/agents/keyed.key");
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!env.dir.path().join("config/sesa/token").exists());
    // pairing again with the same name refuses to overwrite the key
    let o = env.out(&["pair", "--name", "keyed"]).await;
    assert!(!o.status.success());
    // no bearer token exists for this agent: use the key via --agent, --key-file and SESA_AGENT
    let o = env.out(&["my-grants", "--agent", "keyed"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env.out(&["my-grants", "--key-file", key.to_str().unwrap()]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let mut c = env.cmd(&["my-grants"]);
    c.env("SESA_AGENT", "keyed");
    let o = tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env.out(&["my-grants", "--agent", "nobody"]).await;
    assert!(!o.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
#[expect(
    clippy::items_after_statements,
    reason = "imports sit next to the only step that needs them"
)]
async fn pair_approve_run_masks_and_propagates_exit_code() {
    let env = Env::start().await;
    let token = env.token();
    let t = token.to_str().unwrap().to_owned();

    // pair: waits for approval
    let mut pair: Child = env
        .cmd(&["pair", "--name", "cli-test", "--bearer", "--token-file", &t])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    env.approve_next(&["--renew", "1h"]).await;
    let st = tokio::task::spawn_blocking(move || pair.wait().unwrap()).await.unwrap();
    assert!(st.success());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&token).unwrap().permissions().mode() & 0o777, 0o600);

    // run: needs approval, output of the child is masked
    let mut c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--item",
        "demo-login",
        "--map",
        "X=password",
        "--reason",
        "test",
        "--",
        "sh",
        "-c",
        "echo value=$X; echo err=$X >&2",
    ]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    env.approve_next(&["--duration", "1h"]).await;
    let o = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let (so, se) = (text(&o.stdout), text(&o.stderr));
    assert!(so.contains("value=<concealed by sesa>"), "{so}");
    assert!(se.contains("err=<concealed by sesa>"), "{se}");
    assert!(!so.contains(secrets::PASSWORD) && !se.contains(secrets::PASSWORD));

    // covered by the grant now; exit code is propagated; token env is not inherited
    let o = env
        .out(&[
            "run",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "X=password",
            "--reason",
            "t",
            "--",
            "sh",
            "-c",
            "test -z \"$SESA_TOKEN$SESA_TOKEN_FILE\" && exit 7",
        ])
        .await;
    assert_eq!(o.status.code(), Some(7), "{}", text(&o.stderr));

    // --no-mask shows the value
    let o = env
        .out(&[
            "run",
            "--no-mask",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "X=password",
            "--reason",
            "t",
            "--",
            "sh",
            "-c",
            "echo $X",
        ])
        .await;
    assert!(text(&o.stdout).contains(secrets::PASSWORD));

    // reveal is disabled by default policy
    let o = env
        .out(&[
            "get",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "X=password",
            "--reason",
            "t",
        ])
        .await;
    assert_eq!(o.status.code(), Some(3), "{}", text(&o.stderr));
    assert!(!text(&o.stdout).contains(secrets::PASSWORD));

    // --no-wait without grant for another field: exit 6 and request id
    let o = env
        .out(&[
            "run",
            "--no-wait",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "K=field:api_key",
            "--reason",
            "t",
            "--",
            "true",
        ])
        .await;
    assert_eq!(o.status.code(), Some(6), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("pending approval"));

    // approver views (json)
    let o = env.out(&["--json", "grants"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    let o = env.out(&["--json", "status"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["pending"], 1);
    // The default text output stays the short table.
    let o = env.out(&["status"]).await;
    let short = text(&o.stdout);
    assert!(short.contains("ACCOUNT") && short.contains("pending requests: 1"), "{short}");
    assert!(!short.contains("Daemon"), "{short}");
    // --verbose: sections.
    let o = env.out(&["status", "--verbose"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let long = text(&o.stdout);
    for s in ["Daemon", "Accounts", "Relays", "Active agents", "Counters (last 24h", "Endpoints"] {
        assert!(long.contains(s), "missing {s}: {long}");
    }
    // --json: the full report plus the legacy keys.
    let o = env.out(&["status", "--json", "--window", "7d"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    for k in ["daemon", "accounts", "relays", "agents", "counters", "endpoints", "generated_at"] {
        assert!(v.get(k).is_some(), "missing {k}: {v}");
    }
    assert_eq!(v["pending"], 1);
    assert_eq!(v["counters"]["window"], "7d");
    assert!(v["counters"]["deliveries"]["run"].is_u64());
    assert!(v["accounts"][0]["last_sync"].is_string() || v["accounts"][0]["last_sync"].is_null());
    let o = env.out(&["status", "--window", "2h"]).await;
    assert!(!o.status.success());
    let o = env.out(&["my-grants", "--token-file", &t]).await;
    assert!(text(&o.stdout).contains("active"), "{}", text(&o.stdout));
    let o = env.out(&["renew", "--token-file", &t]).await;
    assert!(o.status.success());

    // unreachable daemon
    let mut c = cmd_in(env.dir.path(), None, Some(env.daemon.state_dir()), &["status"]);
    let o = tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap();
    assert_eq!(o.status.code(), Some(4));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pick_auto_profiles_and_items() {
    let env = Env::start().await;
    // Humans never list the vault in the CLI (ADR 0023): no identity = refused.
    for args in [
        &["items"][..],
        &["items", "--search", "demo"][..],
        &["pick", "--item", "demo-login", "--auto"][..],
    ] {
        let o = env.out(args).await;
        assert_eq!(o.status.code(), Some(3), "{args:?}");
        let e = text(&o.stderr);
        assert!(e.contains("only available in the sesa GUI"), "{e}");
        assert!(!text(&o.stdout).contains("demo-login"));
    }
    let t = paired(&env).await;
    // Agent identity without a search scope: nothing, naming the missing scope.
    let o = env.out(&["items", "--token-file", &t]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("no search scope assigned"), "{}", text(&o.stderr));
    let o = env.out(&["pick", "--token-file", &t, "--item", "demo-login", "--auto"]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("no search scope assigned"));
    let o = env.out(&["agents", "scope", "add", "mcp-test", "vault:alice/personal"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));

    let o = env
        .out(&["pick", "--token-file", &t, "--item", "demo-login", "--auto", "--prefix", "DB"])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let map = text(&o.stdout);
    for want in ["DB_USER=username", "DB_PASS=password", "DB_TOTP=totp"] {
        assert!(map.contains(want), "{map}");
    }
    let o = env
        .out(&[
            "pick",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--auto",
            "--format",
            "run",
            "--save",
            "demo",
        ])
        .await;
    let run = text(&o.stdout);
    assert!(run.starts_with("sesa run --item vw://home/alice/personal/"), "{run}");
    let o = env
        .out(&["pick", "--token-file", &t, "--item", "demo-login", "--auto", "--format", "profile"])
        .await;
    assert!(text(&o.stdout).contains("map = "));
    let o = env.out(&["profile", "list"]).await;
    assert_eq!(text(&o.stdout).trim(), "demo");
    let o = env.out(&["profile", "show", "demo"]).await;
    assert!(text(&o.stdout).contains("item = "));
    let o = env.out(&["items", "--token-file", &t, "--search", "demo"]).await;
    assert!(text(&o.stdout).contains("demo-login"), "{}", text(&o.stderr));
    for s in secrets::ALL {
        assert!(!text(&o.stdout).contains(s), "leaked a value");
    }
    let o = env.out(&["pick", "--token-file", &t, "--item", "nope", "--auto"]).await;
    assert_eq!(o.status.code(), Some(1));
    let o = env.out(&["profile", "remove", "demo"]).await;
    assert!(o.status.success());
}

/// Minimal HTTP responder: `/api/config`, `/api/alive`, `/identity/sso/prevalidate`.
async fn fake_server(sso: bool) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("").to_owned();
                let (status, body) = if path.starts_with("/api/config") {
                    ("200 OK", r#"{"version":"2026.6.0","server":{"name":"Vaultwarden"},"object":"config"}"#.to_owned())
                } else if path.starts_with("/api/alive") {
                    ("200 OK", r#""2026-01-01T00:00:00Z""#.to_owned())
                } else if path.starts_with("/identity/sso/prevalidate") {
                    if sso {
                        ("200 OK", r#"{"token":"abc"}"#.to_owned())
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"message":"SSO sign-in is not available"}"#.to_owned(),
                        )
                    }
                } else {
                    ("404 Not Found", String::new())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
#[expect(
    clippy::items_after_statements,
    reason = "imports sit next to the only step that needs them"
)]
async fn server_and_account_management_with_fake_vaultwarden() {
    let home = tempfile::tempdir().unwrap();
    let run = |args: Vec<String>| {
        let h = home.path().to_owned();
        async move {
            let mut c =
                cmd_in(&h, None, None, &args.iter().map(String::as_str).collect::<Vec<_>>());
            tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap()
        }
    };
    let cfg_path = home.path().join("config/sesa/config.toml");
    let sso_url = fake_server(true).await;
    let plain_url = fake_server(false).await;

    let o = run(vec![
        "server".into(),
        "add".into(),
        "--id".into(),
        "sso1".into(),
        "--url".into(),
        sso_url.clone(),
    ])
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("SSO enabled") && text(&o.stderr).contains("2026.6.0"),
        "{}",
        text(&o.stderr)
    );
    let o = run(vec!["server".into(), "add".into(), "--url".into(), plain_url.clone()]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("SSO not enabled"));

    let cfg = Config::load(&cfg_path).unwrap();
    assert_eq!(cfg.instances.len(), 2);
    assert!(cfg.instances[0].sso && !cfg.instances[1].sso);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);

    // test + list
    let o = run(vec!["--json".into(), "server".into(), "test".into(), "sso1".into()]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["probe"]["sso"], true);
    assert_eq!(v["probe"]["version"], "2026.6.0");
    assert_eq!(v["probe"]["reachable"], true);
    assert!(text(&run(vec!["server".into(), "list".into()]).await.stdout).contains("sso1"));

    // accounts: SSO account on non-SSO server is rejected, comments survive
    let first = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(&cfg_path, format!("# keep me\n{first}")).unwrap();
    let id2 = cfg.instances[1].id.to_string();
    let o = run(vec![
        "account".into(),
        "add".into(),
        "--server".into(),
        id2.clone(),
        "--email".into(),
        "a@x.example".into(),
        "--auth".into(),
        "sso".into(),
    ])
    .await;
    assert!(!o.status.success());
    let o = run(vec![
        "account".into(),
        "add".into(),
        "--server".into(),
        "sso1".into(),
        "--email".into(),
        "bob@x.example".into(),
        "--auth".into(),
        "sso".into(),
        "--default".into(),
    ])
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let after = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(after.starts_with("# keep me"));
    let cfg = Config::load(&cfg_path).unwrap();
    assert_eq!(cfg.accounts[0].id.as_str(), "bob");
    assert!(
        text(&run(vec!["account".into(), "list".into()]).await.stdout).contains("bob@x.example")
    );

    // removal rules
    assert!(!run(vec!["server".into(), "remove".into(), "sso1".into()]).await.status.success());
    assert!(run(vec!["account".into(), "remove".into(), "bob".into()]).await.status.success());
    assert!(run(vec!["server".into(), "remove".into(), "sso1".into()]).await.status.success());
    assert_eq!(Config::load(&cfg_path).unwrap().instances.len(), 1);

    // unreachable server
    let o = run(vec![
        "server".into(),
        "add".into(),
        "--id".into(),
        "dead".into(),
        "--url".into(),
        "http://127.0.0.1:1".into(),
    ])
    .await;
    assert!(!o.status.success());
    let o = run(vec![
        "server".into(),
        "add".into(),
        "--id".into(),
        "dead".into(),
        "--url".into(),
        "http://127.0.0.1:1".into(),
        "--sso".into(),
        "false".into(),
        "--skip-test".into(),
    ])
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
}

// ---------------------------------------------------------------------------------------------
// MCP server

struct Mcp {
    child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
    raw_out: Arc<std::sync::Mutex<Vec<u8>>>,
    raw_err: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl Mcp {
    fn spawn(env: &Env, args: &[&str]) -> Self {
        Self::spawn_cmd(env.cmd(args))
    }

    fn spawn_cmd(c: Command) -> Self {
        let mut c = tokio::process::Command::from(c);
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let mut child = c.spawn().unwrap();
        let stdin = child.stdin.take();
        let (tx, lines) = tokio::sync::mpsc::unbounded_channel();
        let raw_out = Arc::new(std::sync::Mutex::new(Vec::new()));
        let raw_err = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (mut so, mut se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let ro = raw_out.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = so.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                ro.lock().unwrap().extend_from_slice(&chunk[..n]);
                buf.extend_from_slice(&chunk[..n]);
                while let Some(i) = buf.iter().position(|b| *b == b'\n') {
                    let l: Vec<u8> = buf.drain(..=i).collect();
                    let _ = tx.send(String::from_utf8_lossy(&l).trim().to_owned());
                }
            }
        });
        let re = raw_err.clone();
        tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = se.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                re.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        });
        Self { child, stdin, lines, raw_out, raw_err }
    }

    async fn send(&mut self, v: serde_json::Value) {
        let mut s = v.to_string();
        s.push('\n');
        let i = self.stdin.as_mut().unwrap();
        i.write_all(s.as_bytes()).await.unwrap();
        i.flush().await.unwrap();
    }

    async fn recv(&mut self) -> serde_json::Value {
        let l = tokio::time::timeout(Duration::from_secs(20), self.lines.recv())
            .await
            .expect("mcp reply timeout")
            .expect("mcp closed");
        serde_json::from_str(&l).unwrap()
    }

    async fn call(&mut self, id: u64, tool: &str, args: serde_json::Value) {
        self.send(serde_json::json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":tool,"arguments":args}}))
            .await;
    }
}

/// Pairs an agent through the CLI and returns the token file.
async fn paired(env: &Env) -> String {
    let t = env.token().to_str().unwrap().to_owned();
    let mut pair: Child = env
        .cmd(&["pair", "--name", "mcp-test", "--bearer", "--token-file", &t])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    env.approve_next(&["--renew", "1h"]).await;
    assert!(tokio::task::spawn_blocking(move || pair.wait().unwrap()).await.unwrap().success());
    t
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
#[expect(clippy::similar_names, reason = "`text` and `tok` are clear here")]
async fn mcp_server_never_leaks_values() {
    use base64::Engine;
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);

    // initialize: instructions + server info
    m.send(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}))
        .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["serverInfo"]["name"], "sesa");
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    let ins = r["result"]["instructions"].as_str().unwrap();
    assert!(ins.contains("You never receive secret values") && ins.contains("run_with_secrets"));
    m.send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;

    // tools/list: schemas with required reason
    m.send(serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    let r = m.recv().await;
    let tools = r["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "pair_project",
            "list_access",
            "list_items",
            "request_access",
            "create_secret",
            "verify_secret",
            "passkey_get",
            "passkey_create",
            "share_via_send",
            "run_with_secrets",
            "ssh_exec",
            "ssh_su_exec",
            "ssh_session",
            "ssh_copy",
            "list_hosts"
        ]
    );
    for t in tools
        .iter()
        .filter(|t| matches!(t["name"].as_str(), Some("request_access" | "run_with_secrets")))
    {
        assert!(t["inputSchema"]["required"].as_array().unwrap().contains(&"reason".into()));
    }
    m.send(serde_json::json!({"jsonrpc":"2.0","id":99,"method":"nope"})).await;
    assert_eq!(m.recv().await["error"]["code"], -32601);

    // run_with_secrets: approved with masked output; value and its base64 never come back
    m.call(
        3,
        "run_with_secrets",
        serde_json::json!({
        "item":"demo-login","mapping":"DB_PASS=password","reason":"mcp test",
        "command":"echo $DB_PASS; echo $DB_PASS | base64; echo $SESA_TOKEN_FILE-end"}),
    )
    .await;
    env.approve_next(&["--duration", "1h"]).await;
    let r = m.recv().await;
    let res = &r["result"];
    assert_eq!(res["isError"], false, "{r}");
    assert_eq!(res["structuredContent"]["exit_code"], 0, "{r}");
    let txt = res["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("<concealed by sesa>"), "{txt}");
    assert!(txt.contains("Values were not stored"));
    let b64 = base64::engine::general_purpose::STANDARD;
    for s in secrets::ALL {
        assert!(!r.to_string().contains(s), "result leaks a value");
    }
    for v in [format!("{}\n", secrets::PASSWORD), secrets::PASSWORD.to_owned()] {
        assert!(!r.to_string().contains(&b64.encode(&v)), "result leaks base64");
    }
    assert!(txt.contains("-end"), "token file env must be cleared, rest intact: {txt}");
    assert!(!txt.contains(&t));

    // ssh_exec refuses a hand-built su fed with a vault password (pty wrapper `script`) before
    // any approval request exists, and points to ssh_su_exec
    m.call(
        40,
        "ssh_exec",
        serde_json::json!({
        "host":"web1.example.invalid","item":"demo-login","mapping":"ROOT_PW=password",
        "reason":"install as root",
        "command":"printf '%s\\n' \"$ROOT_PW\" | script -qec \"su -c /home/t/x.sh root\" /dev/null"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    let txt = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("ssh_su_exec") && txt.contains("`su`"), "{txt}");

    // list_access shows handles only
    m.call(4, "list_access", serde_json::json!({})).await;
    let r = m.recv().await;
    let g = &r["result"]["structuredContent"]["grants"][0];
    assert_eq!(g["item"], "demo-login");
    assert_eq!(g["output_mode"], "masked");
    let gid = g["grant_id"].as_str().unwrap().to_owned();

    // grant_id form works without a prompt
    m.call(
        5,
        "run_with_secrets",
        serde_json::json!({
        "grant_id": gid, "reason":"again", "command":"test -n \"$DB_PASS\" && echo set"}),
    )
    .await;
    let r = m.recv().await;
    assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("set"), "{r}");

    // exit-code-only + command pattern on another item
    m.call(
        6,
        "run_with_secrets",
        serde_json::json!({
        "item":"org-item","mapping":"O=password","reason":"bound","command":"echo $O; exit 4"}),
    )
    .await;
    env.approve_next(&[
        "--duration",
        "1h",
        "--output-mode",
        "exit-code-only",
        "--command-pattern",
        "echo *",
    ])
    .await;
    let r = m.recv().await;
    let sc = &r["result"]["structuredContent"];
    assert_eq!(sc["exit_code"], 4, "{r}");
    assert_eq!(sc["output_mode"], "exit-code-only");
    assert!(sc.get("stdout").is_none() && sc.get("stderr").is_none());
    assert!(!r["result"]["content"][0]["text"].as_str().unwrap().contains(secrets::ORG_PASSWORD));
    // matching command: no prompt
    m.call(
        7,
        "run_with_secrets",
        serde_json::json!({
        "item":"org-item","mapping":"O=password","reason":"bound","command":"echo again"}),
    )
    .await;
    assert_eq!(m.recv().await["result"]["structuredContent"]["exit_code"], 0);
    // not matching: approval needed again and the prompt shows the command; deny it
    m.call(
        8,
        "run_with_secrets",
        serde_json::json!({
        "item":"org-item","mapping":"O=password","reason":"bound","command":"cat /etc/hostname"}),
    )
    .await;
    let c = env.approver().await;
    let mut shown = None;
    for _ in 0..200 {
        if let Some(p) = c.list_pending().await.unwrap().first() {
            shown = Some(p.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let p = shown.expect("approval needed for a different command");
    let sesa_client::proto::PendingKind::Access { command, why, .. } = &p.kind else { panic!() };
    assert_eq!(command.as_deref(), Some("cat /etc/hostname"));
    assert_eq!(*why, sesa_core::policy::ApprovalReason::CommandNotCovered);
    let o = env.out(&["decide", &p.id.to_string(), "--deny"]).await;
    assert!(o.status.success());
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(r["result"]["structuredContent"]["status"], "denied");

    // everything the server ever wrote
    drop(m.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(5), m.child.wait()).await;
    let out = m.raw_out.lock().unwrap().clone();
    let err = m.raw_err.lock().unwrap().clone();
    let tok = std::fs::read_to_string(&t).unwrap();
    for (what, bytes) in [("stdout", out), ("stderr", err)] {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        for s in secrets::ALL.iter().copied().chain([tok.trim()]) {
            assert!(!text.contains(s), "{what} leaks `{s}`");
            assert!(!text.contains(&b64.encode(s)), "{what} leaks base64 of a value");
        }
        assert!(!text.contains(&b64.encode(format!("{}\n", secrets::PASSWORD))));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_without_token_tells_the_user_to_pair() {
    let env = Env::start().await;
    let missing = env.dir.path().join("none.token");
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", missing.to_str().unwrap()]);
    m.call(1, "list_access", serde_json::json!({})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true);
    assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("sesa pair --name"));
    m.call(2, "run_with_secrets", serde_json::json!({"command": ""})).await;
    assert_eq!(m.recv().await["result"]["isError"], true);
    drop(m.stdin.take());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
async fn search_scope_cli_and_mcp_list_items() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);

    // No scope: a clear error, no results.
    m.call(1, "list_items", serde_json::json!({"query": "demo"})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    let txt = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("no search scope assigned"), "{txt}");

    // CLI: add, list, options, remove, clear.
    let o = env.out(&["agents", "scope", "add", "mcp-test", "vault:alice/personal"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env.out(&["agents", "scope", "list", "mcp-test"]).await;
    let l = text(&o.stdout);
    assert!(l.contains("vault:alice/personal"), "{l}");
    assert!(l.contains("show_uri_hosts: off") && l.contains("restrict_requests: off"));
    let o = env
        .out(&["agents", "set", "mcp-test", "--show-uri-hosts", "on", "--restrict-requests", "on"])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let l = text(&env.out(&["agents", "scope", "list", "mcp-test"]).await.stdout);
    assert!(l.contains("show_uri_hosts: on") && l.contains("restrict_requests: on"), "{l}");
    let o = env.out(&["agents", "scope", "add", "mcp-test", "folder:alice/Nope"]).await;
    assert!(!o.status.success());

    // MCP: metadata only, ref usable in request_access.
    m.call(2, "list_items", serde_json::json!({"query": "demo"})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    for s in secrets::ALL {
        assert!(!r.to_string().contains(s), "leaked a value");
    }
    let items = r["result"]["structuredContent"]["items"].as_array().unwrap();
    let demo = items.iter().find(|i| i["name"] == "demo-login").expect("demo-login");
    assert!(demo["path"].as_str().unwrap().contains("Personal vault"));
    let iref = demo["item_ref"].as_str().unwrap().to_owned();
    m.call(
        3,
        "request_access",
        serde_json::json!({"item": iref, "mapping": "DB_PASS=password", "reason": "scope test"}),
    )
    .await;
    env.approve_next(&["--duration", "once"]).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "granted", "{r}");

    // restrict_requests: an item outside the scope is refused at once.
    m.call(
        4,
        "request_access",
        serde_json::json!({"item": "vw://home/alice/org/some-org-item", "mapping": "X=password", "reason": "outside"}),
    )
    .await;
    let r = m.recv().await;
    assert_ne!(r["result"]["structuredContent"]["status"], "granted", "{r}");

    let o = env.out(&["agents", "scope", "remove", "mcp-test", "vault:alice/personal"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env.out(&["agents", "scope", "clear", "mcp-test"]).await;
    assert!(o.status.success());
    m.call(5, "list_items", serde_json::json!({})).await;
    assert_eq!(m.recv().await["result"]["isError"], true);
    drop(m.stdin.take());

    // `sesa pair --scope` proposes, `sesa approve` accepts the proposal (or --no-scope drops it).
    let t2 = env.dir.path().join("p2.token");
    let mut pair = env
        .cmd(&[
            "pair",
            "--name",
            "scoped",
            "--bearer",
            "--token-file",
            t2.to_str().unwrap(),
            "--scope",
            "vault:alice/personal",
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let c = env.approver().await;
    let pend = loop {
        if let Some(p) = c.list_pending().await.unwrap().first() {
            break p.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let sesa_client::proto::PendingKind::Pairing { proposed_scope, .. } = &pend.kind else {
        panic!()
    };
    assert_eq!(proposed_scope.len(), 1);
    let o = env.out(&["decide", &pend.id.to_string(), "--approve"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    tokio::task::spawn_blocking(move || pair.wait().unwrap()).await.unwrap();
    let l = text(&env.out(&["agents", "scope", "list", "scoped"]).await.stdout);
    assert!(l.contains("vault:alice/personal"), "{l}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_request_access_is_a_dry_run_that_keeps_once_grants() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);
    m.call(
        1,
        "request_access",
        serde_json::json!({"item":"demo-login","mapping":"DB_PASS=password","reason":"mcp dry run"}),
    )
    .await;
    env.approve_next(&["--duration", "once"]).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "granted", "{r}");
    for s in secrets::ALL {
        assert!(!r.to_string().contains(s));
    }
    // The once grant is still unused: run_with_secrets needs no second approval.
    m.call(
        2,
        "run_with_secrets",
        serde_json::json!({"item":"demo-login","mapping":"DB_PASS=password",
        "reason":"use it","command":"test -n \"$DB_PASS\" && echo set"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert_eq!(r["result"]["structuredContent"]["exit_code"], 0, "{r}");
    drop(m.stdin.take());
}

// ---------------------------------------------------------------------------------------------
// Project self-pairing (`sesa mcp --agent auto`)

fn git_repo(parent: &Path, name: &str) -> PathBuf {
    let p = parent.join(name);
    std::fs::create_dir_all(&p).unwrap();
    let ok = Command::new("git").args(["init", "-q"]).arg(&p).status().unwrap().success();
    assert!(ok);
    std::fs::canonicalize(p).unwrap()
}

impl Mcp {
    /// An `--agent auto` server for the project of `cwd` (or of a `--project` in `args`).
    fn auto(env: &Env, args: &[&str], cwd: &Path) -> Self {
        let mut args = args.to_vec();
        if !args.contains(&"--project") {
            args.extend_from_slice(&["--project", cwd.to_str().unwrap()]);
        }
        Self::auto_detect(env, &args, cwd)
    }

    /// Like [`Mcp::auto`] without pinning the project. Only for tests that answer `roots/list`:
    /// the detection otherwise takes the cwd of an agent above the test runner (the anchor)
    /// before `cwd`, and would pair and write `.sesa/` in the developer's own repository.
    fn auto_detect(env: &Env, args: &[&str], cwd: &Path) -> Self {
        let mut a = vec!["mcp", "--agent", "auto"];
        a.extend_from_slice(args);
        let mut c = env.cmd(&a);
        c.current_dir(cwd).env("SESA_AGENT_TYPE", "codex");
        Self::spawn_cmd(c)
    }

    async fn init(&mut self, caps: serde_json::Value) {
        self.send(
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":caps,"clientInfo":{"name":"t","version":"0"}}}),
        )
        .await;
        assert_eq!(self.recv().await["result"]["serverInfo"]["name"], "sesa");
        self.send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    }

    fn all_output(&self) -> String {
        text(&self.raw_out.lock().unwrap()) + &text(&self.raw_err.lock().unwrap())
    }
}

async fn next_pending(env: &Env) -> sesa_client::proto::PendingApproval {
    let c = env.approver().await;
    for _ in 0..200 {
        if let Some(p) = c.list_pending().await.unwrap().first() {
            return p.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no pending request appeared");
}

async fn decide(env: &Env, id: sesa_core::ids::RequestId, extra: &[&str]) {
    let id = id.to_string();
    let mut args = vec!["decide", id.as_str()];
    args.extend_from_slice(extra);
    let o = env.out(&args).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
}

const PAIR_OK: &[&str] = &["--approve", "--renew", "1h"];
const ACCESS_OK: &[&str] = &["--approve", "--duration", "1h"];

fn tool_text(r: &serde_json::Value) -> String {
    r["result"]["content"][0]["text"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
async fn mcp_auto_pairs_per_project() {
    use sesa_client::proto::PendingKind;
    use std::os::unix::fs::PermissionsExt;
    let env = Env::start().await;
    let proj_a = git_repo(env.dir.path(), "proj-a");
    std::fs::create_dir_all(proj_a.join("src")).unwrap();
    let elsewhere = env.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let cfg_agents = env.dir.path().join("config/sesa/agents");
    let sub = proj_a.join("src");

    let mut m = Mcp::auto(&env, &["--project", sub.to_str().unwrap()], &elsewhere);
    m.init(serde_json::json!({})).await;

    // Unpaired: guidance, no error.
    m.call(2, "list_access", serde_json::json!({})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(tool_text(&r).contains("not paired with sesa. Call pair_project"));
    assert_eq!(r["result"]["structuredContent"]["status"], "unpaired");
    m.call(
        3,
        "run_with_secrets",
        serde_json::json!({"item":"demo-login","mapping":"DB_PASS=password","reason":"r","command":"true"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "unpaired", "{r}");
    assert!(!proj_a.join(".sesa").exists());

    // pair_project: the approver sees project and type.
    m.call(4, "pair_project", serde_json::json!({})).await;
    let p = next_pending(&env).await;
    let PendingKind::Pairing { project, agent_type, .. } = &p.kind else {
        panic!("pairing expected");
    };
    assert_eq!(project.as_deref(), Some(proj_a.as_path()), "git root of --project");
    assert_eq!(agent_type.as_deref(), Some("codex"));
    assert_eq!(p.agent_name, "codex@proj-a");
    decide(&env, p.id, PAIR_OK).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "paired", "{r}");
    assert!(tool_text(&r).contains("CLAUDE.md"));

    // Key outside the project (0600), project file and .gitignore inside.
    let key = cfg_agents.join("codex@proj-a.key");
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!key.starts_with(&proj_a));
    let toml = std::fs::read_to_string(proj_a.join(".sesa/agent.toml")).unwrap();
    assert!(toml.contains("name = \"codex@proj-a\"") && toml.contains("agent_type = \"codex\""));
    let seed = std::fs::read_to_string(&key).unwrap();
    assert!(!toml.contains(seed.lines().next().unwrap()));
    assert!(
        std::fs::read_to_string(proj_a.join(".gitignore")).unwrap().lines().any(|l| l == ".sesa/")
    );
    assert_eq!(
        std::fs::metadata(proj_a.join(".sesa/agent.toml")).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // pair_project again returns the current pairing.
    m.call(5, "pair_project", serde_json::json!({})).await;
    let r = m.recv().await;
    assert!(tool_text(&r).contains("already paired"), "{r}");

    // Same session is authenticated now.
    m.call(
        6,
        "run_with_secrets",
        serde_json::json!({"item":"demo-login","mapping":"DB_PASS=password","reason":"project test",
        "command":"test -n \"$DB_PASS\" && echo set; pwd"}),
    )
    .await;
    let p = next_pending(&env).await;
    assert!(matches!(p.kind, PendingKind::Access { .. }));
    assert_eq!(p.caller.cwd.as_deref(), Some(proj_a.as_path()), "daemon sees the project as cwd");
    decide(&env, p.id, ACCESS_OK).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["exit_code"], 0, "{r}");
    let toml = std::fs::read_to_string(proj_a.join(".sesa/agent.toml")).unwrap();
    assert!(toml.contains("item = \"demo-login\"") && toml.contains("DB_PASS=password"), "{toml}");
    // the grant handle is recorded for later sessions, with status in list_access
    let gid = r["result"]["structuredContent"]["grant_id"].as_str().unwrap().to_owned();
    assert!(toml.contains(&format!("grant_id = \"{gid}\"")), "{toml}");
    assert!(toml.contains("targets = [\"DB_PASS\"]"), "{toml}");
    m.call(60, "list_access", serde_json::json!({})).await;
    let la = m.recv().await;
    let proj = &la["result"]["structuredContent"]["project"][0];
    assert_eq!(proj["grant_id"], gid.as_str());
    assert_eq!(proj["status"], "active");
    assert_eq!(proj["targets"][0], "DB_PASS");

    // The daemon knows project and binding; a caller outside the project needs approval.
    let agents = env.approver().await.list_agents().await.unwrap();
    assert_eq!(agents[0].project.as_deref(), Some(proj_a.as_path()));
    assert_eq!(agents[0].bindings.cwd_prefix.as_deref(), Some(proj_a.as_path()));
    let mut run = env.cmd(&[
        "run",
        "--key-file",
        key.to_str().unwrap(),
        "--item",
        "demo-login",
        "--map",
        "DB_PASS=password",
        "--reason",
        "outside",
        "--",
        "true",
    ]);
    run.current_dir(&elsewhere).stderr(Stdio::null());
    let mut run = tokio::process::Command::from(run).kill_on_drop(true).spawn().unwrap();
    let p = next_pending(&env).await;
    assert!(
        matches!(
            p.kind,
            PendingKind::Access { why: sesa_core::policy::ApprovalReason::BindingMismatch, .. }
        ),
        "{:?}",
        p.kind
    );
    decide(&env, p.id, &["--deny"]).await;
    let _ = run.wait().await;

    // Restart in the same project: reuses the pairing without a prompt.
    drop(m.stdin.take());
    let mut m2 = Mcp::auto(&env, &["--project", proj_a.to_str().unwrap()], &elsewhere);
    m2.init(serde_json::json!({})).await;
    m2.call(2, "list_access", serde_json::json!({})).await;
    let r = m2.recv().await;
    assert!(r["result"]["structuredContent"]["grants"].is_array(), "{r}");
    assert_eq!(
        env.approver().await.list_pending().await.unwrap(),
        [] as [sesa_client::proto::PendingApproval; 0]
    );

    // Second project: a new pairing with a different name.
    let proj_b = git_repo(env.dir.path(), "proj-b");
    let mut mb = Mcp::auto(&env, &["--project", proj_b.to_str().unwrap()], &elsewhere);
    mb.init(serde_json::json!({})).await;
    mb.call(2, "pair_project", serde_json::json!({})).await;
    let p = next_pending(&env).await;
    assert_eq!(p.agent_name, "codex@proj-b");
    decide(&env, p.id, PAIR_OK).await;
    assert_eq!(mb.recv().await["result"]["structuredContent"]["status"], "paired");
    assert!(cfg_agents.join("codex@proj-b.key").exists());
    assert_eq!(env.approver().await.list_agents().await.unwrap().len(), 2);

    // No output of any session contains a secret value, key or id.
    let all = m2.all_output() + &mb.all_output() + &m.all_output();
    for sec in secrets::ALL {
        assert!(!all.contains(sec));
    }
    assert!(!all.contains(seed.lines().next().unwrap()));
    drop(m2.stdin.take());
    drop(mb.stdin.take());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
async fn mcp_auto_roots_beat_cwd_and_home_is_refused() {
    use sesa_client::proto::PendingKind;
    let env = Env::start().await;
    let proj_a = git_repo(env.dir.path(), "from-roots");
    let proj_b = git_repo(env.dir.path(), "from-cwd");

    // The client declares roots; the server asks for them after `initialized`.
    let mut m = Mcp::auto_detect(&env, &[], &proj_b);
    m.init(serde_json::json!({"roots": {"listChanged": true}})).await;
    let req = m.recv().await;
    assert_eq!(req["method"], "roots/list", "{req}");
    m.send(serde_json::json!({"jsonrpc":"2.0","id":req["id"],"result":{"roots":[
        {"uri": format!("file://{}", proj_a.display()), "name":"x"}]}}))
        .await;
    m.call(2, "pair_project", serde_json::json!({})).await;
    let p = next_pending(&env).await;
    let PendingKind::Pairing { project, .. } = &p.kind else { panic!() };
    assert_eq!(project.as_deref(), Some(proj_a.as_path()));
    decide(&env, p.id, PAIR_OK).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "paired", "{r}");
    assert!(proj_a.join(".sesa/agent.toml").exists() && !proj_b.join(".sesa").exists());

    // roots/list_changed with another project switches the identity.
    m.send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"})).await;
    let req = m.recv().await;
    assert_eq!(req["method"], "roots/list");
    m.send(serde_json::json!({"jsonrpc":"2.0","id":req["id"],"result":{"roots":[
        {"uri": format!("file://{}", proj_b.display())}]}}))
        .await;
    m.call(3, "list_access", serde_json::json!({})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "unpaired", "{r}");
    assert_eq!(r["result"]["structuredContent"]["project"], proj_b.to_str().unwrap());
    drop(m.stdin.take());

    // $HOME is refused as a project root.
    let home = env.dir.path().to_str().unwrap();
    let mut h = Mcp::auto(&env, &["--project", home], env.dir.path());
    h.init(serde_json::json!({})).await;
    h.call(2, "list_access", serde_json::json!({})).await;
    let r = h.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "no_project", "{r}");
    assert!(tool_text(&r).contains("--project"));
    drop(h.stdin.take());

    // A client that declares roots but never answers does not hang the tools.
    let mut u = Mcp::auto(&env, &["--project", proj_b.to_str().unwrap()], &proj_b);
    u.init(serde_json::json!({"roots": {}})).await;
    let _req = u.recv().await;
    u.call(2, "list_access", serde_json::json!({})).await;
    let r = u.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "unpaired", "{r}");
    drop(u.stdin.take());
}

// ---------------------------------------------------------------------------------------------
// Grant handles, item-less requests, grants add/duplicate

fn grant_line(stderr: &str) -> Option<String> {
    stderr.lines().find_map(|l| l.strip_prefix("sesa: grant ")).map(|g| g.trim().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_prints_the_grant_id_and_reuses_it_by_handle() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let run = |extra: Vec<&str>| {
        let mut a = vec!["run", "--token-file", t.as_str(), "--reason", "t"];
        a.extend(extra);
        a.extend(["--", "sh", "-c", "test -n \"$DB_PASS\" && echo ok"]);
        let mut c = env.cmd(&a);
        tokio::task::spawn_blocking(move || c.output().unwrap())
    };
    let first = run(vec!["--item", "demo-login", "--map", "DB_PASS=password"]);
    env.approve_next(&["--duration", "1h"]).await;
    let o = first.await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    // the handle goes to stderr only, stdout is the command's
    assert_eq!(text(&o.stdout), "ok\n");
    let gid = grant_line(&text(&o.stderr)).expect("sesa: grant <id> on stderr");
    // reuse without item/map and without an approval; --quiet suppresses the line
    let o = run(vec!["--grant", &gid, "--quiet"]).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "ok\n");
    assert!(grant_line(&text(&o.stderr)).is_none());
    let o = run(vec!["--grant", &gid]).await.unwrap();
    assert_eq!(grant_line(&text(&o.stderr)).as_deref(), Some(gid.as_str()));
    // combining a handle with an item is a usage error
    let o = run(vec!["--grant", &gid, "--item", "x"]).await.unwrap();
    assert!(!o.status.success());
    // revoked: rejected with the machine-readable code, exit 3
    let o = env.out(&["revoke", &gid]).await;
    assert!(o.status.success());
    let o = run(vec!["--grant", &gid]).await.unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(text(&o.stderr).contains("revoked"), "{}", text(&o.stderr));
    // an unknown id too
    let o = run(vec!["--grant", "00000000-0000-7000-8000-000000000000"]).await.unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(text(&o.stderr).contains("unknown_grant"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn itemless_run_and_headless_approve_with_item_and_map() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--map",
        "NB_USER,NB_PASS=password",
        "--hint",
        "demo",
        "--reason",
        "itemless",
        "--",
        "sh",
        "-c",
        "test -n \"$NB_USER\" && test -n \"$NB_PASS\" && echo ok",
    ]);
    let run = tokio::task::spawn_blocking(move || c.output().unwrap());
    let p = next_pending(&env).await;
    let o = env.out(&["pending"]).await;
    assert!(text(&o.stdout).contains("pick an item for [NB_USER, NB_PASS=password], hint: demo"));
    // not all targets mapped: rejected
    let id = p.id.to_string();
    let o = env.out(&["approve", &id, "--item", "demo-login", "--map", "NB_USER=username"]).await;
    assert!(!o.status.success());
    let o = env
        .out(&[
            "approve",
            &id,
            "--item",
            "demo-login",
            "--map",
            "NB_USER=username,NB_PASS=password",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = run.await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "ok\n");
    assert!(grant_line(&text(&o.stderr)).is_some());
    // targets without selectors are only allowed without --item
    let o = env
        .out(&[
            "run",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "NB_USER",
            "--reason",
            "x",
            "--",
            "true",
        ])
        .await;
    assert!(!o.status.success());
    let o =
        env.out(&["run", "--token-file", &t, "--map", "1bad", "--reason", "x", "--", "true"]).await;
    assert!(!o.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grants_add_and_duplicate() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let o = env
        .out(&[
            "grants",
            "add",
            "--agent",
            "mcp-test",
            "--item",
            "demo-login",
            "--map",
            "DB_PASS=password",
            "--reason",
            "ops",
            "--expires",
            "1d",
            "--output",
            "exit-code-only",
            "--command-pattern",
            "echo *",
            "--json",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let g: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    let id = g["id"].as_str().unwrap().to_owned();
    assert_eq!(g["command_pattern"], "echo *");
    // validated like an access request
    for map in ["X=field:nope", "X=field:agent_foo"] {
        let o = env
            .out(&[
                "grants",
                "add",
                "--agent",
                "mcp-test",
                "--item",
                "demo-login",
                "--map",
                map,
                "--reason",
                "r",
            ])
            .await;
        assert!(!o.status.success(), "{map}");
    }
    let o = env
        .out(&[
            "grants",
            "add",
            "--agent",
            "mcp-test",
            "--item",
            "empty-user",
            "--map",
            "X=username",
            "--reason",
            "r",
        ])
        .await;
    assert!(!o.status.success());
    // duplicate with changes: the original stays
    let o = env
        .out(&[
            "grants",
            "duplicate",
            &id,
            "--command-pattern",
            "printf *",
            "--output",
            "none",
            "--json",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let d: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    assert_ne!(d["id"], g["id"]);
    assert_eq!(d["command_pattern"], "printf *");
    assert_eq!(d["output_mode"], "none");
    assert_eq!(d["mapping"], g["mapping"]);
    assert_eq!(d["reason"], "ops");
    let o = env.out(&["grants", "--json"]).await;
    let all: serde_json::Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 2);
    // both usable by the agent without any prompt
    let o = env
        .out(&["run", "--token-file", &t, "--grant", &id, "--reason", "r", "--", "echo", "hi"])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
async fn mcp_returns_grant_id_and_reuses_it_and_supports_itemless() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);
    m.call(
        1,
        "run_with_secrets",
        serde_json::json!({"item":"demo-login","mapping":"DB_PASS=password","reason":"first",
        "command":"test -n \"$DB_PASS\" && echo set"}),
    )
    .await;
    env.approve_next(&["--duration", "1h"]).await;
    let r = m.recv().await;
    let sc = &r["result"]["structuredContent"];
    let gid = sc["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(sc["item"], "demo-login");
    assert!(tool_text(&r).contains(&gid), "{r}");
    assert!(sc["hint"].as_str().unwrap().contains("grant_id"));
    // second call by handle only
    m.call(
        2,
        "run_with_secrets",
        serde_json::json!({"grant": gid, "reason":"second","command":"test -n \"$DB_PASS\" && echo set"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["grant_id"], gid.as_str(), "{r}");
    assert_eq!(r["result"]["structuredContent"]["exit_code"], 0);
    // request_access by handle re-checks it without values
    m.call(3, "request_access", serde_json::json!({"grant": gid, "reason":"check"})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "granted", "{r}");
    assert_eq!(r["result"]["structuredContent"]["grant_id"], gid.as_str());
    // item-less request: the approver picks, the result names grant and item
    m.call(
        4,
        "request_access",
        serde_json::json!({"targets":["DB_USER","DB_PASS=password"],"hint":"demo","reason":"pick"}),
    )
    .await;
    let p = next_pending(&env).await;
    assert!(matches!(p.kind, sesa_client::proto::PendingKind::PickItem { .. }));
    let id = p.id.to_string();
    let o = env
        .out(&[
            "approve",
            &id,
            "--item",
            "demo-login",
            "--map",
            "DB_USER=username,DB_PASS=password",
            "--duration",
            "1h",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let r = m.recv().await;
    let sc = &r["result"]["structuredContent"];
    assert_eq!(sc["status"], "granted", "{r}");
    assert_eq!(sc["item"], "demo-login");
    let picked = sc["grant_id"].as_str().unwrap().to_owned();
    assert_ne!(picked, gid, "an approval creates a new grant");
    // a revoked handle gives a machine-readable rejection and the instruction to ask again
    env.out(&["revoke", &picked]).await;
    m.call(
        5,
        "run_with_secrets",
        serde_json::json!({"grant": picked, "reason":"x","command":"true"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(r["result"]["structuredContent"]["status"], "grant_rejected");
    assert_eq!(r["result"]["structuredContent"]["code"], "revoked");
    assert!(tool_text(&r).contains("call request_access again"));
    // nothing in any message is a secret value
    let all = m.all_output();
    for s in secrets::ALL {
        assert!(!all.contains(s), "MCP output leaks a value");
    }
    drop(m.stdin.take());
}

// ---- multiple grants/items, nesting, sshpass, --render, --pty ----

async fn pair_token(env: &Env) -> String {
    let token = env.token();
    let t = token.to_str().unwrap().to_owned();
    let mut pair: Child = env
        .cmd(&["pair", "--name", "cli-multi", "--bearer", "--token-file", &t])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    env.approve_next(&["--renew", "1h"]).await;
    let st = tokio::task::spawn_blocking(move || pair.wait().unwrap()).await.unwrap();
    assert!(st.success());
    t
}

/// Runs `cmd` (spawned) while approving the next request; returns its output.
async fn run_approved(env: &Env, mut c: Command, extra: &[&str]) -> Output {
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    env.approve_next(extra).await;
    tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()).await.unwrap()
}

fn grant_ids(stderr: &str) -> Vec<String> {
    stderr.lines().filter_map(|l| l.strip_prefix("sesa: grant ")).map(str::to_owned).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_two_items_and_two_grants_in_one_call() {
    let env = Env::start().await;
    let t = pair_token(&env).await;
    let c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--item",
        "demo-login",
        "--map",
        "NB_TOKEN=password",
        "--item",
        "readonly-item",
        "--map",
        "SW_PASS=password",
        "--reason",
        "multi",
        "--",
        "sh",
        "-c",
        "echo $NB_TOKEN $SW_PASS; echo depth=$SESA_RUN_DEPTH",
    ]);
    // ONE combined approval for both items
    let o = run_approved(&env, c, &["--duration", "1h"]).await;
    let (so, se) = (text(&o.stdout), text(&o.stderr));
    assert!(o.status.success(), "{se}");
    assert!(so.contains("<concealed by sesa> <concealed by sesa>"), "{so}");
    assert!(so.contains("depth=1"), "{so}");
    assert!(!so.contains(secrets::PASSWORD) && !so.contains(secrets::RO_PASSWORD));
    let ids = grant_ids(&se);
    assert_eq!(ids.len(), 2, "{se}");
    // two --grant handles in one call, no approval needed
    let o = env
        .out(&[
            "run",
            "--token-file",
            &t,
            "--grant",
            &ids[0],
            "--grant",
            &ids[1],
            "--reason",
            "again",
            "--",
            "sh",
            "-c",
            "echo $NB_TOKEN $SW_PASS",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("<concealed by sesa> <concealed by sesa>"));
    // grant + item mixed
    let o = env
        .out(&[
            "run",
            "--token-file",
            &t,
            "--grant",
            &ids[0],
            "--item",
            "readonly-item",
            "--map",
            "OTHER=password",
            "--reason",
            "mixed",
            "--",
            "sh",
            "-c",
            "echo $NB_TOKEN $OTHER",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    // duplicate target names are rejected
    let o = env
        .out(&[
            "run",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "X=password",
            "--item",
            "readonly-item",
            "--map",
            "X=password",
            "--reason",
            "dup",
            "--",
            "true",
        ])
        .await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("more than once"), "{}", text(&o.stderr));
    // an item without map is a usage error
    let o = env.out(&["run", "--token-file", &t, "--item", "demo-login", "--", "true"]).await;
    assert!(!o.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn itemless_run_with_a_different_item_per_target() {
    let env = Env::start().await;
    let t = pair_token(&env).await;
    let mut c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--map",
        "NB_TOKEN=password,SW_PASS=password",
        "--hint",
        "netbox switch",
        "--reason",
        "pick",
        "--",
        "sh",
        "-c",
        "echo $NB_TOKEN $SW_PASS",
    ]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    let ap = env.approver().await;
    let id = loop {
        if let Some(p) = ap.list_pending().await.unwrap().first() {
            break p.id.to_string();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let o = env
        .out(&[
            "decide",
            &id,
            "--approve",
            "--group",
            "demo-login",
            "NB_TOKEN=password",
            "--group",
            "readonly-item",
            "SW_PASS=password",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("<concealed by sesa> <concealed by sesa>"));
    assert_eq!(grant_ids(&text(&o.stderr)).len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nested_run_and_sshpass_p_are_refused() {
    let env = Env::start().await;
    let t = pair_token(&env).await;
    // env marker
    let mut c = env.cmd(&["run", "--item", "demo-login", "--map", "X=password", "--", "true"]);
    c.env("SESA_RUN_DEPTH", "1");
    let o = tokio::task::spawn_blocking(move || c.output().unwrap()).await.unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o.stderr).contains(
            "nested sesa run is not supported: pass several --grant/--item to one sesa run"
        ),
        "{}",
        text(&o.stderr)
    );
    // a real nested call inside the child of an outer run
    let bin = env!("CARGO_BIN_EXE_sesa");
    let script = format!("{bin} run --item demo-login --map Y=password -- true; echo inner=$?");
    let c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--item",
        "demo-login",
        "--map",
        "X=password",
        "--reason",
        "outer",
        "--",
        "sh",
        "-c",
        &script,
    ]);
    let o = run_approved(&env, c, &["--duration", "1h"]).await;
    assert!(text(&o.stdout).contains("inner=2"), "{}", text(&o.stdout));
    assert!(text(&o.stderr).contains("nested sesa run is not supported"));
    // sshpass -p: refused before anything is requested
    let o = env
        .out(&[
            "run",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "SSHPASS=password",
            "--reason",
            "r",
            "--",
            "sshpass",
            "-p",
            "x",
            "ssh",
            "host",
            "true",
        ])
        .await;
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o.stderr).contains("use sshpass -e (SSHPASS from the environment); -p exposes the password in the process list"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(
        env.approver().await.list_pending().await.unwrap(),
        [] as [sesa_client::proto::PendingApproval; 0]
    );
}

/// `sesa ssh --session` (ADR 0045): profile, template and commands are checked before anything
/// is requested; the enable step in a plain `sesa ssh` command points at the session mode.
#[tokio::test]
async fn ssh_session_misuse_is_refused_before_any_approval() {
    let env = Env::start().await;
    let t = pair_token(&env).await;
    let tpl = env.dir.path().join("template.json");
    std::fs::write(&tpl, r#"{"prompt":".*$"}"#).unwrap();
    let tpl = tpl.to_str().unwrap().to_owned();
    let host = "sw1.example.invalid";
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["--session", "cisco", host, "--", "show version"], "built-in profiles"),
        (vec!["--session", "cisco-ios", host, "--", "show version\nreload"], "control characters"),
        (vec!["--session", "cisco-ios", host, "--", "show version ; reload"], "separate entries"),
        (vec!["--session-template", &tpl, host, "--", "show version"], "too broad"),
        (
            vec!["--session-template", "/nonexistent/t.json", host, "--", "show version"],
            "cannot read",
        ),
        (
            vec![
                "--session",
                "cisco-ios",
                "--item",
                "demo-login",
                "--map",
                "X=password",
                host,
                "--",
                "show version",
            ],
            "takes no secrets",
        ),
        (vec![host, "--", "enable"], "sesa ssh --session"),
    ];
    for (args, why) in cases {
        let mut a = vec!["ssh", "--token-file", &t, "--reason", "r"];
        a.extend_from_slice(&args);
        let o = env.out(&a).await;
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o.stderr));
        assert!(text(&o.stderr).contains(why), "{args:?}: {}", text(&o.stderr));
    }
    // clap refuses the combinations
    for args in [
        vec!["--session", "cisco-ios", "--su", "root", host, "--", "x"],
        vec!["--session", "cisco-ios", "--session-template", &tpl, host, "--", "x"],
    ] {
        let mut a = vec!["ssh", "--token-file", &t, "--reason", "r"];
        a.extend_from_slice(&args);
        let o = env.out(&a).await;
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(text(&o.stderr).contains("cannot be used with"), "{}", text(&o.stderr));
    }
    assert_eq!(
        env.approver().await.list_pending().await.unwrap(),
        [] as [sesa_client::proto::PendingApproval; 0]
    );
}

fn runtime_dir(env: &Env) -> PathBuf {
    let d = env.dir.path().join("xdg-runtime");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn render_cmd(env: &Env, t: &str, args: &[&str]) -> Command {
    let mut a = vec![
        "run",
        "--token-file",
        t,
        "--item",
        "demo-login",
        "--map",
        "DB_PASS=password,DB_USER=username",
        "--reason",
        "render",
    ];
    a.extend_from_slice(args);
    let mut c = env.cmd(&a);
    c.env("XDG_RUNTIME_DIR", runtime_dir(env)).current_dir(env.dir.path());
    c
}

fn render_dirs(env: &Env) -> Vec<PathBuf> {
    let d = runtime_dir(env).join("sesa/render");
    std::fs::read_dir(d).map_or_default(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn render_creates_private_file_and_cleans_up() {
    let env = Env::start().await;
    let t = pair_token(&env).await;
    let tpl = env.dir.path().join("app.conf");
    std::fs::write(
        &tpl,
        "user={{ DB_USER | json }}\npass={{ DB_PASS | shell }}\nraw={{{{ DB_PASS }}}}\n",
    )
    .unwrap();
    let tpl_s = tpl.to_str().unwrap().to_owned();
    // prove perms and content via derived facts only
    // BSD `stat` (macOS) has another format option
    let stat = if cfg!(target_os = "macos") { "stat -f" } else { "stat -c" };
    let fmt = if cfg!(target_os = "macos") { "%Lp" } else { "%a" };
    let script = format!(
        "f={{{{file:app.conf}}}}; echo path=$f; {stat} 'mode={fmt}' \"$f\"; \
         {stat} 'dirmode={fmt}' \"$(dirname \"$f\")\"; \
         grep -c \"pass='$DB_PASS'\" \"$f\"; grep -c '^raw={{{{ DB_PASS }}}}$' \"$f\""
    );
    let c = render_cmd(&env, &t, &["--render", &tpl_s, "--", "sh", "-c", &script]);
    // {{file:app.conf}} must be substituted inside the argv word
    let o = run_approved(&env, c, &["--duration", "1h"]).await;
    let (so, se) = (text(&o.stdout), text(&o.stderr));
    assert!(o.status.success(), "{se}");
    assert!(so.contains("mode=600"), "{so}");
    assert!(so.contains("dirmode=700"), "{so}");
    assert!(!so.contains(secrets::PASSWORD) && !se.contains(secrets::PASSWORD));
    let path = so.lines().find_map(|l| l.strip_prefix("path=")).unwrap().to_owned();
    assert!(path.contains("/sesa/render/"), "{path}");
    assert!(!Path::new(&path).exists(), "file removed after the run");
    assert!(render_dirs(&env).is_empty(), "directory removed");

    // non-zero exit: still cleaned up, exit code propagated
    let c = render_cmd(
        &env,
        &t,
        &["--render", &tpl_s, "--", "sh", "-c", "test -e {{file:app.conf}} && exit 9"],
    );
    let o = tokio::task::spawn_blocking(move || {
        let mut c = c;
        c.output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(o.status.code(), Some(9), "{}", text(&o.stderr));
    assert_eq!(render_dirs(&env), [] as [std::path::PathBuf; 0]);

    // unknown placeholder: error before spawn, no value in the message
    let bad = env.dir.path().join("bad.conf");
    std::fs::write(&bad, "x={{ NOPE }}\n").unwrap();
    let c = render_cmd(&env, &t, &["--render", bad.to_str().unwrap(), "--", "true"]);
    let o = tokio::task::spawn_blocking(move || {
        let mut c = c;
        c.output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let se = text(&o.stderr);
    assert!(se.contains("NOPE"), "{se}");
    assert!(!se.contains(secrets::PASSWORD) && !se.contains(secrets::USERNAME));

    // audit log records template names only
    let o = env.out(&["--json", "log", "-n", "100"]).await;
    let a = text(&o.stdout);
    assert!(a.contains("renders=app.conf"), "{a}");
    assert!(!a.contains(secrets::PASSWORD));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::cast_possible_wrap, reason = "a process id fits `pid_t`")]
#[expect(unsafe_code, reason = "std cannot send SIGTERM or probe a process")]
async fn render_target_symlink_and_signal_cleanup() {
    let env = Env::start().await;
    let t = pair_token(&env).await;
    let tpl = env.dir.path().join("tpl.conf");
    std::fs::write(&tpl, "pw={{ DB_PASS }}\n").unwrap();
    let spec = format!("{}:out.conf", tpl.display());
    let target = env.dir.path().join("out.conf");
    // symlink during the run, removed afterwards
    let c = render_cmd(
        &env,
        &t,
        &["--render", &spec, "--", "sh", "-c", "test -L out.conf && grep -c '^pw=' out.conf"],
    );
    let o = run_approved(&env, c, &["--duration", "1h"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).trim() == "1", "{}", text(&o.stdout));
    assert!(target.symlink_metadata().is_err(), "symlink removed");
    // an existing regular file is never overwritten
    std::fs::write(&target, "mine\n").unwrap();
    let c = render_cmd(&env, &t, &["--render", &spec, "--", "true"]);
    let o = tokio::task::spawn_blocking(move || {
        let mut c = c;
        c.output().unwrap()
    })
    .await
    .unwrap();
    assert!(!o.status.success());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "mine\n");
    std::fs::remove_file(&target).unwrap();
    // SIGTERM to sesa: the child is stopped and everything is removed
    let mut c =
        render_cmd(&env, &t, &["--render", &spec, "--", "sh", "-c", "touch started; sleep 30"]);
    c.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = c.spawn().unwrap();
    // covered by the grant now; wait for the child to start
    for _ in 0..200 {
        if env.dir.path().join("started").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(env.dir.path().join("started").exists());
    assert!(target.symlink_metadata().is_ok());
    assert_eq!(render_dirs(&env).len(), 1);
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let st = tokio::task::spawn_blocking(move || child.wait().unwrap()).await.unwrap();
    assert!(!st.success());
    assert!(target.symlink_metadata().is_err(), "symlink removed");
    assert!(render_dirs(&env).is_empty(), "render dir removed");
}

/// M1: a run with captured output (as every MCP run) stops its command's process group on
/// SIGTERM, removes the rendered files and links, and ends with the signal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::cast_possible_wrap, reason = "a process id fits `pid_t`")]
#[expect(unsafe_code, reason = "std cannot send SIGTERM or probe a process")]
async fn capture_run_signal_stops_group_and_cleans_up() {
    use std::os::unix::process::ExitStatusExt;
    let env = Env::start().await;
    let t = pair_token(&env).await;
    let tpl = env.dir.path().join("tpl.conf");
    std::fs::write(&tpl, "pw={{ DB_PASS }}\n").unwrap();
    let spec = format!("{}:out.conf", tpl.display());
    let target = env.dir.path().join("out.conf");
    // the first run creates the grant
    let c = render_cmd(&env, &t, &["--render", &spec, "--", "true"]);
    let o = run_approved(&env, c, &["--duration", "1h"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let mut c = render_cmd(
        &env,
        &t,
        &[
            "--render",
            &spec,
            "--capture",
            "unused-capture",
            "--",
            "sh",
            "-c",
            "echo $$ > started; sleep 30 & wait",
        ],
    );
    c.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = c.spawn().unwrap();
    for _ in 0..200 {
        if env.dir.path().join("started").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pid: i32 =
        std::fs::read_to_string(env.dir.path().join("started")).unwrap().trim().parse().unwrap();
    assert!(target.symlink_metadata().is_ok());
    assert_eq!(render_dirs(&env).len(), 1);
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let st = tokio::task::spawn_blocking(move || child.wait().unwrap()).await.unwrap();
    assert_eq!(st.signal(), Some(libc::SIGTERM), "{st:?}");
    assert!(target.symlink_metadata().is_err(), "symlink removed");
    assert!(render_dirs(&env).is_empty(), "render dir removed");
    for _ in 0..100 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the command (pid {pid}) is still running");
}

#[expect(unsafe_code, reason = "std has no pty API")]
fn open_pty() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd;
    let ws = libc::winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 };
    let (mut m, mut s) = (0, 0);
    unsafe {
        assert_eq!(
            libc::openpty(
                &raw mut m,
                &raw mut s,
                std::ptr::null_mut(),
                // Mutable pointers: macOS declares them `*mut`, Linux `*const` (coerces).
                std::ptr::null_mut::<libc::termios>(),
                (&raw const ws).cast_mut()
            ),
            0
        );
        (std::os::fd::OwnedFd::from_raw_fd(m), std::os::fd::OwnedFd::from_raw_fd(s))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    unsafe_code,
    reason = "std has no API for a controlling terminal, fcntl, raw reads or termios"
)]
#[expect(clippy::cast_sign_loss, reason = "the read length is positive at this point")]
async fn run_pty_gives_a_tty_masks_output_and_restores_the_terminal() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let env = Env::start().await;
    let t = pair_token(&env).await;
    // without terminals --pty is a usage error
    let o = env
        .out(&[
            "run",
            "--pty",
            "--token-file",
            &t,
            "--item",
            "demo-login",
            "--map",
            "DB_PASS=password",
            "--reason",
            "r",
            "--",
            "true",
        ])
        .await;
    assert_eq!(o.status.code(), Some(2), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("--pty"), "{}", text(&o.stderr));

    let (master, slave) = open_pty();
    let c = env.cmd(&[
        "run",
        "--pty",
        "--token-file",
        &t,
        "--item",
        "demo-login",
        "--map",
        "DB_PASS=password",
        "--reason",
        "pty",
        "--",
        "sh",
        "-c",
        "test -t 1 && echo tty; echo $DB_PASS; exit 3",
    ]);
    // A shell leads the session and outlives `sesa`: macOS revokes a terminal when its session
    // leader exits, and its settings are checked afterwards.
    let mut sh = Command::new("/bin/sh");
    sh.env_clear()
        .args(["-c", "\"$0\" \"$@\"; echo \"RUN rc=$?.\"; exec sleep 30"])
        .arg(c.get_program())
        .args(c.get_args())
        .envs(c.get_envs().filter_map(|(k, v)| v.map(|v| (k, v))));
    sh.stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave.try_clone().unwrap()));
    unsafe {
        sh.pre_exec(|| {
            libc::setsid();
            #[cfg(target_os = "macos")]
            let request = libc::c_ulong::from(libc::TIOCSCTTY);
            #[cfg(not(target_os = "macos"))]
            let request = libc::TIOCSCTTY as _;
            libc::ioctl(0, request, 0);
            Ok(())
        });
    }
    let mut child = sh.spawn().unwrap();
    env.approve_next(&["--duration", "1h"]).await;
    unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let mut out = String::new();
    let mut ended = false;
    for _ in 0..400 {
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            out.push_str(&String::from_utf8_lossy(&buf[..n as usize]));
        }
        // the marker ends with `.`, so a partly read exit code does not count
        if out.split_once("RUN rc=").is_some_and(|(_, rest)| rest.contains('.')) {
            ended = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ended, "sesa run --pty did not finish: {out}");
    assert!(out.contains("RUN rc=3."), "{out}");
    assert!(out.contains("tty"), "{out}");
    assert!(out.contains("<concealed by sesa>"), "{out}");
    assert!(!out.contains(secrets::PASSWORD), "{out}");
    // the terminal is back in cooked mode
    let mut tio: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(slave.as_raw_fd(), &raw mut tio) }, 0);
    assert!(tio.c_lflag & libc::ICANON != 0 && tio.c_lflag & libc::ECHO != 0);
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_run_with_items_files_nesting_and_sshpass() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let rt = runtime_dir(&env);
    let mut m = {
        let mut c = env.cmd(&["mcp", "--token-file", &t]);
        c.env("XDG_RUNTIME_DIR", &rt);
        Mcp::spawn_cmd(c)
    };
    let tpl = env.dir.path().join("m.conf");
    std::fs::write(&tpl, "a={{ NB_TOKEN }}\nb={{ SW_PASS | url }}\n").unwrap();
    m.call(
        1,
        "run_with_secrets",
        serde_json::json!({
            "items": [
                {"item": "demo-login", "mapping": "NB_TOKEN=password"},
                {"item": "readonly-item", "mapping": "SW_PASS=password"}
            ],
            "files": [{"template": tpl.to_str().unwrap()}],
            "reason": "multi",
            "command": "echo $NB_TOKEN $SW_PASS depth=$SESA_RUN_DEPTH; grep -c '^a=' {{file:m.conf}}; echo {{file:m.conf}}"
        }),
    )
    .await;
    // one combined approval listing the template
    let p = next_pending(&env).await;
    let sesa_client::proto::PendingKind::Multi { parts, renders, .. } = &p.kind else {
        panic!("{:?}", p.kind)
    };
    assert_eq!(parts.len(), 2);
    assert_eq!(renders, &["m.conf".to_owned()]);
    env.approve_next(&["--duration", "1h"]).await;
    let r = m.recv().await;
    let sc = &r["result"]["structuredContent"];
    assert_eq!(sc["exit_code"], 0, "{r}");
    assert_eq!(sc["grant_ids"].as_array().unwrap().len(), 2);
    let out = sc["stdout"].as_str().unwrap();
    assert!(out.contains("<concealed by sesa> <concealed by sesa> depth=1"), "{out}");
    let path = out.lines().last().unwrap();
    assert!(path.contains("/sesa/render/") && !Path::new(path).exists(), "{path}");
    // grants list: both handles in one call
    let ids: Vec<String> = sc["grant_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    m.call(
        2,
        "run_with_secrets",
        serde_json::json!({"grants": ids, "reason": "again", "command": "echo $NB_TOKEN $SW_PASS"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["exit_code"], 0, "{r}");
    // nested sesa run inside a run_with_secrets command is refused
    let bin = env!("CARGO_BIN_EXE_sesa");
    m.call(
        3,
        "run_with_secrets",
        serde_json::json!({"grants": ids, "reason": "nest",
            "command": format!("{bin} run --grant {} -- true; echo inner=$?", ids[0])}),
    )
    .await;
    let r = m.recv().await;
    let out = r["result"]["structuredContent"]["stdout"].as_str().unwrap();
    assert!(out.contains("inner=2"), "{r}");
    // ssh is refused with a pointer to ssh_exec (`[ssh_exec] refuse_in_run`, ADR 0038)
    m.call(
        4,
        "run_with_secrets",
        serde_json::json!({"grants": ids, "reason": "ssh",
            "command": "ssh host true"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true);
    assert!(tool_text(&r).contains("ssh_exec"), "{r}");
    // sshpass is refused since X3 (-p and -e alike): ssh_exec logs in with vault passwords itself
    for (id, command) in [(5, "sshpass -p hunter2 ssh host true"), (6, "sshpass -e ssh host true")]
    {
        m.call(
            id,
            "run_with_secrets",
            serde_json::json!({"grants": ids, "reason": "ssh", "command": command}),
        )
        .await;
        let r = m.recv().await;
        assert_eq!(r["result"]["isError"], true);
        let t = tool_text(&r);
        assert!(t.contains("sshpass") && t.contains("ssh_exec"), "{r}");
    }
    let all = m.all_output();
    for s in secrets::ALL {
        assert!(!all.contains(s), "MCP output leaks a value");
    }
    drop(m.stdin.take());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nested_run_is_detected_through_the_process_chain() {
    let env = Env::start().await;
    // `<dir>/sesa run` is a shell running the script `run`: an ancestor named `sesa` whose
    // subcommand is `run`, without the SESA_RUN_DEPTH marker in the environment.
    let d = env.dir.path().join("fake");
    std::fs::create_dir_all(&d).unwrap();
    std::os::unix::fs::symlink("/bin/sh", d.join("sesa")).unwrap();
    std::fs::write(
        d.join("run"),
        format!(
            "{} run --item demo-login --map A=password -- true\necho rc=$?\n",
            env!("CARGO_BIN_EXE_sesa")
        ),
    )
    .unwrap();
    let mut faux = Command::new(d.join("sesa"));
    faux.arg("run")
        .current_dir(&d)
        .env_clear()
        .env("HOME", env.dir.path())
        .env("SESA_NO_AUTOSTART", "1")
        .env("SESA_SOCKET", env.daemon.socket_path())
        .env("SESA_STATE_DIR", env.daemon.state_dir())
        .stdin(Stdio::null());
    let o = tokio::task::spawn_blocking(move || faux.output().unwrap()).await.unwrap();
    assert!(text(&o.stdout).contains("rc=2"), "{}", text(&o.stdout));
    assert!(text(&o.stderr).contains("nested sesa run is not supported"));
}

/// Value of the staged/new secret read from the backend (test oracle only).
async fn stored_value(env: &Env, entry: &sesa_client::proto::InboxEntry) -> String {
    use secrecy::ExposeSecret;
    let backend = env.daemon.accounts().get(&entry.secret.account).expect("account").backend;
    let sel = entry.secret.selector.parse::<sesa_core::selector::FieldSelector>().unwrap();
    let sel = if entry.kind == sesa_core::secret::InboxKind::Existing {
        sesa_core::selector::FieldSelector::Custom(sesa_core::secret::STAGED_FIELD.into())
    } else {
        sel
    };
    let v = backend.read_fields(entry.secret.item_id, &[sel]).await.unwrap();
    v[0].1.expose_secret().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
async fn mcp_create_secret_use_capture_and_inbox_never_leak() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);
    m.send(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}))
        .await;
    let _ = m.recv().await;
    m.send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;

    // create_secret: generated, no approval, ids only
    m.call(
        2,
        "create_secret",
        serde_json::json!({"name":"sw1 admin","username":"admin","purpose":"switch admin",
        "uris":[{"uri":"https://sw1","match":"host"}],"fields":[{"name":"site","value":"dc1"}],
        "placement":{"org":"acme"}}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let sc = r["result"]["structuredContent"].clone();
    assert_eq!(sc["placement"], "inbox", "{r}");
    let sid = sc["secret_id"].as_str().unwrap().to_owned();
    let gid = sc["grant_id"].as_str().unwrap().to_owned();
    let ap = env.approver().await;
    let entries = ap.inbox_list().await.unwrap();
    assert_eq!(entries.len(), 1);
    let value = stored_value(&env, &entries[0]).await;
    // No `generate`: default preset strong_shell_safe (32 chars, shell-safe, all classes).
    assert_eq!(value.len(), 32);
    assert!(!value.starts_with('-'));
    assert!(value.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=_-.,:".contains(c)));
    assert!(value.chars().any(|c| c.is_ascii_lowercase()));
    assert!(value.chars().any(|c| c.is_ascii_uppercase()));
    assert!(value.chars().any(|c| c.is_ascii_digit()));
    assert!(value.chars().any(|c| "@%+=_-.,:".contains(c)));
    assert!(!r.to_string().contains(&value), "create result leaks");

    // usable at once through the secret id and through the grant id; output masked
    m.call(
        3,
        "run_with_secrets",
        serde_json::json!({"secret": sid, "mapping":"SW_PASS","reason":"login to sw1",
        "command":"echo $SW_PASS; echo done"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(r.to_string().contains("<concealed by sesa>"), "{r}");
    assert!(!r.to_string().contains(&value), "run result leaks");
    m.call(
        4,
        "run_with_secrets",
        serde_json::json!({"grant": gid, "reason":"again","command":"echo set-ok"}),
    )
    .await;
    let r = m.recv().await;
    assert!(r.to_string().contains("set-ok"), "{r}");

    // reserved names and bad input are refused before reaching the daemon
    m.call(
        5,
        "create_secret",
        serde_json::json!({"name":"x","purpose":"p","fields":[{"name":"agent_x","value":"1"}]}),
    )
    .await;
    assert_eq!(m.recv().await["result"]["isError"], true);
    m.call(
        6,
        "create_secret",
        serde_json::json!({"name":"x","purpose":"p","field":"totp","value":"not-base32!"}),
    )
    .await;
    assert_eq!(m.recv().await["result"]["isError"], true);

    // capture: the command's stdout becomes a secret and is masked in the result
    let token = "cap-token-value-xyz-123";
    m.call(
        7,
        "run_with_secrets",
        serde_json::json!({"item":"demo-login","mapping":"DB_PASS=password","reason":"get a token",
        "command": format!("printf '{token}\\n'; echo err-{token} >&2"),
        "capture":[{"name":"netbox api token","field":"field:token","purpose":"netbox","extract":"first_line"}]}),
    )
    .await;
    env.approve_next(&["--duration", "1h"]).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(!r.to_string().contains(token), "capture leaks: {r}");
    assert!(r.to_string().contains("<concealed by sesa>"), "{r}");
    let cap = &r["result"]["structuredContent"]["captured"][0];
    assert_eq!(cap["placement"], "inbox", "{r}");
    let entries = ap.inbox_list().await.unwrap();
    assert_eq!(entries.len(), 2);
    let e = entries
        .iter()
        .find(|e| e.secret.secret_id.to_string() == cap["secret_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(stored_value(&env, e).await, token);
    // later output containing the captured value is masked as well
    m.call(
        8,
        "run_with_secrets",
        serde_json::json!({"secret": cap["secret_id"], "mapping":"TOK","reason":"use",
        "command":"echo \"$TOK\""}),
    )
    .await;
    let r = m.recv().await;
    assert!(!r.to_string().contains(token), "{r}");

    // failed extraction: nothing is stored
    m.call(
        9,
        "run_with_secrets",
        serde_json::json!({"grant": sid_grant(&ap).await, "reason":"x",
        "command":"echo nothing-here",
        "capture":[{"name":"n2","purpose":"p","extract":{"regex":"token=(\\w+)"}}]}),
    )
    .await;
    let r = m.recv().await;
    assert!(r["result"]["structuredContent"]["capture_error"].is_string(), "{r}");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 2);
}

async fn sid_grant(ap: &Client) -> String {
    ap.list_all_grants()
        .await
        .unwrap()
        .into_iter()
        .find(|g| g.item.display_name == "demo-login")
        .unwrap()
        .id
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
async fn cli_secret_new_list_and_inbox_commands() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let o = env
        .out(&[
            "--json",
            "secret",
            "new",
            "--name",
            "cli item",
            "--purpose",
            "cli test",
            "--gen",
            "hex",
            "--bytes",
            "16",
            "--token-file",
            &t,
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let sid = j["secret_id"].as_str().unwrap().to_owned();
    assert_eq!(j["status"], "inbox");
    let ap = env.approver().await;
    let value = stored_value(&env, &ap.inbox_list().await.unwrap()[0]).await;
    assert_eq!(value.len(), 32);
    assert!(!text(&o.stdout).contains(&value) && !text(&o.stderr).contains(&value));

    let o = env.out(&["secret", "list", "--token-file", &t]).await;
    assert!(text(&o.stdout).contains(&sid) && text(&o.stdout).contains("inbox"));

    // run with --secret, value masked
    let o = env
        .out(&[
            "run",
            "--secret",
            &sid,
            "--map",
            "CLI_SECRET",
            "--reason",
            "cli",
            "--token-file",
            &t,
            "--",
            "sh",
            "-c",
            "echo $CLI_SECRET",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("<concealed by sesa>"));
    assert!(!text(&o.stdout).contains(&value));

    let o = env.out(&["inbox", "list"]).await;
    assert!(text(&o.stdout).contains(&sid), "{}", text(&o.stdout));
    let o = env.out(&["inbox", "show", &sid]).await;
    assert!(text(&o.stdout).contains("cli item") && !text(&o.stdout).contains(&value));
    // no terminal and no flags: error with the proposal
    let o = env.out(&["inbox", "place", &sid]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("cli item"), "{}", text(&o.stderr));
    let o = env.out(&["inbox", "place", &sid, "--personal"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(ap.inbox_list().await.unwrap(), [] as [sesa_client::proto::InboxEntry; 0]);
    // still usable after placing
    let o = env
        .out(&[
            "run",
            "--secret",
            &sid,
            "--map",
            "X",
            "--reason",
            "cli",
            "--token-file",
            &t,
            "--",
            "sh",
            "-c",
            "test -n \"$X\"",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));

    // discard
    let o =
        env.out(&["secret", "new", "--name", "gone", "--purpose", "p", "--token-file", &t]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let id2 = ap.inbox_list().await.unwrap()[0].secret.secret_id.to_string();
    let o = env.out(&["inbox", "discard", &id2]).await;
    assert!(!o.status.success(), "needs --yes without a terminal");
    let o = env.out(&["inbox", "discard", &id2, "--yes"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(ap.inbox_list().await.unwrap(), [] as [sesa_client::proto::InboxEntry; 0]);

    // bulk: two entries, filter, dry run, TTY rule, one call places both
    for n in ["bulk a", "bulk b"] {
        let o =
            env.out(&["secret", "new", "--name", n, "--purpose", "bulk", "--token-file", &t]).await;
        assert!(o.status.success(), "{}", text(&o.stderr));
    }
    let o = env.out(&["inbox", "place", "--filter", "kind=new", "--personal", "--dry-run"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let t_out = text(&o.stdout);
    assert!(
        t_out.contains("bulk a") && t_out.contains("bulk b") && t_out.contains("nothing placed")
    );
    assert_eq!(ap.inbox_list().await.unwrap().len(), 2);
    let o = env.out(&["inbox", "place", "--filter", "kind=new", "--personal"]).await;
    assert!(!o.status.success(), "needs --yes without a terminal");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 2);
    let o = env.out(&["inbox", "place", "--filter", "kind=existing", "--yes"]).await;
    assert!(o.status.success() && text(&o.stdout).contains("no matching"));
    let o = env.out(&["inbox", "place", "--filter", "kind=new", "--yes"]).await;
    assert!(!o.status.success(), "no placement for new entries");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 2);
    let o = env.out(&["inbox", "place", "--filter", "kind=new", "--personal", "--yes"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("2 done, 0 failed"));
    assert_eq!(ap.inbox_list().await.unwrap(), [] as [sesa_client::proto::InboxEntry; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
async fn inbox_place_adjusts_the_automatic_grant() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let ap = env.approver().await;
    let new = |name: &'static str| {
        let t = t.clone();
        let env = &env;
        async move {
            let o = env
                .out(&[
                    "--json",
                    "secret",
                    "new",
                    "--name",
                    name,
                    "--purpose",
                    "p",
                    "--token-file",
                    &t,
                ])
                .await;
            assert!(o.status.success(), "{}", text(&o.stderr));
            let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
            (
                j["secret_id"].as_str().unwrap().to_owned(),
                j["grant_id"].as_str().unwrap().to_owned(),
            )
        }
    };
    let grant = |gid: String| {
        let ap = &ap;
        async move {
            ap.list_all_grants()
                .await
                .unwrap()
                .into_iter()
                .find(|g| g.id.to_string() == gid)
                .unwrap()
        }
    };
    // the list shows the grant column
    let (s1, g1) = new("adj one").await;
    let o = env.out(&["inbox", "list"]).await;
    assert!(text(&o.stdout).contains("AGENT ACCESS") && text(&o.stdout).contains("unlimited"));
    // contradicting flags are refused before anything happens
    let o = env
        .out(&["inbox", "place", &s1, "--personal", "--grant", "revoke", "--grant-confirm"])
        .await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("--grant keep"), "{}", text(&o.stderr));
    assert_eq!(ap.inbox_list().await.unwrap().len(), 1);
    // keep with expiry and confirmation
    let o = env
        .out(&[
            "inbox",
            "place",
            &s1,
            "--personal",
            "--grant",
            "keep",
            "--grant-expires",
            "1h",
            "--grant-confirm",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let g = grant(g1).await;
    assert!(g.expires_at.is_some() && g.confirm_each_use);
    assert_eq!(g.status, sesa_core::model::GrantStatus::Active);
    // revoke
    let (s2, g2) = new("adj two").await;
    let o = env.out(&["inbox", "place", &s2, "--personal", "--grant", "revoke"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(grant(g2).await.status, sesa_core::model::GrantStatus::Revoked);
    // bulk: one choice for all entries; the review names it
    let (_, g3) = new("adj three").await;
    let (_, g4) = new("adj four").await;
    let o = env
        .out(&[
            "inbox",
            "place",
            "--all",
            "--personal",
            "--grant",
            "keep",
            "--grant-expires",
            "never",
            "--dry-run",
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("agent grant: keep"), "{}", text(&o.stdout));
    let o = env.out(&["inbox", "place", "--all", "--personal", "--yes", "--grant", "revoke"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    for g in [g3, g4] {
        assert_eq!(grant(g).await.status, sesa_core::model::GrantStatus::Revoked);
    }
    // an existing item: the grant is kept with the configured expiry (default 1d)
    let o = env
        .out(&[
            "--json",
            "secret",
            "new",
            "--existing",
            "demo-login",
            "--target-field",
            "password",
            "--purpose",
            "p",
            "--token-file",
            &t,
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let (sid, gid) =
        (j["secret_id"].as_str().unwrap().to_owned(), j["grant_id"].as_str().unwrap().to_owned());
    let o = env.out(&["inbox", "place", &sid]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let g = grant(gid).await;
    let left = g.expires_at.unwrap() - chrono::Utc::now();
    assert!(left > chrono::Duration::hours(23) && left <= chrono::Duration::hours(24), "{left}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn version_mismatch_warns_on_stderr_once() {
    let env = Env::start_version(Some("0.0.1+old")).await;
    let o = env.out(&["status"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let err = text(&o.stderr);
    assert!(err.contains("warning"), "{err}");
    assert!(err.contains("sesad 0.0.1+old is running"), "{err}");
    assert!(err.contains("sesa daemon restart"), "{err}");
    assert_eq!(err.matches("0.0.1+old").count(), 1, "{err}");
    assert!(!text(&o.stdout).contains("0.0.1+old"));

    let ok = Env::start().await;
    let o = ok.out(&["status"]).await;
    assert!(o.status.success());
    assert!(!text(&o.stderr).contains("restart"), "{}", text(&o.stderr));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_status_reports_version_and_mismatch() {
    let env = Env::start_version(Some("0.0.1+old")).await;
    let o = env.out(&["daemon", "status"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("sesad is running"));
    assert!(text(&o.stdout).contains("version 0.0.1+old"));
    assert!(text(&o.stderr).contains("sesa daemon restart"));
    let o = env.out(&["--json", "daemon", "status"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["running"], true);
    assert_eq!(v["mismatch"], true);
    assert_eq!(v["daemon_version"], "0.0.1+old");
    assert_eq!(v["pid"], std::process::id());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_commands_without_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cmd_in(dir.path(), None, None, &["daemon", "status"]);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert!(text(&o.stdout).contains("not running"));
    let mut c = cmd_in(dir.path(), None, None, &["daemon", "stop"]);
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("not running"));
    // Autostart is off in these tests (SESA_NO_AUTOSTART): an ordinary command fails as before.
    let mut c = cmd_in(dir.path(), None, None, &["status"]);
    let o = c.output().unwrap();
    assert!(!o.status.success());
    assert!(!text(&o.stderr).contains("started it"), "{}", text(&o.stderr));
}

/// Runs `sesa` with `input` on stdin.
async fn out_stdin(env: &Env, args: &[&str], input: &str) -> Output {
    let mut c = env.cmd(args);
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let input = input.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut ch = c.spawn().unwrap();
        ch.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        ch.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_quick_unlock_enable_lock_unlock_and_wrong_pin() {
    let env = Env::start().await;
    // PIN too short is refused
    let o = out_stdin(&env, &["quick-unlock", "enable", "--pin-stdin"], "12\n").await;
    assert!(!o.status.success());
    let o = out_stdin(&env, &["quick-unlock", "enable", "--pin-stdin"], "4711\n").await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = env.out(&["quick-unlock", "status"]).await;
    assert!(
        text(&o.stdout).contains("alice") && text(&o.stdout).contains("pin (armed)"),
        "{}",
        text(&o.stdout)
    );
    assert!(env.out(&["lock"]).await.status.success());
    let o = env.out(&["status"]).await;
    assert!(
        text(&o.stdout).contains("locked (quick unlock available: pin)"),
        "{}",
        text(&o.stdout)
    );
    // wrong PIN: error, still locked
    let o = out_stdin(&env, &["unlock", "--pin"], "0000\n").await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("wrong PIN"), "{}", text(&o.stderr));
    assert!(text(&env.out(&["status"]).await.stdout).contains("locked"));
    // right PIN
    let o = out_stdin(&env, &["unlock", "alice", "--pin"], "4711\n").await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("unlocked (quick unlock)"));
    assert!(text(&env.out(&["status"]).await.stdout).contains("unlocked"));
    // disable wipes
    assert!(env.out(&["quick-unlock", "disable"]).await.status.success());
    env.out(&["lock"]).await;
    assert!(!text(&env.out(&["status"]).await.stdout).contains("quick unlock available"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_login_with_device_shows_the_fingerprint() {
    let env = Env::start_with(None, MockFactory::new().with_device_login(true, 100)).await;
    // the mock starts locked/logged out: `--device` picks the device method at the choice prompt
    let o = env.out(&["login", "alice", "--device"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr)
            .contains("Confirm on your other device; fingerprint: mock-fingerprint-phrase-of-five"),
        "{}",
        text(&o.stderr)
    );
    assert!(text(&o.stdout).contains("is unlocked"));
    // denied on the other device
    let env = Env::start_with(None, MockFactory::new().with_device_login(false, 10)).await;
    let o = env.out(&["login", "alice", "--device"]).await;
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("denied"), "{}", text(&o.stderr));
}

async fn mcp_init(env: &Env, args: &[&str]) -> Mcp {
    let mut m = Mcp::spawn(env, args);
    m.send(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}))
        .await;
    let _ = m.recv().await;
    m.send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    m
}

/// Waits for the next pending request and denies it through the CLI.
async fn deny_next(env: &Env) {
    let c = env.approver().await;
    for _ in 0..200 {
        if let Some(p) = c.list_pending().await.unwrap().first() {
            let id = p.id.to_string();
            let o = env.out(&["decide", &id, "--deny"]).await;
            assert!(o.status.success());
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no pending request appeared");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
async fn mcp_capture_only_needs_command_approval() {
    use sesa_client::proto::PendingKind;
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = mcp_init(&env, &["mcp", "--token-file", &t]).await;
    let ap = env.approver().await;
    let tok1 = "capture-only-token-aaa-111";
    let cap = |cmd: &str| {
        serde_json::json!({"reason":"import the token","command":cmd,
        "capture":[{"name":"ha token","purpose":"home assistant","extract":"stdout"}]})
    };

    // approved once: stored in the inbox, nothing injected, value masked and absent
    m.call(2, "run_with_secrets", cap(&format!("printf '{tok1}\\n'; echo {tok1} >&2"))).await;
    env.approve_next(&["--duration", "once"]).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(!r.to_string().contains(tok1), "leak: {r}");
    assert!(r.to_string().contains("<concealed by sesa>"), "{r}");
    assert_eq!(r["result"]["structuredContent"]["grant_ids"], serde_json::json!([]));
    let entries = ap.inbox_list().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(stored_value(&env, &entries[0]).await, tok1);
    assert_eq!(entries[0].secret.origin, Some(sesa_core::secret::SecretOrigin::Captured));
    // once did not remember anything
    assert!(ap.list_all_grants().await.unwrap().iter().all(|g| g.kind.is_secret()));

    // the approval shows the command, not a secret access
    m.call(3, "run_with_secrets", cap("printf 'denied-token-bbb-222\\n'")).await;
    let c2 = env.approver().await;
    let p = loop {
        if let Some(p) = c2.list_pending().await.unwrap().first() {
            break p.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        matches!(&p.kind, PendingKind::CaptureCommand { command, captures, .. }
            if command.contains("denied-token") && captures.len() == 1),
        "{p:?}"
    );
    deny_next(&env).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 1, "denied stores nothing");

    // remembered for a pattern: the next matching run needs no approval
    m.call(4, "run_with_secrets", cap("printf 'remembered-token-ccc-3\\n'")).await;
    env.approve_next(&["--duration", "1h", "--command-pattern", "printf *"]).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 2);
    let g = ap
        .list_all_grants()
        .await
        .unwrap()
        .into_iter()
        .find(|g| !g.kind.is_secret())
        .expect("exec grant");
    assert_eq!(g.command_pattern.as_deref(), Some("printf *"));
    m.call(5, "run_with_secrets", cap("printf 'second-token-ddd-444\\n'")).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "no prompt expected: {r}");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 3);
    // list_access shows the exec grant but it is no secret handle
    m.call(
        6,
        "run_with_secrets",
        serde_json::json!({"grant": g.id, "reason":"x","command":"true"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    // a non-matching command prompts again
    m.call(7, "run_with_secrets", cap("echo other-token-eee-555")).await;
    deny_next(&env).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert_eq!(ap.inbox_list().await.unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
async fn mcp_value_file_import_is_confined_and_removes_source() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let proj = env.dir.path().join("proj");
    std::fs::create_dir_all(proj.join("secrets")).unwrap();
    std::fs::write(proj.join("secrets/ha_token"), "file-token-value-123\n").unwrap();
    std::fs::write(proj.join("secrets/keep"), "keep-token-value-456\n").unwrap();
    let outside = env.dir.path().join("outside");
    std::fs::write(&outside, "outside-token-789").unwrap();
    std::os::unix::fs::symlink(&outside, proj.join("secrets/link")).unwrap();
    let mut m =
        mcp_init(&env, &["mcp", "--token-file", &t, "--project", proj.to_str().unwrap()]).await;
    let ap = env.approver().await;
    for (i, bad) in
        ["../outside", "/etc/passwd", "secrets/link", "secrets/missing"].iter().enumerate()
    {
        m.call(
            10 + i as u64,
            "create_secret",
            serde_json::json!({"name":"bad","purpose":"p","value_file":bad}),
        )
        .await;
        let r = m.recv().await;
        assert_eq!(r["result"]["isError"], true, "{bad}: {r}");
    }
    assert_eq!(ap.inbox_list().await.unwrap(), [] as [sesa_client::proto::InboxEntry; 0]);
    m.call(
        20,
        "create_secret",
        serde_json::json!({"name":"ha token","purpose":"import","value_file":"secrets/keep","trim":"none"}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(proj.join("secrets/keep").exists(), "no remove_source: kept");
    m.call(
        21,
        "create_secret",
        serde_json::json!({"name":"ha token 2","purpose":"import","value_file":"secrets/ha_token","remove_source":true}),
    )
    .await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(!r.to_string().contains("file-token-value-123"), "{r}");
    assert!(!proj.join("secrets/ha_token").exists(), "source removed");
    let entries = ap.inbox_list().await.unwrap();
    assert_eq!(entries.len(), 2);
    for e in &entries {
        assert_eq!(e.secret.origin, Some(sesa_core::secret::SecretOrigin::ImportedFile));
        let v = stored_value(&env, e).await;
        assert!(v == "keep-token-value-456\n" || v == "file-token-value-123", "{v:?}");
    }
    // CLI: any readable path, stdin origin, remove_source
    let f = env.dir.path().join("cli_secret");
    std::fs::write(&f, "cli-file-value-1\n").unwrap();
    let o = env
        .out(&[
            "secret",
            "new",
            "--name",
            "cli file",
            "--purpose",
            "p",
            "--value-file",
            f.to_str().unwrap(),
            "--remove-source",
            "--token-file",
            &t,
        ])
        .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(!f.exists());
    let o = out_stdin(
        &env,
        &[
            "secret",
            "new",
            "--name",
            "cli stdin",
            "--purpose",
            "p",
            "--value-stdin",
            "--token-file",
            &t,
        ],
        "stdin-value-1\n",
    )
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("piped via stdin"), "{}", text(&o.stdout));
    assert!(!text(&o.stderr).contains("agent-supplied"));
}

/// Misuse of every MCP tool that must be refused before an approval request exists:
/// `(tool, arguments, text the refusal contains)`.
#[expect(clippy::too_many_lines, reason = "one table of cases")]
fn misuse_cases() -> Vec<(&'static str, serde_json::Value, &'static str)> {
    use serde_json::json;
    let run = |command: &str| json!({"item":"demo-login","mapping":"PW=password","reason":"r","command":command});
    let ssh = |command: &str| {
        json!({"host":"web1.example.invalid","item":"demo-login","mapping":"ROOT_PW=password",
            "reason":"r","command":command})
    };
    let copy = |local: &str, remote: &str| {
        json!({"host":"web1.example.invalid","direction":"upload","local_path":local,
            "remote_path":remote,"reason":"r"})
    };
    let verify = |field: &str, candidate: serde_json::Value| json!({"item":"demo-login","field":field,"candidate":candidate,"reason":"r"});
    let share = |extra: serde_json::Value| {
        let mut v = json!({"item":"demo-login","recipient_hint":"Alice","reason":"r"});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    vec![
        // run_with_secrets: the ssh family behind wrappers, shells and spellings
        ("run_with_secrets", run("ssh web1 id"), "ssh_exec"),
        ("run_with_secrets", run("script -qec 'ssh web1 id' /dev/null"), "ssh_exec"),
        ("run_with_secrets", run("unbuffer scp a web1:b"), "ssh_copy"),
        ("run_with_secrets", run("expect -c 'set timeout 5; spawn sftp web1'"), "ssh_copy"),
        ("run_with_secrets", run("find . -name '*.log' -exec scp {} web1:/tmp/ \\;"), "ssh_copy"),
        ("run_with_secrets", run("bash -ec 'ssh web1 id'"), "ssh_exec"),
        ("run_with_secrets", run("ionice -c 3 sh -c 'ssh web1 id'"), "ssh_exec"),
        ("run_with_secrets", run("$'ssh' web1 id"), "ssh_exec"),
        ("run_with_secrets", run("echo \"$PW\" | sshpass ssh web1 id"), "sshpass"),
        ("run_with_secrets", run("rsync -a ./x web1:/srv/"), "ssh_copy"),
        ("run_with_secrets", run("ssh web1 sudo -S id"), "ssh_su_exec"),
        ("run_with_secrets", run(" "), "must not be empty"),
        ("run_with_secrets", json!({"reason":"r","command":"true"}), "give `grant`"),
        ("run_with_secrets", json!({"item":"demo-login","reason":"r","command":"true"}), "mapping"),
        ("run_with_secrets", json!({"grant":"nope","reason":"r","command":"true"}), "grant_id"),
        (
            "run_with_secrets",
            json!({"item":"demo-login","mapping":"PW=password","reason":"r","command":"true",
                "timeout_secs":0}),
            "timeout",
        ),
        (
            "run_with_secrets",
            json!({"item":"demo-login","mapping":"PW=password","reason":"r","command":"true",
                "file_mode":"disk"}),
            "file_mode",
        ),
        // ssh_exec: a hand-built privilege switch fed with a vault password, odd targets
        ("ssh_exec", ssh("printf '%s\\n' \"$ROOT_PW\" | su -c id root"), "ssh_su_exec"),
        ("ssh_exec", ssh("unbuffer -p su -c id root"), "ssh_su_exec"),
        ("ssh_exec", ssh("sshpass -p \"$ROOT_PW\" su -c id root"), "ssh_su_exec"),
        ("ssh_exec", ssh("SSHPASS=\"$ROOT_PW\" sshpass -e sudo -S id"), "ssh_su_exec"),
        ("ssh_exec", ssh("expect -c 'set timeout 5; spawn su -c id root'"), "ssh_su_exec"),
        (
            "ssh_exec",
            ssh("expect <<EOF\nspawn su - root\nsend \"$ROOT_PW\\r\"\nEOF"),
            "ssh_su_exec",
        ),
        ("ssh_exec", ssh("{ echo \"$ROOT_PW\" | sudo -S id; }"), "ssh_su_exec"),
        ("ssh_exec", ssh("eval sudo id"), "ssh_su_exec"),
        ("ssh_exec", ssh("flock /tmp/l doas id"), "ssh_su_exec"),
        ("ssh_exec", ssh("echo \"$(sh -c \"sudo id\")\""), "ssh_su_exec"),
        ("ssh_exec", ssh(" "), "must not be empty"),
        ("ssh_exec", ssh(&"x".repeat(7001)), "longer than"),
        (
            "ssh_exec",
            json!({"host":"-oProxyCommand=touch /tmp/x","command":"id","reason":"r"}),
            "invalid host",
        ),
        (
            "ssh_exec",
            json!({"host":"web1","user":"-l","command":"id","reason":"r"}),
            "invalid user",
        ),
        ("ssh_exec", json!({"host":"a@b@c","command":"id","reason":"r"}), "invalid user"),
        (
            "ssh_exec",
            json!({"host":"web1","jump":["-oProxyCommand=x"],"command":"id","reason":"r"}),
            "invalid jump host",
        ),
        (
            "ssh_exec",
            json!({"host":"web1","jump":["a","b","c","d"],"command":"id","reason":"r"}),
            "jump",
        ),
        ("ssh_exec", json!({"host":"web1","port":0,"command":"id","reason":"r"}), "invalid port"),
        (
            "ssh_exec",
            json!({"host":"web1","command":"id","reason":"r","options":["-oProxyCommand=x"]}),
            "invalid arguments",
        ),
        (
            "ssh_exec",
            json!({"host":"web1","command":"id","reason":"r","capture":[{"name":"x"}]}),
            "invalid arguments",
        ),
        (
            "ssh_exec",
            json!({"host":"web1","command":"id","reason":"r","file_mapping":"K=password"}),
            "invalid arguments",
        ),
        ("ssh_exec", json!({"host":"web1","command":"id","reason":"r","shell":"fish"}), "shell"),
        (
            "ssh_exec",
            json!({"host":"web1","command":"id","reason":"r","files":[{"template":"t"}]}),
            "`files` are templates",
        ),
        // ssh_exec does not start the enable step of a network device
        ("ssh_exec", ssh("enable"), "ssh_session"),
        ("ssh_exec", ssh("enable\nshow running-config"), "ssh_session"),
        ("ssh_exec", ssh("super ; display current-configuration"), "ssh_session"),
        // ssh_session: profile, template and commands are checked before anything is asked
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","commands":["show version"],"reason":"r"}),
            "exactly one of `profile`",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","profile":"cisco-ios","template":{"prompt":"^sw1>$"},"commands":["show version"],"reason":"r"}),
            "exactly one of `profile`",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","profile":"cisco","commands":["show version"],"reason":"r"}),
            "built-in profiles",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","profile":"cisco-ios","commands":[],"reason":"r"}),
            "must not be empty",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","profile":"cisco-ios","commands":["show version\nreload"],"reason":"r"}),
            "control characters",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","profile":"cisco-ios","commands":["show version ; reload"],"reason":"r"}),
            "separate entries",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","template":{"prompt":".*$"},"commands":["show version"],"reason":"r"}),
            "too broad",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","template":{"prompt":"^sw1>"},"commands":["show version"],"reason":"r"}),
            "anchored",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","template":{"prompt":"^sw1>$","enable":{"command":"enable","password_prompt":"^\\S+[>#:]\\s*$","prompt":"^sw1#$"}},"commands":["show version"],"reason":"r"}),
            "too broad",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","template":{"prompt":"^sw1>$","enable":{"command":"enable","password_prompt":"^Login:$","prompt":"^sw1#$"}},"commands":["show version"],"reason":"r"}),
            "password word",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","template":{"prompt":"^sw1>$","expect":"send $PW"},"commands":["show version"],"reason":"r"}),
            "not a profile",
        ),
        (
            "ssh_session",
            json!({"host":"sw1.example.invalid","profile":"cisco-ios","commands":["show version"],"reason":"r","enable_password":"x"}),
            "invalid arguments",
        ),
        (
            "ssh_session",
            json!({"host":"-oProxyCommand=x","profile":"cisco-ios","commands":["show version"],"reason":"r"}),
            "host",
        ),
        // host charset: shell and token characters in a host, user or jump host
        (
            "ssh_exec",
            json!({"host":"web1$(id)","command":"id","reason":"r"}),
            "must not contain the character $",
        ),
        (
            "ssh_exec",
            json!({"host":"web1;id","command":"id","reason":"r"}),
            "must not contain the character ;",
        ),
        (
            "ssh_exec",
            json!({"host":"%h","command":"id","reason":"r"}),
            "must not contain the character %",
        ),
        (
            "ssh_exec",
            json!({"host":"web1","user":"root`id`","command":"id","reason":"r"}),
            "must not contain the character `",
        ),
        (
            "ssh_exec",
            json!({"host":"web1","jump":["bastion|sh"],"command":"id","reason":"r"}),
            "invalid jump host",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1&id","su_user":"root","command":"id","reason":"r"}),
            "must not contain the character &",
        ),
        (
            "ssh_session",
            json!({"host":"sw1>x","profile":"cisco-ios","commands":["show version"],"reason":"r"}),
            "must not contain the character >",
        ),
        (
            "ssh_copy",
            json!({"host":"web1'x","direction":"upload","local_path":"a","remote_path":"/a","reason":"r"}),
            "must not contain the character '",
        ),
        // ssh_su_exec: the su user is one plain account name
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":"root;id","command":"id","reason":"r"}),
            "invalid su_user",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":"-c","command":"id","reason":"r"}),
            "invalid su_user",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":"$(id)","command":"id","reason":"r"}),
            "invalid su_user",
        ),
        (
            "ssh_su_exec",
            json!({"host":"-x","su_user":"root","command":"id","reason":"r"}),
            "invalid host",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1","su_user":"root","command":"id","reason":"r","su_password":"x"}),
            "invalid arguments",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1","su_user":"root","command":" ","reason":"r"}),
            "must not be empty",
        ),
        // ssh_su_exec chains: a list of plain account names, at most 4, and no hand-built
        // switch inside the command
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":["root","post gres"],"command":"id","reason":"r"}),
            "invalid su_user",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":["root","$(id)"],"command":"id","reason":"r"}),
            "invalid su_user",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":[],"command":"id","reason":"r"}),
            "su_user is missing",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":["a","b","c","d","e"],"command":"id","reason":"r"}),
            "at most 4",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":["root","root"],"command":"id","reason":"r"}),
            "twice in a row",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":[["root"]],"command":"id","reason":"r"}),
            "invalid arguments",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":"root","command":"su - postgres -c 'psql -l'","reason":"r"}),
            "pass them as a list",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":"root","command":"sudo -u postgres psql -l","reason":"r"}),
            "pass them as a list",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":["root","postgres"],"command":"sh -c 'su - x -c id'","reason":"r"}),
            "pass them as a list",
        ),
        (
            "ssh_su_exec",
            json!({"host":"web1.example.invalid","su_user":"root","command":"--su postgres id","reason":"r"}),
            "must not start with",
        ),
        // ssh_copy: local paths inside the project, remote paths literal
        ("ssh_copy", copy("../outside", "/tmp/a"), "`..`"),
        ("ssh_copy", copy("/etc/passwd", "/tmp/a"), "outside the project"),
        ("ssh_copy", copy("link", "/tmp/a"), "outside the project"),
        ("ssh_copy", copy("a.txt", "/tmp/*"), "glob"),
        ("ssh_copy", copy("a.txt", "-oProxyCommand=x"), "must not start with `-`"),
        ("ssh_copy", copy("a.txt", "~/.ssh/authorized_keys"), "`~`"),
        ("ssh_copy", copy("a.txt", "/tmp/a b"), "whitespace"),
        ("ssh_copy", copy("a.txt", "/tmp/../etc/cron.d/x"), "`..`"),
        (
            "ssh_copy",
            json!({"host":"web1","direction":"sideways","local_path":"a.txt","remote_path":"/a","reason":"r"}),
            "direction",
        ),
        (
            "ssh_copy",
            json!({"host":"-oProxyCommand=x","direction":"upload","local_path":"a.txt","remote_path":"/a","reason":"r"}),
            "invalid host",
        ),
        (
            "ssh_copy",
            json!({"host":"web1","direction":"download","local_path":"link","remote_path":"/a","reason":"r"}),
            "symlink",
        ),
        (
            "ssh_copy",
            json!({"host":"web1","direction":"upload","local_path":"a.txt","remote_path":"/a","reason":"r","options":"-r"}),
            "invalid arguments",
        ),
        // create_secret: reserved targets, one source of the value, files inside the project
        ("create_secret", json!({"name":"n","purpose":"p","field":"*"}), "field"),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","field":"field:agent_allow"}),
            "reserved",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","field":"ssh.private_key"}),
            "field must be",
        ),
        ("create_secret", json!({"name":"n"}), "purpose"),
        ("create_secret", json!({"purpose":"p"}), "`name`"),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","value":"x","value_file":"a.txt"}),
            "only one",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","value_file":"../outside"}),
            "value_file",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","value_file":"link"}),
            "outside the project",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","value_file":"/etc/passwd"}),
            "value_file",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","remove_source":true}),
            "need `value_file`",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","attachment":{"file_name":"../x","value_file":"a.txt"}}),
            "attachment file name",
        ),
        (
            "create_secret",
            json!({"name":"n","purpose":"p","attachment":{"file_name":"k.pem","value_file":"link"}}),
            "outside the project",
        ),
        // verify_secret: exactly one candidate, files inside the project
        ("verify_secret", verify(" ", json!({"literal":"x"})), "`field`"),
        ("verify_secret", verify("password", json!({})), "exactly one"),
        (
            "verify_secret",
            verify("password", json!({"literal":"x","file":{"path":"a.txt"}})),
            "exactly one",
        ),
        ("verify_secret", verify("password", json!({"literal":""})), "empty"),
        (
            "verify_secret",
            verify("password", json!({"file":{"path":"../outside"}})),
            "candidate.file",
        ),
        (
            "verify_secret",
            verify("password", json!({"file":{"path":"link"}})),
            "outside the project",
        ),
        (
            "verify_secret",
            verify("password", json!({"file":{"path":"a.txt","extract":"magic"}})),
            "extract",
        ),
        ("verify_secret", verify("attachment:k.pem", json!({"literal":"x"})), "not a literal"),
        ("verify_secret", verify("password", json!({"command":{}})), "exactly one of `command`"),
        (
            "verify_secret",
            json!({"field":"password","candidate":{"literal":"x"},"reason":"r"}),
            "give `item`",
        ),
        (
            "verify_secret",
            json!({"grant":"nope","field":"password","candidate":{"literal":"x"},"reason":"r"}),
            "grant_id",
        ),
        // share_via_send
        ("share_via_send", share(json!({})), "`fields` or `attachment`"),
        (
            "share_via_send",
            share(json!({"fields":["password"],"attachment":"k.pem"})),
            "mutually exclusive",
        ),
        (
            "share_via_send",
            share(json!({"fields":["password"],"recipient_hint":" "})),
            "recipient_hint",
        ),
        ("share_via_send", share(json!({"fields":["password"],"reason":""})), "reason"),
        (
            "share_via_send",
            share(json!({"fields":["password"],"max_access_count":0})),
            "max_access_count",
        ),
        ("share_via_send", share(json!({"fields":["password"],"expires_in":"soon"})), "expires_in"),
        ("share_via_send", share(json!({"fields":["password"],"deliver":"everyone"})), "deliver"),
        // request_access
        ("request_access", json!({"reason":"r"}), "give `grant`"),
        ("request_access", json!({"item":"demo-login","reason":"r"}), "mapping"),
        ("request_access", json!({"grant":"nope","reason":"r"}), "grant_id"),
        (
            "request_access",
            json!({"item":"demo-login","mapping":"PW=password"}),
            "invalid arguments",
        ),
    ]
}

/// Every refusal of [`misuse_cases`] comes back at once as a tool error, creates no approval
/// request and no inbox entry, and nothing the server writes holds a value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_tools_refuse_misuse_before_any_approval() {
    use base64::Engine;
    let env = Env::start().await;
    let t = paired(&env).await;
    let proj = env.dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("a.txt"), "plain-content\n").unwrap();
    let outside = env.dir.path().join("outside");
    std::fs::write(&outside, "outside-token-789").unwrap();
    std::os::unix::fs::symlink(&outside, proj.join("link")).unwrap();
    let mut m =
        mcp_init(&env, &["mcp", "--token-file", &t, "--project", proj.to_str().unwrap()]).await;
    let ap = env.approver().await;
    let mut wrong = Vec::new();
    for (n, (tool, args, expect)) in misuse_cases().into_iter().enumerate() {
        m.call(100 + n as u64, tool, args.clone()).await;
        let r = tokio::time::timeout(Duration::from_secs(10), m.lines.recv())
            .await
            .unwrap_or_else(|_| {
                panic!("{tool} {args}: no immediate answer (an approval was requested?)")
            })
            .expect("mcp closed");
        let r: serde_json::Value = serde_json::from_str(&r).unwrap();
        let txt = r["result"]["content"][0]["text"].as_str().unwrap_or_default();
        if r["result"]["isError"] != true || !txt.contains(expect) {
            wrong.push(format!("{tool} {args}\n  => {txt}"));
        }
        if !ap.list_pending().await.unwrap().is_empty() {
            wrong.push(format!("{tool} {args}\n  => created an approval request"));
        }
    }
    assert!(wrong.is_empty(), "{} case(s):\n{}", wrong.len(), wrong.join("\n"));
    assert!(ap.inbox_list().await.unwrap().is_empty(), "no secret was stored");
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside-token-789");

    // tools that answer without an approval return metadata only
    for (n, (tool, args)) in [
        ("list_access", serde_json::json!({})),
        ("list_items", serde_json::json!({"query": "demo"})),
        ("list_items", serde_json::json!({})),
        ("list_hosts", serde_json::json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        m.call(900 + n as u64, tool, args).await;
        let _ = m.recv().await;
    }
    drop(m.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(5), m.child.wait()).await;
    let b64 = base64::engine::general_purpose::STANDARD;
    let tok = std::fs::read_to_string(&t).unwrap();
    let all = m.all_output();
    for s in secrets::ALL.iter().copied().chain([tok.trim(), "outside-token-789", "plain-content"])
    {
        assert!(!all.contains(s), "the server wrote `{s}`");
        assert!(!all.contains(&b64.encode(s)), "the server wrote the base64 of a value");
    }
}

/// Approved flows of the tools that touch a value without running a command: nothing that
/// comes back (text, structured content, raw output) holds a vault value, its base64 or the
/// candidate of a compare.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_value_tools_return_metadata_only() {
    use base64::Engine;
    use serde_json::json;
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = mcp_init(&env, &["mcp", "--token-file", &t]).await;
    let mut replies = Vec::new();

    m.call(
        2,
        "request_access",
        json!({"item":"demo-login","mapping":"PW=password,U=username","reason":"r"}),
    )
    .await;
    env.approve_next(&["--duration", "1h"]).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["structuredContent"]["status"], "granted", "{r}");
    replies.push(r);

    // a matching and a non-matching candidate: only the verdict comes back (the grant above
    // covers the compare of its item; the other item needs its own approval)
    for (id, item, candidate, verdict, approve) in [
        (3, "demo-login", secrets::PASSWORD, "match", false),
        (4, "demo-login", "wrong-candidate-value", "no_match", false),
        (10, "org-item", secrets::ORG_PASSWORD, "match", true),
    ] {
        m.call(
            id,
            "verify_secret",
            json!({"item":item,"field":"password",
            "candidate":{"literal":candidate},"reason":"compare"}),
        )
        .await;
        if approve {
            env.approve_next(&[]).await;
        }
        let r = m.recv().await;
        let sc = &r["result"]["structuredContent"];
        assert_eq!(sc["status"], "verified", "{r}");
        assert_eq!(sc["result"], verdict, "{r}");
        assert!(!r.to_string().contains(candidate), "the candidate is echoed: {r}");
        replies.push(r);
    }

    m.call(5, "create_secret", json!({"name":"generated","purpose":"test"})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let ap = env.approver().await;
    let inbox = ap.inbox_list().await.unwrap();
    let stored = stored_value(&env, &inbox[0]).await;
    assert!(
        stored.len() >= 8 && !r.to_string().contains(&stored),
        "the generated value is returned"
    );
    replies.push(r);

    m.call(
        6,
        "share_via_send",
        json!({"item":"demo-login","fields":["password"],
        "recipient_hint":"Alice","reason":"hand over"}),
    )
    .await;
    // sharing is off unless the user enables it: refused without an approval request (the
    // approved flow is covered in sesad's tests/send.rs)
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert_eq!(r["result"]["structuredContent"]["status"], "denied", "{r}");
    assert!(ap.list_pending().await.unwrap().is_empty(), "no approval request");
    replies.push(r);

    for (id, tool, args, is_error) in [
        // without a search scope list_items is refused (the scoped listing is covered in
        // `search_scope_cli_and_mcp_list_items`)
        (7, "list_items", json!({}), true),
        (8, "list_access", json!({}), false),
        (9, "list_hosts", json!({}), false),
    ] {
        m.call(id, tool, args).await;
        let r = m.recv().await;
        assert_eq!(r["result"]["isError"], is_error, "{r}");
        replies.push(r);
    }

    drop(m.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(5), m.child.wait()).await;
    let b64 = base64::engine::general_purpose::STANDARD;
    let all = m.all_output() + &replies.iter().map(ToString::to_string).collect::<String>();
    for s in secrets::ALL.iter().copied().chain([stored.as_str()]) {
        assert!(!all.contains(s), "a result holds `{s}`");
        assert!(!all.contains(&b64.encode(s)), "a result holds the base64 of a value");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_run_capture_only_and_project_identity_autodetect() {
    let env = Env::start().await;
    // pair an agent with a key and bind it to a temp git project through .sesa/agent.toml
    let mut pair: Child =
        env.cmd(&["pair", "--name", "proj-agent"]).stderr(Stdio::null()).spawn().unwrap();
    env.approve_next(&["--renew", "1h"]).await;
    assert!(tokio::task::spawn_blocking(move || pair.wait().unwrap()).await.unwrap().success());
    let proj = env.dir.path().join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    std::fs::create_dir_all(proj.join("sub")).unwrap();
    let key =
        sesa_client::AgentKey::load(&env.dir.path().join("config/sesa/agents/proj-agent.key"))
            .unwrap();
    let pf = sesa_client::project::ProjectFile {
        name: "proj-agent".into(),
        agent_id: key.agent_id().expect("agent id in key file"),
        agent_type: "agent".into(),
        project_root: proj.clone(),
        paired_at: chrono::Utc::now(),
        sesa_version: "0".into(),
        access: vec![],
    };
    pf.save(&proj).unwrap();
    // no --agent / SESA_AGENT: the project of the working directory (also a subdirectory) is used
    let run_in = |dir: PathBuf, verbose: bool, args: Vec<&'static str>| {
        let mut c = env.cmd(&args);
        c.current_dir(dir);
        if verbose {
            c.env("SESA_VERBOSE", "1");
        }
        tokio::task::spawn_blocking(move || c.output().unwrap())
    };
    let o = run_in(proj.join("sub"), false, vec!["secret", "list"]).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(!text(&o.stderr).contains("agent identity"));
    let o = run_in(proj.clone(), true, vec!["secret", "list"]).await.unwrap();
    assert!(text(&o.stderr).contains("agent identity proj-agent"), "{}", text(&o.stderr));
    // outside a paired project the old error stays
    let o = run_in(env.dir.path().to_path_buf(), false, vec!["secret", "list"]).await.unwrap();
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("no agent credentials"), "{}", text(&o.stderr));

    // `sesa run --capture` without item/grant: capture-only, the command needs approval
    let mut c = env.cmd(&[
        "run",
        "--capture",
        "cli token",
        "--reason",
        "import",
        "--",
        "sh",
        "-c",
        "printf 'cli-capture-token-1\\n'",
    ]);
    c.current_dir(&proj).stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = tokio::task::spawn_blocking(move || c.output().unwrap());
    env.approve_next(&["--duration", "once"]).await;
    let o = child.await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(!text(&o.stdout).contains("cli-capture-token-1"));
    assert!(text(&o.stdout).contains("<concealed by sesa>"), "{}", text(&o.stdout));
    let ap = env.approver().await;
    let entries = ap.inbox_list().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(stored_value(&env, &entries[0]).await, "cli-capture-token-1");
}

/// Removes every UUID-shaped substring (8-4-4-4-12 hex digits) from `s`.
fn without_uuids(s: &str) -> String {
    let b = s.as_bytes();
    let is_uuid = |w: &[u8]| {
        w.len() == 36
            && w.iter().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => *c == b'-',
                _ => c.is_ascii_hexdigit(),
            })
    };
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if i + 36 <= b.len() && is_uuid(&b[i..i + 36]) {
            i += 36;
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// URI references through the CLI and MCP (ADR 0013): resolution, masking, secret scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario; its steps depend on each other"
)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
async fn uri_reference_cli_and_mcp() {
    use sesa_backend::mock::MockItem;
    use sesa_core::secret::UriMatch;
    const CARD: &str = "4111 1111 1111 1111";
    let factory = Arc::new(MockFactory::new().unlocked());
    let dir = tempfile::tempdir().unwrap();
    let mut opts = DaemonOptions::new(
        Config::from_toml_str(CONFIG).unwrap(),
        dir.path().join("state"),
        dir.path().join("run/sesad.sock"),
        factory.clone(),
    );
    opts.pairing_min_interval = Duration::ZERO;
    opts.session_source = None;
    opts.quick_kdf = sesad::quick::KdfParams::light();
    let env = Env { daemon: Daemon::start(opts).await.unwrap(), dir };
    let _ = env.approver().await.status().await;
    let b = factory.backend(&sesa_core::ids::AccountId::from("alice")).expect("backend");
    b.add_item(
        MockItem::login("uri-one", "u-dummy", "uri-pw-dummy-55")
            .with_uri("https://vault.uri-cli.test/login", None),
    );
    b.add_item(
        MockItem::login("uri-two-a", "u", "uri-pw-dummy-56")
            .with_uri("https://two.uri-cli2.test", Some(UriMatch::Host)),
    );
    b.add_item(
        MockItem::login("uri-two-b", "u", "uri-pw-dummy-57")
            .with_uri("https://two.uri-cli2.test", Some(UriMatch::Host)),
    );
    b.add_item(MockItem::card("uri-card", "A T", CARD, "987"));
    let t = paired(&env).await;

    // sesa run --item uri:...: single match, masked output
    let mut c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--item",
        "uri:https://sub.uri-cli.test/x",
        "--map",
        "X=password",
        "--reason",
        "uri test",
        "--",
        "sh",
        "-c",
        "echo value=$X",
    ]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    env.approve_next(&["--duration", "once"]).await;
    let o = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let (so, se) = (text(&o.stdout), text(&o.stderr));
    assert!(so.contains("value=<concealed by sesa>"), "{so}");
    assert!(!so.contains("uri-pw-dummy") && !se.contains("uri-pw-dummy"));

    // card number is masked in every spelling
    let mut c = env.cmd(&[
        "run",
        "--token-file",
        &t,
        "--item",
        "uri-card",
        "--map",
        "N=card.number",
        "--reason",
        "card test",
        "--",
        "sh",
        "-c",
        "echo a=$N; echo b=4111-1111-1111-1111; echo c=4111111111111111",
    ]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    env.approve_next(&["--duration", "once"]).await;
    let o = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()).await.unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let so = text(&o.stdout);
    assert!(!so.contains("4111") && !so.contains("1111"), "{so}");

    // MCP: no match asks the user to pick (pending, never granted); list_items { uri } needs a scope
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);
    m.call(
        1,
        "request_access",
        serde_json::json!({"item": "uri:https://nothing.invalid", "mapping": "X=password", "reason": "t", "wait": false}),
    )
    .await;
    let r = m.recv().await;
    assert_ne!(r["result"]["structuredContent"]["status"], "granted", "{r}");
    m.call(2, "list_items", serde_json::json!({"uri": "https://two.uri-cli2.test"})).await;
    assert_eq!(m.recv().await["result"]["isError"], true);
    let o = env.out(&["agents", "scope", "add", "mcp-test", "vault:alice/personal"]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    m.call(3, "list_items", serde_json::json!({"uri": "https://two.uri-cli2.test:443/a"})).await;
    let r = m.recv().await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let names: Vec<&str> = r["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2, "{r}");
    assert!(names.iter().all(|n| n.starts_with("uri-two")));
    // metadata only: no value, no stored URI. Item ids are random UUIDs whose hex digits can
    // contain short dummy values like `4111` or `987` by chance (the cause of a rare flaky
    // failure), so the ids are removed before the scan.
    let all = without_uuids(&r.to_string());
    for s in secrets::ALL.iter().copied().chain(["uri-pw-dummy-56", "4111", "987"]) {
        assert!(!all.contains(s), "leaked `{s}`");
    }
    assert!(!all.contains("two.uri-cli2.test"), "{all}");
    drop(m.stdin.take());
}

/// `sesa proxy-connect` (ADR 0047) as ssh runs it: stdin and stdout are the connection, errors
/// go to stderr without the credentials.
#[test]
fn proxy_connect_copies_stdio_through_an_http_proxy() {
    use std::io::{Read as _, Write as _};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for status in ["200 OK", "407 Auth"] {
            let (mut s, _) = l.accept().unwrap();
            let mut head = Vec::new();
            let mut b = [0];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).unwrap();
                head.push(b[0]);
            }
            let head = String::from_utf8(head).unwrap();
            assert!(head.starts_with("CONNECT web1.example.invalid:22 HTTP/1.1\r\n"), "{head}");
            // `dTpkdW1teS1wYXNz` is `u:dummy-pass`, from SESA_PROXY_AUTH
            assert!(head.contains("Proxy-Authorization: Basic dTpkdW1teS1wYXNz"), "{head}");
            write!(s, "HTTP/1.1 {status}\r\n\r\n").unwrap();
            if status.starts_with("200") {
                let mut got = Vec::new();
                s.read_to_end(&mut got).unwrap();
                // binary data in both directions, ended by the destination
                s.write_all(&got).unwrap();
            }
        }
    });
    let run = |input: &[u8]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sesa"))
            .args(["proxy-connect", "--", &url, "web1.example.invalid", "22"])
            .env("SESA_PROXY_AUTH", "u:dummy-pass")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input).unwrap();
        c.wait_with_output().unwrap()
    };
    let data: Vec<u8> = (0..=255).cycle().take(100_000).collect();
    let o = run(&data);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(o.stdout, data);
    let o = run(b"");
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("407") && !err.contains("dummy-pass"), "{err}");
    server.join().unwrap();
}

#[tokio::test]
async fn mcp_refuses_a_bad_proxy_url_without_repeating_it() {
    let env = Env::start().await;
    let t = paired(&env).await;
    let mut m = Mcp::spawn(&env, &["mcp", "--token-file", &t]);
    m.send(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})).await;
    m.recv().await;
    m.call(
        2,
        "ssh_exec",
        serde_json::json!({"host":"web1","command":"id","reason":"t",
            "proxy":"ftp://u:dummy-pass@proxy:21"}),
    )
    .await;
    let r = m.recv().await.to_string();
    assert!(r.contains("invalid proxy URL") && !r.contains("dummy-pass"), "{r}");
}

/// `integrate opencode --remove` takes the instructions only out of files it wrote them into.
#[test]
fn integrate_opencode_remove_keeps_the_snippet_of_another_integration() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("project");
    std::fs::create_dir(&d).unwrap();
    let dir = d.to_str().unwrap();
    let run = |args: &[&str]| {
        let o = cmd_in(t.path(), None, None, args).output().unwrap();
        assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
        text(&o.stdout)
    };
    let claude = d.join("CLAUDE.md");
    let read = |p: &Path| std::fs::read_to_string(p).unwrap();

    run(&["integrate", "claude-code", "--project", dir, "--instructions"]);
    let before = read(&claude);
    run(&["integrate", "opencode", "--project", dir]);
    let out = run(&["integrate", "opencode", "--project", dir, "--remove"]);
    assert_eq!(read(&claude), before);
    assert!(out.contains("instructions stay"), "{out}");

    // written by opencode first, then used by the Claude Code hook: it stays too
    std::fs::write(&claude, "mine\n").unwrap();
    run(&["integrate", "opencode", "--project", dir]);
    run(&["integrate", "claude-code", "--project", dir]);
    run(&["integrate", "opencode", "--project", dir, "--remove"]);
    assert!(read(&claude).contains("BEGIN sesa-ssh"));

    // without another user the block goes, the file of the user stays
    std::fs::write(&claude, "mine\n").unwrap();
    std::fs::remove_dir_all(d.join(".claude")).unwrap();
    run(&["integrate", "opencode", "--project", dir]);
    assert!(read(&claude).contains("BEGIN sesa-ssh"));
    run(&["integrate", "opencode", "--project", dir, "--remove"]);
    assert_eq!(read(&claude), "mine\n");

    // an `AGENTS.md` that opencode created is deleted
    std::fs::remove_file(&claude).unwrap();
    let agents = d.join("AGENTS.md");
    run(&["integrate", "opencode", "--project", dir]);
    run(&["integrate", "opencode", "--project", dir]);
    assert!(read(&agents).contains("BEGIN sesa-ssh"));
    run(&["integrate", "opencode", "--project", dir, "--remove"]);
    assert!(!agents.exists());
}
