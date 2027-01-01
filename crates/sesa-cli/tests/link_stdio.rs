//! `sesa link-stdio` end to end (ADR 0040 point 9): desktop daemons and a hub in this process,
//! the real `sesa` binary as the remote end, and a fake `ssh` that runs the remote command
//! locally, so its stdin and stdout are the pipes of the daemon.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: the remote end runs on Linux.
#![cfg(unix)]

#[path = "../../sesad/tests/common/mod.rs"]
mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::{BASE_CONFIG, Client, H};
use sesa_core::duration::GrantDuration;
use sesa_core::model::AuditKind;
use sesa_ipc::mux::{self, Role};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::hublink::public_line;
use tokio::io::AsyncReadExt;

const SESA: &str = env!("CARGO_BIN_EXE_sesa");

/// Writes a fake `ssh`: it logs its arguments, skips the options up to `--` and the destination
/// and runs the remote command (`sesa` is the binary under test). Not `exec`: like a real ssh,
/// killing it closes the pipes and the remote end notices.
fn fake_ssh(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("ssh");
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\nwhile [ $# -gt 0 ] && [ \"$1\" != -- ]; do shift; done\nshift 2\n{body}\n",
        dir.join("ssh.log").display()
    );
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn run_sesa() -> String {
    format!("shift\n'{SESA}' \"$@\"")
}

async fn daemon(cfg: &str, ssh: Option<&Path>) -> H {
    let ssh = ssh.map(|p| p.as_os_str().to_owned());
    H::start_opts(cfg, MockFactory::new().unlocked(), None, |o| {
        o.hub.backoff_min = Duration::from_millis(50);
        o.hub.backoff_max = Duration::from_millis(300);
        if let Some(s) = ssh {
            o.hub.ssh_program = s;
        }
    })
    .await
}

fn stdio_config() -> String {
    format!("{BASE_CONFIG}\n[ssh_forward]\nlink = \"stdio\"\n")
}

async fn hub_target(c: &mut Client, name: &str) -> HubTargetInfo {
    let Response::HubTargets { targets, .. } = c.call(Request::HubTargets).await else {
        panic!("targets")
    };
    targets.into_iter().find(|t| t.name == name).unwrap()
}

async fn wait_hub(c: &mut Client, ok: impl Fn(&HubTargetInfo) -> bool) -> HubTargetInfo {
    for _ in 0..300 {
        let t = hub_target(c, "hub1").await;
        if ok(&t) {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("hub link: {:?}", hub_target(c, "hub1").await);
}

async fn attach(c: &mut Client, remote_socket: &Path) -> String {
    let r = c
        .call(Request::HubAttach {
            name: "hub1".into(),
            ssh: Some("admin@hubhost".into()),
            approver_name: Some("anna".into()),
            remote_socket: Some(remote_socket.display().to_string()),
        })
        .await;
    let Response::HubAttached { public_key, .. } = r else { panic!("{r:?}") };
    public_key
}

#[tokio::test]
async fn a_desktop_attaches_a_hub_and_decides_over_the_link() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh = fake_ssh(tmp.path(), &run_sesa());
    let hub_cfg = format!("{BASE_CONFIG}\n[hub]\n");
    let hub = daemon(&hub_cfg, None).await;
    let approver_sock = hub.dir.path().join("run/approver.sock");
    let desk = daemon(&stdio_config(), Some(&ssh)).await;
    let key = desk.daemon.approver_key(true).await.unwrap();
    let pubkey = public_line(&key, "test");
    std::fs::write(
        &hub.config_path,
        format!("{hub_cfg}[[hub.approver]]\nname = \"anna\"\npubkey = \"{pubkey}\"\n"),
    )
    .unwrap();
    hub.reload_accepting().await;

    let mut c = desk.approver().await;
    attach(&mut c, &approver_sock).await;
    let t = wait_hub(&mut c, |t| t.state == "attached").await;
    assert!(t.hub_id.is_some() && t.locked == Some(false), "{t:?}");

    // ssh got no forward, only the command
    let log = std::fs::read_to_string(tmp.path().join("ssh.log")).unwrap();
    assert!(
        log.contains("-- sesa-hub-hub1 sesa link-stdio --mode connect")
            && !log.contains("-L ")
            && !log.contains("-R "),
        "{log}"
    );

    // a pairing request on the hub is decided from the desktop
    let (mut p, _) = Client::connect(
        hub.daemon.socket_path(),
        ClientAuth::Pairing { display_name: "ci".into() },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "ci".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!("pair_start")
    };
    let r = c
        .call(Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::Decide {
                request_id,
                approve: true,
                duration: GrantDuration::Once,
                renew_secs: Some(3600),
                mapping: None,
                bindings: None,
                note: None,
                output_mode: None,
                command_pattern: None,
                extend_grant: None,
                item: None,
                groups: Vec::new(),
                scope: None,
                relay_trust: None,
                confirm_each_use: false,
                remote_trust: None,
            }),
        })
        .await;
    assert_eq!(r, Response::Ok, "{r:?}");
    assert!(matches!(p.call(Request::PairWait { request_id }).await, Response::Paired { .. }));

    // a wrong socket on the hub is explained
    attach(&mut c, &hub.dir.path().join("run/nothing.sock")).await;
    let t =
        wait_hub(&mut c, |t| t.last_error.as_deref().is_some_and(|e| e.contains("--socket-path")))
            .await;
    assert_eq!(t.state, "ssh_down");
}

#[tokio::test]
async fn a_hub_without_link_stdio_asks_for_an_update() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh =
        fake_ssh(tmp.path(), "echo \"error: unrecognized subcommand 'link-stdio'\" >&2; exit 2");
    let desk = daemon(&stdio_config(), Some(&ssh)).await;
    let mut c = desk.approver().await;
    attach(&mut c, Path::new("/run/sesa-approvers/approver.sock")).await;
    let t = wait_hub(&mut c, |t| t.last_error.is_some()).await;
    let e = t.last_error.unwrap();
    assert!(e.contains("update sesa on sesa-hub-hub1"), "{e}");
}

async fn links(c: &mut Client) -> Vec<RemoteLinkInfo> {
    let Response::RemoteLinks { links } = c.call(Request::RemoteLinks).await else {
        panic!("links")
    };
    links
}

async fn wait_link(c: &mut Client, state: &str) -> RemoteLinkInfo {
    for _ in 0..300 {
        if let Some(l) = links(c).await.into_iter().find(|l| l.state == state) {
            return l;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("remote link did not reach {state}: {:?}", links(c).await);
}

fn set_link(forward_dir: &Path) -> Request {
    Request::RemoteLinkSet {
        name: "build".into(),
        host: "buildhost".into(),
        ssh_config: None,
        bin_dir: "/home/u/.local/bin".into(),
        forward_dir: forward_dir.display().to_string(),
    }
}

#[tokio::test]
async fn a_remote_link_is_a_forwarding_ssh_to_the_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    // the remote `sesa` is named by its path
    let ssh = fake_ssh(tmp.path(), &run_sesa());
    let fwd = tmp.path().join("fwd");
    let desk = daemon(&stdio_config(), Some(&ssh)).await;
    let mut ap = desk.approver().await;
    let r = ap.call(set_link(&fwd)).await;
    assert!(matches!(r, Response::RemoteLinks { .. }), "{r:?}");
    let l = wait_link(&mut ap, "up").await;
    let socket = PathBuf::from(&l.socket);
    assert_eq!(socket.parent(), Some(fwd.as_path()));
    let meta = std::fs::symlink_metadata(&socket).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&fwd).unwrap().permissions().mode() & 0o777, 0o700);

    // Only a relay (or its pairing) gets through, as with a forwarding ssh.
    let (_, reply) =
        Client::connect(&socket, ClientAuth::Approver { secret: SecretValue::new(desk.secret()) })
            .await;
    assert!(
        matches!(&reply, HelloReply::Rejected { code: ErrorCode::Forbidden, message } if message.contains("relay")),
        "{reply:?}"
    );
    assert!(desk.daemon.audit_tail(100).iter().any(|e| e.kind == AuditKind::RelayBypassRejected));
    let (mut p, reply) =
        Client::connect(&socket, ClientAuth::Pairing { display_name: "relay:build".into() }).await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    assert!(matches!(p.call(Request::DesktopInfo).await, Response::Desktop { .. }));
    // an ordinary agent pairing is not a relay pairing
    assert!(matches!(
        p.call(Request::PairStart {
            display_name: "x".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await,
        Response::Error { code: ErrorCode::Forbidden, .. }
    ));

    assert_eq!(ap.call(Request::RemoteLinkRemove { name: "build".into() }).await, Response::Ok);
    assert_eq!(links(&mut ap).await, [] as [sesa_ipc::proto::RemoteLinkInfo; 0]);
    for _ in 0..100 {
        if !socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!socket.exists(), "link-stdio removes its socket");
}

/// `link-stdio --mode listen` started by hand, with the test as the daemon.
async fn listen(socket: &Path) -> (tokio::process::Child, Result<(), mux::MuxError>) {
    let mut child = tokio::process::Command::new(SESA)
        .args(["link-stdio", "--mode", "listen"])
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let r = mux::handshake(
        child.stdout.as_mut().unwrap(),
        child.stdin.as_mut().unwrap(),
        Role::Daemon,
        Role::Listen,
        Duration::from_secs(20),
    )
    .await;
    (child, r)
}

async fn stderr_of(mut child: tokio::process::Child) -> String {
    let mut s = String::new();
    child.stderr.take().unwrap().read_to_string(&mut s).await.unwrap();
    s
}

#[tokio::test]
async fn listen_handles_the_socket_like_a_remote_forward() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("fwd");
    let socket = dir.join("upstream-t.sock");

    // a stale socket is replaced
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let (mut first, r) = listen(&socket).await;
    r.unwrap();
    assert!(std::os::unix::net::UnixStream::connect(&socket).is_ok());

    // a live one is not
    let (second, r) = listen(&socket).await;
    assert!(r.is_err());
    assert!(stderr_of(second).await.contains("already listens"));

    // end of stdin ends the link and removes the socket
    drop(first.stdin.take());
    let status =
        tokio::time::timeout(Duration::from_secs(10), first.wait()).await.unwrap().unwrap();
    assert!(status.success(), "{status}");
    assert!(!socket.exists());

    // another program's file and an open directory are refused
    std::fs::write(&socket, "not a socket").unwrap();
    let (c, r) = listen(&socket).await;
    assert!(r.is_err() && stderr_of(c).await.contains("not a socket"));
    assert_eq!(std::fs::read_to_string(&socket).unwrap(), "not a socket");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (c, r) = listen(&dir.join("upstream-u.sock")).await;
    assert!(r.is_err() && stderr_of(c).await.contains("chmod 700"));
}

/// The whole flow on a desktop with `[ssh_forward] link = "stdio"`: `sesa remote add` pairs the
/// relay through the link the daemon holds (what a Windows desktop does), then remove ends it.
#[tokio::test(flavor = "multi_thread")]
async fn remote_add_pairs_through_the_daemons_link() {
    // macOS: `$TMPDIR` is too long for the forward sockets
    let tmp = if cfg!(target_os = "macos") {
        tempfile::tempdir_in("/private/tmp").unwrap()
    } else {
        tempfile::tempdir().unwrap()
    };
    let p = |s: &str| tmp.path().join(s);
    for d in ["remote/.local/bin", "home/config/sesa"] {
        std::fs::create_dir_all(p(d)).unwrap();
    }
    // the host has the real CLI; the relay daemon is not needed for the pairing
    std::os::unix::fs::symlink(SESA, p("remote/.local/bin/sesa")).unwrap();
    let sesad = p("remote/.local/bin/sesad");
    std::fs::write(&sesad, "#!/bin/sh\necho 'sesad 0.0.0'\n").unwrap();
    std::fs::set_permissions(&sesad, std::fs::Permissions::from_mode(0o755)).unwrap();
    // macOS runner: the "remote" is a Linux host, so `uname` answers like one
    let mut remote_path = "/usr/bin:/bin".to_owned();
    if cfg!(target_os = "macos") {
        std::fs::create_dir_all(p("stubs")).unwrap();
        let uname = p("stubs/uname");
        std::fs::write(
            &uname,
            "#!/bin/sh\n[ \"$1\" = -s ] && { echo Linux; exit 0; }\nexec /usr/bin/uname \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&uname, std::fs::Permissions::from_mode(0o755)).unwrap();
        remote_path = format!("{}:{remote_path}", p("stubs").display());
    }
    let ssh = p("ssh");
    std::fs::write(
        &ssh,
        format!(
            "#!/bin/bash\nwhile [ $# -gt 0 ]; do case \"$1\" in -F|-o) shift 2 ;; --) shift; break ;; *) shift ;; esac; done\nshift\nexec env -i HOME='{}' PATH='{remote_path}' bash -c \"$*\"\n",
            p("remote").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = stdio_config();
    std::fs::write(p("home/config/sesa/config.toml"), &config).unwrap();
    let desk = daemon(&config, Some(&ssh)).await;
    let mut ap = desk.approver().await;
    let cli = |args: &[&str]| {
        let mut c = tokio::process::Command::new(SESA);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", p("home"))
            .env("XDG_CONFIG_HOME", p("home/config"))
            .env("SESA_STATE_DIR", desk.daemon.state_dir())
            .env("SESA_SOCKET", desk.daemon.socket_path())
            .env("SESA_NO_AUTOSTART", "1")
            .env("SESA_REMOTE_SSH", &ssh)
            .arg("--json")
            .arg("remote")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        c
    };
    let fwd = p("fwd");
    let add =
        cli(&["add", "buildhost", "--no-install", "--yes", "--forward-dir", fwd.to_str().unwrap()])
            .spawn()
            .unwrap();
    let mut out = tokio::spawn(add.wait_with_output());
    let request = loop {
        let Response::Pending { requests } = ap.call(Request::ListPending).await else {
            panic!("pending")
        };
        if let Some(r) = requests.first() {
            break r.id;
        }
        if out.is_finished() {
            let o = (&mut out).await.unwrap().unwrap();
            panic!("add ended: {}", String::from_utf8_lossy(&o.stderr));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    ap.decide(request, true, GrantDuration::Once, Some(3600)).await;
    let o = tokio::time::timeout(Duration::from_secs(60), out).await.unwrap().unwrap().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["link"], "stdio");
    assert!(v["relay_id"].is_string(), "{v}");
    // no ssh configuration was written: the daemon holds the link
    assert!(!p("home/.ssh/config").exists() && !p("home/.ssh/config.d/sesa").exists());
    assert_eq!(wait_link(&mut ap, "up").await.host, "buildhost");

    let o = cli(&["list"]).output().await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["remotes"][0]["link_state"], "up", "{v}");
    let o = cli(&["status"]).output().await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["remotes"][0]["paired"], true, "{v}");
    assert_eq!(v["remotes"][0]["forward_live"], true, "{v}");
    // a signed relay handshake went through the link
    assert_eq!(v["remotes"][0]["trust"], "shared", "{v}");

    let o = cli(&["remove", "buildhost", "--yes"]).output().await.unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(links(&mut ap).await, [] as [sesa_ipc::proto::RemoteLinkInfo; 0]);
}

/// The CLI reads the links without a terminal (the GUI runs it): listing asks for no presence
/// session, everything else still does.
#[tokio::test]
async fn listing_links_needs_no_presence_session() {
    let cfg = BASE_CONFIG.replace("cli_presence = \"off\"", "cli_presence = \"required\"");
    let desk = daemon(&cfg, None).await;
    let mut ap = desk.approver().await;
    assert_eq!(links(&mut ap).await, [] as [sesa_ipc::proto::RemoteLinkInfo; 0]);
    assert!(matches!(
        ap.call(Request::ListPending).await,
        Response::Error { code: ErrorCode::PresenceRequired, .. }
    ));
}

/// The presence check of the CLI approver on: the test process has no terminal.
fn stdio_config_with_presence() -> String {
    stdio_config().replace("cli_presence = \"off\"", "cli_presence = \"required\"")
}

fn is_error(r: &Response, want: ErrorCode, text: &str) -> bool {
    matches!(r, Response::Error { code, message, .. } if *code == want && message.contains(text))
}

#[tokio::test]
async fn a_new_or_changed_link_needs_presence() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh = fake_ssh(tmp.path(), &run_sesa());
    let fwd = tmp.path().join("fwd");
    let desk = daemon(&stdio_config_with_presence(), Some(&ssh)).await;
    let mut ap = desk.approver().await;
    let r = ap.call(set_link(&fwd)).await;
    assert!(is_error(&r, ErrorCode::PresenceRequired, "sesa remote add"), "{r:?}");
    assert!(!desk.daemon.state_dir().join("remote-links.json").exists());
    assert!(!tmp.path().join("ssh.log").exists(), "nothing was run");
}

#[tokio::test]
async fn only_the_users_ssh_configuration_and_stdio_mode_are_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let ssh = fake_ssh(tmp.path(), &run_sesa());
    let fwd = tmp.path().join("fwd");
    let desk = daemon(&stdio_config(), Some(&ssh)).await;
    let mut ap = desk.approver().await;
    let mut req = set_link(&fwd);
    if let Request::RemoteLinkSet { ssh_config, .. } = &mut req {
        *ssh_config = Some(tmp.path().join("evil_config").display().to_string());
    }
    let r = ap.call(req).await;
    assert!(is_error(&r, ErrorCode::BadRequest, "--ssh-config"), "{r:?}");

    // with `RemoteForward` links (the Linux default) the daemon runs none
    let forward = daemon(BASE_CONFIG, Some(&ssh)).await;
    let mut ap = forward.approver().await;
    let r = ap.call(set_link(&fwd)).await;
    assert!(is_error(&r, ErrorCode::BadRequest, "stdio"), "{r:?}");
    assert!(!tmp.path().join("ssh.log").exists(), "nothing was run");
}

/// Answers every verification with the same result and keeps the messages.
struct Hello(bool, std::sync::Mutex<Vec<String>>);

/// Not set up on this machine (no sensor, nothing enrolled): every verification fails.
struct NoHello(std::sync::Mutex<usize>);

#[async_trait::async_trait]
impl sesad::consent::ConsentVerifier for NoHello {
    async fn verify(&self, _message: &str) -> sesad::consent::Consent {
        *self.0.lock().unwrap() += 1;
        sesad::consent::Consent::Unavailable("no sensor".into())
    }

    async fn availability(&self) -> sesad::consent::Availability {
        sesad::consent::Availability::Absent("no sensor".into())
    }
}

/// `hello_confirm = "auto"` goes on without a verification that is not set up: the presence
/// rules apply, as without a verifier. `true` still demands it, `false` never asks.
#[tokio::test]
async fn an_absent_verification_follows_hello_confirm() {
    for (setting, code, text, asked) in [
        ("\"auto\"", ErrorCode::PresenceRequired, "sesa remote add", 0),
        ("false", ErrorCode::PresenceRequired, "sesa remote add", 0),
        ("true", ErrorCode::Forbidden, "no sensor", 1),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let ssh = fake_ssh(tmp.path(), &run_sesa());
        let fwd = tmp.path().join("fwd");
        let hello = std::sync::Arc::new(NoHello(std::sync::Mutex::default()));
        let verifier = hello.clone();
        let program = ssh.as_os_str().to_owned();
        let config = stdio_config_with_presence()
            .replace("[approver]\n", &format!("[approver]\nhello_confirm = {setting}\n"));
        assert!(config.contains("hello_confirm"), "{config}");
        let desk = H::start_opts(&config, MockFactory::new().unlocked(), None, |o| {
            o.hub.ssh_program = program;
            o.consent = Some(verifier);
        })
        .await;
        let mut ap = desk.approver().await;
        let r = ap.call(set_link(&fwd)).await;
        assert!(is_error(&r, code, text), "{setting}: {r:?}");
        assert_eq!(*hello.0.lock().unwrap(), asked, "{setting}");
        assert_eq!(links(&mut ap).await, [] as [sesa_ipc::proto::RemoteLinkInfo; 0]);
    }
}

#[async_trait::async_trait]
impl sesad::consent::ConsentVerifier for Hello {
    async fn verify(&self, message: &str) -> sesad::consent::Consent {
        self.1.lock().unwrap().push(message.to_owned());
        if self.0 {
            sesad::consent::Consent::Verified
        } else {
            sesad::consent::Consent::Canceled("dismissed".into())
        }
    }
}

#[tokio::test]
async fn without_presence_the_users_verification_decides() {
    for verified in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let ssh = fake_ssh(tmp.path(), &run_sesa());
        let fwd = tmp.path().join("fwd");
        let hello = std::sync::Arc::new(Hello(verified, std::sync::Mutex::default()));
        let verifier = hello.clone();
        let program = ssh.as_os_str().to_owned();
        let desk = H::start_opts(
            &stdio_config_with_presence(),
            MockFactory::new().unlocked(),
            None,
            |o| {
                o.hub.ssh_program = program;
                o.consent = Some(verifier);
            },
        )
        .await;
        let mut ap = desk.approver().await;
        let r = ap.call(set_link(&fwd)).await;
        if !verified {
            assert!(is_error(&r, ErrorCode::Forbidden, "dismissed"), "{r:?}");
            assert_eq!(links(&mut ap).await, [] as [sesa_ipc::proto::RemoteLinkInfo; 0]);
            continue;
        }
        assert!(matches!(r, Response::RemoteLinks { .. }), "{r:?}");
        assert!(hello.1.lock().unwrap()[0].contains("buildhost"));
        // the identical record again (the upgrade restart) asks nothing
        let r = ap.call(set_link(&fwd)).await;
        assert!(matches!(r, Response::RemoteLinks { .. }), "{r:?}");
        assert_eq!(hello.1.lock().unwrap().len(), 1);
    }
}
