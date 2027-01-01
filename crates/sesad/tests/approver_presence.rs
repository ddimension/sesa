//! Approver classification and the presence gate (ADR 0023), raw protocol level.
//!
//! The test process is a same-uid client without a controlling terminal: exactly what an agent
//! talking to the socket directly looks like.

// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

mod common;

use common::*;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;

fn cfg(approver: &str) -> String {
    // the CLI approver is off by default on Windows
    let cli = if approver.contains("cli =") { "" } else { "cli = true\n" };
    format!("{BASE_CONFIG_NO_APPROVER}\n[approver]\n{cli}{approver}\n")
}

/// `BASE_CONFIG` without its test-mode `[approver]` section.
const BASE_CONFIG_NO_APPROVER: &str = r#"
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
default_renew_secs = 3600
approval_timeout_secs = 120
"#;

/// macOS trusts the GUI only with the sesa code signature (ADR 0048), which the test binary
/// lacks: the installed GUI is a CLI approver there.
const GUI_TRUSTED: bool = !cfg!(target_os = "macos");

async fn raw_approver(h: &H) -> Client {
    let (c, reply) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Approver { secret: SecretValue::new(h.secret()) },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    c
}

const fn code(r: &Response) -> Option<ErrorCode> {
    match r {
        Response::Error { code, .. } => Some(*code),
        _ => None,
    }
}

fn some_requests() -> Vec<Request> {
    vec![
        Request::Subscribe,
        Request::Status,
        Request::StatusReport { window: None },
        Request::ListPending,
        Request::ListAllGrants,
        Request::ListAgents,
        Request::ListItems { account: None, scope_of: None },
        Request::Lock { account: None },
        Request::AuditTail { n: 5 },
        Request::InboxList,
        Request::LoginStart { account: "alice".into() },
    ]
}

#[tokio::test]
async fn approver_requests_need_a_session_or_the_gui() {
    let h = H::start(&cfg(""), MockFactory::new().unlocked()).await;
    let mut ap = raw_approver(&h).await;
    for req in some_requests() {
        let name = req.type_name();
        let r = ap.call(req).await;
        assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{name}: {r:?}");
    }
    // the presence requests themselves are answered
    let Response::ApproverPresence { info } = ap.call(Request::ApproverPresence).await else {
        panic!("presence info")
    };
    assert_eq!(info.class, ApproverClassInfo::Cli);
    assert!(info.cli_enabled && !info.presence_off && info.session.is_none());
    // no terminal, no session
    let r = ap
        .call(Request::ApproverUnlock {
            method: sesa_core::config::PresenceMethod::Password,
            secret: Some(SecretValue::new("mock-master-password")),
            account: None,
        })
        .await;
    assert!(matches!(code(&r), Some(ErrorCode::PresenceRequired)), "{r:?}");
    let r = ap.call(Request::Status).await;
    assert_eq!(code(&r), Some(ErrorCode::PresenceRequired));
    let kinds: Vec<_> = h.daemon.audit_tail(100).into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::ApproverSessionDenied));
    assert!(!kinds.contains(&AuditKind::ApproverSessionOpened));
    assert!(!kinds.contains(&AuditKind::ApproverPresenceOff));
}

#[tokio::test]
async fn a_closed_gate_does_not_touch_agents_and_pairing() {
    let h = H::start(&cfg(""), MockFactory::new().unlocked()).await;
    // pairing is the unauthenticated role; it stays reachable (the request is then pending)
    let (mut p, reply) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing { display_name: "agent".into() },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)));
    let r = p
        .call(Request::PairStart {
            display_name: "agent".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await;
    assert!(matches!(r, Response::PairPending { .. }), "{r:?}");
}

#[tokio::test]
async fn cli_false_refuses_every_non_gui_approver() {
    let h = H::start(&cfg("cli = false"), MockFactory::new().unlocked()).await;
    let mut ap = raw_approver(&h).await;
    for req in some_requests() {
        let r = ap.call(req).await;
        let Response::Error { code, message } = &r else { panic!("{r:?}") };
        assert_eq!(*code, ErrorCode::Forbidden);
        assert!(message.contains("CLI approver is disabled"), "{message}");
    }
    let Response::ApproverPresence { info } = ap.call(Request::ApproverPresence).await else {
        panic!()
    };
    assert!(!info.cli_enabled);
    let r = ap
        .call(Request::ApproverUnlock {
            method: sesa_core::config::PresenceMethod::Pin,
            secret: Some(SecretValue::new("1234")),
            account: None,
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden));
}

#[tokio::test]
async fn presence_off_works_and_is_reported() {
    let h = H::start(&cfg("cli_presence = \"off\""), MockFactory::new().unlocked()).await;
    let mut ap = raw_approver(&h).await;
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    assert!(report.approver.presence_off);
    assert!(report.approver.cli_enabled);
    let kinds: Vec<_> = h.daemon.audit_tail(100).into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::ApproverPresenceOff));
    // a daemon with the default configuration does not report it
    let h2 = H::start(&cfg(""), MockFactory::new().unlocked()).await;
    let kinds: Vec<_> = h2.daemon.audit_tail(100).into_iter().map(|e| e.kind).collect();
    assert!(!kinds.contains(&AuditKind::ApproverPresenceOff));
}

/// Windows accepts the running test binary as the installed GUI only from a directory that
/// nobody else can write, which build directories of CI runners are not. There the test `name`
/// runs again from a private copy of the binary; returns true when that is done.
#[cfg_attr(
    unix,
    expect(
        clippy::missing_const_for_fn,
        reason = "not const on Windows: copies and runs the test binary"
    )
)]
fn ran_from_a_private_copy(name: &str) -> bool {
    #[cfg(windows)]
    {
        use sesa_platform::windows::check_not_writable_by_others;
        const MARK: &str = "SESA_TEST_PRIVATE_COPY";
        let me = std::env::current_exe().unwrap();
        let trusted = [Some(me.as_path()), me.parent()]
            .into_iter()
            .flatten()
            .all(|p| check_not_writable_by_others(p).is_ok());
        if trusted {
            return false;
        }
        assert!(std::env::var_os(MARK).is_none(), "the private copy is open");
        let t = tempfile::tempdir().unwrap();
        let dir = sesa_platform::fs::canonicalize(t.path()).unwrap().join("installed");
        sesa_platform::fs::create_private_dir_all(&dir).unwrap();
        let copy = dir.join(me.file_name().unwrap());
        std::fs::copy(&me, &copy).unwrap();
        let status = std::process::Command::new(&copy)
            .args(["--exact", name, "--nocapture"])
            .env(MARK, "1")
            .status()
            .unwrap();
        assert!(status.success(), "{name} from a private copy: {status}");
        true
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

#[tokio::test]
async fn gui_classification_by_executable() {
    if ran_from_a_private_copy("gui_classification_by_executable") {
        return;
    }
    let me = std::env::current_exe().unwrap();
    // The installed GUI is this test binary: trusted (unless the environment loads libraries,
    // which is exactly what the classification refuses).
    // Windows has no such check (and wine shows the Linux variables to the test).
    let ld_env = cfg!(unix)
        && ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"]
            .iter()
            .any(|v| std::env::var_os(v).is_some());
    let h =
        H::start(&cfg(&format!("gui_path = '{}'", me.display())), MockFactory::new().unlocked())
            .await;
    let mut ap = raw_approver(&h).await;
    let r = ap.call(Request::Status).await;
    if ld_env || !GUI_TRUSTED {
        assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
    } else {
        assert!(matches!(r, Response::Status { .. }), "{r:?}");
    }
    // ... and with the explicit opt-in always
    let h = H::start(
        &cfg(&format!("gui_path = '{}'\ngui_allow_ld_env = true", me.display())),
        MockFactory::new().unlocked(),
    )
    .await;
    let mut ap = raw_approver(&h).await;
    let r = ap.call(Request::Status).await;
    let Response::ApproverPresence { info } = ap.call(Request::ApproverPresence).await else {
        panic!()
    };
    if GUI_TRUSTED {
        assert!(matches!(r, Response::Status { .. }), "{r:?}");
        assert_eq!(info.class, ApproverClassInfo::Gui);
    } else {
        assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
        assert_eq!(info.class, ApproverClassInfo::Cli);
        let audit = h.daemon.audit_tail(100);
        assert!(
            audit.iter().any(|e| {
                e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("not trusted as GUI approver: SignatureInvalid("))
            }),
            "{audit:?}"
        );
    }

    // A copy of the binary is another file (inode): not the GUI.
    let copy = h.dir.path().join("sesa-gui");
    std::fs::copy(&me, &copy).unwrap();
    let h = H::start(
        &cfg(&format!("gui_path = '{}'\ngui_allow_ld_env = true", copy.display())),
        MockFactory::new().unlocked(),
    )
    .await;
    let mut ap = raw_approver(&h).await;
    let r = ap.call(Request::Status).await;
    assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
    // A missing GUI binary: nobody is the GUI.
    let h =
        H::start(&cfg("gui_path = \"/nonexistent/sesa-gui\""), MockFactory::new().unlocked()).await;
    let mut ap = raw_approver(&h).await;
    let r = ap.call(Request::Status).await;
    assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
}

/// With the CLI approver off (the default on Windows, ADR 0040) the GUI alone can confirm the
/// guarded change that switches it on.
#[tokio::test]
async fn the_gui_confirms_switching_the_cli_approver_on() {
    if ran_from_a_private_copy("the_gui_confirms_switching_the_cli_approver_on") {
        return;
    }
    let gui = format!(
        "gui_path = '{}'\ngui_allow_ld_env = true",
        std::env::current_exe().unwrap().display()
    );
    let h = H::start(&cfg(&format!("cli = false\n{gui}")), MockFactory::new().unlocked()).await;
    std::fs::write(&h.config_path, cfg(&format!("cli = true\n{gui}"))).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.held, ["approver.cli"]);
    assert!(!h.daemon.config().approver.cli);

    let mut ap = raw_approver(&h).await;
    if !GUI_TRUSTED {
        // a CLI approver, which is off: nothing confirms the change
        let r = ap.call(Request::ConfigPending).await;
        assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");
        assert!(!h.daemon.config().approver.cli);
        return;
    }
    let Response::ConfigPending { pending } = ap.call(Request::ConfigPending).await else {
        panic!("config_pending")
    };
    let r =
        ap.call(Request::ConfigDecide { hash: pending.expect("pending").hash, accept: true }).await;
    assert_eq!(r, Response::ConfigPending { pending: None });
    assert!(h.daemon.config().approver.cli);
}

#[tokio::test]
async fn invalid_approver_config_is_rejected() {
    for bad in [
        "cli_session = \"30s\"",
        "cli_session = \"9h\"",
        "cli_session = \"soon\"",
        "cli_session_idle = \"5s\"",
        "methods = []",
        "methods = [\"pin\", \"pin\"]",
        "methods = [\"magic\"]",
        "cli_presence = \"maybe\"",
        "other = 1",
    ] {
        assert!(sesa_core::config::Config::from_toml_str(&cfg(bad)).is_err(), "{bad}");
    }
    for good in [
        "cli_session = \"1m\"",
        "cli_session = \"8h\"\ncli_session_idle = \"30s\"",
        "methods = [\"password\", \"polkit\"]",
    ] {
        sesa_core::config::Config::from_toml_str(&cfg(good)).unwrap();
    }
}

/// The GUI approver may set up a stdio link without a presence session (`sesa remote add` from
/// the GUI, ADR 0040 point 9); a CLI approver without a session may not.
#[cfg(unix)]
#[tokio::test]
async fn a_remote_link_needs_the_gui_or_a_session() {
    let me = std::env::current_exe().unwrap();
    let set = || Request::RemoteLinkSet {
        name: "build".into(),
        host: "build".into(),
        ssh_config: None,
        bin_dir: "/home/u/.local/bin".into(),
        forward_dir: "/tmp/sesa-u".into(),
    };
    for (gui, ok) in [(me.display().to_string(), GUI_TRUSTED), ("/nonexistent".into(), false)] {
        let config = format!(
            "{}\n[ssh_forward]\nlink = \"stdio\"\n",
            cfg(&format!("gui_path = '{gui}'\ngui_allow_ld_env = true"))
        );
        let h = H::start_opts(&config, MockFactory::new().unlocked(), None, |o| {
            o.hub.ssh_program = "/bin/false".into();
        })
        .await;
        let mut ap = raw_approver(&h).await;
        let r = ap.call(set()).await;
        if ok {
            assert!(matches!(r, Response::RemoteLinks { .. }), "{r:?}");
            // the same link again, as `sesa remote add` asks for it afterwards
            let r = ap.call(set()).await;
            assert!(matches!(r, Response::RemoteLinks { .. }), "{r:?}");
        } else {
            assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
        }
    }
}
