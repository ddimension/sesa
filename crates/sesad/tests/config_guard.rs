//! Guarded configuration changes (ADR 0024): weakening changes of `config.toml` are held until
//! an approver confirms them.
// Some tests are Unix only (relay side, shell scripts, file modes).
#![cfg_attr(windows, allow(unused_imports, unused_variables, dead_code))]

mod common;

use std::sync::Arc;

use chrono::Utc;
use common::*;
use sesa_core::config::Config;
use sesa_core::model::{AccessMode, AuditKind};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::{Daemon, DaemonOptions, TestClock};

const ITEM: &str = "vw://home/alice/personal/demo-login";

/// The base configuration with the given extra `[policy]` keys (BASE_CONFIG has its own
/// `[policy]` section, so the keys are appended to it).
fn cfg_with(policy_extra: &str) -> String {
    BASE_CONFIG.replace(
        "approval_timeout_secs = 120\n",
        &format!("approval_timeout_secs = 120\n{policy_extra}\n"),
    )
}

fn snapshot(h: &H) -> String {
    std::fs::read_to_string(h.daemon.state_dir().join("config-accepted.toml")).unwrap()
}

fn kinds(h: &H) -> Vec<AuditKind> {
    h.daemon.audit_tail(200).iter().map(|e| e.kind).collect()
}

fn code(r: &Response) -> Option<ErrorCode> {
    match r {
        Response::Error { code, .. } => Some(*code),
        _ => None,
    }
}

async fn reveal(agent: &mut Client) -> Response {
    agent
        .call(Request::Access {
            item: Some(ITEM.into()),
            mapping: "P=password".into(),
            reason: "integration test".into(),
            mode: AccessMode::Reveal,
            wait: false,
            command: None,
            dry_run: false,
            grant: None,
            hint: None,
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
}

fn reveal_disabled(r: &Response) -> bool {
    matches!(r, Response::AccessDenied { reason } if reason.contains("reveal mode is disabled"))
}

#[tokio::test]
async fn first_start_is_accepted_and_snapshotted() {
    let h = H::unlocked().await;
    assert!(h.daemon.config_pending().is_none());
    let snap = h.daemon.state_dir().join("config-accepted.toml");
    // Unix only: file modes and socket files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&snap).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let text = snapshot(&h);
    assert!(text.contains("version = 1"), "{text}");
    let ev = h
        .daemon
        .audit_tail(50)
        .into_iter()
        .find(|e| e.kind == AuditKind::ConfigAccepted)
        .expect("config_accepted");
    assert_eq!(ev.detail.as_deref(), Some("reason=bootstrap"));
}

#[tokio::test]
async fn stricter_applies_and_weaker_is_held_then_accepted() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;

    // stricter: applies at once
    std::fs::write(&h.config_path, cfg_with("max_grant_secs = 600")).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert!(rep.held.is_empty());
    assert_eq!(h.daemon.config().policy.max_grant_secs, Some(600));
    assert!(snapshot(&h).contains("max_grant_secs = 600"));

    // weaker (reveal allowed, longer grants): held, previous values stay
    let weak = cfg_with("max_grant_secs = 7200\nallow_reveal = true");
    std::fs::write(&h.config_path, &weak).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.held, vec!["policy.max_grant", "policy.allow_reveal"]);
    assert_eq!(h.daemon.config().policy.max_grant_secs, Some(600));
    assert!(!h.daemon.config().policy.allow_reveal);
    assert!(reveal_disabled(&reveal(&mut agent).await));
    assert!(!snapshot(&h).contains("allow_reveal = true"));
    assert!(kinds(&h).contains(&AuditKind::ConfigChangeHeld));

    // the approver sees it (request, status report, event)
    let Response::ConfigPending { pending } = ap.call(Request::ConfigPending).await else {
        panic!("config_pending")
    };
    let p = pending.expect("pending");
    assert_eq!(
        p.weakenings
            .iter()
            .map(|w| w.key.as_str())
            .collect::<Vec<_>>(),
        ["policy.max_grant", "policy.allow_reveal"]
    );
    assert_eq!(p.weakenings[1].accepted, "false");
    assert_eq!(p.weakenings[1].requested, "true");
    // the hash is the SHA-256 of the file: clients that wrote the file can compute it
    assert_eq!(p.hash, sesa_core::config_guard::hash_bytes(weak.as_bytes()));
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!("status")
    };
    assert_eq!(report.config.pending, 2);
    assert!(!report.config.accept_flag);
    assert_eq!(report.config.pending_keys.len(), 2);

    // wrong hash: conflict, nothing changes
    let r = ap
        .call(Request::ConfigDecide {
            hash: "00".into(),
            accept: true,
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Conflict), "{r:?}");
    assert!(reveal_disabled(&reveal(&mut agent).await));

    // the file changed after it was recorded (no reload yet): conflict
    std::fs::write(&h.config_path, format!("{weak}\n# edited\n")).unwrap();
    let r = ap
        .call(Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: true,
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Conflict), "{r:?}");
    std::fs::write(&h.config_path, &weak).unwrap();

    // right hash: accepted, applied, snapshot updated, event pushed
    let r = ap
        .call(Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: true,
        })
        .await;
    assert_eq!(r, Response::ConfigPending { pending: None });
    assert!(h.daemon.config().policy.allow_reveal);
    assert_eq!(h.daemon.config().policy.max_grant_secs, Some(7200));
    assert!(!reveal_disabled(&reveal(&mut agent).await));
    assert!(snapshot(&h).contains("allow_reveal = true"));
    assert!(kinds(&h).contains(&AuditKind::ConfigChangeAccepted));
    let ev = ap
        .event_where(|e| matches!(e, Event::ConfigPendingChanged { pending: None }))
        .await;
    assert!(matches!(ev, Event::ConfigPendingChanged { .. }));
    // deciding twice: conflict
    let r = ap
        .call(Request::ConfigDecide {
            hash: p.hash,
            accept: true,
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Conflict));
}

#[tokio::test]
async fn reject_keeps_the_strict_values_until_the_file_changes() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let weak = cfg_with("allow_reveal = true");
    std::fs::write(&h.config_path, &weak).unwrap();
    h.daemon.reload_config().await.unwrap();
    let p = h.daemon.config_pending().unwrap();
    let r = ap
        .call(Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: false,
        })
        .await;
    assert_eq!(r, Response::ConfigPending { pending: None });
    assert!(!h.daemon.config().policy.allow_reveal);
    assert!(kinds(&h).contains(&AuditKind::ConfigChangeRejected));
    // a reload of the same file does not announce it again
    let held = kinds(&h)
        .iter()
        .filter(|k| **k == AuditKind::ConfigChangeHeld)
        .count();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.held, vec!["policy.allow_reveal"]);
    assert!(h.daemon.config_pending().is_none());
    assert_eq!(
        kinds(&h)
            .iter()
            .filter(|k| **k == AuditKind::ConfigChangeHeld)
            .count(),
        held
    );
    assert!(!h.daemon.config().policy.allow_reveal);
    // another edit asks again
    std::fs::write(&h.config_path, format!("{weak}\n# again\n")).unwrap();
    h.daemon.reload_config().await.unwrap();
    assert!(h.daemon.config_pending().is_some());
    // and going back to the strict file clears it
    std::fs::write(&h.config_path, BASE_CONFIG).unwrap();
    h.daemon.reload_config().await.unwrap();
    assert!(h.daemon.config_pending().is_none());
}

#[tokio::test]
async fn a_second_change_replaces_the_pending_one() {
    let h = H::unlocked().await;
    std::fs::write(&h.config_path, cfg_with("allow_reveal = true")).unwrap();
    h.daemon.reload_config().await.unwrap();
    let first = h.daemon.config_pending().unwrap();
    std::fs::write(
        &h.config_path,
        cfg_with("allow_reveal = true\nverify_max_per_hour = 50"),
    )
    .unwrap();
    h.daemon.reload_config().await.unwrap();
    let second = h.daemon.config_pending().unwrap();
    assert_ne!(first.hash, second.hash);
    assert_eq!(second.weakenings.len(), 2);
    assert!(h.daemon.config_decide(&first.hash, true).await.is_err());
    h.daemon.config_decide(&second.hash, true).await.unwrap();
    assert_eq!(h.daemon.config().policy.verify_max_per_hour, 50);
}

#[tokio::test]
async fn cli_approver_needs_a_session_to_decide() {
    // presence required: the test process (no terminal) cannot decide
    let toml = BASE_CONFIG.replace("cli_presence = \"off\"", "cli_presence = \"required\"");
    let h = H::start(&toml, MockFactory::new().unlocked()).await;
    std::fs::write(&h.config_path, format!("{toml}\n[send]\nallowed = true\n")).unwrap();
    h.daemon.reload_config().await.unwrap();
    let p = h.daemon.config_pending().unwrap();
    assert_eq!(p.weakenings[0].key, "send.allowed");
    let (mut ap, reply) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Approver {
            secret: SecretValue::new(h.secret()),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)));
    for req in [
        Request::ConfigPending,
        Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: true,
        },
        Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: false,
        },
    ] {
        let r = ap.call(req).await;
        assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
    }
    assert!(h.daemon.config_pending().is_some());
    assert!(!h.daemon.config().send.allowed);
}

#[tokio::test]
async fn agents_cannot_see_or_decide() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    std::fs::write(&h.config_path, cfg_with("allow_reveal = true")).unwrap();
    h.daemon.reload_config().await.unwrap();
    let p = h.daemon.config_pending().unwrap();
    assert_eq!(
        code(&agent.call(Request::ConfigPending).await),
        Some(ErrorCode::Forbidden)
    );
    let r = agent
        .call(Request::ConfigDecide {
            hash: p.hash,
            accept: true,
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden));
    assert!(h.daemon.config_pending().is_some());
}

#[tokio::test]
async fn instance_url_change_is_held() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let n = h.factory.created_count();
    std::fs::write(
        &h.config_path,
        BASE_CONFIG.replace("vault.home.example", "evil.example"),
    )
    .unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.held, vec!["instance.home.url"]);
    assert_eq!(h.factory.created_count(), n);
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    assert_eq!(
        report.accounts[0].instance_url,
        "https://vault.home.example"
    );
    // adding a new instance and account is not a weakening
    let more = format!(
        "{BASE_CONFIG}\n[[instance]]\nid = \"other\"\nurl = \"https://o.example\"\n[[account]]\nid = \"bob\"\ninstance = \"other\"\nemail = \"b@x\"\n"
    );
    std::fs::write(&h.config_path, &more).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert!(rep.held.is_empty());
    assert_eq!(rep.added, vec!["bob"]);
    assert!(h.daemon.config_pending().is_none());
}

/// Starts a daemon on an existing state directory.
async fn start_on(
    state: &std::path::Path,
    sock: &std::path::Path,
    config_path: &std::path::Path,
    accept: bool,
) -> Daemon {
    let text = std::fs::read_to_string(config_path).unwrap();
    let mut opts = DaemonOptions::new(
        Config::from_toml_str(&text).unwrap(),
        state.to_owned(),
        sock.to_owned(),
        Arc::new(MockFactory::new().unlocked()),
    );
    opts.clock = Arc::new(TestClock::new(Utc::now()));
    opts.config_path = Some(config_path.to_owned());
    opts.session_source = None;
    opts.quick_kdf = sesad::quick::KdfParams::light();
    opts.accept_config = accept;
    Daemon::start(opts).await.unwrap()
}

#[tokio::test]
async fn restart_guards_against_the_snapshot_and_the_start_flag_accepts() {
    let h = H::unlocked().await;
    let state = h.daemon.state_dir().to_owned();
    let sock = h.daemon.socket_path().to_owned();
    h.daemon.shutdown().await;

    // the file was weakened while the daemon was down: held at start
    std::fs::write(&h.config_path, cfg_with("allow_reveal = true")).unwrap();
    let d = start_on(&state, &sock, &h.config_path, false).await;
    assert!(!d.config().policy.allow_reveal);
    let p = d.config_pending().expect("held at start");
    assert_eq!(p.weakenings[0].key, "policy.allow_reveal");
    d.shutdown().await;

    // --accept-config accepts it, loudly
    let d = start_on(&state, &sock, &h.config_path, true).await;
    assert!(d.config().policy.allow_reveal);
    assert!(d.config_pending().is_none());
    let ev = d
        .audit_tail(100)
        .into_iter()
        .rfind(|e| e.kind == AuditKind::ConfigAccepted)
        .unwrap();
    assert_eq!(ev.detail.as_deref(), Some("reason=start_flag"));
    let secret = sesad::approver::read(&state).unwrap();
    let (mut ap, _) = Client::connect(
        &sock,
        ClientAuth::Approver {
            secret: SecretValue::new(secret),
        },
    )
    .await;
    // (the default presence setting of BASE_CONFIG is off)
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    assert!(report.config.accept_flag);
    d.shutdown().await;

    // the snapshot now holds the accepted value: a normal start keeps it
    let d = start_on(&state, &sock, &h.config_path, false).await;
    assert!(d.config().policy.allow_reveal && d.config_pending().is_none());
    d.shutdown().await;
}

#[tokio::test]
async fn missing_or_corrupt_snapshot_falls_back_to_the_defaults() {
    let h = H::unlocked().await;
    let state = h.daemon.state_dir().to_owned();
    let sock = h.daemon.socket_path().to_owned();
    h.daemon.shutdown().await;
    let snap = state.join("config-accepted.toml");

    // missing on a non-first start: values weaker than the defaults are held
    std::fs::remove_file(&snap).unwrap();
    std::fs::write(&h.config_path, cfg_with("allow_reveal = true")).unwrap();
    let d = start_on(&state, &sock, &h.config_path, false).await;
    assert!(!d.config().policy.allow_reveal);
    // the BASE_CONFIG presence switch is weaker than the default (required) as well
    let keys: Vec<_> = d
        .config_pending()
        .unwrap()
        .weakenings
        .into_iter()
        .map(|w| w.key)
        .collect();
    assert!(keys.contains(&"policy.allow_reveal".to_owned()), "{keys:?}");
    assert!(
        keys.contains(&"approver.cli_presence".to_owned()),
        "{keys:?}"
    );
    d.shutdown().await;

    // corrupt: same
    std::fs::write(&snap, "this is [not toml").unwrap();
    let d = start_on(&state, &sock, &h.config_path, false).await;
    assert!(!d.config().policy.allow_reveal);
    assert!(d.config_pending().is_some());
    d.shutdown().await;
}

/// The MCP exec timeouts reach MCP clients (only) with the hello; raising the maximum is held.
#[tokio::test]
async fn mcp_exec_limits_come_with_the_hello_and_follow_the_guard() {
    let base = |mcp: &str| format!("{BASE_CONFIG}\n{mcp}");
    let h = H::start(
        &base("[mcp]\nmax_exec_timeout = \"1h\"\ndefault_exec_timeout = \"5m\"\n"),
        MockFactory::new().unlocked(),
    )
    .await;
    let mut ap = h.approver().await;
    let (_, token) = h.pair(&mut ap, "Claude").await;
    let hello = |kind: ClientKind| {
        let sock = h.daemon.socket_path().to_path_buf();
        let token = token.clone();
        async move {
            let (_, reply) = Client::connect_kind(
                &sock,
                kind,
                ClientAuth::AgentToken {
                    token: SecretValue::new(token),
                },
            )
            .await;
            let HelloReply::Accepted(h) = reply else {
                panic!("{reply:?}")
            };
            h.mcp_exec
        }
    };
    assert_eq!(
        hello(ClientKind::Mcp).await,
        Some(McpExecLimits {
            default_secs: 300,
            max_secs: 3600
        })
    );
    assert_eq!(hello(ClientKind::Cli).await, None);

    // lowering applies at once
    std::fs::write(
        &h.config_path,
        base("[mcp]\nmax_exec_timeout = \"10m\"\ndefault_exec_timeout = \"1m\"\n"),
    )
    .unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert!(rep.held.is_empty(), "{:?}", rep.held);
    assert_eq!(
        hello(ClientKind::Mcp).await,
        Some(McpExecLimits {
            default_secs: 60,
            max_secs: 600
        })
    );

    // raising is held: the accepted maximum stays, the default is capped by it
    std::fs::write(
        &h.config_path,
        base("[mcp]\nmax_exec_timeout = \"6h\"\ndefault_exec_timeout = \"30m\"\n"),
    )
    .unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.held, vec!["mcp.max_exec_timeout"]);
    assert_eq!(
        hello(ClientKind::Mcp).await,
        Some(McpExecLimits {
            default_secs: 600,
            max_secs: 600
        })
    );
}

/// The accepted `[exec] shell` reaches CLI and MCP clients with the hello and by request (the
/// client uses nothing else, ADR 0040); a new path is not delivered while it is held.
#[tokio::test]
async fn exec_shell_comes_from_the_daemon_and_follows_the_guard() {
    let base = |shell: &str| format!("{BASE_CONFIG}\n[exec]\nshell = '{shell}'\n");
    let h = H::start(&base("auto"), MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, token) = h.pair(&mut ap, "Claude").await;
    let hello = |kind: ClientKind| {
        let sock = h.daemon.socket_path().to_path_buf();
        let token = token.clone();
        async move {
            let auth = ClientAuth::AgentToken {
                token: SecretValue::new(token),
            };
            let (_, reply) = Client::connect_kind(&sock, kind, auth).await;
            let HelloReply::Accepted(h) = reply else {
                panic!("{reply:?}")
            };
            h.exec_shell
        }
    };
    assert_eq!(hello(ClientKind::Mcp).await.as_deref(), Some("auto"));
    assert_eq!(hello(ClientKind::Cli).await.as_deref(), Some("auto"));
    assert_eq!(hello(ClientKind::Gui).await, None);

    let custom = if cfg!(windows) {
        r"C:\tools\bash.exe"
    } else {
        "/opt/tools/bash"
    };
    std::fs::write(&h.config_path, base(custom)).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.held, vec!["exec.shell"]);
    assert_eq!(hello(ClientKind::Mcp).await.as_deref(), Some("auto"));
    assert_eq!(
        agent.call(Request::ExecShell).await,
        Response::ExecShell {
            shell: "auto".into()
        }
    );

    // confirmed: a connection made before sees it by request
    h.reload_accepting().await;
    assert_eq!(hello(ClientKind::Cli).await.as_deref(), Some(custom));
    assert_eq!(
        agent.call(Request::ExecShell).await,
        Response::ExecShell {
            shell: custom.into()
        }
    );
}
