//! Remote approvers on a hub (ADR 0028): a hub and desktop daemons in one process. The
//! `ssh -L` of the real setup is a symlink from the desktop's local forward socket to the hub's
//! approver socket (a connect follows it exactly like a forwarded socket).
// Unix only: the hub side runs on Linux; desktop links come with `sesa link-stdio`.
#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{BASE_CONFIG, Client, H};
use ed25519_dalek::{Signer, SigningKey};
use sesa_core::duration::GrantDuration;
use sesa_core::hub::ed25519_line;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::{MockFactory, secrets};
use sesad::hublink::public_line;
use tokio::net::UnixStream;

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";

fn code(r: &Response) -> Option<ErrorCode> {
    match r {
        Response::Error { code, .. } => Some(*code),
        _ => None,
    }
}

/// Config of a hub (`[hub]`) with the given extra TOML.
fn hub_cfg(extra: &str) -> String {
    format!("{BASE_CONFIG}\n[hub]\n{extra}\n")
}

fn tunables(t: &mut sesad::DaemonOptions) {
    t.hub.backoff_min = Duration::from_millis(50);
    t.hub.backoff_max = Duration::from_millis(200);
    t.hub.enrollment_check = Duration::from_millis(100);
    t.hub.notify_window = Duration::from_millis(300);
    t.hub.notify_min_interval = Duration::from_millis(900);
}

async fn start_hub(extra: &str, factory: MockFactory) -> H {
    H::start_opts(&hub_cfg(extra), factory, None, tunables).await
}

fn approver_sock(hub: &H) -> PathBuf {
    hub.dir.path().join("run/approver.sock")
}

/// A desktop daemon with its own approver key.
struct Desk {
    h: H,
    key: SigningKey,
}

impl Desk {
    async fn new(cfg: &str) -> Self {
        let h = H::start_opts(cfg, MockFactory::new().unlocked(), None, tunables).await;
        let key = h.daemon.approver_key(true).await.unwrap();
        Self { h, key }
    }

    fn pubkey(&self) -> String {
        public_line(&self.key, "test")
    }

    fn forward(&self, hub_name: &str) -> PathBuf {
        self.h.dir.path().join(format!("run/hubs/{hub_name}.sock"))
    }

    /// Attaches the hub: the record, then the "ssh -L" (a symlink to the approver socket).
    async fn attach(&self, hub: &H, hub_name: &str, as_name: &str) -> Client {
        let mut c = self.h.approver().await;
        let r = c
            .call(Request::HubAttach {
                name: hub_name.into(),
                ssh: None,
                approver_name: Some(as_name.into()),
                remote_socket: None,
            })
            .await;
        let Response::HubAttached { public_key, .. } = r else {
            panic!("{r:?}")
        };
        assert_eq!(
            public_key.split_whitespace().nth(1),
            self.pubkey().split_whitespace().nth(1)
        );
        let fwd = self.forward(hub_name);
        std::fs::create_dir_all(fwd.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&fwd);
        std::os::unix::fs::symlink(approver_sock(hub), &fwd).unwrap();
        c
    }

    async fn target(&self, c: &mut Client, name: &str) -> HubTargetInfo {
        let Response::HubTargets { targets, .. } = c.call(Request::HubTargets).await else {
            panic!("targets")
        };
        targets.into_iter().find(|t| t.name == name).unwrap()
    }

    async fn wait_state(&self, c: &mut Client, name: &str, state: &str) -> HubTargetInfo {
        for _ in 0..200 {
            let t = self.target(c, name).await;
            if t.state == state {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "hub link did not reach `{state}`: {:?}",
            self.target(c, name).await
        );
    }
}

/// Adds approvers to the hub's configuration and confirms the held change (what the hub's own
/// terminal does with `sesa config accept`).
async fn enroll(hub: &H, extra: &str, entries: &[(&str, &Desk, bool)]) {
    let mut toml = hub_cfg(extra);
    for (name, d, unlock) in entries {
        toml.push_str(&format!(
            "[[hub.approver]]\nname = \"{name}\"\npubkey = \"{}\"\ncan_unlock = {unlock}\n",
            d.pubkey()
        ));
    }
    std::fs::write(&hub.config_path, toml).unwrap();
    hub.reload_accepting().await;
}

fn hub_audit(hub: &H) -> Vec<sesa_core::model::AuditEvent> {
    hub.daemon.audit_tail(2000)
}

fn is_hub_event(e: &Event, f: impl Fn(&Event) -> bool) -> bool {
    matches!(e, Event::Hub { event, .. } if f(event))
}

#[tokio::test]
async fn enrolled_desktop_attaches_and_refused_ones_are_audited() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    let ben = Desk::new(BASE_CONFIG).await;
    // the approver socket exists, private to the service user (no group configured)
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(approver_sock(&hub))
            .unwrap()
            .permissions(),
    ) & 0o777;
    assert_eq!(mode, 0o600);
    enroll(&hub, "", &[("anna", &anna, true)]).await;

    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    let t = anna.wait_state(&mut ca, "hub1", "attached").await;
    assert!(
        t.hub_id.is_some() && t.can_unlock && t.locked == Some(false),
        "{t:?}"
    );

    // a desktop whose key is not enrolled is not attached and the hub audits the refusal
    let mut cb = ben.attach(&hub, "hub1", "ben").await;
    let t = ben.wait_state(&mut cb, "hub1", "not_enrolled").await;
    assert!(
        t.last_error.unwrap().contains("enroll it"),
        "hint to enroll"
    );
    // the claimed name of an enrolled approver with another key is refused as well
    let mut cb2 = ben.attach(&hub, "hub2", "anna").await;
    ben.wait_state(&mut cb2, "hub2", "not_enrolled").await;
    let audit = hub_audit(&hub);
    assert!(
        audit
            .iter()
            .any(|e| e.kind == AuditKind::RemoteApproverRefused
                && e.detail.as_deref().unwrap_or("").contains("name=ben"))
    );
    assert!(
        audit
            .iter()
            .any(|e| e.kind == AuditKind::RemoteApproverRefused
                && e.detail.as_deref().unwrap_or("").contains("bad signature"))
    );
    assert!(
        audit
            .iter()
            .any(|e| e.kind == AuditKind::RemoteApproverConnected
                && e.approver.as_deref() == Some("anna"))
    );
    // the hub's status lists the approver as connected
    let mut hub_ap = hub.approver().await;
    let Response::StatusReport { report } =
        hub_ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    let h = report.hub.unwrap();
    assert!(h.approver_socket.is_some());
    let a = h.approvers.iter().find(|a| a.name == "anna").unwrap();
    assert!(a.connections >= 1 && a.can_unlock && a.fingerprint.starts_with("SHA256:"));
}

async fn raw_hello(
    sock: &std::path::Path,
    auth: ClientAuth,
) -> (
    HelloReply,
    Option<(
        tokio::net::unix::OwnedReadHalf,
        tokio::net::unix::OwnedWriteHalf,
    )>,
) {
    let s = UnixStream::connect(sock).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    write_frame(
        &mut wr,
        &ClientHello {
            features: Vec::new(),
            version: PROTOCOL_VERSION,
            client: ClientKind::Cli,
            auth,
            hints: None,
        },
    )
    .await
    .unwrap();
    let r: HelloReply = read_frame(&mut rd).await.unwrap();
    (r, Some((rd, wr)))
}

#[tokio::test]
async fn the_approver_socket_accepts_remote_approvers_only() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, false)]).await;
    let sock = approver_sock(&hub);
    // agent, approver and pairing roles are refused on it
    let secret = hub.secret();
    for auth in [
        ClientAuth::Approver {
            secret: SecretValue::new(secret),
        },
        ClientAuth::AgentToken {
            token: SecretValue::new("sesa_whatever"),
        },
        ClientAuth::Pairing {
            display_name: "x".into(),
        },
    ] {
        let (r, _) = raw_hello(&sock, auth).await;
        assert!(
            matches!(
                r,
                HelloReply::Rejected {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "{r:?}"
        );
    }
    // a remote approver hello is refused on the daemon socket
    let (r, _) = raw_hello(
        hub.daemon.socket_path(),
        ClientAuth::RemoteApprover {
            name: "anna".into(),
            desktop_id: "d".into(),
        },
    )
    .await;
    assert!(
        matches!(
            r,
            HelloReply::Rejected {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "{r:?}"
    );
    assert!(
        hub_audit(&hub)
            .iter()
            .filter(|e| e.kind == AuditKind::RemoteApproverRefused)
            .count()
            >= 3
    );
}

/// Signs the challenge of the approver handshake for `hub_id` / `desktop` / `name`.
async fn handshake_as(
    sock: &std::path::Path,
    key: &SigningKey,
    name: &str,
    desktop: &str,
    hub_override: Option<&str>,
) -> HelloReply {
    let (r, io) = raw_hello(
        sock,
        ClientAuth::RemoteApprover {
            name: name.into(),
            desktop_id: desktop.into(),
        },
    )
    .await;
    let (mut rd, mut wr) = io.unwrap();
    let HelloReply::Challenge { challenge, hub_id } = r else {
        return r;
    };
    let hub_id = hub_override.map(str::to_owned).or(hub_id).unwrap();
    let raw = B64.decode(challenge).unwrap();
    let sig = key.sign(&approver_message(&raw, &hub_id, desktop, name));
    write_frame(
        &mut wr,
        &ClientProof {
            signature: B64.encode(sig.to_bytes()),
        },
    )
    .await
    .unwrap();
    read_frame(&mut rd).await.unwrap()
}

#[tokio::test]
async fn the_proof_is_bound_to_hub_desktop_name_and_connection() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, false)]).await;
    let sock = approver_sock(&hub);
    let ok = handshake_as(&sock, &anna.key, "anna", "desk-1", None).await;
    assert!(
        matches!(
            ok,
            HelloReply::Accepted(ServerHello {
                role: Role::Approver,
                ..
            })
        ),
        "{ok:?}"
    );
    // a signature for another hub id (a relayed challenge) fails
    let bad = handshake_as(&sock, &anna.key, "anna", "desk-1", Some("another-hub")).await;
    assert!(
        matches!(
            bad,
            HelloReply::Rejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ),
        "{bad:?}"
    );
    // another key under the enrolled name fails, a free-form name is malformed
    let other = SigningKey::from_bytes(&[9u8; 32]);
    let bad = handshake_as(&sock, &other, "anna", "desk-1", None).await;
    assert!(matches!(
        bad,
        HelloReply::Rejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    let bad = handshake_as(&sock, &anna.key, "anna; rm", "desk-1", None).await;
    assert!(
        matches!(
            bad,
            HelloReply::Rejected {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{bad:?}"
    );
    // the proof of one connection does not work on the next one (fresh challenge)
    let (r, io) = raw_hello(
        &sock,
        ClientAuth::RemoteApprover {
            name: "anna".into(),
            desktop_id: "desk-1".into(),
        },
    )
    .await;
    let HelloReply::Challenge {
        challenge: c1,
        hub_id,
    } = r
    else {
        panic!()
    };
    let hub_id = hub_id.unwrap();
    let sig = anna.key.sign(&approver_message(
        &B64.decode(&c1).unwrap(),
        &hub_id,
        "desk-1",
        "anna",
    ));
    drop(io);
    let (_r2, io2) = raw_hello(
        &sock,
        ClientAuth::RemoteApprover {
            name: "anna".into(),
            desktop_id: "desk-1".into(),
        },
    )
    .await;
    let (mut rd, mut wr) = io2.unwrap();
    write_frame(
        &mut wr,
        &ClientProof {
            signature: B64.encode(sig.to_bytes()),
        },
    )
    .await
    .unwrap();
    let r: HelloReply = read_frame(&mut rd).await.unwrap();
    assert!(
        matches!(
            r,
            HelloReply::Rejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ),
        "{r:?}"
    );
}

#[tokio::test]
async fn first_decision_wins_and_the_audit_names_the_approver() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    let ben = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, false), ("ben", &ben, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    let mut cb = ben.attach(&hub, "hub1", "ben").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;
    ben.wait_state(&mut cb, "hub1", "attached").await;

    // an agent pairs on the hub; the pairing request reaches both desktops, ben approves it
    let (mut p, _) = Client::connect(
        hub.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "ci".into(),
        },
    )
    .await;
    let Response::PairPending {
        request_id: pair_id,
        ..
    } = p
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
        panic!()
    };
    cb.event_where(|e| is_hub_event(e, |e| matches!(e, Event::NewApprovalRequest { .. })))
        .await;
    let r = cb
        .call(Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::Decide {
                request_id: pair_id,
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
    let Response::Paired { token, .. } = p
        .call(Request::PairWait {
            request_id: pair_id,
        })
        .await
    else {
        panic!()
    };
    let (mut agent, _) = hub.connect_agent(token.unwrap().expose()).await;

    // an access request: both see it; anna decides first, ben loses and is told who won
    let id = agent
        .send(Request::Access {
            item: Some(LOGIN.into()),
            mapping: MAP.into(),
            reason: "deploy".into(),
            mode: sesa_core::model::AccessMode::Exec,
            wait: true,
            command: None,
            dry_run: false,
            grant: None,
            hint: None,
            parts: Vec::new(),
            renders: Vec::new(),
        })
        .await;
    let ea = ca
        .event_where(|e| is_hub_event(e, |e| matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::Access { .. }))))
        .await;
    cb.event_where(|e| is_hub_event(e, |e| matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::Access { .. }))))
        .await;
    let Event::Hub {
        event,
        hub: hub_name,
    } = ea
    else {
        panic!()
    };
    assert_eq!(hub_name, "hub1");
    let Event::NewApprovalRequest { pending } = *event else {
        panic!()
    };
    let decide = |approve| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(Request::Decide {
            request_id: pending.id,
            approve,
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
    };
    assert_eq!(ca.call(decide(true)).await, Response::Ok);
    let lost = cb.call(decide(false)).await;
    assert_eq!(code(&lost), Some(ErrorCode::NotFound), "{lost:?}");
    let by = cb
        .event_where(|e| is_hub_event(e, |e| matches!(e, Event::ApprovalDecidedBy { .. })))
        .await;
    let Event::Hub { event, .. } = by else {
        panic!()
    };
    assert!(
        matches!(*event, Event::ApprovalDecidedBy { ref by, outcome: ApprovalOutcome::Approved, .. } if by == "anna"),
        "{event:?}"
    );
    assert!(matches!(
        agent.recv(id).await,
        Response::AccessGranted { .. }
    ));

    // the audit of the hub names the approver on the pairing and on the decision
    let audit = hub_audit(&hub);
    let by_name = |kind: AuditKind, who: &str| {
        audit
            .iter()
            .any(|e| e.kind == kind && e.approver.as_deref() == Some(who))
    };
    assert!(
        by_name(AuditKind::AgentPaired, "ben") || by_name(AuditKind::ApprovalGranted, "ben"),
        "{audit:#?}"
    );
    assert!(by_name(AuditKind::ApprovalGranted, "anna"));
    assert!(by_name(AuditKind::RemoteApproverAction, "anna"));
    // the secret value never reaches the desktop
    assert!(!format!("{audit:?}").contains("hunter2"));
}

#[tokio::test]
async fn remote_unlock_needs_the_right_and_is_audited() {
    let hub = start_hub("", MockFactory::new().with_totp("424242")).await;
    let anna = Desk::new(BASE_CONFIG).await;
    let ben = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, true), ("ben", &ben, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    let mut cb = ben.attach(&hub, "hub1", "ben").await;
    let t = anna.wait_state(&mut ca, "hub1", "attached").await;
    assert_eq!(t.locked, Some(true));
    ben.wait_state(&mut cb, "hub1", "attached").await;

    // ben has no `can_unlock`
    let r = cb
        .call(Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::LoginStart {
                account: "alice".into(),
            }),
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");
    let r = cb
        .call(Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::Lock { account: None }),
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");

    // anna unlocks through the local daemon: password and TOTP travel to the hub only
    let hub_req = |request| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(request),
    };
    let id = ca
        .send(hub_req(Request::LoginStart {
            account: "alice".into(),
        }))
        .await;
    let Response::LoginPrompt {
        session,
        kind: LoginPromptKind::MasterPassword,
    } = ca.recv(id).await
    else {
        panic!("expected the master password prompt")
    };
    assert_eq!(
        ca.call(hub_req(Request::LoginInput {
            session,
            value: SecretValue::new(secrets::MASTER_PASSWORD)
        }))
        .await,
        Response::Ok
    );
    let Response::LoginPrompt {
        kind: LoginPromptKind::Totp,
        ..
    } = ca.recv(id).await
    else {
        panic!("expected the TOTP prompt")
    };
    ca.call(hub_req(Request::LoginInput {
        session,
        value: SecretValue::new("424242"),
    }))
    .await;
    assert!(matches!(
        ca.recv(id).await,
        Response::LoginPrompt {
            kind: LoginPromptKind::Done,
            ..
        }
    ));
    // the state of the target follows
    for _ in 0..100 {
        if anna.target(&mut ca, "hub1").await.locked == Some(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(anna.target(&mut ca, "hub1").await.locked, Some(false));
    let audit = hub_audit(&hub);
    let unlocked = audit
        .iter()
        .find(|e| e.kind == AuditKind::Unlocked)
        .unwrap();
    assert_eq!(unlocked.approver.as_deref(), Some("anna"));
    // no secret anywhere in the audit
    let text = format!("{audit:?}");
    assert!(!text.contains(secrets::MASTER_PASSWORD) && !text.contains("424242"));
    // locking works for her, too, and is attributed
    assert_eq!(
        ca.call(hub_req(Request::Lock { account: None })).await,
        Response::Ok
    );
    assert!(
        hub_audit(&hub)
            .iter()
            .any(|e| e.kind == AuditKind::Locked && e.approver.as_deref() == Some("anna"))
    );
}

#[tokio::test]
async fn remote_config_accept_works_but_not_for_enrollment() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;
    let hub_req = |request| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(request),
    };

    // a weakening of the policy is held on the hub; anna accepts it from her desktop
    let toml = std::fs::read_to_string(&hub.config_path)
        .unwrap()
        .replace("allow_unlimited = true", "allow_unlimited = false");
    // (the base config has allow_unlimited = true; lowering is not a weakening: raise instead)
    let toml = toml.replace("allow_unlimited = false", "allow_unlimited = true");
    let toml = toml.replace(
        "approval_timeout_secs = 120",
        "approval_timeout_secs = 100000",
    );
    std::fs::write(&hub.config_path, toml).unwrap();
    hub.daemon.reload_config().await.unwrap();
    let Response::ConfigPending { pending: Some(p) } =
        ca.call(hub_req(Request::ConfigPending)).await
    else {
        panic!("a held change")
    };
    assert!(
        p.weakenings
            .iter()
            .any(|w| w.key == "policy.approval_timeout"),
        "{p:?}"
    );
    let r = ca
        .call(hub_req(Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: true,
        }))
        .await;
    assert!(
        matches!(r, Response::ConfigPending { pending: None }),
        "{r:?}"
    );
    let audit = hub_audit(&hub);
    let acc = audit
        .iter()
        .rfind(|e| e.kind == AuditKind::ConfigChangeAccepted)
        .unwrap();
    assert_eq!(acc.approver.as_deref(), Some("anna"));

    // enrolling another approver (or a notification target) needs the hub's own terminal
    let ben = SigningKey::from_bytes(&[5u8; 32]);
    let mut toml = std::fs::read_to_string(&hub.config_path).unwrap();
    toml.push_str(&format!(
        "[[hub.approver]]\nname = \"mallory\"\npubkey = \"{}\"\n",
        ed25519_line(ben.verifying_key().as_bytes(), "m")
    ));
    std::fs::write(&hub.config_path, toml).unwrap();
    hub.daemon.reload_config().await.unwrap();
    let Response::ConfigPending { pending: Some(p) } =
        ca.call(hub_req(Request::ConfigPending)).await
    else {
        panic!("a held change")
    };
    assert!(p.weakenings.iter().any(|w| w.key == "hub.approver"));
    let r = ca
        .call(hub_req(Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: true,
        }))
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");
    // rejecting is fine for her; the hub's terminal can still accept
    assert!(hub.daemon.config_pending().is_some());
    hub.daemon.config_decide(&p.hash, true).await.unwrap();
}

#[tokio::test]
async fn remote_approvers_get_no_local_only_requests_and_losing_the_enrollment_ends_the_link() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, true)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;
    let hub_req = |request| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(request),
    };
    for req in [
        Request::ApproverPresence,
        Request::QuickUnlock {
            account: "alice".into(),
            pin: None,
        },
    ] {
        let name = req.type_name();
        let r = ca.call(hub_req(req)).await;
        assert!(code(&r).is_some(), "{name}: {r:?}");
    }
    // nesting and the presence requests are refused on the desktop already
    let r = ca.call(hub_req(Request::HubTargets)).await;
    assert_eq!(code(&r), Some(ErrorCode::BadRequest), "{r:?}");
    // reads work
    assert!(matches!(
        ca.call(hub_req(Request::ListPending)).await,
        Response::Pending { .. }
    ));
    // revoke: the entry disappears (applies at once), the connection ends, the key is refused
    std::fs::write(&hub.config_path, hub_cfg("")).unwrap();
    hub.daemon.reload_config().await.unwrap();
    anna.wait_state(&mut ca, "hub1", "not_enrolled").await;
    assert!(hub_audit(&hub).iter().any(|e| {
        e.kind == AuditKind::RemoteApproverRefused
            && e.detail
                .as_deref()
                .unwrap_or("")
                .contains("enrollment removed")
    }));
    let r = ca.call(hub_req(Request::ListPending)).await;
    assert_eq!(code(&r), Some(ErrorCode::Unavailable), "{r:?}");
    // detach removes the target
    assert_eq!(
        ca.call(Request::HubDetach {
            name: "hub1".into()
        })
        .await,
        Response::Ok
    );
    let Response::HubTargets { targets, .. } = ca.call(Request::HubTargets).await else {
        panic!()
    };
    assert!(targets.is_empty());
    assert!(matches!(
        ca.call(hub_req(Request::ListPending)).await,
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}

#[tokio::test]
async fn the_desktop_enforces_presence_before_it_signs_for_a_cli() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    // presence required on the desktop (the default): this test process is a CLI without a
    // terminal session
    let anna = Desk::new(&format!(
        "{}\n[approver]\ncli = true\n",
        BASE_CONFIG.replace("[approver]\ncli = true\ncli_presence = \"off\"", "")
    ))
    .await;
    enroll(&hub, "", &[("anna", &anna, true)]).await;
    // the attach itself needs presence too: use the daemon API through a raw connection
    let (mut c, reply) = Client::connect(
        anna.h.daemon.socket_path(),
        ClientAuth::Approver {
            secret: SecretValue::new(anna.h.secret()),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)));
    let r = c
        .call(Request::HubAttach {
            name: "hub1".into(),
            ssh: None,
            approver_name: Some("anna".into()),
            remote_socket: None,
        })
        .await;
    assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{r:?}");
    for req in [
        Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::ListPending),
        },
        Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::LoginStart {
                account: "alice".into(),
            }),
        },
        Request::HubTargets,
    ] {
        let name = req.type_name();
        let r = c.call(req).await;
        assert_eq!(code(&r), Some(ErrorCode::PresenceRequired), "{name}: {r:?}");
    }
    // no hub connection was made on behalf of the refused caller
    assert!(
        !hub_audit(&hub)
            .iter()
            .any(|e| e.kind == AuditKind::RemoteApproverConnected)
    );
}

#[tokio::test]
async fn the_group_of_the_approver_socket_is_applied_or_the_socket_stays_private() {
    // an unknown group: the socket stays 0600
    let hub = start_hub(
        "approver_group = \"sesa-no-such-group\"\n",
        MockFactory::new().unlocked(),
    )
    .await;
    let mode = |p: &std::path::Path| {
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(p).unwrap().permissions())
            & 0o777
    };
    assert_eq!(mode(&approver_sock(&hub)), 0o600);
    // the primary group of the test user: chown works, the socket opens up to 0660
    let gid = std::fs::metadata(&hub.config_path)
        .map(|m| std::os::unix::fs::MetadataExt::gid(&m))
        .unwrap();
    let gname = std::fs::read_to_string("/etc/group")
        .unwrap()
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.get(2).and_then(|g| g.parse::<u32>().ok()) == Some(gid)).then(|| f[0].to_owned())
        });
    if let Some(g) = gname {
        let hub = start_hub(
            &format!("approver_group = \"{g}\"\n"),
            MockFactory::new().unlocked(),
        )
        .await;
        assert_eq!(mode(&approver_sock(&hub)), 0o660);
    }
    // a custom location
    let custom = tempfile::tempdir().unwrap();
    let p = custom.path().join("sub/approver.sock");
    let hub = start_hub(
        &format!("approver_socket = \"{}\"\n", p.display()),
        MockFactory::new().unlocked(),
    )
    .await;
    assert!(p.exists());
    assert!(!approver_sock(&hub).exists());
}

// ---- notifications (ADR 0028) ----

/// A request the stub received: lower-cased header lines and the body.
#[derive(Debug, Clone)]
struct Got {
    headers: String,
    body: String,
}

/// A minimal HTTP server on loopback that records requests and answers 200.
struct Stub {
    port: u16,
    got: std::sync::Arc<std::sync::Mutex<Vec<Got>>>,
}

impl Stub {
    async fn start() -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let g = got.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                let g = g.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        let text = String::from_utf8_lossy(&buf).into_owned();
                        if let Some(i) = text.find("\r\n\r\n") {
                            let head = text[..i].to_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length: "))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if buf.len() >= i + 4 + len {
                                g.lock().unwrap().push(Got {
                                    headers: head,
                                    body: String::from_utf8_lossy(&buf[i + 4..i + 4 + len])
                                        .into_owned(),
                                });
                                let _ = s
                                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                                    .await;
                                break;
                            }
                        }
                    }
                });
            }
        });
        Self { port, got }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}/{path}", self.port)
    }

    fn all(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }
}

/// Opens `n` pairing requests on the hub (each is an approval request).
async fn pairing_requests(hub: &H, names: &[&str]) {
    for n in names {
        let (mut p, _) = Client::connect(
            hub.daemon.socket_path(),
            ClientAuth::Pairing {
                display_name: (*n).into(),
            },
        )
        .await;
        let r = p
            .call(Request::PairStart {
                display_name: (*n).into(),
                public_key: None,
                project: None,
                agent_type: None,
                scope: Vec::new(),
                relay: None,
            })
            .await;
        assert!(matches!(r, Response::PairPending { .. }), "{r:?}");
        // keep the connection (and the pending request) alive for the test
        std::mem::forget(p);
    }
}

async fn wait_for(stub: &Stub, n: usize) {
    for _ in 0..100 {
        if stub.all().len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("expected {n} notification(s), got {:?}", stub.all());
}

#[tokio::test]
async fn notifications_are_minimal_debounced_and_authenticated() {
    let stub = Stub::start().await;
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("ntfy.token");
    std::fs::write(&token, "tk-dummy-123\n").unwrap();
    let hub = start_hub(
        &format!(
            "[hub.notify]\nntfy_url = \"{}\"\ntoken_file = \"{}\"\n",
            stub.url("sesa-topic"),
            token.display()
        ),
        MockFactory::new().unlocked(),
    )
    .await;
    // three requests inside one window become one message that only counts
    pairing_requests(&hub, &["agent-alpha", "agent-beta", "agent-gamma"]).await;
    wait_for(&stub, 1).await;
    let g = &stub.all()[0];
    assert!(
        g.body.starts_with("3 approval(s) pending on hub "),
        "{}",
        g.body
    );
    assert!(
        !g.body.contains("agent-"),
        "minimal detail has no names: {}",
        g.body
    );
    assert!(
        g.headers.contains("authorization: bearer tk-dummy-123"),
        "{}",
        g.headers
    );
    assert!(g.headers.contains("title: sesa hub "), "{}", g.headers);
    assert!(g.headers.starts_with("post /sesa-topic"), "{}", g.headers);
    // no second message for the same batch
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(stub.all().len(), 1);
    // a later event is held back by the minimum interval, then sent
    let t0 = std::time::Instant::now();
    pairing_requests(&hub, &["agent-delta"]).await;
    wait_for(&stub, 2).await;
    assert!(
        t0.elapsed() >= Duration::from_millis(300),
        "rate limit: {:?}",
        t0.elapsed()
    );
    assert!(
        stub.all()[1].body.starts_with("4 approval(s) pending"),
        "{}",
        stub.all()[1].body
    );
    // audit: sent, no URL, no token
    let audit = hub_audit(&hub);
    let sent = audit
        .iter()
        .find(|e| e.kind == AuditKind::HubNotifySent)
        .unwrap();
    assert!(
        sent.detail
            .as_deref()
            .unwrap()
            .contains("channels=ntfy pending=3 detail=minimal")
    );
    let text = format!("{audit:?}");
    assert!(!text.contains("tk-dummy-123") && !text.contains("127.0.0.1"));
}

#[tokio::test]
async fn notification_details_names_use_the_webhook_and_failures_are_audited() {
    let stub = Stub::start().await;
    let hub = start_hub(
        &format!(
            "[hub.notify]\nwebhook_url = \"{}\"\nntfy_url = \"http://127.0.0.1:1/closed\"\ndetail = \"names\"\n",
            stub.url("hook")
        ),
        MockFactory::new().unlocked(),
    )
    .await;
    pairing_requests(&hub, &["agent-alpha"]).await;
    wait_for(&stub, 1).await;
    let g = &stub.all()[0];
    assert!(
        g.headers.contains("content-type: application/json"),
        "{}",
        g.headers
    );
    assert!(!g.headers.contains("authorization"));
    let doc: serde_json::Value = serde_json::from_str(&g.body).unwrap();
    assert_eq!(doc["event"], "approvals_pending");
    assert_eq!(doc["pending"], 1);
    assert_eq!(doc["items"][0]["agent"], "agent-alpha");
    assert!(doc["message"].as_str().unwrap().contains("agent-alpha"));
    // the ntfy channel pointed at a closed port: audited without the URL
    for _ in 0..40 {
        if hub_audit(&hub)
            .iter()
            .any(|e| e.kind == AuditKind::HubNotifyFailed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let failed = hub_audit(&hub)
        .into_iter()
        .find(|e| e.kind == AuditKind::HubNotifyFailed)
        .unwrap();
    let d = failed.detail.unwrap();
    assert!(
        d.starts_with("channel=ntfy") && !d.contains("127.0.0.1"),
        "{d}"
    );
}

/// The ssh of a hub link ends: the exit status and the last stderr lines (bounded) reach the
/// target (`last_error`, CLI and GUI) and the audit (`hub_link_failed`); the supervised command
/// line forbids a forking ControlMaster.
#[tokio::test]
async fn a_failing_ssh_of_a_link_is_reported_with_its_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("fake-ssh");
    let args = dir.path().join("args.txt");
    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{}'\n\
         i=0; while [ $i -lt 400 ]; do echo \"noise line $i\" >&2; i=$((i+1)); done\n\
         echo 'Warning: something harmless' >&2\n\
         echo 'sesa-test: connect to host hub.example.invalid port 22: Connection refused' >&2\n\
         exit 255\n",
        args.display()
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let prog = script.clone();
    let h = H::start_opts(BASE_CONFIG, MockFactory::new().unlocked(), None, move |t| {
        tunables(t);
        t.hub.ssh_program = prog.clone().into();
    })
    .await;
    let _ = h.daemon.approver_key(true).await.unwrap();
    let mut c = h.approver().await;
    let r = c
        .call(Request::HubAttach {
            name: "hub1".into(),
            ssh: Some("admin@hub.example.invalid".into()),
            approver_name: Some("anna".into()),
            remote_socket: Some(approver_sock(&hub).display().to_string()),
        })
        .await;
    assert!(matches!(r, Response::HubAttached { .. }), "{r:?}");
    let mut err = None;
    for _ in 0..200 {
        let Response::HubTargets { targets, .. } = c.call(Request::HubTargets).await else {
            panic!("targets")
        };
        let t = targets.into_iter().find(|t| t.name == "hub1").unwrap();
        if t.state == "ssh_down"
            && t.last_error
                .as_deref()
                .is_some_and(|e| e.contains("refused") || e.contains("Refused"))
        {
            err = t.last_error;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let err = err.expect("the ssh error reaches the target");
    assert!(err.contains("exit status: 255"), "{err}");
    assert!(err.contains("Connection refused"), "{err}");
    assert!(err.contains("Warning: something harmless"), "{err}");
    assert!(err.chars().count() <= 2100, "bounded: {}", err.len());
    assert!(!err.contains("noise line 3 "), "only the last lines: {err}");
    let argv = std::fs::read_to_string(&args).unwrap();
    assert!(argv.contains("ControlMaster=no"), "{argv}");
    assert!(argv.contains("sesa-hub-hub1"), "{argv}");
    let ev = hub_audit(&h)
        .into_iter()
        .find(|e| e.kind == AuditKind::HubLinkFailed)
        .expect("hub_link_failed in the audit");
    let d = ev.detail.unwrap();
    assert!(
        d.contains("hub=hub1") && d.contains("Connection refused"),
        "{d}"
    );
}

struct NoGui;

impl sesad::gui_launch::GuiLauncher for NoGui {
    fn launch(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn is_running(&self) -> bool {
        false
    }
}

/// `[hub] desktop = true` (ADR 0036): a desktop daemon (GUI launcher as `main` sets it for
/// `!Config::headless`) serves a remote approver on the approver socket.
#[tokio::test]
async fn a_desktop_daemon_serves_remote_approvers() {
    let toml = hub_cfg("desktop = true");
    assert!(
        !sesa_core::config::Config::from_toml_str(&toml)
            .unwrap()
            .headless(false)
    );
    let office = H::start_opts(&toml, MockFactory::new().unlocked(), None, |o| {
        tunables(o);
        o.gui_launcher = Some(std::sync::Arc::new(NoGui));
    })
    .await;
    let laptop = Desk::new(BASE_CONFIG).await;
    // the approver socket is open and private
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(approver_sock(&office))
            .unwrap()
            .permissions(),
    ) & 0o777;
    assert_eq!(mode, 0o600);
    enroll(&office, "desktop = true", &[("laptop", &laptop, true)]).await;
    let mut c = laptop.attach(&office, "office", "laptop").await;
    let t = laptop.wait_state(&mut c, "office", "attached").await;
    assert!(t.can_unlock, "{t:?}");
    let r = c
        .call(Request::Hub {
            hub: "office".into(),
            request: Box::new(Request::ListPending),
        })
        .await;
    assert!(matches!(r, Response::Pending { .. }), "{r:?}");
    // the status reports the desktop mode and the approver
    let mut ap = office.approver().await;
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    let h = report.hub.unwrap();
    assert!(h.desktop && h.approver_socket.is_some());
    assert!(h.approvers.iter().any(|a| a.name == "laptop"));
    // switching `desktop` off is held (it would drop the screen-lock locking)
    std::fs::write(&office.config_path, hub_cfg("")).unwrap();
    let r = office.daemon.reload_config().await.unwrap();
    assert!(r.held.iter().any(|k| k.contains("hub.desktop")), "{r:?}");
}

/// Remote inbox (ADR 0036): list, place and discard need `can_unlock`; the item policy stays
/// closed for every remote approver.
#[tokio::test]
async fn remote_inbox_needs_the_unlock_right() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    let ben = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, true), ("ben", &ben, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    let mut cb = ben.attach(&hub, "hub1", "ben").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;
    ben.wait_state(&mut cb, "hub1", "attached").await;
    let via = |request| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(request),
    };
    let id = sesa_core::ids::SecretId::new();
    let inbox = [
        Request::InboxList,
        Request::InboxPlace {
            secret_id: id,
            placement: Default::default(),
        },
        Request::InboxDiscard { secret_id: id },
        Request::PlacementOptions { account: None },
    ];
    for req in inbox {
        let r = cb.call(via(req.clone())).await;
        assert_eq!(code(&r), Some(ErrorCode::Forbidden), "ben {req:?}: {r:?}");
        let r = ca.call(via(req.clone())).await;
        assert_ne!(code(&r), Some(ErrorCode::Forbidden), "anna {req:?}: {r:?}");
    }
    let r = ca.call(via(Request::InboxList)).await;
    assert!(matches!(r, Response::Inbox { .. }), "{r:?}");
    let r = ca
        .call(via(Request::SetItemPolicy {
            item: "x".into(),
            confirm: Default::default(),
        }))
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");
}

/// Remote settings (package A1b): a remote approver reads the hub's effective settings, read-only
/// and without secret values; there is no request to write them.
#[tokio::test]
async fn remote_approver_reads_settings_without_secrets() {
    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;
    let r = ca
        .call(Request::Hub {
            hub: "hub1".into(),
            request: Box::new(Request::SettingsGet),
        })
        .await;
    let Response::Settings { view } = r else {
        panic!("settings expected: {r:?}")
    };
    assert!(view.values.contains_key("policy.allow_reveal"));
    // no key names secret material and no value carries key material (the values "pin" and
    // "password" of `approver.methods` are method names)
    for k in view.values.keys() {
        let leaf = k.rsplit('.').next().unwrap();
        assert!(
            !["password", "secret", "passphrase", "private_key"].contains(&leaf),
            "{k}"
        );
    }
    let text = serde_json::to_string(&view).unwrap();
    assert!(!text.contains("-----BEGIN") && !text.contains("PRIVATE KEY"));
}

#[tokio::test]
async fn sso_login_of_a_remote_approver_is_relayed_and_a_local_one_is_not() {
    use sesa_backend::mock::MOCK_SSO_CALLBACK;
    let hub = start_hub("", MockFactory::new().with_sso()).await;
    let anna = Desk::new(BASE_CONFIG).await;
    let ben = Desk::new(BASE_CONFIG).await;
    enroll(&hub, "", &[("anna", &anna, true), ("ben", &ben, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    let mut cb = ben.attach(&hub, "hub1", "ben").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;
    ben.wait_state(&mut cb, "hub1", "attached").await;
    let hub_req = |request| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(request),
    };

    // without `can_unlock` no sign-in can be started at all
    let r = cb
        .call(hub_req(Request::LoginStart {
            account: "alice".into(),
        }))
        .await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");

    // a remote approver is asked to relay the redirect
    let id = ca
        .send(hub_req(Request::LoginStart {
            account: "alice".into(),
        }))
        .await;
    let Response::LoginPrompt {
        session,
        kind: LoginPromptKind::OpenBrowser { relay, .. },
    } = ca.recv(id).await
    else {
        panic!("expected the open_browser prompt")
    };
    assert!(relay);
    // a wrong query fails the login (validated on the hub), a prefix-less input is ignored
    ca.call(hub_req(Request::LoginInput {
        session,
        value: SecretValue::new("ignored"),
    }))
    .await;
    assert_eq!(
        ca.call(hub_req(Request::LoginInput {
            session,
            value: SecretValue::new(format!("sso_callback:{MOCK_SSO_CALLBACK}")),
        }))
        .await,
        Response::Ok
    );
    let Response::LoginPrompt {
        kind: LoginPromptKind::MasterPassword,
        ..
    } = ca.recv(id).await
    else {
        panic!("expected the master password prompt after the relayed callback")
    };
    ca.call(hub_req(Request::LoginCancel { session })).await;

    // a login on the hub itself keeps the old behaviour
    let mut local = hub.approver().await;
    let id = local
        .send(Request::LoginStart {
            account: "alice".into(),
        })
        .await;
    let r = local.recv(id).await;
    assert!(
        matches!(
            r,
            Response::LoginPrompt {
                kind: LoginPromptKind::OpenBrowser { relay: false, .. },
                ..
            }
        ),
        "{r:?}"
    );
}

/// The desktop verifies before it sends an allowing decision to a hub (`[approver]
/// hello_confirm`, ADR 0040 point 12); denying needs nothing.
#[tokio::test]
async fn the_desktop_verifies_before_a_decision_goes_to_the_hub() {
    use sesad::consent::{Consent, ConsentVerifier};

    struct Cancel(std::sync::Mutex<Vec<String>>);
    #[async_trait::async_trait]
    impl ConsentVerifier for Cancel {
        async fn verify(&self, message: &str) -> Consent {
            self.0.lock().unwrap().push(message.to_owned());
            Consent::Canceled("dismissed".into())
        }
    }

    let hub = start_hub("", MockFactory::new().unlocked()).await;
    let asked = std::sync::Arc::new(Cancel(std::sync::Mutex::default()));
    let v = asked.clone();
    let cfg = format!("{BASE_CONFIG}hello_confirm = true\n");
    let h = H::start_opts(&cfg, MockFactory::new().unlocked(), None, move |o| {
        tunables(o);
        o.consent = Some(v);
    })
    .await;
    let key = h.daemon.approver_key(true).await.unwrap();
    let anna = Desk { h, key };
    enroll(&hub, "", &[("anna", &anna, false)]).await;
    let mut ca = anna.attach(&hub, "hub1", "anna").await;
    anna.wait_state(&mut ca, "hub1", "attached").await;

    pairing_requests(&hub, &["ci"]).await;
    ca.event_where(|e| is_hub_event(e, |e| matches!(e, Event::NewApprovalRequest { .. })))
        .await;
    let hub_req = |request| Request::Hub {
        hub: "hub1".into(),
        request: Box::new(request),
    };
    let Response::Pending { requests } = ca.call(hub_req(Request::ListPending)).await else {
        panic!("pending")
    };
    let decide = |approve| Request::Decide {
        request_id: requests[0].id,
        approve,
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
    };
    let r = ca.call(hub_req(decide(true))).await;
    assert_eq!(code(&r), Some(ErrorCode::Forbidden), "{r:?}");
    let messages = asked.0.lock().unwrap().clone();
    assert!(
        messages.len() == 1 && messages[0].contains("ci") && messages[0].contains("hub `hub1`"),
        "{messages:?}"
    );
    assert_eq!(ca.call(hub_req(decide(false))).await, Response::Ok);
    assert_eq!(asked.0.lock().unwrap().len(), 1, "deny asks nothing");
}
