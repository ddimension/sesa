//! Ed25519 proof-of-possession handshake, v1 compatibility and auto-lock.

mod common;

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::*;
use ed25519_dalek::{Signer, SigningKey};
use sesa_backend::BackendStatus;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AgentId;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::session_watch::{ChannelSource, SessionEvent};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pubkey(k: &SigningKey) -> String {
    B64.encode(k.verifying_key().to_bytes())
}

fn signer(k: &SigningKey, inode: u64) -> impl Fn(&[u8]) -> String {
    let k = k.clone();
    move |ch: &[u8]| B64.encode(k.sign(&auth_message(ch, inode)).to_bytes())
}

async fn pair_key(h: &H, ap: &mut Client, name: &str, k: &SigningKey) -> AgentId {
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: name.into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: name.into(),
            public_key: Some(pubkey(k)),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!("pair_start")
    };
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { agent_id, token } = p.call(Request::PairWait { request_id }).await
    else {
        panic!("pair_wait")
    };
    assert!(token.is_none(), "no bearer secret for key pairing");
    agent_id
}

fn inode(h: &H) -> u64 {
    std::fs::metadata(h.daemon.socket_path()).unwrap().ino()
}

async fn connect_key(h: &H, id: AgentId, sign: &dyn Fn(&[u8]) -> String) -> HelloReply {
    Client::connect_with(
        h.daemon.socket_path(),
        PROTOCOL_VERSION,
        ClientAuth::Ed25519 { agent_id: id },
        Some(sign),
    )
    .await
    .1
}

#[tokio::test]
async fn ed25519_pairing_and_auth() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let k = key(1);
    let id = pair_key(&h, &mut ap, "keyed", &k).await;
    let agents = h.daemon.store().agents().unwrap();
    let a = agents.iter().find(|a| a.id == id).unwrap();
    assert_eq!(a.auth.label(), "ed25519");
    let reply = connect_key(&h, id, &signer(&k, inode(&h))).await;
    assert!(
        matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Agent { agent_id },
                ..
            }) if agent_id == id
        ),
        "{reply:?}"
    );
}

#[tokio::test]
async fn wrong_key_and_unknown_agent_rejected() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let id = pair_key(&h, &mut ap, "keyed", &key(1)).await;
    let wrong = connect_key(&h, id, &signer(&key(2), inode(&h))).await;
    assert!(matches!(
        wrong,
        HelloReply::Rejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    // wrong socket binding
    let bad_ino = connect_key(&h, id, &signer(&key(1), inode(&h) + 1)).await;
    assert!(matches!(bad_ino, HelloReply::Rejected { .. }));
    let unknown = connect_key(&h, AgentId::new(), &signer(&key(1), inode(&h))).await;
    assert!(matches!(unknown, HelloReply::Rejected { .. }));
    // bearer agents cannot use the key path
    let (_c, token) = h.pair(&mut ap, "bearer").await;
    assert!(!token.is_empty());
}

#[tokio::test]
async fn replayed_signature_rejected() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let k = key(3);
    let id = pair_key(&h, &mut ap, "keyed", &k).await;
    let ino = inode(&h);
    let captured = std::sync::Mutex::new(String::new());
    let s = signer(&k, ino);
    let first = Client::connect_with(
        h.daemon.socket_path(),
        PROTOCOL_VERSION,
        ClientAuth::Ed25519 { agent_id: id },
        Some(&|ch: &[u8]| {
            let sig = s(ch);
            *captured.lock().unwrap() = sig.clone();
            sig
        }),
    )
    .await
    .1;
    assert!(matches!(first, HelloReply::Accepted(_)));
    let old = captured.lock().unwrap().clone();
    let replay = connect_key(&h, id, &|_: &[u8]| old.clone()).await;
    assert!(matches!(
        replay,
        HelloReply::Rejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
}

#[tokio::test]
async fn v1_clients_and_key_needs_v2() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (_c, token) = h.pair(&mut ap, "bearer").await;
    let (_c1, reply) = Client::connect_with(
        h.daemon.socket_path(),
        1,
        ClientAuth::AgentToken {
            token: SecretValue::new(token),
        },
        None,
    )
    .await;
    assert!(matches!(
        reply,
        HelloReply::Accepted(ServerHello { version: 1, .. })
    ));
    let id = pair_key(&h, &mut ap, "keyed", &key(4)).await;
    let (_c2, reply) = Client::connect_with(
        h.daemon.socket_path(),
        1,
        ClientAuth::Ed25519 { agent_id: id },
        None,
    )
    .await;
    assert!(matches!(
        reply,
        HelloReply::Rejected {
            code: ErrorCode::VersionMismatch,
            ..
        }
    ));
    let (_c3, reply) = Client::connect_with(
        h.daemon.socket_path(),
        99,
        ClientAuth::Pairing {
            display_name: "x".into(),
        },
        None,
    )
    .await;
    assert!(matches!(reply, HelloReply::Rejected { .. }));
}

#[tokio::test]
async fn invalid_public_key_rejected() {
    let h = H::unlocked().await;
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "x".into(),
        },
    )
    .await;
    let r = p
        .call(Request::PairStart {
            display_name: "x".into(),
            public_key: Some("not-a-key".into()),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await;
    assert!(matches!(
        r,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[tokio::test]
async fn session_events_lock_accounts_with_cause() {
    let (src, tx) = ChannelSource::new();
    let h = H::start_src(
        BASE_CONFIG,
        MockFactory::new().unlocked(),
        Some(Arc::new(src)),
    )
    .await;
    let mut ap = h.approver().await;
    let status = |h: &H| {
        let e = h.daemon.accounts().all();
        e.into_iter().next().unwrap().1.backend
    };
    assert_eq!(status(&h).status().await, BackendStatus::Unlocked);
    // not a trigger
    tx.send(SessionEvent::ScreenSaver(false)).unwrap();
    tx.send(SessionEvent::ScreenSaver(true)).unwrap();
    ap.event_where(|e| matches!(e, Event::LockStateChanged { .. }))
        .await;
    assert_eq!(status(&h).status().await, BackendStatus::Locked);
    let tail = h.daemon.audit_tail(10);
    let ev = tail
        .iter()
        .rev()
        .find(|e| e.kind == AuditKind::Locked)
        .unwrap();
    assert!(ev.detail.as_deref().unwrap().contains("cause=screen-lock"));
}

#[tokio::test]
async fn sleep_event_respects_config() {
    let cfg = format!("{BASE_CONFIG}\n[lock]\non_sleep = false\n");
    let (src, tx) = ChannelSource::new();
    let h = H::start_src(&cfg, MockFactory::new().unlocked(), Some(Arc::new(src))).await;
    tx.send(SessionEvent::PrepareForSleep(true)).unwrap();
    tx.send(SessionEvent::SessionLock).unwrap();
    eventually(|| {
        h.daemon
            .audit_tail(10)
            .iter()
            .any(|e| e.kind == AuditKind::Locked)
    })
    .await;
    let tail = h.daemon.audit_tail(10);
    let locks: Vec<_> = tail
        .iter()
        .filter(|e| e.kind == AuditKind::Locked)
        .collect();
    assert_eq!(locks.len(), 1);
    assert!(locks[0].detail.as_deref().unwrap().contains("screen-lock"));
}
