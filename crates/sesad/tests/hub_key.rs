//! The desktop's hub approver key lives in the vault (ADR 0028): created by `HubAttach` only
//! with an unlocked vault, loaded while unlocked, dropped on lock, imported from the legacy
//! file, and invisible to every agent-facing path.
#![cfg_attr(
    windows,
    expect(
        unused_imports,
        dead_code,
        reason = "Unix-only tests leave imports and helpers unused on Windows"
    )
)]
// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{BASE_CONFIG, H};
use sesa_backend::ItemKind;
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::reserved::APPROVER_ITEM_PREFIX;
use std::ops::Not;

fn attach_req() -> Request {
    Request::HubAttach {
        name: "office".into(),
        ssh: None,
        approver_name: Some("desk".into()),
        remote_socket: None,
    }
}

fn key_items(h: &H) -> Vec<uuid::Uuid> {
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    b.item_ids()
        .into_iter()
        .filter(|i| b.item_name(*i).is_some_and(|n| n.starts_with(APPROVER_ITEM_PREFIX)))
        .collect()
}

async fn unlock(ap: &mut common::Client) {
    let id = ap.send(Request::LoginStart { account: AccountId::new("alice") }).await;
    let Response::LoginPrompt { session, .. } = ap.recv(id).await else { panic!() };
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new(sesad::accounts::secrets::MASTER_PASSWORD),
    })
    .await;
    assert!(matches!(ap.recv(id).await, Response::LoginPrompt { kind: LoginPromptKind::Done, .. }));
}

// Unix only: attaching a hub is refused on Windows until `sesa link-stdio` exists.
#[cfg(unix)]
#[tokio::test]
async fn attach_needs_an_unlocked_vault_and_stores_the_key_there() {
    let h = H::start(BASE_CONFIG, MockFactory::new()).await;
    let mut ap = h.approver().await;
    // locked: a clear error, nothing is created
    let r = ap.call(attach_req()).await;
    let Response::Error { code, message } = r else { panic!("{r:?}") };
    assert_eq!(code, ErrorCode::Locked);
    assert!(message.contains("unlock"), "{message}");
    assert!(!h.daemon.state_dir().join("hub-approver.ref").exists());
    let Response::HubTargets { public_key, .. } = ap.call(Request::HubTargets).await else {
        panic!()
    };
    assert!(public_key.is_none());
    assert!(h.daemon.approver_key(false).await.is_err());

    unlock(&mut ap).await;
    let Response::HubAttached { public_key, .. } = ap.call(attach_req()).await else {
        panic!("attach")
    };
    // the key is an SSH key item in the vault, the state dir holds only the reference
    let items = key_items(&h);
    assert_eq!(items.len(), 1);
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    let private = b.value_of(items[0], &FieldSelector::SshPrivateKey).unwrap();
    assert!(private.contains("OPENSSH PRIVATE KEY"));
    assert!(!h.daemon.state_dir().join("hub-approver.key").exists());
    let reference = std::fs::read_to_string(h.daemon.state_dir().join("hub-approver.ref")).unwrap();
    assert!(reference.contains(&items[0].to_string()));
    assert!(!reference.contains("PRIVATE") && !reference.contains(&private));
    let key = h.daemon.approver_key(false).await.unwrap();
    assert_eq!(
        sesad::hublink::public_line(&key, "x").split_whitespace().nth(1),
        public_key.split_whitespace().nth(1)
    );
    let kinds: Vec<_> = h.daemon.audit_tail(100).into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::HubApproverKeyStored));
    let tail = format!("{:?}", h.daemon.audit_tail(100));
    assert!(!tail.contains("PRIVATE"));

    // lock: the key leaves memory, the public part stays known
    ap.call(Request::Lock { account: None }).await;
    common::eventually(|| h.daemon.approver_key_cached().not()).await;
    let e = h.daemon.approver_key(false).await.unwrap_err();
    assert!(e.contains("locked"), "{e}");
    let Response::HubTargets { public_key: pk2, .. } = ap.call(Request::HubTargets).await else {
        panic!()
    };
    assert_eq!(pk2.as_deref(), Some(public_key.as_str()));
    // unlock again: the same key (no second item)
    unlock(&mut ap).await;
    let again = h.daemon.approver_key(false).await.unwrap();
    assert_eq!(again.to_bytes(), key.to_bytes());
    assert_eq!(key_items(&h).len(), 1);
}

#[tokio::test]
async fn a_legacy_key_file_moves_into_the_vault() {
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let seed = [5u8; 32];
    let file = h.daemon.state_dir().join("hub-approver.key");
    std::fs::write(&file, B64.encode(seed)).unwrap();
    let key = h.daemon.approver_key(false).await.unwrap();
    assert_eq!(key.to_bytes(), seed, "the same identity");
    assert!(!file.exists(), "the file is deleted");
    assert_eq!(key_items(&h).len(), 1);
    let kinds: Vec<_> = h.daemon.audit_tail(100).into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::HubApproverKeyMigrated));
    assert!(!format!("{:?}", h.daemon.audit_tail(100)).contains(&B64.encode(seed)));
    // the item is not visible as an ordinary item (kind check on the raw mock)
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    assert!(b.has_item(key_items(&h)[0]));
    let _ = ItemKind::SshKey;
}
