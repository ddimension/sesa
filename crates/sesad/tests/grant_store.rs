//! Signed local grant store (ADR 0039): signing, tamper detection, migration of the old vault
//! mirror, rotation. Mock backend, dummy data only.

mod common;

use base64::Engine;
use common::*;
use sesa_backend::mock::{Call, MockBackend};
use sesa_backend::{BackendStatus, VaultBackend};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesa_core::model::{AuditKind, GrantStatus};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::grantsig::SigningKey;
use std::sync::Arc;
use uuid::Uuid;

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";
const KEY_ITEM: &str = "sesa grant signing key";

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn backend(h: &H) -> Arc<MockBackend> {
    h.factory.backend(&alice()).unwrap()
}

fn key_item(b: &MockBackend) -> Uuid {
    b.item_ids()
        .into_iter()
        .find(|i| b.item_name(*i).as_deref() == Some(KEY_ITEM))
        .expect("key item")
}

fn db(h: &H) -> rusqlite::Connection {
    rusqlite::Connection::open(h.daemon.state_dir().join("sesa.db")).unwrap()
}

fn kinds(h: &H) -> Vec<AuditKind> {
    h.daemon.audit_tail(500).iter().map(|e| e.kind).collect()
}

async fn report(ap: &mut Client) -> StatusReport {
    match ap.call(Request::StatusReport { window: None }).await {
        Response::StatusReport { report } => *report,
        other => panic!("expected status_report, got {other:?}"),
    }
}

fn served(r: &Response) -> bool {
    matches!(r, Response::AccessGranted { .. })
}

/// A started daemon with one approved grant (agent `Claude`).
async fn with_grant() -> (H, Client, Client, sesa_core::ids::GrantId) {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessGranted { grant_id, .. } = agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await
    else {
        panic!()
    };
    (h, ap, agent, grant_id)
}

#[tokio::test(flavor = "multi_thread")]
async fn key_item_is_created_hidden_and_grants_are_signed() {
    let (h, _ap, mut agent, id) = with_grant().await;
    let b = backend(&h);
    let item = key_item(&b);
    assert!(
        b.custom_value(item, "grant_key")
            .is_some_and(|v| v.len() > 40)
    );
    assert_eq!(
        b.item_folder(item),
        b.folders_snapshot()
            .iter()
            .find(|f| f.name == "sesa")
            .map(|f| f.id)
    );
    assert!(b.item_org(item).is_none());
    // hidden from everything agents can reach
    let _ = &mut agent;
    let entry = h.daemon.accounts().get(&alice()).unwrap();
    assert!(
        !entry
            .backend
            .list_items()
            .await
            .unwrap()
            .iter()
            .any(|i| i.name == KEY_ITEM)
    );
    assert!(matches!(
        entry
            .backend
            .read_fields(item, &[FieldSelector::Custom("grant_key".into())])
            .await,
        Err(sesa_backend::BackendError::NotFound)
    ));
    // the row carries a MAC and the key id
    let (mac, kid): (String, String) = db(&h)
        .query_row(
            "SELECT mac, key_id FROM grants WHERE id = ?1",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(mac.len(), 64);
    assert_eq!(kid.len(), 16);
    // never in audit or status
    let all = format!("{:?}", h.daemon.audit_tail(500));
    assert!(!all.contains(&b.custom_value(item, "grant_key").unwrap()));
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_rows_are_not_served_and_audited_once() {
    for (name, sql) in [
        (
            "authorization field",
            "UPDATE grants SET data = replace(data, '\"once\":false', '\"once\":true')",
        ),
        ("status column", "UPDATE grants SET status = 'revoked'"),
        (
            "key id swap",
            "UPDATE grants SET key_id = '0000000000000000'",
        ),
        ("unsigned", "UPDATE grants SET mac = NULL, key_id = NULL"),
        ("agent column", "UPDATE grants SET agent_id = 'other'"),
        (
            "mac flip",
            "UPDATE grants SET mac = replace(mac, substr(mac,1,1), 'x')",
        ),
    ] {
        let (h, mut ap, mut agent, _id) = with_grant().await;
        assert!(served(&agent.access(LOGIN, MAP, false).await), "{name}");
        let n = db(&h).execute(sql, []).unwrap();
        assert_eq!(n, 1, "{name}");
        // not served: a new approval is needed
        assert!(
            matches!(
                agent.access(LOGIN, MAP, false).await,
                Response::AccessPending { .. }
            ),
            "{name}"
        );
        assert_eq!(
            h.daemon.store().invalid_grants().unwrap().len(),
            1,
            "{name}"
        );
        h.daemon.sweep_now().await;
        h.daemon.sweep_now().await;
        let n = kinds(&h)
            .iter()
            .filter(|k| **k == AuditKind::GrantSignatureInvalid)
            .count();
        assert_eq!(n, 1, "{name}: audited exactly once");
        // the status report shows the problem
        let report = report(&mut ap).await;
        assert_eq!(report.accounts[0].grant_store.invalid, 1, "{name}");
        assert_eq!(report.accounts[0].grant_store.state, "ready");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn grants_of_one_account_do_not_verify_with_the_key_of_another() {
    let cfg = format!(
        "{BASE_CONFIG}\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"b@x\"\nauth = \"password\"\n"
    );
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await;
    let ka = h.factory.backend(&alice()).unwrap();
    let kb = h.factory.backend(&AccountId::from("bob")).unwrap();
    assert_ne!(
        ka.custom_value(key_item(&ka), "grant_key"),
        kb.custom_value(key_item(&kb), "grant_key")
    );
    // move the row to bob's account: bob's key does not verify it
    db(&h)
        .execute("UPDATE grants SET account = 'bob'", [])
        .unwrap();
    let inv = h.daemon.store().invalid_grants().unwrap();
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].account, "bob");
    assert!(h.daemon.store().active_grants().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_account_grants_are_not_served_and_come_back_with_the_key() {
    let (h, mut ap, mut agent, _id) = with_grant().await;
    assert_eq!(ap.call(Request::Lock { account: None }).await, Response::Ok);
    assert!(h.daemon.store().all_grants().unwrap().is_empty());
    assert!(!h.daemon.store().has_keys("alice"));
    // unlocked again: the same key item, the grant verifies
    let ui = sesa_backend::mock::ScriptedInteractor::new("mock-master-password", "");
    backend(&h).login_and_unlock(&ui).await.unwrap();
    h.daemon.reopen_grant_keys("alice").await;
    assert_eq!(h.daemon.store().all_grants().unwrap().len(), 1);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn account_that_cannot_create_the_key_item_serves_nothing_and_does_not_crash() {
    // fresh daemon, creation forbidden from the start
    let factory = MockFactory::new().unlocked();
    let dir_h = H::start(BASE_CONFIG, factory).await;
    let b = backend(&dir_h);
    // remove the key item (as if it never existed) and forbid creating one
    let id = key_item(&b);
    b.external_delete(id);
    b.set_deny_create(true);
    dir_h.daemon.reopen_grant_keys("alice").await;
    assert!(!dir_h.daemon.store().has_keys("alice"));
    let mut ap = dir_h.approver().await;
    let report = report(&mut ap).await;
    let g = &report.accounts[0].grant_store;
    assert_eq!(g.state, "unavailable");
    assert!(g.detail.as_deref().unwrap_or("").contains("cannot create"));
    assert!(kinds(&dir_h).contains(&AuditKind::GrantKeyUnavailable));
    // retry after the permission is there
    b.set_deny_create(false);
    dir_h.daemon.reopen_grant_keys("alice").await;
    assert!(dir_h.daemon.store().has_keys("alice"));
}

// ---- migration ----

fn mirror_field(grant: sesa_core::ids::GrantId, status: &str) -> (String, String) {
    (
        format!("agent_claude-code_{grant}"),
        format!(
            "format: sesa/1\ngrant: {grant}\nstatus: {status}\nexpires: unlimited\nrenew: 1h\nfields: DB_PASS=password\n"
        ),
    )
}

/// Turns the state of a running daemon into what an upgrade from a pre-signing version looks
/// like: unsigned rows, no migration flags, no marker in the vault, mirror fields in the vault.
fn make_legacy(h: &H, grants: &[(sesa_core::ids::GrantId, &str)], foreign: Uuid) {
    let b = backend(h);
    for (g, status) in grants {
        let (n, v) = mirror_field(*g, status);
        futures(b.upsert_text_field(MockFactory::LOGIN_ID, &n, &v)).unwrap();
    }
    let (n, v) = mirror_field(sesa_core::ids::GrantId::from_uuid(foreign), "active");
    futures(b.upsert_text_field(MockFactory::LOGIN_ID, &n, &v)).unwrap();
    let c = db(h);
    c.execute("UPDATE grants SET mac = NULL, key_id = NULL", [])
        .unwrap();
    c.execute(
        "DELETE FROM meta WHERE key LIKE 'grant_store_v2%' OR key = 'fresh_install'",
        [],
    )
    .unwrap();
    futures(b.update_item(
        key_item(&b),
        sesa_backend::UpdateItem {
            set_fields: vec![sesa_core::secret::CustomFieldSpec {
                name: marker_name(h),
                value: String::new(),
                kind: Default::default(),
            }],
            ..Default::default()
        },
    ))
    .unwrap();
}

fn marker_name(h: &H) -> String {
    let id = std::fs::read_to_string(h.daemon.state_dir().join("desktop-id")).unwrap();
    format!("grant_store_{}", id.trim())
}

fn futures<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

fn field_names(h: &H) -> Vec<String> {
    futures(backend(h).agent_fields(MockFactory::LOGIN_ID))
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn upgrade_signs_applies_revocations_removes_only_own_fields_and_is_idempotent() {
    let (h, mut ap, mut agent, g1) = with_grant().await;
    // a second, narrower grant to be revoked in the vault
    let Response::AccessGranted { grant_id: g2, .. } = agent
        .access_approved(
            &mut ap,
            LOGIN,
            "API=field:api_key",
            GrantDuration::For(3600),
        )
        .await
    else {
        panic!()
    };
    let foreign = Uuid::new_v4();
    make_legacy(&h, &[(g1, "active"), (g2, "revoked")], foreign);
    h.daemon.reopen_grant_keys("alice").await;

    let store = h.daemon.store();
    assert_eq!(
        store.grant(g1).unwrap().unwrap().status,
        GrantStatus::Active
    );
    assert_eq!(
        store.grant(g2).unwrap().unwrap().status,
        GrantStatus::Revoked
    );
    assert!(store.invalid_grants().unwrap().is_empty());
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    // own fields gone, the field of another machine untouched
    let names = field_names(&h);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with(&foreign.to_string()));
    // backup, 0600, no secret values
    let backup = std::fs::read_dir(h.daemon.state_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("grants-backup-")
        })
        .expect("backup file");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        backup.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = std::fs::read_to_string(backup.path()).unwrap();
    assert!(text.contains(&g1.to_string()));
    assert!(!text.contains(sesad::accounts::secrets::PASSWORD));
    assert!(kinds(&h).contains(&AuditKind::GrantStoreMigrated));
    assert_eq!(
        store.meta_get("grant_store_v2:alice").unwrap().as_deref(),
        Some("done")
    );

    // second unlock: no migration traffic at all
    let b = backend(&h);
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    let calls = b.calls();
    let bad: Vec<_> = calls
        .iter()
        .filter(|c| !matches!(c, Call::ListItems | Call::ReadFields(..)))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    assert!(
        !calls.iter().any(|c| matches!(c, Call::AgentFields(_))),
        "no mirror scan after the migration"
    );
    assert!(served(&agent.access(LOGIN, MAP, false).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_install_never_migrates_and_leaves_foreign_fields_alone() {
    let h = H::unlocked().await;
    assert!(h.daemon.store().is_fresh_install());
    let b = backend(&h);
    // fields of other machines in the vault
    let foreign = Uuid::new_v4();
    let (n, v) = mirror_field(sesa_core::ids::GrantId::from_uuid(foreign), "active");
    futures(b.upsert_text_field(MockFactory::LOGIN_ID, &n, &v)).unwrap();
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    assert!(
        !b.calls().iter().any(|c| matches!(
            c,
            Call::AgentFields(_) | Call::Remove(..) | Call::Upsert(..)
        )),
        "{:?}",
        b.calls()
    );
    assert_eq!(field_names(&h).len(), 1);
    assert_eq!(
        h.daemon
            .store()
            .meta_get("grant_store_v2:alice")
            .unwrap()
            .as_deref(),
        Some("done")
    );
    assert!(!kinds(&h).contains(&AuditKind::GrantStoreMigrated));
    assert!(
        !std::fs::read_dir(h.daemon.state_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with("grants-backup-"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_migration_resumes_without_rescanning_cleaned_items() {
    let (h, _ap, _agent, g1) = with_grant().await;
    make_legacy(&h, &[(g1, "active")], Uuid::new_v4());
    // state after an interrupted run: signed marker, this item already cleaned
    let b = backend(&h);
    futures(b.update_item(
        key_item(&b),
        sesa_backend::UpdateItem {
            set_fields: vec![sesa_core::secret::CustomFieldSpec {
                name: marker_name(&h),
                value: "signed:2026-01-01T00:00:00Z".into(),
                kind: Default::default(),
            }],
            ..Default::default()
        },
    ))
    .unwrap();
    h.daemon.store().sign_unsigned("alice").unwrap_or_default();
    h.daemon
        .store()
        .meta_set(
            "grant_store_v2_cleaned:alice",
            &format!("[\"{}\"]", MockFactory::LOGIN_ID),
        )
        .unwrap();
    // keys are loaded (rows signed above need them): reopen drops and reloads
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    assert!(
        !b.calls().iter().any(|c| matches!(c, Call::AgentFields(_))),
        "{:?}",
        b.calls()
    );
    assert_eq!(
        h.daemon
            .store()
            .meta_get("grant_store_v2:alice")
            .unwrap()
            .as_deref(),
        Some("done")
    );
}

// ---- rotation ----

fn slot(k: &SigningKey) -> String {
    format!(
        "{}:{}",
        k.id,
        base64::engine::general_purpose::STANDARD.encode(k.bytes())
    )
}

fn key_ids(h: &H) -> Vec<String> {
    let mut v = h.daemon.store().key_ids_in_use("alice").unwrap();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn rekey_resigns_everything_and_keeps_the_previous_key() {
    let (h, mut ap, mut agent, _id) = with_grant().await;
    let b = backend(&h);
    let item = key_item(&b);
    let old = b.custom_value(item, "grant_key").unwrap();
    let r = ap
        .call(Request::GrantsRekey {
            account: Some(alice()),
            drop_previous: false,
        })
        .await;
    let Response::GrantsRekeyed { result } = r else {
        panic!("{r:?}")
    };
    assert_eq!(result.accounts.len(), 1);
    assert_eq!(result.accounts[0].resigned, 1);
    let new = b.custom_value(item, "grant_key").unwrap();
    assert_ne!(old, new);
    assert_eq!(b.custom_value(item, "grant_prev_key").unwrap(), old);
    assert_eq!(
        b.custom_value(item, "grant_next_key").unwrap_or_default(),
        ""
    );
    assert_eq!(key_ids(&h), vec![new.split(':').next().unwrap().to_owned()]);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    assert!(kinds(&h).contains(&AuditKind::GrantKeyRotated));
    // the audit log never holds key material
    assert!(!format!("{:?}", h.daemon.audit_tail(500)).contains(&new[17..]));
    // dropping the previous key
    let r = ap
        .call(Request::GrantsRekey {
            account: Some(alice()),
            drop_previous: true,
        })
        .await;
    assert!(matches!(r, Response::GrantsRekeyed { .. }));
    assert_eq!(
        b.custom_value(item, "grant_prev_key").unwrap_or_default(),
        ""
    );
    assert!(served(&agent.access(LOGIN, MAP, false).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_rotation_is_finished_at_every_step() {
    for step in 1..=3 {
        let (h, _ap, mut agent, _id) = with_grant().await;
        let b = backend(&h);
        let item = key_item(&b);
        let old = b.custom_value(item, "grant_key").unwrap();
        let new = SigningKey::generate();
        // step 1: the new key is in the vault as `next`
        futures(b.write_secret_field(
            item,
            &FieldSelector::Custom("grant_next_key".into()),
            slot(&new).into(),
        ))
        .unwrap();
        if step >= 2 {
            // step 2: the store was re-signed with the new key
            let r = h.daemon.store().resign_account("alice", &new).unwrap();
            assert_eq!(r.signed, 1);
        }
        if step >= 3 {
            // step 3 half done: previous written, current not yet replaced
            futures(b.write_secret_field(
                item,
                &FieldSelector::Custom("grant_prev_key".into()),
                old.clone().into(),
            ))
            .unwrap();
        }
        h.daemon.reopen_grant_keys("alice").await;
        assert_eq!(
            b.custom_value(item, "grant_key").unwrap(),
            slot(&new),
            "step {step}"
        );
        assert_eq!(
            b.custom_value(item, "grant_prev_key").unwrap(),
            old,
            "step {step}"
        );
        assert_eq!(
            b.custom_value(item, "grant_next_key").unwrap_or_default(),
            ""
        );
        assert_eq!(key_ids(&h), vec![new.id.clone()], "step {step}");
        assert!(
            served(&agent.access(LOGIN, MAP, false).await),
            "step {step}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rotation_does_not_launder_a_tampered_row() {
    let (h, mut ap, mut agent, _id) = with_grant().await;
    db(&h)
        .execute(
            "UPDATE grants SET data = replace(data, '\"once\":false', '\"once\":true')",
            [],
        )
        .unwrap();
    let r = ap
        .call(Request::GrantsRekey {
            account: Some(alice()),
            drop_previous: false,
        })
        .await;
    let Response::GrantsRekeyed { result } = r else {
        panic!("{r:?}")
    };
    assert_eq!(result.accounts[0].skipped, 1);
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn deprecated_mirror_config_still_loads_and_nothing_is_written_to_the_vault() {
    let cfg = format!("{BASE_CONFIG}\n[mirror]\nenabled = true\non_revoke = \"remove\"\n");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await;
    assert!(h.daemon.config().deprecation_warnings().len() == 1);
    assert!(field_names(&h).is_empty(), "the vault item is not written");
    assert_eq!(backend(&h).status().await, BackendStatus::Unlocked);
}
