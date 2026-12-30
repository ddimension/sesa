//! Signed local grant store (ADR 0039): signing, tamper detection, migration of the old vault
//! mirror, rotation. Mock backend, dummy data only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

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

const fn served(r: &Response) -> bool {
    matches!(r, Response::AccessGranted { .. })
}

/// A started daemon with one approved grant (agent `Claude`).
async fn with_grant() -> (H, Client, Client, sesa_core::ids::GrantId) {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessGranted { grant_id, .. } =
        agent.access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600)).await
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
    assert!(b.custom_value(item, "grant_key").is_some_and(|v| v.len() > 40));
    assert_eq!(
        b.item_folder(item),
        b.folders_snapshot().iter().find(|f| f.name == "sesa").map(|f| f.id)
    );
    assert!(b.item_org(item).is_none());
    // hidden from everything agents can reach
    let _ = &mut agent;
    let entry = h.daemon.accounts().get(&alice()).unwrap();
    assert!(!entry.backend.list_items().await.unwrap().iter().any(|i| i.name == KEY_ITEM));
    assert!(matches!(
        entry.backend.read_fields(item, &[FieldSelector::Custom("grant_key".into())]).await,
        Err(sesa_backend::BackendError::NotFound)
    ));
    // the row carries a MAC and the key id
    let (mac, kid): (String, String) = db(&h)
        .query_row("SELECT mac, key_id FROM grants WHERE id = ?1", [id.to_string()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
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
        ("key id swap", "UPDATE grants SET key_id = '0000000000000000'"),
        ("unsigned", "UPDATE grants SET mac = NULL, key_id = NULL"),
        ("agent column", "UPDATE grants SET agent_id = 'other'"),
        ("mac flip", "UPDATE grants SET mac = replace(mac, substr(mac,1,1), 'x')"),
    ] {
        let (h, mut ap, mut agent, _id) = with_grant().await;
        assert!(served(&agent.access(LOGIN, MAP, false).await), "{name}");
        let n = db(&h).execute(sql, []).unwrap();
        assert_eq!(n, 1, "{name}");
        // not served: a new approval is needed
        assert!(
            matches!(agent.access(LOGIN, MAP, false).await, Response::AccessPending { .. }),
            "{name}"
        );
        assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1, "{name}");
        h.daemon.sweep_now().await;
        h.daemon.sweep_now().await;
        let n = kinds(&h).iter().filter(|k| **k == AuditKind::GrantSignatureInvalid).count();
        assert_eq!(n, 1, "{name}: audited exactly once");
        // the status report shows the problem
        let report = report(&mut ap).await;
        assert_eq!(report.accounts[0].grant_store.invalid, 1, "{name}");
        assert_eq!(report.accounts[0].grant_store.state, "ready");
    }
}

/// An ssh command that no glob can express: several lines, `*`, longer than a pattern may be.
fn long_ssh_command() -> String {
    format!(
        "ssh root@192.0.2.1 set -e\ncp *.tmpl /etc/x/env\necho \"* * * * * /etc/x/update.sh\" >> \
         /etc/crontabs/root\n# {}",
        "x".repeat(600)
    )
}

/// Requests `cmd`, approves it once without a pattern and returns the request and grant id.
async fn approve_once_exact(
    ap: &mut Client,
    agent: &mut Client,
    cmd: &str,
) -> (sesa_core::ids::RequestId, sesa_core::ids::GrantId) {
    let r = agent.access_cmd(LOGIN, MAP, cmd).await;
    let Response::AccessPending { request_id } = r else { panic!("{r:?}") };
    let r = ap.decide_raw(request_id, true, GrantDuration::For(3600), Some(3600), None, None).await;
    assert!(
        matches!(&r, Response::Error { code: ErrorCode::BadRequest, .. }),
        "remembered without a pattern: {r:?}"
    );
    ap.decide(request_id, true, GrantDuration::Once, Some(3600)).await;
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else { panic!() };
    let g = grants
        .iter()
        .find(|g| g.status == GrantStatus::Active && g.command_exact.as_deref() == Some(cmd))
        .expect("grant bound to the exact command");
    assert_eq!(g.command_pattern, None);
    assert!(g.once);
    (request_id, g.id)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_once_ssh_approval_without_pattern_serves_exactly_that_command_once() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let cmd = long_ssh_command();
    let (_, id) = approve_once_exact(&mut ap, &mut agent, &cmd).await;
    for other in [cmd.replace("*.tmpl", "a.tmpl"), "ssh root@192.0.2.1 id".to_owned()] {
        let r = agent.access_grant(id, Some(&other), false).await;
        assert!(!served(&r), "{r:?}");
    }
    let r = agent.access_grant(id, Some(&cmd), false).await;
    assert!(served(&r), "{r:?}");
    let r = agent.access_grant(id, Some(&cmd), false).await;
    assert!(!served(&r), "consumed: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exact_command_grant_is_signed_and_cannot_be_remembered_by_an_edit() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let cmd = long_ssh_command();
    let (_, id) = approve_once_exact(&mut ap, &mut agent, &cmd).await;
    let edit = |expires, command_pattern| Request::UpdateGrant {
        grant_id: id,
        changes: GrantChanges { expires, command_pattern, ..Default::default() },
    };
    let r = ap.call(edit(Some(GrantDuration::For(3600)), None)).await;
    assert!(matches!(&r, Response::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
    let r = ap
        .call(edit(Some(GrantDuration::For(3600)), Some(Some("ssh root@192.0.2.1 *".into()))))
        .await;
    let Response::GrantUpdated { grant } = r else { panic!("{r:?}") };
    assert_eq!(grant.command_exact, None);
    assert!(!grant.once);
    // the field is covered by the row's MAC
    let (_, _) = approve_once_exact(&mut ap, &mut agent, "ssh root@192.0.2.2 uptime").await;
    let n = db(&h)
        .execute(
            "UPDATE grants SET data = replace(data, '192.0.2.2 uptime', '192.0.2.2 reboot')",
            [],
        )
        .unwrap();
    assert!(n >= 1);
    let r = agent.access_cmd(LOGIN, MAP, "ssh root@192.0.2.2 reboot").await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn grants_of_one_account_do_not_verify_with_the_key_of_another() {
    let cfg = format!(
        "{BASE_CONFIG}\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"b@x\"\nauth = \"password\"\n"
    );
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent.access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600)).await;
    let ka = h.factory.backend(&alice()).unwrap();
    let kb = h.factory.backend(&AccountId::from("bob")).unwrap();
    assert_ne!(
        ka.custom_value(key_item(&ka), "grant_key"),
        kb.custom_value(key_item(&kb), "grant_key")
    );
    // move the row to bob's account: bob's key does not verify it
    db(&h).execute("UPDATE grants SET account = 'bob'", []).unwrap();
    let inv = h.daemon.store().invalid_grants().unwrap();
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].account, "bob");
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_account_grants_are_not_served_and_come_back_with_the_key() {
    let (h, mut ap, mut agent, _id) = with_grant().await;
    assert_eq!(ap.call(Request::Lock { account: None }).await, Response::Ok);
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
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
    // a forbidden creation is not retried by the sweeper, even after the permission is there
    b.set_deny_create(false);
    b.clear_calls();
    dir_h.daemon.sweep_now().await;
    assert!(!dir_h.daemon.store().has_keys("alice"));
    assert!(b.calls().iter().all(|c| !matches!(c, Call::CreateItem(_))));
    // the next unlock tries again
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
/// `key_exists = false`: the key item is gone too, so the next unlock is the run that creates it
/// (the first machine to upgrade); `true`: another machine created it already.
#[expect(clippy::many_single_char_names, reason = "short names for test fixtures")]
fn make_legacy(h: &H, grants: &[(sesa_core::ids::GrantId, &str)], foreign: Uuid, key_exists: bool) {
    let b = backend(h);
    for (g, status) in grants {
        let (n, v) = mirror_field(*g, status);
        futures(b.upsert_text_field(MockFactory::LOGIN_ID, &n, &v)).unwrap();
    }
    let (n, v) = mirror_field(sesa_core::ids::GrantId::from_uuid(foreign), "active");
    futures(b.upsert_text_field(MockFactory::LOGIN_ID, &n, &v)).unwrap();
    let c = db(h);
    c.execute("UPDATE grants SET mac = NULL, key_id = NULL", []).unwrap();
    c.execute("DELETE FROM meta WHERE key LIKE 'grant_store_v2%' OR key = 'fresh_install'", [])
        .unwrap();
    if key_exists {
        futures(b.update_item(
            key_item(&b),
            sesa_backend::UpdateItem {
                set_fields: vec![sesa_core::secret::CustomFieldSpec {
                    name: marker_name(h),
                    value: String::new(),
                    kind: sesa_core::secret::CustomFieldKind::default(),
                }],
                ..Default::default()
            },
        ))
        .unwrap();
    } else {
        b.external_delete(key_item(&b));
    }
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
    let Response::AccessGranted { grant_id: g2, .. } =
        agent.access_approved(&mut ap, LOGIN, "API=field:api_key", GrantDuration::For(3600)).await
    else {
        panic!()
    };
    let foreign = Uuid::new_v4();
    make_legacy(&h, &[(g1, "active"), (g2, "revoked")], foreign, false);
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;

    let store = h.daemon.store();
    assert_eq!(store.grant(g1).unwrap().unwrap().status, GrantStatus::Active);
    assert_eq!(store.grant(g2).unwrap().unwrap().status, GrantStatus::Revoked);
    assert_eq!(store.invalid_grants().unwrap(), [] as [sesad::store::InvalidGrant; 0]);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    // own fields gone, the field of another machine untouched
    let names = field_names(&h);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with(&foreign.to_string()));
    // backup, 0600, no secret values
    let backup = std::fs::read_dir(h.daemon.state_dir())
        .unwrap()
        .filter_map(std::result::Result::ok)
        .find(|e| e.file_name().to_string_lossy().starts_with("grants-backup-"))
        .expect("backup file");
    // Unix only: file modes and socket files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(backup.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let text = std::fs::read_to_string(backup.path()).unwrap();
    assert!(text.contains(&g1.to_string()));
    assert!(!text.contains(sesad::accounts::secrets::PASSWORD));
    assert!(kinds(&h).contains(&AuditKind::GrantStoreMigrated));
    assert_eq!(store.meta_get("grant_store_v2:alice").unwrap().as_deref(), Some("done"));

    // second unlock: no migration traffic at all
    let b = backend(&h);
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    let calls = b.calls();
    let bad: Vec<_> = calls
        .iter()
        // the revocation applied from the old mirror is written to the key item's list once
        .filter(|c| {
            !matches!(c, Call::ListItems | Call::ReadFields(..))
                && !matches!(c, Call::WriteSecret(_, f) if f == "field:grant_revoked")
        })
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
        !b.calls()
            .iter()
            .any(|c| matches!(c, Call::AgentFields(_) | Call::Remove(..) | Call::Upsert(..))),
        "{:?}",
        b.calls()
    );
    assert_eq!(field_names(&h).len(), 1);
    assert_eq!(h.daemon.store().meta_get("grant_store_v2:alice").unwrap().as_deref(), Some("done"));
    assert!(!kinds(&h).contains(&AuditKind::GrantStoreMigrated));
    assert!(
        !std::fs::read_dir(h.daemon.state_dir())
            .unwrap()
            .filter_map(std::result::Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with("grants-backup-"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unlock_runs_the_migration_step_even_if_the_sweeper_loaded_the_keys_first() {
    let h = H::unlocked().await;
    let flag = "grant_store_v2:alice";
    // state of an unlock whose hook has not run yet: flag not set, keys not loaded
    h.daemon.store().meta_set(flag, "").unwrap();
    h.daemon.drop_grant_keys("alice");
    h.daemon.sweep_now().await;
    assert!(h.daemon.store().has_keys("alice"), "the sweeper loads the keys");
    assert_eq!(
        h.daemon.store().meta_get(flag).unwrap().as_deref(),
        Some(""),
        "the sweeper never runs the migration step"
    );
    h.daemon.open_grant_keys("alice").await;
    assert_eq!(
        h.daemon.store().meta_get(flag).unwrap().as_deref(),
        Some("done"),
        "the unlock hook still runs it"
    );
    assert!(!kinds(&h).contains(&AuditKind::GrantStoreMigrated));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_cleanup_without_outstanding_marker_sets_the_flag() {
    let h = H::unlocked().await;
    let flag = "grant_store_v2:alice";
    // crash between "cleanup finished" and the marker write: nothing outstanding, no flag
    let st = h.daemon.store();
    st.meta_set(flag, "").unwrap();
    st.meta_set("grant_store_v2_cleanup_wanted:alice", "0").unwrap();
    st.meta_set("grant_store_v2_marker_pending:alice", "").unwrap();
    let b = backend(&h);
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    assert_eq!(st.meta_get(flag).unwrap().as_deref(), Some("done"));
    assert!(
        !b.calls().iter().any(|c| matches!(c, Call::AgentFields(_) | Call::Remove(..))),
        "no scan: {:?}",
        b.calls()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_migration_resumes_without_rescanning_cleaned_items() {
    let (h, _ap, _agent, g1) = with_grant().await;
    make_legacy(&h, &[(g1, "active")], Uuid::new_v4(), true);
    // state after an interrupted run: signed marker, this item already cleaned
    let b = backend(&h);
    futures(b.update_item(
        key_item(&b),
        sesa_backend::UpdateItem {
            set_fields: vec![sesa_core::secret::CustomFieldSpec {
                name: marker_name(&h),
                value: "signed:2026-01-01T00:00:00Z".into(),
                kind: sesa_core::secret::CustomFieldKind::default(),
            }],
            ..Default::default()
        },
    ))
    .unwrap();
    h.daemon.store().sign_unsigned("alice", None).unwrap();
    h.daemon
        .store()
        .meta_set("grant_store_v2_cleaned:alice", &format!("[\"{}\"]", MockFactory::LOGIN_ID))
        .unwrap();
    // keys are loaded (rows signed above need them): reopen drops and reloads
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert!(!b.calls().iter().any(|c| matches!(c, Call::AgentFields(_))), "{:?}", b.calls());
    assert_eq!(h.daemon.store().meta_get("grant_store_v2:alice").unwrap().as_deref(), Some("done"));
}

// ---- rotation ----

fn slot(k: &SigningKey) -> String {
    format!("{}:{}", k.id, base64::engine::general_purpose::STANDARD.encode(k.bytes()))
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
    let r = ap.call(Request::GrantsRekey { account: Some(alice()), drop_previous: false }).await;
    let Response::GrantsRekeyed { result } = r else { panic!("{r:?}") };
    assert_eq!(result.accounts.len(), 1);
    assert_eq!(result.accounts[0].resigned, 1);
    let new = b.custom_value(item, "grant_key").unwrap();
    assert_ne!(old, new);
    assert_eq!(b.custom_value(item, "grant_prev_key").unwrap(), old);
    assert_eq!(b.custom_value(item, "grant_next_key").unwrap_or_default(), "");
    assert_eq!(key_ids(&h), vec![new.split(':').next().unwrap().to_owned()]);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    assert!(kinds(&h).contains(&AuditKind::GrantKeyRotated));
    // the audit log never holds key material
    assert!(!format!("{:?}", h.daemon.audit_tail(500)).contains(&new[17..]));
    // dropping the previous key
    let r = ap.call(Request::GrantsRekey { account: Some(alice()), drop_previous: true }).await;
    assert!(matches!(r, Response::GrantsRekeyed { .. }));
    assert_eq!(b.custom_value(item, "grant_prev_key").unwrap_or_default(), "");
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
        assert_eq!(b.custom_value(item, "grant_key").unwrap(), slot(&new), "step {step}");
        assert_eq!(b.custom_value(item, "grant_prev_key").unwrap(), old, "step {step}");
        assert_eq!(b.custom_value(item, "grant_next_key").unwrap_or_default(), "");
        assert_eq!(key_ids(&h), vec![new.id.clone()], "step {step}");
        assert!(served(&agent.access(LOGIN, MAP, false).await), "step {step}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rotation_does_not_launder_a_tampered_row() {
    let (h, mut ap, mut agent, _id) = with_grant().await;
    db(&h)
        .execute("UPDATE grants SET data = replace(data, '\"once\":false', '\"once\":true')", [])
        .unwrap();
    let r = ap.call(Request::GrantsRekey { account: Some(alice()), drop_previous: false }).await;
    let Response::GrantsRekeyed { result } = r else { panic!("{r:?}") };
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
    agent.access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600)).await;
    assert_eq!(h.daemon.config().deprecation_warnings().len(), 1);
    assert!(field_names(&h).is_empty(), "the vault item is not written");
    assert_eq!(backend(&h).status().await, BackendStatus::Unlocked);
}

// ---- review fixes: trust on upgrade, reserved names, agent binding, replay, cleanup ----

fn count_backups(h: &H) -> usize {
    std::fs::read_dir(h.daemon.state_dir())
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("grants-backup-"))
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn second_machine_upgrade_needs_an_explicit_adoption() {
    let (h, mut ap, mut agent, g1) = with_grant().await;
    // The key item exists (another machine made it); this machine's rows are unsigned.
    make_legacy(&h, &[(g1, "active")], Uuid::new_v4(), true);
    let b = backend(&h);
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    // no mirror scan, nothing removed from the vault yet
    assert!(!b.calls().iter().any(|c| matches!(c, Call::AgentFields(_))), "{:?}", b.calls());
    assert_eq!(field_names(&h).len(), 2);
    let r = report(&mut ap).await;
    assert_eq!(r.accounts[0].grant_store.unsigned, 1);

    // Local writes cannot re-trigger the trust on upgrade: change flags, insert more unsigned
    // rows, reopen: still not signed.
    db(&h).execute("DELETE FROM meta WHERE key LIKE 'grant_store_v2%'", []).unwrap();
    db(&h)
        .execute(
            "INSERT INTO grants (id, agent_id, account, item_id, status, data, mac, key_id)
             SELECT 'planted', agent_id, account, item_id, status, data, NULL, NULL FROM grants LIMIT 1",
            [],
        )
        .unwrap();
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 2);
    db(&h).execute("DELETE FROM grants WHERE id = 'planted'", []).unwrap();

    // The approver lists, then adopts; an agent cannot.
    let r = ap.call(Request::GrantsAdopt { account: Some(alice()), rows: None }).await;
    let Response::GrantsAdopted { report: list } = r else { panic!("{r:?}") };
    assert_eq!(list.rows.len(), 1);
    assert_eq!(list.adopted, 0);
    assert_eq!(list.rows[0].id, g1);
    assert_eq!(list.rows[0].agent, "Claude");
    assert_eq!(list.rows[0].agent_auth, "bearer");
    assert!(list.rows[0].fields.iter().any(|f| f == "password"));
    assert_eq!(list.rows[0].kind, "secret");
    assert_ne!(list.rows[0].output_mode, "");
    assert_eq!(list.rows[0].digest.len(), 64);
    // the item name is the vault's, not the one stored in the row
    assert_eq!(list.rows[0].item, "demo-login");
    db(&h)
        .execute(
            "UPDATE grants SET data = replace(data, '\"display_name\":\"demo-login\"', '\"display_name\":\"harmless\"')",
            [],
        )
        .unwrap();
    let Response::GrantsAdopted { report: relist } =
        ap.call(Request::GrantsAdopt { account: Some(alice()), rows: None }).await
    else {
        panic!()
    };
    assert_eq!(relist.rows[0].item, "demo-login", "name resolved from the vault");
    assert_ne!(relist.rows[0].digest, list.rows[0].digest, "content changed");
    let sel = |l: &GrantsAdoptReport| {
        Some(vec![AdoptSelection { id: l.rows[0].id, digest: l.rows[0].digest.clone() }])
    };
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    assert!(matches!(
        agent.call(Request::GrantsAdopt { account: None, rows: sel(&relist) }).await,
        Response::Error { .. }
    ));
    // a row that changed after the listing is refused (digest of the old listing)
    let r = ap.call(Request::GrantsAdopt { account: Some(alice()), rows: sel(&list) }).await;
    let Response::GrantsAdopted { report: refused } = r else { panic!("{r:?}") };
    assert_eq!(refused.adopted, 0);
    assert_eq!(refused.changed, vec![g1]);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    // the digest of the current listing signs it
    let r = ap.call(Request::GrantsAdopt { account: Some(alice()), rows: sel(&relist) }).await;
    let Response::GrantsAdopted { report: done } = r else { panic!("{r:?}") };
    assert_eq!(done.adopted, 1);
    assert_eq!(done.changed, [] as [sesa_core::ids::GrantId; 0]);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    // the mirror fields of the adopted grant are removed once (best effort)
    h.daemon.wait_for_grant_cleanup().await;
    assert_eq!(field_names(&h).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn reserved_names_cannot_be_created_and_a_planted_key_item_is_not_trusted() {
    let (h, mut ap, mut agent, _id) = with_grant().await;
    let b = backend(&h);
    // create_secret with the reserved name (also trimmed, other case) is refused
    for name in ["sesa grant signing key", "  SESA Grant Signing Key  "] {
        let r = agent
            .call(Request::CreateSecret {
                target: sesa_core::secret::SecretTarget::New {
                    item: sesa_core::secret::NewItemSpec {
                        name: name.into(),
                        kind: sesa_core::secret::NewItemKind::SecureNote,
                        username: None,
                        uris: vec![],
                        notes: None,
                        fields: vec![],
                        hints: sesa_core::secret::PlacementHints::default(),
                    },
                    field: "field:grant_key".into(),
                },
                generate: Some(sesa_core::secret::GenSpec::default()),
                value: None,
                captured: false,
                source: None,
                purpose: "test".into(),
                binary: false,
            })
            .await;
        assert!(matches!(r, Response::Error { .. }), "{name}: {r:?}");
    }
    assert_eq!(
        b.item_ids().into_iter().filter(|i| b.item_name(*i).as_deref() == Some(KEY_ITEM)).count(),
        1
    );
    // a planted second item (younger, in the folder) is ignored and reported
    let genuine = key_item(&b);
    let mut planted = sesa_backend::mock::MockItem::login(KEY_ITEM, "", "");
    planted.kind = sesa_backend::ItemKind::SecureNote;
    planted.folder = b.item_folder(genuine);
    planted.created = Some(chrono::Utc::now() + chrono::Duration::days(1));
    let evil = SigningKey::generate();
    planted.custom.push(sesa_backend::mock::MockCustomField {
        name: "grant_key".into(),
        value: slot(&evil),
        hidden: true,
        boolean: false,
    });
    b.add_item(planted);
    h.daemon.reopen_grant_keys("alice").await;
    let ring = h.daemon.store().keys_of("alice").unwrap();
    assert!(ring.find(&evil.id).is_none(), "the planted key is not used");
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    let r = report(&mut ap).await;
    assert_eq!(r.accounts[0].grant_store.unexpected_key_items, 1);
    // a row signed with the planted key does not verify
    let grant = h.daemon.store().all_grants().unwrap().remove(0);
    let ring = sesad::grantsig::AccountKeys { current: Some(evil), others: vec![] };
    h.daemon.store().set_keys("alice", ring);
    assert!(h.daemon.store().put_grant(&grant).is_ok());
    h.daemon.reopen_grant_keys("alice").await;
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_authorization_material_is_bound_to_its_grants() {
    let (h, _ap, mut agent, _id) = with_grant().await;
    let ok = |h: &H| h.daemon.store().all_grants().unwrap().len();
    assert_eq!(ok(&h), 1);
    let id = h.daemon.store().agents().unwrap()[0].id.to_string();
    let sql = |q: &str| db(&h).execute(q, []).unwrap();
    // swapped token hash, bindings, project, remote trust: the grant stops verifying
    for tamper in [
        "UPDATE agents SET token_hash = 'ffff'",
        "UPDATE agents SET data = json_set(data, '$.project', '/evil')",
        "UPDATE agents SET data = json_set(data, '$.bindings.host', 'evil')",
        "UPDATE agents SET data = json_set(data, '$.remote_trust', 'personal')",
        // swapping the public key / authentication method or the relay record hijacks the
        // grants of the agent: covered by the digest of the whole record
        "UPDATE agents SET data = json_set(data, '$.auth', json('{\"ed25519\":{\"public_key\":\"AAAA\"}}'))",
        "UPDATE agents SET data = json_set(data, '$.relay', json('{\"trust\":\"personal\"}'))",
        "UPDATE agents SET data = json_set(data, '$.agent_type', 'other')",
    ] {
        let before: (String, String) = db(&h)
            .query_row("SELECT token_hash, data FROM agents WHERE id = ?1", [&id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        sql(tamper);
        assert_eq!(ok(&h), 0, "{tamper}");
        assert!(!served(&agent.access(LOGIN, MAP, false).await), "{tamper}");
        db(&h)
            .execute(
                "UPDATE agents SET token_hash = ?1, data = ?2 WHERE id = ?3",
                [&before.0, &before.1, &id],
            )
            .unwrap();
        assert_eq!(ok(&h), 1, "restored after {tamper}");
    }
    // lease, scope and display name are not part of the binding
    sql("UPDATE agents SET data = json_set(data, '$.lease_expires_at', '2099-01-01T00:00:00Z')");
    assert_eq!(ok(&h), 1);
    sql("UPDATE agents SET data = json_set(data, '$.display_name', 'Renamed')");
    assert_eq!(ok(&h), 1);
    // a lease renewal through the daemon keeps the grants valid
    h.clock.advance_secs(60);
    assert!(matches!(agent.call(Request::Renew).await, Response::Renewed { .. }));
    assert_eq!(ok(&h), 1);
    // an approver edit through the daemon re-signs the agent's grants
    let mut a = h.daemon.store().agents().unwrap().remove(0);
    a.project = Some("/home/user/project".into());
    h.daemon.store().put_agent(&a).unwrap();
    assert_eq!(ok(&h), 1);
}

fn row_dump(h: &H) -> (String, String, String, String, i64, String) {
    db(h)
        .query_row("SELECT status, data, mac, key_id, mac_ver, sig_account FROM grants", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .unwrap()
}

fn restore_row(h: &H, r: &(String, String, String, String, i64, String)) {
    db(h)
        .execute(
            "UPDATE grants SET status = ?1, data = ?2, mac = ?3, key_id = ?4, mac_ver = ?5, sig_account = ?6",
            rusqlite::params![r.0, r.1, r.2, r.3, r.4, r.5],
        )
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn replayed_rows_are_rejected_while_running_and_after_a_restart() {
    let (h, mut ap, mut agent, id) = with_grant().await;
    // an early copy of the row, then the grant is used (new MAC, same generation)
    let early = row_dump(&h);
    assert_eq!(early.4, 2);
    assert_eq!(early.5, "alice");
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    assert_eq!(ap.call(Request::Revoke { grant_id: id }).await, Response::Ok);
    let revoked = row_dump(&h);
    // (a) in memory: the early row does not come back
    restore_row(&h, &early);
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Replayed
    );
    // (b) across a restart: the revocation list in the vault holds `<id>:<min rev>:<prune>`
    restore_row(&h, &revoked);
    h.daemon.sweep_now().await;
    let b = backend(&h);
    let list = b.custom_value(key_item(&b), "grant_revoked_1").unwrap_or_default();
    assert!(b.custom_value(key_item(&b), "grant_revoked_2").is_none());
    let entries: Vec<&str> = list.split(',').filter(|e| !e.is_empty()).collect();
    assert_eq!(entries.len(), 1, "{list}");
    let parts: Vec<&str> = entries[0].splitn(3, ':').collect();
    assert_eq!(parts[0], id.as_uuid().simple().to_string());
    assert_eq!(parts[1], "1", "the revoke is generation 1");
    let day = i64::from_str_radix(parts[2], 36).unwrap();
    assert!(day * 86_400 > chrono::Utc::now().timestamp());
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    restore_row(&h, &early);
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    // the revoked row itself still shows (status revoked) once it is back
    restore_row(&h, &revoked);
    assert_eq!(h.daemon.store().grant(id).unwrap().unwrap().status, GrantStatus::Revoked);
}

#[tokio::test(flavor = "multi_thread")]
async fn narrowing_a_grant_is_not_undone_by_restoring_the_wider_row() {
    let (h, mut ap, _agent, id) = with_grant().await;
    let wide = row_dump(&h);
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: id,
            changes: GrantChanges {
                command_pattern: Some(Some("echo *".into())),
                ..Default::default()
            },
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    h.daemon.sweep_now().await;
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    restore_row(&h, &wide);
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shortened_grant_stays_protected_past_its_new_expiry() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessGranted { grant_id: id, .. } =
        agent.access_approved(&mut ap, LOGIN, MAP, GrantDuration::Unlimited).await
    else {
        panic!()
    };
    let unlimited = row_dump(&h);
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: id,
            changes: GrantChanges { expires: Some(GrantDuration::For(3600)), ..Default::default() },
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    h.daemon.sweep_now().await;
    // two hours later, after a restart: the unlimited copy is still rejected
    h.clock.advance_secs(2 * 3600);
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    restore_row(&h, &unlimited);
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Replayed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn undoing_a_narrowing_does_not_blacklist_the_grant() {
    let (h, mut ap, mut agent, id) = with_grant().await;
    let update = |c: GrantChanges| Request::UpdateGrant { grant_id: id, changes: c };
    // confirm_each_use on, then off again (widening back), through restarts
    let r =
        ap.call(update(GrantChanges { confirm_each_use: Some(true), ..Default::default() })).await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    h.daemon.sweep_now().await;
    let r =
        ap.call(update(GrantChanges { confirm_each_use: Some(false), ..Default::default() })).await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    h.daemon.sweep_now().await;
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    let g = h.daemon.store().grant(id).unwrap().expect("still valid");
    assert!(!g.confirm_each_use);
    assert_eq!(g.rev, 2);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    // use does not change the generation
    assert_eq!(h.daemon.store().grant(id).unwrap().unwrap().rev, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_list_writes_are_immediate_and_back_off_after_failures() {
    let (h, mut ap, _agent, id) = with_grant().await;
    let b = backend(&h);
    let writes = |b: &MockBackend| {
        b.calls()
            .iter()
            .filter(|c| matches!(c, Call::WriteSecrets(_, f) if f.iter().any(|n| n == "grant_revoked_1")))
            .count()
    };
    b.fail_while(Some(
        |c| matches!(c, Call::WriteSecrets(_, f) if f.iter().any(|n| n == "grant_revoked_1")),
    ));
    b.clear_calls();
    assert_eq!(ap.call(Request::Revoke { grant_id: id }).await, Response::Ok);
    // the background task tries at once ...
    for _ in 0..100 {
        if writes(&b) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(writes(&b), 1);
    // ... and the sweeper does not hammer the vault while the backoff runs
    for _ in 0..3 {
        h.daemon.sweep_now().await;
    }
    assert_eq!(writes(&b), 1);
    // the entry is effective locally meanwhile (pending list)
    let pending =
        h.daemon.store().meta_get("grant_revoked_pending:alice").unwrap().unwrap_or_default();
    assert!(pending.starts_with(&id.to_string()), "{pending}");
    // an unlock tries again (and succeeds once the vault accepts the write)
    b.fail_while(None);
    h.daemon.reopen_grant_keys("alice").await;
    assert_eq!(writes(&b), 2);
    assert!(b.custom_value(key_item(&b), "grant_revoked_1").is_some());
    assert_eq!(
        h.daemon.store().meta_get("grant_revoked_pending:alice").unwrap().unwrap_or_default(),
        ""
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_grant_row_does_not_come_back() {
    let (h, _ap, _agent, id) = with_grant().await;
    let row = row_dump(&h);
    let item_id: String = db(&h).query_row("SELECT item_id FROM grants", [], |r| r.get(0)).unwrap();
    h.daemon.store().delete_grant(id).unwrap();
    // re-insert with the original columns
    let agent_id: String = serde_json::from_str::<serde_json::Value>(&row.1).unwrap()["agent_id"]
        .as_str()
        .unwrap()
        .to_owned();
    db(&h)
        .execute(
            "INSERT INTO grants (id, agent_id, account, item_id, status, data, mac, key_id, mac_ver, sig_account)
             VALUES (?1, ?2, 'alice', ?3, ?4, ?5, ?6, ?7, 2, 'alice')",
            rusqlite::params![
                id.to_string(),
                agent_id,
                item_id,
                row.0,
                row.1,
                row.2,
                row.3
            ],
        )
        .unwrap();
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Replayed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_failure_keeps_serving_and_is_bounded() {
    let (h, _ap, mut agent, g1) = with_grant().await;
    let foreign = Uuid::new_v4();
    make_legacy(&h, &[(g1, "active")], foreign, false);
    let b = backend(&h);
    b.fail_while(Some(|c| matches!(c, Call::Remove(..) | Call::Upsert(..))));
    // attempt 1 (unlock): the grants are served at once, the failing cleanup does not matter
    h.daemon.reopen_grant_keys("alice").await;
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    h.daemon.wait_for_grant_cleanup().await;
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    assert!(h.daemon.store().has_keys("alice"));
    let flag = |h: &H| h.daemon.store().meta_get("grant_store_v2:alice").unwrap();
    assert_eq!(flag(&h), None, "not done yet");
    assert_eq!(count_backups(&h), 1);
    // the sweeper neither retries nor scans
    b.clear_calls();
    for _ in 0..3 {
        h.daemon.sweep_now().await;
    }
    h.daemon.wait_for_grant_cleanup().await;
    assert!(!b.calls().iter().any(|c| matches!(c, Call::AgentFields(_))), "{:?}", b.calls());
    // attempts 2 and 3 happen at unlocks; then it is over, whatever the outcome
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert_eq!(flag(&h), None);
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert_eq!(flag(&h).as_deref(), Some("done"));
    assert_eq!(count_backups(&h), 1, "the backup is written once");
    let migrated = h
        .daemon
        .audit_tail(500)
        .into_iter()
        .filter(|e| e.kind == AuditKind::GrantStoreMigrated)
        .collect::<Vec<_>>();
    assert_eq!(migrated.len(), 1);
    assert!(migrated[0].detail.as_deref().unwrap_or("").contains("leftover_own_fields=1"));
    // afterwards nothing touches the mirror fields again
    b.clear_calls();
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert!(!b.calls().iter().any(|c| matches!(c, Call::AgentFields(_))));
    assert!(served(&agent.access(LOGIN, MAP, false).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_rows_can_be_purged_and_revoked_by_id() {
    let (h, mut ap, mut agent, id) = with_grant().await;
    let tamper = |h: &H| {
        db(h)
            .execute(
                "UPDATE grants SET data = replace(data, '\"once\":false', '\"once\":true')",
                [],
            )
            .unwrap()
    };
    tamper(&h);
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1);
    let r = ap.call(Request::GrantsPurgeInvalid { account: None }).await;
    let Response::GrantsPurged { purged } = r else { panic!("{r:?}") };
    assert_eq!(purged.len(), 1);
    assert_eq!(purged[0].id, id.to_string());
    let n: i64 = db(&h).query_row("SELECT COUNT(*) FROM grants", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
    // `sesa revoke <id>` of an unverifiable row deletes it and says so
    let Response::AccessGranted { grant_id: g2, .. } =
        agent.access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600)).await
    else {
        panic!()
    };
    tamper(&h);
    let r = ap.call(Request::Revoke { grant_id: g2 }).await;
    let Response::GrantsPurged { purged } = r else { panic!("{r:?}") };
    assert_eq!(purged[0].id, g2.to_string());
    assert!(matches!(ap.call(Request::Revoke { grant_id: g2 }).await, Response::Error { .. }));
    // a locked account's grant: a clear error instead of "no such grant"
    let Response::AccessGranted { grant_id: g3, .. } =
        agent.access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600)).await
    else {
        panic!()
    };
    assert_eq!(ap.call(Request::Lock { account: None }).await, Response::Ok);
    let r = ap.call(Request::Revoke { grant_id: g3 }).await;
    assert!(matches!(&r, Response::Error { code: ErrorCode::Locked, .. }), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_of_a_removed_signer_account_are_reported_and_purgeable() {
    let (h, mut ap, _agent, _id) = with_grant().await;
    db(&h).execute("UPDATE grants SET sig_account = 'gone'", []).unwrap();
    let inv = h.daemon.store().invalid_grants().unwrap();
    assert_eq!(inv[0].reason, sesad::grantsig::Invalid::SignerRemoved);
    let r = report(&mut ap).await;
    assert_eq!(r.accounts[0].grant_store.signer_removed, 1);
    let r = ap.call(Request::GrantsPurgeInvalid { account: None }).await;
    assert!(matches!(r, Response::GrantsPurged { purged } if purged.len() == 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_item_in_the_vault_revokes_its_grants() {
    let (h, _ap, mut agent, id) = with_grant().await;
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    backend(&h).external_delete(MockFactory::LOGIN_ID);
    let store = h.daemon.store();
    eventually(|| store.grant(id).ok().flatten().is_some_and(|g| g.status == GrantStatus::Revoked))
        .await;
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_of_an_older_mac_format_are_invalid() {
    let (h, _ap, mut agent, _id) = with_grant().await;
    assert!(served(&agent.access(LOGIN, MAP, false).await));
    db(&h).execute("UPDATE grants SET mac_ver = NULL", []).unwrap();
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    db(&h).execute("UPDATE grants SET mac_ver = 1", []).unwrap();
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_install_never_signs_rows_it_finds_when_it_creates_the_key_item() {
    let (h, _ap, _agent, _id) = with_grant().await;
    let b = backend(&h);
    // a row written from outside before the key item exists
    db(&h).execute("UPDATE grants SET mac = NULL, key_id = NULL", []).unwrap();
    b.external_delete(key_item(&b));
    h.daemon.reopen_grant_keys("alice").await;
    assert!(h.daemon.store().has_keys("alice"), "a new key item was created");
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Unsigned
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn following_a_rotation_ignores_rows_that_do_not_verify() {
    let (h, _ap, _agent, _id) = with_grant().await;
    let rotated = |h: &H| {
        h.daemon.audit_tail(500).iter().filter(|e| e.kind == AuditKind::GrantKeyRotated).count()
    };
    let before = rotated(&h);
    db(&h).execute("UPDATE grants SET key_id = '0000000000000000'", []).unwrap();
    h.daemon.reopen_grant_keys("alice").await;
    assert_eq!(rotated(&h), before, "no re-signing, no audit entry");
    assert_eq!(h.daemon.store().invalid_grants().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_single_revocation_field_is_read_and_replaced_by_chunks() {
    let (h, mut ap, mut agent, id) = with_grant().await;
    let early = row_dump(&h);
    assert_eq!(ap.call(Request::Revoke { grant_id: id }).await, Response::Ok);
    h.daemon.sweep_now().await;
    let b = backend(&h);
    let item = key_item(&b);
    // turn the vault state into the older single-field form, with the same meaning
    let prune = chrono::Utc::now().timestamp() + 86_400 * 30;
    futures(b.write_secret_fields(
        item,
        vec![
            ("grant_revoked_1".into(), None),
            ("grant_revoked".into(), Some(format!("{id}:1:{prune}").into())),
        ],
    ))
    .unwrap();
    db(&h).execute("DELETE FROM meta WHERE key LIKE 'grant_revoked_pending%'", []).unwrap();
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    restore_row(&h, &early);
    assert!(!served(&agent.access(LOGIN, MAP, false).await));
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Replayed
    );
}

/// Puts a deleted row back with its original (validly signed) columns.
fn reinsert_row(
    h: &H,
    id: sesa_core::ids::GrantId,
    row: &(String, String, String, String, i64, String),
) {
    let c = db(h);
    let _ = c.execute("DELETE FROM grants WHERE id = ?1", [id.to_string()]);
    let agent_id: String = serde_json::from_str::<serde_json::Value>(&row.1).unwrap()["agent_id"]
        .as_str()
        .unwrap()
        .to_owned();
    c.execute(
        "INSERT INTO grants (id, agent_id, account, item_id, status, data, mac, key_id, mac_ver, sig_account)
         VALUES (?1, ?2, 'alice', ?3, ?4, ?5, ?6, ?7, 2, 'alice')",
        rusqlite::params![id.to_string(), agent_id, LOGIN_ITEM_ID(), row.0, row.1, row.2, row.3],
    )
    .unwrap();
}

#[expect(non_snake_case, reason = "named like the `LOGIN_ID` constant it stands for")]
fn LOGIN_ITEM_ID() -> String {
    MockFactory::LOGIN_ID.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_extension_that_only_changes_the_pattern_is_not_undone_by_the_old_row() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessGranted { grant_id: id, .. } =
        agent.access_approved(&mut ap, LOGIN, "DB_USER=username", GrantDuration::For(3600)).await
    else {
        panic!()
    };
    let loose = row_dump(&h);
    let Response::AccessPending { request_id } =
        agent.access(LOGIN, "DB_PASS=password", false).await
    else {
        panic!("expected a pending request")
    };
    // extend: same duration (the expiry does not narrow), but a command pattern is set
    let r = ap
        .call(Request::Decide {
            request_id,
            approve: true,
            duration: GrantDuration::For(3600),
            renew_secs: None,
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: Some("echo *".into()),
            extend_grant: Some(id),
            item: None,
            groups: Vec::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    h.daemon.sweep_now().await;
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    restore_row(&h, &loose);
    assert!(
        h.daemon.store().active_grants().unwrap().is_empty(),
        "the looser row of the older generation must stay rejected after a restart"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_revoke_of_an_unverifiable_row_survives_a_restart() {
    let (h, mut ap, _agent, id) = with_grant().await;
    let good = row_dump(&h);
    db(&h)
        .execute("UPDATE grants SET data = replace(data, '\"once\":false', '\"once\":true')", [])
        .unwrap();
    let r = ap.call(Request::Revoke { grant_id: id }).await;
    assert!(matches!(r, Response::GrantsPurged { .. }), "{r:?}");
    h.daemon.sweep_now().await;
    let b = backend(&h);
    assert!(
        b.custom_value(key_item(&b), "grant_revoked_1")
            .is_some_and(|v| v.contains(&id.as_uuid().simple().to_string())),
        "the explicit revoke is on the vault list"
    );
    h.daemon.store().forget_replay_state();
    h.daemon.reopen_grant_keys("alice").await;
    // the earlier, validly signed row is restored: any generation is below the minimum
    reinsert_row(&h, id, &good);
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Replayed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_purge_of_invalid_rows_does_not_queue_revocations() {
    let (h, mut ap, _agent, _id) = with_grant().await;
    db(&h)
        .execute("UPDATE grants SET data = replace(data, '\"once\":false', '\"once\":true')", [])
        .unwrap();
    let r = ap.call(Request::GrantsPurgeInvalid { account: None }).await;
    assert!(matches!(r, Response::GrantsPurged { .. }), "{r:?}");
    assert_eq!(report(&mut ap).await.accounts[0].grant_store.pending_revocations, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_revocation_minimum_of_any_signer_list_counts() {
    let (h, _ap, _agent, id) = with_grant().await;
    assert_eq!(h.daemon.store().active_grants().unwrap().len(), 1);
    // an entry queued under another signer account than the row's
    h.daemon.store().raise_revoked_min("other-signer", &id.to_string(), 99);
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Replayed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unflushed_revocations_are_counted_and_a_failed_flush_is_audited_per_attempt() {
    let (h, mut ap, _agent, id) = with_grant().await;
    let b = backend(&h);
    let writes = |b: &MockBackend| {
        b.calls()
            .iter()
            .filter(|c| matches!(c, Call::WriteSecrets(_, f) if f.iter().any(|n| n == "grant_revoked_1")))
            .count()
    };
    b.fail_while(Some(
        |c| matches!(c, Call::WriteSecrets(_, f) if f.iter().any(|n| n == "grant_revoked_1")),
    ));
    b.clear_calls();
    assert_eq!(ap.call(Request::Revoke { grant_id: id }).await, Response::Ok);
    for _ in 0..100 {
        if writes(&b) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    for _ in 0..3 {
        h.daemon.sweep_now().await;
    }
    assert_eq!(report(&mut ap).await.accounts[0].grant_store.pending_revocations, 1);
    let failed =
        |h: &H| kinds(h).iter().filter(|k| **k == AuditKind::GrantRevokedFlushFailed).count();
    assert_eq!(failed(&h), 1, "one event per attempt, none while the backoff runs");
    b.fail_while(None);
    h.daemon.reopen_grant_keys("alice").await;
    assert_eq!(report(&mut ap).await.accounts[0].grant_store.pending_revocations, 0);
}

fn base36(mut n: u64) -> String {
    let mut d = Vec::new();
    while n > 0 {
        d.push(char::from_digit((n % 36) as u32, 36).unwrap());
        n /= 36;
    }
    d.iter().rev().collect()
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::cast_sign_loss, reason = "the current time is after 1970")]
async fn a_flush_keeps_entries_another_machine_wrote_in_between() {
    let (h, mut ap, _agent, id) = with_grant().await;
    let b = backend(&h);
    let item = key_item(&b);
    let foreign = Uuid::new_v4();
    let days = chrono::Utc::now().timestamp() as u64 / 86_400 + 400;
    let entry = format!("{}:{}:{}", foreign.simple(), base36(3), base36(days));
    // another machine writes its entry after this daemon's last read and before its write
    b.before_next_merge(move |m| m.external_set_field(item, "grant_revoked_1", Some(&entry)));
    assert_eq!(ap.call(Request::Revoke { grant_id: id }).await, Response::Ok);
    h.daemon.sweep_now().await;
    let mut list = String::new();
    for _ in 0..100 {
        list = b.custom_value(item, "grant_revoked_1").unwrap_or_default();
        if list.contains(&id.as_uuid().simple().to_string()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(list.contains(&foreign.simple().to_string()), "{list}");
    assert!(list.contains(&id.as_uuid().simple().to_string()), "{list}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_key_item_does_not_sign_unsigned_rows_again() {
    // a machine that finished the migration earlier: the key item vanished (deleted, moved)
    let (h, _ap, _agent, g1) = with_grant().await;
    make_legacy(&h, &[(g1, "active")], Uuid::new_v4(), false);
    db(&h)
        .execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('grant_store_v2:alice', 'done')",
            [],
        )
        .unwrap();
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert!(h.daemon.store().has_keys("alice"), "a new key item was created");
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_eq!(
        h.daemon.store().invalid_grants().unwrap()[0].reason,
        sesad::grantsig::Invalid::Unsigned
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_that_carry_a_key_id_are_not_signed_over_by_a_new_key_item() {
    let (h, _ap, _agent, g1) = with_grant().await;
    make_legacy(&h, &[(g1, "active")], Uuid::new_v4(), false);
    // no local flag, but the row proves that a key existed once
    db(&h).execute("UPDATE grants SET key_id = '0000000000000000'", []).unwrap();
    h.daemon.reopen_grant_keys("alice").await;
    h.daemon.wait_for_grant_cleanup().await;
    assert_eq!(h.daemon.store().all_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    assert_ne!(h.daemon.store().invalid_grants().unwrap(), [] as [sesad::store::InvalidGrant; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_cleanup_is_not_rerun_when_only_the_marker_is_missing() {
    let (h, _ap, mut agent, _id) = with_grant().await;
    let b = backend(&h);
    db(&h)
        .execute("DELETE FROM meta WHERE key = 'grant_store_v2:alice' OR key = 'fresh_install'", [])
        .unwrap();
    db(&h)
        .execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('grant_store_v2_cleanup_wanted:alice', '0')",
            [],
        )
        .unwrap();
    b.clear_calls();
    for _ in 0..3 {
        h.daemon.reopen_grant_keys("alice").await;
        h.daemon.wait_for_grant_cleanup().await;
    }
    assert!(!b.calls().iter().any(|c| matches!(c, Call::AgentFields(_))), "{:?}", b.calls());
    assert_eq!(h.daemon.store().meta_get("grant_store_v2_cleanup_tries:alice").unwrap(), None);
    assert!(served(&agent.access(LOGIN, MAP, false).await));
}

// --- item-less (exec) grants: the signer is chosen among the unlocked accounts ---

/// Accounts `alice` (smallest id, not the default) and `bob` (default).
async fn two_accounts() -> (H, Client, Client) {
    let cfg = BASE_CONFIG.replace("default = true\n", "").clone()
        + "\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"b@x\"\nauth = \"password\"\ndefault = true\n";
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (agent, _) = h.pair(&mut ap, "Claude").await;
    (h, ap, agent)
}

const EXEC_CMD: &str = "tr -d '\\n' < secrets/ha_token";

/// Asks for a command capture and approves it with the remembered pattern.
async fn remember_exec(agent: &mut Client, ap: &mut Client) -> Response {
    let Response::AccessPending { request_id } = agent
        .call(Request::CaptureCommand {
            command: EXEC_CMD.into(),
            cwd: Some("/tmp/project".into()),
            captures: vec!["ha token".into()],
            reason: "import the token".into(),
            wait: false,
        })
        .await
    else {
        panic!()
    };
    ap.call(Request::Decide {
        request_id,
        approve: true,
        duration: GrantDuration::For(3600),
        renew_secs: None,
        mapping: None,
        bindings: None,
        note: None,
        output_mode: None,
        command_pattern: Some("tr -d * < secrets/*".into()),
        extend_grant: None,
        item: None,
        groups: Vec::default(),
        scope: None,
        relay_trust: None,
        confirm_each_use: false,
        remote_trust: None,
    })
    .await
}

fn exec_signer(h: &H) -> String {
    db(h)
        .query_row("SELECT sig_account FROM grants WHERE account = 'exec'", [], |r| r.get(0))
        .unwrap()
}

/// The revocation list of an account as written to its key item (empty if none yet).
async fn revoked_list(h: &H, account: &str) -> Option<String> {
    let b = h.factory.backend(&AccountId::from(account)).unwrap();
    for _ in 0..50 {
        if let Some(v) = key_item_opt(&b).and_then(|i| b.custom_value(i, "grant_revoked_1"))
            && !v.is_empty()
        {
            return Some(v);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    None
}

fn key_item_opt(b: &MockBackend) -> Option<Uuid> {
    b.item_ids().into_iter().find(|i| b.item_name(*i).as_deref() == Some(KEY_ITEM))
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_grant_is_signed_by_the_default_account_when_the_smallest_is_locked() {
    let (h, mut ap, mut agent) = two_accounts().await;
    h.daemon.drop_grant_keys("alice");
    assert_eq!(remember_exec(&mut agent, &mut ap).await, Response::Ok);
    assert_eq!(exec_signer(&h), "bob");
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else { panic!() };
    assert_eq!(grants.len(), 1);
    assert_eq!(h.daemon.store().active_grants().unwrap().len(), 1);
    assert_eq!(h.daemon.store().invalid_grants().unwrap(), [] as [sesad::store::InvalidGrant; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_row_keeps_its_signer_while_that_key_is_loaded() {
    let (h, mut ap, mut agent) = two_accounts().await;
    // only alice is unlocked: she signs although bob is the default
    h.daemon.drop_grant_keys("bob");
    assert_eq!(remember_exec(&mut agent, &mut ap).await, Response::Ok);
    assert_eq!(exec_signer(&h), "alice");
    // bob is back; a use rewrites the row: alice stays the signer
    h.daemon.open_grant_keys("bob").await;
    assert!(h.daemon.store().has_keys("bob"));
    let r = agent
        .call(Request::CaptureCommand {
            command: "tr -d '\\n' < secrets/other".into(),
            cwd: Some("/tmp/project".into()),
            captures: vec!["ha token".into()],
            reason: "again".into(),
            wait: true,
        })
        .await;
    assert_eq!(r, Response::Ok);
    assert_eq!(exec_signer(&h), "alice");
    assert_eq!(h.daemon.store().active_grants().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_grant_without_an_unlocked_account_is_a_clear_error() {
    let (h, mut ap, mut agent) = two_accounts().await;
    h.daemon.drop_grant_keys("alice");
    h.daemon.drop_grant_keys("bob");
    let r = remember_exec(&mut agent, &mut ap).await;
    let Response::Error { code, message } = r else { panic!("{r:?}") };
    assert_eq!(code, ErrorCode::Locked);
    assert!(message.contains("no unlocked account"), "{message}");
    assert_eq!(
        db(&h).query_row("SELECT COUNT(*) FROM grants", [], |r| r.get::<_, i64>(0)).unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_an_exec_row_queues_the_entry_for_its_signer() {
    let (h, mut ap, mut agent) = two_accounts().await;
    h.daemon.drop_grant_keys("alice");
    assert_eq!(remember_exec(&mut agent, &mut ap).await, Response::Ok);
    assert_eq!(exec_signer(&h), "bob");
    let gid = h.daemon.store().active_grants().unwrap()[0].id;
    assert_eq!(ap.call(Request::Revoke { grant_id: gid }).await, Response::Ok);
    let list = revoked_list(&h, "bob").await.expect("entry in bob's list");
    assert!(list.contains(&gid.to_string().replace('-', "")), "{list}");
    assert_eq!(h.daemon.store().active_grants().unwrap(), [] as [sesa_core::model::Grant; 0]);
    let alice = h.factory.backend(&alice()).unwrap();
    assert!(
        key_item_opt(&alice)
            .and_then(|i| alice.custom_value(i, "grant_revoked_1"))
            .is_none_or(|v| v.is_empty())
    );
}
