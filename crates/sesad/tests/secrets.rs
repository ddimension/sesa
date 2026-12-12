//! Agent-created secrets and the inbox (P2.7a) against the mock backend.

mod common;

use common::*;
use sesa_backend::VaultBackend;
use sesa_core::ids::{AccountId, SecretId};
use sesa_core::model::{AuditKind, GrantStatus};
use sesa_core::policy::GrantRejection;
use sesa_core::secret::{
    CustomFieldKind, CustomFieldSpec, GenSpec, NewItemKind, NewItemSpec, PlacementHints,
    SecretFieldDoc, SecretOrigin, SecretTarget,
};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use sesad::accounts::{MockFactory, secrets};

const LOGIN: &str = "vw://home/alice/personal/demo-login";

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn spec(name: &str) -> NewItemSpec {
    NewItemSpec {
        name: name.into(),
        kind: NewItemKind::Login,
        username: Some("admin".into()),
        uris: vec![],
        notes: None,
        fields: vec![CustomFieldSpec {
            name: "site".into(),
            value: "dc1".into(),
            kind: CustomFieldKind::Text,
        }],
        hints: PlacementHints::default(),
    }
}

fn new_target(name: &str, field: &str) -> SecretTarget {
    SecretTarget::New {
        item: spec(name),
        field: field.into(),
    }
}

async fn create(
    agent: &mut Client,
    target: SecretTarget,
    generate: Option<GenSpec>,
    value: Option<&str>,
    captured: bool,
) -> Response {
    agent
        .call(Request::CreateSecret {
            target,
            generate,
            value: value.map(SecretValue::new),
            captured,
            purpose: "integration test".into(),
        })
        .await
}

fn created(r: &Response) -> (SecretId, sesa_core::ids::GrantId) {
    match r {
        Response::SecretCreated {
            secret_id,
            grant_id,
            ..
        } => (*secret_id, *grant_id),
        other => panic!("expected secret_created, got {other:?}"),
    }
}

fn vals(r: &Response) -> Vec<(String, String)> {
    match r {
        Response::AccessGranted { values, .. } => values
            .iter()
            .map(|(t, v)| (t.clone(), v.expose().to_owned()))
            .collect(),
        other => panic!("expected access_granted, got {other:?}"),
    }
}

fn is_error(r: &Response, code: ErrorCode) -> bool {
    matches!(r, Response::Error { code: c, .. } if *c == code)
}

fn gpw() -> Option<GenSpec> {
    Some(GenSpec::default())
}

async fn inbox(ap: &mut Client) -> Vec<InboxEntry> {
    match ap.call(Request::InboxList).await {
        Response::Inbox { entries } => entries,
        other => panic!("{other:?}"),
    }
}

/// The generated value as stored in the mock vault (test-only peek).
fn stored(b: &sesa_backend::mock::MockBackend, item: uuid::Uuid, sel: &FieldSelector) -> String {
    b.value_of(item, sel).expect("value stored")
}

#[tokio::test(flavor = "multi_thread")]
async fn create_use_place_new_item() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let org = b.add_org("acme");
    let col = b.add_collection(org, "network", true);
    let folder = b.add_folder("infra");
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;

    let r = create(
        &mut agent,
        new_target("switch admin", "password"),
        gpw(),
        None,
        false,
    )
    .await;
    let (sid, gid) = created(&r);
    let Response::SecretCreated {
        status,
        origin,
        selector,
        ..
    } = &r
    else {
        unreachable!()
    };
    assert_eq!(*status, SecretStatus::Inbox);
    assert_eq!(*origin, SecretOrigin::Generated);
    assert_eq!(selector, "password");
    assert!(matches!(
        ap.event_where(|e| matches!(e, Event::InboxChanged)).await,
        Event::InboxChanged
    ));

    // inbox cipher in the folder "sesa inbox" with the meta fields
    let folders = b.list_folders().await.unwrap();
    let inbox_folder = folders.iter().find(|f| f.name == "sesa inbox").unwrap().id;
    let item = b
        .item_ids()
        .into_iter()
        .find(|i| b.item_name(*i).as_deref() == Some("switch admin"))
        .unwrap();
    assert_eq!(b.item_folder(item), Some(inbox_folder));
    let line = b.custom_value(item, "sesa_secret_id").unwrap();
    assert!(line.contains(&format!("{sid}: password")));
    assert!(line.contains("origin: generated"));
    assert!(b.custom_value(item, "sesa_inbox").is_some());
    let value = stored(&b, item, &FieldSelector::Password);
    assert_eq!(value.len(), 24);

    // the agent never sees the value in create/list answers or the audit log
    let list = agent.call(Request::ListSecrets).await;
    let Response::Secrets { secrets: s } = &list else {
        panic!("{list:?}")
    };
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].status, SecretStatus::Inbox);
    for text in [
        serde_json::to_string(&r).unwrap(),
        serde_json::to_string(&list).unwrap(),
        serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap(),
    ] {
        assert!(!text.contains(&value), "value leaked");
    }

    // usable at once: by grant id and by secret id
    let by_grant = vals(&agent.access_grant(gid, None, true).await);
    assert_eq!(by_grant.len(), 1);
    assert_eq!(by_grant[0].1, value);
    let by_secret = vals(&agent.access(&format!("secret:{sid}"), "PW", true).await);
    assert_eq!(by_secret, vec![("PW".to_owned(), value.clone())]);

    // approver sees the entry
    let entries = inbox(&mut ap).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].secret.status, SecretStatus::Inbox);
    assert_eq!(entries[0].proposal.as_ref().unwrap().name, "switch admin");
    assert_eq!(entries[0].secret.origin, Some(SecretOrigin::Generated));
    let Response::Placements { accounts } =
        ap.call(Request::PlacementOptions { account: None }).await
    else {
        panic!()
    };
    assert_eq!(accounts[0].orgs[0].name, "acme");
    assert_eq!(accounts[0].collections[0].name, "network");

    // an agent may not place; an unknown collection is rejected
    assert!(is_error(
        &agent.call(Request::InboxList).await,
        ErrorCode::Forbidden
    ));
    let bad_place = ap
        .call(Request::InboxPlace {
            secret_id: sid,
            placement: Placement {
                org: Some("acme".into()),
                collections: vec!["nope".into()],
                ..Default::default()
            },
        })
        .await;
    assert!(is_error(&bad_place, ErrorCode::BadRequest), "{bad_place:?}");

    // place into org + collection + folder, with an edit
    let placed = ap
        .call(Request::InboxPlace {
            secret_id: sid,
            placement: Placement {
                org: Some("acme".into()),
                collections: vec!["network".into()],
                folder: Some("infra".into()),
                edits: ItemEdits {
                    name: Some("sw1 admin".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        })
        .await;
    let Response::Placed {
        item_id, item_name, ..
    } = placed
    else {
        panic!("{placed:?}")
    };
    assert_eq!(item_id, item);
    assert_eq!(item_name, "sw1 admin");
    assert_eq!(b.item_org(item), Some(org));
    assert_eq!(b.item_collections(item), vec![col]);
    assert_eq!(b.item_folder(item), Some(folder));
    assert!(b.custom_value(item, "sesa_inbox").is_none());
    assert!(b.custom_value(item, "sesa_secret_id").is_some());
    assert!(inbox(&mut ap).await.is_empty());

    // still usable by both ids
    h.daemon.flush_mirror().await;
    let again = vals(&agent.access_grant(gid, None, true).await);
    assert_eq!(again[0].1, value);
    let again = vals(&agent.access(&format!("secret:{sid}"), "PW", true).await);
    assert_eq!(again[0].1, value);
    let Response::Secrets { secrets: s } = agent.call(Request::ListSecrets).await else {
        panic!()
    };
    assert_eq!(s[0].status, SecretStatus::Placed);
    assert_eq!(s[0].item_name, "sw1 admin");

    let audit = h.daemon.audit_tail(1000);
    assert!(audit.iter().any(|e| e.kind == AuditKind::SecretCreated));
    let placed_ev = audit
        .iter()
        .find(|e| e.kind == AuditKind::SecretPlaced)
        .unwrap();
    assert!(placed_ev.detail.as_deref().unwrap().contains("org=acme"));
    assert!(!serde_json::to_string(&audit).unwrap().contains(&value));
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_item_untouched_until_place() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;

    let r = create(
        &mut agent,
        SecretTarget::Existing {
            item: LOGIN.into(),
            field: "password".into(),
        },
        gpw(),
        None,
        false,
    )
    .await;
    let (sid, gid) = created(&r);
    let target = MockFactory::LOGIN_ID;
    assert_eq!(
        stored(&b, target, &FieldSelector::Password),
        secrets::PASSWORD
    );
    assert_eq!(b.password_history_len(target), 0);
    assert!(b.custom_value(target, "sesa_secret_id").is_none());

    // staged value usable
    let staged = vals(&agent.access_grant(gid, None, true).await)[0]
        .1
        .clone();
    assert_ne!(staged, secrets::PASSWORD);
    let entries = inbox(&mut ap).await;
    assert_eq!(entries[0].kind, sesa_core::secret::InboxKind::Existing);
    assert_eq!(entries[0].target.as_deref(), Some("demo-login / password"));
    assert_eq!(entries[0].secret.selector, "password");

    let placed = ap
        .call(Request::InboxPlace {
            secret_id: sid,
            placement: Placement::default(),
        })
        .await;
    assert!(
        matches!(placed, Response::Placed { item_id, .. } if item_id == target),
        "{placed:?}"
    );
    assert_eq!(stored(&b, target, &FieldSelector::Password), staged);
    assert_eq!(b.password_history_len(target), 1);
    let doc = SecretFieldDoc::parse(&b.custom_value(target, "sesa_secret_id").unwrap());
    assert_eq!(doc.get(sid).unwrap().selector, "password");
    // staging cipher is gone for good
    assert_eq!(
        b.item_ids()
            .iter()
            .filter(|i| b.item_name(**i).is_some_and(|n| n.contains(" / ")))
            .count(),
        0
    );
    h.daemon.flush_mirror().await;
    let by_grant = vals(&agent.access_grant(gid, None, true).await);
    assert_eq!(by_grant[0].1, staged);
    let by_secret = vals(&agent.access(&format!("secret:{sid}"), "X", true).await);
    assert_eq!(by_secret[0].1, staged);
}

#[tokio::test(flavor = "multi_thread")]
async fn discard_revokes_and_deletes() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid) = created(
        &create(
            &mut agent,
            new_target("tmp", "password"),
            gpw(),
            None,
            false,
        )
        .await,
    );
    let n = b.item_ids().len();
    assert_eq!(
        ap.call(Request::InboxDiscard { secret_id: sid }).await,
        Response::Ok
    );
    assert_eq!(b.item_ids().len(), n - 1);
    assert!(inbox(&mut ap).await.is_empty());
    let g = h.daemon.store().grant(gid).unwrap().unwrap();
    assert_eq!(g.status, GrantStatus::Revoked);
    assert!(matches!(
        agent.access_grant(gid, None, true).await,
        Response::GrantRejected { .. }
    ));
    assert!(
        h.daemon
            .audit_tail(100)
            .iter()
            .any(|e| e.kind == AuditKind::SecretDiscarded)
    );
    // discarding twice
    assert!(is_error(
        &ap.call(Request::InboxDiscard { secret_id: sid }).await,
        ErrorCode::NotFound
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn supplied_and_captured_are_flagged() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r1 = create(
        &mut agent,
        new_target("api a", "field:token"),
        None,
        Some("dummy-supplied-1"),
        false,
    )
    .await;
    let r2 = create(
        &mut agent,
        new_target("api b", "field:token"),
        None,
        Some("dummy-captured-1"),
        true,
    )
    .await;
    let (s1, _) = created(&r1);
    let (s2, _) = created(&r2);
    let find = |n: &str| {
        b.item_ids()
            .into_iter()
            .find(|i| b.item_name(*i).as_deref() == Some(n))
            .unwrap()
    };
    let l1 = b.custom_value(find("api a"), "sesa_secret_id").unwrap();
    assert!(l1.contains("origin: agent-supplied (seen by model)"));
    assert!(l1.contains(&format!("{s1}: field:token")));
    assert!(
        b.custom_value(find("api b"), "sesa_secret_id")
            .unwrap()
            .contains("origin: captured")
    );
    assert_eq!(
        b.value_of(find("api a"), &FieldSelector::Custom("token".into()))
            .as_deref(),
        Some("dummy-supplied-1")
    );
    let audit = h.daemon.audit_tail(100);
    let a1 = audit
        .iter()
        .find(|e| {
            e.detail
                .as_deref()
                .is_some_and(|d| d.contains(&s1.to_string()))
        })
        .unwrap();
    assert_eq!(a1.kind, AuditKind::SecretCreated);
    assert!(
        a1.detail
            .as_deref()
            .unwrap()
            .contains("agent-supplied (seen by model)")
    );
    let a2 = audit
        .iter()
        .find(|e| {
            e.detail
                .as_deref()
                .is_some_and(|d| d.contains(&s2.to_string()))
        })
        .unwrap();
    assert_eq!(a2.kind, AuditKind::SecretCaptured);
    let text = serde_json::to_string(&audit).unwrap();
    assert!(!text.contains("dummy-supplied-1") && !text.contains("dummy-captured-1"));
    // inbox shows the flag
    let entries = inbox(&mut ap).await;
    assert!(
        entries
            .iter()
            .any(|e| e.secret.origin == Some(SecretOrigin::AgentSupplied))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn validation_and_reserved_names() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // both / neither
    assert!(is_error(
        &create(
            &mut agent,
            new_target("x", "password"),
            gpw(),
            Some("v"),
            false
        )
        .await,
        ErrorCode::BadRequest
    ));
    assert!(is_error(
        &create(&mut agent, new_target("x", "password"), None, None, false).await,
        ErrorCode::BadRequest
    ));
    // reserved target fields and custom fields
    for f in ["field:agent_x", "field:sesa_secret_id", "field:SESA_INBOX"] {
        assert!(
            is_error(
                &create(&mut agent, new_target("x", f), gpw(), None, false).await,
                ErrorCode::BadRequest
            ),
            "{f}"
        );
    }
    let mut s = spec("x");
    s.fields[0].name = "sesa_secret_id".into();
    assert!(is_error(
        &create(
            &mut agent,
            SecretTarget::New {
                item: s,
                field: "password".into()
            },
            gpw(),
            None,
            false
        )
        .await,
        ErrorCode::BadRequest
    ));
    // limits
    let long = "x".repeat(sesa_core::secret::MAX_SECRET_VALUE_BYTES + 1);
    assert!(is_error(
        &create(
            &mut agent,
            new_target("x", "password"),
            None,
            Some(&long),
            false
        )
        .await,
        ErrorCode::BadRequest
    ));
    // generator bounds
    assert!(is_error(
        &create(
            &mut agent,
            new_target("x", "password"),
            Some(GenSpec::Hex { bytes: 1 }),
            None,
            false
        )
        .await,
        ErrorCode::BadRequest
    ));
    // TOTP
    assert!(is_error(
        &create(
            &mut agent,
            new_target("x", "totp"),
            None,
            Some("short"),
            false
        )
        .await,
        ErrorCode::BadRequest
    ));
    let ok = create(
        &mut agent,
        new_target("totp item", "totp"),
        None,
        Some("jbsw y3dp ehpk 3pxp"),
        false,
    )
    .await;
    created(&ok);
    let b = h.factory.backend(&alice()).unwrap();
    let item = b
        .item_ids()
        .into_iter()
        .find(|i| b.item_name(*i).as_deref() == Some("totp item"))
        .unwrap();
    assert_eq!(
        b.value_of(item, &FieldSelector::Totp).as_deref(),
        Some("JBSWY3DPEHPK3PXP")
    );
    // read-only existing target, unknown target
    assert!(is_error(
        &create(
            &mut agent,
            SecretTarget::Existing {
                item: "vw://home/alice/personal/readonly-item".into(),
                field: "password".into()
            },
            gpw(),
            None,
            false
        )
        .await,
        ErrorCode::BadRequest
    ));
    assert!(is_error(
        &create(
            &mut agent,
            SecretTarget::Existing {
                item: "vw://home/alice/personal/nope".into(),
                field: "password".into()
            },
            gpw(),
            None,
            false
        )
        .await,
        ErrorCode::NotFound
    ));
    // roles
    assert!(is_error(
        &ap.call(Request::CreateSecret {
            target: new_target("y", "password"),
            generate: gpw(),
            value: None,
            captured: false,
            purpose: String::new()
        })
        .await,
        ErrorCode::Forbidden
    ));
    assert!(is_error(
        &agent
            .call(Request::InboxDiscard {
                secret_id: SecretId::new()
            })
            .await,
        ErrorCode::Forbidden
    ));
    assert!(is_error(
        &agent
            .call(Request::InboxPlace {
                secret_id: SecretId::new(),
                placement: Placement::default()
            })
            .await,
        ErrorCode::Forbidden
    ));
    assert!(is_error(
        &agent
            .call(Request::PlacementOptions { account: None })
            .await,
        ErrorCode::Forbidden
    ));
    // the sesa_* fields are never readable through access
    let r = agent.access(LOGIN, "X=field:sesa_secret_id", true).await;
    assert!(matches!(r, Response::AccessDenied { .. }), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn open_entries_are_limited_per_agent() {
    let cfg = format!("{BASE_CONFIG}\n[inbox]\nmax_open_per_agent = 2\n");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (mut other, _) = h.pair(&mut ap, "Codex").await;
    let mut first = None;
    for i in 0..2 {
        let r = create(
            &mut agent,
            new_target(&format!("n{i}"), "password"),
            gpw(),
            None,
            false,
        )
        .await;
        first.get_or_insert(created(&r).0);
    }
    assert!(is_error(
        &create(&mut agent, new_target("n2", "password"), gpw(), None, false).await,
        ErrorCode::RateLimited
    ));
    // another agent has its own budget
    created(&create(&mut other, new_target("o0", "password"), gpw(), None, false).await);
    // placing frees a slot
    let placed = ap
        .call(Request::InboxPlace {
            secret_id: first.unwrap(),
            placement: Placement::default(),
        })
        .await;
    assert!(matches!(placed, Response::Placed { .. }), "{placed:?}");
    created(&create(&mut agent, new_target("n2", "password"), gpw(), None, false).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleted_secret_line_gives_unknown_secret() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid) = created(
        &create(
            &mut agent,
            new_target("gone", "password"),
            gpw(),
            None,
            false,
        )
        .await,
    );
    let item = b
        .item_ids()
        .into_iter()
        .find(|i| b.item_name(*i).as_deref() == Some("gone"))
        .unwrap();
    assert!(vals(&agent.access_grant(gid, None, true).await).len() == 1);
    b.external_set_field(item, "sesa_secret_id", None);
    match agent.access_grant(gid, None, true).await {
        Response::GrantRejected { code, .. } => assert_eq!(code, GrantRejection::UnknownSecret),
        other => panic!("{other:?}"),
    }
    let r = agent.access(&format!("secret:{sid}"), "X", true).await;
    assert!(
        matches!(&r, Response::AccessDenied { reason } if reason.contains("unknown secret")),
        "{r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn place_into_other_account_moves_the_item() {
    let cfg = format!(
        "{BASE_CONFIG}\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"bob@home.example\"\nauth = \"password\"\n"
    );
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let a = h.factory.backend(&alice()).unwrap();
    let bob = h.factory.backend(&AccountId::from("bob")).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid) = created(
        &create(
            &mut agent,
            new_target("moved", "password"),
            gpw(),
            None,
            false,
        )
        .await,
    );
    let src = a
        .item_ids()
        .into_iter()
        .find(|i| a.item_name(*i).as_deref() == Some("moved"))
        .unwrap();
    let value = stored(&a, src, &FieldSelector::Password);
    let placed = ap
        .call(Request::InboxPlace {
            secret_id: sid,
            placement: Placement {
                account: Some(AccountId::from("bob")),
                ..Default::default()
            },
        })
        .await;
    let Response::Placed {
        account, item_id, ..
    } = placed
    else {
        panic!("{placed:?}")
    };
    assert_eq!(account, AccountId::from("bob"));
    assert!(!a.has_item(src));
    assert_eq!(stored(&bob, item_id, &FieldSelector::Password), value);
    assert!(bob.custom_value(item_id, "sesa_inbox").is_none());
    h.daemon.flush_mirror().await;
    let r = vals(&agent.access_grant(gid, None, true).await);
    assert_eq!(r[0].1, value);
}
