//! New folders and collections while placing inbox entries, and the item policy chosen at
//! placement time (I1, ADR 0020). Mock backend, dummy data only.

mod common;

use common::*;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, SecretId};
use sesa_core::item_policy::ConfirmMode;
use sesa_core::model::AuditKind;
use sesa_core::secret::{
    CustomFieldKind, CustomFieldSpec, GenSpec, NewItemKind, NewItemSpec, PlacementHints,
    SecretTarget,
};
use sesa_ipc::proto::*;
use uuid::Uuid;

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

async fn new_secret(agent: &mut Client, name: &str) -> SecretId {
    let r = agent
        .call(Request::CreateSecret {
            target: SecretTarget::New {
                item: spec(name),
                field: "password".into(),
            },
            generate: Some(GenSpec::default()),
            value: None,
            captured: false,
            source: None,
            purpose: "integration test".into(),
            binary: false,
        })
        .await;
    match r {
        Response::SecretCreated { secret_id, .. } => secret_id,
        other => panic!("{other:?}"),
    }
}

async fn place(ap: &mut Client, id: SecretId, p: Placement) -> Response {
    ap.call(Request::InboxPlace {
        secret_id: id,
        placement: p,
    })
    .await
}

fn placed(r: Response) -> (Uuid, Vec<String>) {
    match r {
        Response::Placed { item_id, notes, .. } => (item_id, notes),
        other => panic!("expected placed, got {other:?}"),
    }
}

fn bad(r: &Response) -> String {
    match r {
        Response::Error {
            code: ErrorCode::BadRequest,
            message,
            ..
        } => message.clone(),
        other => panic!("expected bad_request, got {other:?}"),
    }
}

fn audit(h: &H, kind: AuditKind) -> Vec<String> {
    h.daemon
        .audit_tail(1000)
        .into_iter()
        .filter(|e| e.kind == kind)
        .map(|e| e.detail.unwrap_or_default())
        .collect()
}

#[tokio::test]
async fn new_nested_folder_then_duplicate_selects_existing() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let s1 = new_secret(&mut agent, "sw1 admin").await;
    let s2 = new_secret(&mut agent, "sw2 admin").await;
    let before = b.folders_snapshot().len();

    let p = Placement {
        folder: Some("Infra/Switches".into()),
        create_folder: true,
        ..Default::default()
    };
    let (item1, notes) = placed(place(&mut ap, s1, p.clone()).await);
    assert!(
        notes.iter().any(|n| n.contains("created folder")),
        "{notes:?}"
    );
    let folders = b.folders_snapshot();
    assert_eq!(folders.len(), before + 1);
    let f = folders.iter().find(|f| f.name == "Infra/Switches").unwrap();
    assert_eq!(b.item_folder(item1), Some(f.id));

    // the same name again (bulk: second entry): the existing folder is selected
    let (item2, notes) = placed(place(&mut ap, s2, p).await);
    assert!(
        notes.iter().any(|n| n.contains("already exists")),
        "{notes:?}"
    );
    assert_eq!(b.folders_snapshot().len(), before + 1);
    assert_eq!(b.item_folder(item2), Some(f.id));

    let ev = audit(&h, AuditKind::FolderCreated);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert!(ev[0].contains("Infra/Switches") && ev[0].contains("alice"));
}

#[tokio::test]
async fn invalid_names_are_rejected_and_create_nothing() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let org = b.add_org("acme");
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let s = new_secret(&mut agent, "sw1 admin").await;
    let folders = b.folders_snapshot().len();
    for name in ["/a", "a/", "a//b", "  ", &"x".repeat(300)] {
        // a blank folder means "no folder" (nothing to create)
        if !name.trim().is_empty() {
            let r = place(
                &mut ap,
                s,
                Placement {
                    folder: Some(name.into()),
                    create_folder: true,
                    ..Default::default()
                },
            )
            .await;
            assert!(bad(&r).contains("new folder"), "{r:?}");
        }
        let r = place(
            &mut ap,
            s,
            Placement {
                org: Some("acme".into()),
                new_collections: vec![name.into()],
                ..Default::default()
            },
        )
        .await;
        assert!(bad(&r).contains("new collection"), "{r:?}");
    }
    assert_eq!(b.folders_snapshot().len(), folders);
    assert!(b.collections_snapshot().iter().all(|c| c.org_id != org));
}

#[tokio::test]
async fn new_collection_allowed_forbidden_and_duplicate() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let org = b.add_org("acme");
    let existing = b.add_collection(org, "network", true);
    let readonly = b.add_collection(org, "audit", false);
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let s1 = new_secret(&mut agent, "sw1 admin").await;
    let s2 = new_secret(&mut agent, "sw2 admin").await;

    // the picker data says whether the account may create collections
    let Response::Placements { accounts } =
        ap.call(Request::PlacementOptions { account: None }).await
    else {
        panic!()
    };
    assert!(accounts[0].orgs[0].can_create_collections);

    // allowed: created (nested name), writable for the creator, the item lands in it
    let (item, notes) = placed(
        place(
            &mut ap,
            s1,
            Placement {
                org: Some("acme".into()),
                new_collections: vec!["Infra/Switches".into()],
                ..Default::default()
            },
        )
        .await,
    );
    assert!(
        notes.iter().any(|n| n.contains("created collection")),
        "{notes:?}"
    );
    let col = b
        .collections_snapshot()
        .into_iter()
        .find(|c| c.name == "Infra/Switches")
        .expect("created");
    assert!(col.writable && col.org_id == org);
    assert_eq!(b.item_org(item), Some(org));
    assert_eq!(b.item_collections(item), vec![col.id]);
    let ev = audit(&h, AuditKind::CollectionCreated);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert!(ev[0].contains("acme") && ev[0].contains("Infra/Switches"));

    // duplicate name: the existing collection is selected, nothing is created
    let n = b.collections_snapshot().len();
    let (item2, notes) = placed(
        place(
            &mut ap,
            s2,
            Placement {
                org: Some("acme".into()),
                new_collections: vec!["network".into()],
                ..Default::default()
            },
        )
        .await,
    );
    assert!(
        notes.iter().any(|n| n.contains("already exists")),
        "{notes:?}"
    );
    assert_eq!(b.collections_snapshot().len(), n);
    assert_eq!(b.item_collections(item2), vec![existing]);

    // an existing read-only collection of that name is an error, not a silent pick
    let s3 = new_secret(&mut agent, "sw3 admin").await;
    let r = place(
        &mut ap,
        s3,
        Placement {
            org: Some("acme".into()),
            new_collections: vec!["audit".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(bad(&r).contains("not writable"), "{r:?}");
    let _ = readonly;

    // forbidden: a role that may not create collections gets the reason, nothing is created
    b.set_can_create_collections(org, false);
    let Response::Placements { accounts } =
        ap.call(Request::PlacementOptions { account: None }).await
    else {
        panic!()
    };
    let o = &accounts[0].orgs[0];
    assert!(!o.can_create_collections && o.create_collections_reason.is_some());
    let n = b.collections_snapshot().len();
    let r = place(
        &mut ap,
        s3,
        Placement {
            org: Some("acme".into()),
            new_collections: vec!["brand new".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(bad(&r).contains("cannot create the collection"), "{r:?}");
    assert_eq!(b.collections_snapshot().len(), n);
    // an existing writable collection can still be used
    let r = place(
        &mut ap,
        s3,
        Placement {
            org: Some("acme".into()),
            collections: vec!["network".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(r, Response::Placed { .. }), "{r:?}");
}

#[tokio::test]
async fn organization_needs_a_collection_existing_or_new() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    b.add_org("acme");
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let s = new_secret(&mut agent, "sw1 admin").await;
    let r = place(
        &mut ap,
        s,
        Placement {
            org: Some("acme".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(bad(&r).contains("at least one collection"), "{r:?}");
    let r = place(
        &mut ap,
        s,
        Placement {
            new_collections: vec!["x".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(bad(&r).contains("need an organization"), "{r:?}");
}

#[tokio::test]
async fn placement_can_set_the_item_policy() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let s1 = new_secret(&mut agent, "sw1 admin").await;
    let s2 = new_secret(&mut agent, "sw2 admin").await;
    let (item1, _) = placed(
        place(
            &mut ap,
            s1,
            Placement {
                confirm: Some(ConfirmMode::Always),
                ..Default::default()
            },
        )
        .await,
    );
    assert_eq!(
        b.custom_value(item1, "sesa_policy").as_deref(),
        Some("format: sesa/1\nconfirm: always")
    );
    let (item2, _) = placed(place(&mut ap, s2, Placement::default()).await);
    assert!(b.custom_value(item2, "sesa_policy").is_none());

    // the agent's automatic grant now needs a confirmation for each use
    let Response::Secrets { secrets } = agent.call(Request::ListSecrets).await else {
        panic!()
    };
    let _ = secrets;
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    let g = grants.iter().find(|g| g.item_name == "sw1 admin").unwrap();
    let r = agent.access_grant(g.grant_id, None, false).await;
    let Response::AccessPending { request_id } = r else {
        panic!("expected a confirmation, got {r:?}")
    };
    ap.decide(request_id, true, GrantDuration::Once, None).await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id }).await,
        Response::AccessGranted { .. }
    ));
}
