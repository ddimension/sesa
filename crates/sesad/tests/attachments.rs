//! Attachments as secrets (P2.11, ADR 0014) against the mock backend: grants, delivery as
//! base64 binary values, limits, reveal refusal, agent-created attachments and the secret scan.

mod common;

use base64::Engine as _;
use common::*;
use sesa_backend::VaultBackend;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesa_core::model::AccessMode;
use sesa_core::secret::{
    GenSpec, NewItemKind, NewItemSpec, PlacementHints, SecretOrigin, SecretSource, SecretTarget,
};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use sesad::accounts::{MockFactory, secrets};
use uuid::Uuid;

const ITEM: &str = "vw://home/alice/personal/tls-demo";
const PEM: &[u8] = b"-----BEGIN DUMMY CERTIFICATE-----\nZHVtbXktY2VydC1saW5lLW9uZS0wMDAx\nZHVtbXktY2VydC1saW5lLXR3by0wMDAy\n-----END DUMMY CERTIFICATE-----\n";
const BIN: &[u8] = &[
    0x00, 0xff, 0xfe, 0x10, 0x80, 0x00, 0x7f, 0xc3, 0x28, 0xa0, 0xa1,
];

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn cfg(limits: &str) -> String {
    format!("{BASE_CONFIG}\n[limits]\n{limits}\n")
}

async fn harness(config: &str) -> (H, Uuid) {
    let h = H::start(config, MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&alice()).unwrap();
    let item = MockItem::login("tls-demo", "tls-user", "tls-pass-1234")
        .with_attachment_bytes("dummy.pem", PEM)
        .with_attachment_bytes("dummy.bin", BIN)
        .with_attachment_bytes("my file.txt", b"spaces in names are fine\n");
    let id = item.id;
    b.add_item(item);
    // a large one: announced and real size above the test limit
    let mut big = MockItem::login("big-demo", "u", "p-big-1234");
    big = big.with_attachment_bytes("big.bin", &vec![7u8; 5000]);
    b.add_item(big);
    (h, id)
}

fn values(r: &Response) -> (&Vec<(String, SecretValue)>, &Vec<String>) {
    match r {
        Response::AccessGranted { values, binary, .. } => (values, binary),
        other => panic!("expected access_granted, got {other:?}"),
    }
}

#[tokio::test]
async fn delivery_is_base64_binary_and_covered_by_name_only() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(
            &mut ap,
            ITEM,
            "CERT=attachment:dummy.pem,BLOB=attachment:dummy.bin,NAME=attachment:\"my file.txt\",USER=username",
            GrantDuration::For(3600),
        )
        .await;
    let (vals, binary) = values(&r);
    let get = |n: &str| {
        vals.iter()
            .find(|(t, _)| t == n)
            .unwrap()
            .1
            .expose()
            .to_owned()
    };
    assert_eq!(get("CERT"), b64(PEM));
    assert_eq!(get("BLOB"), b64(BIN));
    assert_eq!(get("NAME"), b64(b"spaces in names are fine\n"));
    assert_eq!(get("USER"), "tls-user");
    let mut bin = binary.clone();
    bin.sort();
    assert_eq!(bin, ["BLOB", "CERT", "NAME"]);
    // the same attachment again is covered by the grant (no approval)...
    let r2 = agent.access(ITEM, "C2=attachment:dummy.pem", false).await;
    assert!(matches!(r2, Response::AccessGranted { .. }), "{r2:?}");
    // ...a missing attachment is refused with a clear message
    let r4 = agent.access(ITEM, "X=attachment:nope.pem", false).await;
    match r4 {
        Response::AccessDenied { reason } => assert!(reason.contains("nope.pem"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn star_does_not_cover_or_include_attachments() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(&mut ap, ITEM, "ALL=*", GrantDuration::For(3600))
        .await;
    let (vals, binary) = values(&r);
    assert!(binary.is_empty(), "`*` must not deliver attachments");
    assert!(vals.iter().all(|(t, _)| !t.contains("FILE")), "{vals:?}");
    assert!(vals.iter().any(|(_, v)| v.expose() == "tls-pass-1234"));
    // an explicit attachment request is not covered by `*`
    let r = agent.access(ITEM, "C=attachment:dummy.pem", false).await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
}

#[tokio::test]
async fn descriptors_list_names_and_sizes_never_content() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let Response::Items { items } = ap
        .call(Request::ListItems {
            account: None,
            scope_of: None,
        })
        .await
    else {
        panic!("items")
    };
    let it = items.iter().find(|i| i.item.name == "tls-demo").unwrap();
    let att: Vec<_> = it
        .item
        .fields
        .iter()
        .filter(|f| f.selector.is_attachment())
        .collect();
    assert_eq!(att.len(), 3);
    let pem = att
        .iter()
        .find(|f| f.selector == FieldSelector::Attachment("dummy.pem".into()))
        .unwrap();
    assert_eq!(pem.size, Some(PEM.len() as u64));
    let json = serde_json::to_string(&items).unwrap();
    assert!(!json.contains("DUMMY CERTIFICATE") && !json.contains(&b64(PEM)));
}

#[tokio::test]
async fn size_limit_gives_a_clear_error() {
    let (h, _) = harness(&cfg("attachment_max_bytes = 1024")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(
            &mut ap,
            "vw://home/alice/personal/big-demo",
            "B=attachment:big.bin",
            GrantDuration::For(3600),
        )
        .await;
    match r {
        Response::AccessDenied { reason } => {
            assert!(
                reason.contains("too large") && reason.contains("attachment_max_bytes"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    // small attachments still work with the same limit
    let r = agent
        .access_approved(
            &mut ap,
            ITEM,
            "C=attachment:dummy.pem",
            GrantDuration::For(3600),
        )
        .await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");
}

#[tokio::test]
async fn attachments_are_never_revealed() {
    let (h, _) =
        harness(&format!("{BASE_CONFIG}\n").replace("[policy]", "[policy]\nallow_reveal = true"))
            .await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .call(Request::Access {
            item: Some(ITEM.into()),
            mapping: "C=attachment:dummy.pem".into(),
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
        .await;
    match r {
        Response::AccessDenied { reason } => assert!(reason.contains("never revealed"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn mirror_line_and_audit_never_contain_content() {
    let (h, id) = harness(BASE_CONFIG).await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(
            &mut ap,
            ITEM,
            "CERT=attachment:dummy.pem",
            GrantDuration::For(3600),
        )
        .await;
    assert!(matches!(r, Response::AccessGranted { .. }));
    let mut found = false;
    for _ in 0..200 {
        let f = b.agent_fields(id).await.unwrap();
        if f.iter().any(|(_, v)| v.contains("attachment:dummy.pem")) {
            found = true;
            let all: String = f.iter().map(|(_, v)| v.as_str()).collect();
            assert!(!all.contains("DUMMY CERTIFICATE") && !all.contains(&b64(PEM)));
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(found, "mirror line with attachment:dummy.pem missing");
    // secret scan over the audit log
    let audit = serde_json::to_string(&h.daemon.audit_tail(1000)).unwrap();
    for needle in ["DUMMY CERTIFICATE", "ZHVtbXktY2Vy", &b64(PEM), &b64(BIN)] {
        assert!(!audit.contains(needle), "audit contains attachment content");
    }
    assert!(audit.contains("CERT"));
    let _ = secrets::ALL;
}

fn new_target(name: &str, field: &str) -> SecretTarget {
    SecretTarget::New {
        item: NewItemSpec {
            name: name.into(),
            kind: NewItemKind::SecureNote,
            username: None,
            uris: vec![],
            notes: None,
            fields: vec![],
            hints: PlacementHints::default(),
        },
        field: field.into(),
    }
}

async fn create_att(
    agent: &mut Client,
    target: SecretTarget,
    generate: Option<GenSpec>,
    content: Option<&[u8]>,
) -> Response {
    agent
        .call(Request::CreateSecret {
            target,
            generate,
            value: content.map(|c| SecretValue::new(b64(c))),
            captured: false,
            source: content.map(|_| SecretSource::File {
                path: "secrets/client.pem".into(),
            }),
            purpose: "client certificate".into(),
            binary: content.is_some(),
        })
        .await
}

#[tokio::test]
async fn agent_created_attachment_new_item_roundtrip() {
    let (h, _) = harness(BASE_CONFIG).await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = create_att(
        &mut agent,
        new_target("agent tls", "attachment:client.pem"),
        None,
        Some(BIN),
    )
    .await;
    let Response::SecretCreated {
        secret_id,
        grant_id,
        selector,
        origin,
        ..
    } = r
    else {
        panic!("{r:?}")
    };
    assert_eq!(selector, "attachment:client.pem");
    assert_eq!(origin, SecretOrigin::ImportedFile);
    // the inbox item holds the uploaded attachment, and shows its size
    let Response::Inbox { entries } = ap.call(Request::InboxList).await else {
        panic!()
    };
    let e = entries
        .iter()
        .find(|e| e.secret.secret_id == secret_id)
        .unwrap();
    assert_eq!(e.attachment_size, Some(BIN.len() as u64));
    assert_eq!(
        b.attachment_content(e.secret.item_id, "client.pem")
            .unwrap(),
        BIN
    );
    assert!(
        serde_json::to_string(&entries)
            .unwrap()
            .find(&b64(BIN))
            .is_none()
    );
    // usable at once through the automatic grant
    let r = agent.access_grant(grant_id.unwrap(), None, true).await;
    let (vals, binary) = values(&r);
    assert_eq!(vals[0].1.expose(), b64(BIN));
    assert_eq!(binary.len(), 1);
    // placement keeps the attachment
    let r = ap
        .call(Request::InboxPlace {
            secret_id,
            placement: Placement::default(),
        })
        .await;
    let Response::Placed { item_id, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(b.attachment_content(item_id, "client.pem").unwrap(), BIN);
    let r = agent.access_grant(grant_id.unwrap(), None, true).await;
    assert_eq!(values(&r).0[0].1.expose(), b64(BIN));
}

#[tokio::test]
async fn agent_created_attachment_for_existing_item_and_generated_content() {
    let (h, id) = harness(BASE_CONFIG).await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let target = SecretTarget::Existing {
        item: ITEM.into(),
        field: "attachment:extra.bin".into(),
    };
    let r = create_att(&mut agent, target, None, Some(b"\x01\x02extra\xff")).await;
    let Response::SecretCreated { secret_id, .. } = r else {
        panic!("{r:?}")
    };
    // not on the target before placement
    assert!(b.attachment_content(id, "extra.bin").is_none());
    let r = ap
        .call(Request::InboxPlace {
            secret_id,
            placement: Placement::default(),
        })
        .await;
    assert!(matches!(r, Response::Placed { .. }), "{r:?}");
    assert_eq!(
        b.attachment_content(id, "extra.bin").unwrap(),
        b"\x01\x02extra\xff"
    );
    // generated content (hex) as an attachment
    let r = create_att(
        &mut agent,
        new_target("gen key", "attachment:key.hex"),
        Some(GenSpec::Hex { bytes: 16 }),
        None,
    )
    .await;
    let Response::SecretCreated {
        secret_id, origin, ..
    } = r
    else {
        panic!("{r:?}")
    };
    assert_eq!(origin, SecretOrigin::Generated);
    let Response::Inbox { entries } = ap.call(Request::InboxList).await else {
        panic!()
    };
    let e = entries
        .iter()
        .find(|e| e.secret.secret_id == secret_id)
        .unwrap();
    let got = b.attachment_content(e.secret.item_id, "key.hex").unwrap();
    assert_eq!(got.len(), 32);
    assert!(got.iter().all(u8::is_ascii_hexdigit));
}

#[tokio::test]
async fn agent_created_attachment_limits_and_validation() {
    let (h, _) = harness(&cfg("attachment_max_bytes = 64")).await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let items_before = b.item_ids().len();
    let r = create_att(
        &mut agent,
        new_target("too big", "attachment:big.bin"),
        None,
        Some(&[1u8; 65]),
    )
    .await;
    match r {
        Response::Error { code, message } => {
            assert_eq!(code, ErrorCode::BadRequest);
            assert!(message.contains("too large"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    for bad in ["attachment:../etc/passwd", "attachment:a/b", "attachment:"] {
        let r = create_att(&mut agent, new_target("bad name", bad), None, Some(b"x")).await;
        assert!(matches!(r, Response::Error { .. }), "{bad}: {r:?}");
    }
    // invalid base64
    let r = agent
        .call(Request::CreateSecret {
            target: new_target("b64", "attachment:x.bin"),
            generate: None,
            value: Some(SecretValue::new("!!! not base64")),
            captured: false,
            source: None,
            purpose: "x".into(),
            binary: true,
        })
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    assert_eq!(
        b.item_ids().len(),
        items_before,
        "nothing may be left behind"
    );
}
