//! Compare without reveal (`verify_secret`), stable secret ids and the picker for items that
//! are not found (ADR 0019). Mock backend, dummy data only.

mod common;

use common::*;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use uuid::Uuid;

const ITEM: &str = "vw://home/alice/personal/deploy-demo";
const PW: &str = "dummy-verify-pw-1";
const PEM: &[u8] = b"-----BEGIN DUMMY-----\nZHVtbXk=\n-----END DUMMY-----\n";

fn alice() -> AccountId {
    AccountId::from("alice")
}

async fn harness(config: &str) -> (H, Uuid) {
    let h = H::start(config, MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&alice()).unwrap();
    let item = MockItem::login("deploy-demo", "deploy-user", PW)
        .with_custom("token", "dummy-token-xyz", true)
        .with_attachment_bytes("dummy.pem", PEM);
    let id = item.id;
    b.add_item(item);
    (h, id)
}

fn candidate(text: &str, source: VerifySource) -> (SecretValue, bool, VerifySource) {
    (SecretValue::new(text), false, source)
}

fn verify(item: &str, field: &str, text: &str) -> Request {
    let (candidate, binary, source) = candidate(text, VerifySource::Literal);
    Request::VerifySecret {
        item: Some(item.into()),
        grant: None,
        field: field.into(),
        candidate,
        binary,
        source,
        reason: "drift check".into(),
        wait: false,
    }
}

async fn approve_verify(agent: &mut Client, ap: &mut Client, req: Request) -> Response {
    let r = agent.call(req).await;
    let Response::AccessPending { request_id } = r else {
        panic!("expected pending, got {r:?}")
    };
    ap.decide(request_id, true, GrantDuration::For(3600), None)
        .await;
    agent.call(Request::WaitDecision { request_id }).await
}

fn result(r: &Response) -> VerifyResult {
    match r {
        Response::Verified { result, .. } => *result,
        other => panic!("expected verified, got {other:?}"),
    }
}

async fn audit(ap: &mut Client) -> String {
    let Response::Audit { events } = ap.call(Request::AuditTail { n: 500 }).await else {
        panic!()
    };
    serde_json::to_string(&events).unwrap()
}

#[tokio::test]
async fn match_and_no_match_with_approval_then_grant_covers() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // first compare needs a compare-only approval
    let r = agent.call(verify(ITEM, "password", PW)).await;
    let Response::AccessPending { request_id } = r else {
        panic!("{r:?}")
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        &requests.iter().find(|p| p.id == request_id).unwrap().kind,
        PendingKind::Access {
            verify: Some(_),
            ..
        }
    ));
    ap.decide(request_id, true, GrantDuration::For(3600), None)
        .await;
    let r = agent.call(Request::WaitDecision { request_id }).await;
    assert_eq!(result(&r), VerifyResult::Match);
    // the grant covers further compares of the same field without a new approval
    let r = agent.call(verify(ITEM, "password", "other-value")).await;
    assert_eq!(result(&r), VerifyResult::NoMatch);
    // a compare-only grant never serves a read
    let r = agent.access(ITEM, "X=password", false).await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    // the audit log has the outcome but no values
    let log = audit(&mut ap).await;
    assert!(log.contains("secret_verified") && log.contains("no_match"));
    assert!(!log.contains(PW) && !log.contains("other-value"), "{log}");
}

#[tokio::test]
async fn attachment_compares_by_bytes() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let bin = |b: &[u8]| {
        use base64::Engine as _;
        Request::VerifySecret {
            item: Some(ITEM.into()),
            grant: None,
            field: "attachment:dummy.pem".into(),
            candidate: SecretValue::new(base64::engine::general_purpose::STANDARD.encode(b)),
            binary: true,
            source: VerifySource::File {
                path: "dummy.pem".into(),
            },
            reason: "drift".into(),
            wait: false,
        }
    };
    let r = approve_verify(&mut agent, &mut ap, bin(PEM)).await;
    assert_eq!(result(&r), VerifyResult::Match);
    let r = agent.call(bin(b"different")).await;
    assert_eq!(result(&r), VerifyResult::NoMatch);
}

#[tokio::test]
async fn custom_field_and_empty_candidate() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = approve_verify(
        &mut agent,
        &mut ap,
        verify(ITEM, "field:token", "dummy-token-xyz"),
    )
    .await;
    assert_eq!(result(&r), VerifyResult::Match);
    let r = agent.call(verify(ITEM, "field:token", "")).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test]
async fn existing_read_grant_covers_verify() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(&mut ap, ITEM, "X=password", GrantDuration::For(3600))
        .await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");
    let r = agent.call(verify(ITEM, "password", PW)).await;
    assert_eq!(result(&r), VerifyResult::Match);
}

#[tokio::test]
async fn rate_limit_needs_a_fresh_approval_with_warning() {
    let (h, _) =
        harness(&BASE_CONFIG.replace("[policy]", "[policy]\nverify_max_per_hour = 2")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = approve_verify(&mut agent, &mut ap, verify(ITEM, "password", "a")).await;
    assert_eq!(result(&r), VerifyResult::NoMatch);
    let r = agent.call(verify(ITEM, "password", "b")).await;
    assert_eq!(result(&r), VerifyResult::NoMatch);
    // third within the hour: approval with the many-compares warning
    let r = agent.call(verify(ITEM, "password", "c")).await;
    let Response::AccessPending { request_id } = r else {
        panic!("{r:?}")
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        &requests.iter().find(|p| p.id == request_id).unwrap().kind,
        PendingKind::Access { verify: Some(v), .. } if v.many_compares
    ));
}

#[tokio::test]
async fn secret_id_is_returned_and_survives_a_rename() {
    let (h, id) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(&mut ap, ITEM, "X=password", GrantDuration::For(3600))
        .await;
    let Response::AccessGranted { secret_id, .. } = r else {
        panic!("{r:?}")
    };
    let secret_id = secret_id.expect("secret_id");
    assert!(secret_id.starts_with("vw://") && secret_id.contains(&id.to_string()));
    h.factory
        .backend(&alice())
        .unwrap()
        .external_rename(id, "renamed-demo");
    // the id still resolves; the grant covers it (no approval)
    let r = agent.access(&secret_id, "X=password", false).await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");
    let r = agent.call(verify(&secret_id, "password", PW)).await;
    assert_eq!(result(&r), VerifyResult::Match);
    // list_access carries it too
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants[0].secret_id.as_deref(), Some(secret_id.as_str()));
}

#[tokio::test]
async fn not_found_name_opens_a_pick_that_can_be_approved_or_denied() {
    let (h, id) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } =
        agent.access("no-such-item", "X=password", false).await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        &requests.iter().find(|p| p.id == request_id).unwrap().kind,
        PendingKind::PickItem { not_found: Some(t), .. } if t == "no-such-item"
    ));
    let r = ap
        .decide_full(
            request_id,
            Some(&format!("vw://home/alice/{id}")),
            Some("X=password"),
            None,
        )
        .await;
    assert_eq!(r, Response::Ok);
    let r = agent.call(Request::WaitDecision { request_id }).await;
    assert!(
        matches!(
            &r,
            Response::AccessGranted {
                secret_id: Some(_),
                ..
            }
        ),
        "{r:?}"
    );
    // deny: a clear not_found
    let Response::AccessPending { request_id } =
        agent.access("still-missing", "X=password", false).await
    else {
        panic!()
    };
    ap.decide(request_id, false, GrantDuration::Once, None)
        .await;
    match agent.call(Request::WaitDecision { request_id }).await {
        Response::Error { code, message } => {
            assert_eq!(code, ErrorCode::NotFound);
            assert!(message.contains("still-missing"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn list_items_stays_scope_only() {
    let (h, _) = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .call(Request::SearchItems {
            query: Some("deploy".into()),
            kind: None,
            path: None,
            uri: None,
            limit: None,
            cursor: None,
        })
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}
