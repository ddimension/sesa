//! `share_via_send` (P2.12, ADR 0015) against the mock backend: approval always required,
//! policy clamping, delivery rules, password handling, content, management. Dummy data only.

mod common;

use common::*;
use sesa_backend::VaultBackend;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, RequestId};
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;

const ITEM: &str = "vw://home/alice/personal/share-demo";
const PW: &str = "dummy-share-pw-4711";
const TOKEN: &str = "dummy-token-value-0815";
const KEY_FRAGMENT: &str = "mock-send-key";

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn cfg(send: &str) -> String {
    format!("{BASE_CONFIG}\n[send]\n{send}\n")
}

async fn harness(config: &str) -> H {
    let h = H::start(config, MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&alice()).unwrap();
    b.add_item(
        MockItem::login("share-demo", "share-user", PW)
            .with_custom("token", TOKEN, true)
            .with_attachment_bytes("dummy.pem", b"dummy-pem-bytes\n\x00\x01")
            .with_attachment_bytes("big.bin", &vec![9u8; 5000]),
    );
    h
}

fn share(fields: &[&str], attachment: Option<&str>) -> Request {
    Request::ShareViaSend {
        item: ITEM.into(),
        fields: fields.iter().map(|s| (*s).to_owned()).collect(),
        attachment: attachment.map(str::to_owned),
        recipient_hint: "bob@example.invalid".into(),
        reason: "integration test".into(),
        max_access_count: None,
        expires_in_secs: None,
        password_protect: false,
        hide_email: None,
        deliver: None,
        wait: false,
    }
}

fn with(
    mut r: Request,
    f: impl FnOnce(&mut Option<u32>, &mut Option<u64>, &mut bool, &mut Option<SendDeliver>),
) -> Request {
    if let Request::ShareViaSend {
        max_access_count,
        expires_in_secs,
        password_protect,
        deliver,
        ..
    } = &mut r
    {
        f(max_access_count, expires_in_secs, password_protect, deliver);
    }
    r
}

async fn pending(agent: &mut Client, r: Request) -> RequestId {
    match agent.call(r).await {
        Response::AccessPending { request_id } => request_id,
        other => panic!("expected pending: {other:?}"),
    }
}

async fn pending_send(ap: &mut Client, id: RequestId) -> PendingKind {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    requests.into_iter().find(|p| p.id == id).unwrap().kind
}

async fn decide(ap: &mut Client, id: RequestId, d: SendDecision) -> Response {
    ap.call(Request::DecideSend {
        request_id: id,
        decision: d,
    })
    .await
}

fn created(r: Response) -> (SendInfo, SecretValue, Option<SecretValue>) {
    match r {
        Response::SendCreated {
            send,
            url,
            password,
        } => (send, url, password),
        other => panic!("expected send_created: {other:?}"),
    }
}

async fn audit_json(ap: &mut Client) -> String {
    let Response::Audit { events } = ap.call(Request::AuditTail { n: 500 }).await else {
        panic!()
    };
    serde_json::to_string(&events).unwrap()
}

#[tokio::test]
async fn disabled_by_default_names_the_switch() {
    let h = harness(BASE_CONFIG).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    match agent.call(share(&["password"], None)).await {
        Response::AccessDenied { reason } => {
            assert!(reason.contains("[send] allowed = true"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    let Response::Audit { events } = ap.call(Request::AuditTail { n: 50 }).await else {
        panic!()
    };
    assert!(events.iter().any(|e| e.kind == AuditKind::AccessDenied));
}

#[tokio::test]
async fn needs_approval_even_with_a_covering_grant_and_creates_no_grant() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, ITEM, "PW=password", GrantDuration::For(3600))
        .await;
    let grants = |r: Response| match r {
        Response::AllGrants { grants } => grants,
        o => panic!("{o:?}"),
    };
    let before = grants(ap.call(Request::ListAllGrants).await);
    let id = pending(&mut agent, share(&["password"], None)).await;
    let (info, _, _) = created(decide(&mut ap, id, SendDecision::default()).await);
    assert_eq!(info.state, SendState::Active);
    let after = grants(ap.call(Request::ListAllGrants).await);
    assert_eq!(before.len(), after.len());
    assert_eq!(before[0].uses, after[0].uses);
    assert_eq!(before[0].status, after[0].status);
}

#[tokio::test]
async fn limits_are_clamped_and_defaults_apply() {
    let h = harness(&cfg(
        "allowed = true\nmax_expiry = \"2d\"\nmax_access_count = 3",
    ))
    .await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // request 100 accesses / 30 days -> 3 / 2 days
    let r = with(share(&["password"], None), |m, e, _, _| {
        *m = Some(100);
        *e = Some(30 * 86400);
    });
    let id = pending(&mut agent, r).await;
    match pending_send(&mut ap, id).await {
        PendingKind::Send {
            max_access_count,
            expires_in_secs,
            max_expiry_secs,
            max_access_cap,
            ..
        } => {
            assert_eq!(max_access_count, 3);
            assert_eq!(expires_in_secs, 2 * 86400);
            assert_eq!(max_expiry_secs, 2 * 86400);
            assert_eq!(max_access_cap, 3);
        }
        o => panic!("{o:?}"),
    }
    // the decision cannot exceed the policy either
    let (info, _, _) = created(
        decide(
            &mut ap,
            id,
            SendDecision {
                max_access_count: Some(50),
                expires_in_secs: Some(10 * 86400),
                ..Default::default()
            },
        )
        .await,
    );
    assert_eq!(info.max_access_count, 3);
    let life = (info.expires_at - info.created_at).num_seconds();
    assert_eq!(life, 2 * 86400);
    // lowering works; zero is an error
    let id2 = pending(&mut agent, share(&["password"], None)).await;
    assert!(matches!(
        decide(
            &mut ap,
            id2,
            SendDecision {
                max_access_count: Some(0),
                ..Default::default()
            }
        )
        .await,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    let (info, _, _) = created(
        decide(
            &mut ap,
            id2,
            SendDecision {
                max_access_count: Some(2),
                expires_in_secs: Some(3600),
                ..Default::default()
            },
        )
        .await,
    );
    assert_eq!(info.max_access_count, 2);
    assert_eq!((info.expires_at - info.created_at).num_seconds(), 3600);
    // zero values in the request are errors
    for r in [
        with(share(&["password"], None), |m, _, _, _| *m = Some(0)),
        with(share(&["password"], None), |_, e, _, _| *e = Some(0)),
    ] {
        assert!(matches!(
            agent.call(r).await,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
    }
    // defaults: 1 access, 24 h, deletion = expiry + 1 day, email hidden
    let id3 = pending(&mut agent, share(&["password"], None)).await;
    let (info, _, _) = created(decide(&mut ap, id3, SendDecision::default()).await);
    assert_eq!(info.max_access_count, 1);
    assert_eq!((info.expires_at - info.created_at).num_seconds(), 86400);
    let sends = h.factory.backend(&alice()).unwrap().sends();
    let m = sends.iter().find(|s| s.id == info.id).unwrap();
    assert_eq!((m.deletion - m.expiration).num_seconds(), 86400);
    assert_eq!(m.max_access_count, 1);
    assert!(m.hide_email);
}

#[tokio::test]
async fn password_goes_only_to_the_approver() {
    let h = harness(&cfg("allowed = true\nurl_to_agent = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = with(share(&["password"], None), |_, _, p, _| *p = true);
    let Response::AccessPending { request_id } = agent.call(r).await else {
        panic!()
    };
    let pend_json = serde_json::to_string(&pending_send(&mut ap, request_id).await).unwrap();
    let (info, url, password) = created(decide(&mut ap, request_id, SendDecision::default()).await);
    let password = password.expect("password").expose().to_owned();
    assert!(!password.is_empty());
    assert!(info.password_protected);
    let sends = h.factory.backend(&alice()).unwrap().sends();
    assert_eq!(
        sends[0].password.as_deref(),
        Some(password.as_str()),
        "the Send carries the password"
    );
    let shared = agent.call(Request::WaitDecision { request_id }).await;
    let shared_json = serde_json::to_string(&shared).unwrap();
    assert!(!shared_json.contains(&password));
    let Response::SendShared {
        url: agent_url,
        password_protected,
        deliver,
        ..
    } = shared
    else {
        panic!("{shared:?}")
    };
    assert!(password_protected);
    assert_eq!(deliver, SendDeliver::Agent);
    assert_eq!(agent_url.unwrap().expose(), url.expose());
    let audit = audit_json(&mut ap).await;
    for hay in [&audit, &pend_json, &serde_json::to_string(&info).unwrap()] {
        assert!(!hay.contains(&password), "password leaked: {hay}");
    }
}

#[tokio::test]
async fn url_goes_to_the_agent_only_when_policy_and_approver_allow() {
    // url_to_agent = false: the agent never gets the URL, even if it asks for `agent`
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = with(share(&["password"], None), |_, _, _, d| {
        *d = Some(SendDeliver::Agent)
    });
    let id = pending(&mut agent, r).await;
    match pending_send(&mut ap, id).await {
        PendingKind::Send {
            deliver,
            url_to_agent,
            ..
        } => {
            assert_eq!(deliver, SendDeliver::Approver);
            assert!(!url_to_agent);
        }
        o => panic!("{o:?}"),
    }
    let (_, url, _) = created(
        decide(
            &mut ap,
            id,
            SendDecision {
                deliver: Some(SendDeliver::Agent), // an upgrade is ignored
                ..Default::default()
            },
        )
        .await,
    );
    assert!(url.expose().contains(KEY_FRAGMENT));
    match agent.call(Request::WaitDecision { request_id: id }).await {
        Response::SendShared { url, deliver, .. } => {
            assert!(url.is_none());
            assert_eq!(deliver, SendDeliver::Approver);
        }
        o => panic!("{o:?}"),
    }
    // delivered once
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id: id }).await,
        Response::AccessDenied { .. }
    ));

    // url_to_agent = true: the agent gets it; an approver downgrade removes it
    let h = harness(&cfg("allowed = true\nurl_to_agent = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending(&mut agent, share(&["password"], None)).await;
    let (_, url, _) = created(decide(&mut ap, id, SendDecision::default()).await);
    match agent.call(Request::WaitDecision { request_id: id }).await {
        Response::SendShared {
            url: u, deliver, ..
        } => {
            assert_eq!(deliver, SendDeliver::Agent);
            assert_eq!(u.unwrap().expose(), url.expose());
        }
        o => panic!("{o:?}"),
    }
    let id = pending(&mut agent, share(&["password"], None)).await;
    created(
        decide(
            &mut ap,
            id,
            SendDecision {
                deliver: Some(SendDeliver::Approver),
                ..Default::default()
            },
        )
        .await,
    );
    match agent.call(Request::WaitDecision { request_id: id }).await {
        Response::SendShared { url, deliver, .. } => {
            assert!(url.is_none());
            assert_eq!(deliver, SendDeliver::Approver);
        }
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn audit_has_the_url_without_key_and_no_values() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending(&mut agent, share(&["password", "field:token"], None)).await;
    let (info, url, _) = created(decide(&mut ap, id, SendDecision::default()).await);
    assert!(url.expose().contains(KEY_FRAGMENT));
    let Response::Audit { events } = ap.call(Request::AuditTail { n: 100 }).await else {
        panic!()
    };
    let ev = events
        .iter()
        .find(|e| e.kind == AuditKind::SendCreated)
        .expect("send_created");
    let d = ev.detail.clone().unwrap();
    assert!(d.contains(&format!("send={}", info.id)), "{d}");
    assert!(d.contains("https://mock.invalid/"), "{d}");
    assert!(d.contains("fields=password,field:token"), "{d}");
    assert!(d.contains("recipient=\"bob@example.invalid\""), "{d}");
    assert!(d.contains("deliver=approver"), "{d}");
    let all = audit_json(&mut ap).await;
    for secret in [KEY_FRAGMENT, PW, TOKEN, "share-user"] {
        assert!(!all.contains(secret), "{secret} leaked into the audit log");
    }
}

#[tokio::test]
async fn text_content_single_raw_and_several_lines() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending(&mut agent, share(&["password"], None)).await;
    created(decide(&mut ap, id, SendDecision::default()).await);
    let id = pending(&mut agent, share(&["password", "field:token"], None)).await;
    let (info, _, _) = created(decide(&mut ap, id, SendDecision::default()).await);
    assert_eq!(info.kind, SendKind::Text);
    assert_eq!(info.fields, ["password", "field:token"]);
    let sends = h.factory.backend(&alice()).unwrap().sends();
    assert_eq!(sends[0].text.as_deref(), Some(PW));
    assert_eq!(
        sends[1].text.as_deref(),
        Some(format!("password: {PW}\nfield:token: {TOKEN}").as_str())
    );
    assert!(sends[0].name.starts_with("sesa share "));
    assert!(!sends[0].name.contains(PW));
    assert!(sends[0].notes.is_none());
}

#[tokio::test]
async fn attachment_send_and_limits() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending(&mut agent, share(&[], Some("dummy.pem"))).await;
    match pending_send(&mut ap, id).await {
        PendingKind::Send {
            attachment, fields, ..
        } => {
            assert!(fields.is_empty());
            assert_eq!(attachment.unwrap().name, "dummy.pem");
        }
        o => panic!("{o:?}"),
    }
    let (info, _, _) = created(decide(&mut ap, id, SendDecision::default()).await);
    assert_eq!(info.kind, SendKind::File);
    let sends = h.factory.backend(&alice()).unwrap().sends();
    let (name, bytes) = sends[0].file.clone().unwrap();
    assert_eq!(name, "dummy.pem");
    assert_eq!(bytes, b"dummy-pem-bytes\n\x00\x01");
    // missing attachment
    assert!(matches!(
        agent.call(share(&[], Some("nope.pem"))).await,
        Response::AccessDenied { .. }
    ));
    // too large
    let h2 = harness(&cfg_limits("allowed = true", 1000)).await;
    let mut ap2 = h2.approver().await;
    let (mut agent2, _) = h2.pair(&mut ap2, "Claude").await;
    match agent2.call(share(&[], Some("big.bin"))).await {
        Response::AccessDenied { reason } => {
            assert!(
                reason.contains("too large") && reason.contains("attachment_max_bytes"),
                "{reason}"
            );
        }
        o => panic!("{o:?}"),
    }
    assert!(h2.factory.backend(&alice()).unwrap().sends().is_empty());
}

fn cfg_limits(send: &str, max: u64) -> String {
    format!("{BASE_CONFIG}\n[send]\n{send}\n[limits]\nattachment_max_bytes = {max}\n")
}

#[tokio::test]
async fn invalid_requests_are_refused() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    for r in [
        share(&["*"], None),
        share(&["password"], Some("dummy.pem")),
        share(&[], None),
        share(&["attachment:dummy.pem"], None),
    ] {
        let resp = agent.call(r).await;
        assert!(matches!(resp, Response::Error { .. }), "{resp:?}");
    }
    for f in ["ssh.sign", "field:agent_grants"] {
        let resp = agent.call(share(&[f], None)).await;
        assert!(
            matches!(resp, Response::AccessDenied { .. }),
            "{f}: {resp:?}"
        );
    }
    // unknown field, missing reason
    assert!(matches!(
        agent.call(share(&["field:nope"], None)).await,
        Response::AccessDenied { .. }
    ));
    let mut r = share(&["password"], None);
    if let Request::ShareViaSend { reason, .. } = &mut r {
        reason.clear();
    }
    assert!(matches!(agent.call(r).await, Response::Error { .. }));
    // control characters in the hint are removed
    let mut r = share(&["password"], None);
    if let Request::ShareViaSend { recipient_hint, .. } = &mut r {
        *recipient_hint = "bob\n\u{7}x".into();
    }
    let id = pending(&mut agent, r).await;
    match pending_send(&mut ap, id).await {
        PendingKind::Send { recipient_hint, .. } => assert_eq!(recipient_hint, "bobx"),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn outside_scope_is_a_warning() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    let r = ap
        .call(Request::SetAgentScope {
            agent_id: agents[0].id,
            entries: Some(Vec::new()),
            show_uri_hosts: None,
            restrict_requests: Some(true),
        })
        .await;
    assert_eq!(r, Response::Ok);
    // The search scope is only a warning now: the approval is pending and flagged.
    let id = pending(&mut agent, share(&["password"], None)).await;
    assert!(matches!(
        pending_send(&mut ap, id).await,
        PendingKind::Send {
            outside_scope: true,
            ..
        }
    ));
}

#[tokio::test]
async fn list_refresh_and_revoke() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending(&mut agent, share(&["password"], None)).await;
    let (info, _, _) = created(decide(&mut ap, id, SendDecision::default()).await);
    let id2 = pending(&mut agent, share(&["field:token"], None)).await;
    let (info2, _, _) = created(decide(&mut ap, id2, SendDecision::default()).await);
    let backend = h.factory.backend(&alice()).unwrap();
    let list = |r: Response| match r {
        Response::Sends { sends } => sends,
        o => panic!("{o:?}"),
    };
    let sends = list(ap.call(Request::ListSends).await);
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[0].id, info2.id, "newest first");
    assert_eq!(sends[1].state, SendState::Active);
    backend.set_send_access_count(&info.id, 1);
    let sends = list(ap.call(Request::ListSends).await);
    let s = sends.iter().find(|s| s.id == info.id).unwrap();
    assert_eq!(s.access_count, Some(1));
    assert_eq!(s.state, SendState::Exhausted);
    // revoke
    assert_eq!(
        ap.call(Request::RevokeSend {
            id: info2.id.clone()
        })
        .await,
        Response::Ok
    );
    assert!(backend.sends().iter().all(|s| s.id != info2.id));
    assert_eq!(
        ap.call(Request::RevokeSend {
            id: info2.id.clone()
        })
        .await,
        Response::Ok
    );
    let sends = list(ap.call(Request::ListSends).await);
    let s = sends.iter().find(|s| s.id == info2.id).unwrap();
    assert_eq!(s.state, SendState::Revoked);
    assert!(matches!(
        ap.call(Request::RevokeSend { id: "nope".into() }).await,
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    // gone on the server
    backend.delete_send(&info.id).await.unwrap();
    let sends = list(ap.call(Request::ListSends).await);
    assert_eq!(
        sends.iter().find(|s| s.id == info.id).unwrap().state,
        SendState::Gone
    );
    let all = audit_json(&mut ap).await;
    assert!(all.contains("send_revoked"));
    // the clock moves past the expiry
    let id3 = pending(&mut agent, share(&["password"], None)).await;
    let (info3, _, _) = created(decide(&mut ap, id3, SendDecision::default()).await);
    h.clock.advance_secs(2 * 86400);
    let sends = list(ap.call(Request::ListSends).await);
    assert_eq!(
        sends.iter().find(|s| s.id == info3.id).unwrap().state,
        SendState::Expired
    );
}

#[tokio::test]
async fn decide_approve_is_refused_and_deny_creates_nothing() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending(&mut agent, share(&["password"], None)).await;
    let r = ap
        .decide_raw(id, true, GrantDuration::For(3600), None, None, None)
        .await;
    assert!(
        matches!(&r, Response::Error { code: ErrorCode::BadRequest, message } if message.contains("decide_send")),
        "{r:?}"
    );
    assert_eq!(
        ap.decide_raw(id, false, GrantDuration::For(3600), None, None, None)
            .await,
        Response::Ok
    );
    match agent.call(Request::WaitDecision { request_id: id }).await {
        Response::AccessDenied { .. } => {}
        o => panic!("{o:?}"),
    }
    assert!(h.factory.backend(&alice()).unwrap().sends().is_empty());
    // a decided request cannot be decided again
    assert!(matches!(
        decide(&mut ap, id, SendDecision::default()).await,
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}

#[tokio::test]
async fn only_the_requesting_agent_may_wait() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut a1, _) = h.pair(&mut ap, "One").await;
    let (mut a2, _) = h.pair(&mut ap, "Two").await;
    let id = pending(&mut a1, share(&["password"], None)).await;
    assert!(matches!(
        a2.call(Request::WaitDecision { request_id: id }).await,
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    created(decide(&mut ap, id, SendDecision::default()).await);
    assert!(matches!(
        a2.call(Request::WaitDecision { request_id: id }).await,
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    assert!(matches!(
        a1.call(Request::WaitDecision { request_id: id }).await,
        Response::SendShared { .. }
    ));
    // agents cannot use the approver requests
    assert!(matches!(
        a1.call(Request::ListSends).await,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

#[tokio::test]
async fn wait_holds_until_decided() {
    let h = harness(&cfg("allowed = true")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = {
        let mut r = share(&["password"], None);
        if let Request::ShareViaSend { wait, .. } = &mut r {
            *wait = true;
        }
        r
    };
    let rid = agent.send(r).await;
    let ev = ap
        .event_where(|e| {
            matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::Send { .. }))
        })
        .await;
    let Event::NewApprovalRequest { pending } = ev else {
        panic!()
    };
    created(decide(&mut ap, pending.id, SendDecision::default()).await);
    assert!(matches!(agent.recv(rid).await, Response::SendShared { .. }));
}
