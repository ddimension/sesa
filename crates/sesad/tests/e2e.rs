mod common;

use common::*;
use sesa_backend::VaultBackend;
use sesa_backend::mock::Call;
use sesa_core::config::Config;
use sesa_core::duration::GrantDuration;
use sesa_core::grant_field::{GrantFieldDoc, GrantFieldValue};
use sesa_core::ids::AccountId;
use sesa_core::model::{AuditKind, GrantStatus};
use sesa_ipc::proto::*;
use sesad::accounts::{MockFactory, secrets};

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";

fn values(r: &Response) -> Vec<(String, String)> {
    match r {
        Response::AccessGranted { values, .. } => values
            .iter()
            .map(|(t, v)| (t.clone(), v.expose().to_owned()))
            .collect(),
        other => panic!("expected access_granted, got {other:?}"),
    }
}

fn is_access_request(e: &Event) -> bool {
    matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::Access { .. }))
}

fn alice() -> AccountId {
    AccountId::new("alice")
}

fn audit_kinds(h: &H) -> Vec<AuditKind> {
    h.daemon.audit_tail(1000).iter().map(|e| e.kind).collect()
}

#[tokio::test]
async fn t01_pairing() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "Claude".into(),
        },
    )
    .await;
    // pairing role cannot access
    assert!(matches!(
        p.access(LOGIN, MAP, false).await,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    let Response::PairPending { request_id, code } = p
        .call(Request::PairStart {
            display_name: "Claude".into(),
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
    let Event::NewApprovalRequest { pending } = ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { .. }))
        .await
    else {
        panic!()
    };
    assert_eq!(pending.id, request_id);
    assert!(matches!(&pending.kind, PendingKind::Pairing { code: c, .. } if *c == code));
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { token, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!()
    };
    let (mut agent, reply) = h.connect_agent(token.as_ref().unwrap().expose()).await;
    assert!(matches!(
        reply,
        HelloReply::Accepted(ServerHello {
            role: Role::Agent { .. },
            ..
        })
    ));
    assert!(matches!(
        agent.call(Request::ListGrants).await,
        Response::Grants { .. }
    ));
    assert!(matches!(
        agent.call(Request::Status).await,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    let (_, reply) = h
        .connect_agent("sesa_wrongwrongwrongwrongwrongwrongwrongwrongwro")
        .await;
    assert!(matches!(
        reply,
        HelloReply::Rejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    let (_, reply) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Approver {
            secret: SecretValue::new("nope"),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Rejected { .. }));
    // token is stored as hash only
    let agents = h.daemon.store().agents().unwrap();
    assert_ne!(
        agents[0].token_hash.as_ref().unwrap().as_hex(),
        token.as_ref().unwrap().expose()
    );
}

#[tokio::test]
async fn t01b_pairing_rate_limit() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let _ = &mut ap;
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "x".into(),
        },
    )
    .await;
    for i in 0..5 {
        let r = p
            .call(Request::PairStart {
                display_name: format!("a{i}"),
                public_key: None,
                project: None,
                agent_type: None,
                scope: Vec::new(),
                relay: None,
            })
            .await;
        assert!(matches!(r, Response::PairPending { .. }), "{r:?}");
    }
    assert!(matches!(
        p.call(Request::PairStart {
            display_name: "a6".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None
        })
        .await,
        Response::Error {
            code: ErrorCode::RateLimited,
            ..
        }
    ));
}

#[tokio::test]
async fn t02_access_without_grant_then_allowed() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    let Event::NewApprovalRequest { pending } = ap.event_where(is_access_request).await else {
        panic!()
    };
    assert_eq!(pending.id, request_id);
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert_eq!(requests.len(), 1);
    ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    let r = agent.call(Request::WaitDecision { request_id }).await;
    assert_eq!(
        values(&r),
        vec![
            ("DB_USER".into(), secrets::USERNAME.into()),
            ("DB_PASS".into(), secrets::PASSWORD.into())
        ]
    );
    // second access: no prompt; partial refs use the default account
    let r = agent.access("demo-login", MAP, false).await;
    assert_eq!(values(&r).len(), 2);
    // wildcard expands (not covered by the mapping above -> `*` is a different selector)
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].targets, vec!["DB_USER", "DB_PASS"]);
    // wait:true flow
    let a2 = tokio::spawn(async move { agent.access("org-item", "O=password", true).await });
    let ev = ap
        .event_where(|e| {
            is_access_request(e)
                && !matches!(e, Event::NewApprovalRequest { pending } if pending.id == request_id)
        })
        .await;
    let Event::NewApprovalRequest { pending } = ev else {
        panic!()
    };
    ap.decide(pending.id, true, GrantDuration::For(60), None)
        .await;
    assert_eq!(
        values(&a2.await.unwrap()),
        vec![("O".into(), secrets::ORG_PASSWORD.into())]
    );
}

#[tokio::test]
async fn t02b_empty_field_gives_clear_message() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let item = "vw://home/alice/personal/empty-user";
    // Denied immediately, before any approval prompt.
    let Response::AccessDenied { reason } =
        agent.access(item, "U=username, P=password", false).await
    else {
        panic!("expected immediate denial")
    };
    assert_eq!(
        reason,
        "field \"username\" is empty or does not exist on item \"empty-user\""
    );
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(requests.is_empty(), "no approval prompt expected");
    assert!(!reason.contains(secrets::RO_PASSWORD));
    // Mapping without the empty field works.
    let Response::AccessPending { request_id } = agent.access(item, "P=password", false).await
    else {
        panic!()
    };
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let r = agent.call(Request::WaitDecision { request_id }).await;
    assert_eq!(values(&r), vec![("P".into(), secrets::RO_PASSWORD.into())]);
}

#[tokio::test]
async fn t03_lease_expiry_and_renewal() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(24 * 3600))
        .await;
    let Response::AccessGranted {
        lease_expires_at: l1,
        ..
    } = r
    else {
        panic!()
    };
    h.clock.advance_secs(1800);
    let Response::AccessGranted {
        lease_expires_at: l2,
        ..
    } = agent.access(LOGIN, MAP, false).await
    else {
        panic!()
    };
    assert!(l2 > l1, "access within the interval renews the lease");
    let Response::Renewed {
        lease_expires_at: l3,
    } = agent.call(Request::Renew).await
    else {
        panic!()
    };
    assert!(l3 >= l2);
    h.clock.advance_secs(3601);
    assert!(matches!(
        agent.call(Request::Renew).await,
        Response::AccessDenied { .. }
    ));
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        requests[0].kind,
        PendingKind::Access {
            why: sesa_core::policy::ApprovalReason::LeaseExpired,
            ..
        }
    ));
    ap.decide(request_id, true, GrantDuration::Once, None).await;
    assert_eq!(
        values(&agent.call(Request::WaitDecision { request_id }).await).len(),
        2
    );
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1, "lease renewal creates no new grant");
    assert!(!grants[0].once);
    // access works without prompt again
    assert_eq!(values(&agent.access(LOGIN, MAP, false).await).len(), 2);
}

#[tokio::test]
async fn t04_unlimited_grant_lapsed_lease() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::Unlimited)
        .await;
    h.clock.advance_secs(10 * 3600);
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    ap.decide(request_id, true, GrantDuration::Unlimited, Some(3600))
        .await;
    assert_eq!(
        values(&agent.call(Request::WaitDecision { request_id }).await).len(),
        2
    );
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].status, GrantStatus::Active);
    assert_eq!(grants[0].expires_at, None);
}

#[tokio::test]
async fn t04b_unlimited_denied_by_policy() {
    let cfg = BASE_CONFIG.replace("allow_unlimited = true", "allow_unlimited = false");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    let r = ap
        .decide_raw(request_id, true, GrantDuration::Unlimited, None, None, None)
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
}

#[tokio::test]
async fn t05_once_grant_is_consumed() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    assert_eq!(
        values(
            &agent
                .access_approved(&mut ap, LOGIN, MAP, GrantDuration::Once)
                .await
        )
        .len(),
        2
    );
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants[0].status, GrantStatus::Consumed);
    assert_eq!(grants[0].uses, 1);
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessPending { .. }
    ));
}

#[tokio::test]
async fn t05b_dry_run_consumes_nothing() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // Dry run needs approval like a real access, but returns no values.
    let Response::AccessPending { request_id } = agent.access_dry(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::AccessGranted { values, .. } =
        agent.call(Request::WaitDecision { request_id }).await
    else {
        panic!("expected granted")
    };
    assert!(values.is_empty());
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants[0].status, GrantStatus::Active);
    assert_eq!(grants[0].uses, 0);
    // A second dry run is covered by the grant and still consumes nothing.
    let Response::AccessGranted { values, .. } = agent.access_dry(LOGIN, MAP, false).await else {
        panic!("expected granted")
    };
    assert!(values.is_empty());
    // The real access uses the once grant without a new approval.
    assert_eq!(values_of(&agent.access(LOGIN, MAP, false).await), 2);
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants[0].status, GrantStatus::Consumed);
    assert_eq!(grants[0].uses, 1);
}

fn values_of(r: &Response) -> usize {
    values(r).len()
}

#[tokio::test]
async fn t06_not_covered_and_agent_fields() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, LOGIN, "DB_USER=username", GrantDuration::For(3600))
        .await;
    let Response::AccessPending { request_id } =
        agent.access(LOGIN, "DB_PASS=password", false).await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        requests[0].kind,
        PendingKind::Access {
            why: sesa_core::policy::ApprovalReason::FieldsNotCovered,
            ..
        }
    ));
    // override with an agent_* field is rejected, request stays pending
    let r = ap
        .decide_raw(
            request_id,
            true,
            GrantDuration::For(3600),
            None,
            Some("X=field:agent_foo"),
            None,
        )
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
    ap.decide(request_id, true, GrantDuration::For(3600), None)
        .await;
    agent.call(Request::WaitDecision { request_id }).await;
    // an approval creates a new, independent grant (no merging)
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0].targets, vec!["DB_USER"]);
    assert_eq!(grants[1].targets, vec!["DB_PASS"]);
    // agent_* request is denied outright
    let r = agent.access(LOGIN, "X=field:agent_foo", false).await;
    assert!(matches!(r, Response::AccessDenied { .. }), "{r:?}");
}

#[tokio::test]
async fn t07_locked_and_login_flow() {
    let h = H::start(BASE_CONFIG, MockFactory::new().with_totp("424242")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessDenied { .. }
    ));
    let id = ap.send(Request::LoginStart { account: alice() }).await;
    let Response::LoginPrompt {
        session,
        kind: LoginPromptKind::MasterPassword,
    } = ap.recv(id).await
    else {
        panic!()
    };
    assert_eq!(
        ap.call(Request::LoginInput {
            session,
            value: SecretValue::new(secrets::MASTER_PASSWORD)
        })
        .await,
        Response::Ok
    );
    let Response::LoginPrompt {
        kind: LoginPromptKind::Totp,
        ..
    } = ap.recv(id).await
    else {
        panic!()
    };
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("424242"),
    })
    .await;
    assert!(matches!(
        ap.recv(id).await,
        Response::LoginPrompt {
            kind: LoginPromptKind::Done,
            ..
        }
    ));
    let Response::Status { accounts } = ap.call(Request::Status).await else {
        panic!()
    };
    assert_eq!(accounts[0].status, sesa_backend::BackendStatus::Unlocked);
    assert_eq!(
        values(
            &agent
                .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(60))
                .await
        )
        .len(),
        2
    );
    // lock again -> denied
    assert_eq!(ap.call(Request::Lock { account: None }).await, Response::Ok);
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessDenied { .. }
    ));
    // wrong password -> failed
    let id = ap.send(Request::LoginStart { account: alice() }).await;
    let Response::LoginPrompt { session, .. } = ap.recv(id).await else {
        panic!()
    };
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("wrong"),
    })
    .await;
    assert!(matches!(
        ap.recv(id).await,
        Response::LoginPrompt {
            kind: LoginPromptKind::Failed { .. },
            ..
        }
    ));
}

fn field_text(h: &H, item: uuid::Uuid) -> Option<(String, GrantFieldValue)> {
    let b = h.factory.backend(&alice()).unwrap();
    let f = futures_lite(b.agent_fields(item)).unwrap();
    f.into_iter()
        .next()
        .map(|(n, v)| (n, GrantFieldValue::parse(&v).unwrap()))
}

fn futures_lite<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

#[tokio::test(flavor = "multi_thread")]
async fn t08_revoke_and_mirror_status_mode() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let Response::AccessGranted { grant_id, .. } = agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await
    else {
        panic!()
    };
    h.daemon.flush_mirror().await;
    let (name, v) = field_text(&h, MockFactory::LOGIN_ID).unwrap();
    assert!(name.starts_with("agent_claude-code_"), "{name}");
    assert_eq!(v.get("status"), Some("active"));
    assert_eq!(v.get("grant"), Some(grant_id.to_string().as_str()));
    assert_eq!(h.daemon.mirror_state(grant_id).as_deref(), Some("mirrored"));
    // throttled: further accesses within the interval do not write again
    let b = h.factory.backend(&alice()).unwrap();
    b.clear_calls();
    agent.access(LOGIN, MAP, false).await;
    h.daemon.flush_mirror().await;
    assert!(!b.calls().iter().any(|c| matches!(c, Call::Upsert(..))));
    // revoke
    assert_eq!(ap.call(Request::Revoke { grant_id }).await, Response::Ok);
    h.daemon.flush_mirror().await;
    assert_eq!(
        field_text(&h, MockFactory::LOGIN_ID)
            .unwrap()
            .1
            .get("status"),
        Some("revoked")
    );
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessPending { .. }
    ));
    assert!(audit_kinds(&h).contains(&AuditKind::GrantRevoked));
}

#[tokio::test(flavor = "multi_thread")]
async fn t08b_revoke_remove_mode() {
    let cfg = format!("{BASE_CONFIG}\n[mirror]\non_revoke = \"remove\"\n");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessGranted { grant_id, .. } = agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await
    else {
        panic!()
    };
    h.daemon.flush_mirror().await;
    assert!(field_text(&h, MockFactory::LOGIN_ID).is_some());
    ap.call(Request::Revoke { grant_id }).await;
    h.daemon.flush_mirror().await;
    assert!(field_text(&h, MockFactory::LOGIN_ID).is_none());
    assert!(
        h.factory
            .backend(&alice())
            .unwrap()
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Remove(..)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn t09_reverse_revocation() {
    for delete in [false, true] {
        let h = H::unlocked().await;
        let mut ap = h.approver().await;
        let (mut agent, _) = h.pair(&mut ap, "Claude").await;
        let Response::AccessGranted { grant_id, .. } = agent
            .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
            .await
        else {
            panic!()
        };
        h.daemon.flush_mirror().await;
        let (name, mut v) = field_text(&h, MockFactory::LOGIN_ID).unwrap();
        let b = h.factory.backend(&alice()).unwrap();
        if delete {
            b.external_set_field(MockFactory::LOGIN_ID, &name, None);
        } else {
            v.set("status", "revoked");
            b.external_set_field(MockFactory::LOGIN_ID, &name, Some(&v.to_string()));
        }
        eventually(|| {
            h.daemon.store().grant(grant_id).unwrap().unwrap().status == GrantStatus::Revoked
        })
        .await;
        let ev = h.daemon.audit_tail(100);
        assert!(
            ev.iter().any(|e| e.kind == AuditKind::GrantRevoked
                && e.detail.as_deref() == Some("source=vault"))
        );
        assert!(matches!(
            agent.access(LOGIN, MAP, false).await,
            Response::AccessPending { .. }
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn t10_read_only_item_not_mirrored() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessGranted { grant_id, .. } = agent
        .access_approved(
            &mut ap,
            "readonly-item",
            "P=password",
            GrantDuration::For(3600),
        )
        .await
    else {
        panic!()
    };
    h.daemon.flush_mirror().await;
    assert_eq!(
        h.daemon.mirror_state(grant_id).as_deref(),
        Some("not_mirrored")
    );
    assert!(audit_kinds(&h).contains(&AuditKind::MirrorFailed));
    assert_eq!(
        values(&agent.access("readonly-item", "P=password", false).await),
        vec![("P".into(), secrets::RO_PASSWORD.into())]
    );
}

#[tokio::test]
async fn t11_approval_timeout() {
    let cfg = BASE_CONFIG.replace("approval_timeout_secs = 120", "approval_timeout_secs = 1");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent.access(LOGIN, MAP, true).await;
    assert!(
        matches!(&r, Response::AccessDenied { reason } if reason.contains("timed out")),
        "{r:?}"
    );
    assert!(audit_kinds(&h).contains(&AuditKind::ApprovalTimedOut));
    let Event::ApprovalResolved { outcome, .. } = ap
        .event_where(|e| {
            matches!(
                e,
                Event::ApprovalResolved {
                    outcome: ApprovalOutcome::TimedOut,
                    ..
                }
            )
        })
        .await
    else {
        panic!()
    };
    assert_eq!(outcome, ApprovalOutcome::TimedOut);
}

#[tokio::test]
async fn t11b_deny_and_reprompt() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    ap.decide(request_id, false, GrantDuration::Once, None)
        .await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id }).await,
        Response::AccessDenied { .. }
    ));
    assert!(audit_kinds(&h).contains(&AuditKind::ApprovalDenied));
    // reprompt item needs the confirmation note
    h.factory.backend(&alice()).unwrap().add_item({
        let mut i = sesa_backend::mock::MockItem::login("strict", "u", "strict-pw");
        i.reprompt = true;
        i
    });
    let Response::AccessPending { request_id } = agent.access("strict", "P=password", false).await
    else {
        panic!()
    };
    let r = ap
        .decide_raw(request_id, true, GrantDuration::Once, None, None, None)
        .await;
    assert!(matches!(
        r,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    let r = ap
        .decide_raw(
            request_id,
            true,
            GrantDuration::Once,
            None,
            None,
            Some("reprompt-confirmed"),
        )
        .await;
    assert_eq!(r, Response::Ok);
}

#[tokio::test]
async fn t13_audit_has_no_secret_values() {
    let h = H::start(BASE_CONFIG, MockFactory::new().with_totp("424242")).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = ap.send(Request::LoginStart { account: alice() }).await;
    let Response::LoginPrompt { session, .. } = ap.recv(id).await else {
        panic!()
    };
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new(secrets::MASTER_PASSWORD),
    })
    .await;
    ap.recv(id).await;
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("424242"),
    })
    .await;
    ap.recv(id).await;
    agent
        .access_approved(&mut ap, LOGIN, "*", GrantDuration::For(3600))
        .await;
    agent
        .access_approved(
            &mut ap,
            "org-item",
            "A=password, B=username",
            GrantDuration::Once,
        )
        .await;
    h.daemon.flush_mirror().await;
    let log = std::fs::read_to_string(h.daemon.state_dir().join("audit.jsonl")).unwrap();
    assert!(log.lines().count() > 5);
    for s in secrets::ALL.iter().copied().chain(["424242"]) {
        assert!(!log.contains(s), "audit log leaks a secret value");
    }
    let db = std::fs::read(h.daemon.state_dir().join("sesa.db")).unwrap();
    for s in secrets::ALL {
        assert!(
            !db.windows(s.len()).any(|w| w == s.as_bytes()),
            "db leaks a secret value"
        );
    }
    use std::os::unix::fs::PermissionsExt;
    for f in ["audit.jsonl", "sesa.db", "approver.key"] {
        let m = std::fs::metadata(h.daemon.state_dir().join(f))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o077, 0, "{f} must be private");
    }
    let m = std::fs::metadata(h.daemon.socket_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(m & 0o077, 0);
}

async fn status(ap: &mut Client) -> Vec<String> {
    let r = ap.call(Request::Status).await;
    let Response::Status { accounts } = r else {
        panic!("{r:?}")
    };
    accounts
        .into_iter()
        .map(|a| a.account.to_string())
        .collect()
}

#[tokio::test]
async fn t14_config_reload() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await;
    assert_eq!(status(&mut ap).await, vec!["alice"]);

    // add an account
    let with_bob = format!(
        "{BASE_CONFIG}\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"b@x\"\nauth = \"password\"\n"
    );
    std::fs::write(&h.config_path, &with_bob).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.added, vec!["bob"]);
    assert_eq!(status(&mut ap).await, vec!["alice", "bob"]);

    // invalid config keeps the old one
    std::fs::write(&h.config_path, "this is [not valid").unwrap();
    assert!(h.daemon.reload_config().await.is_err());
    std::fs::write(
        &h.config_path,
        with_bob.replace(
            "instance = \"home\"\nemail = \"b@x\"",
            "instance = \"nope\"\nemail = \"b@x\"",
        ),
    )
    .unwrap();
    assert!(h.daemon.reload_config().await.is_err());
    assert_eq!(status(&mut ap).await, vec!["alice", "bob"]);

    // moving `default` to bob keeps both accounts (and their unlock): nothing re-created
    let alice_backend = h.factory.backend(&alice()).unwrap();
    let bob_default = format!(
        "{}\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"b@x\"\nauth = \"password\"\ndefault = true\n",
        BASE_CONFIG.replace("default = true\n", "")
    );
    std::fs::write(&h.config_path, &bob_default).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert!(rep.added.is_empty() && rep.removed.is_empty(), "{rep:?}");
    assert!(!alice_backend.calls().contains(&Call::Lock));
    std::fs::write(&h.config_path, &with_bob).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert!(rep.added.is_empty() && rep.removed.is_empty(), "{rep:?}");

    // remove alice: locked + dropped, grants stay, access denied with a clear reason
    let alice_backend = h.factory.backend(&alice()).unwrap();
    let only_bob = BASE_CONFIG
        .replace("id = \"alice\"", "id = \"bob\"")
        .replace("alice@home.example", "b@x");
    std::fs::write(&h.config_path, &only_bob).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert!(rep.removed.contains(&"alice".to_owned()));
    assert!(alice_backend.calls().contains(&Call::Lock));
    assert_eq!(status(&mut ap).await, vec!["bob"]);
    let r = agent.access(LOGIN, MAP, false).await;
    assert!(
        matches!(&r, Response::AccessDenied { reason } if reason.contains("not configured")),
        "{r:?}"
    );
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);

    // account returns: grants work again
    std::fs::write(&h.config_path, BASE_CONFIG).unwrap();
    h.daemon.reload_config().await.unwrap();
    assert_eq!(values(&agent.access(LOGIN, MAP, false).await).len(), 2);

    // changed instance URL = remove + add (new backend)
    let n = h.factory.created_count();
    std::fs::write(
        &h.config_path,
        BASE_CONFIG.replace("vault.home.example", "vault.other.example"),
    )
    .unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    // a changed URL could redirect a login to another server: held until an approver confirms
    assert_eq!(rep.held, vec!["instance.home.url"]);
    assert_eq!(h.factory.created_count(), n);
    let pending = h.daemon.config_pending().unwrap();
    let rep = h.daemon.config_decide(&pending.hash, true).await.unwrap();
    assert_eq!((rep.removed.len(), rep.added.len()), (1, 1));
    assert_eq!(h.factory.created_count(), n + 1);
    let _: Config = h.daemon.config().as_ref().clone();

    // config file missing (daemon started before `sesa server add` created it): reload works,
    // first as an empty configuration, then picks the file up once it exists
    std::fs::remove_file(&h.config_path).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.removed.len(), 1);
    // (the empty configuration has the default presence check: ask the account table)
    assert!(h.daemon.accounts().all().is_empty());
    std::fs::write(&h.config_path, BASE_CONFIG).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    // the empty configuration was accepted (stricter: presence required); the test config
    // turns the presence check off again, which needs a confirmation
    assert_eq!(rep.held, vec!["approver.cli_presence", "instance.home.url"]);
    assert_eq!(rep.added, vec!["alice"]);
    let pending = h.daemon.config_pending().unwrap();
    h.daemon.config_decide(&pending.hash, true).await.unwrap();
    assert!(h.daemon.config_pending().is_none());
    assert_eq!(status(&mut ap).await, vec!["alice"]);
}

#[tokio::test]
async fn t15_stale_socket_and_double_start() {
    let h = H::unlocked().await;
    // a second daemon on the same socket must refuse to start
    let cfg = Config::from_toml_str(BASE_CONFIG).unwrap();
    let opts = sesad::DaemonOptions::new(
        cfg,
        h.dir.path().join("state2"),
        h.daemon.socket_path().to_owned(),
        h.factory.clone(),
    );
    assert!(sesad::Daemon::start(opts).await.is_err());
    // a stale socket file is replaced
    let sock = h.dir.path().join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    assert!(sock.exists());
    let cfg = Config::from_toml_str(BASE_CONFIG).unwrap();
    let opts = sesad::DaemonOptions::new(cfg, h.dir.path().join("state3"), sock, h.factory.clone());
    sesad::Daemon::start(opts).await.unwrap().shutdown().await;
}

/// A pattern must cover the command it is approved for, and an ssh/scp string needs a pattern.
#[tokio::test(flavor = "multi_thread")]
async fn t16b_approval_pattern_must_cover_the_command_and_bind_ssh_strings() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    for (cmd, bad, good) in [
        ("psql -c 'select 1'", Some("npm *"), "psql *"),
        ("ssh root@web1 uptime", None, "ssh root@web1 *"),
        (
            "ssh root@web2 uptime",
            Some("ssh web* *"),
            "ssh root@web2 *",
        ),
    ] {
        let r = agent.access_cmd(LOGIN, MAP, cmd).await;
        let Response::AccessPending { request_id } = r else {
            panic!("{cmd}: {r:?}")
        };
        ap.event_where(is_access_request).await;
        let decide = |pattern: Option<&str>, duration| Request::Decide {
            request_id,
            approve: true,
            duration,
            renew_secs: None,
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: pattern.map(str::to_owned),
            extend_grant: None,
            item: None,
            groups: Default::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        };
        for d in [GrantDuration::For(3600), GrantDuration::Once] {
            let r = ap.call(decide(bad, d)).await;
            assert!(
                matches!(
                    &r,
                    Response::Error {
                        code: ErrorCode::BadRequest,
                        ..
                    }
                ),
                "{cmd} / {bad:?} / {d:?}: {r:?}"
            );
        }
        assert_eq!(
            ap.call(decide(Some(good), GrantDuration::For(3600))).await,
            Response::Ok
        );
        assert!(matches!(
            agent.call(Request::WaitDecision { request_id }).await,
            Response::AccessGranted { .. }
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn t16_command_binding_and_output_mode() {
    use sesa_core::model::OutputMode;
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    // The prompt shows the command; the approver binds the grant and restricts the output.
    let Response::AccessPending { request_id } =
        agent.access_cmd(LOGIN, MAP, "psql -c 'select 1'").await
    else {
        panic!()
    };
    let Event::NewApprovalRequest { pending } = ap.event_where(is_access_request).await else {
        panic!()
    };
    let PendingKind::Access { command, .. } = &pending.kind else {
        panic!()
    };
    assert_eq!(command.as_deref(), Some("psql -c 'select 1'"));
    ap.decide_restricted(request_id, OutputMode::ExitCodeOnly, Some("psql *"))
        .await;
    let Response::AccessGranted { output_mode, .. } =
        agent.call(Request::WaitDecision { request_id }).await
    else {
        panic!()
    };
    assert_eq!(output_mode, OutputMode::ExitCodeOnly);
    // Matching command: no prompt, same output mode.
    let r = agent.access_cmd(LOGIN, MAP, "psql -c 'select 2'").await;
    assert!(
        matches!(
            r,
            Response::AccessGranted {
                output_mode: OutputMode::ExitCodeOnly,
                ..
            }
        ),
        "{r:?}"
    );
    // Other or missing command, or reveal mode: approval needed again.
    for cmd in ["curl http://evil", ""] {
        let r = if cmd.is_empty() {
            agent.access(LOGIN, MAP, false).await
        } else {
            agent.access_cmd(LOGIN, MAP, cmd).await
        };
        assert!(matches!(r, Response::AccessPending { .. }), "{cmd}: {r:?}");
    }
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants[0].command_pattern.as_deref(), Some("psql *"));
    assert_eq!(grants[0].output_mode, OutputMode::ExitCodeOnly);
    assert!(grants[0].mapping.contains("DB_PASS"));
    // The mirror field carries both lines.
    h.daemon.flush_mirror().await;
    let (_, v) = field_text(&h, MockFactory::LOGIN_ID).expect("mirror field");
    assert_eq!(v.get("output"), Some("exit-code-only"));
    assert_eq!(v.get("command"), Some("psql *"));
}

#[tokio::test(flavor = "multi_thread")]
async fn trailing_whitespace_of_the_command_is_ignored() {
    use sesa_core::model::OutputMode;
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let Response::AccessPending { request_id } =
        agent.access_cmd(LOGIN, MAP, "psql -c 'select 1'  \n").await
    else {
        panic!()
    };
    let Event::NewApprovalRequest { pending } = ap.event_where(is_access_request).await else {
        panic!()
    };
    let PendingKind::Access { command, .. } = &pending.kind else {
        panic!()
    };
    assert_eq!(command.as_deref(), Some("psql -c 'select 1'"));
    ap.decide_restricted(request_id, OutputMode::Masked, Some("psql -c 'select 1'"))
        .await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id }).await,
        Response::AccessGranted { .. }
    ));
    // the exact pattern covers the same command with or without trailing blanks
    for cmd in ["psql -c 'select 1'", "psql -c 'select 1' \t"] {
        let r = agent.access_cmd(LOGIN, MAP, cmd).await;
        assert!(
            matches!(r, Response::AccessGranted { .. }),
            "{cmd:?}: {r:?}"
        );
    }
}

async fn grant_with(
    h: &H,
    ap: &mut Client,
    agent: &mut Client,
    map: &str,
) -> sesa_core::ids::GrantId {
    let Response::AccessGranted { grant_id, .. } = agent
        .access_approved(ap, LOGIN, map, GrantDuration::For(3600))
        .await
    else {
        panic!()
    };
    h.daemon.flush_mirror().await;
    grant_id
}

async fn update(ap: &mut Client, id: sesa_core::ids::GrantId, changes: GrantChanges) -> Response {
    ap.call(Request::UpdateGrant {
        grant_id: id,
        changes,
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn t20_update_grant_attributes_and_mirror() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = grant_with(&h, &mut ap, &mut agent, MAP).await;
    let mut events = h.approver().await;
    events.call(Request::Subscribe).await;
    let r = update(
        &mut ap,
        id,
        GrantChanges {
            expires: Some(GrantDuration::Unlimited),
            mapping: Some("DB_PASS=password".into()),
            reason: Some("new reason SECRETWORD".into()),
            output_mode: Some(sesa_core::model::OutputMode::ExitCodeOnly),
            command_pattern: Some(Some("psql *".into())),
            cwd_prefix: Some(Some("/work".into())),
            container: None,
            host: None,
            confirm_each_use: Some(false),
            claims: None,
        },
    )
    .await;
    let Response::GrantUpdated { grant } = r else {
        panic!("{r:?}")
    };
    assert_eq!(grant.expires_at, None);
    assert!(!grant.once);
    assert_eq!(grant.mapping.to_string(), "DB_PASS=password");
    assert_eq!(grant.reason, "new reason SECRETWORD");
    assert_eq!(
        grant.output_mode,
        sesa_core::model::OutputMode::ExitCodeOnly
    );
    assert_eq!(grant.command_pattern.as_deref(), Some("psql *"));
    assert_eq!(
        grant.bindings.cwd_prefix.as_deref(),
        Some(std::path::Path::new("/work"))
    );
    assert_eq!(h.daemon.store().grant(id).unwrap().unwrap(), *grant);
    events
        .event_where(|e| matches!(e, Event::GrantChanged { grant_id, .. } if *grant_id == id))
        .await;
    // mirror
    h.daemon.flush_mirror().await;
    let (_, v) = field_text(&h, MockFactory::LOGIN_ID).unwrap();
    assert_eq!(v.get("fields"), Some("DB_PASS=password"));
    assert_eq!(v.get("expires"), Some("unlimited"));
    assert_eq!(v.get("output"), Some("exit-code-only"));
    assert_eq!(v.get("command"), Some("psql *"));
    assert!(
        v.get("updated")
            .is_some_and(|u| u.ends_with(" by approver"))
    );
    // audit lists attributes, never values
    let ev = h.daemon.audit_tail(100);
    let e = ev
        .iter()
        .find(|e| e.kind == AuditKind::GrantUpdated)
        .unwrap();
    let d = e.detail.as_deref().unwrap();
    assert_eq!(
        d,
        "changed=mapping,expires,reason,output_mode,command_pattern,cwd_prefix"
    );
    assert!(!format!("{ev:?}").contains("SECRETWORD"));
    // clearing the pattern, once
    let Response::GrantUpdated { grant } = update(
        &mut ap,
        id,
        GrantChanges {
            expires: Some(GrantDuration::Once),
            command_pattern: Some(None),
            ..Default::default()
        },
    )
    .await
    else {
        panic!()
    };
    assert!(grant.once && grant.command_pattern.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn t21_update_grant_rejections() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = grant_with(&h, &mut ap, &mut agent, MAP).await;
    // agents cannot edit
    let r = update(
        &mut agent,
        id,
        GrantChanges {
            reason: Some("x".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(
        r,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    // missing field, agent_* field, empty change set
    for map in ["X=field:nothing-here", "X=field:agent_foo"] {
        let r = update(
            &mut ap,
            id,
            GrantChanges {
                mapping: Some(map.into()),
                ..Default::default()
            },
        )
        .await;
        assert!(
            matches!(
                r,
                Response::Error {
                    code: ErrorCode::BadRequest,
                    ..
                }
            ),
            "{map}: {r:?}"
        );
    }
    if let Response::Error { message, .. } = update(
        &mut ap,
        id,
        GrantChanges {
            mapping: Some("X=field:nothing-here".into()),
            ..Default::default()
        },
    )
    .await
    {
        assert!(message.contains("empty or does not exist"), "{message}");
    }
    assert!(matches!(
        update(&mut ap, id, GrantChanges::default()).await,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    assert_eq!(
        h.daemon
            .store()
            .grant(id)
            .unwrap()
            .unwrap()
            .mapping
            .to_string(),
        "DB_USER=username, DB_PASS=password"
    );
    // revoked grants cannot be edited
    ap.call(Request::Revoke { grant_id: id }).await;
    let r = update(
        &mut ap,
        id,
        GrantChanges {
            reason: Some("x".into()),
            ..Default::default()
        },
    )
    .await;
    let Response::Error { code, message } = r else {
        panic!()
    };
    assert_eq!(code, ErrorCode::Conflict);
    assert!(message.contains("revoked"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn t22_narrowed_mapping_needs_approval() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = grant_with(&h, &mut ap, &mut agent, MAP).await;
    assert!(matches!(
        agent.access(LOGIN, "DB_PASS=password", false).await,
        Response::AccessGranted { .. }
    ));
    let r = update(
        &mut ap,
        id,
        GrantChanges {
            mapping: Some("DB_USER=username".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(r, Response::GrantUpdated { .. }));
    assert!(matches!(
        agent.access(LOGIN, "DB_PASS=password", false).await,
        Response::AccessPending { .. }
    ));
}

// ---------------------------------------------------------------------------------------------
// P2.6b: multiple independent grants, grant handles, item-less requests

use sesa_core::ids::GrantId;
use sesa_core::model::OutputMode;
use sesa_core::policy::{ApprovalReason, GrantRejection};

fn doc_of(h: &H, item: uuid::Uuid) -> (String, GrantFieldDoc) {
    let b = h.factory.backend(&alice()).unwrap();
    let f = futures_lite(b.agent_fields(item)).unwrap();
    let (n, v) = f.into_iter().next().expect("mirror field");
    (n, GrantFieldDoc::parse(&v).unwrap())
}

/// All `agent_*` fields of an item as `(name, text)`.
fn agent_fields_of(h: &H, item: uuid::Uuid) -> Vec<(String, String)> {
    let b = h.factory.backend(&alice()).unwrap();
    futures_lite(b.agent_fields(item)).unwrap()
}

/// The mirror field of one grant (name ends with the grant id).
fn field_of(h: &H, item: uuid::Uuid, g: GrantId) -> Option<(String, GrantFieldValue)> {
    agent_fields_of(h, item)
        .into_iter()
        .find(|(n, _)| n.ends_with(&format!("_{g}")))
        .map(|(n, v)| (n, GrantFieldValue::parse(&v).unwrap()))
}

fn granted_id(r: &Response) -> GrantId {
    match r {
        Response::AccessGranted { grant_id, .. } => *grant_id,
        other => panic!("expected access_granted, got {other:?}"),
    }
}

/// Approves a command-bound request and returns the new grant.
async fn bound_grant(
    ap: &mut Client,
    agent: &mut Client,
    map: &str,
    command: &str,
    output: OutputMode,
    pattern: Option<&str>,
) -> GrantId {
    let Response::AccessPending { request_id } = agent.access_cmd(LOGIN, map, command).await else {
        panic!("expected a pending approval for `{command}`")
    };
    ap.decide_restricted(request_id, output, pattern).await;
    granted_id(&agent.call(Request::WaitDecision { request_id }).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn t30_two_grants_same_item_most_specific_wins() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let psql = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "psql -c 'select 1'",
        OutputMode::ExitCodeOnly,
        Some("psql *"),
    )
    .await;
    // a second, independent grant with another pattern and output mode (not merged)
    let npm = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "npm test",
        OutputMode::Masked,
        Some("npm *"),
    )
    .await;
    assert_ne!(psql, npm);
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 2);
    // both are usable, each with its own output mode
    let r = agent.access_cmd(LOGIN, MAP, "psql -c 'select 2'").await;
    assert_eq!(granted_id(&r), psql);
    assert!(matches!(
        r,
        Response::AccessGranted {
            output_mode: OutputMode::ExitCodeOnly,
            ..
        }
    ));
    let r = agent.access_cmd(LOGIN, MAP, "npm test").await;
    assert_eq!(granted_id(&r), npm);
    // a command that fits neither needs approval, reported relative to the command gap
    let Response::AccessPending { request_id } = agent.access_cmd(LOGIN, MAP, "curl x").await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Access {
        why,
        existing_grants,
        ..
    } = &requests[0].kind
    else {
        panic!()
    };
    assert_eq!(*why, ApprovalReason::CommandNotCovered);
    assert_eq!(existing_grants.len(), 2, "the approval offers both grants");
    ap.decide(request_id, false, GrantDuration::Once, None)
        .await;
    // a broader unbound grant added later does not displace the more specific ones
    let wide = granted_id(
        &agent
            .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
            .await,
    );
    assert_eq!(
        granted_id(&agent.access_cmd(LOGIN, MAP, "psql -c 'select 3'").await),
        psql
    );
    assert_eq!(
        granted_id(&agent.access_cmd(LOGIN, MAP, "curl y").await),
        wide
    );
    // a request without a command is only served by the unbound grant
    assert_eq!(granted_id(&agent.access(LOGIN, MAP, false).await), wide);
}

#[tokio::test(flavor = "multi_thread")]
async fn t31_extend_grant_replaces_and_merges() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let first = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    let Response::AccessPending { request_id } =
        agent.access(LOGIN, "DB_PASS=password", false).await
    else {
        panic!()
    };
    // the approval context lists the existing grant
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Access {
        existing_grants, ..
    } = &requests[0].kind
    else {
        panic!()
    };
    assert_eq!(existing_grants.len(), 1);
    assert_eq!(existing_grants[0].grant_id, first);
    assert_eq!(existing_grants[0].mapping, "DB_USER=username");
    // a foreign or unknown grant cannot be extended; the request stays pending
    let r = ap
        .decide_full(request_id, None, None, Some(GrantId::new()))
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
    let r = ap.decide_full(request_id, None, None, Some(first)).await;
    assert_eq!(r, Response::Ok);
    assert_eq!(
        granted_id(&agent.call(Request::WaitDecision { request_id }).await),
        first
    );
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1, "extended in place");
    assert_eq!(grants[0].targets, vec!["DB_USER", "DB_PASS"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn t32_one_mirror_field_per_grant_and_per_field_revocation() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let a = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "psql x",
        OutputMode::Masked,
        Some("psql *"),
    )
    .await;
    let b = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "npm x",
        OutputMode::None,
        Some("npm *"),
    )
    .await;
    let c = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    h.daemon.flush_mirror().await;
    // one field per grant: `agent_<name>_<grant id>`, first line `format: sesa/1`
    let bk = h.factory.backend(&alice()).unwrap();
    let all = agent_fields_of(&h, MockFactory::LOGIN_ID);
    assert_eq!(all.len(), 3);
    for id in [a, b, c] {
        let (name, v) = field_of(&h, MockFactory::LOGIN_ID, id).unwrap();
        assert_eq!(name, format!("agent_claude-code_{id}"));
        let text = all.iter().find(|(n, _)| *n == name).unwrap().1.clone();
        assert!(text.starts_with("format: sesa/1\ngrant: "), "{text}");
        assert_eq!(v.get("status"), Some("active"), "{id}");
        assert!(v.get("agent").is_some());
    }
    let fa = field_of(&h, MockFactory::LOGIN_ID, a).unwrap().1;
    let fb = field_of(&h, MockFactory::LOGIN_ID, b).unwrap().1;
    assert_eq!(fa.get("command"), Some("psql *"));
    assert_eq!(fb.get("output"), Some("none"));
    // `status: revoked` in one field revokes only that grant
    let (nb, mut vb) = field_of(&h, MockFactory::LOGIN_ID, b).unwrap();
    vb.set("status", "revoked");
    bk.external_set_field(MockFactory::LOGIN_ID, &nb, Some(&vb.to_string()));
    eventually(|| h.daemon.store().grant(b).unwrap().unwrap().status == GrantStatus::Revoked).await;
    for id in [a, c] {
        assert_eq!(
            h.daemon.store().grant(id).unwrap().unwrap().status,
            GrantStatus::Active
        );
    }
    // deleting the field of one grant revokes exactly that grant
    let (na, _) = field_of(&h, MockFactory::LOGIN_ID, a).unwrap();
    bk.external_set_field(MockFactory::LOGIN_ID, &na, None);
    eventually(|| h.daemon.store().grant(a).unwrap().unwrap().status == GrantStatus::Revoked).await;
    assert_eq!(
        h.daemon.store().grant(c).unwrap().unwrap().status,
        GrantStatus::Active
    );
    let (nc, _) = field_of(&h, MockFactory::LOGIN_ID, c).unwrap();
    bk.external_set_field(MockFactory::LOGIN_ID, &nc, None);
    eventually(|| h.daemon.store().grant(c).unwrap().unwrap().status == GrantStatus::Revoked).await;
    let ev = h.daemon.audit_tail(200);
    assert_eq!(
        ev.iter()
            .filter(|e| e.kind == AuditKind::GrantRevoked
                && e.detail.as_deref() == Some("source=vault"))
            .count(),
        3
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn t33_remove_mode_drops_only_the_revoked_field() {
    let cfg = format!("{BASE_CONFIG}\n[mirror]\non_revoke = \"remove\"\n");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let a = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    let b = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "psql x",
        OutputMode::Masked,
        Some("psql *"),
    )
    .await;
    h.daemon.flush_mirror().await;
    ap.call(Request::Revoke { grant_id: a }).await;
    h.daemon.flush_mirror().await;
    assert!(field_of(&h, MockFactory::LOGIN_ID, a).is_none());
    assert!(field_of(&h, MockFactory::LOGIN_ID, b).is_some());
    ap.call(Request::Revoke { grant_id: b }).await;
    h.daemon.flush_mirror().await;
    assert!(agent_fields_of(&h, MockFactory::LOGIN_ID).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn t34_access_by_grant_id() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (mut other, _) = h.pair(&mut ap, "Other").await;
    let g = granted_id(
        &agent
            .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
            .await,
    );
    // a response always carries the grant id, also when an existing grant matched
    assert_eq!(granted_id(&agent.access(LOGIN, MAP, false).await), g);
    // by handle: item and mapping are the grant's own
    let r = agent.access_grant(g, None, false).await;
    assert_eq!(granted_id(&r), g);
    assert_eq!(
        values(&r),
        vec![
            ("DB_USER".to_owned(), secrets::USERNAME.to_owned()),
            ("DB_PASS".to_owned(), secrets::PASSWORD.to_owned())
        ]
    );
    // the handle response names the item
    let Response::AccessGranted { item_name, .. } = &r else {
        panic!()
    };
    assert_eq!(item_name.as_deref(), Some("demo-login"));
    // another agent's id looks exactly like a missing one
    let foreign = other.access_grant(g, None, false).await;
    let missing = other.access_grant(GrantId::new(), None, false).await;
    for r in [&foreign, &missing] {
        assert!(
            matches!(
                r,
                Response::GrantRejected {
                    code: GrantRejection::UnknownGrant,
                    ..
                }
            ),
            "{r:?}"
        );
    }
    let (Response::GrantRejected { reason: a, .. }, Response::GrantRejected { reason: b, .. }) =
        (&foreign, &missing)
    else {
        panic!()
    };
    assert_eq!(a, b, "no details about foreign grants");
    // revoked
    ap.call(Request::Revoke { grant_id: g }).await;
    assert!(matches!(
        agent.access_grant(g, None, false).await,
        Response::GrantRejected {
            code: GrantRejection::Revoked,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn t35_handle_expired_consumed_lease_and_command() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // single-use grant: consumed after the first use
    let once = granted_id(
        &agent
            .access_approved(&mut ap, LOGIN, MAP, GrantDuration::Once)
            .await,
    );
    assert!(matches!(
        agent.access_grant(once, None, false).await,
        Response::GrantRejected {
            code: GrantRejection::Consumed,
            ..
        }
    ));
    // command-bound grant: another command needs approval (extend is offered), a fitting one not
    let g = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "npm test",
        OutputMode::Masked,
        Some("npm *"),
    )
    .await;
    assert_eq!(
        granted_id(&agent.access_grant(g, Some("npm run x"), false).await),
        g
    );
    let Response::AccessPending { request_id } = agent.access_grant(g, Some("curl x"), false).await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Access {
        why,
        grant,
        existing_grants,
        ..
    } = &requests[0].kind
    else {
        panic!()
    };
    assert_eq!(*why, ApprovalReason::CommandNotCovered);
    assert_eq!(*grant, Some(g));
    assert!(existing_grants.iter().any(|e| e.grant_id == g));
    // extend this grant: the pattern is replaced, the handle stays valid for the new command
    let r = ap
        .call(Request::Decide {
            request_id,
            approve: true,
            duration: GrantDuration::For(24 * 3600),
            renew_secs: None,
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: Some("curl *".into()),
            extend_grant: Some(g),
            item: None,
            groups: Default::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    assert_eq!(
        granted_id(&agent.call(Request::WaitDecision { request_id }).await),
        g
    );
    assert_eq!(
        granted_id(&agent.access_grant(g, Some("curl z"), false).await),
        g
    );
    // lapsed lease: approval (renewal), then the very same grant serves
    h.clock.advance_secs(3601);
    let Response::AccessPending { request_id } = agent.access_grant(g, Some("curl z"), false).await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        requests[0].kind,
        PendingKind::Access {
            why: ApprovalReason::LeaseExpired,
            ..
        }
    ));
    ap.decide(request_id, true, GrantDuration::Once, None).await;
    assert_eq!(
        granted_id(&agent.call(Request::WaitDecision { request_id }).await),
        g
    );
    // time expiry: a terminal rejection, whatever the lease says
    h.clock.advance_secs(24 * 3600);
    assert!(matches!(
        agent.access_grant(g, Some("curl z"), false).await,
        Response::GrantRejected {
            code: GrantRejection::Expired,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn t36_lease_renewal_with_several_grants() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let a = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "psql x",
        OutputMode::Masked,
        Some("psql *"),
    )
    .await;
    let b = bound_grant(
        &mut ap,
        &mut agent,
        MAP,
        "npm x",
        OutputMode::Masked,
        Some("npm *"),
    )
    .await;
    h.clock.advance_secs(3601);
    // covered by `a` behind the lapsed lease: the approval is a plain lease renewal
    let Response::AccessPending { request_id } = agent.access_cmd(LOGIN, MAP, "psql y").await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        requests[0].kind,
        PendingKind::Access {
            why: ApprovalReason::LeaseExpired,
            ..
        }
    ));
    ap.decide(request_id, true, GrantDuration::Once, None).await;
    assert_eq!(
        granted_id(&agent.call(Request::WaitDecision { request_id }).await),
        a
    );
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 2, "renewal creates no grant");
    assert_eq!(granted_id(&agent.access_cmd(LOGIN, MAP, "npm y").await), b);
}

const NETBOX: &str = "vw://home/alice/personal/demo-login";

#[tokio::test(flavor = "multi_thread")]
async fn t37_itemless_request_approver_picks_item_and_mapping() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = agent
        .access_itemless("DB_USER,DB_PASS=password", Some("demo"), false)
        .await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::PickItem {
        targets,
        hint,
        needs_item_pick,
        ..
    } = &requests[0].kind
    else {
        panic!("{:?}", requests[0].kind)
    };
    assert!(needs_item_pick);
    assert_eq!(hint.as_deref(), Some("demo"));
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].target, "DB_USER");
    assert_eq!(targets[1].selector.as_deref(), Some("password"));
    // approver must supply item and mapping
    let r = ap.decide_full(request_id, None, None, None).await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
    // all targets must be mapped, to non-empty fields of an existing item
    for (item, map) in [
        (NETBOX, "DB_USER=username"),
        (NETBOX, "DB_USER=username,DB_PASS=password,EXTRA=notes"),
        (
            "vw://home/alice/personal/empty-user",
            "DB_USER=username,DB_PASS=password",
        ),
        (
            "vw://home/alice/personal/nope",
            "DB_USER=username,DB_PASS=password",
        ),
        (NETBOX, "DB_USER=field:agent_x,DB_PASS=password"),
    ] {
        let r = ap
            .decide_full(request_id, Some(item), Some(map), None)
            .await;
        assert!(matches!(r, Response::Error { .. }), "{item} {map}: {r:?}");
    }
    let r = ap
        .decide_full(
            request_id,
            Some(NETBOX),
            Some("DB_USER=username,DB_PASS=password"),
            None,
        )
        .await;
    assert_eq!(r, Response::Ok);
    let got = agent.call(Request::WaitDecision { request_id }).await;
    let Response::AccessGranted {
        grant_id,
        item_name,
        ..
    } = &got
    else {
        panic!("{got:?}")
    };
    assert_eq!(item_name.as_deref(), Some("demo-login"));
    assert_eq!(values(&got).len(), 2);
    // the grant is an ordinary grant: reusable by handle and by item
    assert_eq!(
        granted_id(&agent.access_grant(*grant_id, None, false).await),
        *grant_id
    );
    assert_eq!(
        granted_id(&agent.access(NETBOX, MAP, false).await),
        *grant_id
    );
    // another agent cannot wait for it
    let (mut other, _) = h.pair(&mut ap, "Other").await;
    let r = other.call(Request::WaitDecision { request_id }).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn t38_itemless_validation_dry_run_and_deny() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // malformed targets and agent fields are rejected before any prompt
    for t in ["", "A,,B", "1A", "A,A"] {
        let r = agent.access_itemless(t, None, false).await;
        assert!(
            matches!(
                r,
                Response::Error {
                    code: ErrorCode::BadRequest,
                    ..
                }
            ),
            "{t}: {r:?}"
        );
    }
    let r = agent
        .access_itemless("X=field:agent_foo", None, false)
        .await;
    assert!(matches!(r, Response::AccessDenied { .. }), "{r:?}");
    assert!(
        matches!(ap.call(Request::ListPending).await, Response::Pending { requests } if requests.is_empty())
    );
    // dry run: only the grant is obtained, no values
    let Response::AccessPending { request_id } = agent
        .call(Request::Access {
            item: None,
            mapping: "DB_PASS".into(),
            reason: "r".into(),
            mode: sesa_core::model::AccessMode::Exec,
            wait: false,
            command: None,
            dry_run: true,
            grant: None,
            hint: None,
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
    else {
        panic!()
    };
    let r = ap
        .decide_full(request_id, Some(NETBOX), Some("DB_PASS=password"), None)
        .await;
    assert_eq!(r, Response::Ok);
    let got = agent.call(Request::WaitDecision { request_id }).await;
    assert!(
        matches!(&got, Response::AccessGranted { values, .. } if values.is_empty()),
        "{got:?}"
    );
    // denial works like for any request
    let Response::AccessPending { request_id } = agent.access_itemless("A_B", None, false).await
    else {
        panic!()
    };
    ap.decide(request_id, false, GrantDuration::Once, None)
        .await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id }).await,
        Response::AccessDenied { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn t39_create_grant_and_validation() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    let agent_id = agents[0].id;
    let create = |item: &str, map: &str, reason: Option<&str>| Request::CreateGrant {
        agent_id,
        item: item.into(),
        mapping: map.into(),
        reason: reason.map(str::to_owned),
        duration: GrantDuration::For(600),
        output_mode: Some(OutputMode::ExitCodeOnly),
        command_pattern: Some("psql *".into()),
        cwd_prefix: None,
        container: None,
        host: None,
        note: None,
        confirm_each_use: false,
        claims: Vec::new(),
    };
    // rejected like an access request: empty/missing fields, unknown item, agent fields, no reason
    for (item, map, reason) in [
        (LOGIN, "X=field:nope", Some("r")),
        (
            "vw://home/alice/personal/empty-user",
            "X=username",
            Some("r"),
        ),
        ("vw://home/alice/personal/nope", MAP, Some("r")),
        (LOGIN, "X=field:agent_foo", Some("r")),
        (LOGIN, MAP, None),
        (LOGIN, "", Some("r")),
    ] {
        let r = ap.call(create(item, map, reason)).await;
        assert!(matches!(r, Response::Error { .. }), "{item} {map}: {r:?}");
    }
    let r = ap.call(create(LOGIN, MAP, Some("ops"))).await;
    let Response::GrantCreated { grant } = r else {
        panic!("{r:?}")
    };
    assert_eq!(grant.command_pattern.as_deref(), Some("psql *"));
    assert_eq!(grant.output_mode, OutputMode::ExitCodeOnly);
    assert_eq!(grant.reason, "ops");
    // the agent can use it right away
    let got = agent.access_cmd(LOGIN, MAP, "psql -c x").await;
    assert_eq!(granted_id(&got), grant.id);
    // it is mirrored like any grant
    h.daemon.flush_mirror().await;
    let (_, doc) = doc_of(&h, MockFactory::LOGIN_ID);
    assert!(doc.block(grant.id).is_some());
    // unknown agent
    let r = ap
        .call(Request::CreateGrant {
            agent_id: sesa_core::ids::AgentId::new(),
            item: LOGIN.into(),
            mapping: MAP.into(),
            reason: Some("r".into()),
            duration: GrantDuration::Once,
            output_mode: None,
            command_pattern: None,
            cwd_prefix: None,
            container: None,
            host: None,
            note: None,
            confirm_each_use: false,
            claims: Vec::new(),
        })
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ),
        "{r:?}"
    );
}

/// The GUI's item picker sends the bare item id; an item of a non-default account (`bob`) must
/// still resolve (it failed with "item not found" before), on a hub as locally.
#[tokio::test(flavor = "multi_thread")]
async fn t37b_pick_bare_id_of_non_default_account() {
    let cfg = format!(
        "{BASE_CONFIG}\n[[account]]\nid = \"bob\"\ninstance = \"home\"\nemail = \"b@x\"\nauth = \"password\"\n"
    );
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let item = sesa_backend::mock::MockItem::login("only at bob", "bob-user", "bob-pass");
    let id = item.id;
    h.factory
        .backend(&AccountId::new("bob"))
        .expect("bob backend")
        .add_item(item);
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = agent
        .access_itemless("U=username,P=password", Some("demo"), false)
        .await
    else {
        panic!()
    };
    let r = ap
        .decide_full(
            request_id,
            Some(&id.to_string()),
            Some("U=username,P=password"),
            None,
        )
        .await;
    assert_eq!(r, Response::Ok);
    let Response::AccessGranted { item_name, .. } =
        agent.call(Request::WaitDecision { request_id }).await
    else {
        panic!()
    };
    assert_eq!(item_name.as_deref(), Some("only at bob"));
}

// ---- multi-part requests ----

const RO: &str = "vw://home/alice/personal/readonly-item";

fn part_item(item: &str, mapping: &str) -> sesa_ipc::proto::AccessPart {
    sesa_ipc::proto::AccessPart {
        item: Some(item.into()),
        mapping: mapping.into(),
        ..Default::default()
    }
}

fn part_grant(g: GrantId) -> sesa_ipc::proto::AccessPart {
    sesa_ipc::proto::AccessPart {
        grant: Some(g),
        ..Default::default()
    }
}

fn part_pick(targets: &str) -> sesa_ipc::proto::AccessPart {
    sesa_ipc::proto::AccessPart {
        mapping: targets.into(),
        ..Default::default()
    }
}

async fn multi(
    c: &mut common::Client,
    parts: Vec<sesa_ipc::proto::AccessPart>,
    renders: Vec<String>,
    wait: bool,
) -> Response {
    c.call(Request::Access {
        item: None,
        mapping: String::new(),
        reason: "integration test".into(),
        mode: sesa_core::model::AccessMode::Exec,
        wait,
        command: Some("netboxctl sync".into()),
        dry_run: false,
        grant: None,
        hint: None,
        parts,
        renders,
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn t60_multi_part_one_combined_approval_all_values() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = multi(
        &mut agent,
        vec![
            part_item(LOGIN, "NB_USER=username,NB_PASS=password"),
            part_item(RO, "SW_PASS=password"),
        ],
        vec!["netbox.yml".into()],
        false,
    )
    .await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    assert_eq!(requests.len(), 1, "one combined approval");
    let PendingKind::Multi {
        parts,
        pick_targets,
        renders,
        needs_item_pick,
        ..
    } = &requests[0].kind
    else {
        panic!("{:?}", requests[0].kind)
    };
    assert_eq!(parts.len(), 2);
    assert!(parts.iter().all(|p| p.why.is_some()));
    assert!(pick_targets.is_empty() && !needs_item_pick);
    assert_eq!(renders, &["netbox.yml".to_owned()]);
    ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    let got = agent.call(Request::WaitDecision { request_id }).await;
    let Response::AccessGranted { parts, .. } = &got else {
        panic!("{got:?}")
    };
    assert_eq!(parts.len(), 2, "one grant id per part");
    assert_ne!(parts[0].grant_id, parts[1].grant_id);
    assert_eq!(parts[1].targets, ["SW_PASS"]);
    let v = values(&got);
    assert_eq!(v.len(), 3);
    assert!(v.iter().any(|(k, _)| k == "NB_PASS"));
    assert!(v.iter().any(|(k, _)| k == "SW_PASS"));
    // one new grant per item
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 2);
    // the audit log names the templates, never values
    let Response::Audit { events } = ap.call(Request::AuditTail { n: 50 }).await else {
        panic!()
    };
    let text = serde_json::to_string(&events).unwrap();
    assert!(text.contains("renders=netbox.yml"));
    for (_, val) in &v {
        assert!(!text.contains(val.as_str()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn t61_multi_part_covered_parts_are_shown_and_served() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let first = granted_id(
        &agent
            .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
            .await,
    );
    // by grant handle + a new item
    let Response::AccessPending { request_id } = multi(
        &mut agent,
        vec![part_grant(first), part_item(RO, "SW_PASS=password")],
        vec![],
        false,
    )
    .await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Multi { parts, .. } = &requests[0].kind else {
        panic!()
    };
    assert_eq!(parts[0].why, None, "covered part shown as such");
    assert!(parts[1].why.is_some());
    ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    let got = agent.call(Request::WaitDecision { request_id }).await;
    assert_eq!(values(&got).len(), 3);
    let Response::AccessGranted { parts, .. } = &got else {
        panic!()
    };
    assert_eq!(parts[0].grant_id, first);
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 2, "only the uncovered part got a new grant");
}

#[tokio::test(flavor = "multi_thread")]
async fn t62_multi_part_all_covered_is_served_without_approval() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let a = granted_id(
        &agent
            .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
            .await,
    );
    let b = granted_id(
        &agent
            .access_approved(&mut ap, RO, "SW_PASS=password", GrantDuration::For(3600))
            .await,
    );
    let got = multi(
        &mut agent,
        vec![part_grant(a), part_grant(b)],
        vec![],
        false,
    )
    .await;
    let Response::AccessGranted { parts, .. } = &got else {
        panic!("{got:?}")
    };
    assert_eq!(parts.len(), 2);
    assert_eq!(values(&got).len(), 3);
    // a rejected handle rejects the whole request
    let r = multi(
        &mut agent,
        vec![part_grant(a), part_grant(GrantId::new())],
        vec![],
        false,
    )
    .await;
    assert!(matches!(r, Response::GrantRejected { .. }), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn t63_multi_part_duplicate_targets_and_deny() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = multi(
        &mut agent,
        vec![
            part_item(LOGIN, "TOKEN=password"),
            part_item(RO, "TOKEN=password"),
        ],
        vec![],
        false,
    )
    .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
    assert!(
        matches!(ap.call(Request::ListPending).await, Response::Pending { requests } if requests.is_empty())
    );
    // deny rejects everything and creates no grant
    let Response::AccessPending { request_id } = multi(
        &mut agent,
        vec![part_item(LOGIN, "A=password"), part_item(RO, "B=password")],
        vec![],
        false,
    )
    .await
    else {
        panic!()
    };
    ap.decide(request_id, false, GrantDuration::Once, None)
        .await;
    let r = agent.call(Request::WaitDecision { request_id }).await;
    assert!(matches!(r, Response::AccessDenied { .. }), "{r:?}");
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert!(grants.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn t64_itemless_targets_can_come_from_different_items() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = agent
        .access_itemless("NB_TOKEN=password,SW_PASS=password", Some("netbox"), false)
        .await
    else {
        panic!()
    };
    let decide = |groups: Vec<(&str, &str)>| Request::Decide {
        request_id,
        approve: true,
        duration: GrantDuration::For(3600),
        renew_secs: Some(3600),
        mapping: None,
        bindings: None,
        note: None,
        output_mode: None,
        command_pattern: None,
        extend_grant: None,
        item: None,
        groups: groups
            .into_iter()
            .map(|(i, m)| sesa_ipc::proto::PickGroup {
                item: i.into(),
                mapping: m.into(),
            })
            .collect(),
        scope: None,
        relay_trust: None,
        confirm_each_use: false,
        remote_trust: None,
    };
    // validated like a single pick: every target exactly once, nothing extra
    for bad in [
        vec![(LOGIN, "NB_TOKEN=password")],
        vec![
            (LOGIN, "NB_TOKEN=password"),
            (RO, "SW_PASS=password,X=username"),
        ],
        vec![
            (LOGIN, "NB_TOKEN=password,SW_PASS=username"),
            (RO, "SW_PASS=password"),
        ],
    ] {
        let r = ap.call(decide(bad)).await;
        assert!(matches!(r, Response::Error { .. }), "{r:?}");
    }
    assert_eq!(
        ap.call(decide(vec![
            (LOGIN, "NB_TOKEN=password"),
            (RO, "SW_PASS=password")
        ]))
        .await,
        Response::Ok
    );
    let got = agent.call(Request::WaitDecision { request_id }).await;
    let Response::AccessGranted { parts, .. } = &got else {
        panic!("{got:?}")
    };
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].item_name.as_deref(), Some("demo-login"));
    assert_eq!(parts[1].item_name.as_deref(), Some("readonly-item"));
    let v = values(&got);
    assert_eq!(v.len(), 2);
    assert_ne!(v[0].1, v[1].1);
}

#[tokio::test(flavor = "multi_thread")]
async fn t65_multi_part_with_item_less_and_named_parts() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { request_id } = multi(
        &mut agent,
        vec![part_item(LOGIN, "NB_PASS=password"), part_pick("SW_PASS")],
        vec![],
        false,
    )
    .await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Multi {
        parts,
        pick_targets,
        needs_item_pick,
        ..
    } = &requests[0].kind
    else {
        panic!()
    };
    assert_eq!(parts.len(), 1);
    assert_eq!(pick_targets.len(), 1);
    assert!(needs_item_pick);
    // the approval needs the pick
    let r = ap.decide_full(request_id, None, None, None).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    let r = ap
        .decide_full(request_id, Some(RO), Some("SW_PASS=password"), None)
        .await;
    assert_eq!(r, Response::Ok);
    let got = agent.call(Request::WaitDecision { request_id }).await;
    assert_eq!(values(&got).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn t66_single_part_renders_reach_the_approver() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let Response::AccessPending { .. } = agent
        .call(Request::Access {
            item: Some(LOGIN.into()),
            mapping: MAP.into(),
            reason: "r".into(),
            mode: sesa_core::model::AccessMode::Exec,
            wait: false,
            command: None,
            dry_run: false,
            grant: None,
            hint: None,
            parts: vec![],
            renders: vec!["a.conf".into(), "b\u{7}.conf".into()],
        })
        .await
    else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Access { renders, .. } = &requests[0].kind else {
        panic!()
    };
    assert_eq!(renders, &["a.conf".to_owned(), "b.conf".to_owned()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn t67_missing_block_needs_a_fresh_read_before_it_revokes() {
    use sesa_backend::mock::Call;
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let a = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    let b = grant_with(&h, &mut ap, &mut agent, "DB_PASS=password").await;
    h.daemon.flush_mirror().await;
    let bk = h.factory.backend(&alice()).unwrap();
    // a stale cache without the field of `a`, the server still has it
    let stale: Vec<(String, String)> = agent_fields_of(&h, MockFactory::LOGIN_ID)
        .into_iter()
        .filter(|(n, _)| !n.ends_with(&format!("_{a}")))
        .collect();
    assert_eq!(stale.len(), 1);
    bk.set_stale_agent_fields(MockFactory::LOGIN_ID, stale);
    bk.clear_calls();
    bk.emit(sesa_backend::BackendEvent::ItemChanged(
        MockFactory::LOGIN_ID,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(5500)).await;
    assert!(
        bk.calls()
            .contains(&Call::RefreshItem(MockFactory::LOGIN_ID)),
        "a fresh read was forced"
    );
    for id in [a, b] {
        assert_eq!(
            h.daemon.store().grant(id).unwrap().unwrap().status,
            GrantStatus::Active,
            "stale read without the block must not revoke"
        );
    }
    // an explicit `status: revoked` revokes immediately (no confirmation delay)
    let (nb, mut vb) = field_of(&h, MockFactory::LOGIN_ID, b).unwrap();
    vb.set("status", "revoked");
    bk.external_set_field(MockFactory::LOGIN_ID, &nb, Some(&vb.to_string()));
    eventually(|| h.daemon.store().grant(b).unwrap().unwrap().status == GrantStatus::Revoked).await;
    assert_eq!(
        h.daemon.store().grant(a).unwrap().unwrap().status,
        GrantStatus::Active
    );
}

fn legacy_text(fields: &[(String, String)], ids: &[GrantId]) -> String {
    // What an older version wrote: one field per agent, one block per grant, no format line.
    let mut doc = GrantFieldDoc::default();
    for id in ids {
        let (_, text) = fields
            .iter()
            .find(|(n, _)| n.ends_with(&format!("_{id}")))
            .unwrap();
        let mut v = GrantFieldValue::parse(text).unwrap();
        for k in ["format", "agent", "agent_name"] {
            v.remove(k);
        }
        v.set("note", "added by a human");
        *doc.block_mut(*id) = v;
    }
    doc.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn t68_legacy_multi_block_field_is_read_and_migrated_on_next_write() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let a = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    let b = grant_with(&h, &mut ap, &mut agent, "DB_PASS=password").await;
    h.daemon.flush_mirror().await;
    let bk = h.factory.backend(&alice()).unwrap();
    let agent_id = h.daemon.store().grant(a).unwrap().unwrap().agent_id;
    // replace the per-grant fields by one legacy field (agent id suffix, two blocks)
    let fields = agent_fields_of(&h, MockFactory::LOGIN_ID);
    let legacy = legacy_text(&fields, &[a, b]);
    for (n, _) in &fields {
        bk.external_set_field(MockFactory::LOGIN_ID, n, None);
    }
    bk.external_set_field(
        MockFactory::LOGIN_ID,
        &format!("agent_claude-code_{agent_id}"),
        Some(&legacy),
    );
    // both grants are still intact (read as legacy, no revocation)
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    for id in [a, b] {
        assert_eq!(
            h.daemon.store().grant(id).unwrap().unwrap().status,
            GrantStatus::Active
        );
    }
    // the next write (a new grant) migrates: one field per grant, the legacy field is gone
    let c = grant_with(
        &h,
        &mut ap,
        &mut agent,
        "DB_USER=username, DB_PASS=password",
    )
    .await;
    h.daemon.flush_mirror().await;
    // a write for `a` migrates the whole legacy field
    ap.call(Request::UpdateGrant {
        grant_id: a,
        changes: GrantChanges {
            reason: Some("migrated".into()),
            ..Default::default()
        },
    })
    .await;
    h.daemon.flush_mirror().await;
    let now = agent_fields_of(&h, MockFactory::LOGIN_ID);
    assert!(
        !now.iter()
            .any(|(n, _)| n.ends_with(&format!("_{agent_id}"))),
        "legacy field removed: {now:?}"
    );
    for id in [a, b, c] {
        let (name, v) = field_of(&h, MockFactory::LOGIN_ID, id).expect("per-grant field");
        assert_eq!(name, format!("agent_claude-code_{id}"));
        assert_eq!(v.get("format"), Some("sesa/1"));
    }
    // unknown key of the legacy block survived (b untouched, a rewritten)
    for id in [a, b] {
        assert_eq!(
            field_of(&h, MockFactory::LOGIN_ID, id)
                .unwrap()
                .1
                .get("note"),
            Some("added by a human")
        );
    }
    assert_eq!(
        field_of(&h, MockFactory::LOGIN_ID, a)
            .unwrap()
            .1
            .get("reason"),
        Some("migrated")
    );
    // deleting a per-grant field now revokes exactly that grant
    let (nb, _) = field_of(&h, MockFactory::LOGIN_ID, b).unwrap();
    bk.external_set_field(MockFactory::LOGIN_ID, &nb, None);
    eventually(|| h.daemon.store().grant(b).unwrap().unwrap().status == GrantStatus::Revoked).await;
    assert_eq!(
        h.daemon.store().grant(a).unwrap().unwrap().status,
        GrantStatus::Active
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn t69_deleting_a_legacy_field_revokes_all_its_grants() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let a = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    let b = grant_with(&h, &mut ap, &mut agent, "DB_PASS=password").await;
    h.daemon.flush_mirror().await;
    let bk = h.factory.backend(&alice()).unwrap();
    let agent_id = h.daemon.store().grant(a).unwrap().unwrap().agent_id;
    let fields = agent_fields_of(&h, MockFactory::LOGIN_ID);
    let legacy = legacy_text(&fields, &[a, b]);
    for (n, _) in &fields {
        bk.external_set_field(MockFactory::LOGIN_ID, n, None);
    }
    let lname = format!("agent_claude-code_{agent_id}");
    bk.external_set_field(MockFactory::LOGIN_ID, &lname, Some(&legacy));
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    bk.external_set_field(MockFactory::LOGIN_ID, &lname, None);
    for id in [a, b] {
        eventually(|| h.daemon.store().grant(id).unwrap().unwrap().status == GrantStatus::Revoked)
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn t70_unknown_keys_are_preserved_and_unknown_format_is_not_a_revocation() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let a = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    h.daemon.flush_mirror().await;
    let bk = h.factory.backend(&alice()).unwrap();
    let (name, mut v) = field_of(&h, MockFactory::LOGIN_ID, a).unwrap();
    v.set("note", "keep me");
    bk.external_set_field(MockFactory::LOGIN_ID, &name, Some(&v.to_string()));
    ap.call(Request::UpdateGrant {
        grant_id: a,
        changes: GrantChanges {
            reason: Some("again".into()),
            ..Default::default()
        },
    })
    .await;
    h.daemon.flush_mirror().await;
    let (_, v) = field_of(&h, MockFactory::LOGIN_ID, a).unwrap();
    assert_eq!(v.get("note"), Some("keep me"));
    assert_eq!(v.get("reason"), Some("again"));
    assert_eq!(v.lines().last().unwrap().0, "note");
    // an unknown major version is unreadable: neither a revocation nor overwritten
    let newer = v.to_string().replace("sesa/1", "sesa/2");
    bk.external_set_field(MockFactory::LOGIN_ID, &name, Some(&newer));
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    assert_eq!(
        h.daemon.store().grant(a).unwrap().unwrap().status,
        GrantStatus::Active
    );
    ap.call(Request::UpdateGrant {
        grant_id: a,
        changes: GrantChanges {
            reason: Some("third".into()),
            ..Default::default()
        },
    })
    .await;
    h.daemon.flush_mirror().await;
    assert!(
        agent_fields_of(&h, MockFactory::LOGIN_ID)
            .iter()
            .any(|(n, t)| *n == name && *t == newer),
        "the field of an unknown format version is left untouched"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn t71_long_reason_is_truncated_in_the_mirror_only() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude Code").await;
    let a = grant_with(&h, &mut ap, &mut agent, "DB_USER=username").await;
    let long = "r".repeat(9000);
    let r = update(
        &mut ap,
        a,
        GrantChanges {
            reason: Some(long),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    h.daemon.flush_mirror().await;
    let g = h.daemon.store().grant(a).unwrap().unwrap();
    assert_eq!(g.reason.len(), 9000, "the database keeps the full reason");
    let all = agent_fields_of(&h, MockFactory::LOGIN_ID);
    assert_eq!(all.len(), 1);
    assert!(
        all[0].1.chars().count() < 4500,
        "{}",
        all[0].1.chars().count()
    );
    assert!(GrantFieldValue::parse(&all[0].1).unwrap().view().is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn exact_command_pattern_with_wildcards_is_refused() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let cmd = "psql -c 'select * from users'";
    let Response::AccessPending { request_id } = agent.access_cmd(LOGIN, MAP, cmd).await else {
        panic!()
    };
    // the raw command as pattern would also cover other commands (`*` is a wildcard)
    let r = ap
        .call(Request::Decide {
            request_id,
            approve: true,
            duration: GrantDuration::For(3600),
            renew_secs: None,
            mapping: None,
            bindings: None,
            note: None,
            output_mode: Some(OutputMode::Masked),
            command_pattern: Some(cmd.into()),
            extend_grant: None,
            item: None,
            groups: Default::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
    // an explicit wildcard pattern is still accepted
    ap.decide_restricted(request_id, OutputMode::Masked, Some("psql *"))
        .await;
}
