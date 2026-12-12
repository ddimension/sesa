mod common;

use common::*;
use sesa_backend::VaultBackend;
use sesa_backend::mock::Call;
use sesa_core::config::Config;
use sesa_core::duration::GrantDuration;
use sesa_core::grant_field::GrantFieldValue;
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
    // merged into the single grant of this agent+item
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].targets, vec!["DB_USER", "DB_PASS"]);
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
    let Response::Status { accounts } = ap.call(Request::Status).await else {
        panic!()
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
    assert_eq!((rep.removed.len(), rep.added.len()), (1, 1));
    assert_eq!(h.factory.created_count(), n + 1);
    let _: Config = h.daemon.config().as_ref().clone();

    // config file missing (daemon started before `sesa server add` created it): reload works,
    // first as an empty configuration, then picks the file up once it exists
    std::fs::remove_file(&h.config_path).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.removed.len(), 1);
    assert!(status(&mut ap).await.is_empty());
    std::fs::write(&h.config_path, BASE_CONFIG).unwrap();
    let rep = h.daemon.reload_config().await.unwrap();
    assert_eq!(rep.added, vec!["alice"]);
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
