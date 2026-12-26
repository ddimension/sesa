//! "Always confirm" (I1, ADR 0020): item policy `sesa_policy` and the grant flag
//! `confirm_each_use`. A live grant covers the request, but every use needs a fresh light
//! confirmation. Mock backend, dummy data only.

mod common;

use common::*;
use sesa_backend::VaultBackend;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, GrantId, RequestId};
use sesa_core::item_policy::{ConfirmMode, ConfirmReason};
use sesa_core::model::{AuditKind, GrantStatus};
use sesa_core::policy::ApprovalReason;
use sesa_ipc::proto::*;
use uuid::Uuid;

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn values(r: &Response) -> Vec<(String, String)> {
    match r {
        Response::AccessGranted { values, .. } => values
            .iter()
            .map(|(t, v)| (t.clone(), v.expose().to_owned()))
            .collect(),
        other => panic!("expected access_granted, got {other:?}"),
    }
}

async fn grants(ap: &mut Client) -> Vec<sesa_core::model::Grant> {
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    grants
}

async fn set_policy(ap: &mut Client, item: &str, confirm: ConfirmMode) -> Response {
    ap.call(Request::SetItemPolicy {
        item: item.into(),
        confirm,
    })
    .await
}

/// The pending request the agent's last call created.
async fn pending_confirm(ap: &mut Client, id: RequestId) -> ConfirmUseInfo {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let p = requests.iter().find(|p| p.id == id).expect("pending");
    let PendingKind::Access {
        why, confirm_use, ..
    } = &p.kind
    else {
        panic!("not an access request")
    };
    assert_eq!(*why, ApprovalReason::ConfirmUse);
    confirm_use.clone().expect("confirm_use set")
}

async fn expect_pending(r: Response) -> RequestId {
    let Response::AccessPending { request_id } = r else {
        panic!("expected a pending confirmation, got {r:?}")
    };
    request_id
}

async fn agent_id(ap: &mut Client) -> sesa_core::ids::AgentId {
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    agents[0].id
}

#[tokio::test]
async fn item_policy_confirm_allow_and_deny() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // normal approval creates the grant and serves at once
    let first = agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await;
    assert_eq!(values(&first).len(), 2);
    // covered: served without a question
    assert_eq!(values(&agent.access(LOGIN, MAP, false).await).len(), 2);

    let r = set_policy(&mut ap, LOGIN, ConfirmMode::Always).await;
    assert!(
        matches!(
            r,
            Response::ItemPolicy {
                confirm: ConfirmMode::Always,
                ..
            }
        ),
        "{r:?}"
    );
    let b = h.factory.backend(&alice()).unwrap();
    let item = b.resolve(&LOGIN.parse().unwrap()).await.unwrap().id;
    let raw = b
        .custom_value(item, "sesa_policy")
        .expect("stored in the item");
    assert_eq!(raw, "format: sesa/1\nconfirm: always");

    // the grant still covers, but this use needs a confirmation
    let id = expect_pending(agent.access(LOGIN, MAP, false).await).await;
    let ci = pending_confirm(&mut ap, id).await;
    assert_eq!(ci.reason, ConfirmReason::ItemPolicy);
    assert_eq!(grants(&mut ap).await.len(), 1);
    ap.decide(id, true, GrantDuration::Once, None).await;
    let r = agent.call(Request::WaitDecision { request_id: id }).await;
    assert_eq!(values(&r).len(), 2);
    // no second grant, one more use
    let gs = grants(&mut ap).await;
    assert_eq!(gs.len(), 1);
    assert_eq!(gs[0].uses, 3);

    // deny: this use only
    let id = expect_pending(agent.access(LOGIN, MAP, false).await).await;
    ap.decide(id, false, GrantDuration::Once, None).await;
    let r = agent.call(Request::WaitDecision { request_id: id }).await;
    assert!(matches!(r, Response::AccessDenied { .. }), "{r:?}");
    let gs = grants(&mut ap).await;
    assert_eq!(gs[0].status, GrantStatus::Active);
    assert_eq!(gs[0].uses, 3);

    // wait=true blocks until the confirmation (the way run / helpers use it)
    let mut ap2 = h.approver().await;
    let t = tokio::spawn(async move { agent.access(LOGIN, MAP, true).await });
    let ev = ap2
        .event_where(|e| matches!(e, Event::NewApprovalRequest { .. }))
        .await;
    let Event::NewApprovalRequest { pending } = ev else {
        unreachable!()
    };
    ap2.decide(pending.id, true, GrantDuration::Once, None)
        .await;
    assert_eq!(values(&t.await.unwrap()).len(), 2);

    // audit
    let kinds: Vec<AuditKind> = h.daemon.audit_tail(1000).iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::UseConfirmed));
    assert!(kinds.contains(&AuditKind::UseDenied));
    assert!(kinds.contains(&AuditKind::ItemPolicyChanged));
}

#[tokio::test]
async fn policy_set_in_the_vault_and_removed() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    agent
        .access_approved(&mut ap, LOGIN, MAP, GrantDuration::For(3600))
        .await;
    let item = b.resolve(&LOGIN.parse().unwrap()).await.unwrap().id;
    // the user edits the item in Vaultwarden; unknown lines survive a later change
    b.external_set_field(
        item,
        "sesa_policy",
        Some("format: sesa/1\nconfirm: always\nnote: mine"),
    );
    expect_pending(agent.access(LOGIN, MAP, false).await).await;
    // an unreadable newer format version is ignored (and never rewritten)
    b.external_set_field(item, "sesa_policy", Some("format: sesa/9\nconfirm: always"));
    assert_eq!(values(&agent.access(LOGIN, MAP, false).await).len(), 2);
    let r = set_policy(&mut ap, LOGIN, ConfirmMode::Off).await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "{r:?}"
    );
    assert_eq!(
        b.custom_value(item, "sesa_policy").as_deref(),
        Some("format: sesa/9\nconfirm: always")
    );
    // known format: `off` keeps unknown lines
    b.external_set_field(
        item,
        "sesa_policy",
        Some("format: sesa/1\nconfirm: always\nnote: mine"),
    );
    assert!(matches!(
        set_policy(&mut ap, LOGIN, ConfirmMode::Off).await,
        Response::ItemPolicy { .. }
    ));
    assert_eq!(
        b.custom_value(item, "sesa_policy").as_deref(),
        Some("format: sesa/1\nnote: mine")
    );
    assert_eq!(values(&agent.access(LOGIN, MAP, false).await).len(), 2);
    // nothing but the format line left: the field is removed
    b.external_set_field(item, "sesa_policy", Some("format: sesa/1\nconfirm: always"));
    set_policy(&mut ap, LOGIN, ConfirmMode::Off).await;
    assert_eq!(b.custom_value(item, "sesa_policy"), None);
}

#[tokio::test]
async fn once_grant_is_consumed_only_when_confirmed() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let aid = agent_id(&mut ap).await;
    let created = ap
        .call(Request::CreateGrant {
            agent_id: aid,
            item: LOGIN.into(),
            mapping: MAP.into(),
            reason: Some("t".into()),
            duration: GrantDuration::Once,
            output_mode: None,
            command_pattern: None,
            cwd_prefix: None,
            container: None,
            host: None,
            note: None,
            confirm_each_use: true,
            claims: Vec::new(),
        })
        .await;
    let Response::GrantCreated { grant } = created else {
        panic!("{created:?}")
    };
    assert!(grant.confirm_each_use);
    let gid = grant.id;

    // deny: the once grant stays
    let id = expect_pending(agent.access(LOGIN, MAP, false).await).await;
    assert_eq!(
        pending_confirm(&mut ap, id).await.reason,
        ConfirmReason::GrantFlag
    );
    ap.decide(id, false, GrantDuration::Once, None).await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id: id }).await,
        Response::AccessDenied { .. }
    ));
    let g = &grants(&mut ap).await[0];
    assert_eq!((g.status, g.uses), (GrantStatus::Active, 0));

    // allow: served and consumed
    let id = expect_pending(agent.access_grant(gid, None, false).await).await;
    ap.decide(id, true, GrantDuration::Once, None).await;
    let r = agent.call(Request::WaitDecision { request_id: id }).await;
    assert_eq!(values(&r).len(), 2);
    let g = &grants(&mut ap).await[0];
    assert_eq!((g.status, g.uses), (GrantStatus::Consumed, 1));
    // consumed: a new access needs a normal approval again
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    let kind = &requests.iter().find(|p| p.id == request_id).unwrap().kind;
    let PendingKind::Access {
        why, confirm_use, ..
    } = kind
    else {
        panic!()
    };
    assert_eq!(*why, ApprovalReason::NoGrant);
    assert!(confirm_use.is_none());
}

#[tokio::test]
async fn grant_flag_edit_dry_run_and_mirror_line() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    // approving with the checkbox creates a grant with the flag
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    let r = ap
        .call(Request::Decide {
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
            groups: Default::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: true,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    // the approval itself served this use
    assert_eq!(
        values(&agent.call(Request::WaitDecision { request_id }).await).len(),
        2
    );
    let g = grants(&mut ap).await.remove(0);
    assert!(g.confirm_each_use);
    h.daemon.flush_mirror().await;
    let item = b.resolve(&LOGIN.parse().unwrap()).await.unwrap().id;
    let fields = b.agent_fields(item).await.unwrap();
    assert!(
        fields
            .iter()
            .any(|(_, v)| v.contains("\nconfirm: each_use\n")),
        "{fields:?}"
    );

    // dry run is not a use: no confirmation
    let r = agent.access_dry(LOGIN, MAP, false).await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");
    // a covered use asks
    expect_pending(agent.access(LOGIN, MAP, false).await).await;

    // an approver edit removes the flag (and the mirror line)
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: g.id,
            changes: GrantChanges {
                confirm_each_use: Some(false),
                ..Default::default()
            },
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    h.daemon.flush_mirror().await;
    let fields = b.agent_fields(item).await.unwrap();
    assert!(
        fields.iter().all(|(_, v)| !v.contains("confirm: each_use")),
        "{fields:?}"
    );
    assert_eq!(values(&agent.access(LOGIN, MAP, false).await).len(), 2);
}

#[tokio::test]
async fn agents_cannot_see_or_set_the_policy_field() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let item = b.resolve(&LOGIN.parse().unwrap()).await.unwrap().id;
    b.external_set_field(item, "sesa_policy", Some("format: sesa/1\nconfirm: always"));
    // not selectable, not readable
    let r = agent.access(LOGIN, "P=field:sesa_policy", false).await;
    assert!(
        matches!(r, Response::Error { .. } | Response::AccessDenied { .. }),
        "{r:?}"
    );
    // approver-only request
    let r = set_policy(&mut agent, LOGIN, ConfirmMode::Off).await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "{r:?}"
    );
    assert_eq!(
        b.custom_value(item, "sesa_policy").as_deref(),
        Some("format: sesa/1\nconfirm: always")
    );
    // never in the listed fields
    let Response::Items { items } = ap
        .call(Request::ListItems {
            account: None,
            scope_of: None,
        })
        .await
    else {
        panic!()
    };
    let li = items.iter().find(|i| i.item.id == item).unwrap();
    assert!(li.confirm_always);
    assert!(
        li.item
            .fields
            .iter()
            .all(|f| !f.selector.to_string().contains("sesa_policy"))
    );
}

#[tokio::test]
async fn verify_honours_the_policy() {
    let h = H::unlocked().await;
    let b = h.factory.backend(&alice()).unwrap();
    let it = MockItem::login("verify-demo", "u", "dummy-verify-pw-9");
    let id: Uuid = it.id;
    b.add_item(it);
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let item = "vw://home/alice/personal/verify-demo";
    let req = || Request::VerifySecret {
        item: Some(item.into()),
        grant: None,
        field: "password".into(),
        candidate: SecretValue::new("dummy-verify-pw-9"),
        binary: false,
        source: VerifySource::Literal,
        reason: "drift check".into(),
        wait: false,
    };
    let Response::AccessPending { request_id } = agent.call(req()).await else {
        panic!()
    };
    ap.decide(request_id, true, GrantDuration::For(3600), None)
        .await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id }).await,
        Response::Verified { .. }
    ));
    assert!(matches!(agent.call(req()).await, Response::Verified { .. }));
    b.external_set_field(id, "sesa_policy", Some("format: sesa/1\nconfirm: always"));
    let rid = expect_pending(agent.call(req()).await).await;
    assert_eq!(
        pending_confirm(&mut ap, rid).await.reason,
        ConfirmReason::ItemPolicy
    );
    ap.decide(rid, true, GrantDuration::Once, None).await;
    assert!(matches!(
        agent.call(Request::WaitDecision { request_id: rid }).await,
        Response::Verified { .. }
    ));
    let _: Option<GrantId> = None;
}

#[tokio::test]
async fn extending_a_grant_keeps_its_confirm_each_use_flag() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let aid = agent_id(&mut ap).await;
    let Response::GrantCreated { grant } = ap
        .call(Request::CreateGrant {
            agent_id: aid,
            item: LOGIN.into(),
            mapping: MAP.into(),
            reason: Some("t".into()),
            duration: GrantDuration::For(3600),
            output_mode: None,
            command_pattern: Some("psql *".into()),
            cwd_prefix: None,
            container: None,
            host: None,
            note: None,
            confirm_each_use: true,
            claims: Vec::new(),
        })
        .await
    else {
        panic!()
    };
    let gid = grant.id;
    let Response::AccessPending { request_id } = agent.access_cmd(LOGIN, MAP, "curl x").await
    else {
        panic!("expected an approval for the uncovered command")
    };
    // the frontends send no flag when extending; the grant must keep asking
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
            command_pattern: Some("curl *".into()),
            extend_grant: Some(gid),
            item: None,
            groups: Default::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    let g = grants(&mut ap).await.remove(0);
    assert_eq!(g.id, gid);
    assert_eq!(g.command_pattern.as_deref(), Some("curl *"));
    assert!(g.confirm_each_use, "an extension must not clear the flag");
}
