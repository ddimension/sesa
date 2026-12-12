//! Docker / git credential helpers (ADR 0017): attribution, access flow, command-pattern
//! binding, store -> inbox, erase, list, locked accounts and audit hygiene. Dummy data only.

mod common;

use common::*;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_core::secret::SecretOrigin;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;

const PW: &str = "dummy-registry-pass-1";
const TOKEN: &str = "dummy-deploy-token-2";

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn cfg(extra: &str) -> String {
    format!("{BASE_CONFIG}\n{extra}")
}

async fn world(extra: &str) -> H {
    let h = H::start(&cfg(extra), MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&alice()).expect("backend");
    b.add_item(MockItem::login("registry", "dummy-user", PW).with_uri(
        "https://registry.example.org",
        Some(sesa_core::secret::UriMatch::Host),
    ));
    b.add_item(
        MockItem::login("registry two", "dummy-user2", "dummy-pw-other").with_uri(
            "https://other.example.net",
            Some(sesa_core::secret::UriMatch::Host),
        ),
    );
    b.add_item(
        MockItem::login("hub", "hubuser", "dummy-hub-pass").with_uri(
            "https://index.docker.io",
            Some(sesa_core::secret::UriMatch::Host),
        ),
    );
    b.add_item(
        MockItem::login("git host", "gituser", "dummy-git-pass").with_uri(
            "https://git.example.org",
            Some(sesa_core::secret::UriMatch::Host),
        ),
    );
    b.add_item(
        MockItem::login("git host b", "otheruser", "dummy-git-pass-b").with_uri(
            "https://git.example.org",
            Some(sesa_core::secret::UriMatch::Host),
        ),
    );
    b.add_item(MockItem::login("deploy", "deployer", "unused").with_custom(
        "deploy_token",
        TOKEN,
        true,
    ));
    h
}

async fn helper(h: &H, kind: HelperKind) -> Client {
    let (c, reply) =
        Client::connect(h.daemon.socket_path(), ClientAuth::Helper { helper: kind }).await;
    assert!(
        matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Helper,
                ..
            })
        ),
        "{reply:?}"
    );
    c
}

fn req(kind: HelperKind, op: HelperOp, target: &str) -> Request {
    Request::HelperCredential {
        helper: kind,
        op,
        target: target.into(),
        protocol: (kind == HelperKind::Git).then(|| "https".into()),
        path: None,
        username: None,
        secret: None,
        import: false,
    }
}

fn store_req(kind: HelperKind, target: &str, user: &str, secret: &str) -> Request {
    let Request::HelperCredential {
        helper,
        op: _,
        target,
        protocol,
        path,
        ..
    } = req(kind, HelperOp::Store, target)
    else {
        unreachable!()
    };
    Request::HelperCredential {
        helper,
        op: HelperOp::Store,
        target,
        protocol,
        path,
        username: Some(user.into()),
        secret: Some(SecretValue::new(secret)),
        import: false,
    }
}

fn found(r: &Response) -> (String, String) {
    match r {
        Response::Helper {
            outcome: HelperOutcome::Found,
            username: Some(u),
            secret: Some(s),
            ..
        } => (u.clone(), s.expose().to_owned()),
        other => panic!("expected found, got {other:?}"),
    }
}

fn outcome(r: &Response) -> HelperOutcome {
    match r {
        Response::Helper { outcome, .. } => *outcome,
        other => panic!("expected a helper answer, got {other:?}"),
    }
}

async fn next_helper_pending(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| {
            matches!(e, Event::NewApprovalRequest { pending } if match &pending.kind {
                PendingKind::Access { helper, .. } | PendingKind::PickItem { helper, .. } => helper.is_some(),
                _ => false,
            })
        })
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

fn helper_of(p: &PendingApproval) -> HelperInfo {
    match &p.kind {
        PendingKind::Access { helper, .. } | PendingKind::PickItem { helper, .. } => {
            *helper.clone().expect("helper block")
        }
        _ => panic!("not an access request"),
    }
}

/// Sends a get, approves it for 8 h and returns the answer.
async fn get_approved(h: &H, ap: &mut Client, kind: HelperKind, target: &str) -> Response {
    let mut c = helper(h, kind).await;
    let id = c.send(req(kind, HelperOp::Get, target)).await;
    let p = next_helper_pending(ap).await;
    ap.decide(p.id, true, GrantDuration::For(8 * 3600), Some(3600))
        .await;
    c.recv(id).await
}

#[tokio::test]
async fn get_needs_approval_then_grant_serves_and_pseudo_agent_is_created() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let id = c
        .send(req(
            HelperKind::Docker,
            HelperOp::Get,
            "https://registry.example.org:443/v2/",
        ))
        .await;
    let p = next_helper_pending(&mut ap).await;
    assert_eq!(p.agent_name, "docker client");
    let info = helper_of(&p);
    assert_eq!(info.helper, HelperKind::Docker);
    assert_eq!(info.target, "registry.example.org");
    assert_eq!(info.command, "docker-credential get registry.example.org");
    let PendingKind::Access { mapping, mode, .. } = &p.kind else {
        panic!()
    };
    assert_eq!(mapping.to_string(), "USERNAME=username, SECRET=password");
    assert_eq!(*mode, sesa_core::model::AccessMode::Exec);
    ap.decide(p.id, true, GrantDuration::For(8 * 3600), Some(3600))
        .await;
    let r = c.recv(id).await;
    assert_eq!(found(&r), ("dummy-user".into(), PW.into()));
    // The grant now serves without a new approval (also from a fresh helper process).
    let mut c2 = helper(&h, HelperKind::Docker).await;
    let r = c2
        .call(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    assert_eq!(found(&r).1, PW);
    // The pseudo agent exists and is listed.
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    assert!(agents.iter().any(|a| a.display_name == "docker client"));
}

#[tokio::test]
async fn denied_and_unknown_registry() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let id = c
        .send(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    let p = next_helper_pending(&mut ap).await;
    ap.decide(p.id, false, GrantDuration::Once, None).await;
    assert!(matches!(c.recv(id).await, Response::AccessDenied { .. }));
    // No item matches: a plain "not found", no approval.
    let r = c
        .call(req(
            HelperKind::Docker,
            HelperOp::Get,
            "nothing.example.invalid",
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::NotFound);
}

#[tokio::test]
async fn docker_hub_aliases_resolve_to_one_target() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let r = get_approved(
        &h,
        &mut ap,
        HelperKind::Docker,
        "https://index.docker.io/v1/",
    )
    .await;
    assert_eq!(found(&r).0, "hubuser");
    let mut c = helper(&h, HelperKind::Docker).await;
    for alias in ["docker.io", "registry-1.docker.io", "index.docker.io"] {
        let r = c.call(req(HelperKind::Docker, HelperOp::Get, alias)).await;
        assert_eq!(found(&r).0, "hubuser", "{alias}");
    }
}

#[tokio::test]
async fn command_pattern_binds_a_grant_to_registries() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let id = c
        .send(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    let p = next_helper_pending(&mut ap).await;
    ap.decide_restricted(
        p.id,
        sesa_core::model::OutputMode::Masked,
        Some("docker-credential get registry.example.org"),
    )
    .await;
    assert_eq!(found(&c.recv(id).await).1, PW);
    // Same registry: served; a different registry (other item) needs its own approval.
    let r = c
        .call(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org:443",
        ))
        .await;
    assert_eq!(found(&r).1, PW);
    let id = c
        .send(req(HelperKind::Docker, HelperOp::Get, "other.example.net"))
        .await;
    let p = next_helper_pending(&mut ap).await;
    assert_eq!(helper_of(&p).target, "other.example.net");
    ap.decide(p.id, false, GrantDuration::Once, None).await;
    assert!(matches!(c.recv(id).await, Response::AccessDenied { .. }));
}

#[tokio::test]
async fn configured_entry_with_token_user_and_custom_field() {
    let extra = r#"
[[credential_helpers.docker]]
server = "*.corp.example"
item = "deploy"
username = "<token>"
secret = "field:deploy_token"
"#;
    let h = world(extra).await;
    let mut ap = h.approver().await;
    let r = get_approved(
        &h,
        &mut ap,
        HelperKind::Docker,
        "registry.corp.example:5000",
    )
    .await;
    assert_eq!(found(&r), ("<token>".into(), TOKEN.into()));
}

#[tokio::test]
async fn git_get_username_filter_and_protocol() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Git).await;
    // Two items match the host; git names a user: only that item is asked for.
    let Request::HelperCredential {
        helper: k,
        op,
        target,
        protocol,
        ..
    } = req(HelperKind::Git, HelperOp::Get, "git.example.org")
    else {
        unreachable!()
    };
    let with_user = |u: &str| Request::HelperCredential {
        helper: k,
        op,
        target: target.clone(),
        protocol: protocol.clone(),
        path: Some("group/repo.git".into()),
        username: Some(u.into()),
        secret: None,
        import: false,
    };
    let id = c.send(with_user("otheruser")).await;
    let p = next_helper_pending(&mut ap).await;
    let info = helper_of(&p);
    assert_eq!(p.agent_name, "git client");
    assert_eq!(
        info.command,
        "git-credential get https://git.example.org/group/repo.git"
    );
    assert!(matches!(p.kind, PendingKind::Access { .. }));
    ap.decide(p.id, true, GrantDuration::For(3600), Some(3600))
        .await;
    assert_eq!(
        found(&c.recv(id).await),
        ("otheruser".into(), "dummy-git-pass-b".into())
    );
    // A user that no item has: not found, no approval.
    let r = c.call(with_user("nobody")).await;
    assert_eq!(outcome(&r), HelperOutcome::NotFound);
    // Without a user two items match: the approver picks.
    let id = c
        .send(req(HelperKind::Git, HelperOp::Get, "git.example.org"))
        .await;
    let p = next_helper_pending(&mut ap).await;
    assert!(matches!(p.kind, PendingKind::PickItem { .. }));
    ap.decide(p.id, false, GrantDuration::Once, None).await;
    assert!(matches!(c.recv(id).await, Response::AccessDenied { .. }));
    // http is not served by default.
    let Request::HelperCredential { target, .. } =
        req(HelperKind::Git, HelperOp::Get, "git.example.org")
    else {
        unreachable!()
    };
    let r = c
        .call(Request::HelperCredential {
            helper: HelperKind::Git,
            op: HelperOp::Get,
            target,
            protocol: Some("http".into()),
            path: None,
            username: None,
            secret: None,
            import: false,
        })
        .await;
    assert_eq!(outcome(&r), HelperOutcome::NotFound);
}

#[tokio::test]
async fn registered_agent_by_project_and_agent_role_attribution() {
    let h = world("").await;
    let mut ap = h.approver().await;
    // An agent paired for the project this test runs in: the helper is attributed to it.
    let cwd = std::env::current_dir().unwrap();
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "Claude".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "Claude".into(),
            public_key: None,
            project: Some(cwd),
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!("pair_start")
    };
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { token, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    let mut c = helper(&h, HelperKind::Docker).await;
    let id = c
        .send(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    let pending = next_helper_pending(&mut ap).await;
    assert_eq!(pending.agent_name, "Claude");
    ap.decide(pending.id, true, GrantDuration::For(3600), Some(3600))
        .await;
    assert_eq!(found(&c.recv(id).await).1, PW);
    // Authenticated as that agent (token): the same grant applies, no approval.
    let (mut a, _) = h.connect_agent(token.unwrap().expose()).await;
    let r = a
        .call(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    assert_eq!(found(&r).1, PW);
    // No pseudo agent was needed.
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    assert!(!agents.iter().any(|a| a.display_name == "docker client"));
}

#[tokio::test]
async fn helper_role_may_only_send_helper_requests() {
    let h = world("").await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let r = c.access("registry", "P=password", false).await;
    assert!(matches!(
        r,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(matches!(
        c.call(Request::ListGrants).await,
        Response::Error { .. }
    ));
}

async fn inbox(ap: &mut Client) -> Vec<InboxEntry> {
    let Response::Inbox { entries } = ap.call(Request::InboxList).await else {
        panic!()
    };
    entries
}

#[tokio::test]
async fn store_goes_to_the_inbox_without_duplicates() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let r = c
        .call(store_req(
            HelperKind::Docker,
            "https://new.example.com/v1/",
            "newuser",
            "dummy-new-secret",
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Stored);
    let e = inbox(&mut ap).await;
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].secret.origin, Some(SecretOrigin::DockerLogin));
    assert_eq!(e[0].agent_name, "docker client");
    let proposal = e[0].proposal.clone().unwrap();
    assert_eq!(proposal.username.as_deref(), Some("newuser"));
    assert_eq!(proposal.uris[0].uri, "https://new.example.com");
    // Same registry and user again: nothing new.
    let r = c
        .call(store_req(
            HelperKind::Docker,
            "new.example.com",
            "newuser",
            "dummy-changed",
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Unchanged);
    assert_eq!(inbox(&mut ap).await.len(), 1);
    // Git origin and URI.
    let mut g = helper(&h, HelperKind::Git).await;
    let r = g
        .call(store_req(
            HelperKind::Git,
            "git.new.example.com",
            "gu",
            "dummy-git-new",
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Stored);
    let e = inbox(&mut ap).await;
    assert!(
        e.iter()
            .any(|x| x.secret.origin == Some(SecretOrigin::GitCredential))
    );
    // Import origin.
    let r = c
        .call(Request::HelperCredential {
            helper: HelperKind::Docker,
            op: HelperOp::Store,
            target: "imp.example.com".into(),
            protocol: None,
            path: None,
            username: Some("iu".into()),
            secret: Some(SecretValue::new("dummy-imported")),
            import: true,
        })
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Stored);
    assert!(
        inbox(&mut ap)
            .await
            .iter()
            .any(|x| x.secret.origin == Some(SecretOrigin::DockerConfigImport))
    );
}

#[tokio::test]
async fn store_of_served_credentials_creates_no_inbox_entry() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let r = get_approved(&h, &mut ap, HelperKind::Docker, "registry.example.org").await;
    let (u, s) = found(&r);
    let mut c = helper(&h, HelperKind::Docker).await;
    let r = c
        .call(store_req(
            HelperKind::Docker,
            "registry.example.org",
            &u,
            &s,
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Unchanged);
    assert!(inbox(&mut ap).await.is_empty());
    // A different secret for the same user is stored.
    let r = c
        .call(store_req(
            HelperKind::Docker,
            "registry.example.org",
            &u,
            "dummy-rotated",
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Stored);
}

#[tokio::test]
async fn store_can_be_refused() {
    let h = world("[credential_helpers]\nstore = \"refuse\"\n").await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let r = c
        .call(store_req(
            HelperKind::Docker,
            "x.example.com",
            "u",
            "dummy-s",
        ))
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    assert!(inbox(&mut ap).await.is_empty());
}

#[tokio::test]
async fn erase_changes_nothing_in_the_vault() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let Response::Items { items: before } = ap
        .call(Request::ListItems {
            account: None,
            scope_of: None,
        })
        .await
    else {
        panic!()
    };
    let mut c = helper(&h, HelperKind::Docker).await;
    let r = c
        .call(req(
            HelperKind::Docker,
            HelperOp::Erase,
            "registry.example.org",
        ))
        .await;
    assert_eq!(outcome(&r), HelperOutcome::Erased);
    let Response::Items { items: after } = ap
        .call(Request::ListItems {
            account: None,
            scope_of: None,
        })
        .await
    else {
        panic!()
    };
    assert_eq!(before.len(), after.len());
}

#[tokio::test]
async fn list_empty_and_granted() {
    let h = world("").await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let Response::Helper { list, .. } = c.call(req(HelperKind::Docker, HelperOp::List, "")).await
    else {
        panic!()
    };
    assert!(list.is_empty());

    let h = world("[credential_helpers]\nlist = \"granted\"\n").await;
    let mut ap2 = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let Response::Helper { list, .. } = c.call(req(HelperKind::Docker, HelperOp::List, "")).await
    else {
        panic!()
    };
    assert!(list.is_empty());
    let id = c
        .send(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    let p = next_helper_pending(&mut ap2).await;
    ap2.decide_restricted(
        p.id,
        sesa_core::model::OutputMode::Masked,
        Some("docker-credential get registry.example.org"),
    )
    .await;
    let _ = c.recv(id).await;
    let Response::Helper { list, .. } = c.call(req(HelperKind::Docker, HelperOp::List, "")).await
    else {
        panic!()
    };
    assert_eq!(
        list,
        vec![HelperListEntry {
            server: "registry.example.org".into(),
            username: "dummy-user".into()
        }]
    );
}

#[tokio::test]
async fn locked_account_fails_with_a_hint_and_an_unlock_event() {
    let h = H::start(&cfg(""), MockFactory::new()).await;
    let mut ap = h.approver().await;
    let mut c = helper(&h, HelperKind::Docker).await;
    let r = c
        .call(req(
            HelperKind::Docker,
            HelperOp::Get,
            "registry.example.org",
        ))
        .await;
    let Response::Error { code, message } = r else {
        panic!("{r:?}")
    };
    assert_eq!(code, ErrorCode::Locked);
    assert!(message.contains("sesa unlock"));
    ap.event_where(|e| matches!(e, Event::UnlockNeeded { .. }))
        .await;
}

#[tokio::test]
async fn audit_has_helper_events_and_never_values() {
    let h = world("").await;
    let mut ap = h.approver().await;
    let r = get_approved(&h, &mut ap, HelperKind::Docker, "registry.example.org").await;
    let (_, s) = found(&r);
    let mut c = helper(&h, HelperKind::Docker).await;
    let _ = c
        .call(store_req(
            HelperKind::Docker,
            "audit.example.com",
            "au",
            "dummy-audit-secret",
        ))
        .await;
    let _ = c
        .call(req(
            HelperKind::Docker,
            HelperOp::Erase,
            "registry.example.org",
        ))
        .await;
    let Response::Audit { events } = ap.call(Request::AuditTail { n: 200 }).await else {
        panic!()
    };
    let helper_events: Vec<_> = events
        .iter()
        .filter(|e| e.kind == AuditKind::CredentialHelper)
        .collect();
    assert!(helper_events.len() >= 3, "{helper_events:?}");
    assert!(
        helper_events
            .iter()
            .any(|e| e.detail.as_deref().unwrap_or("").contains("op=get")
                && e.detail.as_deref().unwrap_or("").contains("outcome=found"))
    );
    let all = serde_json::to_string(&events).unwrap();
    for v in [s.as_str(), "dummy-audit-secret", "dummy-user", TOKEN] {
        assert!(!all.contains(v), "audit leaks a value");
    }
}
