//! Agent search scope (ADR 0011): `search_items`, scope editing, `restrict_requests_to_scope`,
//! pairing with a proposed scope, audit. Mock backend, dummy data only.

mod common;

use common::*;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::model::AuditKind;
use sesa_core::scope::ScopeEntry;
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use uuid::Uuid;

const PW: &str = "dummy-pw-9f3a";
const NOTE: &str = "dummy-note-text-77";

struct World {
    _h: H,
    approver: Client,
    agent: Client,
    agent_id: AgentId,
    in_scope: Uuid,
    out_scope: Uuid,
}

fn alice() -> AccountId {
    AccountId::from("alice")
}

async fn world() -> World {
    let h = H::unlocked().await;
    // Make sure the backend exists (unlocked mock created on first use).
    let mut approver = h.approver().await;
    let _ = approver.call(Request::Status).await;
    let b = h.factory.backend(&alice()).expect("backend");
    let org = b.add_org("Org");
    let infra = b.add_collection(org, "Infra", true);
    let sw = b.add_collection(org, "Infra/Switches", true);
    let other = b.add_collection(org, "Other", true);
    let f_infra = b.add_folder("Lab");
    let f_sub = b.add_folder("Lab/Sub");
    let item = |name: &str| {
        MockItem::login(name, "dummy-user", PW)
            .with_value(FieldSelector::Notes, NOTE)
            .with_value(
                FieldSelector::Uri(0),
                "https://User@Sw1.Example.NET:8443/login?x=1",
            )
            .with_custom("api-key", "dummy-key", true)
            .with_attachment("config.bak", 1234)
    };
    let in_scope = item("switch-core").in_org(org, "Org", &[sw]);
    let in_id = in_scope.id;
    b.add_item(in_scope);
    b.add_item(item("infra-root").in_org(org, "Org", &[infra]));
    b.add_item(item("other-thing").in_org(org, "Org", &[other]));
    let out = item("outside-secret").in_org(org, "Org", &[other]);
    let out_id = out.id;
    b.add_item(out);
    b.add_item(item("lab-box").in_folder(f_infra));
    b.add_item(item("lab-sub-box").in_folder(f_sub));
    b.add_item(item("unfiled"));
    let (agent, _) = h.pair(&mut approver, "scoped-agent").await;
    let Response::Agents { agents } = approver.call(Request::ListAgents).await else {
        panic!()
    };
    let agent_id = agents[0].id;
    World {
        _h: h,
        approver,
        agent,
        agent_id,
        in_scope: in_id,
        out_scope: out_id,
    }
}

impl World {
    async fn resolve(&mut self, spec: &str, level: bool) -> ScopeEntry {
        match self
            .approver
            .call(Request::ScopeResolve {
                spec: spec.into(),
                this_level_only: level,
            })
            .await
        {
            Response::ScopeResolved { entry } => entry.entry,
            other => panic!("resolve {spec}: {other:?}"),
        }
    }
    async fn set(&mut self, entries: Vec<ScopeEntry>) {
        let r = self
            .approver
            .call(Request::SetAgentScope {
                agent_id: self.agent_id,
                entries: Some(entries),
                show_uri_hosts: None,
                restrict_requests: None,
            })
            .await;
        assert_eq!(r, Response::Ok);
    }
    async fn opts(&mut self, hosts: Option<bool>, restrict: Option<bool>) {
        let r = self
            .approver
            .call(Request::SetAgentScope {
                agent_id: self.agent_id,
                entries: None,
                show_uri_hosts: hosts,
                restrict_requests: restrict,
            })
            .await;
        assert_eq!(r, Response::Ok);
    }
    async fn search(&mut self, q: Option<&str>) -> Response {
        self.agent
            .call(Request::SearchItems {
                query: q.map(str::to_owned),
                kind: None,
                path: None,
                uri: None,
                limit: None,
                cursor: None,
            })
            .await
    }
}

fn names(r: &Response) -> Vec<String> {
    match r {
        Response::SearchResults { items, .. } => {
            let mut v: Vec<String> = items.iter().map(|i| i.name.clone()).collect();
            v.sort();
            v
        }
        other => panic!("expected results, got {other:?}"),
    }
}

#[tokio::test]
async fn no_scope_is_an_error() {
    let mut w = world().await;
    match w.search(None).await {
        Response::Error { code, message } => {
            assert_eq!(code, ErrorCode::Forbidden);
            assert!(message.contains("no search scope assigned"), "{message}");
            assert!(message.contains("without an item"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn scoped_listing_is_metadata_only() {
    let mut w = world().await;
    let e = w.resolve("collection:alice/Org/Infra", false).await;
    w.set(vec![e]).await;
    let r = w.search(None).await;
    assert_eq!(names(&r), ["infra-root", "switch-core"]);
    let json = serde_json::to_string(&r).unwrap();
    for secret in [
        PW,
        NOTE,
        "dummy-key",
        "dummy-user",
        "Sw1.Example",
        "sw1.example",
        "8443",
    ] {
        assert!(!json.contains(secret), "leaked {secret}: {json}");
    }
    let Response::SearchResults { items, total, .. } = &r else {
        panic!()
    };
    assert_eq!(*total, 2);
    let hit = items.iter().find(|i| i.name == "switch-core").unwrap();
    assert!(
        hit.item_ref.starts_with("vw://home/alice/"),
        "{}",
        hit.item_ref
    );
    assert_eq!(hit.path, "home › alice › Org › Infra/Switches");
    assert!(hit.fields.iter().any(|f| f == "api-key"));
    assert!(!hit.fields.iter().any(|f| f.starts_with("agent_")));
    assert_eq!(hit.attachments[0].name, "config.bak");
    assert!(hit.uri_hosts.is_empty());
    // this_level_only excludes Infra/Switches
    let e = w.resolve("collection:alice/Org/Infra", true).await;
    w.set(vec![e]).await;
    assert_eq!(names(&w.search(None).await), ["infra-root"]);
    // query and path filter
    let e = w.resolve("collection:alice/Org/Infra", false).await;
    w.set(vec![e]).await;
    assert_eq!(names(&w.search(Some("swtch")).await), ["switch-core"]);
    let r = w
        .agent
        .call(Request::SearchItems {
            query: None,
            kind: Some("login".into()),
            path: Some("Infra/Switches".into()),
            uri: None,
            limit: None,
            cursor: None,
        })
        .await;
    assert_eq!(names(&r), ["switch-core"]);
}

#[tokio::test]
async fn folder_and_vault_entries_and_paging() {
    let mut w = world().await;
    let e = w.resolve("folder:alice/Lab", false).await;
    w.set(vec![e]).await;
    assert_eq!(names(&w.search(None).await), ["lab-box", "lab-sub-box"]);
    let e = w.resolve("folder:alice/Lab", true).await;
    w.set(vec![e]).await;
    assert_eq!(names(&w.search(None).await), ["lab-box"]);
    let e = w.resolve("account:alice", false).await;
    w.set(vec![e]).await;
    let r = w
        .agent
        .call(Request::SearchItems {
            query: None,
            kind: None,
            path: None,
            uri: None,
            limit: Some(3),
            cursor: None,
        })
        .await;
    let Response::SearchResults {
        items,
        total,
        next_cursor,
    } = r
    else {
        panic!()
    };
    assert_eq!(items.len(), 3);
    assert!(total > 3);
    let c = next_cursor.expect("cursor");
    let r2 = w
        .agent
        .call(Request::SearchItems {
            query: None,
            kind: None,
            path: None,
            uri: None,
            limit: Some(200),
            cursor: Some(c),
        })
        .await;
    let Response::SearchResults { items: rest, .. } = r2 else {
        panic!()
    };
    assert_eq!(rest.len(), total - 3);
}

#[tokio::test]
async fn uri_hosts_only_with_option() {
    let mut w = world().await;
    let e = w.resolve("item:vw://home/alice/switch-core", false).await;
    w.set(vec![e]).await;
    w.opts(Some(true), None).await;
    let Response::SearchResults { items, .. } = w.search(None).await else {
        panic!()
    };
    assert_eq!(items[0].uri_hosts, ["sw1.example.net"]);
    // The host is searchable only while enabled.
    assert_eq!(names(&w.search(Some("sw1.example")).await), ["switch-core"]);
    w.opts(Some(false), None).await;
    assert!(names(&w.search(Some("sw1.example")).await).is_empty());
}

#[tokio::test]
async fn restrict_warns_about_out_of_scope_and_flags_picks() {
    let mut w = world().await;
    let e = w.resolve("collection:alice/Org/Infra", false).await;
    w.set(vec![e]).await;
    w.opts(None, Some(true)).await;
    // by item reference, out of scope: pending with the warning flag (ADR 0011 amendment)
    let r = w
        .agent
        .access("vw://home/alice/outside-secret", "X=password", false)
        .await;
    let Response::AccessPending { request_id } = r else {
        panic!("{r:?}")
    };
    let Response::Pending { requests } = w.approver.call(Request::ListPending).await else {
        panic!()
    };
    let p = requests.iter().find(|p| p.id == request_id).unwrap();
    assert!(
        matches!(
            p.kind,
            PendingKind::Access {
                outside_scope: true,
                ..
            }
        ),
        "{:?}",
        p.kind
    );
    // by item id too
    let r = w
        .agent
        .access(&format!("{}", w.out_scope), "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    // in scope: pending without the flag
    let r = w
        .agent
        .access(&format!("{}", w.in_scope), "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    // item-less: the approver may pick an outside item (override)
    let Response::AccessPending { request_id } = w.agent.access_itemless("X", None, false).await
    else {
        panic!()
    };
    let r = w
        .approver
        .decide_full(
            request_id,
            Some("vw://home/alice/outside-secret"),
            Some("X=password"),
            None,
        )
        .await;
    assert_eq!(r, Response::Ok);
    // the picker list carries every item, outside ones flagged
    let Response::Items { items } = w
        .approver
        .call(Request::ListItems {
            account: None,
            scope_of: Some(w.agent_id),
        })
        .await
    else {
        panic!()
    };
    let mut n: Vec<_> = items
        .iter()
        .filter(|i| !i.outside_scope)
        .map(|i| i.item.name.clone())
        .collect();
    n.sort();
    assert_eq!(n, ["infra-root", "switch-core"]);
    assert!(items.iter().any(|i| i.outside_scope));
    // restrict + empty scope: item-less requests are no longer denied
    w.set(Vec::new()).await;
    let r = w.agent.access_itemless("X", None, false).await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
}

#[tokio::test]
async fn search_result_ref_is_usable_in_request_access() {
    let mut w = world().await;
    let e = w.resolve("collection:alice/Org/Infra", false).await;
    w.set(vec![e]).await;
    let Response::SearchResults { items, .. } = w.search(Some("switch")).await else {
        panic!()
    };
    let r = w
        .agent
        .access(&items[0].item_ref, "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    let Response::SearchResults { items, .. } = w.search(None).await else {
        panic!()
    };
    // personal and organization item refs both resolve
    let e = w.resolve("account:alice", false).await;
    w.set(vec![e]).await;
    let Response::SearchResults { items: all, .. } = w.search(Some("unfiled")).await else {
        panic!()
    };
    assert!(!items.is_empty());
    let r = w.agent.access(&all[0].item_ref, "X=password", false).await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
}

#[tokio::test]
async fn pairing_with_proposed_scope_and_edit() {
    let h = H::unlocked().await;
    let mut approver = h.approver().await;
    let _ = approver.call(Request::Status).await;
    let b = h.factory.backend(&alice()).unwrap();
    b.add_folder("Lab");
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "proposer".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "proposer".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: vec!["folder:alice/Lab".into(), "folder:alice/Missing".into()],
            relay: None,
        })
        .await
    else {
        panic!()
    };
    let Response::Pending { requests } = approver.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::Pairing {
        proposed_scope,
        proposed_unresolved,
        ..
    } = &requests[0].kind
    else {
        panic!()
    };
    assert_eq!(proposed_scope.len(), 1);
    assert_eq!(proposed_scope[0].display, "folder:alice/Lab");
    assert_eq!(proposed_unresolved, &["folder:alice/Missing"]);
    // Bad syntax is rejected at once.
    let r = p
        .call(Request::PairStart {
            display_name: "x".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: vec!["bogus".into()],
            relay: None,
        })
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    // approve with the proposal (scope: None)
    approver
        .decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Agents { agents } = approver.call(Request::ListAgents).await else {
        panic!()
    };
    assert_eq!(agents[0].scope.len(), 1);
    assert!(!agents[0].show_uri_hosts && !agents[0].restrict_requests);
    // approving with an explicit empty scope overrides the proposal
    let (mut p2, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "p2".into(),
        },
    )
    .await;
    let Response::PairPending { request_id: r2, .. } = p2
        .call(Request::PairStart {
            display_name: "p2".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: vec!["folder:alice/Lab".into()],
            relay: None,
        })
        .await
    else {
        panic!()
    };
    let r = approver
        .call(Request::Decide {
            request_id: r2,
            approve: true,
            duration: GrantDuration::Once,
            renew_secs: Some(3600),
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: None,
            extend_grant: None,
            item: None,
            groups: Vec::new(),
            scope: Some(Vec::new()),
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    let Response::Agents { agents } = approver.call(Request::ListAgents).await else {
        panic!()
    };
    assert!(
        agents
            .iter()
            .any(|a| a.display_name == "p2" && a.scope.is_empty())
    );
}

#[tokio::test]
async fn edit_clear_preview_and_audit() {
    let mut w = world().await;
    let e = w.resolve("org:alice/Org", false).await;
    let Response::ScopePreview { total, items } = w
        .approver
        .call(Request::ScopePreview {
            entries: vec![e.clone()],
            limit: Some(2),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(total, 4);
    assert_eq!(items.len(), 2);
    let Response::ScopeCatalog { accounts } = w.approver.call(Request::ScopeCatalog).await else {
        panic!()
    };
    assert!(accounts[0].unlocked);
    assert_eq!(accounts[0].collections.len(), 3);
    w.set(vec![e]).await;
    assert_eq!(names(&w.search(None).await).len(), 4);
    let _ = w.search(Some("lab")).await;
    w.set(Vec::new()).await;
    assert!(matches!(w.search(None).await, Response::Error { .. }));
    let Response::Audit { events } = w.approver.call(Request::AuditTail { n: 200 }).await else {
        panic!()
    };
    assert!(events.iter().any(|e| e.kind == AuditKind::ScopeChanged));
    let listed: Vec<_> = events
        .iter()
        .filter(|e| e.kind == AuditKind::ItemsListed)
        .collect();
    assert_eq!(listed.len(), 2);
    let d = listed[1].detail.clone().unwrap();
    assert!(d.contains("query=\"lab\"") && d.contains("count="), "{d}");
    // no item names or values in the audit entries
    assert!(!d.contains("lab-box"));
    // unknown agent
    let r = w
        .approver
        .call(Request::SetAgentScope {
            agent_id: AgentId::new(),
            entries: None,
            show_uri_hosts: Some(true),
            restrict_requests: None,
        })
        .await;
    assert!(matches!(
        r,
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    // agents may not edit scopes
    let r = w
        .agent
        .call(Request::SetAgentScope {
            agent_id: w.agent_id,
            entries: Some(Vec::new()),
            show_uri_hosts: None,
            restrict_requests: None,
        })
        .await;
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
}
