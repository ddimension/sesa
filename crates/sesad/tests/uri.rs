//! URI references and the `uri` filter (ADR 0013), linked fields, cards and identities.
//! Mock backend, dummy data only.

mod common;

use common::*;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::item_ref::ItemKey;
use sesa_core::scope::ScopeEntry;
use sesa_core::secret::UriMatch;
use sesa_core::selector::{FieldSelector, IdentityField};
use sesa_ipc::proto::*;
use uuid::Uuid;

const PW: &str = "dummy-pw-uri-31a";
const CARD: &str = "4111 1111 1111 1111";

struct World {
    _h: H,
    approver: Client,
    agent: Client,
    agent_id: AgentId,
    netbox: Uuid,
    netbox_other: Uuid,
    multi_a: Uuid,
    multi_b: Uuid,
}

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn login(name: &str) -> MockItem {
    MockItem::login(name, "dummy-user", PW)
}

async fn world() -> World {
    let h = H::unlocked().await;
    let mut approver = h.approver().await;
    let _ = approver.call(Request::Status).await;
    let b = h.factory.backend(&alice()).expect("backend");
    let org = b.add_org("Org");
    let infra = b.add_collection(org, "Infra", true);
    let other = b.add_collection(org, "Other", true);
    let netbox = login("netbox")
        .with_uri("https://netbox.example.org/login", None)
        .in_org(org, "Org", &[infra]);
    let netbox_other = login("netbox-other")
        .with_uri("https://www.example.org", Some(UriMatch::Domain))
        .in_org(org, "Org", &[other]);
    let multi_a = login("multi-a").with_uri("https://multi-uri.test/a", None);
    let multi_b = login("multi-b").with_uri("https://www.multi-uri.test/b", None);
    let (n, no, ma, mb) = (netbox.id, netbox_other.id, multi_a.id, multi_b.id);
    b.add_item(netbox);
    b.add_item(netbox_other);
    b.add_item(multi_a);
    b.add_item(multi_b);
    b.add_item(login("host-only").with_uri("https://host.example.com:8443", Some(UriMatch::Host)));
    b.add_item(login("never").with_uri("https://never.example.net", Some(UriMatch::Never)));
    b.add_item(login("exact").with_uri("https://exact.example.io/login", Some(UriMatch::Exact)));
    b.add_item(
        login("regex").with_uri(r"^https://[a-z]+\.regex-uri\.test/", Some(UriMatch::Regex)),
    );
    b.add_item(login("badregex").with_uri("([unclosed", Some(UriMatch::Regex)));
    b.add_item(
        login("linked")
            .with_uri("https://linked.example.dev", None)
            .with_linked("pwlink", FieldSelector::Password)
            .with_linked("userlink", FieldSelector::Username),
    );
    b.add_item(
        MockItem::card("visa", "Alice Tester", CARD, "123")
            .with_value(FieldSelector::CardBrand, "Visa")
            .with_value(FieldSelector::CardExpMonth, "12")
            .with_value(FieldSelector::CardExpYear, "2031")
            .with_linked("numlink", FieldSelector::CardNumber),
    );
    b.add_item(MockItem::identity(
        "person",
        &[
            (IdentityField::FirstName, "Alice"),
            (IdentityField::LastName, "Tester"),
            (IdentityField::Ssn, "000-00-0000"),
        ],
    ));
    let (agent, _) = h.pair(&mut approver, "uri-agent").await;
    let Response::Agents { agents } = approver.call(Request::ListAgents).await else {
        panic!()
    };
    let agent_id = agents[0].id;
    World {
        _h: h,
        approver,
        agent,
        agent_id,
        netbox: n,
        netbox_other: no,
        multi_a: ma,
        multi_b: mb,
    }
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

impl World {
    async fn resolve(&mut self, spec: &str) -> ScopeEntry {
        match self
            .approver
            .call(Request::ScopeResolve {
                spec: spec.into(),
                this_level_only: false,
            })
            .await
        {
            Response::ScopeResolved { entry } => entry.entry,
            other => panic!("resolve {spec}: {other:?}"),
        }
    }
    async fn set(&mut self, entries: Vec<ScopeEntry>, restrict: Option<bool>) {
        let r = self
            .approver
            .call(Request::SetAgentScope {
                agent_id: self.agent_id,
                entries: Some(entries),
                show_uri_hosts: None,
                restrict_requests: restrict,
            })
            .await;
        assert_eq!(r, Response::Ok);
    }
    async fn search_uri(&mut self, uri: &str) -> Response {
        self.agent
            .call(Request::SearchItems {
                query: None,
                kind: None,
                path: None,
                uri: Some(uri.into()),
                limit: None,
                cursor: None,
            })
            .await
    }
    /// Approves a pending request and returns the agent's answer.
    async fn approve(&mut self, r: Response) -> Response {
        let Response::AccessPending { request_id } = r else {
            panic!("expected pending, got {r:?}")
        };
        self.approver
            .decide(request_id, true, GrantDuration::For(3600), Some(3600))
            .await;
        self.agent.call(Request::WaitDecision { request_id }).await
    }
}

fn names(r: &Response) -> Vec<String> {
    match r {
        Response::SearchResults { items, .. } => {
            let mut v: Vec<String> = items.iter().map(|i| i.name.clone()).collect();
            v.sort();
            v
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn single_match_resolves_and_binds_the_grant_to_the_item_id() {
    let mut w = world().await;
    // Domain default: another subdomain, port and path still match one item
    let r = w
        .agent
        .access(
            "uri:https://other.linked.example.dev:9443/x?y=1",
            "X=password",
            false,
        )
        .await;
    let granted = w.approve(r).await;
    assert_eq!(values(&granted), [("X".to_owned(), PW.to_owned())]);
    let Response::AllGrants { grants } = w.approver.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    // the grant names the item by id, never by the URI
    assert!(matches!(grants[0].item.item_ref.item, ItemKey::Id(_)));
    assert!(
        !grants[0]
            .item
            .item_ref
            .to_string()
            .contains("linked.example.dev")
    );
    assert_eq!(grants[0].item.display_name, "linked");
}

#[tokio::test]
async fn match_types_through_requests() {
    let mut w = world().await;
    let ask = |uri: &'static str| format!("uri:{uri}");
    // Host: needs the port
    for (uri, ok) in [
        ("https://host.example.com:8443/a", true),
        ("https://host.example.com", false),
        ("https://x.host.example.com:8443", false),
        // Exact
        ("https://exact.example.io/login", true),
        ("https://exact.example.io/login?x=1", false),
        // Regex
        ("https://abc.regex-uri.test/path", true),
        ("https://abc.regex-uri.org/x", false),
        // Never and an invalid regex never match
        ("https://never.example.net", false),
        ("([unclosed", false),
        ("https://nothing.example.invalid", false),
    ] {
        let r = w.agent.access(&ask(uri), "X=password", false).await;
        if ok {
            assert!(matches!(r, Response::AccessPending { .. }), "{uri}: {r:?}");
        } else {
            // not found: the user is asked to pick the item (ADR 0019)
            assert!(
                matches!(&r, Response::AccessPending { .. })
                    || matches!(
                        &r,
                        Response::Error {
                            code: ErrorCode::BadRequest,
                            ..
                        }
                    ),
                "{uri}: {r:?}"
            );
        }
    }
}

#[tokio::test]
async fn no_match_and_bad_uri_are_clear_errors() {
    let mut w = world().await;
    let r = w
        .agent
        .access("uri:https://unknown.example.invalid", "X=password", false)
        .await;
    // nothing matches: the user picks the item; denying gives a clear not_found
    let Response::AccessPending { request_id } = r else {
        panic!("{r:?}")
    };
    let Response::Pending { requests } = w.approver.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        &requests.iter().find(|p| p.id == request_id).unwrap().kind,
        PendingKind::PickItem {
            not_found: Some(_),
            ..
        }
    ));
    w.approver
        .decide_raw(request_id, false, GrantDuration::Once, None, None, None)
        .await;
    match w.agent.call(Request::WaitDecision { request_id }).await {
        Response::Error { code, message } => {
            assert_eq!(code, ErrorCode::NotFound);
            assert!(!message.contains("https://"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    let r = w.agent.access("uri:", "X=password", false).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    let r = w.agent.access("uri:http://", "X=password", false).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test]
async fn several_matches_become_a_pick_among_the_candidates() {
    let mut w = world().await;
    let Response::AccessPending { request_id } = w
        .agent
        .access("uri:https://x.multi-uri.test", "X=password", false)
        .await
    else {
        panic!("expected a pending pick")
    };
    let Response::Pending { requests } = w.approver.call(Request::ListPending).await else {
        panic!()
    };
    let PendingKind::PickItem {
        uri,
        candidates,
        targets,
        ..
    } = &requests[0].kind
    else {
        panic!("{:?}", requests[0].kind)
    };
    assert_eq!(uri.as_deref(), Some("https://x.multi-uri.test"));
    assert_eq!(candidates.len(), 2);
    assert!(
        candidates
            .iter()
            .any(|c| c.ends_with(&w.multi_a.to_string()))
    );
    assert!(
        candidates
            .iter()
            .any(|c| c.ends_with(&w.multi_b.to_string()))
    );
    assert_eq!(targets[0].target, "X");
    // an item that does not match the URI is rejected
    let r = w
        .approver
        .decide_full(
            request_id,
            Some(&w.netbox.to_string()),
            Some("X=password"),
            None,
        )
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    // a candidate is accepted
    let r = w
        .approver
        .decide_full(
            request_id,
            Some(&w.multi_b.to_string()),
            Some("X=password"),
            None,
        )
        .await;
    assert_eq!(r, Response::Ok);
    let granted = w.agent.call(Request::WaitDecision { request_id }).await;
    assert_eq!(values(&granted), [("X".to_owned(), PW.to_owned())]);
    let Response::AllGrants { grants } = w.approver.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants[0].item.display_name, "multi-b");
    assert_eq!(grants[0].item.item_ref.item, ItemKey::Id(w.multi_b));
    // a pick request needs a mapping
    let r = w
        .agent
        .access("uri:https://x.multi-uri.test", "", false)
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test]
async fn scope_and_restrict_switch_limit_the_candidates() {
    let mut w = world().await;
    // example.org matches netbox (Infra) and netbox-other (Other)
    let r = w
        .agent
        .access("uri:https://netbox.example.org", "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }));
    let Response::Pending { requests } = w.approver.call(Request::ListPending).await else {
        panic!()
    };
    assert!(matches!(
        &requests[0].kind,
        PendingKind::PickItem { candidates, .. } if candidates.len() == 2
    ));
    let sid = requests[0].id;
    w.approver
        .decide_raw(sid, false, GrantDuration::Once, None, None, None)
        .await;
    // a scope without the switch does not limit `uri:` requests
    let e = w.resolve("collection:alice/Org/Infra").await;
    w.set(vec![e], None).await;
    let r = w
        .agent
        .access("uri:https://netbox.example.org", "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }));
    let Response::Pending { requests } = w.approver.call(Request::ListPending).await else {
        panic!()
    };
    assert!(requests.iter().any(|p| matches!(
        &p.kind,
        PendingKind::PickItem { candidates, .. } if candidates.len() == 2
    )));
    // the switch is only a warning now: both candidates are still offered
    let e = w.resolve("collection:alice/Org/Infra").await;
    w.set(vec![e], Some(true)).await;
    let r = w
        .agent
        .access("uri:https://netbox.example.org", "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    let Response::Pending { requests } = w.approver.call(Request::ListPending).await else {
        panic!()
    };
    assert!(requests.iter().any(|p| matches!(
        &p.kind,
        PendingKind::PickItem { candidates, .. } if candidates.len() == 2
            && candidates.iter().any(|c| c.contains(&w.netbox_other.to_string()))
    )));
    // nothing matches at all: the user picks (pending), no scope error
    let r = w
        .agent
        .access("uri:https://x.multi-uri.test", "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    // empty scope with the switch: still no denial
    w.set(Vec::new(), None).await;
    let r = w
        .agent
        .access("uri:https://netbox.example.org", "X=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
}

#[tokio::test]
async fn list_items_uri_filter() {
    let mut w = world().await;
    // no scope, no search (also with a uri filter)
    assert!(matches!(
        w.search_uri("https://x.multi-uri.test").await,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    let e = w.resolve("account:alice").await;
    w.set(vec![e], None).await;
    assert_eq!(
        names(&w.search_uri("https://x.multi-uri.test").await),
        ["multi-a", "multi-b"]
    );
    assert_eq!(
        names(&w.search_uri("https://host.example.com:8443").await),
        ["host-only"]
    );
    assert!(names(&w.search_uri("https://host.example.com").await).is_empty());
    assert!(names(&w.search_uri("https://never.example.net").await).is_empty());
    assert_eq!(
        names(&w.search_uri("netbox.example.org").await),
        ["netbox", "netbox-other"]
    );
    // invalid filter
    assert!(matches!(
        w.search_uri("   ").await,
        Response::SearchResults { .. }
    ));
    assert!(matches!(
        w.search_uri("http://").await,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    // the result shows the host only when enabled, never a stored URI
    let Response::SearchResults { items, .. } = w.search_uri("https://x.multi-uri.test").await
    else {
        panic!()
    };
    assert!(items.iter().all(|i| i.uri_hosts.is_empty()));
    let dump = format!("{items:?}");
    assert!(
        !dump.contains("multi-uri") && !dump.contains("https://"),
        "{dump}"
    );
    // scope limits the filter too
    let e = w.resolve("collection:alice/Org/Infra").await;
    w.set(vec![e], None).await;
    assert_eq!(names(&w.search_uri("netbox.example.org").await), ["netbox"]);
}

#[tokio::test]
async fn linked_fields_cards_and_identities() {
    let mut w = world().await;
    // linked field: `field:<name>` gives the value of the property it points to
    let r = w
        .agent
        .access("linked", "P=field:pwlink,U=field:userlink", false)
        .await;
    let granted = w.approve(r).await;
    assert_eq!(
        values(&granted),
        [
            ("P".to_owned(), PW.to_owned()),
            ("U".to_owned(), "dummy-user".to_owned())
        ]
    );
    // card
    let r = w
        .agent
        .access(
            "visa",
            "N=card.number,H=card.cardholder,B=card.brand,M=card.exp_month,Y=card.exp_year,C=card.code,L=field:numlink",
            false,
        )
        .await;
    let v = values(&w.approve(r).await);
    assert_eq!(v[0], ("N".to_owned(), CARD.to_owned()));
    assert_eq!(v[1].1, "Alice Tester");
    assert_eq!(v[2].1, "Visa");
    assert_eq!((v[3].1.as_str(), v[4].1.as_str()), ("12", "2031"));
    assert_eq!(v[5].1, "123");
    assert_eq!(v[6].1, CARD);
    // identity
    let r = w
        .agent
        .access("person", "F=identity.first_name,S=identity.ssn", false)
        .await;
    let v = values(&w.approve(r).await);
    assert_eq!(v[0].1, "Alice");
    assert_eq!(v[1].1, "000-00-0000");
    // a field the item does not have is refused before any approval
    let r = w.agent.access("person", "X=identity.city", false).await;
    assert!(matches!(r, Response::AccessDenied { .. }), "{r:?}");
    // agent fields stay unreachable
    let r = w.agent.access("linked", "X=field:agent_x", false).await;
    assert!(!matches!(r, Response::AccessGranted { .. }), "{r:?}");
}

#[tokio::test]
async fn card_and_identity_are_listed_with_selector_names_and_types() {
    let mut w = world().await;
    let e = w.resolve("account:alice").await;
    w.set(vec![e], None).await;
    let Response::SearchResults { items, .. } = w
        .agent
        .call(Request::SearchItems {
            query: None,
            kind: Some("card".into()),
            path: None,
            uri: None,
            limit: None,
            cursor: None,
        })
        .await
    else {
        panic!()
    };
    assert_eq!(items.len(), 1);
    assert!(items[0].fields.iter().any(|f| f == "card.number"));
    assert!(items[0].fields.iter().any(|f| f == "numlink"));
    // no value of the card appears in the metadata
    // (random item ids can contain such digits by chance: scan the names and fields only)
    let dump = format!(
        "{:?}",
        items
            .iter()
            .map(|i| (&i.name, &i.fields, &i.attachments, &i.uri_hosts))
            .collect::<Vec<_>>()
    );
    assert!(!dump.contains("4111") && !dump.contains("123"), "{dump}");
    let Response::SearchResults { items, .. } = w
        .agent
        .call(Request::SearchItems {
            query: None,
            kind: Some("identity".into()),
            path: None,
            uri: None,
            limit: None,
            cursor: None,
        })
        .await
    else {
        panic!()
    };
    assert!(items[0].fields.iter().any(|f| f == "identity.first_name"));
    assert!(!format!("{items:?}").contains("000-00-0000"));
}
