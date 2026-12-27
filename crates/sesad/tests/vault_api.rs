//! Vault-compatible API (ADR 0026): health/seal state, mounts, token lifecycle, KV v2 reads
//! with approval, grants, always-confirm, field filtering, TCP opt-in, relay forwarding.
//! Mock backend, dummy data only.
// Some tests are Unix only (relay side, shell scripts, file modes).
#![cfg_attr(windows, allow(unused_imports, unused_variables, dead_code))]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{BASE_CONFIG, Client, H};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::model::{AuditKind, RelayInfo, RelayTrust};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use sesa_ipc::transport::LocalStream;
use sesad::accounts::MockFactory;
#[cfg(unix)]
use sesad::relay::{Relay, RelayOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const VAULT: &str = "[vault_api]\nenabled = true\n";
const PW: &str = "dummy-vault-pass-1";
const NOTES: &str = "dummy-notes-never-1";
const API: &str = "dummy-api-token-1";
const ITEM_PATH: &str = "v1/sesa/data/home/alice/personal/tf-db";

fn cfg(extra: &str) -> String {
    format!("{BASE_CONFIG}\n{extra}")
}

fn alice() -> AccountId {
    AccountId::from("alice")
}

fn add_items(h: &H) {
    let b = h.factory.backend(&alice()).expect("backend");
    b.add_item(
        MockItem::login("tf-db", "tfuser", PW)
            .with_uri("https://db.example.invalid", None)
            .with_uri("https://db2.example.invalid", None)
            .with_value(FieldSelector::Notes, NOTES)
            .with_custom("api_token", API, true)
            .with_custom("agent_ci_0001", "mirror-block-never", true)
            .with_custom("sesa_policy", "confirm=always", true),
    );
    b.add_item(MockItem::login("other", "ou", "dummy-other-pass"));
}

/// A minimal HTTP/1.1 client over any async stream.
struct Http<S>(S);

impl<S: AsyncReadExt + AsyncWriteExt + Unpin> Http<S> {
    async fn req(
        &mut self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Value) {
        let mut head = format!("{method} /{path} HTTP/1.1\r\nHost: sesa\r\n");
        if let Some(t) = token {
            head.push_str(&format!("X-Vault-Token: {t}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");
        if let Some(b) = body {
            head.push_str(b);
        }
        self.0.write_all(head.as_bytes()).await.unwrap();
        self.read().await
    }

    async fn read(&mut self) -> (u16, Value) {
        let mut buf = Vec::new();
        let mut one = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(20), self.0.read(&mut one))
                .await
                .expect("http timeout")
                .unwrap();
            assert!(
                n > 0,
                "connection closed: {}",
                String::from_utf8_lossy(&buf)
            );
            buf.push(one[0]);
        }
        let head = String::from_utf8(buf).unwrap();
        let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |v| v.trim().parse::<usize>().unwrap());
        let mut body = vec![0u8; len];
        self.0.read_exact(&mut body).await.unwrap();
        let v = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).expect("json body")
        };
        (status, v)
    }
}

async fn unix(path: &Path) -> Http<LocalStream> {
    for _ in 0..100 {
        if let Ok(s) = LocalStream::connect(path).await {
            return Http(s);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("socket {} not reachable", path.display());
}

fn vault_sock(h: &H) -> PathBuf {
    h.dir.path().join("run/vault.sock")
}

struct World {
    h: H,
    ap: Client,
    agent: Client,
    /// The agent's own bearer token (not a Vault token).
    agent_token: String,
    /// A Vault token issued locally.
    token: String,
}

async fn world(extra: &str) -> World {
    let h = H::start(&cfg(extra), MockFactory::new().unlocked()).await;
    add_items(&h);
    let mut ap = h.approver().await;
    let (mut agent, agent_token) = h.pair(&mut ap, "terraform agent").await;
    let token = issue(&mut agent, None).await.0;
    World {
        h,
        ap,
        agent,
        agent_token,
        token,
    }
}

async fn issue(agent: &mut Client, ttl: Option<u64>) -> (String, u64) {
    match agent.call(Request::VaultToken { ttl_secs: ttl }).await {
        Response::VaultToken {
            token, ttl_secs, ..
        } => (token.expose().to_owned(), ttl_secs),
        other => panic!("expected a vault token, got {other:?}"),
    }
}

async fn next_vault_pending(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| {
            matches!(e, Event::NewApprovalRequest { pending } if matches!(&pending.kind,
                PendingKind::Access { helper: Some(h), .. } if h.helper == HelperKind::Vault))
        })
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

fn data(v: &Value) -> &serde_json::Map<String, Value> {
    v["data"]["data"].as_object().expect("data.data")
}

fn errors(v: &Value) -> String {
    v["errors"].to_string()
}

#[tokio::test]
async fn health_and_seal_status_follow_the_lock_state() {
    let h = H::start(&cfg(VAULT), MockFactory::new().unlocked()).await;
    let mut c = unix(&vault_sock(&h)).await;
    let (st, v) = c.req("GET", "v1/sys/health", None, None).await;
    assert_eq!((st, v["sealed"].clone()), (200, Value::Bool(false)));
    assert_eq!(v["initialized"], true);
    assert!(v["version"].as_str().unwrap().starts_with("1."));
    let (st, v) = c.req("GET", "v1/sys/seal-status", None, None).await;
    assert_eq!((st, v["sealed"].clone()), (200, Value::Bool(false)));
    assert!(v["version"].as_str().is_some());
    // HEAD keeps the status, no body
    c.0.write_all(b"HEAD /v1/sys/health HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 12];
    c.0.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200");

    // locked daemon: sealed
    let h = H::start(&cfg(VAULT), MockFactory::new()).await;
    let mut c = unix(&vault_sock(&h)).await;
    let (st, v) = c.req("GET", "v1/sys/health", None, None).await;
    assert_eq!((st, v["sealed"].clone()), (503, Value::Bool(true)));
    let (st, v) = c.req("GET", "v1/sys/seal-status", None, None).await;
    assert_eq!((st, v["sealed"].clone()), (200, Value::Bool(true)));
}

#[tokio::test]
async fn token_lifecycle_and_refusals() {
    let mut w = world(VAULT).await;
    let mut c = unix(&vault_sock(&w.h)).await;
    // no / wrong token
    for t in [None, Some("sesa_wrong")] {
        let (st, v) = c.req("GET", "v1/auth/token/lookup-self", t, None).await;
        assert_eq!(st, 403, "{v}");
        assert_eq!(errors(&v), r#"["permission denied"]"#);
    }
    // lookup-self
    let (st, v) = c
        .req("GET", "v1/auth/token/lookup-self", Some(&w.token), None)
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data"]["policies"][0], "default");
    assert_eq!(v["data"]["renewable"], true);
    assert_eq!(v["data"]["creation_ttl"], 3600);
    assert!(v["data"]["ttl"].as_i64().unwrap() > 3500);
    assert_eq!(v["data"]["meta"]["agent"], "terraform agent");
    // the token is not echoed in lookup
    assert!(!v.to_string().contains(&w.token));
    // renew-self
    let (st, v) = c
        .req(
            "POST",
            "v1/auth/token/renew-self",
            Some(&w.token),
            Some(r#"{"increment":"30m"}"#),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["auth"]["client_token"], w.token.as_str());
    assert!(v["auth"]["lease_duration"].as_i64().unwrap() > 0);
    // child tokens and JWT login
    let (st, v) = c
        .req("POST", "v1/auth/token/create", Some(&w.token), Some("{}"))
        .await;
    assert_eq!(st, 403);
    assert!(errors(&v).contains("skip_child_token"));
    let (st, v) = c
        .req("POST", "v1/auth/jwt/login", None, Some(r#"{"jwt":"x"}"#))
        .await;
    // jwt login is OIDC (ADR 0029): without a configured issuer there is nothing to log in to
    assert!(st == 400 || st == 403, "{st} {v}");
    // requested ttl is clamped to [vault_api] token_ttl
    let (_, ttl) = issue(&mut w.agent, Some(99_999)).await;
    assert_eq!(ttl, 3600);
    let (_, ttl) = issue(&mut w.agent, Some(120)).await;
    assert_eq!(ttl, 120);
    // an expired token is refused (the test clock moves)
    let (short, _) = issue(&mut w.agent, Some(60)).await;
    w.h.clock.advance(chrono::Duration::seconds(61));
    let (st, _) = c
        .req("GET", "v1/auth/token/lookup-self", Some(&short), None)
        .await;
    assert_eq!(st, 403);
    // revoke-self
    let (st, v) = c
        .req("POST", "v1/auth/token/revoke-self", Some(&w.token), None)
        .await;
    assert_eq!((st, v), (204, Value::Null));
    let (st, _) = c
        .req("GET", "v1/auth/token/lookup-self", Some(&w.token), None)
        .await;
    assert_eq!(st, 403);
    // revoking through the daemon protocol (what `sesa run --vault` does)
    let (t2, _) = issue(&mut w.agent, None).await;
    assert_eq!(
        w.agent
            .call(Request::VaultTokenRevoke {
                token: SecretValue::new(t2.clone())
            })
            .await,
        Response::Ok
    );
    let (st, _) = c
        .req("GET", "v1/auth/token/lookup-self", Some(&t2), None)
        .await;
    assert_eq!(st, 403);
    // methods and namespaces
    let (t3, _) = issue(&mut w.agent, None).await;
    c.0.write_all(
        format!(
            "GET /v1/sys/mounts HTTP/1.1\r\nX-Vault-Token: {t3}\r\nX-Vault-Namespace: ns1\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(c.read().await.0, 400);
}

#[tokio::test]
async fn disabled_api_refuses_tokens_and_has_no_socket() {
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "a").await;
    assert!(matches!(
        agent.call(Request::VaultToken { ttl_secs: None }).await,
        Response::Error {
            code: ErrorCode::Unavailable,
            ..
        }
    ));
    assert!(!vault_sock(&h).exists());
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    assert!(!report.endpoints.vault_api.enabled && !report.endpoints.vault_api.running);
}

#[tokio::test]
async fn mount_detection_for_kv_v2() {
    let w = world(VAULT).await;
    let mut c = unix(&vault_sock(&w.h)).await;
    let (st, v) = c.req("GET", "v1/sys/mounts", Some(&w.token), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data"]["sesa/"]["type"], "kv");
    assert_eq!(v["data"]["sesa/"]["options"]["version"], "2");
    assert_eq!(v["sesa/"]["options"]["version"], "2");
    let (st, v) = c
        .req(
            "GET",
            "v1/sys/internal/ui/mounts/sesa/data/home/alice/personal/x",
            Some(&w.token),
            None,
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data"]["options"]["version"], "2");
    assert_eq!(v["data"]["path"], "sesa/");
    let (st, _) = c
        .req(
            "GET",
            "v1/sys/internal/ui/mounts/secret/foo",
            Some(&w.token),
            None,
        )
        .await;
    assert_eq!(st, 404);
    // the mount needs a token
    let (st, _) = c.req("GET", "v1/sys/mounts", None, None).await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn read_needs_approval_then_grant_serves_and_filters_fields() {
    let mut w = world(VAULT).await;
    let sock = vault_sock(&w.h);
    let token = w.token.clone();
    let t = tokio::spawn(async move {
        let mut c = unix(&sock).await;
        c.req("GET", ITEM_PATH, Some(&token), None).await
    });
    let p = next_vault_pending(&mut w.ap).await;
    // the approval says what this is
    let PendingKind::Access {
        helper,
        mapping,
        mode,
        ..
    } = &p.kind
    else {
        panic!()
    };
    let info = helper.clone().unwrap();
    assert_eq!(info.helper, HelperKind::Vault);
    assert_eq!(info.target, "sesa/data/home/alice/personal/tf-db");
    assert!(info.command.starts_with("vault-api read vw://home/alice/"));
    assert_eq!(*mode, sesa_core::model::AccessMode::Exec);
    let m = mapping.to_string();
    assert!(
        m.contains("USERNAME=username") && m.contains("PASSWORD=password"),
        "{m}"
    );
    assert!(
        !m.contains("notes") && !m.contains("agent_") && !m.contains("sesa_"),
        "{m}"
    );
    assert_eq!(p.agent_name, "terraform agent");
    w.ap.decide(p.id, true, GrantDuration::For(3600), Some(3600))
        .await;
    let (st, v) = t.await.unwrap();
    assert_eq!(st, 200, "{v}");
    let d = data(&v);
    assert_eq!(d["username"], "tfuser");
    assert_eq!(d["password"], PW);
    assert_eq!(d["api_token"], API);
    assert_eq!(d["uri"], "https://db.example.invalid");
    assert_eq!(d["uris"][1], "https://db2.example.invalid");
    // never notes, mirror blocks or policy fields
    assert!(!d.contains_key("notes"));
    assert!(!v.to_string().contains(NOTES) && !v.to_string().contains("mirror-block"));
    assert!(
        !d.keys()
            .any(|k| k.starts_with("agent_") || k.starts_with("sesa_"))
    );
    assert_eq!(v["data"]["metadata"]["version"], 1);
    assert_eq!(v["lease_duration"], 0);

    // the grant serves the next read without an approval, also with a field filter
    let mut c = unix(&vault_sock(&w.h)).await;
    let (st, v) = c
        .req(
            "GET",
            &format!("{ITEM_PATH}?fields=password"),
            Some(&w.token),
            None,
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(data(&v).len(), 1);
    assert_eq!(data(&v)["password"], PW);
    // the same item by its stable id (`vw://...` percent-encoded) and by uuid-less name forms
    let item_id =
        w.h.factory
            .backend(&alice())
            .unwrap()
            .item_ids()
            .into_iter()
            .find(|i| {
                w.h.factory
                    .backend(&alice())
                    .unwrap()
                    .item_name(*i)
                    .as_deref()
                    == Some("tf-db")
            })
            .unwrap();
    let (st, v) = c
        .req(
            "GET",
            &format!("v1/sesa/data/id/vw%3A%2F%2Fhome%2Falice%2F{item_id}?fields=username"),
            Some(&w.token),
            None,
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(data(&v)["username"], "tfuser");
    // an unknown field is a 404, not an empty answer
    let (st, v) = c
        .req(
            "GET",
            &format!("{ITEM_PATH}?fields=nope"),
            Some(&w.token),
            None,
        )
        .await;
    assert_eq!(st, 404, "{v}");
    // notes only when asked for explicitly, and then they need their own approval
    let sock = vault_sock(&w.h);
    let token = w.token.clone();
    let t = tokio::spawn(async move {
        let mut c = unix(&sock).await;
        c.req(
            "GET",
            &format!("{ITEM_PATH}?fields=notes"),
            Some(&token),
            None,
        )
        .await
    });
    let p = next_vault_pending(&mut w.ap).await;
    w.ap.decide(p.id, false, GrantDuration::Once, None).await;
    let (st, v) = t.await.unwrap();
    assert_eq!(st, 403, "{v}");
    assert!(!v.to_string().contains(NOTES));

    // the audit log names the reads and never a value
    let log: Vec<_> = w.h.daemon.audit_tail(200);
    let reads: Vec<_> = log
        .iter()
        .filter(|e| e.kind == AuditKind::VaultApiRead)
        .collect();
    assert!(reads.iter().any(|e| {
        e.detail
            .as_deref()
            .is_some_and(|d| d.starts_with("outcome=read"))
    }));
    let all = serde_json::to_string(&log).unwrap();
    for secret in [PW, NOTES, API, "mirror-block"] {
        assert!(!all.contains(secret), "audit leaks a value");
    }
    assert!(all.contains("mode=vault_api"));
    assert!(!all.contains(&w.token));

    // status counts the reads
    let Response::StatusReport { report } = w.ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    assert!(report.counters.deliveries.vault_api >= 3);
    assert!(report.endpoints.vault_api.running);
    assert!(report.endpoints.vault_api.active_tokens >= 1);
}

#[tokio::test]
async fn denied_not_found_bad_paths_and_read_only() {
    let mut w = world(VAULT).await;
    let sock = vault_sock(&w.h);
    let token = w.token.clone();
    let t = tokio::spawn(async move {
        let mut c = unix(&sock).await;
        c.req("GET", ITEM_PATH, Some(&token), None).await
    });
    let p = next_vault_pending(&mut w.ap).await;
    w.ap.decide(p.id, false, GrantDuration::Once, None).await;
    let (st, v) = t.await.unwrap();
    assert_eq!(st, 403, "{v}");
    assert!(!v.to_string().contains(PW));

    let mut c = unix(&vault_sock(&w.h)).await;
    let t = Some(w.token.as_str());
    // unknown item: 404 without any approval
    let (st, v) = c
        .req("GET", "v1/sesa/data/home/alice/personal/nope", t, None)
        .await;
    assert_eq!((st, errors(&v)), (404, "[]".to_owned()));
    // malformed paths: 400 with a hint
    let (st, v) = c.req("GET", "v1/sesa/data/home/alice", t, None).await;
    assert_eq!(st, 400, "{v}");
    assert!(errors(&v).contains("expected"));
    let (st, _) = c.req("GET", "v1/sesa/data/id/not-an-id", t, None).await;
    assert_eq!(st, 400);
    // other mounts and paths
    let (st, _) = c.req("GET", "v1/secret/data/x", t, None).await;
    assert_eq!(st, 404);
    let (st, _) = c.req("GET", "v2/sesa/data/x", t, None).await;
    assert_eq!(st, 404);
    // read only: writes, deletes, listing
    for m in ["PUT", "POST", "DELETE", "PATCH"] {
        let (st, v) = c.req(m, ITEM_PATH, t, Some("{}")).await;
        assert_eq!(st, 405, "{m} {v}");
        assert!(errors(&v).contains("read only"));
    }
    let (st, _) = c.req("LIST", "v1/sesa/metadata/", t, None).await;
    assert_eq!(st, 405);
    let (st, _) = c.req("GET", "v1/sesa/metadata/?list=true", t, None).await;
    assert_eq!(st, 405);
    // metadata reveals existence only inside the agent's search scope: this agent has none
    let (st, _) = c
        .req("GET", "v1/sesa/metadata/home/alice/personal/tf-db", t, None)
        .await;
    assert_eq!(st, 404);
    // non-HTTP garbage ends the connection with an error answer
    let mut raw = unix(&vault_sock(&w.h)).await;
    raw.0
        .write_all(b"\x16\x03\x01garbage\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(raw.read().await.0, 400);
}

#[tokio::test]
async fn approval_timeout_is_a_403() {
    let cfg = cfg(VAULT).replace("approval_timeout_secs = 120", "approval_timeout_secs = 1");
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    add_items(&h);
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "tf").await;
    let (token, _) = issue(&mut agent, None).await;
    let mut c = unix(&vault_sock(&h)).await;
    let (st, v) = c.req("GET", ITEM_PATH, Some(&token), None).await;
    assert_eq!(st, 403, "{v}");
    assert!(
        h.daemon
            .audit_tail(100)
            .iter()
            .any(|e| e.kind == AuditKind::ApprovalTimedOut)
    );
}

#[tokio::test]
async fn always_confirm_asks_again_for_every_use() {
    let mut w = world(VAULT).await;
    let sock = vault_sock(&w.h);
    let token = w.token.clone();
    let t = tokio::spawn({
        let (sock, token) = (sock.clone(), token.clone());
        async move {
            let mut c = unix(&sock).await;
            c.req("GET", ITEM_PATH, Some(&token), None).await
        }
    });
    let p = next_vault_pending(&mut w.ap).await;
    let r =
        w.ap.call(Request::Decide {
            request_id: p.id,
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
    assert_eq!(t.await.unwrap().0, 200);
    // the second read asks again (light confirmation), the first answer is not reused
    let t = tokio::spawn(async move {
        let mut c = unix(&sock).await;
        c.req("GET", ITEM_PATH, Some(&token), None).await
    });
    let p = next_vault_pending(&mut w.ap).await;
    let PendingKind::Access { confirm_use, .. } = &p.kind else {
        panic!()
    };
    assert!(confirm_use.is_some());
    w.ap.decide(p.id, true, GrantDuration::Once, None).await;
    assert_eq!(t.await.unwrap().0, 200);
}

#[tokio::test]
async fn command_pattern_restricts_a_grant_to_the_vault_api() {
    // A grant whose command pattern is `vault-api read *` covers vault reads of the item only.
    let mut w = world(VAULT).await;
    let sock = vault_sock(&w.h);
    let token = w.token.clone();
    let t = tokio::spawn(async move {
        let mut c = unix(&sock).await;
        c.req("GET", ITEM_PATH, Some(&token), None).await
    });
    let p = next_vault_pending(&mut w.ap).await;
    w.ap.decide_restricted(
        p.id,
        sesa_core::model::OutputMode::Masked,
        Some("vault-api read *"),
    )
    .await;
    assert_eq!(t.await.unwrap().0, 200);
    // a plain access of the same fields (no vault command) is not covered
    let r = w
        .agent
        .access("vw://home/alice/personal/tf-db", "P=password", false)
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    // the vault read still is
    let mut c = unix(&vault_sock(&w.h)).await;
    let (st, _) = c.req("GET", ITEM_PATH, Some(&w.token), None).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn tcp_listener_is_opt_in_and_marks_the_process_unknown() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut w = world(&format!("{VAULT}tcp = \"127.0.0.1:{port}\"\n")).await;
    let addr = format!("127.0.0.1:{port}");
    let mut c = None;
    for _ in 0..100 {
        if let Ok(s) = tokio::net::TcpStream::connect(&addr).await {
            c = Some(Http(s));
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut c = c.expect("tcp listener");
    let (st, _) = c.req("GET", "v1/sys/health", None, None).await;
    assert_eq!(st, 200);
    let token = w.token.clone();
    let t = tokio::spawn(async move { c.req("GET", ITEM_PATH, Some(&token), None).await });
    let p = next_vault_pending(&mut w.ap).await;
    let PendingKind::Access { helper, .. } = &p.kind else {
        panic!()
    };
    assert!(
        helper
            .as_ref()
            .unwrap()
            .process_chain
            .iter()
            .any(|c| c.contains("process unknown"))
    );
    w.ap.decide(p.id, true, GrantDuration::Once, None).await;
    assert_eq!(t.await.unwrap().0, 200);
    let Response::StatusReport { report } = w.ap.call(Request::StatusReport { window: None }).await
    else {
        panic!()
    };
    assert_eq!(
        report.endpoints.vault_api.tcp.as_deref(),
        Some(addr.as_str())
    );
}

// ------------------------------------------------------------------------------- relay

#[cfg(unix)]
struct Remote {
    w: World,
    relay: Relay,
    _dir: tempfile::TempDir,
}

#[cfg(unix)]
async fn relay_world(trust: RelayTrust) -> Remote {
    let mut w = world(VAULT).await;
    let dir = tempfile::tempdir().unwrap();
    let relay_key = SigningKey::from_bytes(&[7u8; 32]);
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        w.h.daemon.socket_path().to_owned(),
        dir.path().to_owned(),
        "build-1".into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    opts.vault_socket = Some(dir.path().join("run/vault.sock"));
    opts.jobs_vault_socket = Some(dir.path().join("jobs/vault.sock"));
    opts.jobs_mode = 0o666;
    let relay = Relay::start(opts).await.unwrap();
    // pair the relay with the desktop
    let (mut p, _) = Client::connect(
        w.h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "relay:build-1".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "relay:build-1".into(),
            public_key: Some(B64.encode(relay_key.verifying_key().to_bytes())),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(RelayInfo {
                host: "build-1".into(),
                user: "ci".into(),
                machine_id: "machine-1".into(),
                trust: None,
            }),
        })
        .await
    else {
        panic!("pair_start")
    };
    let r =
        w.ap.call(Request::Decide {
            request_id,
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
            scope: None,
            relay_trust: Some(trust),
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    write_relay_key(dir.path(), &relay_key, agent_id);
    Remote {
        w,
        relay,
        _dir: dir,
    }
}

#[cfg(unix)]
fn write_relay_key(dir: &Path, key: &SigningKey, id: AgentId) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("relay.key");
    std::fs::write(
        &path,
        format!("{}\nagent_id: {id}\n", B64.encode(key.to_bytes())),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn relay_forwards_the_vault_api_to_the_desktop() {
    let mut r = relay_world(RelayTrust::Personal).await;
    let relay_sock = r.relay.vault_socket_path().unwrap().to_owned();

    // a token issued over the relay (remote origin) works through the relay only
    let (mut remote_agent, reply) = Client::connect(
        r.relay.socket_path(),
        ClientAuth::AgentToken {
            token: SecretValue::new(r.w.agent_token.clone()),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    let (rtoken, _) = issue(&mut remote_agent, None).await;

    let mut http = unix(&relay_sock).await;
    let (st, v) = http.req("GET", "v1/sys/health", None, None).await;
    assert_eq!((st, v["sealed"].clone()), (200, Value::Bool(false)));
    let (st, v) = http
        .req("GET", "v1/auth/token/lookup-self", Some(&rtoken), None)
        .await;
    assert_eq!(st, 200, "{v}");
    // a local token is not valid behind the relay (and the other way round)
    let (st, _) = http
        .req("GET", "v1/auth/token/lookup-self", Some(&r.w.token), None)
        .await;
    assert_eq!(st, 403);
    let mut local = unix(&vault_sock(&r.w.h)).await;
    let (st, _) = local
        .req("GET", "v1/auth/token/lookup-self", Some(&rtoken), None)
        .await;
    assert_eq!(st, 403);

    // a read through the relay is an approval marked remote
    let t = tokio::spawn(async move { http.req("GET", ITEM_PATH, Some(&rtoken), None).await });
    let p = next_vault_pending(&mut r.w.ap).await;
    assert!(p.caller.remote);
    assert_eq!(p.caller.host.as_deref(), Some("build-1"));
    assert_eq!(p.agent_name, "terraform agent");
    r.w.ap.decide(p.id, true, GrantDuration::Once, None).await;
    let (st, v) = t.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert_eq!(data(&v)["password"], PW);
}

#[cfg(unix)]
#[tokio::test]
async fn jobs_vault_socket_refuses_tokens_that_do_not_come_from_an_oidc_login() {
    use std::os::unix::fs::PermissionsExt;
    let r = relay_world(RelayTrust::Personal).await;
    let jobs = r.relay.jobs_socket_paths().to_vec();
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&jobs[0]), 0o666);
    assert_eq!(mode(jobs[0].parent().unwrap()), 0o755);

    // a token of a normal remote agent works on the normal relay socket ...
    let (mut remote_agent, _) = Client::connect(
        r.relay.socket_path(),
        ClientAuth::AgentToken {
            token: SecretValue::new(r.w.agent_token.clone()),
        },
    )
    .await;
    let (rtoken, _) = issue(&mut remote_agent, None).await;
    let mut normal = unix(r.relay.vault_socket_path().unwrap()).await;
    let (st, _) = normal
        .req("GET", "v1/auth/token/lookup-self", Some(&rtoken), None)
        .await;
    assert_eq!(st, 200);
    // ... and is refused on the jobs socket, which serves tokens of an OIDC login only
    let mut http = unix(&jobs[0]).await;
    let (st, v) = http
        .req("GET", "v1/auth/token/lookup-self", Some(&rtoken), None)
        .await;
    assert_eq!(st, 403, "{v}");
    let (st, _) = http.req("GET", ITEM_PATH, Some(&rtoken), None).await;
    assert_eq!(st, 403);
    // the unauthenticated endpoints and a (failing) login still answer
    let (st, _) = http.req("GET", "v1/sys/health", None, None).await;
    assert_eq!(st, 200);
    let (st, _) = http
        .req(
            "POST",
            "v1/auth/jwt/login",
            None,
            Some(r#"{"jwt":"a.b.c"}"#),
        )
        .await;
    assert!(st == 400 || st == 403, "{st}");
}

#[cfg(unix)]
#[tokio::test]
async fn relay_without_desktop_vault_api_answers_503() {
    // desktop with the API disabled: the relay's connection is refused at the hello
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let dir = tempfile::tempdir().unwrap();
    let relay_key = SigningKey::from_bytes(&[8u8; 32]);
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        h.daemon.socket_path().to_owned(),
        dir.path().to_owned(),
        "build-2".into(),
        "ci".into(),
        "machine-2".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    opts.vault_socket = Some(dir.path().join("run/vault.sock"));
    let relay = Relay::start(opts).await.unwrap();
    // not paired at all: still a readable HTTP error, not a hang
    let _ = relay_key;
    let mut c = unix(relay.vault_socket_path().unwrap()).await;
    let (st, v) = c.req("GET", "v1/sys/health", None, None).await;
    assert_eq!(st, 503, "{v}");
    assert!(!errors(&v).is_empty());
}
