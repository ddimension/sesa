//! OIDC workload identity (ADR 0029): a local JWKS/discovery stub on loopback, tokens signed at
//! test time with generated keys (RS256 and ES256), workload pairing, claim-bound grants, the
//! Vault API jwt login, the relay path, always-confirm and the guarded configuration.
//! Mock backend, dummy data only.
// Some tests are Unix only (relay side, shell scripts, file modes).
#![cfg_attr(windows, allow(unused_imports, unused_variables, dead_code))]

mod common;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64U};
use common::{BASE_CONFIG, Client, H};
use ed25519_dalek::SigningKey;
use rsa::pkcs1v15::SigningKey as RsaSigner;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::model::{AuditKind, Bindings, RelayInfo, RelayTrust};
use sesa_core::oidc::ClaimConstraint;
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::*;
use sesa_ipc::transport::LocalStream;
use sesad::accounts::MockFactory;
#[cfg(unix)]
use sesad::relay::{Relay, RelayOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PW: &str = "dummy-oidc-pass-1";
const AUD: &str = "sesa-test";
const PROJECT: &str = "infra/switches";

fn alice() -> AccountId {
    AccountId::from("alice")
}

// --------------------------------------------------------------------------- keys and tokens

fn rsa_key() -> &'static rsa::PrivateKey {
    static K: OnceLock<rsa::PrivateKey> = OnceLock::new();
    K.get_or_init(|| {
        rsa::PrivateKey::new(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), 2048)
            .expect("rsa key")
    })
}

fn ec_key() -> &'static p256::ecdsa::SigningKey {
    static K: OnceLock<p256::ecdsa::SigningKey> = OnceLock::new();
    K.get_or_init(|| {
        let b: [u8; 32] = rand::random();
        p256::ecdsa::SigningKey::from_bytes((&b).into()).expect("ec key")
    })
}

fn rsa_jwk(kid: &str) -> Value {
    let k = rsa_key();
    json!({"kty":"RSA","kid":kid,"use":"sig","alg":"RS256",
        "n": B64U.encode(k.n_bytes()), "e": B64U.encode(k.e_bytes())})
}

fn ec_jwk(kid: &str) -> Value {
    let p = ec_key().verifying_key().to_sec1_point(false);
    json!({"kty":"EC","crv":"P-256","kid":kid,"use":"sig","alg":"ES256",
        "x": B64U.encode(p.x().unwrap()), "y": B64U.encode(p.y().unwrap())})
}

#[derive(Clone, Copy, PartialEq)]
enum Alg {
    Rs256,
    Es256,
}

/// Signs `header.payload` with the test key of `alg`.
fn sign(alg: Alg, header: &Value, payload: &Value) -> String {
    let h = B64U.encode(serde_json::to_vec(header).unwrap());
    let p = B64U.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h}.{p}");
    let sig = match alg {
        Alg::Rs256 => {
            let s = RsaSigner::<sha2::Sha256>::new(rsa_key().clone());
            s.sign(input.as_bytes()).to_vec()
        }
        Alg::Es256 => {
            let s: p256::ecdsa::Signature = ec_key().sign(input.as_bytes());
            s.to_bytes().to_vec()
        }
    };
    format!("{input}.{}", B64U.encode(sig))
}

struct Tok {
    iss: String,
    now: i64,
    claims: Value,
    kid: String,
    alg: Alg,
}

impl Tok {
    fn new(iss: &str, now: i64) -> Self {
        Self {
            iss: iss.into(),
            now,
            claims: json!({
                "sub": format!("project_path:{PROJECT}:ref_type:branch:ref:main"),
                "project_path": PROJECT,
                "ref": "main",
                "ref_protected": "true",
                "environment": "prod",
                "pipeline_id": "99",
                "user_login": "dummy-user",
            }),
            kid: "k1".into(),
            alg: Alg::Rs256,
        }
    }
    fn set(mut self, k: &str, v: Value) -> Self {
        self.claims[k] = v;
        self
    }
    fn kid(mut self, k: &str) -> Self {
        self.kid = k.into();
        self
    }
    fn es256(mut self) -> Self {
        self.alg = Alg::Es256;
        self
    }
    fn build(&self) -> String {
        let mut c = self.claims.clone();
        let o = c.as_object_mut().unwrap();
        o.entry("iss").or_insert(json!(self.iss));
        o.entry("aud").or_insert(json!(AUD));
        o.entry("iat").or_insert(json!(self.now - 5));
        o.entry("nbf").or_insert(json!(self.now - 5));
        o.entry("exp").or_insert(json!(self.now + 1800));
        o.entry("jti")
            .or_insert(json!(format!("jti-{}", rand::random::<u64>())));
        let alg = if self.alg == Alg::Rs256 {
            "RS256"
        } else {
            "ES256"
        };
        sign(
            self.alg,
            &json!({"alg": alg, "typ": "JWT", "kid": self.kid}),
            &c,
        )
    }
}

// ------------------------------------------------------------------------------- the stub

struct Stub {
    base: String,
    /// JWKS document served at /jwks.
    keys: Arc<Mutex<Value>>,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Stub {
    async fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let keys = Arc::new(Mutex::new(json!({"keys": [rsa_jwk("k1"), ec_jwk("k2")]})));
        let hits = Arc::new(Mutex::new(Vec::new()));
        let (b, k, h) = (base.clone(), keys.clone(), hits.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let (b, k, h) = (b.clone(), k.clone(), h.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    h.lock().unwrap().push(path.clone());
                    let body = match path.as_str() {
                        "/.well-known/openid-configuration" => {
                            json!({"issuer": b, "jwks_uri": format!("{b}/jwks")}).to_string()
                        }
                        "/jwks" => k.lock().unwrap().to_string(),
                        _ => String::new(),
                    };
                    let status = if body.is_empty() {
                        "404 Not Found"
                    } else {
                        "200 OK"
                    };
                    let _ = s
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        Self { base, keys, hits }
    }

    fn jwks_hits(&self) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|p| *p == "/jwks")
            .count()
    }
}

fn cfg(stub: &Stub, extra_issuer: &str, extra: &str) -> String {
    format!(
        "{BASE_CONFIG}\n[vault_api]\nenabled = true\n\n[[oidc.issuer]]\nname = \"gitlab\"\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\n{extra_issuer}\n{extra}\n",
        stub.base
    )
}

fn now_ts(h: &H) -> i64 {
    use sesad::Clock as _;
    h.clock.now().timestamp()
}

fn add_items(h: &H) {
    let b = h.factory.backend(&alice()).expect("backend");
    b.add_item(MockItem::login("switch", "admin", PW));
    b.add_item(
        MockItem::login("strict", "admin", PW)
            .with_value(FieldSelector::Notes, "dummy-notes-1")
            .with_custom("sesa_policy", "format: sesa/1\nconfirm: always", true),
    );
}

async fn start(stub: &Stub, extra_issuer: &str) -> (H, Client) {
    let h = H::start(&cfg(stub, extra_issuer, ""), MockFactory::new().unlocked()).await;
    add_items(&h);
    let ap = h.approver().await;
    (h, ap)
}

// --------------------------------------------------------------------------- client helpers

async fn connect_oidc(sock: &std::path::Path, jwt: String) -> (Client, HelloReply) {
    Client::connect(
        sock,
        ClientAuth::Oidc {
            jwt: SecretValue::new(jwt),
        },
    )
    .await
}

async fn next_pairing(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { pending } if matches!(&pending.kind, PendingKind::Pairing { workload: Some(_), .. })))
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

async fn next_access(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { pending } if matches!(&pending.kind, PendingKind::Access { .. })))
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

async fn decide(
    ap: &mut Client,
    id: sesa_core::ids::RequestId,
    duration: GrantDuration,
    claims: Option<Vec<ClaimConstraint>>,
    confirm_each_use: bool,
) -> Response {
    ap.call(Request::Decide {
        request_id: id,
        approve: true,
        duration,
        renew_secs: Some(3600),
        mapping: None,
        bindings: claims.map(|claims| Bindings {
            claims,
            ..Default::default()
        }),
        note: None,
        output_mode: None,
        command_pattern: None,
        extend_grant: None,
        item: None,
        groups: Default::default(),
        scope: None,
        relay_trust: None,
        confirm_each_use,
        remote_trust: None,
    })
    .await
}

/// Connects with a token on `sock` while the approver approves the workload pairing.
async fn pair_on(
    sock: &std::path::Path,
    ap: &mut Client,
    jwt: String,
) -> (Client, PendingApproval) {
    let approve = async {
        let p = next_pairing(ap).await;
        let PendingKind::Pairing { workload, .. } = &p.kind else {
            unreachable!()
        };
        assert!(workload.is_some());
        assert_eq!(
            decide(ap, p.id, GrantDuration::Once, None, false).await,
            Response::Ok
        );
        p
    };
    let ((c, reply), p) = tokio::join!(connect_oidc(sock, jwt), approve);
    assert!(
        matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Agent { .. },
                ..
            })
        ),
        "{reply:?}"
    );
    (c, p)
}

async fn pair(h: &H, ap: &mut Client, jwt: String) -> Client {
    pair_on(h.daemon.socket_path(), ap, jwt).await.0
}

fn granted(r: &Response) -> bool {
    matches!(r, Response::AccessGranted { .. })
}

fn no_token_in_audit(h: &H, jwt: &str) {
    let dump = format!("{:?}", h.daemon.audit_tail(500));
    assert!(!dump.contains(jwt), "a token reached the audit log");
}

// ---------------------------------------------------------------------------------- tests

#[tokio::test]
async fn workload_pairing_shows_the_claims_and_creates_a_workload_agent() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let jwt = Tok::new(&stub.base, now_ts(&h)).build();
    let (_c, p) = pair_on(h.daemon.socket_path(), &mut ap, jwt.clone()).await;
    assert_eq!(p.agent_name, format!("ci:gitlab:{PROJECT}"));
    let PendingKind::Pairing { workload, .. } = &p.kind else {
        unreachable!()
    };
    let w = workload.as_ref().unwrap();
    assert_eq!(
        (w.issuer.as_str(), w.identity.as_str()),
        ("gitlab", PROJECT)
    );
    let o = p
        .caller
        .oidc
        .as_ref()
        .expect("validated claims in the approval");
    assert!(
        o.display_rows()
            .iter()
            .any(|(k, v)| k == "ref_protected" && v == "true")
    );
    // a workload agent without secret, listed with issuer and identity
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    let a = agents
        .iter()
        .find(|a| a.workload.is_some())
        .expect("workload agent");
    assert_eq!(a.workload.as_ref().unwrap().identity, PROJECT);
    no_token_in_audit(&h, &jwt);
}

#[tokio::test]
async fn access_is_bound_to_the_claims_and_a_mismatch_asks_again() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let mut c = pair(&h, &mut ap, Tok::new(&stub.base, now).build()).await;
    // first access: approve with the proposed constraints (the approver sent none)
    let Response::AccessPending { request_id } =
        c.access("switch", "SW_PASS=password", false).await
    else {
        panic!()
    };
    let p = next_access(&mut ap).await;
    assert_eq!(p.id, request_id);
    assert_eq!(
        decide(&mut ap, p.id, GrantDuration::For(3600), None, false).await,
        Response::Ok
    );
    assert!(granted(&c.call(Request::WaitDecision { request_id }).await));
    // the grant carries the claims (project_path, ref_protected, environment)
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    let g = grants
        .iter()
        .find(|g| !g.bindings.claims.is_empty())
        .expect("claim grant");
    let text = sesa_core::oidc::constraints_text(&g.bindings.claims);
    assert!(
        text.contains("project_path=infra/switches") && text.contains("ref_protected=true"),
        "{text}"
    );
    // a matching token (fresh jti) is served from the grant without a new approval
    let mut c2 = {
        let (c, r) = Client::connect(
            h.daemon.socket_path(),
            ClientAuth::Oidc {
                jwt: SecretValue::new(Tok::new(&stub.base, now).build()),
            },
        )
        .await;
        assert!(matches!(r, HelloReply::Accepted(_)), "{r:?}");
        c
    };
    assert!(granted(
        &c2.access("switch", "SW_PASS=password", false).await
    ));
    // an unprotected branch of the same project does not match: a new approval, not a silent deny
    let mut c3 = {
        let tok = Tok::new(&stub.base, now)
            .set("ref_protected", json!("false"))
            .set("ref", json!("feature"))
            .build();
        let (c, r) = Client::connect(
            h.daemon.socket_path(),
            ClientAuth::Oidc {
                jwt: SecretValue::new(tok),
            },
        )
        .await;
        assert!(matches!(r, HelloReply::Accepted(_)), "{r:?}");
        c
    };
    let r = c3.access("switch", "SW_PASS=password", false).await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    let p = next_access(&mut ap).await;
    let o = p.caller.oidc.as_ref().unwrap();
    assert!(o.claims.get("ref_protected").is_some_and(|v| v == "false"));
}

#[tokio::test]
async fn approver_can_edit_the_constraints_and_grants_edit_changes_them() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let mut c = pair(&h, &mut ap, Tok::new(&stub.base, now).build()).await;
    let Response::AccessPending { request_id } =
        c.access("switch", "SW_PASS=password", false).await
    else {
        panic!()
    };
    let p = next_access(&mut ap).await;
    let only_ref = vec![
        ClaimConstraint::parse("ref=main").unwrap(),
        ClaimConstraint::parse("project_path=infra/*").unwrap(),
    ];
    assert_eq!(
        decide(
            &mut ap,
            p.id,
            GrantDuration::For(3600),
            Some(only_ref),
            false
        )
        .await,
        Response::Ok
    );
    assert!(granted(&c.call(Request::WaitDecision { request_id }).await));
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    let g = grants
        .iter()
        .find(|g| !g.bindings.claims.is_empty())
        .unwrap();
    assert_eq!(
        sesa_core::oidc::constraints_text(&g.bindings.claims),
        "ref=main; project_path=infra/*"
    );
    // tighten through `grants edit`
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: g.id,
            changes: GrantChanges {
                claims: Some(vec![ClaimConstraint::parse("ref=release").unwrap()]),
                ..Default::default()
            },
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    let (mut c2, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Oidc {
            jwt: SecretValue::new(Tok::new(&stub.base, now).build()),
        },
    )
    .await;
    assert!(matches!(
        c2.access("switch", "SW_PASS=password", false).await,
        Response::AccessPending { .. }
    ));
}

#[tokio::test]
async fn invalid_tokens_are_rejected_at_the_hello() {
    let stub = Stub::start().await;
    let (h, _ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let bad = [
        Tok::new(&stub.base, now)
            .set("aud", json!("someone-else"))
            .build(),
        Tok::new(&stub.base, now)
            .set("exp", json!(now - 1000))
            .build(),
        Tok::new(&stub.base, now)
            .set("iss", json!("https://evil.example"))
            .build(),
        Tok::new(&stub.base, now)
            .set("nbf", json!(now + 1000))
            .build(),
        Tok::new(&stub.base, now)
            .set("iat", json!(now - 7200))
            .build(),
        Tok::new(&stub.base, now).kid("nope").build(),
    ];
    for t in bad {
        let (_c, r) = Client::connect(
            h.daemon.socket_path(),
            ClientAuth::Oidc {
                jwt: SecretValue::new(t.clone()),
            },
        )
        .await;
        let HelloReply::Rejected { message, .. } = r else {
            panic!("accepted a bad token")
        };
        assert!(!message.contains(&t));
    }
    // a tampered payload fails the signature
    let good = Tok::new(&stub.base, now).build();
    let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
    parts[1] = B64U.encode(serde_json::to_vec(&json!({"iss": stub.base, "aud": AUD, "sub": "x", "project_path": "evil/x", "iat": now, "exp": now + 100})).unwrap());
    let (_c, r) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Oidc {
            jwt: SecretValue::new(parts.join(".")),
        },
    )
    .await;
    assert!(matches!(r, HelloReply::Rejected { .. }));
    // alg none and HS256 are refused before any key is used
    for alg in ["none", "HS256"] {
        let hdr = B64U.encode(serde_json::to_vec(&json!({"alg": alg, "kid": "k1"})).unwrap());
        let pl = B64U.encode(
            serde_json::to_vec(
                &json!({"iss": stub.base, "aud": AUD, "sub": "x", "iat": now, "exp": now + 100}),
            )
            .unwrap(),
        );
        let (_c, r) = Client::connect(
            h.daemon.socket_path(),
            ClientAuth::Oidc {
                jwt: SecretValue::new(format!("{hdr}.{pl}.AAAA")),
            },
        )
        .await;
        assert!(matches!(r, HelloReply::Rejected { .. }), "{alg}");
    }
    assert!(
        h.daemon
            .audit_tail(100)
            .iter()
            .any(|e| e.kind == AuditKind::OidcLogin)
    );
}

#[tokio::test]
async fn es256_and_key_rotation_refetches_on_an_unknown_kid() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let _c = pair(
        &h,
        &mut ap,
        Tok::new(&stub.base, now).kid("k2").es256().build(),
    )
    .await;
    let before = stub.jwks_hits();
    // the issuer rotates: a new kid appears; after the cooldown the unknown kid triggers a refetch
    *stub.keys.lock().unwrap() = json!({"keys": [rsa_jwk("k3")]});
    h.clock.advance_secs(120);
    let now = now_ts(&h);
    let (_c, r) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Oidc {
            jwt: SecretValue::new(Tok::new(&stub.base, now).kid("k3").build()),
        },
    )
    .await;
    assert!(matches!(r, HelloReply::Accepted(_)), "{r:?}");
    assert!(
        stub.jwks_hits() > before,
        "the unknown kid did not refetch the keys"
    );
    // the old key is gone
    let (_c, r) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Oidc {
            jwt: SecretValue::new(Tok::new(&stub.base, now).kid("k1").build()),
        },
    )
    .await;
    assert!(matches!(r, HelloReply::Rejected { .. }));
}

#[tokio::test]
async fn discovery_is_used_without_a_jwks_url_and_jti_replay_is_refused() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "jti_replay = true").await;
    let now = now_ts(&h);
    let tok = Tok::new(&stub.base, now)
        .set("jti", json!("one-time"))
        .build();
    let _c = pair(&h, &mut ap, tok.clone()).await;
    assert!(
        stub.hits
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "/.well-known/openid-configuration")
    );
    let (_c, r) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Oidc {
            jwt: SecretValue::new(tok),
        },
    )
    .await;
    let HelloReply::Rejected { message, .. } = r else {
        panic!("replay accepted")
    };
    assert!(
        message.to_lowercase().contains("replay") || message.to_lowercase().contains("used"),
        "{message}"
    );
}

#[tokio::test]
async fn the_connection_ends_when_the_token_expires() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let mut c = pair(
        &h,
        &mut ap,
        Tok::new(&stub.base, now)
            .set("exp", json!(now + 300))
            .build(),
    )
    .await;
    h.clock.advance_secs(300 + 61);
    let r = c.call(Request::ListGrants).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test]
async fn workload_grants_are_limited_by_oidc_max_grant_and_never_unlimited() {
    let stub = Stub::start().await;
    let h = H::start(
        &cfg(&stub, "", "").replace("[vault_api]", "[oidc]\nmax_grant = \"2d\"\n\n[vault_api]"),
        MockFactory::new().unlocked(),
    )
    .await;
    add_items(&h);
    let mut ap = h.approver().await;
    let now = now_ts(&h);
    let mut c = pair(&h, &mut ap, Tok::new(&stub.base, now).build()).await;
    let Response::AccessPending { request_id: _ } =
        c.access("switch", "SW_PASS=password", false).await
    else {
        panic!()
    };
    let p = next_access(&mut ap).await;
    let r = decide(&mut ap, p.id, GrantDuration::Unlimited, None, false).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    let r = decide(&mut ap, p.id, GrantDuration::For(5 * 86400), None, false).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    assert_eq!(
        decide(&mut ap, p.id, GrantDuration::For(86400), None, false).await,
        Response::Ok
    );
}

#[tokio::test]
async fn always_confirm_still_asks_for_a_workload() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let mut c = pair(&h, &mut ap, Tok::new(&stub.base, now).build()).await;
    for _ in 0..2 {
        let Response::AccessPending { request_id } =
            c.access("strict", "SW_PASS=password", false).await
        else {
            panic!("a grant must not satisfy always-confirm")
        };
        let p = next_access(&mut ap).await;
        assert_eq!(
            decide(&mut ap, p.id, GrantDuration::For(3600), None, false).await,
            Response::Ok
        );
        assert!(granted(&c.call(Request::WaitDecision { request_id }).await));
    }
}

#[tokio::test]
async fn adding_an_issuer_is_a_guarded_config_change() {
    let stub = Stub::start().await;
    let (h, _ap) = start(&stub, "").await;
    let extra = "[[oidc.issuer]]\nname = \"other\"\nissuer = \"https://ci.example.invalid\"\naudiences = [\"x\"]\njwks_url = \"https://ci.example.invalid/jwks\"\n";
    let mut text = std::fs::read_to_string(&h.config_path).unwrap();
    text.push_str(extra);
    std::fs::write(&h.config_path, text).unwrap();
    h.daemon.reload_config().await.unwrap();
    let p = h
        .daemon
        .config_pending()
        .expect("a new trusted issuer must be held for confirmation");
    assert!(format!("{p:?}").contains("oidc.issuer"));
}

// ----------------------------------------------------------------------------- vault api

struct Http(LocalStream);

impl Http {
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
        let mut buf = Vec::new();
        let mut one = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(20), self.0.read(&mut one))
                .await
                .expect("http timeout")
                .unwrap();
            assert!(n > 0, "connection closed");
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
        (
            status,
            if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            },
        )
    }
}

async fn unix(path: &std::path::Path) -> Http {
    for _ in 0..100 {
        if let Ok(s) = LocalStream::connect(path).await {
            return Http(s);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("vault socket not reachable");
}

#[tokio::test]
async fn vault_jwt_login_returns_a_token_bound_to_the_workload() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let now = now_ts(&h);
    let sock = h.dir.path().join("run/vault.sock");
    let jwt = Tok::new(&stub.base, now).build();
    let body = json!({"role": "gitlab", "jwt": jwt}).to_string();
    let login = tokio::spawn({
        let sock = sock.clone();
        async move {
            unix(&sock)
                .await
                .req("POST", "v1/auth/jwt/login", None, Some(&body))
                .await
        }
    });
    // the first login pairs the workload through an approval
    let p = next_pairing(&mut ap).await;
    assert_eq!(
        decide(&mut ap, p.id, GrantDuration::Once, None, false).await,
        Response::Ok
    );
    let (st, v) = login.await.unwrap();
    assert_eq!(st, 200, "{v}");
    let token = v["auth"]["client_token"]
        .as_str()
        .expect("client_token")
        .to_owned();
    let ttl = v["auth"]["lease_duration"].as_u64().unwrap();
    assert!(
        ttl > 0 && ttl <= 1800,
        "ttl {ttl} must not exceed the token's validity"
    );
    // reading an item asks for an approval; the workload's claims are on the request
    let read = tokio::spawn({
        let (sock, token) = (sock.clone(), token.clone());
        async move {
            unix(&sock)
                .await
                .req(
                    "GET",
                    "v1/sesa/data/home/alice/personal/switch",
                    Some(&token),
                    None,
                )
                .await
        }
    });
    let p = next_access(&mut ap).await;
    assert!(p.caller.oidc.is_some());
    assert_eq!(
        decide(&mut ap, p.id, GrantDuration::For(3600), None, false).await,
        Response::Ok
    );
    let (st, v) = read.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data"]["data"]["password"], PW);
    // a bad token and an unknown role are refused
    let bad =
        json!({"role": "gitlab", "jwt": Tok::new(&stub.base, now).set("aud", json!("x")).build()})
            .to_string();
    assert_eq!(
        unix(&sock)
            .await
            .req("POST", "v1/auth/jwt/login", None, Some(&bad))
            .await
            .0,
        403
    );
    let unknown = json!({"role": "nope", "jwt": Tok::new(&stub.base, now).build()}).to_string();
    let st = unix(&sock)
        .await
        .req("POST", "v1/auth/jwt/login", None, Some(&unknown))
        .await
        .0;
    assert!(st == 400 || st == 403, "{st}");
    // the mount path auth/<name>/login uses the name as the role
    no_token_in_audit(&h, &jwt);
}

// ----------------------------------------------------------------------------------- relay

#[cfg(unix)]
/// A relay paired with the desktop as `shared` (a runner host). `configure` adjusts the options
/// before it starts.
async fn shared_relay(
    h: &H,
    ap: &mut Client,
    dir: &std::path::Path,
    configure: impl FnOnce(&mut RelayOptions),
) -> (Relay, AgentId) {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let mut opts = RelayOptions::new(
        dir.join("run/sesad.sock"),
        h.daemon.socket_path().to_owned(),
        dir.to_owned(),
        "runner-1".into(),
        "gitlab-runner".into(),
        "machine-9".into(),
    );
    opts.forward_dir = dir.join("fwd");
    configure(&mut opts);
    let relay = Relay::start(opts).await.unwrap();
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "relay:runner-1".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "relay:runner-1".into(),
            public_key: Some(B64.encode(key.verifying_key().to_bytes())),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(RelayInfo {
                host: "runner-1".into(),
                user: "gitlab-runner".into(),
                machine_id: "machine-9".into(),
                trust: None,
            }),
        })
        .await
    else {
        panic!()
    };
    let r = ap
        .call(Request::Decide {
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
            relay_trust: Some(RelayTrust::Shared),
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!()
    };
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("relay.key");
        std::fs::write(
            &path,
            format!("{}\nagent_id: {agent_id}\n", B64.encode(key.to_bytes())),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    (relay, agent_id)
}

#[cfg(unix)]
#[tokio::test]
async fn workloads_work_through_a_shared_relay_with_the_oidc_grant_limit() {
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let dir = tempfile::tempdir().unwrap();
    let (relay, _) = shared_relay(&h, &mut ap, dir.path(), |_| {}).await;
    // a CI job connects to the relay socket with its token
    let now = now_ts(&h);
    let (mut c, pend) = pair_on(
        relay.socket_path(),
        &mut ap,
        Tok::new(&stub.base, now).build(),
    )
    .await;
    assert!(pend.caller.relay.is_some() && pend.caller.oidc.is_some());
    let Response::AccessPending { request_id } =
        c.access("switch", "SW_PASS=password", false).await
    else {
        panic!()
    };
    let p = next_access(&mut ap).await;
    // shared relays limit non-workloads to a short grant; a workload gets `[oidc] max_grant`
    assert_eq!(
        decide(&mut ap, p.id, GrantDuration::For(7 * 86400), None, false).await,
        Response::Ok
    );
    assert!(granted(&c.call(Request::WaitDecision { request_id }).await));
    // the grant serves the next job without asking again
    let (mut c2, _) = Client::connect(
        relay.socket_path(),
        ClientAuth::Oidc {
            jwt: SecretValue::new(Tok::new(&stub.base, now).build()),
        },
    )
    .await;
    assert!(granted(
        &c2.access("switch", "SW_PASS=password", false).await
    ));
}

// ------------------------------------------------------------------- jobs sockets (ADR 0030)

#[cfg(unix)]
#[tokio::test]
async fn jobs_sockets_serve_oidc_job_tokens_only() {
    use std::os::unix::fs::PermissionsExt;
    let stub = Stub::start().await;
    let (h, mut ap) = start(&stub, "").await;
    let dir = tempfile::tempdir().unwrap();
    let jobs = dir.path().join("jobs");
    let (j_agent, j_vault) = (jobs.join("agent.sock"), jobs.join("vault.sock"));
    let (a, v) = (j_agent.clone(), j_vault.clone());
    let (relay, agent_id) = shared_relay(&h, &mut ap, dir.path(), move |o| {
        o.jobs_socket = Some(a);
        o.jobs_vault_socket = Some(v);
    })
    .await;
    assert_eq!(
        relay.jobs_socket_paths(),
        [j_agent.clone(), j_vault.clone()]
    );
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&j_agent), 0o660);
    assert_eq!(mode(&jobs), 0o750);
    // the normal socket stays private (0600)
    assert_eq!(mode(relay.socket_path()), 0o600);

    // bearer token, approver secret, key and pairing hellos are refused on the jobs socket
    for auth in [
        ClientAuth::AgentToken {
            token: SecretValue::new("sesa_dummy-token-never-valid"),
        },
        ClientAuth::Approver {
            secret: SecretValue::new("dummy-approver-secret"),
        },
        ClientAuth::Ed25519 {
            agent_id: AgentId::new(),
        },
        ClientAuth::Pairing {
            display_name: "evil".into(),
        },
    ] {
        let (_c, reply) = Client::connect(&j_agent, auth).await;
        let HelloReply::Rejected { code, message } = reply else {
            panic!("{reply:?}")
        };
        assert_eq!(code, ErrorCode::Unauthorized);
        assert!(message.contains("CI job tokens only"), "{message}");
    }
    // an OIDC hello works, is marked as coming in on the jobs listener and reaches the approver
    let now = now_ts(&h);
    let (mut c, pend) = pair_on(&j_agent, &mut ap, Tok::new(&stub.base, now).build()).await;
    let route = pend
        .caller
        .relay
        .as_ref()
        .and_then(|r| r.route.as_ref())
        .expect("route");
    assert_eq!(route.listener.as_deref(), Some("jobs"));
    assert!(pend.caller.relay.as_ref().unwrap().is_jobs_listener());
    let Response::AccessPending { request_id } =
        c.access("switch", "SW_PASS=password", false).await
    else {
        panic!()
    };
    let p = next_access(&mut ap).await;
    assert_eq!(
        decide(&mut ap, p.id, GrantDuration::For(3600), None, false).await,
        Response::Ok
    );
    assert!(granted(&c.call(Request::WaitDecision { request_id }).await));

    // the Vault API socket of the jobs: jwt login works and the token reads the lease
    let login = json!({"role": "gitlab", "jwt": Tok::new(&stub.base, now).build()}).to_string();
    let mut http = unix(&j_vault).await;
    let (st, body) = http
        .req("POST", "v1/auth/jwt/login", None, Some(&login))
        .await;
    assert_eq!(st, 200, "{body}");
    let tok = body["auth"]["client_token"].as_str().unwrap().to_owned();
    let (st, _) = http
        .req("GET", "v1/auth/token/lookup-self", Some(&tok), None)
        .await;
    assert_eq!(st, 200);

    // the daemon does not rely on the relay: a signed hello of the jobs listener followed by a
    // bearer-token hello is refused by the daemon itself
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let mut rh = RelayHello {
        relay_host: "runner-1".into(),
        relay_user: "gitlab-runner".into(),
        relay_machine_id: "machine-9".into(),
        relay_socket_inode: 1,
        peer: RelayPeer {
            pid: 4242,
            uid: 1000,
            exe: None,
            cmdline: Vec::new(),
            cwd: None,
            chain: Vec::new(),
            project: None,
        },
        route: Some(sesa_core::model::ReportedRoute {
            listener: Some("jobs".into()),
            ..Default::default()
        }),
    };
    for (listener, want_refused) in [(Some("jobs"), true), (None, false)] {
        rh.route.as_mut().unwrap().listener = listener.map(str::to_owned);
        let s = LocalStream::connect(h.daemon.socket_path()).await.unwrap();
        let (mut rd, mut wr) = s.into_split();
        write_frame(
            &mut wr,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::Relay {
                    relay_id: agent_id,
                    hello: rh.clone(),
                },
                hints: None,
            },
        )
        .await
        .unwrap();
        let HelloReply::Challenge { challenge, .. } = read_frame(&mut rd).await.unwrap() else {
            panic!("challenge")
        };
        let ch = B64.decode(challenge).unwrap();
        use ed25519_dalek::Signer as _;
        let signature = B64.encode(key.sign(&relay_message(&ch, &rh)).to_bytes());
        write_frame(&mut wr, &ClientProof { signature })
            .await
            .unwrap();
        assert!(matches!(
            read_frame::<_, HelloReply>(&mut rd).await.unwrap(),
            HelloReply::Accepted(_)
        ));
        write_frame(
            &mut wr,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Cli,
                auth: ClientAuth::AgentToken {
                    token: SecretValue::new("sesa_dummy-token-never-valid"),
                },
                hints: None,
            },
        )
        .await
        .unwrap();
        let reply: HelloReply = read_frame(&mut rd).await.unwrap();
        let HelloReply::Rejected { code, message } = reply else {
            panic!("{reply:?}")
        };
        // on the jobs listener the daemon refuses the kind of hello; elsewhere the token is
        // simply not a valid one
        assert_eq!(
            message.contains("accepts CI job tokens only"),
            want_refused,
            "{code:?} {message}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn jobs_socket_needs_its_own_directory() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        dir.path().join("run/upstream.sock"),
        dir.path().to_owned(),
        "runner-1".into(),
        "gitlab-runner".into(),
        "machine-9".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    // next to the normal socket: that directory would be mounted into the job containers
    opts.jobs_socket = Some(dir.path().join("run/jobs.sock"));
    // a group that does not exist: the sockets stay closed
    opts.jobs_vault_socket = Some(dir.path().join("jobs/vault.sock"));
    opts.jobs_group = Some(sesa_core::config::JobsGroup::Name(
        "no-such-group-sesa-test".into(),
    ));
    let relay = Relay::start(opts).await.unwrap();
    assert!(relay.jobs_socket_paths().is_empty());
    assert!(!dir.path().join("run/jobs.sock").exists());
    assert!(!dir.path().join("jobs/vault.sock").exists());
    relay.shutdown().await;
}
