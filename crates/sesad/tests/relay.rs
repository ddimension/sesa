//! Relay mode (ADR 0016): a laptop daemon with a mock backend and a relay (as run on the remote
//! host) in the same process, connected through the daemon's socket (what the SSH forward does).
// Unix only: the relay side runs on Linux (ADR 0040 point 9).
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{Client, H};
use ed25519_dalek::{Signer, SigningKey};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AgentId;
use sesa_core::model::{RelayInfo, RelayTrust};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::relay::{Relay, RelayOptions};
use tokio::net::UnixStream;

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";

/// The remote side: a relay plus its key file.
struct Remote {
    /// Kept alive for the duration of the test.
    _relay: Relay,
    dir: tempfile::TempDir,
    key: SigningKey,
}

impl Remote {
    fn key_path(&self) -> PathBuf {
        self.dir.path().join("relay.key")
    }
    fn socket(&self) -> PathBuf {
        self.dir.path().join("run/sesad.sock")
    }
    fn public_key(&self) -> String {
        B64.encode(self.key.verifying_key().to_bytes())
    }
    fn write_key(&self, id: Option<AgentId>) {
        use std::os::unix::fs::PermissionsExt;
        let mut s = format!("{}\n", B64.encode(self.key.to_bytes()));
        if let Some(id) = id {
            s.push_str(&format!("agent_id: {id}\n"));
        }
        std::fs::write(self.key_path(), s).unwrap();
        std::fs::set_permissions(self.key_path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

async fn start_relay(upstream: &Path) -> Remote {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        upstream.to_owned(),
        dir.path().to_owned(),
        "build-1".into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    let relay = Relay::start(opts).await.unwrap();
    Remote {
        _relay: relay,
        dir,
        key,
    }
}

fn relay_info() -> RelayInfo {
    RelayInfo {
        host: "build-1".into(),
        user: "ci".into(),
        machine_id: "machine-1".into(),
        trust: None,
    }
}

/// Pairs the relay of `r` with the laptop daemon (approved by `ap`) and writes its key file.
/// `trust` is the approver's choice (`None` = the default, `shared`).
async fn pair_relay(h: &H, ap: &mut Client, r: &Remote, trust: Option<RelayTrust>) -> AgentId {
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "relay:build-1".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "relay:build-1".into(),
            public_key: Some(r.public_key()),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(relay_info()),
        })
        .await
    else {
        panic!("pair_start")
    };
    assert_eq!(
        ap.call(decide_req(request_id, GrantDuration::Once, None, trust))
            .await,
        Response::Ok
    );
    let Response::Paired { agent_id, token } = p.call(Request::PairWait { request_id }).await
    else {
        panic!("pair_wait")
    };
    assert!(token.is_none(), "a relay has no bearer token");
    r.write_key(Some(agent_id));
    agent_id
}

struct Setup {
    h: H,
    ap: Client,
    remote: Remote,
    relay_id: AgentId,
}

/// A decide request with an explicit trust level / bindings.
fn decide_req(
    id: sesa_core::ids::RequestId,
    duration: GrantDuration,
    bindings: Option<sesa_core::model::Bindings>,
    relay_trust: Option<RelayTrust>,
) -> Request {
    Request::Decide {
        request_id: id,
        approve: true,
        duration,
        renew_secs: Some(3600),
        mapping: None,
        bindings,
        note: None,
        output_mode: None,
        command_pattern: None,
        extend_grant: None,
        item: None,
        groups: Vec::new(),
        scope: None,
        relay_trust,
        confirm_each_use: false,
        remote_trust: None,
    }
}

/// A relay paired as `personal` (the behaviour before trust levels).
async fn setup() -> Setup {
    setup_trust(Some(RelayTrust::Personal)).await
}

async fn setup_trust(trust: Option<RelayTrust>) -> Setup {
    let h = H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let remote = start_relay(h.daemon.socket_path()).await;
    let relay_id = pair_relay(&h, &mut ap, &remote, trust).await;
    Setup {
        h,
        ap,
        remote,
        relay_id,
    }
}

/// Pairs a bearer agent through the relay (approved on the laptop) and connects it.
async fn remote_agent(s: &mut Setup, name: &str) -> (Client, String) {
    let (mut p, reply) = Client::connect(
        &s.remote.socket(),
        ClientAuth::Pairing {
            display_name: name.into(),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: name.into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!("pair_start")
    };
    // The approver sees where the pairing request comes from.
    let Response::Pending { requests } = s.ap.call(Request::ListPending).await else {
        panic!()
    };
    let pr = requests.iter().find(|r| r.id == request_id).unwrap();
    assert!(pr.caller.remote);
    assert_eq!(pr.caller.host.as_deref(), Some("build-1"));
    s.ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { token, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    let token = token.unwrap().expose().to_owned();
    let (c, reply) = Client::connect(
        &s.remote.socket(),
        ClientAuth::AgentToken {
            token: SecretValue::new(token.clone()),
        },
    )
    .await;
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
    (c, token)
}

async fn pending_of(ap: &mut Client, id: sesa_core::ids::RequestId) -> PendingApproval {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    requests.into_iter().find(|r| r.id == id).unwrap()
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

#[tokio::test]
async fn relay_pairing_is_shown_with_host_and_fingerprint() {
    let h = H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let remote = start_relay(h.daemon.socket_path()).await;
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "relay:build-1".into(),
        },
    )
    .await;
    // A relay pairs with a key only.
    assert!(matches!(
        p.call(Request::PairStart {
            display_name: "relay:build-1".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(relay_info()),
        })
        .await,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "relay:build-1".into(),
            public_key: Some(remote.public_key()),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(relay_info()),
        })
        .await
    else {
        panic!()
    };
    let pr = pending_of(&mut ap, request_id).await;
    match &pr.kind {
        PendingKind::Pairing {
            relay, fingerprint, ..
        } => {
            assert_eq!(relay.as_ref().unwrap().host, "build-1");
            assert_eq!(
                fingerprint.as_deref(),
                Some(key_fingerprint(&remote.public_key()).as_str())
            );
        }
        k => panic!("{k:?}"),
    }
    ap.decide(request_id, true, GrantDuration::Once, None).await;
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!()
    };
    // Listed as a relay.
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    let a = agents.iter().find(|a| a.id == agent_id).unwrap();
    assert_eq!(a.relay.as_ref().unwrap().host, "build-1");
    // The relay key does not authenticate as an agent.
    remote.write_key(Some(agent_id));
    let key = remote.key.clone();
    let sock = h.daemon.socket_path().to_owned();
    let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sock).unwrap());
    let sign = move |ch: &[u8]| B64.encode(key.sign(&auth_message(ch, inode)).to_bytes());
    let (_c, reply) = Client::connect_with(
        &sock,
        PROTOCOL_VERSION,
        ClientAuth::Ed25519 { agent_id },
        Some(&sign),
    )
    .await;
    assert!(
        matches!(
            reply,
            HelloReply::Rejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ),
        "{reply:?}"
    );
}

#[tokio::test]
async fn remote_request_is_marked_remote_and_values_pass_through() {
    let mut s = setup().await;
    let (mut agent, _) = remote_agent(&mut s, "remote-agent").await;
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    let p = pending_of(&mut s.ap, request_id).await;
    assert!(p.caller.remote);
    assert_eq!(p.caller.host.as_deref(), Some("build-1"));
    let rc = p.caller.relay.as_ref().expect("reported relay details");
    assert_eq!(rc.relay_id, s.relay_id);
    assert_eq!(rc.relay_host, "build-1");
    assert_eq!(rc.relay_user, "ci");
    // The relay reported the chain of this (test) process.
    assert_eq!(rc.chain.first().map(|c| c.pid), Some(std::process::id()));
    assert_eq!(p.caller.pid, std::process::id());
    s.ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    let r = agent.call(Request::WaitDecision { request_id }).await;
    let v = values(&r);
    assert_eq!(v.len(), 2);
    assert!(v.iter().any(|(t, v)| t == "DB_PASS" && !v.is_empty()));
    // Audit and mirror text name the remote host.
    let tail = s.h.daemon.audit_tail(50);
    assert!(
        tail.iter().any(|e| e
            .caller
            .as_deref()
            .is_some_and(|c| c.contains("[remote: build-1]"))),
        "{tail:?}"
    );
}

#[tokio::test]
async fn grants_from_remote_requests_are_bound_to_the_relay_host() {
    let mut s = setup().await;
    let (mut agent, token) = remote_agent(&mut s, "remote-agent").await;
    // The agent itself is bound to the relay host.
    let Response::Agents { agents } = s.ap.call(Request::ListAgents).await else {
        panic!()
    };
    let a = agents
        .iter()
        .find(|a| a.display_name == "remote-agent")
        .unwrap();
    assert_eq!(a.bindings.host.as_deref(), Some("build-1"));
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!()
    };
    s.ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    agent.call(Request::WaitDecision { request_id }).await;
    let Response::AllGrants { grants } = s.ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    let g = grants.iter().find(|g| g.agent_id == a.id).unwrap().clone();
    assert_eq!(g.bindings.host.as_deref(), Some("build-1"));
    // Matching host: served without a new approval.
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessGranted { .. }
    ));
    // The same agent used locally (caller host = the laptop) does not match the binding.
    let (mut local, reply) = s.h.connect_agent(&token).await;
    assert!(matches!(reply, HelloReply::Accepted(_)));
    assert!(
        !matches!(
            local.access(LOGIN, MAP, false).await,
            Response::AccessGranted { .. }
        ),
        "host-bound grant must not match a local caller"
    );
    // Narrowed to local callers only: a remote request needs approval again.
    let r =
        s.ap.call(Request::UpdateGrant {
            grant_id: g.id,
            changes: GrantChanges {
                host: Some(None),
                ..Default::default()
            },
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    assert!(
        !matches!(
            agent.access(LOGIN, MAP, false).await,
            Response::AccessGranted { .. }
        ),
        "a local grant must not match a remote request"
    );
    // Widened to any host: matches again.
    let r =
        s.ap.call(Request::UpdateGrant {
            grant_id: g.id,
            changes: GrantChanges {
                host: Some(Some("*".into())),
                ..Default::default()
            },
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessGranted { .. }
    ));
    // Another relay host does not match.
    s.ap.call(Request::UpdateGrant {
        grant_id: g.id,
        changes: GrantChanges {
            host: Some(Some("other-host".into())),
            ..Default::default()
        },
    })
    .await;
    assert!(!matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessGranted { .. }
    ));
}

#[tokio::test]
async fn ed25519_agent_works_end_to_end_through_the_relay() {
    let mut s = setup().await;
    let key = SigningKey::from_bytes(&[3u8; 32]);
    let (mut p, _) = Client::connect(
        &s.remote.socket(),
        ClientAuth::Pairing {
            display_name: "key-agent".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "key-agent".into(),
            public_key: Some(B64.encode(key.verifying_key().to_bytes())),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!()
    };
    s.ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!()
    };
    // The agent signs over the inode of the socket it connected to (the relay's).
    let relay_inode =
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(s.remote.socket()).unwrap());
    let k = key.clone();
    let good = move |ch: &[u8]| B64.encode(k.sign(&auth_message(ch, relay_inode)).to_bytes());
    let (mut c, reply) = Client::connect_with(
        &s.remote.socket(),
        PROTOCOL_VERSION,
        ClientAuth::Ed25519 { agent_id },
        Some(&good),
    )
    .await;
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
    assert!(matches!(
        c.access(LOGIN, MAP, false).await,
        Response::AccessPending { .. }
    ));
    // A signature over another socket's inode is useless.
    let k = key.clone();
    let wrong = move |ch: &[u8]| B64.encode(k.sign(&auth_message(ch, relay_inode + 1)).to_bytes());
    let (_c, reply) = Client::connect_with(
        &s.remote.socket(),
        PROTOCOL_VERSION,
        ClientAuth::Ed25519 { agent_id },
        Some(&wrong),
    )
    .await;
    assert!(matches!(
        reply,
        HelloReply::Rejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
}

#[tokio::test]
async fn approver_role_is_refused_over_the_relay() {
    let s = setup().await;
    let (_c, reply) = Client::connect(
        &s.remote.socket(),
        ClientAuth::Approver {
            secret: SecretValue::new(s.h.secret()),
        },
    )
    .await;
    match reply {
        HelloReply::Rejected { code, message } => {
            assert_eq!(code, ErrorCode::Forbidden);
            assert!(message.contains("approver"), "{message}");
        }
        r => panic!("{r:?}"),
    }
}

#[tokio::test]
async fn missing_upstream_gives_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let remote = start_relay(&dir.path().join("no-such-upstream.sock")).await;
    remote.write_key(Some(AgentId::new()));
    let (_c, reply) = Client::connect(
        &remote.socket(),
        ClientAuth::AgentToken {
            token: SecretValue::new("sesa_x"),
        },
    )
    .await;
    match reply {
        HelloReply::Rejected { code, message } => {
            assert_eq!(code, ErrorCode::Unavailable);
            assert!(message.contains("no upstream"), "{message}");
            assert!(message.contains("RemoteForward"), "{message}");
        }
        r => panic!("{r:?}"),
    }
}

#[tokio::test]
async fn unpaired_and_revoked_relays_are_refused_with_a_hint() {
    let h = H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let remote = start_relay(h.daemon.socket_path()).await;
    let agent = ClientAuth::AgentToken {
        token: SecretValue::new("sesa_x"),
    };
    // No key file at all.
    let (_c, reply) = Client::connect(&remote.socket(), agent.clone()).await;
    let HelloReply::Rejected { code, message } = reply else {
        panic!()
    };
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(message.contains("sesa relay pair"), "{message}");
    // A key the daemon does not know.
    remote.write_key(Some(AgentId::new()));
    let (_c, reply) = Client::connect(&remote.socket(), agent.clone()).await;
    let HelloReply::Rejected { code, message } = reply else {
        panic!()
    };
    assert_eq!(code, ErrorCode::Unauthorized);
    assert!(message.contains("refused"), "{message}");
    // Paired, then revoked.
    let id = pair_relay(&h, &mut ap, &remote, Some(RelayTrust::Personal)).await;
    let (_c, reply) = Client::connect(&remote.socket(), agent.clone()).await;
    assert!(
        matches!(
            reply,
            HelloReply::Rejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ),
        "token is unknown, but the relay got through"
    );
    let r = ap.call(Request::RemoveAgent { agent_id: id }).await;
    assert_eq!(r, Response::Ok);
    let (_c, reply) = Client::connect(&remote.socket(), agent).await;
    let HelloReply::Rejected { message, .. } = reply else {
        panic!()
    };
    assert!(message.contains("refused"), "{message}");
}

/// Hand-made relay handshake against the laptop socket.
async fn raw_relay(
    sock: &Path,
    relay_id: AgentId,
    hello: &RelayHello,
    sign_with: &SigningKey,
    signed_hello: &RelayHello,
) -> (
    HelloReply,
    tokio::net::unix::OwnedReadHalf,
    tokio::net::unix::OwnedWriteHalf,
) {
    let s = UnixStream::connect(sock).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    write_frame(
        &mut wr,
        &ClientHello {
            features: Vec::new(),
            version: PROTOCOL_VERSION,
            client: ClientKind::Relay,
            auth: ClientAuth::Relay {
                relay_id,
                hello: hello.clone(),
            },
            hints: None,
        },
    )
    .await
    .unwrap();
    let reply: HelloReply = read_frame(&mut rd).await.unwrap();
    let HelloReply::Challenge { challenge, .. } = reply else {
        return (reply, rd, wr);
    };
    let ch = B64.decode(challenge).unwrap();
    let signature = B64.encode(sign_with.sign(&relay_message(&ch, signed_hello)).to_bytes());
    write_frame(&mut wr, &ClientProof { signature })
        .await
        .unwrap();
    (read_frame(&mut rd).await.unwrap(), rd, wr)
}

fn hello() -> RelayHello {
    RelayHello {
        relay_host: "build-1".into(),
        relay_user: "ci".into(),
        relay_machine_id: "machine-1".into(),
        relay_socket_inode: 1,
        peer: RelayPeer {
            pid: 4242,
            uid: 1000,
            exe: Some("/usr/bin/sesa".into()),
            cmdline: vec!["sesa".into(), "run".into()],
            cwd: Some("/srv/app".into()),
            chain: vec![RelayProc {
                pid: 4242,
                exe: Some("/usr/bin/sesa".into()),
                cmdline: vec!["sesa".into()],
            }],
            project: None,
        },
        route: None,
    }
}

#[tokio::test]
async fn forged_or_unsigned_relay_hello_is_rejected() {
    let s = setup().await;
    let sock = s.h.daemon.socket_path().to_owned();
    let h0 = hello();
    // Valid signature: accepted, and the next frame is the agent's hello.
    let (reply, ..) = raw_relay(&sock, s.relay_id, &h0, &s.remote.key, &h0).await;
    assert!(
        matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Relay { .. },
                ..
            })
        ),
        "{reply:?}"
    );
    let unauthorized = |r: &HelloReply| {
        matches!(
            r,
            HelloReply::Rejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        )
    };
    // Signed over a different hello (a forged peer or host) -> rejected.
    let mut forged = h0.clone();
    forged.relay_host = "trusted-host".into();
    let (reply, ..) = raw_relay(&sock, s.relay_id, &forged, &s.remote.key, &h0).await;
    assert!(unauthorized(&reply), "{reply:?}");
    let mut forged = h0.clone();
    forged.peer.cwd = Some("/elsewhere".into());
    let (reply, ..) = raw_relay(&sock, s.relay_id, &forged, &s.remote.key, &h0).await;
    assert!(unauthorized(&reply), "{reply:?}");
    // Signed by another key.
    let other = SigningKey::from_bytes(&[1u8; 32]);
    let (reply, ..) = raw_relay(&sock, s.relay_id, &h0, &other, &h0).await;
    assert!(unauthorized(&reply), "{reply:?}");
    // Unknown relay id.
    let (reply, ..) = raw_relay(&sock, AgentId::new(), &h0, &s.remote.key, &h0).await;
    assert!(unauthorized(&reply), "{reply:?}");
    // Garbage instead of a proof.
    let st = UnixStream::connect(&sock).await.unwrap();
    let (mut rd, mut wr) = st.into_split();
    write_frame(
        &mut wr,
        &ClientHello {
            features: Vec::new(),
            version: PROTOCOL_VERSION,
            client: ClientKind::Relay,
            auth: ClientAuth::Relay {
                relay_id: s.relay_id,
                hello: h0.clone(),
            },
            hints: None,
        },
    )
    .await
    .unwrap();
    let _: HelloReply = read_frame(&mut rd).await.unwrap();
    write_frame(
        &mut wr,
        &ClientProof {
            signature: "AAAA".into(),
        },
    )
    .await
    .unwrap();
    let reply: HelloReply = read_frame(&mut rd).await.unwrap();
    assert!(unauthorized(&reply), "{reply:?}");
    // An ordinary agent is no relay: its key cannot open a relay handshake.
    let agent_key = SigningKey::from_bytes(&[3u8; 32]);
    let (mut p, _) = Client::connect(
        &sock,
        ClientAuth::Pairing {
            display_name: "plain".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "plain".into(),
            public_key: Some(B64.encode(agent_key.verifying_key().to_bytes())),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!()
    };
    let mut ap = s.h.approver().await;
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!()
    };
    let (reply, ..) = raw_relay(&sock, agent_id, &h0, &agent_key, &h0).await;
    assert!(unauthorized(&reply), "{reply:?}");
    // The relay hello needs protocol v2 and client kind relay.
    let st = UnixStream::connect(&sock).await.unwrap();
    let (mut rd, mut wr) = st.into_split();
    write_frame(
        &mut wr,
        &ClientHello {
            features: Vec::new(),
            version: PROTOCOL_VERSION,
            client: ClientKind::Cli,
            auth: ClientAuth::Relay {
                relay_id: s.relay_id,
                hello: h0.clone(),
            },
            hints: None,
        },
    )
    .await
    .unwrap();
    let reply: HelloReply = read_frame(&mut rd).await.unwrap();
    assert!(matches!(reply, HelloReply::Rejected { .. }), "{reply:?}");
}

#[tokio::test]
async fn approver_hello_after_a_valid_relay_handshake_is_forbidden() {
    let s = setup().await;
    let sock = s.h.daemon.socket_path().to_owned();
    let h0 = hello();
    let (reply, mut rd, mut wr) = raw_relay(&sock, s.relay_id, &h0, &s.remote.key, &h0).await;
    assert!(matches!(reply, HelloReply::Accepted(_)));
    write_frame(
        &mut wr,
        &ClientHello {
            features: Vec::new(),
            version: PROTOCOL_VERSION,
            client: ClientKind::Cli,
            auth: ClientAuth::Approver {
                secret: SecretValue::new(s.h.secret()),
            },
            hints: None,
        },
    )
    .await
    .unwrap();
    let reply: HelloReply = read_frame(&mut rd).await.unwrap();
    assert!(
        matches!(
            reply,
            HelloReply::Rejected {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "{reply:?}"
    );
}

/// The test process stands in for the local `ssh` client: its own exe is listed as an ssh client.
fn ssh_peer_config() -> String {
    let exe = std::env::current_exe().unwrap();
    let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
    format!(
        "{}\n[ssh_forward]\nssh_clients = [\"ssh\", \"{name}\"]\n",
        common::BASE_CONFIG
    )
}

fn bypass_count(s: &Setup) -> usize {
    s.h.daemon
        .audit_tail(100)
        .iter()
        .filter(|e| e.kind == sesa_core::model::AuditKind::RelayBypassRejected)
        .count()
}

fn is_bypass_rejection(r: &HelloReply) -> bool {
    matches!(r, HelloReply::Rejected { code: ErrorCode::Forbidden, message }
        if message.contains("must come through a paired sesa relay"))
}

#[tokio::test]
async fn ssh_peer_without_relay_hello_is_rejected_and_audited() {
    // Pair the relay first (the approver connection is a plain local one), then enable the rule.
    let mut s = setup().await;
    std::fs::write(&s.h.config_path, ssh_peer_config()).unwrap();
    s.h.daemon.reload_config().await.unwrap();
    let sock = s.h.daemon.socket_path().to_owned();
    // Plain agent hello, approver hello and a bad pairing request from the ssh peer.
    let (_c, reply) = Client::connect(
        &sock,
        ClientAuth::AgentToken {
            token: SecretValue::new("not-a-token"),
        },
    )
    .await;
    assert!(is_bypass_rejection(&reply), "{reply:?}");
    let (_c, reply) = Client::connect(
        &sock,
        ClientAuth::Approver {
            secret: SecretValue::new(s.h.secret()),
        },
    )
    .await;
    assert!(is_bypass_rejection(&reply), "{reply:?}");
    let (mut p, reply) = Client::connect(
        &sock,
        ClientAuth::Pairing {
            display_name: "sneaky".into(),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    assert!(matches!(
        p.call(Request::PairStart {
            display_name: "sneaky".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await,
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    // Forged relay hello (signed with a foreign key) is rejected the same way.
    let h0 = hello();
    let (reply, ..) = raw_relay(
        &sock,
        s.relay_id,
        &h0,
        &SigningKey::from_bytes(&[1; 32]),
        &h0,
    )
    .await;
    assert!(is_bypass_rejection(&reply), "{reply:?}");
    assert_eq!(bypass_count(&s), 3);
    // A valid relay hello is accepted, and the agent behind it works as usual.
    let (reply, ..) = raw_relay(&sock, s.relay_id, &h0, &s.remote.key, &h0).await;
    assert!(
        matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Relay { .. },
                ..
            })
        ),
        "{reply:?}"
    );
    let (mut agent, token) = remote_agent(&mut s, "ssh-ok").await;
    assert!(!token.is_empty());
    let _ = agent.call(Request::ListGrants).await;
    assert_eq!(bypass_count(&s), 3);
}

#[tokio::test]
async fn non_ssh_peers_are_unaffected() {
    let s = setup().await;
    let (_c, reply) = Client::connect(
        s.h.daemon.socket_path(),
        ClientAuth::AgentToken {
            token: SecretValue::new("x"),
        },
    )
    .await;
    assert!(!is_bypass_rejection(&reply), "{reply:?}");
    assert_eq!(bypass_count(&s), 0);
}
