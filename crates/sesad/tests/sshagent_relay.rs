//! ssh-agent through the relay (ADR 0022): the relay serves an agent socket on the remote host
//! and forwards every client to the desktop daemon, which signs after the usual approval. The
//! desktop daemon (mock backend) and the relay run in this process; throwaway keys only.
// Unix only: the relay side runs on Linux (ADR 0040 point 9).
#![cfg(unix)]

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{BASE_CONFIG, Client, H};
use ed25519_dalek::{Signer, SigningKey};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId, RequestId};
use sesa_core::model::{AuditKind, Bindings, RelayInfo, RelayTrust};
use sesa_ipc::forward::{self, ProcEnv, ProcNode};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::relay::{Relay, RelayOptions};
use sesad::sshagent::wire::{self, put_string, put_u32};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};

const CFG: &str = "[ssh_agent]\nenabled = true\nexpose = \"list\"\nkeys = [\"deploy key\"]\n";
const CMDLINE: [&str; 4] = ["ssh", "-p", "2222", "root@target.example.invalid"];

struct TestKey {
    private: PrivateKey,
    text: String,
}

impl TestKey {
    fn new() -> Self {
        let private = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let text = private.to_openssh(LineEnding::LF).unwrap().to_string();
        Self { private, text }
    }
    fn blob(&self) -> Vec<u8> {
        self.private.public_key().to_bytes().unwrap()
    }
    fn fingerprint(&self) -> String {
        self.private.fingerprint(HashAlg::Sha256).to_string()
    }
    fn item(&self, name: &str) -> MockItem {
        MockItem::ssh_key(
            name,
            &self.text,
            &self.private.public_key().to_openssh().unwrap(),
        )
    }
}

/// An ssh-agent client over any stream.
struct Agent<S>(S);

impl<S: AsyncRead + AsyncWrite + Unpin> Agent<S> {
    async fn raw(&mut self, payload: &[u8]) -> Vec<u8> {
        wire::write_frame(&mut self.0, payload).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), wire::read_frame(&mut self.0))
            .await
            .expect("agent reply timeout")
            .unwrap()
            .expect("agent closed")
    }
    async fn list(&mut self) -> Option<Vec<Vec<u8>>> {
        let r = self.raw(&[wire::REQUEST_IDENTITIES]).await;
        if r[0] == wire::FAILURE {
            return None;
        }
        let mut rd = wire::Reader::new(&r);
        assert_eq!(rd.u8().unwrap(), wire::IDENTITIES_ANSWER);
        let n = rd.u32().unwrap();
        Some(
            (0..n)
                .map(|_| {
                    let b = rd.string().unwrap().to_vec();
                    let _ = rd.utf8().unwrap();
                    b
                })
                .collect(),
        )
    }
    async fn sign(&mut self, blob: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut p = vec![wire::SIGN_REQUEST];
        put_string(&mut p, blob);
        put_string(&mut p, data);
        put_u32(&mut p, 0);
        let r = self.raw(&p).await;
        (r[0] != wire::FAILURE).then_some(r)
    }
    async fn bind(&mut self, host: &TestKey, session_id: &[u8]) -> u8 {
        use ssh_encoding::Encode;
        let s: ssh_key::Signature = signature::Signer::try_sign(&host.private, session_id).unwrap();
        let mut sig = Vec::new();
        s.encode(&mut sig).unwrap();
        let mut p = vec![wire::EXTENSION];
        put_string(&mut p, wire::SESSION_BIND.as_bytes());
        put_string(&mut p, &host.blob());
        put_string(&mut p, session_id);
        put_string(&mut p, &sig);
        p.push(0);
        self.raw(&p).await[0]
    }
}

fn userauth_data(session_id: &[u8], user: &str) -> Vec<u8> {
    let mut d = Vec::new();
    put_string(&mut d, session_id);
    d.push(50);
    put_string(&mut d, user.as_bytes());
    put_string(&mut d, b"ssh-connection");
    put_string(&mut d, b"publickey");
    d.push(1);
    d
}

fn decide_req(
    id: RequestId,
    approve: bool,
    duration: GrantDuration,
    bindings: Option<Bindings>,
    relay_trust: Option<RelayTrust>,
) -> Request {
    Request::Decide {
        request_id: id,
        approve,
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

/// Fake `/proc` for the session mapping: nobody belongs to an ssh session.
struct Env {
    listeners: Mutex<HashMap<PathBuf, u32>>,
}

impl ProcEnv for Env {
    fn node(&self, pid: u32) -> Option<ProcNode> {
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        (pid == std::process::id()).then(|| ProcNode {
            ppid: 1,
            uid,
            title: "ssh".into(),
        })
    }
    fn listener_pid(&self, path: &Path) -> Option<u32> {
        self.listeners.lock().unwrap().get(path).copied()
    }
}

struct Setup {
    h: H,
    ap: Client,
    key: TestKey,
    dir: tempfile::TempDir,
    relay: Relay,
    relay_key: SigningKey,
    relay_id: AgentId,
}

impl Setup {
    fn agent_socket(&self) -> PathBuf {
        self.relay.ssh_socket_path().unwrap().to_owned()
    }
    async fn client(&self) -> Agent<UnixStream> {
        for _ in 0..50 {
            if let Ok(s) = UnixStream::connect(self.agent_socket()).await {
                return Agent(s);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("relay ssh-agent socket not reachable");
    }
    /// The relay's role against the daemon, played by the test with a chosen reported chain
    /// (what a real relay reports from `/proc`): an ssh-agent connection of the desktop.
    async fn fake_relay_conn(&self, cmdline: &[&str]) -> Agent<UnixStream> {
        let cl: Vec<String> = cmdline.iter().map(|s| (*s).to_owned()).collect();
        let hello = RelayHello {
            relay_host: "build-1".into(),
            relay_user: "ci".into(),
            relay_machine_id: "machine-1".into(),
            relay_socket_inode: 1,
            peer: RelayPeer {
                pid: 4242,
                uid: 1000,
                exe: Some("/usr/bin/ssh".into()),
                cmdline: cl.clone(),
                cwd: Some("/srv/app".into()),
                chain: vec![
                    RelayProc {
                        pid: 4242,
                        exe: Some("/usr/bin/ssh".into()),
                        cmdline: cl,
                    },
                    RelayProc {
                        pid: 4200,
                        exe: Some("/usr/bin/bash".into()),
                        cmdline: vec!["bash".into()],
                    },
                ],
                project: None,
            },
            route: None,
        };
        let mut s = UnixStream::connect(self.h.daemon.socket_path())
            .await
            .unwrap();
        write_frame(
            &mut s,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::Relay {
                    relay_id: self.relay_id,
                    hello: hello.clone(),
                },
                hints: None,
            },
        )
        .await
        .unwrap();
        let HelloReply::Challenge { challenge, .. } = read_frame(&mut s).await.unwrap() else {
            panic!("challenge")
        };
        let ch = B64.decode(challenge).unwrap();
        let signature = B64.encode(self.relay_key.sign(&relay_message(&ch, &hello)).to_bytes());
        write_frame(&mut s, &ClientProof { signature })
            .await
            .unwrap();
        assert!(matches!(
            read_frame::<_, HelloReply>(&mut s).await.unwrap(),
            HelloReply::Accepted(_)
        ));
        write_frame(
            &mut s,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::SshAgent,
                hints: None,
            },
        )
        .await
        .unwrap();
        let reply: HelloReply = read_frame(&mut s).await.unwrap();
        assert!(
            matches!(
                reply,
                HelloReply::Accepted(ServerHello {
                    role: Role::SshAgent,
                    ..
                })
            ),
            "{reply:?}"
        );
        Agent(s)
    }
}

async fn setup(config: &str, trust: RelayTrust) -> Setup {
    let h = H::start(config, MockFactory::new().unlocked()).await;
    let key = TestKey::new();
    h.factory
        .backend(&AccountId::new("alice"))
        .unwrap()
        .add_item(key.item("deploy key"));
    let mut ap = h.approver().await;
    let dir = tempfile::tempdir().unwrap();
    let relay_key = SigningKey::from_bytes(&[9u8; 32]);
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        h.daemon.socket_path().to_owned(),
        dir.path().to_owned(),
        "build-1".into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    opts.ssh_socket = Some(dir.path().join("run/ssh-agent.sock"));
    let relay = Relay::start(opts).await.unwrap();
    // pair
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
    assert_eq!(
        ap.call(decide_req(
            request_id,
            true,
            GrantDuration::Once,
            None,
            Some(trust)
        ))
        .await,
        Response::Ok
    );
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("relay.key");
        std::fs::write(
            &path,
            format!(
                "{}\nagent_id: {agent_id}\n",
                B64.encode(relay_key.to_bytes())
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    Setup {
        h,
        ap,
        key,
        dir,
        relay,
        relay_key,
        relay_id: agent_id,
    }
}

async fn next_pending(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::Access { .. })))
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

fn ssh_info(p: &PendingApproval) -> SshSignInfo {
    let PendingKind::Access { ssh, .. } = &p.kind else {
        panic!("not an access request");
    };
    *ssh.clone().expect("ssh info")
}

fn error_message(r: &Response) -> String {
    match r {
        Response::Error { message, .. } => message.clone(),
        r => panic!("expected an error, got {r:?}"),
    }
}

#[tokio::test]
async fn identities_and_signature_through_the_relay_with_approval() {
    let mut s = setup(&format!("{BASE_CONFIG}{CFG}"), RelayTrust::Personal).await;
    let mut c = s.client().await;
    // identities as the desktop exposes them
    assert_eq!(c.list().await.unwrap(), vec![s.key.blob()]);

    // approval: marked remote, the caller is the remote relay host (not "forwarded")
    let blob = s.key.blob();
    let data = b"data to sign".to_vec();
    let t = tokio::spawn(async move { c.sign(&blob, &data).await });
    let p = next_pending(&mut s.ap).await;
    let info = ssh_info(&p);
    assert_eq!(info.remote.as_deref(), Some("build-1"));
    assert_ne!(info.forwarded, Some(true));
    assert_eq!(info.fingerprint, s.key.fingerprint());
    assert!(p.caller.remote);
    assert_eq!(p.caller.host.as_deref(), Some("build-1"));
    // unattributed remote ssh clients get a pseudo agent bound to the relay host
    assert_eq!(p.agent_name, "ssh client@build-1");
    assert!(!info.process_chain.is_empty());
    assert_eq!(
        s.ap.call(decide_req(p.id, true, GrantDuration::Once, None, None))
            .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_some(), "signature delivered");

    // denied: FAILURE
    let mut c = s.client().await;
    let (blob, data) = (s.key.blob(), b"x".to_vec());
    let t = tokio::spawn(async move { c.sign(&blob, &data).await });
    let p = next_pending(&mut s.ap).await;
    assert_eq!(
        s.ap.call(decide_req(p.id, false, GrantDuration::Once, None, None))
            .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_none());

    // audit: remote host recorded
    let tail = s.h.daemon.audit_tail(50);
    let signed = tail
        .iter()
        .find(|e| {
            e.kind == AuditKind::SshSign
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("outcome=signed"))
        })
        .expect("signed audit event");
    assert!(
        signed.detail.as_deref().unwrap().contains("remote=build-1"),
        "{signed:?}"
    );
    assert!(signed.caller.as_deref().unwrap().contains("build-1"));
    drop(s.dir);
}

#[tokio::test]
async fn reported_host_name_and_host_bound_grant_cover_the_next_signature() {
    let mut s = setup(&format!("{BASE_CONFIG}{CFG}"), RelayTrust::Personal).await;
    let dest = TestKey::new();
    let sid = b"session-id-0123456789".to_vec();
    let mut c = s.fake_relay_conn(&CMDLINE).await;
    assert_eq!(c.bind(&dest, &sid).await, wire::SUCCESS);
    let (blob, data) = (s.key.blob(), userauth_data(&sid, "root"));
    let t = tokio::spawn(async move { c.sign(&blob, &data).await });
    let p = next_pending(&mut s.ap).await;
    let info = ssh_info(&p);
    // the destination key is verified; the NAME is only what the remote command line says
    assert_eq!(info.host_key.as_deref(), Some(dest.fingerprint().as_str()));
    assert_eq!(info.host.as_deref(), Some("target.example.invalid"));
    assert!(info.host_reported);
    assert_eq!(info.remote.as_deref(), Some("build-1"));
    assert_eq!(info.user.as_deref(), Some("root"));
    assert_eq!(info.process_chain.len(), 2);
    assert!(
        info.command
            .starts_with("ssh-sign target.example.invalid SHA256:")
    );
    // remembered for an hour, bound to the relay host (what the GUI proposes)
    let b = Bindings {
        host: Some("build-1".into()),
        ..Default::default()
    };
    assert_eq!(
        s.ap.call(decide_req(
            p.id,
            true,
            GrantDuration::For(3600),
            Some(b),
            None
        ))
        .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_some());

    // the next connection from the same host is covered by the grant: no approval
    let mut c2 = s.fake_relay_conn(&CMDLINE).await;
    assert_eq!(c2.bind(&dest, &sid).await, wire::SUCCESS);
    let (blob, data) = (s.key.blob(), userauth_data(&sid, "root"));
    let t = tokio::spawn(async move { c2.sign(&blob, &data).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    if !t.is_finished() {
        let Response::Pending { requests } = s.ap.call(Request::ListPending).await else {
            panic!()
        };
        let Response::AllGrants { grants, .. } = s.ap.call(Request::ListAllGrants).await else {
            panic!()
        };
        panic!("not covered: pending {requests:?}\n grants {grants:?}");
    }
    assert!(
        t.await.unwrap().is_some(),
        "grant covers the next signature"
    );
    // and the key is listed now (expose = list anyway), plus through the real relay path
    assert_eq!(s.client().await.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn shared_relay_only_gets_short_grants() {
    let mut s = setup(&format!("{BASE_CONFIG}{CFG}"), RelayTrust::Shared).await;
    let mut c = s.client().await;
    let (blob, data) = (s.key.blob(), b"d".to_vec());
    let t = tokio::spawn(async move { c.sign(&blob, &data).await });
    let p = next_pending(&mut s.ap).await;
    assert!(p.caller.relay.as_ref().unwrap().is_shared());
    let m = error_message(
        &s.ap
            .call(decide_req(p.id, true, GrantDuration::For(3600), None, None))
            .await,
    );
    assert!(m.contains("is shared"), "{m}");
    assert_eq!(
        s.ap.call(decide_req(p.id, true, GrantDuration::For(900), None, None))
            .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_some());
}

#[tokio::test]
async fn no_upstream_means_agent_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        dir.path().join("nothing.sock"),
        dir.path().to_owned(),
        "build-1".into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    opts.ssh_socket = Some(dir.path().join("run/ssh-agent.sock"));
    let relay = Relay::start(opts).await.unwrap();
    let mut c = Agent(
        UnixStream::connect(relay.ssh_socket_path().unwrap())
            .await
            .unwrap(),
    );
    // ssh treats FAILURE as "no keys" and tries its other methods
    assert!(c.list().await.is_none());
    assert!(c.sign(b"blob", b"data").await.is_none());
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(relay.ssh_socket_path().unwrap())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn disabled_agent_and_hello_without_relay_are_refused() {
    // ssh-agent not enabled on the desktop: the relay's agent connection is rejected, the
    // client sees FAILURE
    let s = setup(BASE_CONFIG, RelayTrust::Personal).await;
    let mut c = s.client().await;
    assert!(c.list().await.is_none());
    // a local client cannot use the relay-only hello
    let (_c, reply) = Client::connect(s.h.daemon.socket_path(), ClientAuth::SshAgent).await;
    assert!(matches!(
        reply,
        HelloReply::Rejected {
            code: ErrorCode::Forbidden | ErrorCode::Unauthorized,
            ..
        }
    ));
}

#[tokio::test]
async fn two_desktops_without_a_session_match_are_refused() {
    let h1 = H::start(
        &format!("{BASE_CONFIG}{CFG}"),
        MockFactory::new().unlocked(),
    )
    .await;
    let h2 = H::start(
        &format!("{BASE_CONFIG}{CFG}"),
        MockFactory::new().unlocked(),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let fwd = dir.path().join("fwd");
    forward::ensure_private_dir(&fwd).unwrap();
    let env = Arc::new(Env {
        listeners: Mutex::new(HashMap::new()),
    });
    let mut proxies = Vec::new();
    for (name, h) in [("aaa", &h1), ("bbb", &h2)] {
        let path = fwd.join(format!("upstream-{name}.sock"));
        let l = UnixListener::bind(&path).unwrap();
        let target = h.daemon.socket_path().to_owned();
        proxies.push(tokio::spawn(async move {
            while let Ok((mut a, _)) = l.accept().await {
                let t = target.clone();
                tokio::spawn(async move {
                    if let Ok(mut b) = UnixStream::connect(t).await {
                        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                    }
                });
            }
        }));
        env.listeners.lock().unwrap().insert(path, 200);
    }
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        dir.path().join("legacy.sock"),
        dir.path().to_owned(),
        "build-1".into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = fwd;
    opts.ssh_socket = Some(dir.path().join("run/ssh-agent.sock"));
    opts.env = env;
    let relay = Relay::start(opts).await.unwrap();
    let mut c = Agent(
        UnixStream::connect(relay.ssh_socket_path().unwrap())
            .await
            .unwrap(),
    );
    // cannot tell which desktop: no request reaches any of them
    assert!(c.list().await.is_none());
    assert!(c.sign(b"blob", b"data").await.is_none());
    for p in proxies {
        p.abort();
    }
}

#[tokio::test]
async fn reported_host_name_defaults_to_a_host_key_pattern() {
    let mut s = setup(&format!("{BASE_CONFIG}{CFG}"), RelayTrust::Personal).await;
    let (dest, other) = (TestKey::new(), TestKey::new());
    let sid = b"session-id-0123456789".to_vec();
    let mut c = s.fake_relay_conn(&CMDLINE).await;
    assert_eq!(c.bind(&dest, &sid).await, wire::SUCCESS);
    let (blob, data) = (s.key.blob(), userauth_data(&sid, "root"));
    let t = tokio::spawn(async move { c.sign(&blob, &data).await });
    let p = next_pending(&mut s.ap).await;
    assert!(ssh_info(&p).host_reported);
    // remembered without an explicit pattern: bound to the verified host key, not the name
    assert_eq!(
        s.ap.call(decide_req(p.id, true, GrantDuration::For(3600), None, None))
            .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_some());
    let Response::AllGrants { grants, .. } = s.ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(
        grants[0].command_pattern.as_deref(),
        Some(format!("ssh-sign * {}", dest.fingerprint()).as_str())
    );
    // the same host key under another reported name is covered ...
    let mut c2 = s.fake_relay_conn(&["ssh", "alias.example.invalid"]).await;
    assert_eq!(c2.bind(&dest, &sid).await, wire::SUCCESS);
    assert!(
        c2.sign(&s.key.blob(), &userauth_data(&sid, "root"))
            .await
            .is_some()
    );
    // ... another host key is not (it asks again)
    let mut c3 = s.fake_relay_conn(&CMDLINE).await;
    assert_eq!(c3.bind(&other, &sid).await, wire::SUCCESS);
    let (blob, data) = (s.key.blob(), userauth_data(&sid, "root"));
    let t = tokio::spawn(async move { c3.sign(&blob, &data).await });
    let p2 = next_pending(&mut s.ap).await;
    assert_eq!(
        s.ap.call(decide_req(p2.id, false, GrantDuration::Once, None, None))
            .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_none());
}
