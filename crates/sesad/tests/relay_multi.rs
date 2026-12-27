//! Several desktops behind one relay account and relay trust levels (ADR 0018). The laptop
//! daemons run in this process with a mock backend; the relay is the one of the remote account;
//! a small proxy per forward stands in for `ssh -R`, and the session ancestry (`/proc`) is a
//! fake so that every test connection can claim to come from a chosen ssh session.
// Unix only: the relay side runs on Linux (ADR 0040 point 9).
#![cfg(unix)]

mod common;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{Client, H};
use ed25519_dalek::SigningKey;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AgentId, RequestId};
use sesa_core::model::{AuditKind, Bindings, RelayInfo, RelayTrust};
use sesa_ipc::forward::{self, ProcEnv, ProcNode};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::relay::{Relay, RelayOptions};
use tokio::net::{UnixListener, UnixStream};

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";
const HOST: &str = "build-1";

fn own_uid() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap())
}

/// Fake `/proc` and forward-socket credentials: this test process claims to descend from
/// `session` (an sshd session pid), or from no session at all.
struct Env {
    me: u32,
    session: Mutex<Option<u32>>,
    sshd: Mutex<Vec<u32>>,
    listeners: Mutex<HashMap<PathBuf, u32>>,
}

impl Env {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            me: std::process::id(),
            session: Mutex::new(None),
            sshd: Mutex::new(Vec::new()),
            listeners: Mutex::new(HashMap::new()),
        })
    }
    fn set_session(&self, s: Option<u32>) {
        *self.session.lock().unwrap() = s;
    }
}

impl ProcEnv for Env {
    fn node(&self, pid: u32) -> Option<ProcNode> {
        let uid = own_uid();
        if pid == self.me {
            let ppid = self.session.lock().unwrap().unwrap_or(1);
            Some(ProcNode {
                ppid,
                uid,
                title: "sesa run".into(),
            })
        } else if self.sshd.lock().unwrap().contains(&pid) {
            Some(ProcNode {
                ppid: 1,
                uid,
                title: format!("sshd-session: ci@pts/{pid}"),
            })
        } else if pid == 1 {
            Some(ProcNode {
                ppid: 0,
                uid: 0,
                title: "init".into(),
            })
        } else {
            None
        }
    }
    fn listener_pid(&self, path: &Path) -> Option<u32> {
        self.listeners.lock().unwrap().get(path).copied()
    }
}

/// The remote account: one relay, a forward directory, a config directory with the keys.
struct Account {
    _relay: Relay,
    dir: tempfile::TempDir,
    env: Arc<Env>,
    proxies: Vec<tokio::task::JoinHandle<()>>,
}

impl Account {
    fn socket(&self) -> PathBuf {
        self.dir.path().join("run/sesad.sock")
    }
    fn fwd_dir(&self) -> PathBuf {
        self.dir.path().join("fwd")
    }
    fn forward(&self, name: &str) -> PathBuf {
        self.fwd_dir().join(format!("upstream-{name}.sock"))
    }

    /// Like `ssh -R`: a socket in the forward directory that leads to the laptop daemon;
    /// `sshd_pid` is the (fake) ssh session that created it.
    fn add_forward(&mut self, name: &str, daemon_socket: &Path, sshd_pid: u32) -> PathBuf {
        let path = self.forward(name);
        let l = UnixListener::bind(&path).unwrap();
        let target = daemon_socket.to_owned();
        self.proxies.push(tokio::spawn(async move {
            loop {
                let Ok((mut a, _)) = l.accept().await else {
                    break;
                };
                let t = target.clone();
                tokio::spawn(async move {
                    if let Ok(mut b) = UnixStream::connect(t).await {
                        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                    }
                });
            }
        }));
        self.env.sshd.lock().unwrap().push(sshd_pid);
        self.env
            .listeners
            .lock()
            .unwrap()
            .insert(path.clone(), sshd_pid);
        path
    }
}

async fn start_account() -> Account {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::new();
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        dir.path().join("legacy-upstream.sock"),
        dir.path().to_owned(),
        HOST.into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    opts.env = env.clone();
    let relay = Relay::start(opts).await.unwrap();
    Account {
        _relay: relay,
        dir,
        env,
        proxies: Vec::new(),
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        for p in &self.proxies {
            p.abort();
        }
    }
}

async fn desktop_id(h: &H) -> String {
    let (mut c, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "probe".into(),
        },
    )
    .await;
    match c.call(Request::DesktopInfo).await {
        Response::Desktop { desktop_id, .. } => desktop_id,
        r => panic!("{r:?}"),
    }
}

fn decide_req(
    id: RequestId,
    duration: GrantDuration,
    bindings: Option<Bindings>,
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

/// Pairs the relay of `acct` with desktop `h` (direct, like the CLI through the forward) and
/// writes `relays/<desktop id>.key`. Returns the relay id.
async fn pair_desktop(
    cfg: &Path,
    h: &H,
    ap: &mut Client,
    seed: u8,
    trust: Option<RelayTrust>,
) -> (AgentId, String) {
    let id = desktop_id(h).await;
    let key = SigningKey::from_bytes(&[seed; 32]);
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
            public_key: Some(B64.encode(key.verifying_key().to_bytes())),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(RelayInfo {
                host: HOST.into(),
                user: "ci".into(),
                machine_id: "machine-1".into(),
                // A relay cannot choose its trust level: this claim must be ignored.
                trust: Some(RelayTrust::Personal),
            }),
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
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    forward::ensure_private_dir(&forward::relays_dir(cfg)).unwrap();
    let path = forward::relay_key_path(cfg, &id).unwrap();
    std::fs::write(
        &path,
        format!("{}\nagent_id: {agent_id}\n", B64.encode(key.to_bytes())),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (agent_id, id)
}

/// Pairs a bearer agent through `sock` (the relay) with desktop `ap`; returns the connected
/// agent and its id.
async fn pair_agent(sock: &Path, ap: &mut Client, name: &str) -> (Client, AgentId) {
    let (mut p, reply) = Client::connect(
        sock,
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
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { agent_id, token } = p.call(Request::PairWait { request_id }).await
    else {
        panic!("pair_wait")
    };
    let (c, reply) = Client::connect(
        sock,
        ClientAuth::AgentToken {
            token: SecretValue::new(token.unwrap().expose().to_owned()),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    (c, agent_id)
}

async fn pending_of(ap: &mut Client, id: RequestId) -> PendingApproval {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    requests.into_iter().find(|r| r.id == id).unwrap()
}

async fn pending_count(ap: &mut Client) -> usize {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    requests.len()
}

fn rejected_message(reply: &HelloReply) -> &str {
    match reply {
        HelloReply::Rejected { message, .. } => message,
        r => panic!("expected a rejection, got {r:?}"),
    }
}

async fn relays_of(ap: &mut Client) -> Vec<AgentInfo> {
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    agents.into_iter().filter(|a| a.relay.is_some()).collect()
}

fn error_message(r: &Response) -> String {
    match r {
        Response::Error { message, .. } => message.clone(),
        r => panic!("expected an error, got {r:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// two desktops, one account

#[tokio::test]
async fn two_desktops_each_request_reaches_its_own_desktop() {
    let (h1, h2) = (
        H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await,
        H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await,
    );
    let (mut ap1, mut ap2) = (h1.approver().await, h2.approver().await);
    let mut acct = start_account().await;
    acct.add_forward("aaa", h1.daemon.socket_path(), 200);
    acct.add_forward("bbb", h2.daemon.socket_path(), 300);
    let (_, d1) = pair_desktop(
        acct.dir.path(),
        &h1,
        &mut ap1,
        1,
        Some(RelayTrust::Personal),
    )
    .await;
    let (_, d2) = pair_desktop(
        acct.dir.path(),
        &h2,
        &mut ap2,
        2,
        Some(RelayTrust::Personal),
    )
    .await;
    assert_ne!(d1, d2, "every daemon has its own desktop id");
    // two keys, one per desktop
    assert_eq!(forward::list_relay_keys(acct.dir.path()).len(), 2);

    // Admin 1 works in session 200, admin 2 in session 300.
    acct.env.set_session(Some(200));
    let (mut a1, _) = pair_agent(&acct.socket(), &mut ap1, "agent-1").await;
    acct.env.set_session(Some(300));
    let (mut a2, _) = pair_agent(&acct.socket(), &mut ap2, "agent-2").await;

    acct.env.set_session(Some(200));
    let Response::AccessPending { request_id } = a1.access(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    let p = pending_of(&mut ap1, request_id).await;
    assert_eq!(pending_count(&mut ap2).await, 0, "desktop 2 sees nothing");
    let rc = p.caller.relay.as_ref().unwrap();
    let route = rc.route.as_ref().expect("reported route");
    assert_eq!(route.desktop_id.as_deref(), Some(d1.as_str()));
    assert_eq!(route.mapping.as_deref(), Some("session"));
    assert_eq!(route.sshd_pid, Some(200));
    assert_eq!(route.forward.as_deref(), acct.forward("aaa").to_str());
    ap1.decide(request_id, true, GrantDuration::Once, None)
        .await;
    let _ = a1.call(Request::WaitDecision { request_id }).await;

    acct.env.set_session(Some(300));
    let Response::AccessPending { request_id } = a2.access(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    let p = pending_of(&mut ap2, request_id).await;
    assert_eq!(pending_count(&mut ap1).await, 0, "desktop 1 sees nothing");
    let route = p.caller.relay.as_ref().unwrap().route.as_ref().unwrap();
    assert_eq!(route.desktop_id.as_deref(), Some(d2.as_str()));
    assert_eq!(route.sshd_pid, Some(300));
    // the reported session shows up in the audit text, labelled as relay data
    let s = p.caller.summary();
    assert!(
        s.contains("sshd_pid=300") && s.contains(&format!("desktop={d2}")),
        "{s}"
    );
}

#[tokio::test]
async fn no_session_and_two_forwards_is_refused_with_the_live_forwards_listed() {
    let (h1, h2) = (
        H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await,
        H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await,
    );
    let (mut ap1, mut ap2) = (h1.approver().await, h2.approver().await);
    let mut acct = start_account().await;
    acct.add_forward("aaa", h1.daemon.socket_path(), 200);
    acct.add_forward("bbb", h2.daemon.socket_path(), 300);
    pair_desktop(
        acct.dir.path(),
        &h1,
        &mut ap1,
        1,
        Some(RelayTrust::Personal),
    )
    .await;
    pair_desktop(
        acct.dir.path(),
        &h2,
        &mut ap2,
        2,
        Some(RelayTrust::Personal),
    )
    .await;
    // a process outside any ssh session (tmux that outlived it, cron, systemd)
    acct.env.set_session(None);
    let (_c, reply) = Client::connect(
        &acct.socket(),
        ClientAuth::Pairing {
            display_name: "cron".into(),
        },
    )
    .await;
    let m = rejected_message(&reply);
    assert!(
        m.contains("cannot tell which desktop this request belongs to"),
        "{m}"
    );
    assert!(
        m.contains("run inside the SSH session or set SESA_UPSTREAM=<path>"),
        "{m}"
    );
    assert!(
        m.contains("upstream-aaa.sock") && m.contains("upstream-bbb.sock"),
        "{m}"
    );
    assert_eq!(
        pending_count(&mut ap1).await + pending_count(&mut ap2).await,
        0
    );
    // a session without its own forward is no better
    acct.env.sshd.lock().unwrap().push(777);
    acct.env.set_session(Some(777));
    let (_c, reply) = Client::connect(
        &acct.socket(),
        ClientAuth::Pairing {
            display_name: "x".into(),
        },
    )
    .await;
    assert!(rejected_message(&reply).contains("cannot tell which desktop"));
}

#[tokio::test]
async fn no_session_with_one_personal_forward_works_but_a_shared_one_is_refused() {
    let h = H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let mut acct = start_account().await;
    acct.add_forward("aaa", h.daemon.socket_path(), 200);
    let (relay_id, _) =
        pair_desktop(acct.dir.path(), &h, &mut ap, 1, Some(RelayTrust::Personal)).await;
    acct.env.set_session(None);
    let (mut agent, _) = pair_agent(&acct.socket(), &mut ap, "cron-agent").await;
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    let p = pending_of(&mut ap, request_id).await;
    let route = p.caller.relay.as_ref().unwrap().route.as_ref().unwrap();
    assert_eq!(route.mapping.as_deref(), Some("single"));
    assert_eq!(route.sshd_pid, None);
    // switch the desktop to shared: now the same situation is refused
    assert_eq!(
        ap.call(Request::SetRelayTrust {
            agent_id: relay_id,
            trust: RelayTrust::Shared
        })
        .await,
        Response::Ok
    );
    let (_c, reply) = Client::connect(
        &acct.socket(),
        ClientAuth::Pairing {
            display_name: "cron2".into(),
        },
    )
    .await;
    let m = rejected_message(&reply);
    assert!(m.contains("cannot tell which desktop"), "{m}");
    assert!(m.contains("upstream-aaa.sock"), "{m}");
    // an agent inside the session of that forward still works
    acct.env.set_session(Some(200));
    let (_c, reply) = Client::connect(
        &acct.socket(),
        ClientAuth::Pairing {
            display_name: "in-session".into(),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
}

#[tokio::test]
async fn explicit_hint_selects_the_forward_but_only_inside_the_forward_directory() {
    let (h1, h2) = (
        H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await,
        H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await,
    );
    let (mut ap1, mut ap2) = (h1.approver().await, h2.approver().await);
    let mut acct = start_account().await;
    acct.add_forward("aaa", h1.daemon.socket_path(), 200);
    let fb = acct.add_forward("bbb", h2.daemon.socket_path(), 300);
    pair_desktop(
        acct.dir.path(),
        &h1,
        &mut ap1,
        1,
        Some(RelayTrust::Personal),
    )
    .await;
    let (_, d2) = pair_desktop(
        acct.dir.path(),
        &h2,
        &mut ap2,
        2,
        Some(RelayTrust::Personal),
    )
    .await;
    // the session maps to desktop 1, SESA_UPSTREAM names desktop 2: the hint wins
    acct.env.set_session(Some(200));
    let (mut p, reply) = Client::connect_hinted(
        &acct.socket(),
        ClientAuth::Pairing {
            display_name: "hinted".into(),
        },
        ClientHints {
            upstream: Some(fb.display().to_string()),
            ssh_connection: Some("203.0.113.7 50000 10.0.0.1 22".into()),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "hinted".into(),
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
    let pr = pending_of(&mut ap2, request_id).await;
    assert_eq!(pending_count(&mut ap1).await, 0);
    let route = pr.caller.relay.as_ref().unwrap().route.as_ref().unwrap();
    assert_eq!(route.desktop_id.as_deref(), Some(d2.as_str()));
    assert_eq!(route.mapping.as_deref(), Some("explicit"));
    // client address is reported (address only, no ports)
    assert_eq!(route.client_addr.as_deref(), Some("203.0.113.7"));
    // a path outside the forward directory is refused
    for bad in ["/etc/passwd", "/tmp/evil/upstream-x.sock"] {
        let (_c, reply) = Client::connect_hinted(
            &acct.socket(),
            ClientAuth::Pairing {
                display_name: "evil".into(),
            },
            ClientHints {
                upstream: Some(bad.into()),
                ssh_connection: None,
            },
        )
        .await;
        let m = rejected_message(&reply);
        assert!(
            m.contains("SESA_UPSTREAM must name a forward socket inside"),
            "{m}"
        );
    }
}

#[tokio::test]
async fn a_foreign_or_open_forward_directory_is_not_used() {
    let h = H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let mut acct = start_account().await;
    acct.add_forward("aaa", h.daemon.socket_path(), 200);
    pair_desktop(acct.dir.path(), &h, &mut ap, 1, Some(RelayTrust::Personal)).await;
    acct.env.set_session(Some(200));
    // group/other access to the directory: refused, with the reason
    std::fs::set_permissions(acct.fwd_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let (_c, reply) = Client::connect(
        &acct.socket(),
        ClientAuth::Pairing {
            display_name: "x".into(),
        },
    )
    .await;
    let m = rejected_message(&reply);
    assert!(m.contains("no upstream"), "{m}");
    assert!(m.contains("must not be accessible by group/others"), "{m}");
}

// ---------------------------------------------------------------------------------------------
// trust levels

/// One desktop, one forward, the caller inside the forward's session.
struct One {
    h: H,
    ap: Client,
    acct: Account,
    relay_id: AgentId,
}

async fn one(trust: Option<RelayTrust>, config: &str) -> One {
    let h = H::start(config, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let mut acct = start_account().await;
    acct.add_forward("aaa", h.daemon.socket_path(), 200);
    acct.env.set_session(Some(200));
    let (relay_id, _) = pair_desktop(acct.dir.path(), &h, &mut ap, 1, trust).await;
    One {
        h,
        ap,
        acct,
        relay_id,
    }
}

async fn request(o: &mut One, agent: &mut Client) -> RequestId {
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    let _ = &o.ap;
    request_id
}

#[tokio::test]
async fn pairing_defaults_to_shared_and_the_relay_cannot_choose() {
    // no choice: shared (the relay's own `trust: personal` claim in PairStart is ignored)
    let mut o = one(None, common::BASE_CONFIG).await;
    let relays = relays_of(&mut o.ap).await;
    assert_eq!(relays.len(), 1);
    assert_eq!(
        relays[0].relay.as_ref().unwrap().trust,
        Some(RelayTrust::Shared)
    );
    // the approver raises it to personal at pairing time
    let o2 = one(Some(RelayTrust::Personal), common::BASE_CONFIG).await;
    let mut ap2 = o2.ap;
    let r = relays_of(&mut ap2).await;
    assert_eq!(
        r[0].relay.as_ref().unwrap().trust,
        Some(RelayTrust::Personal)
    );
}

#[tokio::test]
async fn shared_relay_limits_durations_and_marks_the_request() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    let (mut agent, _) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    let id = request(&mut o, &mut agent).await;
    let p = pending_of(&mut o.ap, id).await;
    let rc = p.caller.relay.as_ref().unwrap();
    // the warning flag for the approval window and `sesa approve`
    assert!(rc.is_shared());
    assert_eq!(rc.shared_max_secs, Some(900));
    assert!(p.caller.summary().contains("relay_trust=shared"));
    // durable grants are refused with a clear message, nothing is decided
    for d in [
        GrantDuration::Unlimited,
        GrantDuration::For(3600),
        GrantDuration::For(901),
    ] {
        let r = o.ap.call(decide_req(id, d, None, None)).await;
        let m = error_message(&r);
        assert!(
            m.contains("is shared") && m.contains("once or up to 15m"),
            "{m}"
        );
    }
    // widening the host binding is refused too
    let r =
        o.ap.call(decide_req(
            id,
            GrantDuration::Once,
            Some(Bindings {
                host: Some("*".into()),
                ..Default::default()
            }),
            None,
        ))
        .await;
    assert!(error_message(&r).contains("bound to that host"));
    assert_eq!(pending_count(&mut o.ap).await, 1, "still open");
    // 15m is the largest allowed duration; the grant is bound to the relay host
    assert_eq!(
        o.ap.call(decide_req(id, GrantDuration::For(900), None, None))
            .await,
        Response::Ok
    );
    let Response::AccessGranted { .. } = agent.call(Request::WaitDecision { request_id: id }).await
    else {
        panic!()
    };
    let Response::Grants { grants } = agent.call(Request::ListGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    // audit events of the request carry the trust level, desktop and session (reported)
    let tail = o.h.daemon.audit_tail(50);
    assert!(
        tail.iter().any(|e| e
            .caller
            .as_deref()
            .is_some_and(|c| c.contains("relay_trust=shared")
                && c.contains("sshd_pid=200")
                && c.contains("desktop=desk-"))),
        "{tail:?}"
    );
    // `once` works as well
    let (mut a2, _) = pair_agent(&o.acct.socket(), &mut o.ap, "agent2").await;
    let id2 = request(&mut o, &mut a2).await;
    o.ap.decide(id2, true, GrantDuration::Once, None).await;
    assert!(matches!(
        a2.call(Request::WaitDecision { request_id: id2 }).await,
        Response::AccessGranted { .. }
    ));
}

#[tokio::test]
async fn shared_max_grant_is_configurable() {
    let cfg = format!(
        "{}\n[relay]\nshared_max_grant = \"5m\"\n",
        common::BASE_CONFIG
    );
    let mut o = one(Some(RelayTrust::Shared), &cfg).await;
    let (mut agent, _) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    let id = request(&mut o, &mut agent).await;
    let p = pending_of(&mut o.ap, id).await;
    assert_eq!(p.caller.relay.unwrap().shared_max_secs, Some(300));
    assert!(
        error_message(
            &o.ap
                .call(decide_req(id, GrantDuration::For(360), None, None))
                .await
        )
        .contains("once or up to 5m")
    );
    assert_eq!(
        o.ap.call(decide_req(id, GrantDuration::For(300), None, None))
            .await,
        Response::Ok
    );
}

#[tokio::test]
async fn shared_relay_ignores_broader_and_long_grants_and_refuses_creating_them() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    let (mut agent, agent_id) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    let add = |duration, host: Option<&str>| Request::CreateGrant {
        agent_id,
        item: LOGIN.into(),
        mapping: MAP.into(),
        reason: Some("test".into()),
        duration,
        output_mode: None,
        command_pattern: None,
        cwd_prefix: None,
        container: None,
        host: host.map(str::to_owned),
        note: None,
        confirm_each_use: false,
        claims: Vec::new(),
    };
    // `grants add --host <shared relay host>` follows the limit
    let m = error_message(&o.ap.call(add(GrantDuration::For(3600), Some(HOST))).await);
    assert!(m.contains("is shared"), "{m}");
    // the agent's own host binding is the relay host: the same without --host
    let m = error_message(&o.ap.call(add(GrantDuration::For(3600), None)).await);
    assert!(m.contains("is shared"), "{m}");
    // a broader grant (host `*`, 1 day) can be created (it is fine for local use) ...
    let Response::GrantCreated { grant: wide } =
        o.ap.call(add(GrantDuration::For(86_400), Some("*"))).await
    else {
        panic!("wide grant")
    };
    // ... but is not used through the shared relay: the request needs an approval
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessPending { .. }
    ));
    // a short grant bound to the relay host is used
    let Response::GrantCreated { grant: short } =
        o.ap.call(add(GrantDuration::For(600), Some(HOST))).await
    else {
        panic!("short grant")
    };
    let Response::AccessGranted { grant_id, .. } = agent.access(LOGIN, MAP, true).await else {
        panic!("short grant must cover the request")
    };
    assert_eq!(grant_id, short.id);
    assert_ne!(grant_id, wide.id);
    // editing the short grant beyond the limit is refused; shortening is fine
    let edit = |d| Request::UpdateGrant {
        grant_id: short.id,
        changes: GrantChanges {
            expires: Some(d),
            ..Default::default()
        },
    };
    assert!(error_message(&o.ap.call(edit(GrantDuration::For(7200))).await).contains("is shared"));
    assert!(matches!(
        o.ap.call(edit(GrantDuration::For(300))).await,
        Response::GrantUpdated { .. }
    ));
    // binding the wide grant to the shared host is refused while it is long
    let to_host = Request::UpdateGrant {
        grant_id: wide.id,
        changes: GrantChanges {
            host: Some(Some(HOST.into())),
            ..Default::default()
        },
    };
    assert!(error_message(&o.ap.call(to_host).await).contains("is shared"));
}

#[tokio::test]
async fn trust_can_be_changed_later_and_is_audited() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    let (mut agent, _) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    let id = request(&mut o, &mut agent).await;
    assert!(
        error_message(
            &o.ap
                .call(decide_req(id, GrantDuration::For(3600), None, None))
                .await
        )
        .contains("is shared")
    );
    // an unknown relay and a normal agent are refused
    assert!(matches!(
        o.ap.call(Request::SetRelayTrust {
            agent_id: AgentId::new(),
            trust: RelayTrust::Personal
        })
        .await,
        Response::Error { .. }
    ));
    assert_eq!(
        o.ap.call(Request::SetRelayTrust {
            agent_id: o.relay_id,
            trust: RelayTrust::Personal
        })
        .await,
        Response::Ok
    );
    // takes effect for the open connection and request: no reconnect needed
    assert_eq!(
        o.ap.call(decide_req(id, GrantDuration::For(3600), None, None))
            .await,
        Response::Ok
    );
    let tail = o.h.daemon.audit_tail(100);
    let ev = tail
        .iter()
        .find(|e| e.kind == AuditKind::RelayTrustChanged)
        .expect("audit event");
    let d = ev.detail.as_deref().unwrap();
    assert!(d.contains("shared -> personal") && d.contains(HOST), "{d}");
    // a personal relay's grants are not limited
    let Response::AccessGranted { .. } = agent.call(Request::WaitDecision { request_id: id }).await
    else {
        panic!()
    };
}

#[tokio::test]
async fn legacy_relay_without_trust_behaves_as_personal_and_is_shown_as_legacy() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    // Simulate a record written before trust levels existed.
    let db = o.h.dir.path().join("state/sesa.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE agents SET data = json_remove(data, '$.relay.trust')",
        [],
    )
    .unwrap();
    drop(conn);
    let relays = relays_of(&mut o.ap).await;
    assert_eq!(relays[0].relay.as_ref().unwrap().trust, None, "legacy");
    let (mut agent, _) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    let id = request(&mut o, &mut agent).await;
    let p = pending_of(&mut o.ap, id).await;
    let rc = p.caller.relay.as_ref().unwrap();
    assert!(!rc.is_shared());
    assert!(rc.detail().contains("personal(legacy)"), "{}", rc.detail());
    // durable grants work as before
    assert_eq!(
        o.ap.call(decide_req(id, GrantDuration::For(3600), None, None))
            .await,
        Response::Ok
    );
    // switching it to shared is an explicit choice
    assert_eq!(
        o.ap.call(Request::SetRelayTrust {
            agent_id: o.relay_id,
            trust: RelayTrust::Shared
        })
        .await,
        Response::Ok
    );
    let relays = relays_of(&mut o.ap).await;
    assert_eq!(
        relays[0].relay.as_ref().unwrap().trust,
        Some(RelayTrust::Shared)
    );
}

#[tokio::test]
async fn legacy_key_file_is_moved_to_its_desktop_on_first_use() {
    // Same layout as before ADR 0018: one upstream (the daemon socket here), one `relay.key`.
    let h = H::start(common::BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    let dir = tempfile::tempdir().unwrap();
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        h.daemon.socket_path().to_owned(),
        dir.path().to_owned(),
        HOST.into(),
        "ci".into(),
        "machine-1".into(),
    );
    opts.forward_dir = dir.path().join("fwd");
    let _relay = Relay::start(opts).await.unwrap();
    // pair (writes relays/<id>.key), then turn it into the legacy layout
    let (_, id) = pair_desktop(dir.path(), &h, &mut ap, 5, Some(RelayTrust::Personal)).await;
    let new = forward::relay_key_path(dir.path(), &id).unwrap();
    let legacy = forward::legacy_key_path(dir.path());
    std::fs::rename(&new, &legacy).unwrap();
    assert!(!new.exists());
    let (_c, _) = pair_agent(&dir.path().join("run/sesad.sock"), &mut ap, "agent").await;
    assert!(new.exists(), "moved to relays/<desktop id>.key");
    assert!(!legacy.exists());
}

// ---------------------------------------------------------------------------------------------
// per-agent trust override (ADR 0033)

fn with_remote_trust(mut r: Request, t: Option<RelayTrust>) -> Request {
    if let Request::Decide { remote_trust, .. } = &mut r {
        *remote_trust = t;
    }
    r
}

async fn agent_info(ap: &mut Client, id: AgentId) -> AgentInfo {
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!()
    };
    agents.into_iter().find(|a| a.id == id).unwrap()
}

#[tokio::test]
async fn agent_override_lifts_the_shared_limit_for_that_agent_only() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    let (mut a, a_id) = pair_agent(&o.acct.socket(), &mut o.ap, "single-user").await;
    let (mut b, b_id) = pair_agent(&o.acct.socket(), &mut o.ap, "other").await;
    let (mut c, c_id) = pair_agent(&o.acct.socket(), &mut o.ap, "chosen").await;
    let ida = request(&mut o, &mut a).await;
    let idb = request(&mut o, &mut b).await;
    let idc = request(&mut o, &mut c).await;
    // all are limited at first
    for id in [ida, idb, idc] {
        let r =
            o.ap.call(decide_req(id, GrantDuration::For(3600), None, None))
                .await;
        assert!(error_message(&r).contains("is shared"));
    }
    // the approver marks agent C as trusted with the decision: the 1h grant is allowed
    assert_eq!(
        o.ap.call(with_remote_trust(
            decide_req(idc, GrantDuration::For(3600), None, None),
            Some(RelayTrust::Personal)
        ))
        .await,
        Response::Ok
    );
    assert!(matches!(
        c.call(Request::WaitDecision { request_id: idc }).await,
        Response::AccessGranted { .. }
    ));
    assert_eq!(
        agent_info(&mut o.ap, c_id).await.remote_trust,
        Some(RelayTrust::Personal)
    );
    // agent A is marked afterwards (Agents page, `sesa agents set`): audited
    assert_eq!(
        o.ap.call(Request::SetRemoteTrust {
            agent_id: a_id,
            trust: Some(RelayTrust::Personal)
        })
        .await,
        Response::Ok
    );
    let tail = o.h.daemon.audit_tail(100);
    let ev = tail
        .iter()
        .find(|e| e.kind == AuditKind::AgentRemoteTrustChanged && e.agent_id == Some(a_id))
        .expect("audit event");
    assert!(
        ev.detail
            .as_deref()
            .unwrap()
            .contains("inherit -> personal")
    );
    // the open request of A is now shown as personal with the override flag; B stays shared
    let rc = pending_of(&mut o.ap, ida).await.caller.relay.unwrap();
    assert!(!rc.is_shared() && rc.trust_override && rc.shared_max_secs.is_none());
    let rb = pending_of(&mut o.ap, idb).await.caller.relay.unwrap();
    assert!(rb.is_shared() && !rb.trust_override);
    let r =
        o.ap.call(decide_req(idb, GrantDuration::For(3600), None, None))
            .await;
    assert!(error_message(&r).contains("is shared"));
    assert_eq!(
        o.ap.call(decide_req(ida, GrantDuration::For(3600), None, None))
            .await,
        Response::Ok
    );
    assert_eq!(agent_info(&mut o.ap, b_id).await.remote_trust, None);
    // grants bound to the relay host: allowed for A, refused for B
    let add = |agent_id| Request::CreateGrant {
        agent_id,
        item: LOGIN.into(),
        mapping: MAP.into(),
        reason: Some("test".into()),
        duration: GrantDuration::For(7200),
        output_mode: None,
        command_pattern: None,
        cwd_prefix: None,
        container: None,
        host: Some(HOST.into()),
        note: None,
        confirm_each_use: false,
        claims: Vec::new(),
    };
    assert!(matches!(
        o.ap.call(add(a_id)).await,
        Response::GrantCreated { .. }
    ));
    assert!(error_message(&o.ap.call(add(b_id)).await).contains("is shared"));
    // the long grants are usable through the shared relay for A (its trust is personal)
    assert!(matches!(
        a.access(LOGIN, MAP, true).await,
        Response::AccessGranted { .. }
    ));
    // inherit restores the relay's level: the limit applies again, the grants are ignored
    assert_eq!(
        o.ap.call(Request::SetRemoteTrust {
            agent_id: a_id,
            trust: None
        })
        .await,
        Response::Ok
    );
    assert_eq!(agent_info(&mut o.ap, a_id).await.remote_trust, None);
    assert!(error_message(&o.ap.call(add(a_id)).await).contains("is shared"));
    assert!(matches!(
        a.access(LOGIN, MAP, false).await,
        Response::AccessPending { .. }
    ));
    let tail = o.h.daemon.audit_tail(100);
    assert!(tail.iter().any(|e| {
        e.kind == AuditKind::AgentRemoteTrustChanged
            && e.detail
                .as_deref()
                .is_some_and(|d| d.contains("personal -> inherit"))
    }));
}

#[tokio::test]
async fn agent_override_can_lower_a_personal_relay_and_relays_are_refused() {
    let mut o = one(Some(RelayTrust::Personal), common::BASE_CONFIG).await;
    let (mut a, a_id) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    assert_eq!(
        o.ap.call(Request::SetRemoteTrust {
            agent_id: a_id,
            trust: Some(RelayTrust::Shared)
        })
        .await,
        Response::Ok
    );
    let id = request(&mut o, &mut a).await;
    let rc = pending_of(&mut o.ap, id).await.caller.relay.unwrap();
    assert!(rc.is_shared() && rc.trust_override);
    let r =
        o.ap.call(decide_req(id, GrantDuration::For(3600), None, None))
            .await;
    assert!(error_message(&r).contains("is shared"));
    // a relay record has its own level; unknown agents are refused
    assert!(matches!(
        o.ap.call(Request::SetRemoteTrust {
            agent_id: o.relay_id,
            trust: Some(RelayTrust::Personal)
        })
        .await,
        Response::Error { .. }
    ));
    assert!(matches!(
        o.ap.call(Request::SetRemoteTrust {
            agent_id: AgentId::new(),
            trust: None
        })
        .await,
        Response::Error { .. }
    ));
}

#[tokio::test]
async fn an_agent_cannot_set_its_own_remote_trust() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    let (mut a, a_id) = pair_agent(&o.acct.socket(), &mut o.ap, "agent").await;
    let r = a
        .call(Request::SetRemoteTrust {
            agent_id: a_id,
            trust: Some(RelayTrust::Personal),
        })
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    assert_eq!(agent_info(&mut o.ap, a_id).await.remote_trust, None);
    // a decision field sent by an agent connection is refused the same way
    let r = a
        .call(with_remote_trust(
            decide_req(RequestId::new(), GrantDuration::Once, None, None),
            Some(RelayTrust::Personal),
        ))
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test]
async fn pairing_through_a_relay_can_set_the_override() {
    let mut o = one(Some(RelayTrust::Shared), common::BASE_CONFIG).await;
    let (mut p, _) = Client::connect(
        &o.acct.socket(),
        ClientAuth::Pairing {
            display_name: "new".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "new".into(),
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
    assert_eq!(
        o.ap.call(with_remote_trust(
            decide_req(request_id, GrantDuration::Once, None, None),
            Some(RelayTrust::Personal)
        ))
        .await,
        Response::Ok
    );
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    assert_eq!(
        agent_info(&mut o.ap, agent_id).await.remote_trust,
        Some(RelayTrust::Personal)
    );
}
