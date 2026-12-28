//! Status report (`Request::StatusReport`): counters from the audit log, agents, relays,
//! accounts and endpoints. Mock backend, dummy data only.
// Some tests are Unix only (relay side, shell scripts, file modes).
#![cfg_attr(windows, allow(unused_imports, unused_variables, dead_code))]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{BASE_CONFIG, Client, H};
use ed25519_dalek::SigningKey;
use sesa_backend::mock::MockItem;
use sesa_backend::{NotificationsReason, NotificationsState, VaultBackend as _};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::model::{RelayInfo, RelayTrust};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
#[cfg(unix)]
use sesad::relay::{Relay, RelayOptions};

const ITEM: &str = "vw://home/alice/personal/status-demo";
const MAP: &str = "DB_PASS=password";

async fn harness() -> H {
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&AccountId::from("alice")).unwrap();
    b.add_item(MockItem::login("status-demo", "user", "dummy-status-pw"));
    h
}

async fn report(ap: &mut Client, window: Option<StatusWindow>) -> StatusReport {
    match ap.call(Request::StatusReport { window }).await {
        Response::StatusReport { report } => *report,
        other => panic!("expected status_report, got {other:?}"),
    }
}

/// Access with approval (first use) and decide.
async fn approved_access(agent: &mut Client, ap: &mut Client, approve: bool) -> Response {
    let r = agent.access(ITEM, MAP, false).await;
    let Response::AccessPending { request_id } = r else {
        return r;
    };
    ap.decide(request_id, approve, GrantDuration::For(3600), Some(3600))
        .await;
    agent.call(Request::WaitDecision { request_id }).await
}

#[tokio::test]
async fn report_has_daemon_accounts_endpoints() {
    let h = harness().await;
    let mut ap = h.approver().await;
    let r = report(&mut ap, None).await;
    assert!(!r.daemon.version.is_empty());
    assert_eq!(r.daemon.protocol_version, PROTOCOL_VERSION);
    assert_eq!(r.daemon.pid, std::process::id());
    // Windows reports the pipe name, which is what clients and `ssh` can open.
    #[cfg(unix)]
    assert!(r.daemon.socket.ends_with(".sock"));
    #[cfg(windows)]
    assert!(r.daemon.socket.starts_with(r"\\.\pipe\"));
    assert!(!r.daemon.desktop_id.is_empty());
    assert_eq!(r.accounts.len(), 1);
    let a = &r.accounts[0];
    assert_eq!(a.account.as_str(), "alice");
    assert_eq!(a.instance_url, "https://vault.home.example");
    assert_eq!(a.auth, "password");
    assert!(a.last_sync.is_some());
    assert_eq!(a.notifications, NotificationsState::Connected);
    assert_eq!(a.last_error, None);
    assert_eq!(r.counters.window, StatusWindow::Day);
    assert_eq!(r.counters.deliveries, DeliveryCounts::default());
    assert_eq!(r.endpoints.pending_approvals, 0);
    assert_eq!(r.endpoints.inbox, 0);
    assert!(!r.endpoints.ssh_agent.running);
    assert!(r.relays.is_empty() && r.agents.is_empty());
}

#[tokio::test]
async fn locked_account_has_no_sync_state() {
    let h = H::start(BASE_CONFIG, MockFactory::new()).await;
    let mut ap = h.approver().await;
    let r = report(&mut ap, None).await;
    assert_eq!(r.accounts[0].last_sync, None);
    assert_eq!(r.accounts[0].notifications, NotificationsState::Off);
}

#[tokio::test]
async fn counters_follow_accesses_and_denials() {
    let h = harness().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;

    // First use: approved. Second use is covered by the grant.
    let r = approved_access(&mut agent, &mut ap, true).await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");
    let r = agent.access(ITEM, MAP, false).await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");

    let s = report(&mut ap, Some(StatusWindow::Hour)).await;
    assert_eq!(s.counters.window, StatusWindow::Hour);
    assert_eq!(s.counters.deliveries.run, 2, "{s:?}");
    assert_eq!(s.counters.deliveries.access, 0);
    assert_eq!(s.counters.problems, ProblemCounts::default());
    // The agent is active: open connection and a recent delivery.
    assert_eq!(s.agents.len(), 1);
    assert_eq!(s.agents[0].name, "Claude");
    assert_eq!(s.agents[0].open_connections, 1);
    assert!(s.agents[0].last_access.is_some());
    assert!(s.agents[0].lease_active);
    assert_eq!(s.agents[0].active_grants, 1);

    // A request for an unknown item is denied (audited), a second agent's request is denied
    // by the approver.
    let (mut other, _) = h.pair(&mut ap, "Other").await;
    let r = approved_access(&mut other, &mut ap, false).await;
    assert!(!matches!(r, Response::AccessGranted { .. }), "{r:?}");
    let s = report(&mut ap, Some(StatusWindow::Week)).await;
    assert_eq!(s.counters.deliveries.run, 2);
    assert!(s.counters.problems.denied >= 1, "{:?}", s.counters.problems);

    // Dry runs do not count as deliveries.
    let _ = agent.access_dry(ITEM, MAP, false).await;
    let t = report(&mut ap, Some(StatusWindow::Week)).await;
    assert_eq!(t.counters.deliveries.run, 2);
}

#[tokio::test]
async fn agents_are_not_allowed_to_read_the_report() {
    let h = harness().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = agent.call(Request::StatusReport { window: None }).await;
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

#[tokio::test]
async fn counters_are_rebuilt_from_the_audit_file() {
    // After a restart the counters are rebuilt from audit.jsonl.
    let h = harness().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let r = approved_access(&mut agent, &mut ap, true).await;
    assert!(matches!(r, Response::AccessGranted { .. }), "{r:?}");
    let now = sesad::Clock::now(h.clock.as_ref());
    let stats = sesad::stats::Stats::load(&h.daemon.state_dir().join("audit.jsonl"), now);
    assert_eq!(stats.counters(StatusWindow::Week, now).deliveries.run, 1);
    assert!(stats.last_access(agent_id_of(&h)).is_some());
}

fn agent_id_of(h: &H) -> AgentId {
    h.daemon.store().agents().unwrap()[0].id
}

// ---- relays ----

#[cfg(unix)]
struct Remote {
    _relay: Relay,
    dir: tempfile::TempDir,
    key: SigningKey,
}

#[cfg(unix)]
impl Remote {
    fn socket(&self) -> PathBuf {
        self.dir.path().join("run/sesad.sock")
    }
    fn write_key(&self, id: AgentId) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.dir.path().join("relay.key");
        let s = format!("{}\nagent_id: {id}\n", B64.encode(self.key.to_bytes()));
        std::fs::write(&path, s).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[cfg(unix)]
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

#[cfg(unix)]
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
            public_key: Some(B64.encode(r.key.verifying_key().to_bytes())),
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
    let res = ap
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
            relay_trust: trust,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(res, Response::Ok);
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    r.write_key(agent_id);
    agent_id
}

#[cfg(unix)]
/// Pairs a bearer agent through the relay and returns its open connection.
async fn remote_agent(h: &H, ap: &mut Client, r: &Remote) -> Client {
    let (mut p, _) = Client::connect(
        &r.socket(),
        ClientAuth::Pairing {
            display_name: "remote-agent".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "remote-agent".into(),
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
    let _ = h;
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { token, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait")
    };
    let token = token.unwrap().expose().to_owned();
    let (c, reply) = Client::connect(
        &r.socket(),
        ClientAuth::AgentToken {
            token: SecretValue::new(token),
        },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    c
}

#[cfg(unix)]
#[tokio::test]
async fn relay_connections_are_counted() {
    let h = harness().await;
    let mut ap = h.approver().await;
    let remote = start_relay(h.daemon.socket_path()).await;
    let id = pair_relay(&h, &mut ap, &remote, Some(RelayTrust::Shared)).await;

    let s = report(&mut ap, None).await;
    assert_eq!(s.relays.len(), 1);
    let rel = &s.relays[0];
    assert_eq!(rel.id, id);
    assert_eq!((rel.host.as_str(), rel.user.as_str()), ("build-1", "ci"));
    assert_eq!(rel.trust, "shared");
    assert!(!rel.connected);
    assert_eq!(rel.open_connections, 0);
    // A relay record is not an agent.
    assert!(s.agents.iter().all(|a| a.name != "relay:build-1"));

    let conn = remote_agent(&h, &mut ap, &remote).await;
    let s = report(&mut ap, None).await;
    assert!(s.relays[0].connected, "{:?}", s.relays[0]);
    assert!(s.relays[0].open_connections >= 1);
    assert!(s.relays[0].last_seen.is_some());

    drop(conn);
    let mut open = 1;
    for _ in 0..50 {
        let s = report(&mut ap, None).await;
        open = s.relays[0].open_connections;
        if open == 0 {
            assert!(!s.relays[0].connected);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(open, 0, "connection count must drop after the close");
}

#[cfg(unix)]
#[tokio::test]
async fn legacy_trust_is_labelled() {
    let h = harness().await;
    let mut ap = h.approver().await;
    let remote = start_relay(h.daemon.socket_path()).await;
    // Pair, then remove the trust level from the record (paired before trust levels existed).
    let id = pair_relay(&h, &mut ap, &remote, Some(RelayTrust::Personal)).await;
    let mut rec = h.daemon.store().agent(id).unwrap().unwrap();
    rec.relay.as_mut().unwrap().trust = None;
    h.daemon.store().put_agent(&rec).unwrap();
    let s = report(&mut ap, None).await;
    assert_eq!(s.relays[0].trust, "legacy");
}

/// An expired session is not "locked": agents and `sesa status` must ask for a sign-in.
#[tokio::test]
async fn expired_session_asks_for_a_sign_in() {
    let h = harness().await;
    let alice = AccountId::from("alice");
    let b = h.factory.backend(&alice).unwrap();
    b.expire_session();
    b.lock().await.unwrap();
    let mut ap = h.approver().await;
    let r = ap
        .call(Request::PlacementOptions {
            account: Some(alice.clone()),
        })
        .await;
    let Response::Error { code, message } = r else {
        panic!("expected an error, got {r:?}");
    };
    assert_eq!(code, ErrorCode::Locked);
    assert!(
        message.contains(sesa_backend::SESSION_EXPIRED_MARK)
            && message.contains("sesa login alice"),
        "{message}"
    );
    let Response::Status { accounts } = ap.call(Request::Status).await else {
        panic!("status");
    };
    assert!(
        accounts
            .iter()
            .any(|a| a.account == alice && a.session_expired)
    );
    let report = report(&mut ap, None).await;
    assert!(
        report
            .accounts
            .iter()
            .any(|a| a.account == alice && a.session_expired)
    );
}

fn reconnected(r: Response) -> Vec<ReconnectOutcome> {
    match r {
        Response::Reconnected { accounts } => accounts.iter().map(|a| a.outcome).collect(),
        other => panic!("expected reconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn reconnect_retries_a_down_hub_and_reports_locked_accounts() {
    let h = harness().await;
    let b = h.factory.backend(&AccountId::from("alice")).unwrap();
    let mut ap = h.approver().await;
    let all = || Request::Reconnect { account: None };

    b.set_hub_down(true);
    let a = report(&mut ap, None).await.accounts.remove(0);
    assert_eq!(a.notifications, NotificationsState::Reconnecting);
    assert!(a.next_retry_at.is_some());
    assert_eq!(
        reconnected(ap.call(all()).await),
        [ReconnectOutcome::Reconnecting]
    );
    assert_eq!(
        reconnected(ap.call(all()).await),
        [ReconnectOutcome::Connected]
    );

    b.lock().await.unwrap();
    let one = Request::Reconnect {
        account: Some("alice".into()),
    };
    assert_eq!(reconnected(ap.call(one).await), [ReconnectOutcome::Locked]);
    let a = report(&mut ap, None).await.accounts.remove(0);
    assert_eq!(a.notifications_reason, Some(NotificationsReason::Locked));
    assert_eq!(a.next_retry_at, None);

    let unknown = Request::Reconnect {
        account: Some("nobody".into()),
    };
    assert!(matches!(ap.call(unknown).await, Response::Error { .. }));
}

#[test]
fn agents_cannot_reconnect() {
    assert!(Request::Reconnect { account: None }.is_approver_only());
}
