//! Hub mode (ADR 0027): a daemon with `[[hub.gateway]]` supervises one outbound ssh per gateway.
//! `ssh` is replaced by `tests/support/fake-ssh`, which records its arguments and plays the part
//! of `ssh -N -R <remote>:<hub socket>` (it listens on the remote path and copies connections to
//! the hub socket from its own process, like the real client).
// Unix only: the hub side runs on Linux (ADR 0040 point 9).
#![cfg(unix)]
// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{Client, H};
use ed25519_dalek::SigningKey;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AgentId;
use sesa_core::model::{AuditKind, RelayInfo, RelayTrust};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::hub::HubTunables;
use sesad::relay::{Relay, RelayOptions};

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";

/// Directory with the fake ssh, its control files and the "remote" forward directory.
struct Fake {
    dir: tempfile::TempDir,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/fake-ssh");
        let dst = dir.path().join("ssh");
        std::fs::copy(src, &dst).unwrap();
        std::fs::set_permissions(&dst, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        Self { dir }
    }
    fn program(&self) -> PathBuf {
        self.dir.path().join("ssh")
    }
    fn fwd(&self, gw: &str) -> PathBuf {
        self.dir.path().join(format!("gateway-{gw}/fwd"))
    }
    fn calls(&self) -> Vec<(u32, Vec<String>)> {
        std::fs::read_to_string(self.dir.path().join("calls.log"))
            .unwrap_or_default()
            .lines()
            // a line the fake is still writing is skipped (read again on the next poll)
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|v| {
                (
                    u32::try_from(v["pid"].as_u64().unwrap()).unwrap(),
                    v["args"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|a| a.as_str().unwrap().to_owned())
                        .collect(),
                )
            })
            .collect()
    }
    fn fail_with(&self, msg: Option<&str>) {
        let p = self.dir.path().join("fail");
        match msg {
            Some(m) => std::fs::write(p, m).unwrap(),
            None => {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

/// The base name of the python the fake ssh runs in (the daemon sees it as the ssh client).
fn python_name() -> String {
    let out = std::process::Command::new("python3")
        .args(["-c", "import os,sys;print(os.path.basename(os.path.realpath(sys.executable)))"])
        .output()
        .expect("python3 is needed for the hub tests");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn gateway_toml(fake: &Fake, name: &str, trust: &str) -> String {
    format!(
        "[[hub.gateway]]\nname = \"{name}\"\nssh = \"sesa@{name}.example.invalid\"\ntrust = \"{trust}\"\nforward_dir = \"{}\"\nssh_options = [\"Port=2222\"]\n",
        fake.fwd(name).display()
    )
}

fn config(fake: &Fake, gateways: &[(&str, &str)]) -> String {
    let mut c = format!(
        "{}\n[hub]\n[ssh_forward]\nssh_clients = [\"{}\"]\n",
        common::BASE_CONFIG,
        python_name()
    );
    for (n, t) in gateways {
        c.push_str(&gateway_toml(fake, n, t));
    }
    c
}

/// Time after which a running ssh counts as connected.
const UP_GRACE: Duration = Duration::from_millis(300);

async fn start_hub(fake: &Fake, gateways: &[(&str, &str)]) -> H {
    start_hub_with_grace(fake, gateways, UP_GRACE).await
}

async fn start_hub_with_grace(fake: &Fake, gateways: &[(&str, &str)], up_grace: Duration) -> H {
    let program = fake.program();
    H::start_opts(&config(fake, gateways), MockFactory::new().unlocked(), None, move |o| {
        o.hub_mode = true;
        o.hub = HubTunables {
            ssh_program: program.into(),
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_millis(400),
            up_grace,
            stable_after: Duration::from_secs(30),
            ..HubTunables::default()
        };
    })
    .await
}

async fn report(ap: &mut Client) -> StatusReport {
    let Response::StatusReport { report } = ap.call(Request::StatusReport { window: None }).await
    else {
        panic!("status_report")
    };
    *report
}

async fn gateway(ap: &mut Client, name: &str) -> Option<HubGatewayReport> {
    report(ap).await.hub.and_then(|h| h.gateways.into_iter().find(|g| g.name == name))
}

async fn wait_state(ap: &mut Client, name: &str, state: &str) -> HubGatewayReport {
    for _ in 0..200 {
        if let Some(g) = gateway(ap, name).await
            && g.state == state
        {
            return g;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("gateway {name} did not reach state {state}: {:?}", gateway(ap, name).await);
}

fn kinds(h: &H) -> Vec<AuditKind> {
    h.daemon.audit_tail(500).iter().map(|e| e.kind).collect()
}

/// Running and not a zombie (macOS has no `/proc`: ask `ps`).
#[cfg(target_os = "macos")]
fn alive(pid: u32) -> bool {
    std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .is_ok_and(|o| o.status.success() && !o.stdout.starts_with(b"Z"))
}

#[cfg(not(target_os = "macos"))]
fn alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
        && !std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.contains(") Z"))
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not reached in time");
}

#[tokio::test]
async fn tunnel_starts_with_strict_arguments_and_reports_up() {
    let fake = Fake::new();
    let h = start_hub(&fake, &[("gw1", "shared")]).await;
    let mut ap = h.approver().await;
    let g = wait_state(&mut ap, "gw1", "up").await;
    assert_eq!(g.ssh, "sesa@gw1.example.invalid");
    assert_eq!(g.trust, "shared");
    assert!(g.last_connect.is_some() && !g.paired && g.failures == 0);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    let a = &calls[0].1;
    for want in [
        "-N",
        "-T",
        "ExitOnForwardFailure=yes",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        "StreamLocalBindUnlink=yes",
        "StrictHostKeyChecking=yes",
        "ControlMaster=no",
        "BatchMode=yes",
        "Port=2222",
    ] {
        assert!(a.iter().any(|x| x == want), "missing {want} in {a:?}");
    }
    let r = a.iter().position(|x| x == "-R").unwrap();
    assert_eq!(
        a[r + 1],
        format!(
            "{}/upstream-%C.sock:{}",
            fake.fwd("gw1").display(),
            h.daemon.socket_path().display()
        )
    );
    assert_eq!(a[r + 2], "--");
    assert_eq!(a[r + 3], "sesa@gw1.example.invalid");
    let hub_dir = h.daemon.state_dir().join("hub");
    let known = a.iter().find(|x| x.starts_with("UserKnownHostsFile=")).unwrap();
    assert!(known.ends_with("hub/known_hosts"), "{known}");
    assert!(
        std::fs::read_to_string(hub_dir.join("ssh_config"))
            .unwrap()
            .contains("StrictHostKeyChecking yes")
    );
    assert!(kinds(&h).contains(&AuditKind::HubTunnelUp));
    // A normal daemon has no hub section.
    let plain = H::unlocked().await;
    let mut pap = plain.approver().await;
    assert!(report(&mut pap).await.hub.is_none());
}

#[tokio::test]
async fn failing_tunnel_backs_off_and_recovers() {
    let fake = Fake::new();
    fake.fail_with(Some("sesa@gw1: Permission denied (publickey)."));
    // The failing fake has to exit within the grace time, or the attempt counts as connected:
    // starting its interpreter can take more than 300 ms on a loaded CI runner.
    let h = start_hub_with_grace(&fake, &[("gw1", "shared")], Duration::from_secs(5)).await;
    let mut ap = h.approver().await;
    // Several failed attempts with a growing back-off, the reason is visible.
    wait_for(|| fake.calls().len() >= 3).await;
    let g = gateway(&mut ap, "gw1").await.unwrap();
    assert!(g.state == "backoff" || g.state == "connecting", "{g:?}");
    assert!(g.failures >= 2, "{g:?}");
    assert_eq!(g.last_error.as_deref(), Some("sesa@gw1: Permission denied (publickey)."));
    assert!(g.last_connect.is_none());
    assert!(kinds(&h).contains(&AuditKind::HubTunnelFailed));
    let detail = h
        .daemon
        .audit_tail(100)
        .into_iter()
        .find(|e| e.kind == AuditKind::HubTunnelFailed)
        .and_then(|e| e.detail)
        .unwrap();
    assert!(detail.contains("gateway=gw1") && detail.contains("Permission denied"));
    // The attempts are spaced by the back-off (at least 100 ms, 200 ms, ...), not a busy loop.
    assert!(fake.calls().len() < 30);
    fake.fail_with(None);
    let g = wait_state(&mut ap, "gw1", "up").await;
    assert!(g.last_error.is_none() && g.last_connect.is_some());
    assert!(kinds(&h).contains(&AuditKind::HubTunnelUp));
}

#[tokio::test]
async fn killed_ssh_and_restart_request_reconnect() {
    let fake = Fake::new();
    let h = start_hub(&fake, &[("gw1", "shared")]).await;
    let mut ap = h.approver().await;
    wait_state(&mut ap, "gw1", "up").await;
    // the fake records its call itself: the tunnel can report `up` before the record is written
    wait_for(|| !fake.calls().is_empty()).await;
    let (pid, _) = fake.calls()[0].clone();
    // The ssh process dies: the tunnel goes down, is audited and comes back.
    std::process::Command::new("kill").arg(pid.to_string()).status().unwrap();
    wait_for(|| fake.calls().len() >= 2).await;
    wait_state(&mut ap, "gw1", "up").await;
    assert!(kinds(&h).contains(&AuditKind::HubTunnelDown));
    // `sesa hub tunnel restart`
    let (pid2, _) = fake.calls()[1].clone();
    assert!(alive(pid2));
    assert_eq!(ap.call(Request::HubTunnelRestart { name: "gw1".into() }).await, Response::Ok);
    wait_for(|| fake.calls().len() >= 3).await;
    wait_for(|| !alive(pid2)).await;
    let g = wait_state(&mut ap, "gw1", "up").await;
    assert_eq!(g.failures, 0, "a requested restart is not a failure");
    assert!(matches!(
        ap.call(Request::HubTunnelRestart { name: "nope".into() }).await,
        Response::Error { code: ErrorCode::NotFound, .. }
    ));
}

#[tokio::test]
async fn reload_adds_changes_and_removes_tunnels() {
    let fake = Fake::new();
    let h = start_hub(&fake, &[("gw1", "shared")]).await;
    let mut ap = h.approver().await;
    wait_state(&mut ap, "gw1", "up").await;
    let (pid1, _) = fake.calls()[0].clone();

    // A new gateway is a guarded (weakening) change: held until an approver confirms it.
    std::fs::write(&h.config_path, config(&fake, &[("gw1", "shared"), ("gw2", "shared")])).unwrap();
    h.daemon.reload_config().await.unwrap();
    let pending = h.daemon.config_pending().expect("the new gateway is held");
    assert!(pending.weakenings.iter().any(|w| w.key == "hub.gateway"));
    assert!(gateway(&mut ap, "gw2").await.is_none(), "not applied yet");
    h.daemon.config_decide(&pending.hash, true).await.unwrap();
    wait_state(&mut ap, "gw2", "up").await;
    assert!(alive(pid1), "the unchanged tunnel keeps running");

    // Removing a gateway applies at once and stops its ssh process.
    std::fs::write(&h.config_path, config(&fake, &[("gw2", "shared")])).unwrap();
    h.daemon.reload_config().await.unwrap();
    assert!(h.daemon.config_pending().is_none());
    wait_for(|| !alive(pid1)).await;
    assert!(gateway(&mut ap, "gw1").await.is_none());
    assert!(kinds(&h).contains(&AuditKind::HubTunnelDown));
    let gw2_pid = fake.calls().last().unwrap().0;
    assert!(alive(gw2_pid));

    // Removing the section stops everything.
    std::fs::write(&h.config_path, config(&fake, &[])).unwrap();
    h.daemon.reload_config().await.unwrap();
    wait_for(|| !alive(gw2_pid)).await;
    assert_eq!(
        report(&mut ap).await.hub.unwrap().gateways,
        [] as [sesa_ipc::proto::HubGatewayReport; 0]
    );
}

#[tokio::test]
async fn changed_destination_is_held_and_trust_change_too() {
    let fake = Fake::new();
    let h = start_hub(&fake, &[("gw1", "personal")]).await;
    let mut ap = h.approver().await;
    wait_state(&mut ap, "gw1", "up").await;
    for text in [
        config(&fake, &[("gw1", "shared")]),
        config(&fake, &[("gw1", "personal")])
            .replace("gw1.example.invalid", "evil.example.invalid"),
    ] {
        std::fs::write(&h.config_path, text).unwrap();
        h.daemon.reload_config().await.unwrap();
        let p = h.daemon.config_pending().expect("held");
        assert_eq!(p.weakenings.len(), 1);
        assert_eq!(p.weakenings[0].key, "hub.gateway");
        // the tunnel keeps the accepted values
        assert_eq!(gateway(&mut ap, "gw1").await.unwrap().ssh, "sesa@gw1.example.invalid");
        h.daemon.config_decide(&p.hash, false).await.unwrap();
    }
}

// ---- pairing and serving through the tunnel ----

struct Remote {
    _relay: Relay,
    dir: tempfile::TempDir,
    key: SigningKey,
}

impl Remote {
    fn socket(&self) -> PathBuf {
        self.dir.path().join("run/sesad.sock")
    }
    fn public_key(&self) -> String {
        B64.encode(self.key.verifying_key().to_bytes())
    }
    fn write_key(&self, id: AgentId) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.dir.path().join("relay.key");
        std::fs::write(&p, format!("{}\nagent_id: {id}\n", B64.encode(self.key.to_bytes())))
            .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

async fn start_relay(forward_dir: &Path) -> Remote {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = RelayOptions::new(
        dir.path().join("run/sesad.sock"),
        dir.path().join("no-legacy-upstream.sock"),
        dir.path().to_owned(),
        "gateway-1".into(),
        "ci".into(),
        "machine-gw1".into(),
    );
    opts.forward_dir = forward_dir.to_owned();
    Remote {
        _relay: Relay::start(opts).await.unwrap(),
        dir,
        key: SigningKey::from_bytes(&[7u8; 32]),
    }
}

/// The relay pairs through the forward (what `sesa relay pair` does on the gateway); the approval
/// is on the hub.
async fn pair_relay(ap: &mut Client, forward: &Path, remote: &Remote) -> AgentId {
    let (mut p, _) =
        Client::connect(forward, ClientAuth::Pairing { display_name: "relay:gateway-1".into() })
            .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "relay:gateway-1".into(),
            public_key: Some(remote.public_key()),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: Some(RelayInfo {
                host: "gateway-1".into(),
                user: "ci".into(),
                machine_id: "machine-gw1".into(),
                trust: None,
            }),
        })
        .await
    else {
        panic!("pair_start")
    };
    ap.decide(request_id, true, GrantDuration::Once, None).await;
    let Response::Paired { agent_id, token } = p.call(Request::PairWait { request_id }).await
    else {
        panic!("pair_wait")
    };
    assert!(token.is_none());
    remote.write_key(agent_id);
    agent_id
}

#[tokio::test]
async fn relay_pairs_through_the_tunnel_and_the_hub_serves_its_requests() {
    let fake = Fake::new();
    // The gateway's tunnel is configured `personal`: that is the default of a pairing through it
    // (without the mapping the default would be `shared`).
    let h = start_hub(&fake, &[("gw1", "personal")]).await;
    let mut ap = h.approver().await;
    wait_state(&mut ap, "gw1", "up").await;
    let fwd = fake.fwd("gw1");
    let forward = fwd.join("upstream-fake.sock");
    wait_for(|| forward.exists()).await;
    let remote = start_relay(&fwd).await;

    let agent_id = pair_relay(&mut ap, &forward, &remote).await;
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else { panic!() };
    let rec = agents.iter().find(|a| a.id == agent_id).unwrap();
    assert_eq!(rec.relay.as_ref().unwrap().trust, Some(RelayTrust::Personal));
    let paired_audit = h
        .daemon
        .audit_tail(100)
        .into_iter()
        .find(|e| e.kind == AuditKind::AgentPaired)
        .and_then(|e| e.detail)
        .unwrap();
    assert!(paired_audit.contains("hub_gateway=gw1"), "{paired_audit}");
    // The status report ties the relay to the gateway.
    let g = gateway(&mut ap, "gw1").await.unwrap();
    assert!(g.paired);
    assert_eq!(g.relay_host.as_deref(), Some("gateway-1"));
    assert_eq!(g.relay_trust.as_deref(), Some("personal"));
    assert!(
        std::fs::read_to_string(h.daemon.state_dir().join("hub/gateways.json"))
            .unwrap()
            .contains(&agent_id.to_string())
    );

    // An agent on the gateway pairs and reads through the relay: served by the hub.
    let (mut a, reply) = Client::connect(
        &remote.socket(),
        ClientAuth::Pairing { display_name: "runner-job".into() },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    let Response::PairPending { request_id, .. } = a
        .call(Request::PairStart {
            display_name: "runner-job".into(),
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
    ap.decide(request_id, true, GrantDuration::Once, Some(3600)).await;
    let Response::Paired { token, .. } = a.call(Request::PairWait { request_id }).await else {
        panic!()
    };
    let (mut agent, reply) = Client::connect(
        &remote.socket(),
        ClientAuth::AgentToken { token: SecretValue::new(token.unwrap().expose().to_owned()) },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("expected pending")
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else { panic!() };
    let pr = requests.iter().find(|r| r.id == request_id).unwrap();
    assert!(pr.caller.remote);
    assert_eq!(pr.caller.host.as_deref(), Some("gateway-1"));
    ap.decide(request_id, true, GrantDuration::For(60), Some(3600)).await;
    let Response::AccessGranted { values, .. } =
        agent.call(Request::WaitDecision { request_id }).await
    else {
        panic!("expected values")
    };
    assert_eq!(values.len(), 2);
    // Still one tunnel, no restarts on the way.
    assert_eq!(fake.calls().len(), 1);
}

/// An agent on a gateway is not under any desktop's ssh session: with the default `shared` trust
/// of the tunnel the relay still uses the hub forward (the only hub forward), ADR 0027.
#[tokio::test]
async fn shared_gateway_serves_agents_outside_any_desktop_session() {
    let fake = Fake::new();
    let h = start_hub(&fake, &[("gw1", "shared")]).await;
    let mut ap = h.approver().await;
    wait_state(&mut ap, "gw1", "up").await;
    let fwd = fake.fwd("gw1");
    let forward = fwd.join("upstream-fake.sock");
    wait_for(|| forward.exists()).await;
    let remote = start_relay(&fwd).await;
    pair_relay(&mut ap, &forward, &remote).await;

    let (mut a, reply) = Client::connect(
        &remote.socket(),
        ClientAuth::Pairing { display_name: "runner-job".into() },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
    let Response::PairPending { request_id, .. } = a
        .call(Request::PairStart {
            display_name: "runner-job".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!("the relay must reach the hub")
    };
    let Response::Pending { requests } = ap.call(Request::ListPending).await else { panic!() };
    let pr = requests.iter().find(|r| r.id == request_id).unwrap();
    assert!(pr.caller.remote);
    assert_eq!(pr.caller.host.as_deref(), Some("gateway-1"));
}
