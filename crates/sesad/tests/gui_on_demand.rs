//! GUI on demand wired into the daemon, with a fake launcher (no GUI is ever started).

// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{BASE_CONFIG, Client, eventually};
use sesa_core::config::Config;
use sesa_ipc::proto::{ClientAuth, Request, Response, SecretValue};
use sesad::accounts::MockFactory;
use sesad::gui_launch::GuiLauncher;
use sesad::{Daemon, DaemonOptions};

#[derive(Default)]
struct Fake(AtomicUsize);

impl GuiLauncher for Fake {
    fn launch(&self) -> std::io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn is_running(&self) -> bool {
        false
    }
}

async fn start(config: &str, fake: &Arc<Fake>) -> (Daemon, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut o = DaemonOptions::new(
        Config::from_toml_str(config).unwrap(),
        dir.path().join("state"),
        dir.path().join("run/sesad.sock"),
        Arc::new(MockFactory::new().unlocked()),
    );
    o.pairing_min_interval = Duration::ZERO;
    o.session_source = None;
    o.gui_launcher = Some(fake.clone());
    o.gui_graphical = Arc::new(|| true);
    (Daemon::start(o).await.unwrap(), dir)
}

async fn pair_request(d: &Daemon) {
    let (mut p, _) =
        Client::connect(d.socket_path(), ClientAuth::Pairing { display_name: "agent".into() })
            .await;
    let r = p
        .call(Request::PairStart {
            display_name: "agent".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await;
    assert!(matches!(r, Response::PairPending { .. }), "{r:?}");
}

#[tokio::test]
async fn pending_approval_without_approver_starts_the_gui_once() {
    let fake = Arc::new(Fake::default());
    let (d, _dir) = start(BASE_CONFIG, &fake).await;
    pair_request(&d).await;
    eventually(|| fake.0.load(Ordering::SeqCst) == 1).await;
    pair_request(&d).await; // within the backoff
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn connected_approver_prevents_the_launch() {
    let fake = Arc::new(Fake::default());
    let (d, _dir) = start(BASE_CONFIG, &fake).await;
    let (mut ap, _) = Client::connect(
        d.socket_path(),
        ClientAuth::Approver {
            secret: SecretValue::new(sesad::approver::read(d.state_dir()).unwrap()),
        },
    )
    .await;
    ap.call(Request::Subscribe).await;
    pair_request(&d).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn config_switch_disables_the_launch() {
    let fake = Arc::new(Fake::default());
    let cfg = format!("{BASE_CONFIG}\n[gui]\nautostart_on_approval = false\n");
    let (d, _dir) = start(&cfg, &fake).await;
    pair_request(&d).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.0.load(Ordering::SeqCst), 0);
}
