//! `ReloadConfig` and `Shutdown` over IPC (ADR 0040): what signals do on Unix.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

mod common;

use std::time::Duration;

use common::{BASE_CONFIG, Client, H};
use sesa_ipc::proto::*;
#[cfg(target_os = "linux")]
use sesad::accounts::MockFactory;

/// macOS knows the processes beside the daemon by the session; the session of `launchd` (a test
/// runner started by it without a session of its own) does not count.
#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "std has no getsid")]
fn beside_the_daemon() -> bool {
    // SAFETY: getsid takes no pointers.
    let (own, launchd) = unsafe { (libc::getsid(0), libc::getsid(1)) };
    own > 1 && own != launchd
}

/// Elsewhere the test process is beside the in-process daemon.
#[cfg(not(target_os = "macos"))]
const fn beside_the_daemon() -> bool {
    true
}

#[tokio::test]
async fn reload_and_shutdown_work_without_the_approver_secret() {
    let h = H::unlocked().await;
    let (mut c, reply) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing { display_name: "sesa".into() },
    )
    .await;
    assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");

    assert_eq!(c.call(Request::ReloadConfig).await, Response::Ok);
    // an invalid file is reported, the daemon keeps its configuration
    std::fs::write(&h.config_path, "not toml [").unwrap();
    let r = c.call(Request::ReloadConfig).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    std::fs::write(&h.config_path, BASE_CONFIG).unwrap();

    let stop = h.daemon.shutdown_requested();
    if beside_the_daemon() {
        assert_eq!(c.call(Request::Shutdown).await, Response::Ok);
    } else {
        let r = c.call(Request::Shutdown).await;
        assert!(matches!(r, Response::Error { .. }), "{r:?}");
        let mut approver = h.approver().await;
        assert_eq!(approver.call(Request::Shutdown).await, Response::Ok);
    }
    tokio::time::timeout(Duration::from_secs(5), stop).await.expect("the daemon is asked to stop");
}

#[tokio::test]
async fn an_agent_connection_cannot_control_the_daemon() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    for req in [Request::ReloadConfig, Request::Shutdown] {
        let r = agent.call(req).await;
        assert!(matches!(r, Response::Error { .. }), "{r:?}");
    }
}

/// A pairing client outside the daemon's cgroup (a forwarding ssh of another session) may not
/// stop it; the approver still may.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_pairing_client_of_another_scope_cannot_stop_the_daemon() {
    let proc = tempfile::tempdir().unwrap();
    let own = proc.path().join(std::process::id().to_string());
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("cgroup"), "0::/user.slice/session-9.scope\n").unwrap();
    let root = proc.path().to_owned();
    let h = H::start_opts(BASE_CONFIG, MockFactory::new().unlocked(), None, move |o| {
        o.container_proc_root = root;
    })
    .await;
    let (mut c, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing { display_name: "sesa".into() },
    )
    .await;
    let r = c.call(Request::Shutdown).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    let mut approver = h.approver().await;
    assert_eq!(approver.call(Request::Shutdown).await, Response::Ok);
}
