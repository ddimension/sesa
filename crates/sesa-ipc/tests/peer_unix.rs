//! Peer identification against real sockets.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unsafe_code,
    reason = "test code: a panic is the failure report"
)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use sesa_ipc::peer::{PeerCred, ProcessInfo, process_chain, verify_same_process};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

#[test]
fn self_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    let l = UnixListener::bind(&path).unwrap();
    let _c = std::os::unix::net::UnixStream::connect(&path).unwrap();
    let (s, _) = l.accept().unwrap();
    let cred = PeerCred::from_socket(&s).unwrap();
    assert_eq!(cred.pid, std::process::id());
    assert_eq!(cred.uid, unsafe { libc::getuid() });
    assert_eq!(cred.gid, unsafe { libc::getgid() });
    let chain = process_chain(cred.pid);
    assert_ne!(chain, [] as [sesa_ipc::peer::ProcessInfo; 0]);
    assert_eq!(chain[0].pid, std::process::id());
    assert!(chain.len() <= 32);
    assert!(verify_same_process(&chain[0]));
    assert!(cred.verify(&chain[0]));
    let mut bad = chain[0].clone();
    bad.start_time_ticks += 1;
    assert!(!verify_same_process(&bad));
}

#[test]
fn child_connection() {
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("python3 missing, test skipped");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.sock");
    let l = UnixListener::bind(&path).unwrap();
    let mut child = Command::new("python3")
        .arg("-c")
        .arg("import socket,sys,time\ns=socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[1])\ntime.sleep(1)")
        .arg(&path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let (s, _) = l.accept().unwrap();
    let cred = PeerCred::from_socket(&s).unwrap();
    assert_ne!(cred.pid, std::process::id());
    assert_eq!(cred.pid, child.id());
    let info = ProcessInfo::read(cred.pid).unwrap();
    assert_eq!(info.ppid, std::process::id());
    assert!(cred.verify(&info));
    let chain = process_chain(cred.pid);
    assert!(chain.iter().any(|p| p.pid == std::process::id()));
    child.kill().unwrap();
    child.wait().unwrap();
    #[cfg(target_os = "linux")]
    assert!(!cred.is_alive() || cred.pidfd.is_none());
    #[cfg(target_os = "macos")]
    assert!(!cred.is_alive());
}
