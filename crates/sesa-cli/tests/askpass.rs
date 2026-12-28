//! `sesa` started as `sesa-askpass` is the `SSH_ASKPASS` helper of the password logins of
//! `ssh_exec` (ADR 0038, X3): it asks the one-shot socket, prints the answer once and reports
//! a refusal on stderr with exit code 1. Dummy values only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: runs a real sesad over Unix sockets (with shell scripts, signals or a pty).
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;

fn helper_link(dir: &std::path::Path) -> std::path::PathBuf {
    let link = dir.join("sesa-askpass");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_sesa"), &link).unwrap();
    link
}

fn serve_once(l: UnixListener, answer: &'static [u8]) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut prompt = Vec::new();
        c.read_to_end(&mut prompt).unwrap();
        c.write_all(answer).unwrap();
        prompt
    })
}

#[test]
fn the_helper_prints_the_password_the_daemon_answers() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("a.sock");
    let srv = serve_once(UnixListener::bind(&sock).unwrap(), b"OK\ndummy-askpass-pw");
    let out = Command::new(helper_link(dir.path()))
        .arg("root@web1's password: ")
        .env("SESA_ASKPASS_SOCKET", &sock)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "dummy-askpass-pw\n");
    assert_eq!(out.stderr, [] as [u8; 0]);
    // the prompt reached the daemon as typed by ssh
    assert_eq!(srv.join().unwrap(), b"root@web1's password: ");
}

#[test]
fn a_refusal_goes_to_stderr_with_exit_code_1_and_nothing_to_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("a.sock");
    let srv = serve_once(
        UnixListener::bind(&sock).unwrap(),
        b"ERR\nsesa refuses: the command is not approved",
    );
    let out = Command::new(helper_link(dir.path()))
        .arg("Password: ")
        .env("SESA_ASKPASS_SOCKET", &sock)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("not approved"));
    srv.join().unwrap();
}

#[test]
fn without_a_socket_the_helper_fails_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(helper_link(dir.path()))
        .arg("Password: ")
        .env_remove("SESA_ASKPASS_SOCKET")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("SESA_ASKPASS_SOCKET"));
}
