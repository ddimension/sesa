//! Windows: without a console on stdin the run is refused.
#![cfg(windows)]

use std::process::{Command, Stdio};

#[test]
fn not_a_tty_without_console_stdin() {
    let mut p = std::env::current_exe().unwrap();
    p.pop(); // deps
    p.pop();
    p.push(r"examples\pty_runner.exe");
    let o = Command::new(p)
        .args(["cmd", "/c", "exit 0"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("NotATty"));
}
