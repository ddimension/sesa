//! Windows: without a console on stdin the run is refused.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
#![cfg(windows)]

use std::process::{Command, Stdio};

#[test]
fn not_a_tty_without_console_stdin() {
    // Searched upwards: the depth of the test binary depends on the Cargo version.
    let exe = std::env::current_exe().unwrap();
    let runner = exe
        .ancestors()
        .map(|d| d.join(r"examples\pty_runner.exe"))
        .find(|p| p.exists())
        .expect("build the example first");
    let o =
        Command::new(runner).args(["cmd", "/c", "exit 0"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("NotATty"));
}
