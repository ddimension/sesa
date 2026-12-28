//! Terminal polkit agent for presence checks and quick unlock with polkit (ADR 0023).
//!
//! The daemon asks polkit about the requesting CLI process. If no desktop agent serves its
//! session (ssh, linger / service setups), nobody can ask for the password: this module starts
//! `pkttyagent` for the CLI process so that the prompt appears on the terminal. `--fallback`
//! keeps an existing desktop agent in charge.

use std::io::IsTerminal;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

/// How long to wait until the agent reports that it is registered.
const READY_TIMEOUT: Duration = Duration::from_secs(5);

/// A running `pkttyagent` (stopped by [`TtyAgent::stop`] or when dropped).
pub struct TtyAgent {
    /// The running agent, killed on drop.
    child: Option<Child>,
}

/// Whether `prog` is an existing path or found on `PATH`.
fn in_path(prog: &str) -> bool {
    if prog.contains('/') {
        return Path::new(prog).is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file()))
}

impl TtyAgent {
    /// Starts the agent if stdin is a terminal and `pkttyagent` (override: `SESA_PKTTYAGENT`)
    /// is installed; otherwise nothing is started (a desktop agent may still answer).
    pub async fn start() -> Self {
        let prog = std::env::var("SESA_PKTTYAGENT").unwrap_or_else(|_| "pkttyagent".into());
        Self::start_with(&prog, std::io::stdin().is_terminal(), READY_TIMEOUT).await
    }

    /// Starts `prog` if on a terminal and waits up to `timeout` until it is registered.
    pub(crate) async fn start_with(prog: &str, is_tty: bool, timeout: Duration) -> Self {
        if !is_tty || !in_path(prog) {
            return Self { child: None };
        }
        // `--notify-fd 1`: the agent writes a byte to its stdout (a pipe) once it is registered.
        // It prompts on the controlling terminal, not on stdout.
        #[expect(
            clippy::manual_let_else,
            reason = "the error arm keeps its comment as a `match` arm"
        )]
        let mut child = match Command::new(prog)
            .arg("--process")
            .arg(std::process::id().to_string())
            .arg("--fallback")
            .arg("--notify-fd")
            .arg("1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return Self { child: None },
        };
        if let Some(mut out) = child.stdout.take() {
            let mut b = [0u8; 1];
            let _ = tokio::time::timeout(timeout, out.read(&mut b)).await;
        }
        Self { child: Some(child) }
    }

    /// Whether an agent was started.
    #[cfg(all(test, unix))]
    pub const fn is_running(&self) -> bool {
        self.child.is_some()
    }

    /// Stops the agent.
    pub async fn stop(mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill().await;
        }
    }
}

// Unix only: polkit agent stand-ins are shell scripts.
#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, body: &str) -> String {
        let p = dir.join("pkttyagent");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.display().to_string()
    }

    #[tokio::test]
    async fn skipped_without_terminal() {
        let d = tempfile::tempdir().unwrap();
        let p = script(d.path(), "printf x; sleep 30");
        let a = TtyAgent::start_with(&p, false, Duration::from_secs(1)).await;
        assert!(!a.is_running());
    }

    #[tokio::test]
    async fn skipped_when_not_installed() {
        let a = TtyAgent::start_with("/nonexistent/pkttyagent", true, Duration::from_secs(1)).await;
        assert!(!a.is_running());
    }

    #[tokio::test]
    async fn started_waits_for_ready_and_stops() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("args");
        let p = script(d.path(), &format!("echo \"$@\" > {}; printf x; sleep 30", out.display()));
        let a = TtyAgent::start_with(&p, true, Duration::from_secs(5)).await;
        assert!(a.is_running());
        let args = std::fs::read_to_string(&out).unwrap();
        assert!(args.contains(&format!("--process {}", std::process::id())), "{args}");
        assert!(args.contains("--fallback") && args.contains("--notify-fd 1"));
        a.stop().await;
    }
}
