//! The launchd agent that starts `sesad` at login on macOS: its names and the `launchctl` calls,
//! shared by the daemon (install and removal), `sesa hub setup` and `sesa doctor`. The names and
//! the parser are pure and compiled everywhere, so that every test run covers them.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// Label of the agent of the daemon (reverse DNS, like the GUI's `org.sesa.gui`).
pub const LABEL: &str = "org.sesa.sesad";

/// Label of the agent of a relay host (`sesad --relay`).
pub const RELAY_LABEL: &str = "org.sesa.sesad-relay";

/// Both agents; a host has one of them.
pub const LABELS: [&str; 2] = [LABEL, RELAY_LABEL];

/// `~/Library/LaunchAgents/org.sesa.sesad.plist` below `home`.
#[must_use]
pub fn plist_path(home: &Path) -> PathBuf {
    plist_path_for(home, LABEL)
}

/// `~/Library/LaunchAgents/<label>.plist` below `home`.
#[must_use]
pub fn plist_path_for(home: &Path, label: &str) -> PathBuf {
    home.join("Library/LaunchAgents").join(format!("{label}.plist"))
}

/// The launchd domain of the graphical session of user `uid`.
#[must_use]
pub fn domain(uid: u32) -> String {
    format!("gui/{uid}")
}

/// The launchd domain of user `uid` without a graphical session (an ssh login).
#[must_use]
pub fn user_domain(uid: u32) -> String {
    format!("user/{uid}")
}

/// The service target of the agent of user `uid` in the graphical session (`bootout`, `print`,
/// `kickstart`).
#[must_use]
pub fn service_target(uid: u32) -> String {
    format!("{}/{LABEL}", domain(uid))
}

/// Both service targets an agent `label` of user `uid` can be loaded under.
#[must_use]
pub fn service_targets(uid: u32, label: &str) -> [String; 2] {
    [domain(uid), user_domain(uid)].map(|d| format!("{d}/{label}"))
}

/// Whether a failed `bootout` only says that there is nothing (left) to unload: the job is not
/// loaded or still being torn down (`ESRCH` 3, `launchctl`'s 113 "could not find service").
#[must_use]
pub fn already_gone(code: Option<i32>, stderr: &str) -> bool {
    matches!(code, Some(3 | 113))
        || stderr.contains("No such process")
        || stderr.contains("Could not find service")
}

/// What `launchctl print` says about a loaded agent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AgentState {
    /// `state = running`.
    pub running: bool,
    /// Process id while it runs.
    pub pid: Option<u32>,
}

/// Parses the output of `launchctl print <service target>`: the first `state` and `pid` lines
/// are those of the service itself.
#[must_use]
pub fn parse_print(out: &str) -> AgentState {
    let first = |key: &str| {
        out.lines().filter_map(|l| l.trim().split_once(" = ")).find(|(k, _)| *k == key).map(|p| p.1)
    };
    AgentState {
        running: first("state") == Some("running"),
        pid: first("pid").and_then(|p| p.parse().ok()),
    }
}

/// Runs `/bin/launchctl` (never one found through `PATH`).
///
/// # Errors
/// If it cannot be started.
pub fn launchctl(args: &[&str]) -> io::Result<Output> {
    Command::new("/bin/launchctl").args(args).stdin(Stdio::null()).output()
}

/// Runs `launchctl` and turns a failing exit status into an error with its message.
///
/// # Errors
/// If it cannot be started or fails.
pub fn launchctl_ok(args: &[&str]) -> io::Result<()> {
    let out = launchctl(args)?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "launchctl {} failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

/// Unloads the service `target`; not loaded (any more) is success.
///
/// # Errors
/// If `launchctl` cannot be started or fails for another reason.
pub fn bootout(target: &str) -> io::Result<()> {
    let out = launchctl(&["bootout", target])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() || already_gone(out.status.code(), &stderr) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "launchctl bootout {target} failed ({}): {}",
        out.status,
        stderr.trim()
    )))
}

/// Loads the plist `path` of the agent `label` into `domain`, and retries for a few seconds:
/// `bootout` returns before the old job is gone.
///
/// # Errors
/// If `launchctl` refuses to enable or load the agent.
pub fn bootstrap(domain: &str, label: &str, path: &str) -> io::Result<()> {
    // a disabled agent cannot be bootstrapped
    launchctl_ok(&["enable", &format!("{domain}/{label}")])?;
    let mut result = Ok(());
    for _ in 0..20 {
        result = launchctl_ok(&["bootstrap", domain, path]);
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    result
}

/// An agent that launchd has loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// Service target (`gui/501/org.sesa.sesad`) for `kickstart` and `bootout`.
    pub target: String,
    /// What `launchctl print` says about it.
    pub state: AgentState,
}

/// The agent of the current user among `labels`, looked up in the graphical and in the user
/// domain; a running one wins. `None` if none is loaded (or there is no `launchctl`).
#[must_use]
pub fn loaded(labels: &[&str]) -> Option<Loaded> {
    let uid = crate::user::current_uid();
    let mut found = None;
    for label in labels {
        for domain in [domain(uid), user_domain(uid)] {
            let target = format!("{domain}/{label}");
            let Some(out) = launchctl(&["print", &target]).ok().filter(|o| o.status.success())
            else {
                continue;
            };
            let state = parse_print(&String::from_utf8_lossy(&out.stdout));
            if state.running {
                return Some(Loaded { target, state });
            }
            found.get_or_insert(Loaded { target, state });
        }
    }
    found
}

/// The state of the loaded agent (daemon or relay) of the current user.
#[must_use]
pub fn query() -> Option<AgentState> {
    loaded(&LABELS).map(|l| l.state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            plist_path(Path::new("/Users/anna")),
            Path::new("/Users/anna/Library/LaunchAgents/org.sesa.sesad.plist")
        );
        assert_eq!(domain(501), "gui/501");
        assert_eq!(service_target(501), "gui/501/org.sesa.sesad");
        assert_eq!(user_domain(501), "user/501");
        assert_eq!(
            plist_path_for(Path::new("/Users/anna"), RELAY_LABEL),
            Path::new("/Users/anna/Library/LaunchAgents/org.sesa.sesad-relay.plist")
        );
    }

    #[test]
    fn a_bootout_of_nothing_is_no_error() {
        assert!(already_gone(Some(3), "Boot-out failed: 3: No such process"));
        assert!(already_gone(Some(113), ""));
        assert!(already_gone(Some(1), "Could not find service in domain for port"));
        assert!(already_gone(None, "No such process"));
        assert!(!already_gone(Some(1), "Boot-out failed: 1: Operation not permitted"));
        assert!(!already_gone(Some(5), "Input/output error"));
        assert_eq!(
            service_targets(501, LABEL),
            ["gui/501/org.sesa.sesad".to_owned(), "user/501/org.sesa.sesad".to_owned()]
        );
    }

    #[test]
    fn print_output() {
        let out = "gui/501/org.sesa.sesad = {\n\tactive count = 1\n\tstate = running\n\tpid = 4711\n\tendpoint = {\n\t\tstate = waiting\n\t}\n}\n";
        assert_eq!(parse_print(out), AgentState { running: true, pid: Some(4711) });
        let stopped = "\tstate = not running\n\tlast exit code = 0\n";
        assert_eq!(parse_print(stopped), AgentState::default());
    }
}
