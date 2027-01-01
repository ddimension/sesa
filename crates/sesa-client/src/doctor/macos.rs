//! macOS checks: the launchd agent (the counterpart of the systemd user unit) and the
//! directory of the daemon socket. The decisions are pure and tested on every Unix.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use sesa_platform::dirs::{SUN_PATH_LEN, socket_path_error};
use sesa_platform::launchd::{self, Loaded};

use super::{Check, UnitSnapshot};

/// The plist of the agent `label` of the current user, if it is installed.
fn plist(label: &str) -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(|h| launchd::plist_path_for(Path::new(&h), label))
        .filter(|p| p.is_file())
}

/// The daemon's agent as `sesa hub setup` sees it (never the relay's); `None` if it is not
/// installed.
pub fn snapshot() -> Option<UnitSnapshot> {
    let file = plist(launchd::LABEL)?;
    let agent = launchd::loaded(&[launchd::LABEL]).map(|l| l.state);
    Some(UnitSnapshot {
        enabled: agent.is_some(),
        active: agent.is_some_and(|a| a.running),
        fragment: Some(file),
    })
}

/// Runs the checks.
pub fn checks(socket: &Path, daemon_running: bool, daemon_pid: Option<u32>) -> Vec<Check> {
    let installed = launchd::LABELS.iter().any(|l| plist(l).is_some());
    let dir = socket.parent().and_then(|d| {
        std::fs::metadata(d).ok().map(|m| (d.to_path_buf(), m.mode() & 0o777, m.uid()))
    });
    vec![
        agent_check(
            installed,
            launchd::loaded(&launchd::LABELS).as_ref(),
            daemon_running,
            daemon_pid,
            socket,
        ),
        socket_check(socket, dir, sesa_platform::user::current_uid()),
    ]
}

/// The launchd agent against the running daemon. `daemon_pid` is `None` for a daemon that does
/// not report it: the pids are then not compared.
fn agent_check(
    installed: bool,
    agent: Option<&Loaded>,
    daemon_running: bool,
    daemon_pid: Option<u32>,
    socket: &Path,
) -> Check {
    let id = "launchd.agent";
    if !installed {
        return Check::info(id, "no launchd agent of sesad installed")
            .detail(if daemon_running {
                "the daemon was started by hand or by autostart: it does not come back after a reboot"
            } else {
                ""
            })
            .fix("`sesa daemon install`");
    }
    let Some(Loaded { target, state: a }) = agent else {
        return Check::warn(id, "the launchd agent is installed but not loaded")
            .fix("`sesa daemon install` (loads it again)");
    };
    // A relay passes the hello on: reachability and pid are those of the upstream daemon, not
    // of the agent.
    if target.ends_with(launchd::RELAY_LABEL) {
        return if a.running {
            Check::ok(id, "the launchd agent of the relay is loaded and running")
        } else {
            Check::warn(id, "the launchd agent of the relay is loaded but not running")
                .fix(format!("`launchctl kickstart {target}`; see <state dir>/sesad.log"))
        };
    }
    if a.running && !daemon_running {
        return Check::warn(
            id,
            format!(
                "the launchd agent runs but the daemon is not reachable on {}",
                socket.display()
            ),
        )
        .fix("`sesa daemon restart`; check `[paths] socket` and <state dir>/sesad.log");
    }
    if daemon_running && (!a.running || daemon_pid.is_some_and(|p| a.pid != Some(p))) {
        return Check::warn(
            id,
            "the agent is loaded but the running daemon was started another way",
        )
        .detail(
            "it does not restart after a crash and may collide with the agent at the next login",
        )
        .fix(format!(
            "`sesa daemon restart` (moves it into the agent {target}; locks all accounts)"
        ));
    }
    if !a.running && !daemon_running {
        return Check::warn(id, "the launchd agent is loaded but sesad is not running")
            .fix(format!("`launchctl kickstart {target}`; see <state dir>/sesad.log"));
    }
    Check::ok(id, "the launchd agent is loaded and the daemon runs in it")
}

/// The socket path must fit and its directory must be ours alone. `dir`: path, mode and owner,
/// `None` if it does not exist yet.
fn socket_check(socket: &Path, dir: Option<(PathBuf, u32, u32)>, uid: u32) -> Check {
    let id = "socket.dir";
    if let Some(why) = socket_path_error(socket, SUN_PATH_LEN) {
        return Check::fail(id, why);
    }
    let Some((dir, mode, owner)) = dir else {
        return Check::info(id, "the socket directory does not exist yet (created by sesad)");
    };
    let shown = dir.display();
    if owner != uid {
        return Check::fail(id, format!("the socket directory {shown} belongs to another user"));
    }
    if mode & 0o077 != 0 {
        return Check::fail(
            id,
            format!("the socket directory {shown} is open to others ({mode:o})"),
        )
        .fix(format!("chmod 700 \"{shown}\""));
    }
    Check::ok(id, format!("the socket directory {shown} is private"))
}

#[cfg(test)]
mod tests {
    use sesa_platform::launchd::AgentState;

    use super::*;
    use crate::doctor::Status;

    #[test]
    fn agent_states() {
        let loaded = |state| Loaded { target: "gui/501/org.sesa.sesad".into(), state };
        let run = loaded(AgentState { running: true, pid: Some(7) });
        let stopped = loaded(AgentState::default());
        let status = |installed, agent: Option<&Loaded>, running, pid| {
            agent_check(installed, agent, running, pid, Path::new("/s/sesad.sock")).status
        };
        assert_eq!(status(false, None, true, Some(1)), Status::Info);
        assert_eq!(status(true, None, false, None), Status::Warn);
        assert_eq!(status(true, Some(&run), true, Some(7)), Status::Ok);
        assert_eq!(status(true, Some(&run), true, Some(8)), Status::Warn);
        // an older daemon reports no pid: not "started another way"
        assert_eq!(status(true, Some(&run), true, None), Status::Ok);
        assert_eq!(status(true, Some(&stopped), false, None), Status::Warn);
        assert_eq!(status(true, Some(&stopped), true, None), Status::Warn);
        let unreachable = agent_check(true, Some(&run), false, None, Path::new("/s/sesad.sock"));
        assert_eq!(unreachable.status, Status::Warn);
        assert!(unreachable.title.contains("/s/sesad.sock"), "{}", unreachable.title);
        // a relay: the upstream daemon's answer says nothing about the agent
        let relay = Loaded { target: "user/501/org.sesa.sesad-relay".into(), state: run.state };
        assert_eq!(status(true, Some(&relay), true, Some(8)), Status::Ok);
        assert_eq!(status(true, Some(&relay), false, None), Status::Ok);
    }

    #[test]
    fn socket_directory() {
        let s = Path::new("/Users/a/.local/state/sesa/run/sesad.sock");
        let dir = |mode, owner| Some((PathBuf::from("/d"), mode, owner));
        assert_eq!(socket_check(s, dir(0o700, 501), 501).status, Status::Ok);
        assert_eq!(socket_check(s, dir(0o755, 501), 501).status, Status::Fail);
        assert_eq!(socket_check(s, dir(0o700, 502), 501).status, Status::Fail);
        assert_eq!(socket_check(s, None, 501).status, Status::Info);
        let long = PathBuf::from(format!("/{}/sesad.sock", "x".repeat(120)));
        assert_eq!(socket_check(&long, None, 501).status, Status::Fail);
    }
}
