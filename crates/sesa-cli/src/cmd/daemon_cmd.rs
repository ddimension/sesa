//! `sesa daemon status|start|stop|restart`.

use std::path::Path;
use std::time::{Duration, Instant};

use sesa_client::daemon::{self, Autostart};
use sesa_core::version;
use sesa_ipc::transport::LocalStream;
use sesa_platform::launchd::{self, Loaded};

use super::print_json;
use crate::cli::DaemonCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, EXIT_UNREACHABLE, Res};

/// How long to wait for the daemon to exit.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// `sesa daemon`.
pub async fn run(ctx: &Ctx, cmd: DaemonCmd) -> Res<u8> {
    match cmd {
        DaemonCmd::Status => status(ctx).await,
        DaemonCmd::Start => start(ctx).await,
        DaemonCmd::Stop => {
            stop(ctx).await?;
            if !ctx.json && launchd_agent(ctx).is_some() {
                eprintln!(
                    "the launchd agent stays loaded: `sesa daemon start` or the next login starts \
                     sesad again"
                );
            }
            Ok(EXIT_OK)
        }
        DaemonCmd::Restart => restart(ctx).await,
        DaemonCmd::Reload => reload(ctx).await,
        DaemonCmd::Install => autostart("--install-autostart"),
        DaemonCmd::Uninstall => autostart("--remove-autostart"),
    }
}

/// The logon task (Windows, ADR 0040 point 6) or launchd agent (macOS) is registered by
/// `sesad` itself.
fn autostart(flag: &str) -> Res<u8> {
    if !cfg!(any(windows, target_os = "macos")) {
        return Err(CliError::err(
            "the logon task exists on Windows only; on Linux use the systemd user unit",
        )
        .hint("systemctl --user enable --now sesad"));
    }
    let path = std::env::var("PATH").ok();
    let sesad = daemon::find_sesad(None, std::env::current_exe().ok(), path.as_deref())
        .ok_or_else(|| {
            CliError::err(if cfg!(windows) {
                "sesad.exe was not found next to sesa.exe or on PATH"
            } else {
                "sesad was not found next to sesa or on PATH"
            })
        })?;
    let status = std::process::Command::new(&sesad)
        .arg(flag)
        .status()
        .map_err(|e| CliError::err(format!("cannot run {}: {e}", sesad.display())))?;
    Ok(if status.success() { EXIT_OK } else { crate::ctx::EXIT_ERROR })
}

/// SIGHUP: sesad re-reads config.toml. Weakening changes of guarded settings are held (ADR 0024).
async fn reload(ctx: &Ctx) -> Res<u8> {
    let note = sesa_client::config_edit::reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&serde_json::json!({"note": note}));
    }
    println!("{note}");
    println!(
        "changes that weaken a guarded setting are held until an approver confirms them: \
         `sesa config pending`, `sesa config accept` or the sesa GUI"
    );
    Ok(EXIT_OK)
}

/// `sesa daemon status`.
async fn status(ctx: &Ctx) -> Res<u8> {
    let own = version::current();
    let socket = ctx.paths.socket.display().to_string();
    let Ok(c) = ctx.pairing("sesa-daemon-status").await else {
        if !ctx.json && cfg!(target_os = "macos") {
            println!("{}", agent_line(launchd::query()));
        }
        if ctx.json {
            print_json(&serde_json::json!({
                "running": false, "socket": socket, "installed_version": own
            }))?;
        } else {
            println!("sesad is not running (socket {socket})");
        }
        return Ok(EXIT_UNREACHABLE);
    };
    let warning = c.version_warning();
    if !ctx.json && cfg!(target_os = "macos") {
        println!("{}", agent_line(launchd::query()));
    }
    if ctx.json {
        return print_json(&serde_json::json!({
            "running": true,
            "socket": socket,
            "pid": c.daemon_pid(),
            "daemon_version": c.daemon_version(),
            "installed_version": own,
            "mismatch": warning.is_some(),
        }));
    }
    println!(
        "sesad is running (pid {}, version {}, socket {socket})",
        c.daemon_pid().map_or_else(|| "?".into(), |p| p.to_string()),
        c.daemon_version().unwrap_or("unknown")
    );
    if let Some(w) = warning {
        eprintln!("sesa: warning: {w}");
    }
    Ok(EXIT_OK)
}

/// The launchd agent in `sesa daemon status` (macOS).
fn agent_line(agent: Option<launchd::AgentState>) -> String {
    match agent {
        None => "launchd agent: not loaded (`sesa daemon install`)".to_owned(),
        Some(a) => match a.pid.filter(|_| a.running) {
            Some(p) => format!("launchd agent: loaded, running (pid {p})"),
            None => "launchd agent: loaded, not running".to_owned(),
        },
    }
}

/// The loaded launchd agent (macOS), if it is the one that serves the socket in use: not for
/// another socket given with `--socket` or `SESA_SOCKET`, which launchd knows nothing of.
fn launchd_agent(ctx: &Ctx) -> Option<Loaded> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let dirs = sesa_core::config::Dirs::from_env().ok()?;
    let config = ctx.paths.config.clone().unwrap_or_default();
    (config.socket(&dirs) == ctx.paths.socket).then(|| launchd::loaded(&launchd::LABELS))?
}

/// The pid of the process that serves the socket (the daemon, or a relay), from the peer
/// credentials of a connection: what a hello would report, also while a relay's upstream is down.
async fn socket_pid(socket: &Path) -> Option<u32> {
    let stream = LocalStream::connect(socket).await.ok()?;
    stream.peer_cred().ok().map(|c| c.pid)
}

/// Whether the daemon that answers has to be stopped before `kickstart -k`: it is not provably
/// the agent's process.
fn must_stop(agent: launchd::AgentState, socket: Option<u32>) -> bool {
    !agent.running || socket.is_none() || agent.pid != socket
}

/// Whether the process that answers on the socket is the agent's new one.
fn is_new_daemon(socket: Option<u32>, agent: Option<u32>, old: &[Option<u32>]) -> bool {
    socket.is_some() && socket == agent && !old.contains(&socket)
}

/// `sesa daemon restart`. With a loaded launchd agent launchd restarts it; a daemon that was
/// started another way is stopped first, so that the agent can take its place.
async fn restart(ctx: &Ctx) -> Res<u8> {
    let Some(agent) = launchd_agent(ctx) else {
        stop(ctx).await?;
        return start(ctx).await;
    };
    // A relay cannot be stopped over the protocol: launchd restarts it.
    let relay = agent.target.ends_with(launchd::RELAY_LABEL);
    let mut before = None;
    if daemon::reachable(&ctx.paths.socket).await {
        before = socket_pid(&ctx.paths.socket).await;
        if !relay && must_stop(agent.state, before) {
            stop(ctx).await?;
        }
    }
    kickstart(ctx, &agent, true, before).await
}

/// `launchctl kickstart [-k]` of the agent, then waits until its daemon answers on the socket.
/// `before` is the process that answered until now.
async fn kickstart(ctx: &Ctx, agent: &Loaded, kill: bool, before: Option<u32>) -> Res<u8> {
    let old = [before, agent.state.pid.filter(|_| kill)];
    let old = if kill { old } else { [None, None] };
    let mut args = vec!["kickstart"];
    if kill {
        args.push("-k");
    }
    args.push(&agent.target);
    launchd::launchctl_ok(&args).map_err(|e| CliError::err(e.to_string()))?;
    let deadline = Instant::now() + STOP_TIMEOUT;
    let mut answered = None;
    while Instant::now() < deadline {
        let pid = launchd::loaded(&launchd::LABELS).and_then(|a| a.state.pid);
        if daemon::reachable(&ctx.paths.socket).await {
            answered = Some(socket_pid(&ctx.paths.socket).await);
            if is_new_daemon(answered.flatten(), pid, &old) {
                return say(ctx, "started", pid);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let socket = ctx.paths.socket.display();
    let what = match answered {
        None => format!("did not open {socket}"),
        Some(None) => format!("was not restarted: {socket} is answered by an unknown process"),
        Some(Some(p)) => format!("was not restarted: {socket} is still answered by pid {p}"),
    };
    Err(CliError::err(format!(
        "the launchd agent {} {what} (waited {} s); see {}",
        agent.target,
        STOP_TIMEOUT.as_secs(),
        daemon::log_path(&ctx.paths.state_dir).display()
    )))
}

/// `sesa daemon start`.
async fn start(ctx: &Ctx) -> Res<u8> {
    if !daemon::reachable(&ctx.paths.socket).await
        && let Some(agent) = launchd_agent(ctx)
    {
        return kickstart(ctx, &agent, false, None).await;
    }
    match daemon::start(&ctx.paths).await? {
        Autostart::Spawned(pid) => say(ctx, "started", Some(pid)),
        Autostart::Service => say(ctx, "started", None),
        _ => say(ctx, "already_running", None),
    }
}

/// Prints the result of a daemon action.
fn say(ctx: &Ctx, what: &str, pid: Option<u32>) -> Res<u8> {
    if ctx.json {
        return print_json(&serde_json::json!({"result": what, "pid": pid}));
    }
    match (what, pid) {
        ("started", Some(p)) => println!(
            "sesad started (pid {p}, log {})",
            daemon::log_path(&ctx.paths.state_dir).display()
        ),
        ("started", None) => println!("sesad started (systemd user unit sesad.service)"),
        ("already_running", _) => println!("sesad is already running"),
        _ => println!("sesad {what}"),
    }
    Ok(EXIT_OK)
}

/// Gracefully stops a running daemon (SIGTERM: accounts are locked, socket removed).
async fn stop(ctx: &Ctx) -> Res<()> {
    if !daemon::reachable(&ctx.paths.socket).await {
        if !ctx.json {
            eprintln!("sesad is not running");
        }
        return Ok(());
    }
    // Approver role required: only the user may stop the daemon.
    let c = sesa_client::Client::connect_approver(
        &ctx.paths.socket,
        &ctx.paths.state_dir,
        sesa_client::proto::ClientKind::Cli,
    )
    .await?;
    let pid = c.daemon_pid();
    c.stop_daemon()?;
    drop(c);
    if !daemon::wait_gone(&ctx.paths.socket, pid, STOP_TIMEOUT).await {
        return Err(CliError::err(format!(
            "sesad did not stop within {} s",
            STOP_TIMEOUT.as_secs()
        )));
    }
    if !ctx.json {
        eprintln!("sesad stopped (accounts locked)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_is_judged_by_the_pid_on_the_socket() {
        let running = launchd::AgentState { running: true, pid: Some(10) };
        assert!(!must_stop(running, Some(10)));
        assert!(must_stop(running, Some(11)), "started another way");
        assert!(must_stop(running, None), "unknown");
        assert!(must_stop(launchd::AgentState::default(), Some(10)));

        let old = [Some(10), Some(10)];
        assert!(is_new_daemon(Some(12), Some(12), &old));
        assert!(!is_new_daemon(Some(10), Some(12), &old), "the old daemon still answers");
        assert!(!is_new_daemon(Some(11), Some(12), &old), "not the agent's process");
        assert!(!is_new_daemon(None, None, &old), "no pid");
    }
}
