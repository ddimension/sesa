//! `sesa daemon status|start|stop|restart`.

use std::time::Duration;

use sesa_client::daemon::{self, Autostart};
use sesa_core::version;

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
        DaemonCmd::Stop => stop(ctx).await.map(|()| EXIT_OK),
        DaemonCmd::Restart => {
            stop(ctx).await?;
            start(ctx).await
        }
        DaemonCmd::Reload => reload(ctx).await,
        DaemonCmd::Install => logon_task("--install-autostart"),
        DaemonCmd::Uninstall => logon_task("--remove-autostart"),
    }
}

/// The logon task is registered by `sesad` itself (ADR 0040 point 6).
fn logon_task(flag: &str) -> Res<u8> {
    if !cfg!(windows) {
        return Err(CliError::err(
            "the logon task exists on Windows only; on Linux use the systemd user unit",
        )
        .hint("systemctl --user enable --now sesad"));
    }
    let path = std::env::var("PATH").ok();
    let sesad = daemon::find_sesad(None, std::env::current_exe().ok(), path.as_deref())
        .ok_or_else(|| CliError::err("sesad.exe was not found next to sesa.exe or on PATH"))?;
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

/// `sesa daemon start`.
async fn start(ctx: &Ctx) -> Res<u8> {
    match daemon::start(&ctx.paths).await? {
        Autostart::Spawned(pid) => say(ctx, "started", Some(pid)),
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
