//! `sesa hub setup --desktop`: turns this computer into a desktop hub that other computers
//! approve for (ADR 0036): `[hub] desktop = true`, the systemd user unit enabled and (re)started,
//! lingering checked. The steps are planned first ([`plan_setup`], pure) and shown with
//! `--dry-run`; a restart asks first because it locks all accounts. sudo is never run: the
//! `loginctl enable-linger` line is printed for the user.

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::time::Duration;

use serde_json::json;
use sesa_client::Client;
use sesa_client::config_edit::{ConfigFile, predict_held};
use sesa_client::daemon;
use sesa_client::doctor::{self, UnitSnapshot};
use sesa_client::proto::ClientKind;

use super::print_json;
use crate::cli::HubSetupArgs;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};

/// systemd user unit of the daemon.
const UNIT: &str = "sesad.service";

/// The daemon as the setup finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    /// No daemon is running.
    Down,
    /// A daemon is running.
    Up {
        /// Runs in `sesad.service`.
        in_unit: bool,
        /// Started with the desktop-hub mode.
        desktop_hub: bool,
    },
}

/// State the setup plan is derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupInputs {
    /// `[hub] desktop = true` is already in the file.
    pub config_desktop: bool,
    /// `None`: no `sesad.service` (or no systemd user instance).
    pub unit: Option<UnitSnapshot>,
    /// The running daemon.
    pub daemon: DaemonState,
    /// Whether user lingering is on, `None` if unknown.
    pub linger: Option<bool>,
    /// Current user name.
    pub user: String,
}

/// One step of the setup plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Enable desktop-hub mode in config.toml.
    SetConfig,
    /// Enable the unit.
    EnableUnit,
    /// Restart the unit (the running daemon is in it).
    RestartUnit,
    /// Stop a daemon that runs outside the unit (started by hand or by autostart).
    StopDaemon,
    /// Start the unit.
    StartUnit,
    /// No unit: stop and start the daemon the old way.
    RestartDaemon,
    /// Start the daemon without a unit.
    StartDaemon,
    /// Printed only.
    InstallUnitHint,
    /// Tell the user to enable lingering; holds the user name.
    LingerHint(String),
}

impl Action {
    /// Stable step name for JSON output.
    pub(crate) const fn id(&self) -> &'static str {
        match self {
            Self::SetConfig => "set_config",
            Self::EnableUnit => "enable_unit",
            Self::RestartUnit => "restart_unit",
            Self::StopDaemon => "stop_daemon",
            Self::StartUnit => "start_unit",
            Self::RestartDaemon => "restart_daemon",
            Self::StartDaemon => "start_daemon",
            Self::InstallUnitHint => "install_unit_hint",
            Self::LingerHint(_) => "linger_hint",
        }
    }

    /// Step description for the user.
    pub(crate) fn text(&self) -> String {
        if cfg!(target_os = "macos")
            && let Some(t) = launchd_text(self)
        {
            return t;
        }
        match self {
            Self::SetConfig => "set `[hub] desktop = true` in config.toml".into(),
            Self::EnableUnit => format!("systemctl --user enable {UNIT}"),
            Self::RestartUnit => format!("systemctl --user restart {UNIT} (locks all accounts)"),
            Self::StopDaemon => {
                "stop the daemon that runs outside the unit (locks all accounts)".into()
            }
            Self::StartUnit => format!("systemctl --user start {UNIT}"),
            Self::RestartDaemon => "restart the daemon (locks all accounts)".into(),
            Self::StartDaemon => "start the daemon".into(),
            Self::InstallUnitHint => {
                "no systemd user unit found: install contrib/systemd/sesad.service (Debian package: /usr/lib/systemd/user/sesad.service; otherwise copy it to ~/.config/systemd/user/ and run `systemctl --user daemon-reload`), then run this command again".into()
            }
            Self::LingerHint(u) => format!(
                "lingering is off, sesad would stop at logout: run `sudo loginctl enable-linger {u}` (sesa never runs sudo)"
            ),
        }
    }

    /// Ends or restarts a running daemon.
    pub(crate) const fn locks_accounts(&self) -> bool {
        matches!(self, Self::RestartUnit | Self::StopDaemon | Self::RestartDaemon)
    }

    /// Steps that are only printed.
    const fn is_hint(&self) -> bool {
        matches!(self, Self::InstallUnitHint | Self::LingerHint(_))
    }
}

/// The steps that read differently on macOS, where a launchd agent takes the place of the unit.
fn launchd_text(x: &Action) -> Option<String> {
    let label = sesa_platform::launchd::LABEL;
    Some(match x {
        Action::EnableUnit => format!("load the launchd agent {label} (launchctl bootstrap)"),
        Action::RestartUnit => format!("restart the launchd agent {label} (locks all accounts)"),
        Action::StartUnit => format!("start the launchd agent {label} (launchctl kickstart)"),
        Action::StopDaemon => {
            "stop the daemon that runs outside the launchd agent (locks all accounts)".into()
        }
        Action::InstallUnitHint => {
            "no launchd agent found: run `sesa daemon install`, then run this command again".into()
        }
        _ => return None,
    })
}

/// The domain of a service target (`gui/501/org.sesa.sesad` to `gui/501`).
fn domain_of<'a>(target: &'a str, label: &str) -> Option<&'a str> {
    target.strip_suffix(label)?.strip_suffix('/')
}

/// Performs a unit step with `launchctl`, on the daemon's agent (never the relay's).
fn launchd_step(x: &Action) -> Res<()> {
    use sesa_platform::launchd::{self, LABEL};
    let err = |e: std::io::Error| CliError::err(e.to_string());
    let uid = sesa_platform::user::current_uid();
    let agent = launchd::loaded(&[LABEL]);
    // where it is loaded; else the graphical session if there is one
    let loaded_in = agent.as_ref().and_then(|a| domain_of(&a.target, LABEL));
    let domain = if let Some(d) = loaded_in {
        d.to_owned()
    } else {
        let gui = launchd::domain(uid);
        if launchd::launchctl(&["print", &gui]).map_err(err)?.status.success() {
            gui
        } else {
            launchd::user_domain(uid)
        }
    };
    let target = format!("{domain}/{LABEL}");
    let result = match x {
        Action::EnableUnit => {
            let home = std::env::var_os("HOME").ok_or_else(|| CliError::err("HOME is not set"))?;
            let plist = launchd::plist_path(std::path::Path::new(&home));
            launchd::bootstrap(&domain, LABEL, &plist.to_string_lossy())
        }
        Action::RestartUnit => launchd::launchctl_ok(&["kickstart", "-k", &target]),
        // loading an agent with RunAtLoad has started it already
        _ if agent.is_some_and(|a| a.state.running) => Ok(()),
        _ => launchd::launchctl_ok(&["kickstart", &target]),
    };
    result.map_err(err)
}

/// What has to happen, in order.
pub fn plan_setup(i: &SetupInputs) -> Vec<Action> {
    let mut v = Vec::new();
    if !i.config_desktop {
        v.push(Action::SetConfig);
    }
    let mode_ok = i.config_desktop && matches!(i.daemon, DaemonState::Up { desktop_hub: true, .. });
    if let Some(u) = &i.unit {
        if !u.enabled {
            v.push(Action::EnableUnit);
        }
        match i.daemon {
            DaemonState::Down => v.push(Action::StartUnit),
            DaemonState::Up { in_unit: true, .. } => {
                if !mode_ok {
                    v.push(Action::RestartUnit);
                }
            }
            DaemonState::Up { in_unit: false, .. } => {
                v.push(Action::StopDaemon);
                v.push(Action::StartUnit);
            }
        }
    } else {
        v.push(Action::InstallUnitHint);
        match i.daemon {
            DaemonState::Down => v.push(Action::StartDaemon),
            DaemonState::Up { .. } if !mode_ok => v.push(Action::RestartDaemon),
            DaemonState::Up { .. } => {}
        }
    }
    if i.linger == Some(false) {
        v.push(Action::LingerHint(i.user.clone()));
    }
    v
}

/// Reads config, daemon, unit and linger state.
async fn gather(ctx: &Ctx) -> Res<SetupInputs> {
    let cf = ConfigFile::load(&ctx.paths.config_file)?;
    let config_desktop = cf.config()?.hub_desktop();
    let daemon = match daemon_info(ctx).await {
        Some(i) => DaemonState::Up {
            in_unit: if cfg!(target_os = "macos") {
                in_launchd_agent(ctx).await
            } else {
                i.systemd_unit.as_deref() == Some(UNIT)
            },
            desktop_hub: i.hub_desktop,
        },
        None => DaemonState::Down,
    };
    Ok(SetupInputs {
        config_desktop,
        unit: doctor::unit_snapshot().await,
        daemon,
        linger: doctor::linger().await,
        user: doctor::user_name(),
    })
}

/// macOS: whether the running daemon is the process of the launchd agent.
async fn in_launchd_agent(ctx: &Ctx) -> bool {
    let label = sesa_platform::launchd::LABEL;
    let Some(agent) = sesa_platform::launchd::loaded(&[label]).and_then(|a| a.state.pid) else {
        return false;
    };
    Client::connect_approver(&ctx.paths.socket, &ctx.paths.state_dir, ClientKind::Cli)
        .await
        .is_ok_and(|c| c.daemon_pid() == Some(agent))
}

/// The self check of the running daemon; `None` if it is down (or too old to answer).
async fn daemon_info(ctx: &Ctx) -> Option<sesa_client::proto::SelfCheckInfo> {
    if !daemon::reachable(&ctx.paths.socket).await {
        return None;
    }
    let c = Client::connect_approver(&ctx.paths.socket, &ctx.paths.state_dir, ClientKind::Cli)
        .await
        .ok()?;
    Some(c.self_check().await.unwrap_or_default())
}

/// Asks yes/no; without a terminal `--yes` is required.
fn confirm(ctx: &Ctx, prompt: &str, yes: bool) -> Res<bool> {
    if yes {
        return Ok(true);
    }
    if ctx.json || !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err(CliError::err("confirmation needs a terminal; use --yes"));
    }
    Ok(dialoguer::Confirm::new().with_prompt(prompt).default(false).interact()?)
}

/// Runs `systemctl --user`.
fn systemctl(args: &[&str]) -> Res<()> {
    let out = std::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| CliError::err(format!("cannot run systemctl: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    Err(CliError::err(format!(
        "systemctl --user {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

/// Waits up to 10 s for the daemon socket.
async fn wait_reachable(ctx: &Ctx) -> bool {
    for _ in 0..40 {
        if daemon::reachable(&ctx.paths.socket).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

/// Host name, or a placeholder.
fn host_name() -> String {
    let name = if cfg!(target_os = "macos") {
        std::process::Command::new("/bin/hostname")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
    };
    name.map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "<this host>".into())
}

/// `sesa hub setup`.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
pub async fn run(ctx: &Ctx, a: HubSetupArgs) -> Res<u8> {
    let inputs = gather(ctx).await?;
    let plan = plan_setup(&inputs);
    let restart =
        plan.iter().any(Action::locks_accounts) && matches!(inputs.daemon, DaemonState::Up { .. });
    if a.dry_run {
        if ctx.json {
            return print_json(&json!({
                "dry_run": true,
                "actions": plan.iter().map(|x| json!({"id": x.id(), "text": x.text()})).collect::<Vec<_>>(),
                "restarts_running_daemon": restart,
            }));
        }
        println!("would do on this computer:");
        for x in &plan {
            println!("  - {}", x.text());
        }
        if plan.is_empty() {
            println!("  (nothing: already a desktop hub)");
        }
        return Ok(EXIT_OK);
    }

    let allow_restart = if restart {
        confirm(
            ctx,
            "The running sesad has to restart; restarting locks all accounts. Continue?",
            a.yes,
        )?
    } else {
        true
    };
    let mut done: Vec<serde_json::Value> = Vec::new();
    let mut held: Option<Vec<String>> = None;
    for x in &plan {
        let skipped = !allow_restart
            && (x.locks_accounts()
                || (*x == Action::StartUnit && matches!(inputs.daemon, DaemonState::Up { .. })));
        let outcome = if skipped {
            "skipped"
        } else if x.is_hint() {
            "todo"
        } else {
            apply(ctx, x, &mut held).await?;
            "done"
        };
        if !ctx.json {
            match outcome {
                "done" => println!("done: {}", x.text()),
                "skipped" => println!("skipped (restart not confirmed): {}", x.text()),
                _ => println!("TODO: {}", x.text()),
            }
        }
        done.push(json!({"id": x.id(), "outcome": outcome}));
    }
    let restarted_later = !allow_restart;

    // The result: what the daemon says now.
    let running = wait_reachable(ctx).await;
    let info = if running { daemon_info(ctx).await } else { None };
    let mode = match &info {
        Some(i) if i.hub && i.hub_desktop => "desktop with remote approvers",
        Some(i) if i.hub => "headless hub",
        Some(_) => "plain desktop (the hub mode is read at start)",
        None => "daemon not running",
    };
    let socket = info.as_ref().and_then(|i| i.approver_socket.clone());
    let attach = format!("sesa hub attach <name> --ssh {} --enroll", host_name());
    let checks: Vec<_> = {
        let mut o = doctor::Opts::new(ctx.paths.clone());
        o.hub = None;
        doctor::run(o)
            .await
            .into_iter()
            .filter(|c| c.id.starts_with("hubside.") || c.id == "systemd.linger")
            .collect()
    };
    if ctx.json {
        return print_json(&json!({
            "actions": done, "mode": mode, "approver_socket": socket,
            "attach_command": attach, "held": held, "checks": checks,
            "restart_pending": restarted_later,
        }));
    }
    println!("\nmode: {mode}");
    match &socket {
        Some(s) => println!("approver socket: {s}"),
        None if restarted_later => {
            println!("approver socket: opens after the restart (`sesa daemon restart`)");
        }
        None => println!("approver socket: not open"),
    }
    if let Some(h) = &held {
        println!(
            "held change ({}): confirm it with `sesa config accept` on this terminal",
            h.join(", ")
        );
    }
    println!(
        "\nOn the other computer (--enroll needs sesa 0.2.8 there; before that follow docs/integration/hub.md step 3):\n  {attach}"
    );
    println!("\nhub-side checks:");
    print!("{}", render_checks(&checks));
    Ok(EXIT_OK)
}

/// Text list of check results with fixes.
fn render_checks(checks: &[sesa_client::doctor::Check]) -> String {
    let mut s = String::new();
    for c in checks {
        let _ = writeln!(s, "  [{:<4}] {} {}", c.status.as_str(), c.id, c.title);
        if let Some(f) = &c.fix
            && c.status != sesa_client::doctor::Status::Ok
        {
            let _ = writeln!(s, "         -> {f}");
        }
    }
    s
}

/// Gracefully stops a running daemon (locks the accounts, removes the socket).
async fn stop_daemon(ctx: &Ctx) -> Res<()> {
    if !daemon::reachable(&ctx.paths.socket).await {
        return Ok(());
    }
    let c =
        Client::connect_approver(&ctx.paths.socket, &ctx.paths.state_dir, ClientKind::Cli).await?;
    let pid = c.daemon_pid();
    c.stop_daemon()?;
    drop(c);
    if daemon::wait_gone(&ctx.paths.socket, pid, Duration::from_secs(10)).await {
        Ok(())
    } else {
        Err(CliError::err("sesad did not stop within 10 s"))
    }
}

/// Starts the daemon detached.
async fn start_daemon(ctx: &Ctx) -> Res<()> {
    daemon::start(&ctx.paths).await?;
    Ok(())
}

/// Performs one plan step.
async fn apply(ctx: &Ctx, x: &Action, held: &mut Option<Vec<String>>) -> Res<()> {
    match x {
        Action::SetConfig => {
            let mut cf = ConfigFile::load(&ctx.paths.config_file)?;
            cf.set_hub_desktop(true)?;
            cf.save()?;
            // Enabling is no weakening; this only reports a change that is held anyway.
            let h = cf
                .config()
                .ok()
                .and_then(|c| predict_held(&ctx.paths.state_dir, &c))
                .filter(|h| !h.is_empty());
            *held = h.map(|h| h.into_iter().map(|w| w.key).collect());
            Ok(())
        }
        Action::EnableUnit | Action::RestartUnit | Action::StartUnit
            if cfg!(target_os = "macos") =>
        {
            launchd_step(x)
        }
        Action::EnableUnit => systemctl(&["enable", UNIT]),
        Action::RestartUnit => systemctl(&["restart", UNIT]),
        Action::StartUnit => systemctl(&["start", UNIT]),
        Action::StopDaemon => stop_daemon(ctx).await,
        Action::RestartDaemon => {
            stop_daemon(ctx).await?;
            start_daemon(ctx).await
        }
        Action::StartDaemon => start_daemon(ctx).await,
        Action::InstallUnitHint | Action::LingerHint(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(clippy::unnecessary_wraps, reason = "mirrors the optional unit in the inputs")]
    fn unit(enabled: bool) -> Option<UnitSnapshot> {
        Some(UnitSnapshot { enabled, active: true, fragment: None })
    }

    fn inputs(
        config_desktop: bool,
        unit: Option<UnitSnapshot>,
        daemon: DaemonState,
        linger: Option<bool>,
    ) -> SetupInputs {
        SetupInputs { config_desktop, unit, daemon, linger, user: "anna".into() }
    }

    const UP_DESKTOP_IN_UNIT: DaemonState = DaemonState::Up { in_unit: true, desktop_hub: true };

    #[test]
    fn launchd_wording() {
        let t = launchd_text(&Action::RestartUnit).unwrap();
        assert!(t.contains("org.sesa.sesad") && t.contains("locks all accounts"), "{t}");
        assert!(launchd_text(&Action::InstallUnitHint).unwrap().contains("sesa daemon install"));
        assert_eq!(launchd_text(&Action::SetConfig), None);
    }

    #[test]
    fn domain_of_a_service_target() {
        let label = sesa_platform::launchd::LABEL;
        assert_eq!(domain_of("user/501/org.sesa.sesad", label), Some("user/501"));
        assert_eq!(domain_of("gui/501/org.sesa.sesad", label), Some("gui/501"));
        assert_eq!(domain_of("gui/501/org.sesa.sesad-relay", label), None);
    }

    #[test]
    fn already_set_up_does_nothing() {
        let p = plan_setup(&inputs(true, unit(true), UP_DESKTOP_IN_UNIT, Some(true)));
        assert!(p.is_empty(), "{p:?}");
    }

    #[test]
    fn fresh_machine_with_unit_and_daemon_in_it() {
        let d = DaemonState::Up { in_unit: true, desktop_hub: false };
        let p = plan_setup(&inputs(false, unit(false), d, Some(false)));
        assert_eq!(
            p,
            vec![
                Action::SetConfig,
                Action::EnableUnit,
                Action::RestartUnit,
                Action::LingerHint("anna".into())
            ]
        );
        assert!(p.iter().any(Action::locks_accounts));
    }

    #[test]
    fn config_already_set_but_daemon_started_before() {
        let d = DaemonState::Up { in_unit: true, desktop_hub: false };
        let p = plan_setup(&inputs(true, unit(true), d, Some(true)));
        assert_eq!(p, vec![Action::RestartUnit]);
    }

    #[test]
    fn daemon_by_hand_moves_into_the_unit() {
        let d = DaemonState::Up { in_unit: false, desktop_hub: true };
        let p = plan_setup(&inputs(true, unit(true), d, None));
        assert_eq!(p, vec![Action::StopDaemon, Action::StartUnit]);
    }

    #[test]
    fn daemon_down_starts_the_unit() {
        let p = plan_setup(&inputs(false, unit(true), DaemonState::Down, Some(true)));
        assert_eq!(p, vec![Action::SetConfig, Action::StartUnit]);
        assert!(!p.iter().any(Action::locks_accounts));
    }

    #[test]
    fn no_unit_falls_back_to_the_daemon_commands() {
        let p = plan_setup(&inputs(false, None, DaemonState::Down, None));
        assert_eq!(p, vec![Action::SetConfig, Action::InstallUnitHint, Action::StartDaemon]);
        let d = DaemonState::Up { in_unit: false, desktop_hub: false };
        let p = plan_setup(&inputs(true, None, d, None));
        assert_eq!(p, vec![Action::InstallUnitHint, Action::RestartDaemon]);
        let ok = DaemonState::Up { in_unit: false, desktop_hub: true };
        assert_eq!(plan_setup(&inputs(true, None, ok, None)), vec![Action::InstallUnitHint]);
    }

    #[test]
    fn action_texts_never_run_sudo() {
        let t = Action::LingerHint("anna".into()).text();
        assert!(t.contains("sudo loginctl enable-linger anna"));
        assert!(Action::LingerHint("a".into()).is_hint());
        let ids: Vec<_> = [Action::SetConfig, Action::StartUnit].iter().map(Action::id).collect();
        assert_eq!(ids, ["set_config", "start_unit"]);
    }
}
