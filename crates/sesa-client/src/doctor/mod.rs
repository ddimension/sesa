//! `sesa doctor`: read-only checks of the local installation and of attached hubs.
//!
//! [`run`] returns one [`Check`] per finding; the CLI prints them and the GUI can show them. The
//! decisions are small pure functions (unit-tested with fake inputs); only the gathering touches
//! the system (`PATH`, `/proc`, `systemctl`, `ssh -G`, the daemon). Nothing is ever changed, no
//! secret is read or printed; a failing probe is a finding, never an error, and checks that need
//! the daemon are skipped with a note when it is down.

mod hubs;
mod local;
#[cfg(target_os = "linux")]
pub(crate) use local::{query_unit, unit_enabled};
#[cfg(unix)]
mod macos;
#[cfg(any(windows, test))]
mod win;

use std::ffi::OsStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sesa_core::config::PresenceMethod;
use sesa_ipc::proto::{ClientKind, SelfCheckInfo};

use crate::paths::Resolved;
use crate::{Client, daemon};

/// Result class of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Passed.
    Ok,
    /// Nothing to do, or nothing to check here.
    Info,
    /// Works, but should be looked at.
    Warn,
    /// Broken; makes `sesa doctor` fail.
    Fail,
}

impl Status {
    /// Lower-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// One finding. `id` is stable (`bin.sesad`, `daemon.proc`, `hub.office.link`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable identifier of the check.
    pub id: String,
    /// Severity.
    pub status: Status,
    /// The finding in one line.
    pub title: String,
    /// Facts behind it (may be empty, may have several lines).
    #[serde(default)]
    pub detail: String,
    /// The command or step that fixes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Check {
    /// Finding without detail or fix.
    pub fn new(id: impl Into<String>, status: Status, title: impl Into<String>) -> Self {
        Self { id: id.into(), status, title: title.into(), detail: String::new(), fix: None }
    }
    /// [`Status::Ok`] finding.
    pub fn ok(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self::new(id, Status::Ok, title)
    }
    /// [`Status::Info`] finding.
    pub fn info(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self::new(id, Status::Info, title)
    }
    /// [`Status::Warn`] finding.
    pub fn warn(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self::new(id, Status::Warn, title)
    }
    /// [`Status::Fail`] finding.
    pub fn fail(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self::new(id, Status::Fail, title)
    }
    /// Sets the detail text.
    #[must_use]
    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }
    /// Sets the suggested fix.
    #[must_use]
    pub fn fix(mut self, f: impl Into<String>) -> Self {
        self.fix = Some(f.into());
        self
    }
}

/// True if no check failed (the exit code of `sesa doctor` is 0).
#[must_use]
pub fn passed(checks: &[Check]) -> bool {
    !checks.iter().any(|c| c.status == Status::Fail)
}

/// What to check.
#[derive(Debug, Clone)]
pub struct Opts {
    /// Resolved config, socket and state paths.
    pub paths: Resolved,
    /// Only this attached hub (`--hub NAME`).
    pub hub: Option<String>,
    /// All attached hubs (`--all-hubs`).
    pub all_hubs: bool,
}

impl Opts {
    /// Checks without any hub selection.
    #[must_use]
    pub const fn new(paths: Resolved) -> Self {
        Self { paths, hub: None, all_hubs: false }
    }
}

/// Output of a probe command.
#[derive(Debug)]
pub(crate) struct CmdOut {
    /// The program exited successfully.
    pub ok: bool,
    /// Standard output, lossily decoded.
    pub stdout: String,
}

/// Runs a probe program (no shell, no stdin, 5 s limit). `None`: it cannot be started or timed
/// out.
pub(crate) async fn run_cmd(prog: impl AsRef<OsStr>, args: &[&str]) -> Option<CmdOut> {
    let mut c = tokio::process::Command::new(prog);
    c.args(args).stdin(std::process::Stdio::null()).kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(5), c.output()).await.ok()?.ok()?;
    Some(CmdOut {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
    })
}

/// The daemon as the doctor sees it.
pub(crate) struct Daemon {
    /// Approver connection to the daemon.
    pub client: Client,
    /// `None` for a daemon that does not know the self check (older than 0.2.8).
    pub info: Option<SelfCheckInfo>,
    /// Why the self check failed.
    pub info_error: Option<String>,
}

/// Runs all checks.
pub async fn run(opts: Opts) -> Vec<Check> {
    let mut v = Vec::new();
    let cfg = opts.paths.config.clone();
    let path_env = std::env::var("PATH").ok();

    let bins = local::binaries(path_env.as_deref()).await;
    let sesad_version =
        bins.iter().find(|b| b.name == "sesad").and_then(|b| b.first_version.clone());
    v.extend(bins.into_iter().map(|b| b.check));
    v.push(config_parse(&opts.paths));

    let daemon = connect(&opts.paths).await;
    let (daemon_check, daemon) = match daemon {
        Ok(d) => (None, Some(d)),
        Err(c) => (Some(c), None),
    };
    v.extend(daemon_check);
    if let Some(d) = &daemon {
        v.extend(daemon_checks(d, sesad_version.as_deref()));
        // Older daemons do not know the request.
        if let Ok(links) = d.client.remote_links().await {
            v.extend(links.iter().map(remote_link_check));
        }
    }
    let info = daemon.as_ref().and_then(|d| d.info.as_ref());

    let config_hub = cfg.as_ref().is_some_and(sesa_core::config::Config::is_hub);
    let hub_mode = info.map_or(config_hub, |i| i.hub || config_hub);
    // macOS has a launchd agent where Linux has a systemd unit and lingering
    #[cfg(unix)]
    if cfg!(target_os = "macos") {
        let pid = daemon.as_ref().and_then(|d| d.client.daemon_pid());
        v.extend(macos::checks(&opts.paths.socket, daemon.is_some(), pid));
    } else {
        v.extend(local::systemd(info, hub_mode, daemon.is_some()).await);
    }
    #[cfg(windows)]
    v.extend(local::systemd(info, hub_mode, daemon.is_some()).await);
    let methods: Vec<PresenceMethod> = cfg.as_ref().map_or_else(
        || sesa_core::config::ApproverConfig::default().methods,
        |c| c.approver.methods.clone(),
    );
    v.extend(local::polkit(&methods, path_env.as_deref()).await);
    if cfg!(windows) && !cfg.as_ref().is_some_and(|c| c.approver.cli) {
        v.push(
            Check::info(
                "approver.cli",
                "CLI approver disabled (default on Windows): approve in the sesa GUI",
            )
            .detail("to enable it: `sesa config set approver.cli true`, then confirm in the GUI"),
        );
    }
    v.extend(local::gui(&opts.paths, info, daemon.as_ref(), path_env.as_deref()).await);
    v.extend(update_check(&opts.paths));
    v.extend(config_checks(&opts.paths, info));
    v.extend(hubs::hub_side(&opts.paths, info, daemon.is_some()));
    v.extend(hubs::desktop_side(&opts, info, daemon.is_some()).await);
    v
}

/// `update.available` from what the GUI saw last; the doctor itself asks nobody.
fn update_check(p: &Resolved) -> Option<Check> {
    let current = sesa_core::version::current();
    let release = crate::update::available(&p.config_file, &p.state_dir, &current)?;
    let how = if cfg!(windows) {
        "use \"Install update\" on the Status page of the sesa GUI"
    } else {
        "see the Status page of the sesa GUI or docs/install-linux.md, \"Updates\""
    };
    Some(
        Check::info(
            "update.available",
            format!("sesa {} is available (this is {current})", release.version),
        )
        .fix(how),
    )
}

/// The systemd user unit `sesad.service`, on macOS the launchd agent (for `sesa hub setup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSnapshot {
    /// The unit starts automatically.
    pub enabled: bool,
    /// The unit is running.
    pub active: bool,
    /// Unit file in use.
    pub fragment: Option<std::path::PathBuf>,
}

/// `None`: no systemd user instance reachable, or no such unit.
pub async fn unit_snapshot() -> Option<UnitSnapshot> {
    #[cfg(unix)]
    if cfg!(target_os = "macos") {
        return macos::snapshot();
    }
    let u = local::query_unit().await?;
    (u.load == "loaded").then(|| UnitSnapshot {
        enabled: local::unit_enabled(&u),
        active: u.active == "active",
        fragment: u.fragment,
    })
}

/// Whether lingering is enabled for this user (`None`: unknown).
pub async fn linger() -> Option<bool> {
    local::query_linger().await
}

/// This user's name for messages and commands.
#[must_use]
pub fn user_name() -> String {
    local::user_name()
}

/// Whether the config file parses.
fn config_parse(p: &Resolved) -> Check {
    if !p.config_file.exists() {
        return Check::info(
            "config.parse",
            format!("no configuration file at {}", p.config_file.display()),
        )
        .detail("the defaults apply");
    }
    match sesa_core::config::Config::load(&p.config_file) {
        Ok(_) => Check::ok("config.parse", format!("{} parses", p.config_file.display())),
        Err(e) => Check::fail("config.parse", "the configuration file does not parse")
            .detail(e.to_string())
            .fix(format!(
                "edit {} (a running daemon keeps its last valid configuration)",
                p.config_file.display()
            )),
    }
}

/// Held changes and a leftover `[relay]` section.
fn config_checks(p: &Resolved, info: Option<&SelfCheckInfo>) -> Vec<Check> {
    let mut v = Vec::new();
    if let Some(i) = info {
        v.push(held_check(&i.held_keys));
    }
    if let Some(c) = &p.config {
        v.extend(relay_check(c.is_relay(), !c.accounts.is_empty(), c.hub_desktop()));
    }
    v
}

/// A link to a `sesa remote` host that the daemon holds.
fn remote_link_check(l: &sesa_ipc::proto::RemoteLinkInfo) -> Check {
    let id = format!("remote.{}.link", l.name);
    let title = format!("the daemon holds a link to {} ({})", l.host, l.state);
    if l.state == "up" {
        return Check::ok(id, title);
    }
    Check::warn(id, title)
        .detail(l.last_error.clone().unwrap_or_default())
        .fix("`sesa remote list`; `sesa remote remove NAME` ends a link you do not want")
}

/// Warns about configuration changes waiting for confirmation.
pub(crate) fn held_check(keys: &[String]) -> Check {
    if keys.is_empty() {
        return Check::ok("config.pending", "no configuration change is held");
    }
    Check::warn(
        "config.pending",
        format!("{} configuration change(s) wait for a confirmation", keys.len()),
    )
    .detail(format!("held: {}", keys.join(", ")))
    .fix("`sesa config pending` shows them, `sesa config accept` (or the GUI) confirms")
}

/// `[relay]` on a machine that has its own accounts or is a desktop hub: left over from the old
/// relay setup, and the CLI there keeps autostarting `sesad --relay`.
pub(crate) fn relay_check(is_relay: bool, has_accounts: bool, hub_desktop: bool) -> Option<Check> {
    (is_relay && (has_accounts || hub_desktop)).then(|| {
        Check::info(
            "config.relay",
            "a [relay] section is configured on a machine with its own vault",
        )
        .detail(
            "left over from the old relay setup? The CLI here then autostarts `sesad --relay` \
             instead of a desktop daemon",
        )
        .fix("remove the [relay] section from config.toml (only if this machine is not a relay host)")
    })
}

/// Connects as approver; the error is the finding to report.
async fn connect(p: &Resolved) -> Result<Daemon, Check> {
    if !daemon::reachable(&p.socket).await {
        return Err(Check::fail(
            "daemon.running",
            format!("sesad is not running (socket {})", p.socket.display()),
        )
        .detail("checks that need the daemon are skipped")
        .fix(if cfg!(windows) {
            "`sesa daemon start`"
        } else if cfg!(target_os = "macos") {
            "`sesa daemon start` (or `sesa daemon install`, which also starts it at login)"
        } else {
            "`sesa daemon start` (or `systemctl --user start sesad.service`)"
        }));
    }
    let client = match Client::connect_approver(&p.socket, &p.state_dir, ClientKind::Cli).await {
        Ok(c) => c,
        Err(e) => {
            return Err(Check::fail(
                "daemon.running",
                "sesad answers but the approver connection failed",
            )
            .detail(e.to_string())
            .fix("is `[paths] state_dir` / SESA_STATE_DIR the one of the running daemon?"));
        }
    };
    let (info, info_error) = match client.self_check().await {
        Ok(i) => (Some(i), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Ok(Daemon { client, info, info_error })
}

/// Checks of the running daemon.
fn daemon_checks(d: &Daemon, installed_sesad: Option<&str>) -> Vec<Check> {
    let mut v = Vec::new();
    let pid = d.client.daemon_pid();
    v.push(Check::ok(
        "daemon.running",
        format!(
            "sesad is running (pid {}, version {})",
            pid.map_or_else(|| "?".to_owned(), |p| p.to_string()),
            d.client.daemon_version().unwrap_or("unknown")
        ),
    ));
    v.push(version_check(
        d.client.daemon_version(),
        &sesa_core::version::current(),
        installed_sesad,
    ));
    let exe =
        d.info.as_ref().and_then(|i| i.exe.clone().map(|e| (e, i.exe_deleted))).or_else(|| {
            let link = std::fs::read_link(format!("/proc/{}/exe", pid?)).ok()?;
            Some(local::split_deleted(&link.to_string_lossy()))
        });
    v.push(exe_check(exe));
    if let Some(i) = d.info.as_ref().filter(|i| !i.grant_problems.is_empty()) {
        v.push(
            Check::warn("daemon.grants", "signed grant store has problems")
                .detail(i.grant_problems.join("\n"))
                .fix("see docs/howto.md \"Grant signature invalid\"; approve the access again, or `sesa grants rekey` after fixing the key item"),
        );
    }
    if let Some(i) = &d.info {
        v.extend(device_confirm_check(i.hello_warning.clone(), cfg!(target_os = "macos")));
    }
    match (&d.info, &d.info_error) {
        (Some(i), _) => v.push(proc_check(i)),
        (None, e) => v.push(
            Check::info(
                "daemon.proc",
                "the daemon does not support the self check (older than 0.2.8)",
            )
            .detail(e.clone().unwrap_or_default())
            .fix("update and restart sesad (`sesa daemon restart`)"),
        ),
    }
    v
}

/// Whether approvals are confirmed with Windows Hello or Touch ID, from the daemon's warning.
/// On macOS the confirmed state is reported too: it shows that Touch ID is available and
/// enrolled.
pub(crate) fn device_confirm_check(warning: Option<String>, macos: bool) -> Option<Check> {
    let id = "approver.hello";
    let name = if macos { "Touch ID" } else { "Windows Hello" };
    match warning {
        Some(w) => Some(
            Check::warn(id, format!("approvals are not confirmed with {name}"))
                .detail(w)
                .fix(format!("set up {name}, or `[approver] hello_confirm` as documented")),
        ),
        None => macos.then(|| {
            Check::ok(id, "Touch ID is available and enrolled; approvals are confirmed with it")
        }),
    }
}

/// Running daemon against the CLI and the `sesad` file that would be started.
pub(crate) fn version_check(
    running: Option<&str>,
    cli: &str,
    installed_sesad: Option<&str>,
) -> Check {
    let id = "daemon.version";
    let restart = if cfg!(windows) {
        "`sesa daemon restart` (locks all accounts)"
    } else if cfg!(target_os = "macos") {
        "`sesa daemon restart` (locks all accounts) or `launchctl kickstart -k gui/$(id -u)/org.sesa.sesad`"
    } else {
        "`sesa daemon restart` (locks all accounts) or `systemctl --user restart sesad`"
    };
    let Some(r) = running else {
        return Check::warn(id, "the running sesad is of an unknown (older) version").fix(restart);
    };
    if let Some(w) = sesa_core::version::mismatch_warning(Some(r), cli) {
        return Check::warn(id, w).fix(restart);
    }
    match installed_sesad {
        Some(i) if i != r => {
            Check::warn(id, format!("the installed sesad is {i} but {r} is running")).fix(restart)
        }
        _ => Check::ok(id, format!("daemon and CLI are both {r}")),
    }
}

/// The daemon's own binary was replaced on disk since it started.
pub(crate) fn exe_check(exe: Option<(String, bool)>) -> Check {
    match exe {
        Some((p, true)) => Check::fail(
            "daemon.exe",
            "the running sesad binary was replaced or deleted on disk (an update)",
        )
        .detail(format!("it still runs the old {p}"))
        .fix(if cfg!(windows) {
            "restart sesad: `sesa daemon restart` (locks all accounts)"
        } else if cfg!(target_os = "macos") {
            "restart sesad: `sesa daemon restart` (locks all accounts) or `launchctl kickstart -k gui/$(id -u)/org.sesa.sesad`"
        } else {
            "restart sesad: `sesa daemon restart` (locks all accounts) or `systemctl --user restart sesad`"
        }),
        Some((p, false)) => Check::ok("daemon.exe", format!("running binary: {p}")),
        None => Check::info("daemon.exe", "the daemon's binary could not be read"),
    }
}

/// Can the daemon read `/proc/<pid>` of its clients (presence and GUI trust checks need it)?
pub(crate) fn proc_check(i: &SelfCheckInfo) -> Check {
    if i.proc_inspect_ok {
        return Check::ok(
            "daemon.proc",
            "the daemon can inspect client processes (presence and GUI checks work)",
        );
    }
    Check::fail(
        "daemon.proc",
        "the daemon cannot inspect the calling process: presence and GUI checks fail",
    )
    .detail(format!(
        "{}{}",
        i.proc_error.clone().unwrap_or_default(),
        i.systemd_unit
            .as_deref()
            .map_or_default(|u| format!(" (runs in {u})"))
    ))
    .fix(if cfg!(target_os = "macos") {
        "restart sesad (`sesa daemon restart`); if it persists, sesad may not run as your user or in a sandbox"
    } else {
        "the unit is sandboxed (PrivateTmp/ProtectHome/ProtectSystem): use the unit of sesa 0.2.7+ \
         (`systemctl --user cat sesad.service`) and `systemctl --user daemon-reload && systemctl --user restart sesad`"
    })
}

#[cfg(test)]
mod tests;
