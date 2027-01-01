//! Local installation checks: binaries in `PATH`, systemd unit and linger, polkit, GUI, tray.
//!
//! Windows (see the `win` module): the binaries (the GUI version from its version resource), the
//! logon task instead of the systemd unit, and whether the daemon trusts `sesa-gui.exe`. There
//! is no linger, polkit (Windows Hello is covered by `approver.hello`), desktop entry or tray
//! host to check; a running GUI is not inspected.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sesa_core::config::PresenceMethod;
use sesa_ipc::proto::SelfCheckInfo;
use sha2::{Digest, Sha256};

use super::{Check, Daemon, Status, run_cmd};
use crate::paths::Resolved;

// re-export for the daemon checks

// ---- binaries ----

/// One executable found in `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinInfo {
    /// Path as found through `PATH`.
    pub path: PathBuf,
    /// The file behind the symlinks.
    pub canonical: PathBuf,
    /// `<bin> --version`; the GUI is never run (Windows: its version resource).
    pub version: Option<String>,
    /// SHA-256 of the file, only computed when several different files are found.
    pub fingerprint: Option<String>,
}

/// Result for one of the sesa executables.
pub struct BinReport {
    /// Executable name.
    pub name: &'static str,
    /// Finding for this executable.
    pub check: Check,
    /// Version of the copy that runs first.
    pub first_version: Option<String>,
}

/// All executables `name` in the directories of `path` (first = the one that runs), directories
/// listed twice counted once.
pub fn find_in_path(name: &str, path: Option<&str>) -> Vec<PathBuf> {
    let mut seen = Vec::<PathBuf>::new();
    let mut out = Vec::new();
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    for dir in std::env::split_paths(path.unwrap_or("")).filter(|d| !d.as_os_str().is_empty()) {
        if seen.contains(&dir) {
            continue;
        }
        seen.push(dir.clone());
        let f = dir.join(&file);
        if is_executable(&f) {
            out.push(f);
        }
    }
    out
}

/// A regular file that may be executed (Windows: any regular file with the `.exe` name).
fn is_executable(f: &Path) -> bool {
    std::fs::metadata(f).is_ok_and(|m| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            m.is_file() && m.permissions().mode() & 0o111 != 0
        }
        #[cfg(windows)]
        m.is_file()
    })
}

/// `sesa 0.2.7+abc` -> `0.2.7+abc`.
pub fn parse_version_output(out: &str) -> Option<String> {
    out.lines()
        .next()?
        .split_whitespace()
        .last()
        .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(str::to_owned)
}

/// Hex SHA-256 of a file.
#[expect(clippy::format_collect, reason = "hex of one 32 byte hash")]
fn fingerprint(p: &Path) -> Option<String> {
    let bytes = std::fs::read(p).ok()?;
    Some(Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// Finds every copy of the sesa executables to spot stale or shadowing installs.
pub async fn binaries(path: Option<&str>) -> Vec<BinReport> {
    let mut reports = Vec::new();
    for name in ["sesa", "sesad", "sesa-gui"] {
        let mut found: Vec<BinInfo> = Vec::new();
        for p in find_in_path(name, path) {
            let canonical = sesa_platform::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            // sesa-gui would open a window: never started here.
            let version = if name == "sesa-gui" {
                #[cfg(windows)]
                let v = super::win::file_version(&canonical);
                #[cfg(not(windows))]
                let v = None;
                v
            } else {
                run_cmd(&p, &["--version"])
                    .await
                    .filter(|o| o.ok)
                    .and_then(|o| parse_version_output(&o.stdout))
            };
            found.push(BinInfo { path: p, canonical, version, fingerprint: None });
        }
        let distinct = {
            let mut c: Vec<&PathBuf> = found.iter().map(|b| &b.canonical).collect();
            c.sort();
            c.dedup();
            c.len()
        };
        if distinct > 1 {
            for b in &mut found {
                b.fingerprint = fingerprint(&b.canonical);
            }
        }
        let first_version = found.first().and_then(|b| b.version.clone());
        let check = analyze_binary(name, &found);
        #[cfg(windows)]
        let check = if name == "sesa-gui" {
            super::win::gui_version_check(
                check,
                first_version.as_deref(),
                &sesa_core::version::current(),
            )
        } else {
            check
        };
        reports.push(BinReport { name, check, first_version });
    }
    reports
}

/// Decides about the executables of one name. Several copies are fine if they are the same
/// build; an earlier one that differs shadows the later (usually newer) one.
pub fn analyze_binary(name: &str, found: &[BinInfo]) -> Check {
    let id = format!("bin.{name}");
    let Some(first) = found.first() else {
        let c = if name == "sesa" {
            Check::warn(&id, "`sesa` is not in PATH")
        } else {
            Check::info(&id, format!("`{name}` is not in PATH"))
        };
        return c.detail("only matters for what starts it by name (autostart, the CLI)").fix(
            if cfg!(windows) {
                "repair or reinstall the sesa MSI, which adds its folder to PATH"
            } else if name == "sesa-gui" {
                "install the sesa-gui package, or set `[approver] gui_path`"
            } else {
                "install sesa (package or `scripts/install.sh`) and put its directory into PATH"
            },
        );
    };
    let ver = |b: &BinInfo| b.version.clone().unwrap_or_else(|| "unknown version".to_owned());
    let mut detail = Vec::new();
    for (i, b) in found.iter().enumerate() {
        let mut l = format!(
            "{}{} ({})",
            if i == 0 { "runs: " } else { "also: " },
            b.path.display(),
            ver(b)
        );
        if b.canonical != b.path {
            let _ = write!(l, " -> {}", b.canonical.display());
            if b.canonical.parent() != b.path.parent() {
                l.push_str(" [symlink into another directory]");
            }
        }
        detail.push(l);
    }
    let differs = |a: &BinInfo, b: &BinInfo| {
        if a.canonical == b.canonical {
            return false;
        }
        match (&a.version, &b.version) {
            (Some(x), Some(y)) => x != y,
            _ => a.fingerprint != b.fingerprint,
        }
    };
    let shadowed: Vec<&BinInfo> = found.iter().skip(1).filter(|b| differs(first, b)).collect();
    if shadowed.is_empty() {
        let mut c = Check::ok(&id, format!("{} ({})", first.path.display(), ver(first)))
            .detail(detail.join("\n"));
        if found.iter().any(|b| b.canonical != b.path && b.canonical.parent() != b.path.parent()) {
            c.status = Status::Info;
        }
        return c;
    }
    let old = shadowed[0];
    Check::warn(
        &id,
        format!(
            "{} ({}) shadows {} ({})",
            first.path.display(),
            ver(first),
            old.path.display(),
            ver(old)
        ),
    )
    .detail(detail.join("\n"))
    .fix(format!(
        "keep one copy: remove or update {} (or reorder PATH); `hash -r` afterwards",
        first.path.display()
    ))
}

// ---- systemd ----

/// What `systemctl --user show sesad.service` says.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnitState {
    /// `LoadState`.
    pub load: String,
    /// `UnitFileState`.
    pub file_state: String,
    /// `ActiveState`.
    pub active: String,
    /// `FragmentPath`, the unit file in use.
    pub fragment: Option<PathBuf>,
}

/// Parses the `key=value` output of `systemctl show`.
pub fn parse_systemctl_show(out: &str) -> UnitState {
    let mut u = UnitState::default();
    for l in out.lines() {
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        match k {
            "LoadState" => v.clone_into(&mut u.load),
            "UnitFileState" => v.clone_into(&mut u.file_state),
            "ActiveState" => v.clone_into(&mut u.active),
            "FragmentPath" if !v.is_empty() => u.fragment = Some(PathBuf::from(v)),
            _ => {}
        }
    }
    u
}

/// Sandbox directives of a unit file that hide `/proc/<pid>` of the clients from a user unit.
pub fn sandbox_directives(unit: &str) -> Vec<String> {
    const BAD: [&str; 8] = [
        "PrivateTmp",
        "ProtectHome",
        "ProtectSystem",
        "ReadWritePaths",
        "ReadOnlyPaths",
        "PrivateDevices",
        "ProtectProc",
        "PrivateUsers",
    ];
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            let on = !matches!(v.trim(), "" | "no" | "false" | "0" | "off");
            (BAD.contains(&k.trim()) && on).then(|| l.to_owned())
        })
        .collect()
}

/// The unit against what the daemon reports (`daemon_unit`: the unit it runs in).
pub fn unit_check(
    u: &UnitState,
    daemon_unit: Option<&str>,
    daemon_running: bool,
    sandbox: &[String],
) -> Check {
    let id = "systemd.unit";
    if u.load != "loaded" {
        return Check::info(id, "no systemd user unit `sesad.service` installed")
            .detail(if daemon_running {
                "the daemon was started by hand or by autostart: it does not come back after a reboot"
            } else {
                ""
            })
            .fix("Debian package: /usr/lib/systemd/user/sesad.service; otherwise `mkdir -p ~/.config/systemd/user && cp contrib/systemd/sesad.service ~/.config/systemd/user/ && systemctl --user daemon-reload`");
    }
    if !sandbox.is_empty() {
        return Check::fail(id, "the unit is sandboxed: sesad cannot inspect its clients")
            .detail(sandbox.join("; "))
            .fix("remove these lines (or use the unit of sesa 0.2.7+): `systemctl --user edit --full sesad.service`, then `systemctl --user daemon-reload && systemctl --user restart sesad`");
    }
    if !unit_enabled(u) {
        return Check::warn(
            id,
            format!("sesad.service is installed but not enabled ({})", u.file_state),
        )
        .fix("`systemctl --user enable --now sesad.service`");
    }
    if daemon_running && daemon_unit != Some("sesad.service") {
        return Check::warn(
            id,
            "sesad.service is enabled but the running daemon was started another way",
        )
        .detail("it does not restart on failure and may collide with the unit at the next login")
        .fix("`sesa daemon stop && systemctl --user start sesad.service` (locks all accounts)");
    }
    if u.active != "active" && !daemon_running {
        return Check::warn(id, format!("sesad.service is enabled but {}", u.active))
            .fix("`systemctl --user start sesad.service`; `journalctl --user -u sesad` shows why");
    }
    Check::ok(id, "sesad.service is enabled and the daemon runs in it")
}

/// Parses `loginctl show-user -p Linger`.
pub fn parse_linger(out: &str) -> Option<bool> {
    out.lines().find_map(|l| l.trim().strip_prefix("Linger=")).map(|v| v.trim() == "yes")
}

/// Without linger the user's systemd instance (and with it sesad) ends at the last logout.
pub fn linger_check(linger: Option<bool>, hub_mode: bool, user: &str) -> Check {
    let id = "systemd.linger";
    match linger {
        None => Check::info(id, "lingering could not be determined (no loginctl)"),
        Some(true) => Check::ok(id, "lingering is enabled: sesad survives logout and reboot"),
        Some(false) if hub_mode => Check::warn(
            id,
            "lingering is off: sesad stops at logout, a remote approver cannot reach this machine then",
        )
        .fix(format!("sudo loginctl enable-linger {user}")),
        Some(false) => Check::info(id, "lingering is off: sesad stops with your last session")
            .detail("only matters for a desktop that others approve for (hub mode)")
            .fix(format!("sudo loginctl enable-linger {user}")),
    }
}

/// `$USER`, else `#<uid>` (Windows: the account name, or `?`).
pub fn user_name() -> String {
    std::env::var("USER").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| {
        #[cfg(unix)]
        {
            format!("#{}", sesa_platform::user::current_uid())
        }
        #[cfg(windows)]
        sesa_platform::user::user_name().unwrap_or_else(|| "?".to_owned())
    })
}

/// Checks of the systemd user unit and lingering.
pub async fn systemd(
    info: Option<&SelfCheckInfo>,
    hub_mode: bool,
    daemon_running: bool,
) -> Vec<Check> {
    // the logon task is the counterpart of the unit; there is no lingering
    #[cfg(windows)]
    if cfg!(windows) {
        return vec![super::win::logon_task(info).await];
    }
    let Some(u) = query_unit().await else {
        return vec![Check::info(
            "systemd.unit",
            "the systemd user instance cannot be queried (no systemctl, or not a login session)",
        )];
    };
    let sandbox = u
        .fragment
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map_or_default(|t| sandbox_directives(&t));
    let mut v = vec![unit_check(
        &u,
        info.and_then(|i| i.systemd_unit.as_deref()),
        daemon_running,
        &sandbox,
    )];
    v.push(linger_check(query_linger().await, hub_mode, &user_name()));
    v
}

/// `None` if `systemctl` cannot be run or fails.
pub async fn query_unit() -> Option<UnitState> {
    let show = run_cmd(
        "systemctl",
        &[
            "--user",
            "show",
            "sesad.service",
            "-p",
            "LoadState",
            "-p",
            "UnitFileState",
            "-p",
            "ActiveState",
            "-p",
            "FragmentPath",
        ],
    )
    .await
    .filter(|o| o.ok)?;
    Some(parse_systemctl_show(&show.stdout))
}

/// `None` if `loginctl` cannot say.
pub async fn query_linger() -> Option<bool> {
    let uid = sesa_platform::user::current_uid().to_string();
    run_cmd("loginctl", &["show-user", &uid, "-p", "Linger"])
        .await
        .filter(|o| o.ok)
        .and_then(|o| parse_linger(&o.stdout))
}

/// Whether the unit starts without being started by hand.
pub fn unit_enabled(u: &UnitState) -> bool {
    matches!(u.file_state.as_str(), "enabled" | "enabled-runtime" | "linked" | "static" | "alias")
}

// ---- polkit ----

/// State of the sesa polkit action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkAction {
    /// polkit is not installed.
    NoPolkit,
    /// polkit runs but the action file is not installed.
    Missing,
    /// The action is registered.
    Present,
}

/// Evaluates the probed polkit facts; checked only if polkit is a presence method.
pub fn polkit_check(
    wanted: bool,
    action: PkAction,
    has_ttyagent: bool,
    has_pkcheck: bool,
) -> Vec<Check> {
    if !wanted {
        return vec![Check::info(
            "polkit.action",
            "polkit is not among [approver] methods (not checked)",
        )];
    }
    let mut v = Vec::new();
    v.push(match action {
        PkAction::Present => Check::ok("polkit.action", "the polkit policy org.sesa.quick-unlock is installed"),
        PkAction::NoPolkit => Check::warn("polkit.action", "polkit is not installed (no pkaction)")
            .detail("the presence check by polkit cannot work; PIN and password still do")
            .fix("`sudo apt install polkitd pkexec`, or remove \"polkit\" from [approver] methods"),
        PkAction::Missing => Check::warn("polkit.action", "the polkit policy org.sesa.quick-unlock is missing")
            .detail("the Debian package installs it; a `~/bin` install does not")
            .fix("`sudo install -m 0644 assets/polkit/org.sesa.quick-unlock.policy /usr/share/polkit-1/actions/` (or install the sesa package)"),
    });
    if action != PkAction::NoPolkit {
        if !has_pkcheck {
            v.push(
                Check::warn("polkit.pkcheck", "`pkcheck` is not installed")
                    .fix("`sudo apt install polkitd`"),
            );
        }
        v.push(if has_ttyagent {
            Check::ok(
                "polkit.agent",
                "`pkttyagent` is installed: the password prompt works over ssh",
            )
        } else {
            Check::warn(
                "polkit.agent",
                "`pkttyagent` is missing: over ssh polkit has no agent to ask for the password",
            )
            .fix("`sudo apt install pkexec` (or use the master password: `sesa login <account>`)")
        });
    }
    v
}

/// Probes polkit and evaluates the result.
pub async fn polkit(methods: &[PresenceMethod], path: Option<&str>) -> Vec<Check> {
    // no polkit; the Windows presence check is covered by `approver.hello`
    if cfg!(any(windows, target_os = "macos")) {
        return Vec::new();
    }
    let wanted = methods.contains(&PresenceMethod::Polkit);
    let action = if wanted {
        match run_cmd("pkaction", &["--action-id", "org.sesa.quick-unlock"]).await {
            None => PkAction::NoPolkit,
            Some(o) if o.ok => PkAction::Present,
            Some(_) => PkAction::Missing,
        }
    } else {
        PkAction::Present
    };
    let has =
        |n: &str| !find_in_path(n, path).is_empty() || Path::new("/usr/bin").join(n).is_file();
    polkit_check(wanted, action, has("pkttyagent"), has("pkcheck"))
}

// ---- GUI and tray ----

/// A running `sesa-gui` of this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuiProc {
    /// Process id.
    pub pid: u32,
    /// Target of `/proc/<pid>/exe` without the ` (deleted)` suffix.
    pub exe: String,
    /// The binary was replaced or removed while the process runs.
    pub deleted: bool,
}

/// Running `sesa-gui` processes, read from `/proc`.
pub fn gui_processes() -> Vec<GuiProc> {
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    #[cfg(unix)]
    let me = sesa_platform::user::current_uid();
    let mut v = Vec::new();
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let dir = e.path();
        #[cfg(unix)]
        if std::fs::metadata(&dir).map(|m| std::os::unix::fs::MetadataExt::uid(&m)).ok() != Some(me)
        {
            continue;
        }
        let comm = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        if comm.trim() != "sesa-gui" {
            continue;
        }
        if let Ok(l) = std::fs::read_link(dir.join("exe")) {
            let (exe, deleted) = split_deleted(&l.to_string_lossy());
            v.push(GuiProc { pid, exe, deleted });
        }
    }
    v
}

/// Trust rule: the daemon accepts only the `sesa-gui` it finds at one of `candidates`.
pub fn gui_binary_check(candidates: &[PathBuf], usable: &[bool], graphical: bool) -> Check {
    let id = "gui.binary";
    if usable.iter().any(|u| *u) {
        let p = candidates
            .iter()
            .zip(usable)
            .find(|(_, u)| **u)
            .map_or_default(|(c, _)| c.display().to_string());
        return Check::ok(id, format!("sesa-gui is installed where the daemon trusts it: {p}"));
    }
    let list = if candidates.is_empty() {
        "(none: the daemon's own directory is unknown)".to_owned()
    } else {
        candidates.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", ")
    };
    let c = if graphical {
        Check::warn(
            id,
            "no sesa-gui where the daemon trusts it: the GUI is not accepted as approver",
        )
    } else {
        Check::info(id, "no sesa-gui next to the daemon (fine on a machine without a desktop)")
    };
    let fix = if cfg!(target_os = "macos") {
        "install sesa.app into /Applications, or set `[approver] gui_path`"
    } else {
        "install sesa-gui next to sesad (package or `scripts/install.sh`), or set `[approver] gui_path`"
    };
    c.detail(format!("checked: {list}")).fix(fix)
}

/// A running GUI that executes a replaced file, or one the daemon would not trust.
pub fn gui_running_check(procs: &[GuiProc], candidates: &[PathBuf]) -> Check {
    let id = "gui.running";
    if procs.is_empty() {
        return Check::info(id, "sesa-gui is not running");
    }
    if let Some(p) = procs.iter().find(|p| p.deleted) {
        return Check::warn(
            id,
            format!("sesa-gui (pid {}) still runs a binary that was replaced by an update", p.pid),
        )
        .detail(format!("it runs the old {}", p.exe))
        .fix("restart the GUI: Quit in the tray menu or `pkill -x sesa-gui`, then start it again");
    }
    let cands: Vec<PathBuf> =
        candidates.iter().filter_map(|c| sesa_platform::fs::canonicalize(c).ok()).collect();
    if !cands.is_empty()
        && let Some(p) = procs.iter().find(|p| !cands.iter().any(|c| c == Path::new(&p.exe)))
    {
        return Check::warn(
            id,
            format!(
                "sesa-gui (pid {}) runs from {}, not from the path the daemon trusts",
                p.pid, p.exe
            ),
        )
        .detail("the daemon then treats it as an ordinary client (presence check)")
        .fix("start the sesa-gui that is installed next to sesad, or set `[approver] gui_path`");
    }
    Check::ok(id, format!("sesa-gui is running (pid {})", procs[0].pid))
}

/// `busctl --user list` / the `gdbus` answer: is the tray watcher on the session bus?
pub fn has_watcher(busctl_list: &str) -> bool {
    busctl_list
        .lines()
        .any(|l| l.split_whitespace().next() == Some("org.kde.StatusNotifierWatcher"))
}

/// Parses the boolean of a `NameHasOwner` reply.
pub fn parse_name_has_owner(out: &str) -> Option<bool> {
    let o = out.trim();
    if o.contains("true") {
        Some(true)
    } else if o.contains("false") {
        Some(false)
    } else {
        None
    }
}

/// Without a tray host the GUI icon is invisible.
pub fn tray_check(graphical: bool, watcher: Option<bool>) -> Check {
    let id = "gui.tray";
    if !graphical {
        return Check::info(id, "no graphical session: the tray icon is not checked");
    }
    match watcher {
        Some(true) => Check::ok(id, "a tray host (StatusNotifierWatcher) is on the session bus"),
        Some(false) => Check::warn(
            id,
            "no tray host on the session bus: the sesa-gui tray icon will not appear",
        )
        .detail("GNOME has none by default; the window and notifications still work")
        .fix("`sudo apt install gnome-shell-extension-appindicator`, then enable it (Extensions app) and log in again"),
        None => Check::info(id, "the session bus could not be queried (no busctl/gdbus)"),
    }
}

/// Checks of running GUI processes, autostart and tray.
pub async fn gui(
    paths: &Resolved,
    info: Option<&SelfCheckInfo>,
    daemon: Option<&Daemon>,
    path: Option<&str>,
) -> Vec<Check> {
    // no tray host or desktop entries there, and no `/proc` to inspect a running GUI
    #[cfg(windows)]
    if cfg!(windows) {
        return vec![super::win::gui_binary(&gui_candidates(paths, info, daemon, path))];
    }
    let graphical = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    // macOS: no `/proc`, tray host or desktop entries to inspect
    if cfg!(target_os = "macos") {
        let candidates = gui_candidates(paths, info, daemon, path);
        let usable: Vec<bool> = candidates.iter().map(|c| is_executable(c)).collect();
        return vec![gui_binary_check(&candidates, &usable, true)];
    }
    let candidates = gui_candidates(paths, info, daemon, path);
    let usable: Vec<bool> = candidates.iter().map(|c| is_executable(c)).collect();
    let mut v = vec![
        gui_binary_check(&candidates, &usable, graphical),
        gui_running_check(&gui_processes(), &candidates),
    ];
    let watcher = if graphical { tray_watcher().await } else { None };
    v.push(tray_check(graphical, watcher));
    v.push(desktop_entry_check(
        &user_desktop_entries(),
        Path::new(SYSTEM_DESKTOP_ENTRY).exists(),
        path,
    ));
    v
}

/// The desktop entry of the Debian package `sesa-gui`.
pub const SYSTEM_DESKTOP_ENTRY: &str = "/usr/share/applications/sesa-gui.desktop";

/// The program a desktop entry starts: the first word of its `Exec=` line.
pub fn desktop_exec(content: &str) -> Option<String> {
    content
        .lines()
        .find_map(|l| l.trim().strip_prefix("Exec="))
        .and_then(|e| e.split_whitespace().next())
        .map(|s| s.trim_matches('"').to_string())
}

/// sesa entries of this user (menu and autostart): `(file, content)`. A user entry shadows the
/// package's entry of the same name.
fn user_desktop_entries() -> Vec<(PathBuf, String)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".config")));
    let dirs = [data.map(|d| d.join("applications")), config.map(|c| c.join("autostart"))];
    let mut v = Vec::new();
    for d in dirs.into_iter().flatten() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("sesa") && name.ends_with(".desktop")) {
                continue;
            }
            if let Ok(c) = std::fs::read_to_string(e.path()) {
                v.push((e.path(), c));
            }
        }
    }
    v.sort();
    v
}

/// Menu/autostart entries of `sesa-gui`: a user entry whose program is gone (left behind by
/// `scripts/install.sh --desktop` after a switch to the Debian package) hides the GUI from the
/// application menu, as desktops skip entries they cannot start.
pub fn desktop_entry_check(
    user: &[(PathBuf, String)],
    system_entry: bool,
    path: Option<&str>,
) -> Check {
    let id = "gui.desktop";
    let broken: Vec<(&PathBuf, String)> = user
        .iter()
        .filter_map(|(f, c)| desktop_exec(c).map(|e| (f, e)))
        .filter(|(_, e)| e.ends_with("sesa-gui"))
        .filter(|(_, e)| {
            if e.contains('/') { !Path::new(e).is_file() } else { find_in_path(e, path).is_empty() }
        })
        .collect();
    if let Some((f, e)) = broken.first() {
        let mut c = Check::warn(
            id,
            format!("the desktop entry {} starts {e}, which does not exist", f.display()),
        );
        if system_entry {
            c = c.detail(format!(
                "it hides the menu entry of the sesa-gui package ({SYSTEM_DESKTOP_ENTRY})"
            ));
        }
        let files: Vec<String> = broken.iter().map(|(f, _)| f.display().to_string()).collect();
        return c.fix(format!("rm {}", files.join(" ")));
    }
    if system_entry || !user.is_empty() {
        Check::ok(id, "the menu entry of sesa-gui starts an existing binary")
    } else {
        Check::info(id, "no menu entry for sesa-gui")
            .fix("install the sesa-gui package or run `scripts/install.sh --desktop`")
    }
}

/// Where the daemon looks for `sesa-gui`: what it reports, else `[approver] gui_path`, else
/// next to its binary (macOS: also the installed app).
fn gui_candidates(
    paths: &Resolved,
    info: Option<&SelfCheckInfo>,
    daemon: Option<&Daemon>,
    path: Option<&str>,
) -> Vec<PathBuf> {
    if let Some(i) = info.filter(|i| !i.gui_candidates.is_empty()) {
        return i.gui_candidates.iter().map(PathBuf::from).collect();
    }
    if let Some(p) = paths.config.as_ref().and_then(|c| c.approver.gui_path.clone()) {
        return vec![p];
    }
    let next_to = |p: PathBuf| {
        p.parent().map(|d| d.join(format!("sesa-gui{}", std::env::consts::EXE_SUFFIX)))
    };
    let mut found: Vec<PathBuf> = daemon
        .and_then(|d| d.client.daemon_pid())
        .and_then(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).ok())
        .and_then(|l| next_to(PathBuf::from(split_deleted(&l.to_string_lossy()).0)))
        .or_else(|| {
            let sesad = find_in_path("sesad", path).into_iter().next()?;
            // macOS: a symlink into the app bundle stands for the program in it
            let sesad = if cfg!(target_os = "macos") {
                sesad.canonicalize().unwrap_or(sesad)
            } else {
                sesad
            };
            next_to(sesad)
        })
        // Windows has no `/proc`: the programs are installed into one folder
        .or_else(|| {
            cfg!(windows).then(std::env::current_exe).and_then(Result::ok).and_then(next_to)
        })
        .into_iter()
        .collect();
    if cfg!(target_os = "macos") {
        for app in sesa_platform::app_bundle::installed_guis() {
            if !found.contains(&app) {
                found.push(app);
            }
        }
    }
    found
}

/// Asks `busctl`, falling back to `gdbus`.
async fn tray_watcher() -> Option<bool> {
    if let Some(o) = run_cmd("busctl", &["--user", "--no-pager", "list"]).await.filter(|o| o.ok) {
        return Some(has_watcher(&o.stdout));
    }
    let o = run_cmd(
        "gdbus",
        &[
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            "org.kde.StatusNotifierWatcher",
        ],
    )
    .await
    .filter(|o| o.ok)?;
    parse_name_has_owner(&o.stdout)
}

/// Splits the target of `/proc/<pid>/exe` into the path and whether the file was replaced.
pub fn split_deleted(link: &str) -> (String, bool) {
    match link.strip_suffix(" (deleted)") {
        Some(p) => (p.to_owned(), true),
        None => (link.to_owned(), false),
    }
}
