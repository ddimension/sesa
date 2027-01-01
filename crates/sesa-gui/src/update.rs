//! Update notification and, on Windows, the installation of a signed update (ADR 0041).

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Serialize;
use sesa_client::update;
use sesa_core::version;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_notification::NotificationExt;

use crate::core::Core;

/// Delay of the first check after start.
const FIRST_CHECK: Duration = Duration::from_secs(30);
/// Time between successful checks.
const INTERVAL: Duration = Duration::from_hours(24);
/// Time until the next attempt after a failed check.
const RETRY: Duration = Duration::from_secs(3600);
/// How often the loop looks whether a check is due (and whether it is allowed again).
const TICK: Duration = Duration::from_secs(60);
/// Most lines of release notes shown.
const NOTES_LINES: usize = 12;
/// Most characters of release notes shown.
const NOTES_CHARS: usize = 900;

/// Checks after start and then daily, for as long as the app runs.
pub async fn run(app: AppHandle, core: Arc<Core>) {
    tokio::time::sleep(FIRST_CHECK).await;
    // Wall clock: the day includes the time the computer was suspended.
    let mut due = SystemTime::now();
    loop {
        if SystemTime::now() >= due && update::enabled(&core.paths.config_file) {
            let wait = match update::fetch_latest().await {
                Ok(release) => {
                    record(&app, &core.paths.state_dir, release);
                    INTERVAL
                }
                Err(e) => {
                    if std::env::var("SESA_LOG").is_ok_and(|v| v.contains("debug")) {
                        eprintln!("sesa-gui: update check failed: {e}");
                    }
                    RETRY
                }
            };
            due = SystemTime::now() + wait;
        }
        tokio::time::sleep(TICK).await;
    }
}

/// Remembers the release and announces a newer version once.
fn record(app: &AppHandle, state_dir: &Path, release: update::Release) {
    let mut state = update::load_state(state_dir);
    let announce = version::is_newer(&release.version, &version::current())
        && state.notified.as_deref() != Some(release.version.as_str());
    if announce {
        // Best effort, like the other notifications.
        let _ = app
            .notification()
            .builder()
            .title("sesa update available")
            .body(format!("sesa {} is available. See the Status page.", release.version))
            .show();
        state.notified = Some(release.version.clone());
    }
    state.latest = Some(release.version);
    state.notes = release.notes;
    if let Err(e) = update::save_state(state_dir, &state) {
        eprintln!("sesa-gui: cannot write the update state: {e}");
    }
}

/// What the banner of the Status page shows.
#[derive(Debug, Serialize)]
pub struct UpdateInfo {
    /// Version of the available release.
    pub version: String,
    /// Version of this GUI.
    pub current: String,
    /// Excerpt of the release notes.
    pub notes: String,
    /// Release page.
    pub url: String,
    /// How this copy was installed: `msi` (one-click update), `windows`, `macos`, `deb`,
    /// `rpm`, `appimage` or `other`.
    pub install: &'static str,
}

/// First lines of the release notes.
#[must_use]
pub fn excerpt(notes: &str) -> String {
    let lines: Vec<&str> = notes.trim().lines().take(NOTES_LINES).collect();
    let text = lines.join("\n");
    let cut: String = text.chars().take(NOTES_CHARS).collect();
    if cut.len() < notes.trim().len() { format!("{cut} …") } else { cut }
}

/// How sesa-gui was installed, from its path, `$APPIMAGE` and the package databases.
#[cfg(not(windows))]
pub fn linux_install(appimage: bool, exe: &Path, exists: impl Fn(&str) -> bool) -> &'static str {
    if appimage {
        "appimage"
    } else if !exe.starts_with("/usr/bin") {
        "other"
    } else if exists("/var/lib/dpkg/info/sesa-gui.list") {
        "deb"
    } else if exists("/usr/lib/sysimage/rpm") || exists("/var/lib/rpm/rpmdb.sqlite") {
        "rpm"
    } else {
        "other"
    }
}

/// How this copy was installed, see [`UpdateInfo::install`].
#[cfg(target_os = "macos")]
const fn install_kind() -> &'static str {
    "macos"
}

/// How this copy was installed, see [`UpdateInfo::install`].
#[cfg(not(target_os = "macos"))]
fn install_kind() -> &'static str {
    let exe = std::env::current_exe().unwrap_or_default();
    #[cfg(windows)]
    {
        // Only the MSI installs there; a copy from the zip is not replaced by it.
        let installed = std::env::var_os("ProgramFiles")
            .is_some_and(|p| exe.parent() == Some(&Path::new(&p).join("sesa")));
        if installed { "msi" } else { "windows" }
    }
    #[cfg(not(windows))]
    {
        linux_install(std::env::var_os("APPIMAGE").is_some(), &exe, |p| Path::new(p).exists())
    }
}

/// The newer release to announce, if any.
#[must_use]
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn update_info(core: State<'_, Arc<Core>>) -> Option<UpdateInfo> {
    let current = version::current();
    let release = update::available(&core.paths.config_file, &core.paths.state_dir, &current)?;
    Some(UpdateInfo {
        url: format!("https://github.com/ddimension/sesa/releases/tag/v{}", release.version),
        notes: excerpt(&release.notes),
        version: release.version,
        current,
        install: install_kind(),
    })
}

/// Downloads the MSI of the latest release, verifies its signature and starts it; the GUI exits
/// and the installer starts it again. Returns only on failure.
///
/// # Errors
/// Not the dashboard window, one-click updates not available, or download, check or start fails.
#[tauri::command]
pub async fn update_install(
    window: WebviewWindow,
    core: State<'_, Arc<Core>>,
) -> Result<(), String> {
    // The approval window shows agent-controlled text and has no business installing programs.
    if window.label() != "dashboard" {
        return Err("only the dashboard can install updates".to_owned());
    }
    if !update::enabled(&core.paths.config_file) || install_kind() != "msi" {
        return Err("one-click updates are not available here".to_owned());
    }
    #[cfg(windows)]
    {
        use tauri::Manager;
        use tauri_plugin_updater::UpdaterExt;
        let err = |e: tauri_plugin_updater::Error| format!("update failed: {e}");
        let updater = window
            .app_handle()
            .updater_builder()
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(err)?;
        let release = updater.check().await.map_err(err)?.ok_or("there is no newer version")?;
        // On success the plugin starts msiexec and ends this process.
        release.download_and_install(|_, _| {}, || {}).await.map_err(err)
    }
    #[cfg(not(windows))]
    Err("one-click updates are not available here".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpts_are_bounded() {
        assert_eq!(excerpt("a\nb\n"), "a\nb");
        let long = "x\n".repeat(100);
        assert_eq!(excerpt(&long).lines().count(), NOTES_LINES);
        assert!(excerpt(&long).ends_with('…'));
        assert!(excerpt(&"ä".repeat(5000)).chars().count() <= NOTES_CHARS + 2);
    }

    #[cfg(not(windows))]
    #[test]
    fn detects_the_kind_of_installation() {
        let dpkg = |p: &str| p == "/var/lib/dpkg/info/sesa-gui.list";
        let rpm = |p: &str| p == "/usr/lib/sysimage/rpm";
        let exe = Path::new("/usr/bin/sesa-gui");
        assert_eq!(linux_install(true, exe, dpkg), "appimage");
        assert_eq!(linux_install(false, exe, dpkg), "deb");
        assert_eq!(linux_install(false, exe, rpm), "rpm");
        assert_eq!(linux_install(false, exe, |_| false), "other");
        assert_eq!(linux_install(false, Path::new("/home/u/bin/sesa-gui"), dpkg), "other");
    }
}
