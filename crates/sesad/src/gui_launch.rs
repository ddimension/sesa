//! GUI on demand: when an approval becomes pending and no approver client listens, the daemon
//! starts `sesa-gui` once (backoff [`BACKOFF`]) if a graphical session is available.
//!
//! "Graphical session" means `WAYLAND_DISPLAY` or `DISPLAY` is set in the daemon's own
//! environment. A daemon autostarted by `sesa` from a terminal inherits that environment; a
//! daemon started by systemd or at boot usually has none and never launches the GUI.
//! macOS: the daemon runs in the Aqua session, and the app is opened through `open`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sesa_ipc::proto::Event;
use tokio::sync::broadcast::error::RecvError;

use crate::Inner;

/// Minimum time between two launch attempts.
pub const BACKOFF: Duration = Duration::from_secs(30);

/// Starts the GUI process (faked in tests).
pub trait GuiLauncher: Send + Sync {
    /// Starts `sesa-gui`. Returns an error when it cannot be found or started.
    ///
    /// # Errors
    ///
    /// If the GUI binary cannot be found or started.
    fn launch(&self) -> std::io::Result<()>;
    /// True while the previously launched GUI process is still alive. macOS: also while any
    /// process of this user runs the installed GUI.
    fn is_running(&self) -> bool;
    /// The trusted GUI executables (`[approver] gui_path`), for [`GuiLauncher::is_running`].
    /// Used on macOS only.
    fn set_gui_paths(&self, _paths: Vec<PathBuf>) {}
}

/// Launches `sesa-gui` found next to the daemon binary, else in `PATH`.
#[derive(Default)]
pub struct ProcessLauncher {
    /// Last started process.
    child: Mutex<Option<Child>>,
    /// Trusted GUI executables.
    #[cfg(target_os = "macos")]
    gui_paths: Mutex<Vec<PathBuf>>,
}

impl std::fmt::Debug for ProcessLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessLauncher").finish_non_exhaustive()
    }
}

impl ProcessLauncher {
    /// A launcher that has not started a process yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// File name of the GUI (`sesa-gui`, `sesa-gui.exe`).
pub(crate) fn gui_name() -> String {
    format!("sesa-gui{}", std::env::consts::EXE_SUFFIX)
}

/// The `.app` directory that holds `exe` as `<name>.app/Contents/MacOS/<program>`.
#[cfg(any(target_os = "macos", test))]
fn app_bundle_of(exe: &std::path::Path) -> Option<&std::path::Path> {
    let macos = exe.parent().filter(|d| d.ends_with("Contents/MacOS"))?;
    macos.parent()?.parent().filter(|a| a.extension().is_some_and(|e| e == "app"))
}

/// `sesa-gui` next to `current_exe`, else the first match in `path`.
#[must_use]
pub fn find_gui(current_exe: Option<PathBuf>, path: Option<&str>) -> Option<PathBuf> {
    let name = gui_name();
    let next_to =
        current_exe.and_then(|e| e.parent().map(|d| d.join(&name))).filter(|p| p.is_file());
    next_to.or_else(|| {
        std::env::split_paths(path?)
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
    })
}

/// The command that starts the GUI.
#[cfg(not(target_os = "macos"))]
fn gui_command() -> std::io::Result<Command> {
    find_gui(std::env::current_exe().ok(), std::env::var("PATH").ok().as_deref())
        .map(Command::new)
        .ok_or_else(not_found)
}

/// macOS: an app bundle is opened through Launch Services (`open`), so that the GUI runs as the
/// application (one instance, own Info.plist) and not as a child of the daemon. `-g` leaves the
/// program the user works in in front; `--background` shows no dashboard.
#[cfg(target_os = "macos")]
fn gui_command() -> std::io::Result<Command> {
    let exe = std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e));
    let gui = find_gui(exe, std::env::var("PATH").ok().as_deref())
        .or_else(|| sesa_platform::app_bundle::installed_guis().into_iter().find(|p| p.is_file()))
        .ok_or_else(not_found)?;
    let gui = gui.canonicalize().unwrap_or(gui);
    let Some(app) = app_bundle_of(&gui) else {
        return Ok(Command::new(gui));
    };
    let mut cmd = Command::new("/usr/bin/open");
    cmd.arg("-g").arg("-a").arg(app).args(["--args", "--background"]);
    Ok(cmd)
}

/// No GUI is installed.
fn not_found() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, "sesa-gui not found")
}

impl GuiLauncher for ProcessLauncher {
    fn launch(&self) -> std::io::Result<()> {
        let mut cmd = gui_command()?;
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // not stopped by what stops the daemon
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{
                CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS,
            };
            std::os::windows::process::CommandExt::creation_flags(
                &mut cmd,
                CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
            );
        }
        let child = sesa_platform::process::spawning(|| cmd.spawn())?;
        *self.child.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(child);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn set_gui_paths(&self, paths: Vec<PathBuf>) {
        *self.gui_paths.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = paths;
    }

    fn is_running(&self) -> bool {
        if self.child_alive() {
            return true;
        }
        // The child was `open`, which exits at once. A running app must not be opened again:
        // macOS sends it a Reopen, and it brings a window up.
        #[cfg(target_os = "macos")]
        {
            let mut paths =
                self.gui_paths.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            // what `open` starts, also with another `gui_path`
            paths.extend(sesa_platform::app_bundle::installed_guis());
            if crate::presence::mac::runs_any(&paths, sesa_platform::user::current_uid()) {
                tracing::debug!("the GUI runs but is not connected");
                return true;
            }
        }
        false
    }
}

impl ProcessLauncher {
    /// True while the started process is alive; reaps it once it ended.
    fn child_alive(&self) -> bool {
        let mut g = self.child.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match g.as_mut() {
            Some(c) => {
                if let Ok(None) = c.try_wait() {
                    true
                } else {
                    *g = None; // reaped
                    false
                }
            }
            None => false,
        }
    }
}

/// Windows: the daemon runs in an interactive session (not the services session 0).
#[cfg(windows)]
#[must_use]
pub fn graphical_session() -> bool {
    crate::presence::own_session_id().is_some_and(|s| s != 0)
}

/// macOS: the daemon belongs to the graphical (Aqua) login session, not to an ssh login or a
/// background job. launchd knows; the X11 variables of Linux are not set there.
#[cfg(target_os = "macos")]
#[must_use]
pub fn graphical_session() -> bool {
    sesa_platform::process::spawning(|| sesa_platform::launchd::launchctl(&["managername"]))
        .is_ok_and(|o| o.status.success() && o.stdout.trim_ascii() == b"Aqua")
}

/// True if `WAYLAND_DISPLAY` or `DISPLAY` is set (non-empty) in the environment.
#[cfg(not(any(windows, target_os = "macos")))]
#[must_use]
pub fn graphical_session() -> bool {
    ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// Decision state of the GUI autostart.
pub struct GuiOnDemand {
    /// Whether a graphical session exists.
    graphical: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Absent in hub mode.
    launcher: Option<Arc<dyn GuiLauncher>>,
    /// Listening approver clients.
    approvers: Arc<AtomicUsize>,
    /// For the backoff.
    last_launch: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for GuiOnDemand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiOnDemand").finish_non_exhaustive()
    }
}

/// Counts one connected, listening approver client while alive.
#[derive(Debug)]
pub struct ApproverWatch(Arc<AtomicUsize>);

impl Drop for ApproverWatch {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl GuiOnDemand {
    /// True if a GUI launcher is configured (a desktop daemon; hub mode is headless).
    pub fn has_launcher(&self) -> bool {
        self.launcher.is_some()
    }

    /// `graphical` tells whether a graphical session is available (default
    /// [`graphical_session`]).
    pub fn new(
        launcher: Option<Arc<dyn GuiLauncher>>,
        graphical: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        Self {
            graphical,
            launcher,
            approvers: Arc::new(AtomicUsize::new(0)),
            last_launch: Mutex::new(None),
        }
    }

    /// Tells the launcher the trusted GUI executables of the current configuration.
    fn set_gui_paths(&self, paths: Vec<PathBuf>) {
        if let Some(launcher) = &self.launcher {
            launcher.set_gui_paths(paths);
        }
    }

    /// Registers a listening approver (GUI, `sesa approve`) until the guard is dropped.
    pub fn watcher(&self) -> ApproverWatch {
        self.approvers.fetch_add(1, Ordering::SeqCst);
        ApproverWatch(self.approvers.clone())
    }

    /// Number of listening approvers.
    pub fn approver_count(&self) -> usize {
        self.approvers.load(Ordering::SeqCst)
    }

    /// Called when an approval became pending. Launches the GUI if enabled, a graphical
    /// session exists, nobody is listening, the last launch is older than [`BACKOFF`] (or its
    /// process is gone and the backoff elapsed). Returns true if a launch was attempted.
    pub fn on_pending(&self, enabled: bool, now: Instant) -> bool {
        let Some(launcher) = &self.launcher else {
            return false;
        };
        if !enabled || !(self.graphical)() || self.approver_count() > 0 {
            return false;
        }
        {
            let mut last =
                self.last_launch.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if launcher.is_running() {
                return false;
            }
            if last.is_some_and(|t| now.saturating_duration_since(t) < BACKOFF) {
                return false;
            }
            *last = Some(now);
        }
        match launcher.launch() {
            Ok(()) => {
                tracing::info!("approval pending without an approver client: started sesa-gui");
            }
            Err(e) => tracing::warn!("cannot start sesa-gui: {e}"),
        }
        true
    }
}

/// Event loop: reacts to new approval requests.
pub(crate) async fn run(inner: Arc<Inner>) {
    let mut rx = inner.events.subscribe();
    loop {
        match rx.recv().await {
            Ok(Event::NewApprovalRequest { .. } | Event::UnlockNeeded { .. }) => pending(&inner),
            // An approval on an attached hub (ADR 0028) needs the GUI as well.
            Ok(Event::Hub { event, .. }) if matches!(*event, Event::NewApprovalRequest { .. }) => {
                pending(&inner);
            }
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => break,
        }
    }
}

/// Something waits for an approver: start the GUI if needed.
fn pending(inner: &Inner) {
    let cfg = inner.cfg();
    inner.gui.set_gui_paths(crate::presence::default_gui_paths(&cfg.approver));
    inner.gui.on_pending(cfg.gui.autostart_on_approval, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[derive(Default)]
    struct Fake {
        launches: AtomicUsize,
        running: AtomicBool,
    }

    impl GuiLauncher for Fake {
        fn launch(&self) -> std::io::Result<()> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn is_running(&self) -> bool {
            self.running.load(Ordering::SeqCst)
        }
    }

    fn setup() -> (Arc<Fake>, GuiOnDemand) {
        let f = Arc::new(Fake::default());
        (f.clone(), GuiOnDemand::new(Some(f), Arc::new(|| true)))
    }

    #[test]
    fn launches_once_then_backs_off() {
        let (f, g) = setup();
        let t0 = Instant::now();
        assert!(g.on_pending(true, t0));
        assert!(!g.on_pending(true, t0 + Duration::from_secs(5)));
        assert!(!g.on_pending(true, t0 + Duration::from_secs(29)));
        assert!(g.on_pending(true, t0 + Duration::from_secs(31)));
        assert_eq!(f.launches.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn respects_switches_and_connected_approvers() {
        let (f, g) = setup();
        let t0 = Instant::now();
        assert!(!g.on_pending(false, t0), "disabled in config");
        let none = GuiOnDemand::new(Some(f.clone()), Arc::new(|| false));
        assert!(!none.on_pending(true, t0), "no graphical session");
        let w = g.watcher();
        assert_eq!(g.approver_count(), 1);
        assert!(!g.on_pending(true, t0), "approver connected");
        drop(w);
        assert_eq!(g.approver_count(), 0);
        assert!(g.on_pending(true, t0));
        assert_eq!(f.launches.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn running_gui_is_not_started_twice() {
        let (f, g) = setup();
        let t0 = Instant::now();
        f.running.store(true, Ordering::SeqCst);
        assert!(!g.on_pending(true, t0));
        assert_eq!(f.launches.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn no_launcher_means_disabled() {
        let g = GuiOnDemand::new(None, Arc::new(|| true));
        assert!(!g.on_pending(true, Instant::now()));
    }

    #[test]
    fn the_app_bundle_of_the_gui() {
        use std::path::Path;
        let gui = Path::new("/Applications/sesa.app/Contents/MacOS/sesa-gui");
        assert_eq!(app_bundle_of(gui), Some(Path::new("/Applications/sesa.app")));
        assert_eq!(app_bundle_of(Path::new("/usr/bin/sesa-gui")), None);
        assert_eq!(app_bundle_of(Path::new("/x/Contents/MacOS/sesa-gui")), None);
    }

    #[test]
    fn finds_gui_next_to_exe_before_path() {
        let d = std::env::temp_dir().join(format!("sesa-find-gui-{}", std::process::id()));
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join(gui_name()), b"").unwrap();
        std::fs::write(b.join(gui_name()), b"").unwrap();
        let found = find_gui(Some(a.join("sesad")), Some(&b.display().to_string()));
        assert_eq!(found, Some(a.join(gui_name())));
        let found = find_gui(Some(d.join("none/sesad")), Some(&b.display().to_string()));
        assert_eq!(found, Some(b.join(gui_name())));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
