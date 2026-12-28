//! GUI on demand: when an approval becomes pending and no approver client listens, the daemon
//! starts `sesa-gui` once (backoff [`BACKOFF`]) if a graphical session is available.
//!
//! "Graphical session" means `WAYLAND_DISPLAY` or `DISPLAY` is set in the daemon's own
//! environment. A daemon autostarted by `sesa` from a terminal inherits that environment; a
//! daemon started by systemd or at boot usually has none and never launches the GUI.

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
    /// True while the previously launched GUI process is still alive.
    fn is_running(&self) -> bool;
}

/// Launches `sesa-gui` found next to the daemon binary, else in `PATH`.
#[derive(Default)]
pub struct ProcessLauncher {
    /// Last started process.
    child: Mutex<Option<Child>>,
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

impl GuiLauncher for ProcessLauncher {
    fn launch(&self) -> std::io::Result<()> {
        let exe = find_gui(std::env::current_exe().ok(), std::env::var("PATH").ok().as_deref())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "sesa-gui not found")
            })?;
        let mut cmd = Command::new(exe);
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

    fn is_running(&self) -> bool {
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

/// True if `WAYLAND_DISPLAY` or `DISPLAY` is set (non-empty) in the environment.
#[cfg(not(windows))]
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
            Ok(Event::NewApprovalRequest { .. } | Event::UnlockNeeded { .. }) => {
                let enabled = inner.cfg().gui.autostart_on_approval;
                inner.gui.on_pending(enabled, Instant::now());
            }
            // An approval on an attached hub (ADR 0028) needs the GUI as well.
            Ok(Event::Hub { event, .. }) if matches!(*event, Event::NewApprovalRequest { .. }) => {
                let enabled = inner.cfg().gui.autostart_on_approval;
                inner.gui.on_pending(enabled, Instant::now());
            }
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => break,
        }
    }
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
