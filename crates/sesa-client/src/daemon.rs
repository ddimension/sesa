//! Starting, finding and stopping the daemon: autostart for clients (`sesa`, `sesa mcp`,
//! `sesa run`, `sesa-gui`) and the helpers behind `sesa daemon start|stop|restart`.
//!
//! Autostart spawns `sesad --foreground` as a detached user daemon (new session via `setsid`
//! in a `pre_exec` hook, `umask 077`, stdin `/dev/null`, stdout/stderr appended to
//! `<state dir>/sesad.log`, inherited descriptors closed on exec). There is deliberately no
//! `sesad --daemonize`: the spawner owns the log file and can report early exits.
//! Concurrent clients are serialized by an `flock` on `spawn.lock` next to the socket, and
//! the daemon itself refuses a second instance on the same socket.
//!
//! Windows: `sesad.exe` is spawned without a console in its own process group, the lock is a
//! `LockFileEx` lock, and "no daemon" means that the named pipe does not exist (there is no
//! stale socket file).

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sesa_ipc::transport::LocalStream;
use sesa_platform::statelock;

use crate::error::{Error, Result};
use crate::paths::Resolved;
use crate::sys;

/// `SESA_NO_AUTOSTART=1` disables autostart.
pub const ENV_NO_AUTOSTART: &str = "SESA_NO_AUTOSTART";
/// Explicit path of the `sesad` binary (default: next to the current executable, then `PATH`).
pub const ENV_SESAD_BIN: &str = "SESA_SESAD_BIN";
/// How long to wait for the socket after spawning.
pub const START_TIMEOUT: Duration = Duration::from_secs(5);
/// Log size at which `sesad.log` is rotated to `sesad.log.1` (checked at spawn time).
pub const LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// What [`ensure_running`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Autostart {
    /// Autostart is switched off (config or `SESA_NO_AUTOSTART`); nothing was checked.
    Disabled,
    /// A daemon already answers on the socket.
    AlreadyRunning,
    /// This call started the daemon (pid of the spawned process).
    Spawned(u32),
    /// This call started the systemd user unit `sesad.service` (Linux).
    Service,
}

/// True if something accepts connections on `socket`.
pub async fn reachable(socket: &Path) -> bool {
    LocalStream::connect(socket).await.is_ok()
}

/// `sesad` binary: `override_path`, else next to `current_exe`, else in `path`.
#[must_use]
pub fn find_sesad(
    override_path: Option<&str>,
    current_exe: Option<PathBuf>,
    path: Option<&str>,
) -> Option<PathBuf> {
    if let Some(p) = override_path.filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let name = format!("sesad{}", std::env::consts::EXE_SUFFIX);
    // macOS reports the path that was started: a symlink in `PATH` leads into the app bundle.
    #[cfg(target_os = "macos")]
    let current_exe = current_exe.map(|e| e.canonicalize().unwrap_or(e));
    let next_to =
        current_exe.and_then(|e| e.parent().map(|d| d.join(&name))).filter(|p| p.is_file());
    next_to.or_else(|| {
        std::env::split_paths(path?)
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
    })
}

/// Moves `log` to `log.1` (replacing an older one) if it is larger than `max` bytes.
///
/// # Errors
///
/// Fails if the rename fails.
pub fn rotate_log(log: &Path, max: u64) -> std::io::Result<bool> {
    match std::fs::metadata(log) {
        Ok(m) if m.len() > max => {
            let mut old = log.as_os_str().to_owned();
            old.push(".1");
            std::fs::rename(log, PathBuf::from(old))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Path of the daemon log.
#[must_use]
pub fn log_path(state_dir: &Path) -> PathBuf {
    state_dir.join("sesad.log")
}

/// Starts the daemon if autostart is enabled and none is running.
///
/// # Errors
///
/// Fails if the daemon cannot be started in time.
pub async fn ensure_running(r: &Resolved) -> Result<Autostart> {
    ensure_running_with(r, std::env::var(ENV_SESAD_BIN).ok().as_deref()).await
}

/// [`ensure_running`] with an explicit `sesad` binary (`None`: next to the executable / `PATH`).
///
/// # Errors
///
/// Fails if the daemon cannot be started in time.
pub async fn ensure_running_with(r: &Resolved, sesad_bin: Option<&str>) -> Result<Autostart> {
    if !r.autostart {
        return Ok(Autostart::Disabled);
    }
    if reachable(&r.socket).await {
        return Ok(Autostart::AlreadyRunning);
    }
    start_locked(r, sesad_bin).await
}

/// Starts the daemon unless one answers (ignores the autostart switches; for `sesa daemon
/// start|restart`).
///
/// # Errors
///
/// Fails if the daemon cannot be started in time.
pub async fn start(r: &Resolved) -> Result<Autostart> {
    start_with(r, std::env::var(ENV_SESAD_BIN).ok().as_deref()).await
}

/// [`start`] with an explicit `sesad` binary.
///
/// # Errors
///
/// Fails if the daemon cannot be started in time.
pub async fn start_with(r: &Resolved, sesad_bin: Option<&str>) -> Result<Autostart> {
    if reachable(&r.socket).await {
        return Ok(Autostart::AlreadyRunning);
    }
    start_locked(r, sesad_bin).await
}

/// Spawns under a file lock so concurrent clients start only one daemon.
async fn start_locked(r: &Resolved, sesad_bin: Option<&str>) -> Result<Autostart> {
    // macOS: a clear message instead of a daemon that dies while binding.
    if cfg!(target_os = "macos")
        && let Some(why) =
            sesa_platform::dirs::socket_path_error(&r.socket, sesa_platform::dirs::SUN_PATH_LEN)
    {
        return Err(Error::Other(why));
    }
    // A Windows socket may be given as a pipe name, which has no usable parent directory.
    let dir = if cfg!(windows) && r.socket.starts_with(r"\\.\pipe") {
        r.state_dir.as_path()
    } else {
        r.socket
            .parent()
            .ok_or_else(|| Error::Other("socket path has no parent directory".into()))?
    };
    let lock_path = dir.join("spawn.lock");
    let _lock = acquire_lock(&lock_path).await?;
    // Another client may have started the daemon while we waited for the lock.
    if reachable(&r.socket).await {
        return Ok(Autostart::AlreadyRunning);
    }
    #[cfg(target_os = "linux")]
    if start_unit(r, sesad_bin).await? {
        return Ok(Autostart::Service);
    }
    let pid = spawn(r, sesad_bin).await?;
    Ok(Autostart::Spawned(pid))
}

/// Whether the daemon is to be started as the systemd user unit instead of a child of ours: only
/// for what the unit itself serves (the default socket in the runtime directory of `uid`, the
/// default config and state) and when no `sesad` binary was asked for.
#[cfg(any(target_os = "linux", test))]
fn starts_as_unit(
    r: &Resolved,
    sesad_bin: Option<&str>,
    defaults: &sesa_core::config::Dirs,
    uid: u32,
    enabled: bool,
) -> bool {
    enabled
        && sesad_bin.is_none_or(str::is_empty)
        && r.socket == defaults.socket
        && r.socket == Path::new(&format!("/run/user/{uid}/sesa/sesad.sock"))
        && r.config_file == defaults.config_file
        && r.state_dir == defaults.state_dir
}

/// Starts `sesad.service` if [`starts_as_unit`]; `false`: spawn it directly (no `systemctl`, no
/// enabled unit, or the unit cannot be started).
#[cfg(target_os = "linux")]
async fn start_unit(r: &Resolved, sesad_bin: Option<&str>) -> Result<bool> {
    let Ok(defaults) = sesa_core::config::Dirs::from_env() else {
        return Ok(false);
    };
    let uid = sesa_platform::user::current_uid();
    // asks systemd only when everything else already says yes
    if !starts_as_unit(r, sesad_bin, &defaults, uid, true) {
        return Ok(false);
    }
    let enabled = crate::doctor::query_unit()
        .await
        .is_some_and(|u| u.load == "loaded" && crate::doctor::unit_enabled(&u));
    if !starts_as_unit(r, sesad_bin, &defaults, uid, enabled) {
        return Ok(false);
    }
    let started = crate::doctor::run_cmd("systemctl", &["--user", "start", "sesad.service"]).await;
    if !started.is_some_and(|o| o.ok) {
        return Ok(false);
    }
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        if reachable(&r.socket).await {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A unit that is still up would collide with a second daemon.
    let up = crate::doctor::query_unit()
        .await
        .is_some_and(|u| matches!(u.active.as_str(), "active" | "activating" | "reloading"));
    if up {
        return Err(Error::Other(format!(
            "sesad.service did not open {} within {} s; see `journalctl --user -u sesad`",
            r.socket.display(),
            START_TIMEOUT.as_secs()
        )));
    }
    Ok(false)
}

/// Options for a file that only we may read when it gets created (Windows: the DACL comes from
/// the private directory).
fn private_options() -> OpenOptions {
    #[cfg_attr(windows, expect(unused_mut, reason = "only Unix sets a mode"))]
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// Polls instead of blocking so the async runtime stays free.
async fn acquire_lock(path: &Path) -> Result<sys::FileLock> {
    if let Some(dir) = path.parent() {
        sesa_platform::fs::create_private_dir_all(dir)?;
    }
    let deadline = Instant::now() + START_TIMEOUT * 2;
    loop {
        let f = private_options().create(true).truncate(false).write(true).open(path)?;
        if let Some(l) = sys::try_lock_exclusive(f)? {
            return Ok(l);
        }
        if Instant::now() >= deadline {
            return Err(Error::Other(format!(
                "timed out waiting for {} (another client is starting sesad)",
                path.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Spawns `sesad --foreground` detached and waits until the socket answers.
async fn spawn(r: &Resolved, sesad_bin: Option<&str>) -> Result<u32> {
    let exe =
        find_sesad(sesad_bin, std::env::current_exe().ok(), std::env::var("PATH").ok().as_deref())
            .ok_or_else(|| {
                Error::Other("sesad binary not found (next to sesa or in PATH)".into())
            })?;
    sesa_platform::fs::create_private_dir_all(&r.state_dir)?;
    let log = log_path(&r.state_dir);
    rotate_log(&log, LOG_MAX_BYTES)?;
    let out = private_options().create(true).append(true).open(&log)?;
    let err = out.try_clone()?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--foreground")
        .arg("--socket")
        .arg(&r.socket)
        .arg("--state-dir")
        .arg(&r.state_dir)
        .arg("--config")
        .arg(&r.config_file);
    // `[relay]` in the config: this host forwards to the laptop daemon (ADR 0016).
    if r.config.as_ref().is_some_and(sesa_core::config::Config::is_relay) {
        cmd.arg("--relay");
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::from(out)).stderr(Stdio::from(err));
    sys::detach_child(&mut cmd);
    let mut child =
        cmd.spawn().map_err(|e| Error::Other(format!("cannot start {}: {e}", exe.display())))?;
    let pid = child.id();
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if reachable(&r.socket).await {
            // Reap it when it exits while we are still running (long-lived `sesa mcp`).
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Ok(pid);
        }
        if let Ok(Some(status)) = child.try_wait() {
            // Lost a race against another starter? Then somebody else answers by now.
            if reachable(&r.socket).await {
                return Ok(pid);
            }
            if status.code() == Some(statelock::EXIT_ALREADY_RUNNING) {
                return already_running(r, deadline).await.map(|()| pid);
            }
            return Err(Error::Other(format!(
                "sesad exited right after the start ({status}); see {}",
                log.display()
            )));
        }
        if Instant::now() >= deadline {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Err(Error::Other(format!(
                "sesad did not open {} within {} s; see {}",
                r.socket.display(),
                START_TIMEOUT.as_secs(),
                log.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The spawned daemon found the state directory locked. The holder may be starting on our
/// socket (then wait for it); else say where it listens and where we looked.
async fn already_running(r: &Resolved, deadline: Instant) -> Result<()> {
    let owner = statelock::owner_socket(&r.state_dir);
    if owner.as_deref() == Some(r.socket.as_path()) {
        while Instant::now() < deadline {
            if reachable(&r.socket).await {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    Err(Error::Other(already_running_message(owner.as_deref(), &r.socket)))
}

/// Why a client cannot use the daemon that holds the state directory.
fn already_running_message(owner: Option<&Path>, socket: &Path) -> String {
    let at = owner.map_or_else(String::new, |s| format!(" at {}", s.display()));
    format!(
        "another sesad already runs for this state directory{at}; this client looked at {}: set \
         SESA_SOCKET or XDG_RUNTIME_DIR (or stop the other daemon)",
        socket.display()
    )
}

/// Waits until daemon process `pid` is gone and the socket no longer answers.
pub async fn wait_gone(socket: &Path, pid: Option<u32>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let alive = pid.is_some_and(sys::process_alive);
        if !alive && !reachable(socket).await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_prefers_override_then_exe_dir_then_path() {
        let d = std::env::temp_dir().join(format!("sesa-find-sesad-{}", std::process::id()));
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let bin = format!("sesad{}", std::env::consts::EXE_SUFFIX);
        std::fs::write(a.join(&bin), b"").unwrap();
        std::fs::write(b.join(&bin), b"").unwrap();
        let p = b.display().to_string();
        assert_eq!(
            find_sesad(Some("/x/sesad"), Some(a.join("sesa")), Some(&p)),
            Some(PathBuf::from("/x/sesad"))
        );
        assert_eq!(find_sesad(None, Some(a.join("sesa")), Some(&p)), Some(a.join(&bin)));
        assert_eq!(find_sesad(None, Some(d.join("none/sesa")), Some(&p)), Some(b.join(&bin)));
        assert_eq!(find_sesad(None, None, None), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_unit_serves_only_the_default_daemon() {
        let defaults = sesa_core::config::Dirs {
            config_file: "/home/u/.config/sesa/config.toml".into(),
            state_dir: "/home/u/.local/state/sesa".into(),
            socket: "/run/user/1000/sesa/sesad.sock".into(),
        };
        let r = |socket: &str| Resolved {
            config_file: defaults.config_file.clone(),
            socket: socket.into(),
            state_dir: defaults.state_dir.clone(),
            config: None,
            autostart: true,
        };
        let def = r("/run/user/1000/sesa/sesad.sock");
        assert!(starts_as_unit(&def, None, &defaults, 1000, true));
        assert!(!starts_as_unit(&def, None, &defaults, 1000, false));
        assert!(!starts_as_unit(&def, Some("/x/sesad"), &defaults, 1000, true));
        assert!(!starts_as_unit(&r("/tmp/t.sock"), None, &defaults, 1000, true));
        // a runtime directory that is not the one systemd serves
        assert!(!starts_as_unit(&def, None, &defaults, 1001, true));
        let mut other = def.clone();
        other.state_dir = "/tmp/state".into();
        assert!(!starts_as_unit(&other, None, &defaults, 1000, true));
    }

    #[test]
    fn the_other_daemon_is_named() {
        let m =
            already_running_message(Some(Path::new("/run/user/1/a.sock")), Path::new("/b.sock"));
        assert!(m.contains("at /run/user/1/a.sock; this client looked at /b.sock"), "{m}");
        assert!(m.contains("SESA_SOCKET or XDG_RUNTIME_DIR"), "{m}");
    }

    #[test]
    fn rotates_big_logs_and_keeps_one() {
        let d = std::env::temp_dir().join(format!("sesa-rotate-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let log = d.join("sesad.log");
        std::fs::write(&log, b"small").unwrap();
        assert!(!rotate_log(&log, 10).unwrap());
        std::fs::write(&log, b"0123456789ABC").unwrap();
        std::fs::write(d.join("sesad.log.1"), b"older").unwrap();
        assert!(rotate_log(&log, 10).unwrap());
        assert!(!log.exists());
        assert_eq!(std::fs::read(d.join("sesad.log.1")).unwrap(), b"0123456789ABC");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
