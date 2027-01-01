//! Automatic locking: screen lock, suspend and idle timeout.
//!
//! Linux sources (pure Rust, `zbus`): logind (`Lock` signal and `LockedHint` of the caller's
//! session, `PrepareForSleep(true)` of the manager) on the system bus and the screen saver
//! services (`org.gnome.ScreenSaver`, `org.freedesktop.ScreenSaver`, KDE `/ScreenSaver`) on the
//! session bus. The D-Bus wiring sits behind [`EventSource`] so tests can inject events. If the
//! buses are unavailable the daemon warns once and keeps running without auto-lock.
//! Grants stay valid; only the accounts are locked (backends zeroize their keys).
//!
//! macOS: `MacSource` (`session_watch_macos.rs`) polls the lock flag of the login session and
//! gets sleep and wake from `IOKit`.
//!
//! Windows: [`WtsSource`] (`session_watch_windows.rs`) gives the same events from the session
//! and power notifications of a hidden window.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sesa_core::config::LockConfig;
use tokio::sync::mpsc;

use crate::Inner;

/// Event reported by an [`EventSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// logind `Lock` signal of the session.
    SessionLock,
    /// logind `LockedHint` property changed.
    LockedHint(bool),
    /// logind `PrepareForSleep(start)`.
    PrepareForSleep(bool),
    /// `ActiveChanged(active)` of a screen saver service.
    ScreenSaver(bool),
}

/// Cause recorded in the audit log.
pub const CAUSE_SCREEN_LOCK: &str = "screen-lock";
/// Audit cause for suspend.
pub const CAUSE_SLEEP: &str = "sleep";
/// Audit cause for the idle timeout.
pub const CAUSE_IDLE: &str = "idle";

/// Whether `ev` triggers a lock under `cfg`; returns the cause.
#[must_use]
pub const fn decide(cfg: &LockConfig, ev: SessionEvent) -> Option<&'static str> {
    match ev {
        SessionEvent::SessionLock
        | SessionEvent::LockedHint(true)
        | SessionEvent::ScreenSaver(true)
            if cfg.on_screen_lock =>
        {
            Some(CAUSE_SCREEN_LOCK)
        }
        SessionEvent::PrepareForSleep(true) if cfg.on_sleep => Some(CAUSE_SLEEP),
        _ => None,
    }
}

/// Whether the idle lock is due after `idle` without access.
#[must_use]
pub fn idle_due(cfg: &LockConfig, idle: Duration) -> bool {
    cfg.idle_lock_secs > 0 && idle >= Duration::from_secs(cfg.idle_lock_secs)
}

/// Producer of [`SessionEvent`]s. `run` returns only on failure (or when the receiver is gone).
#[async_trait]
pub trait EventSource: Send + Sync {
    /// Sends events into `tx` until the source ends.
    async fn run(&self, tx: mpsc::UnboundedSender<SessionEvent>) -> Result<(), String>;
}

/// Source fed from a channel (tests, embedding).
pub struct ChannelSource(std::sync::Mutex<Option<mpsc::UnboundedReceiver<SessionEvent>>>);

impl std::fmt::Debug for ChannelSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelSource").finish_non_exhaustive()
    }
}

impl ChannelSource {
    /// A source and the sender that feeds it.
    #[must_use]
    pub fn new() -> (Self, mpsc::UnboundedSender<SessionEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self(std::sync::Mutex::new(Some(rx))), tx)
    }
}

#[async_trait]
impl EventSource for ChannelSource {
    async fn run(&self, tx: mpsc::UnboundedSender<SessionEvent>) -> Result<(), String> {
        let rx = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let Some(mut rx) = rx else {
            return Err("already running".into());
        };
        while let Some(ev) = rx.recv().await {
            if tx.send(ev).is_err() {
                break;
            }
        }
        Ok(())
    }
}

/// The event source of this system.
#[must_use]
pub fn system_source() -> Arc<dyn EventSource> {
    #[cfg(all(unix, not(target_os = "macos")))]
    return Arc::new(DbusSource);
    #[cfg(target_os = "macos")]
    return Arc::new(macos::MacSource);
    #[cfg(windows)]
    return Arc::new(windows::WtsSource);
}

#[cfg(windows)]
#[path = "session_watch_windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::WtsSource;

#[cfg(any(target_os = "macos", test))]
#[path = "session_watch_macos.rs"]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::MacSource;

/// D-Bus based source (Linux).
#[derive(Debug)]
#[cfg(all(unix, not(target_os = "macos")))]
pub struct DbusSource;

#[cfg(all(unix, not(target_os = "macos")))]
#[async_trait]
impl EventSource for DbusSource {
    async fn run(&self, tx: mpsc::UnboundedSender<SessionEvent>) -> Result<(), String> {
        let (a, b) = tokio::join!(logind(tx.clone()), screensavers(tx));
        // Both ended: report the first error (a source that works keeps the join pending).
        a.and(b)
    }
}

/// Logs that one auto-lock event source is unavailable.
#[cfg(unix)]
fn warn_once(what: &str, e: &str) {
    tracing::warn!("auto-lock: {what} unavailable ({e}); continuing without it");
}

/// Forwards logind events until the source ends or fails.
#[cfg(all(unix, not(target_os = "macos")))]
async fn logind(tx: mpsc::UnboundedSender<SessionEvent>) -> Result<(), String> {
    match logind_inner(tx).await {
        Ok(()) => Ok(()),
        Err(e) => {
            warn_once("logind", &e.to_string());
            Err(e.to_string())
        }
    }
}

/// Subscribes to the sleep and session lock signals of logind.
#[cfg(all(unix, not(target_os = "macos")))]
async fn logind_inner(tx: mpsc::UnboundedSender<SessionEvent>) -> zbus::Result<()> {
    use futures_util::StreamExt;
    let conn = zbus::Connection::system().await?;
    let session = zbus::Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1/session/auto",
        "org.freedesktop.login1.Session",
    )
    .await?;
    let manager = zbus::Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let mut lock = session.receive_signal("Lock").await?;
    let mut hint = session.receive_property_changed::<bool>("LockedHint").await;
    let mut sleep = manager.receive_signal("PrepareForSleep").await?;
    loop {
        let ev = tokio::select! {
            Some(_) = lock.next() => SessionEvent::SessionLock,
            Some(c) = hint.next() => match c.get().await {
                Ok(v) => SessionEvent::LockedHint(v),
                Err(_) => continue,
            },
            Some(m) = sleep.next() => match m.body().deserialize::<bool>() {
                Ok(v) => SessionEvent::PrepareForSleep(v),
                Err(_) => continue,
            },
            else => return Ok(()),
        };
        if tx.send(ev).is_err() {
            return Ok(());
        }
    }
}

/// Forwards screen saver lock signals from the session bus.
#[cfg(all(unix, not(target_os = "macos")))]
async fn screensavers(tx: mpsc::UnboundedSender<SessionEvent>) -> Result<(), String> {
    let conn = match zbus::Connection::session().await {
        Ok(c) => c,
        Err(e) => {
            warn_once("session bus", &e.to_string());
            return Err(e.to_string());
        }
    };
    let targets = [
        ("org.gnome.ScreenSaver", "/org/gnome/ScreenSaver"),
        ("org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver"),
        ("org.freedesktop.ScreenSaver", "/ScreenSaver"),
    ];
    let mut tasks = Vec::new();
    for (dest, path) in &targets {
        let (conn, tx) = (conn.clone(), tx.clone());
        let (dest, path) = (*dest, *path);
        tasks.push(tokio::spawn(async move {
            use futures_util::StreamExt;
            let p = zbus::Proxy::new(&conn, dest, path, dest).await.ok()?;
            let mut s = p.receive_signal("ActiveChanged").await.ok()?;
            while let Some(m) = s.next().await {
                if let Ok(v) = m.body().deserialize::<bool>()
                    && tx.send(SessionEvent::ScreenSaver(v)).is_err()
                {
                    break;
                }
            }
            Some(())
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

/// Daemon task: applies events and the idle timeout.
pub async fn run(inner: Arc<Inner>, source: Option<Arc<dyn EventSource>>) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    if let Some(src) = source {
        tokio::spawn(async move {
            if let Err(e) = src.run(tx).await {
                tracing::debug!("session event source ended: {e}");
            }
        });
    } else {
        drop(tx);
    }
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let mut idle_fired_at: Option<Instant> = None;
    let mut events_open = true;
    loop {
        tokio::select! {
            ev = rx.recv(), if events_open => match ev {
                Some(ev) => {
                    let cfg = inner.cfg().lock.clone();
                    if let Some(cause) = decide(&cfg, ev) {
                        tracing::info!(cause, "auto-lock");
                        let _ = inner.lock_accounts_with(None, Some(cause)).await;
                    }
                }
                None => events_open = false,
            },
            _ = tick.tick() => {
                let cfg = inner.cfg().lock.clone();
                let last = *inner.last_activity.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if idle_fired_at.is_some_and(|f| last > f) {
                    idle_fired_at = None;
                }
                if idle_fired_at.is_none() && idle_due(&cfg, last.elapsed()) {
                    tracing::info!(cause = CAUSE_IDLE, "auto-lock");
                    let _ = inner.lock_accounts_with(None, Some(CAUSE_IDLE)).await;
                    idle_fired_at = Some(Instant::now());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(screen: bool, sleep: bool, idle: u64) -> LockConfig {
        LockConfig { on_screen_lock: screen, on_sleep: sleep, idle_lock_secs: idle }
    }

    #[test]
    fn screen_lock_events() {
        let c = cfg(true, true, 0);
        for ev in [
            SessionEvent::SessionLock,
            SessionEvent::LockedHint(true),
            SessionEvent::ScreenSaver(true),
        ] {
            assert_eq!(decide(&c, ev), Some(CAUSE_SCREEN_LOCK));
        }
        assert_eq!(decide(&c, SessionEvent::LockedHint(false)), None);
        assert_eq!(decide(&c, SessionEvent::ScreenSaver(false)), None);
        assert_eq!(decide(&cfg(false, true, 0), SessionEvent::SessionLock), None);
    }

    #[test]
    fn sleep_events() {
        assert_eq!(
            decide(&cfg(true, true, 0), SessionEvent::PrepareForSleep(true)),
            Some(CAUSE_SLEEP)
        );
        assert_eq!(decide(&cfg(true, true, 0), SessionEvent::PrepareForSleep(false)), None);
        assert_eq!(decide(&cfg(true, false, 0), SessionEvent::PrepareForSleep(true)), None);
    }

    #[test]
    fn idle_decision() {
        assert!(!idle_due(&cfg(true, true, 0), Duration::from_secs(99999)));
        assert!(!idle_due(&cfg(true, true, 60), Duration::from_secs(59)));
        assert!(idle_due(&cfg(true, true, 60), Duration::from_secs(60)));
    }
}
