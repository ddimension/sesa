//! Guarded configuration changes (ADR 0024): the daemon keeps the last accepted values of the
//! security relevant settings, holds weakening changes of `config.toml` until an approver
//! confirms them and persists the accepted values in `state_dir/config-accepted.toml`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use sesa_core::config::Config;
use sesa_core::config_guard::{GuardedSettings, Weakening, guard, hash_bytes};
use sesa_core::model::AuditKind;
use sesa_ipc::proto::{ConfigGuardReport, ErrorCode, Event, PendingConfigInfo, Response};

use crate::{Error, Inner, ReloadReport, Result, err};

/// File name of the accepted snapshot in the state directory.
pub use sesa_core::config_guard::SNAPSHOT_FILE;

/// Who decided a held change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// The GUI.
    Gui,
    /// The CLI.
    Cli,
    /// Embedding code (tests, `Daemon::config_decide`).
    Api,
}

impl Actor {
    /// Name in the audit log.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Gui => "gui",
            Self::Cli => "cli",
            Self::Api => "api",
        }
    }
}

/// How the accepted baseline was found at start.
#[derive(Debug)]
pub enum Boot {
    /// No snapshot and no state: the file is trusted.
    Bootstrap,
    /// The snapshot of the last run.
    Snapshot(Box<GuardedSettings>),
    /// No (or an unreadable) snapshot on a non-first start: the defaults are the baseline.
    Baseline {
        /// Why the snapshot could not be used, if it exists.
        warning: Option<String>,
    },
}

/// Snapshot path of a state directory.
#[must_use]
pub fn snapshot_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SNAPSHOT_FILE)
}

/// Determines the baseline. `first_start`: no grant database and no approver key existed.
#[must_use]
pub fn load_boot(state_dir: &Path, first_start: bool) -> Boot {
    let path = snapshot_path(state_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => match GuardedSettings::from_toml(&text) {
            Ok(s) => Boot::Snapshot(Box::new(s)),
            Err(e) => Boot::Baseline {
                warning: Some(format!(
                    "{} is unreadable ({e}); using the defaults as the accepted baseline",
                    path.display()
                )),
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if first_start {
                Boot::Bootstrap
            } else {
                Boot::Baseline { warning: None }
            }
        }
        Err(e) => Boot::Baseline {
            warning: Some(format!(
                "{} cannot be read ({e}); using the defaults as the accepted baseline",
                path.display()
            )),
        },
    }
}

/// Writes the snapshot atomically with mode 0600.
fn write_snapshot(state_dir: &Path, s: &GuardedSettings) -> Result<()> {
    let text = s.to_toml().map_err(Error::Other)?;
    let path = snapshot_path(state_dir);
    let tmp = path.with_extension("toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = crate::os::private_options().write(true).create_new(true).open(&tmp)?;
    f.write_all(
        b"# sesa: last accepted values of the guarded settings (ADR 0024). Written by sesad.\n",
    )?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// A held configuration change.
#[derive(Debug, Clone)]
struct Pending {
    /// Hash of the held file.
    hash: String,
    /// Settings it weakens.
    weakenings: Vec<Weakening>,
    /// When it was first seen.
    requested_at: DateTime<Utc>,
}

impl Pending {
    /// View for approvers.
    fn info(&self) -> PendingConfigInfo {
        PendingConfigInfo {
            hash: self.hash.clone(),
            weakenings: self.weakenings.clone(),
            requested_at: self.requested_at,
        }
    }
}

/// Mutable guard state.
struct St {
    /// Guarded values last confirmed.
    accepted: GuardedSettings,
    /// Change waiting for confirmation.
    pending: Option<Pending>,
    /// Hash of a change the approver rejected (not announced again until the file changes).
    dismissed: Option<String>,
}

/// State of the configuration guard.
pub struct GuardState {
    /// Serializes reloads and decisions.
    pub(crate) lock: tokio::sync::Mutex<()>,
    /// Accepted and pending values.
    st: Mutex<St>,
    /// Start baseline, consumed by `startup_config`.
    boot: Mutex<Option<Boot>>,
    /// `sesad --accept-config` was given.
    accept_flag: bool,
}

impl std::fmt::Debug for GuardState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardState").field("accept_flag", &self.accept_flag).finish_non_exhaustive()
    }
}

impl GuardState {
    /// Takes the baseline from `boot`.
    #[must_use]
    pub fn new(boot: Boot, accept_flag: bool) -> Self {
        let accepted = match &boot {
            Boot::Snapshot(s) => (**s).clone(),
            _ => GuardedSettings::default(),
        };
        Self {
            lock: tokio::sync::Mutex::new(()),
            st: Mutex::new(St { accepted, pending: None, dismissed: None }),
            boot: Mutex::new(Some(boot)),
            accept_flag,
        }
    }

    /// Locks despite poisoning.
    fn st(&self) -> std::sync::MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Held change, if any.
    pub(crate) fn pending_info(&self) -> Option<PendingConfigInfo> {
        self.st().pending.as_ref().map(Pending::info)
    }

    /// Guard part of the status report.
    pub(crate) fn report(&self) -> ConfigGuardReport {
        let st = self.st();
        ConfigGuardReport {
            pending: st
                .pending
                .as_ref()
                .map_or(0, |p| u32::try_from(p.weakenings.len()).unwrap_or(u32::MAX)),
            pending_keys: st
                .pending
                .as_ref()
                .map_or_default(|p| p.weakenings.iter().map(|w| w.key.clone()).collect()),
            accept_flag: self.accept_flag,
        }
    }
}

/// Keys of the weakened settings.
fn keys_of(w: &[Weakening]) -> Vec<String> {
    w.iter().map(|x| x.key.clone()).collect()
}

impl Inner {
    /// Current hash and text of the configuration file.
    fn config_hash_and_text(&self) -> Result<(String, Option<String>)> {
        let Some(path) = &self.config_path else {
            return Err(Error::Other("no configuration file".into()));
        };
        match std::fs::read(path) {
            Ok(bytes) => {
                let hash = hash_bytes(&bytes);
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::Other("configuration is not valid UTF-8".into()))?;
                Ok((hash, Some(text)))
            }
            // A missing file counts as an empty one (`sesa server add` may create it later).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((hash_bytes(b""), None)),
            Err(e) => Err(e.into()),
        }
    }

    /// Reads and validates the file; `None` for a missing file = default configuration.
    pub(crate) fn read_config_file(&self) -> Result<(String, Config)> {
        let (hash, text) = self.config_hash_and_text()?;
        let cfg = if let Some(t) = text {
            Config::from_toml_str(&t)?
        } else {
            tracing::warn!("config file not found; reloading as an empty configuration");
            Config::default()
        };
        Ok((hash, cfg))
    }

    /// Installs the start configuration (see [`Boot`]).
    pub(crate) async fn startup_config(
        self: &Arc<Self>,
        cfg: Config,
        hash: String,
    ) -> ReloadReport {
        let _g = self.guard.lock.lock().await;
        let boot = self
            .guard
            .boot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or(Boot::Baseline { warning: None });
        if self.guard.accept_flag {
            tracing::warn!(
                "sesad was started with --accept-config: the configuration file was accepted \
                 without a confirmation (guarded settings are not checked)"
            );
            return self.accept_now(cfg, "start_flag").await;
        }
        match boot {
            Boot::Bootstrap => return self.accept_now(cfg, "bootstrap").await,
            Boot::Baseline { warning: Some(w), .. } => tracing::warn!("{w}"),
            _ => {}
        }
        match self.guarded_install(cfg, hash).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("start configuration is invalid after guarding: {e}");
                self.apply_config(Config::default()).await
            }
        }
    }

    /// Accepts `cfg` unchecked (first start, start flag, confirmed change).
    async fn accept_now(self: &Arc<Self>, cfg: Config, reason: &str) -> ReloadReport {
        {
            let mut st = self.guard.st();
            let newer = GuardedSettings::from_config(&cfg);
            st.accepted = st.accepted.merged_with(&newer);
            st.pending = None;
            st.dismissed = None;
            if let Err(e) = write_snapshot(&self.state_dir, &st.accepted) {
                tracing::error!("cannot write {SNAPSHOT_FILE}: {e}");
            }
        }
        let mut ev = self.ev(AuditKind::ConfigAccepted);
        ev.detail = Some(format!("reason={reason}"));
        self.audit.record(ev);
        self.apply_config(cfg).await
    }

    /// `reload_config`: re-reads the file and installs it through the guard.
    pub(crate) async fn reload_guarded(self: &Arc<Self>) -> Result<ReloadReport> {
        let _g = self.guard.lock.lock().await;
        let (hash, cfg) = match self.read_config_file() {
            Ok(x) => x,
            Err(e) => {
                tracing::error!("configuration reload failed, keeping the old configuration: {e}");
                return Err(e);
            }
        };
        self.guarded_install(cfg, hash).await
    }

    /// Installs what the guard allows and holds the rest.
    async fn guarded_install(self: &Arc<Self>, cfg: Config, hash: String) -> Result<ReloadReport> {
        let (effective, weakenings, announce) = {
            let mut st = self.guard.st();
            let (effective, weakenings) = guard(&st.accepted, &cfg);
            effective.validate()?;
            let announce = if weakenings.is_empty() {
                let had = st.pending.take().is_some();
                st.dismissed = None;
                had.then_some(None)
            } else if st.dismissed.as_deref() == Some(hash.as_str()) {
                // Rejected before and the file did not change: stay quiet.
                None
            } else {
                let p = Pending {
                    hash,
                    weakenings: weakenings.clone(),
                    requested_at: self.clock.now(),
                };
                let same = st
                    .pending
                    .as_ref()
                    .is_some_and(|o| o.hash == p.hash && o.weakenings == p.weakenings);
                let info = p.info();
                st.pending = Some(p);
                st.dismissed = None;
                (!same).then_some(Some(info))
            };
            let newer = GuardedSettings::from_config(&effective);
            st.accepted = st.accepted.merged_with(&newer);
            if let Err(e) = write_snapshot(&self.state_dir, &st.accepted) {
                tracing::error!("cannot write {SNAPSHOT_FILE}: {e}");
            }
            (effective, weakenings, announce)
        };
        if let Some(info) = announce {
            if let Some(i) = &info {
                tracing::warn!(
                    keys = ?keys_of(&weakenings),
                    "configuration change weakens guarded settings and is held until an approver \
                     confirms it (GUI or `sesa config accept`); the previous values stay in effect"
                );
                let mut ev = self.ev(AuditKind::ConfigChangeHeld);
                ev.detail = Some(format!("keys={}", keys_of(&i.weakenings).join(",")));
                self.audit.record(ev);
            }
            let _ = self.events.send(Event::ConfigPendingChanged { pending: info });
        }
        let mut report = self.apply_config(effective).await;
        report.held = keys_of(&weakenings);
        Ok(report)
    }

    /// Accepts or rejects the held change `hash`.
    pub(crate) async fn config_decide(
        self: &Arc<Self>,
        hash: &str,
        accept: bool,
        actor: Actor,
    ) -> std::result::Result<ReloadReport, Response> {
        let _g = self.guard.lock.lock().await;
        let pending = self.guard.st().pending.clone();
        let Some(p) = pending.filter(|p| p.hash == hash) else {
            return Err(err(
                ErrorCode::Conflict,
                "no pending configuration change with that hash (it changed or was decided; \
                 query it again)",
            ));
        };
        let keys = keys_of(&p.weakenings).join(",");
        if !accept {
            {
                let mut st = self.guard.st();
                st.pending = None;
                st.dismissed = Some(p.hash.clone());
            }
            tracing::info!(%keys, actor = actor.as_str(), "held configuration change rejected");
            let mut ev = self.ev(AuditKind::ConfigChangeRejected);
            ev.detail = Some(format!("keys={keys} actor={}", actor.as_str()));
            self.audit.record(ev);
            let _ = self.events.send(Event::ConfigPendingChanged { pending: None });
            return Ok(ReloadReport::default());
        }
        let (now_hash, cfg) = self.read_config_file().map_err(|e| {
            err(ErrorCode::BadRequest, format!("cannot read the configuration: {e}"))
        })?;
        if now_hash != p.hash {
            return Err(err(
                ErrorCode::Conflict,
                "the configuration file changed since the pending change was recorded; reload \
                 sesad (SIGHUP) and decide again",
            ));
        }
        {
            let mut st = self.guard.st();
            let newer = GuardedSettings::from_config(&cfg);
            st.accepted = st.accepted.merged_with(&newer);
            st.pending = None;
            st.dismissed = None;
            if let Err(e) = write_snapshot(&self.state_dir, &st.accepted) {
                tracing::error!("cannot write {SNAPSHOT_FILE}: {e}");
            }
        }
        tracing::warn!(%keys, actor = actor.as_str(), "held configuration change accepted");
        let mut ev = self.ev(AuditKind::ConfigChangeAccepted);
        ev.detail = Some(format!("keys={keys} actor={}", actor.as_str()));
        self.audit.record(ev);
        let _ = self.events.send(Event::ConfigPendingChanged { pending: None });
        Ok(self.apply_config(cfg).await)
    }
}
