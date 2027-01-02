//! `sesad`: the sesa daemon (IPC server, roles, stores, approval broker, access flow, grant
//! store, audit). Backends are plugged in through [`accounts::BackendFactory`].

#![deny(unsafe_code)]
// `Response` is a large enum (the attachment `binary` list pushed it over 128 bytes); the daemon
// returns it as a ready-to-send error value on cold paths, boxing it would only add noise.
#![expect(
    clippy::result_large_err,
    reason = "`Response` is a ready-to-send error value on cold paths; boxing adds only noise"
)]

pub mod access;
pub mod accounts;
pub mod activity;
pub mod approver;
pub mod attribution;
pub mod audit;
pub mod autostart;
pub mod broker;
pub mod clock;
pub mod config_guard;
mod confirm;
pub mod consent;
pub mod container;
mod control;
pub mod desktop;
pub mod error;
pub mod grantkeys;
pub mod grantsig;
pub mod gui_launch;
#[cfg(unix)]
pub mod gui_signature;
pub mod handler;
pub mod hardening;
pub mod helper;
pub mod hosts;
pub mod hub;
pub mod hublink;
pub mod login;
pub mod multi;
mod notify;
pub mod oidc;
mod os;
pub mod passkey;
#[cfg(unix)]
pub mod pidfile;
pub mod presence;
pub mod quick;
#[cfg(windows)]
mod quick_hello;
#[cfg(target_os = "macos")]
mod quick_touchid;
#[cfg(unix)]
pub mod relay;
mod relay_trust;
pub mod remote_approver;
pub mod reserved;
pub mod review;
pub mod scope;
pub mod secrets;
mod selfcheck;
pub mod send;
pub mod session_watch;
pub mod sshagent;
pub mod stats;
pub mod status;
mod stdiolink;
pub mod store;
pub mod sweeper;
pub mod transport;
pub mod vault_api;
pub mod verify;
pub mod watcher;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sesa_core::config::Config;
use sesa_core::ids::AgentId;
use sesa_core::model::{AuditEvent, AuditKind};
use sesa_core::token::TokenHash;
use sesa_ipc::proto::{ErrorCode, Event, Response};
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

pub use accounts::{AccountManager, BackendFactory};
pub use clock::{Clock, SystemClock, TestClock};
pub use error::{Error, Result};

use crate::audit::Audit;
use crate::broker::Broker;
use crate::store::Store;

/// Builds an error response.
pub(crate) fn err(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error { code, message: message.into() }
}

/// Builds a `BadRequest` error response.
pub(crate) fn bad(message: impl Into<String>) -> Response {
    err(ErrorCode::BadRequest, message)
}

/// Maps a store error to a response: a missing unlocked account is reported as such, anything
/// else is an internal error.
pub(crate) fn store_err(e: &Error) -> Response {
    match e {
        Error::Locked(m) => err(ErrorCode::Locked, m.clone()),
        e => internal(e),
    }
}

/// Logs the detail and returns a generic internal error, so nothing leaks to the client.
pub(crate) fn internal(e: &dyn std::fmt::Display) -> Response {
    tracing::error!("internal error: {e}");
    err(ErrorCode::Internal, "internal error")
}

/// Startup options of the daemon.
pub struct DaemonOptions {
    /// Start configuration.
    pub config: Config,
    /// File re-read by `reload_config` (SIGHUP). `None` disables reloading.
    pub config_path: Option<PathBuf>,
    /// Directory of the database and other daemon state.
    pub state_dir: PathBuf,
    /// Path of the IPC socket (a named pipe on Windows).
    pub socket: PathBuf,
    /// Time source, replaceable in tests.
    pub clock: Arc<dyn Clock>,
    /// Creates the account backends.
    pub factory: Arc<dyn BackendFactory>,
    /// Minimum time between two new pairing requests of one uid.
    pub pairing_min_interval: Duration,
    /// How long a login prompt waits for the approver's input.
    pub login_timeout: Duration,
    /// Source of screen-lock / suspend events; `None` disables the session watcher
    /// (default: D-Bus on Linux, session notifications on Windows).
    pub session_source: Option<Arc<dyn session_watch::EventSource>>,
    /// Version reported in the handshake (default [`sesa_core::version::current`]).
    pub version: String,
    /// Starts `sesa-gui` when an approval is pending and no approver is connected. `None`
    /// (the default) disables it; `sesad` itself installs [`gui_launch::ProcessLauncher`].
    pub gui_launcher: Option<Arc<dyn gui_launch::GuiLauncher>>,
    /// Whether a graphical session exists (default: `WAYLAND_DISPLAY` / `DISPLAY` is set).
    pub gui_graphical: Arc<dyn Fn() -> bool + Send + Sync>,
    /// polkit / fingerprint authentication for quick unlock (default: `pkcheck`, `fprintd-verify`).
    pub quick_auth: Arc<dyn quick::QuickAuth>,
    /// Verification of approvals (`[approver] hello_confirm`): Windows Hello on Windows, Touch ID
    /// on macOS, `None`
    /// elsewhere (the setting is ignored then). Tests inject a fake.
    pub consent: Option<Arc<dyn consent::ConsentVerifier>>,
    /// Argon2id parameters of the quick unlock PIN key (tests use `KdfParams::light()`).
    pub quick_kdf: quick::KdfParams,
    /// `sesad --accept-config`: accept the configuration file at start without the guard
    /// (ADR 0024). Loud in the log, audited, shown in the status report.
    pub accept_config: bool,
    /// `sesad --hub`: headless hub mode (ADR 0027). The caller also drops the GUI launcher and
    /// the session watcher; here it only shows in the status report.
    pub hub_mode: bool,
    /// Program and timing of the hub tunnels.
    pub hub: hub::HubTunables,
    /// Where the daemon reads `<pid>/cgroup` to find the container of a caller (default
    /// `/proc`; tests point it at a directory with fake entries).
    pub container_proc_root: PathBuf,
    /// The executable that may take the su password of an `ssh-su` execution (ADR 0038, S1b).
    /// `None`: the `sesa` binary next to the running daemon. Tests point it at the test binary.
    pub su_client_exe: Option<PathBuf>,
}

impl std::fmt::Debug for DaemonOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonOptions")
            .field("state_dir", &self.state_dir)
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl DaemonOptions {
    /// Options with production defaults.
    pub fn new(
        config: Config,
        state_dir: PathBuf,
        socket: PathBuf,
        factory: Arc<dyn BackendFactory>,
    ) -> Self {
        Self {
            config,
            config_path: None,
            state_dir,
            socket,
            clock: Arc::new(SystemClock),
            factory,
            pairing_min_interval: Duration::from_secs(2),
            login_timeout: Duration::from_secs(120),
            session_source: Some(session_watch::system_source()),
            version: sesa_core::version::current(),
            gui_launcher: None,
            gui_graphical: Arc::new(gui_launch::graphical_session),
            quick_auth: Arc::new(quick::SystemAuth),
            consent: consent::system_verifier(),
            quick_kdf: quick::KdfParams::default(),
            accept_config: false,
            hub_mode: false,
            hub: hub::HubTunables::default(),
            container_proc_root: PathBuf::from("/proc"),
            su_client_exe: None,
        }
    }
}

/// Timing options kept after startup.
pub(crate) struct Tunables {
    /// See [`DaemonOptions::pairing_min_interval`].
    pub pairing_min_interval: Duration,
    /// See [`DaemonOptions::login_timeout`].
    pub login_timeout: Duration,
}

/// Shared daemon state; methods live in the feature modules.
pub struct Inner {
    /// Time source.
    pub(crate) clock: Arc<dyn Clock>,
    /// Active configuration; replaced on reload.
    config: RwLock<Arc<Config>>,
    /// File of the configuration, if reloading is enabled.
    config_path: Option<PathBuf>,
    /// Directory of the daemon state.
    pub(crate) state_dir: PathBuf,
    /// Database of agents and grants.
    pub(crate) store: Store,
    /// Index of agent secrets.
    pub(crate) secrets: secrets::SecretIndex,
    /// Audit log.
    pub(crate) audit: Audit,
    /// Configured accounts and their backends.
    pub(crate) accounts: AccountManager,
    /// Creates backends for new accounts.
    factory: Arc<dyn BackendFactory>,
    /// Pending approval requests.
    pub(crate) broker: Broker,
    /// Events for subscribed approvers.
    pub(crate) events: broadcast::Sender<Event>,
    /// Signing keys of the grant store (ADR 0039).
    pub(crate) grantkeys: grantkeys::GrantKeys,
    /// Hash of the approver token.
    pub(crate) approver_hash: TokenHash,
    /// Timing options.
    pub(crate) opts: Tunables,
    /// Serializes policy evaluation + state changes (never held while waiting for approvals).
    pub(crate) op_lock: tokio::sync::Mutex<()>,
    /// Login prompts waiting for input.
    pub(crate) login_sessions: Mutex<HashMap<Uuid, login::Session>>,
    /// Quick unlock state.
    pub(crate) quick: quick::QuickState,
    /// Verification of approvals; see [`consent`].
    pub(crate) consent: Option<Arc<dyn consent::ConsentVerifier>>,
    /// One verification dialog at a time.
    pub(crate) consent_lock: tokio::sync::Mutex<()>,
    /// CLI approver sessions (ADR 0023).
    pub(crate) presence: presence::PresenceState,
    /// Accepted values of the guarded settings and the held change (ADR 0024).
    pub(crate) guard: config_guard::GuardState,
    /// Last pairing time per uid, for the rate limit.
    pub(crate) pair_limiter: Mutex<HashMap<u32, Instant>>,
    /// Compares per agent, item and field (rate limit, ADR 0019).
    pub(crate) verify_log: verify::VerifyLog,
    /// Agents whose lease was already logged.
    pub(crate) lease_logged: Mutex<HashSet<AgentId>>,
    /// Host name of this machine, if known.
    pub(crate) hostname: Option<String>,
    /// Stable id of this daemon for relays (ADR 0018).
    pub(crate) desktop_id: String,
    /// Uid of the daemon process.
    pub(crate) own_uid: u32,
    /// Inode of the listening socket (bound into the Ed25519 proof).
    pub(crate) socket_inode: u64,
    /// Last request activity (idle lock).
    pub(crate) last_activity: Mutex<Instant>,
    /// Version reported in the handshake.
    pub(crate) version: String,
    /// Starts the GUI on demand.
    pub(crate) gui: gui_launch::GuiOnDemand,
    /// ssh-agent state.
    pub(crate) ssh: sshagent::SshState,
    /// Host inventory of `ssh_exec` (ADR 0038, X2).
    pub(crate) hosts: hosts::HostsState,
    /// Vault-compatible API: tokens and listeners (ADR 0026).
    pub(crate) vault: vault_api::VaultState,
    /// OIDC workload identity: key sets and the replay cache (ADR 0029).
    pub(crate) oidc: oidc::OidcState,
    /// Credential helper state (ADR 0017).
    pub(crate) helper: helper::HelperState,
    /// Hub mode: tunnels to the gateways (ADR 0027).
    pub(crate) hub: hub::HubState,
    /// Attached hubs of a desktop (ADR 0028).
    pub(crate) hublinks: hublink::HubLinks,
    /// Path of the daemon socket (the ssh-agent socket defaults to its directory).
    pub(crate) daemon_socket: PathBuf,
    /// Start time (daemon clock) for the status report.
    pub(crate) started_at: chrono::DateTime<chrono::Utc>,
    /// Open connections and last requests per agent / relay.
    pub(crate) activity: activity::Activity,
    /// A client asked the daemon to end (`Request::Shutdown`).
    pub(crate) stop_requested: tokio::sync::Notify,
    /// Callers in local containers: detection and the inspect cache (ADR 0031).
    pub(crate) containers: container::Containers,
    /// Local model review of requests: concurrency limit (ADR 0037, R2).
    pub(crate) llm: review::llm::LlmState,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner").finish_non_exhaustive()
    }
}

impl Inner {
    /// Snapshot of the active configuration.
    pub(crate) fn cfg(&self) -> Arc<Config> {
        self.config.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Restarts the idle lock timer.
    pub(crate) fn touch_activity(&self) {
        *self.last_activity.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Instant::now();
    }

    /// Audit event template stamped with the current time.
    pub(crate) fn ev(&self, kind: AuditKind) -> AuditEvent {
        let mut ev = AuditEvent::new(self.clock.now(), kind);
        // Everything a remote approver causes carries its name (ADR 0028).
        ev.approver = remote_approver::current();
        ev
    }
}

impl Inner {
    /// Hash identifying the start configuration: the file bytes, or an empty file.
    pub(crate) fn start_hash(&self, _cfg: &Config) -> String {
        match self.config_path.as_ref().map(std::fs::read) {
            Some(Ok(b)) => sesa_core::config_guard::hash_bytes(&b),
            _ => sesa_core::config_guard::hash_bytes(b""),
        }
    }

    /// Installs `cfg` and reconciles the accounts: new ones are created (locked), removed or
    /// changed ones are locked and dropped (their grants stay in the store).
    pub(crate) async fn apply_config(self: &Arc<Self>, cfg: Config) -> ReloadReport {
        let inner = self;
        let cfg = Arc::new(cfg);
        *inner.config.write().unwrap_or_else(std::sync::PoisonError::into_inner) = cfg.clone();
        for w in cfg.deprecation_warnings() {
            tracing::warn!("{w}");
        }
        inner.announce_presence_mode();
        if cfg.approver.hello_confirm == sesa_core::config::HelloConfirm::On
            && inner.consent.is_none()
        {
            tracing::warn!(
                "[approver] hello_confirm has no effect on this platform (Windows and macOS only)"
            );
        }
        let me = inner.clone();
        tokio::spawn(async move {
            if let Some(warning) = me.hello_warning().await {
                tracing::warn!("{warning}");
            }
        });
        if cfg.review.llm.enabled && cfg.review.llm.endpoint_is_cleartext_remote() {
            tracing::warn!(
                "[review.llm] endpoint is plain http to a host that is not loopback: request metadata (reason, command, item names) crosses the network unencrypted; use https or a local endpoint"
            );
        }
        inner.store.set_known_accounts(cfg.accounts.iter().map(|a| a.id.as_str()));
        inner
            .store
            .set_exec_account(cfg.accounts.iter().map(|a| a.id.as_str()).min().unwrap_or_default());
        inner.store.set_default_account(cfg.default_account().map_or_default(|a| a.id.as_str()));
        let rec = inner.accounts.reconcile(&cfg, inner.factory.as_ref(), &inner.state_dir);
        let mut report = ReloadReport::default();
        for (id, backend) in rec.removed {
            inner.accounts.stop_watcher(&id);
            inner.quick.forget(&id).await;
            inner.grant_keys_drop(&id);
            if let Err(e) = backend.lock().await {
                tracing::warn!(account = %id, "lock on removal failed: {e}");
            }
            // only when the account is gone, not when its definition changed
            if !cfg.accounts.iter().any(|a| a.id == id)
                && let Err(e) = backend.forget_remember_token().await
            {
                tracing::warn!(account = %id, "removing the remember token failed: {e}");
            }
            let mut ev = inner.ev(AuditKind::Locked);
            ev.detail = Some(format!("account={id} removed from configuration"));
            inner.audit.record(ev);
            report.removed.push(id.to_string());
        }
        for id in rec.added {
            if let Some(e) = inner.accounts.get(&id) {
                inner.spawn_watcher(id.clone(), e.backend);
            }
            tracing::info!(account = %id, "account added");
            report.added.push(id.to_string());
        }
        for (id, msg) in rec.failed {
            tracing::error!(account = %id, "cannot create backend: {msg}");
            report.failed.push(id.to_string());
        }
        inner.ssh_reconcile(&self.daemon_socket).await;
        inner.vault_reconcile(&self.daemon_socket).await;
        inner.hub_reconcile();
        inner.hub_links_reconcile();
        // Accounts that are already unlocked (tests, a restarted backend) get their signing keys.
        inner.grant_keys_sync().await;
        report
    }
}

/// Outcome of a configuration reload.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    /// Accounts created.
    pub added: Vec<String>,
    /// Accounts removed.
    pub removed: Vec<String>,
    /// Accounts that could not be created.
    pub failed: Vec<String>,
    /// Keys of the guarded settings whose weakening is held for a confirmation (ADR 0024).
    pub held: Vec<String>,
}

/// A stop waits this long for the keyring, per account.
const KEEP_SESSION_TIMEOUT: Duration = Duration::from_secs(5);

/// A running daemon.
pub struct Daemon {
    /// Shared state.
    inner: Arc<Inner>,
    /// Socket path, removed on shutdown.
    socket: PathBuf,
    /// Signals the tasks to stop.
    shutdown_tx: watch::Sender<bool>,
    /// Background tasks, awaited on shutdown.
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon").field("socket", &self.socket).finish_non_exhaustive()
    }
}

impl Daemon {
    /// Prepares the state directory, opens stores, builds the accounts and starts serving.
    ///
    /// # Errors
    ///
    /// If the state directory, database, keys or socket cannot be set up.
    pub async fn start(mut opts: DaemonOptions) -> Result<Self> {
        os::ensure_private_dir(&opts.state_dir)?;
        // No grant database and no approver key yet: a brand new installation (ADR 0024).
        let first_start = !opts.state_dir.join("sesa.db").exists()
            && !approver::key_path(&opts.state_dir).exists();
        let boot = config_guard::load_boot(&opts.state_dir, first_start);
        let secret = approver::load_or_create(&opts.state_dir)?;
        let desktop_id = desktop::load_or_create(&opts.state_dir)?;
        let store = Store::open(&opts.state_dir.join("sesa.db"))?;
        let (events, _) = broadcast::channel(256);
        let audit = Audit::open(&opts.state_dir.join("audit.jsonl"), events.clone())?;
        let listener = transport::bind(&opts.socket).await?;
        let quick = quick::QuickState::load(&opts.state_dir, opts.quick_auth, opts.quick_kdf);
        let started_at = opts.clock.now();
        let hub_state = hub::HubState::new(opts.hub, opts.hub_mode, &opts.state_dir);
        let inner = Arc::new(Inner {
            clock: opts.clock,
            config: RwLock::new(Arc::new(Config::default())),
            config_path: opts.config_path,
            state_dir: opts.state_dir,
            store,
            secrets: secrets::SecretIndex::default(),
            audit,
            accounts: AccountManager::default(),
            factory: opts.factory,
            broker: Broker::default(),
            events,
            grantkeys: grantkeys::GrantKeys::default(),
            approver_hash: TokenHash::of(&secret),
            opts: Tunables {
                pairing_min_interval: opts.pairing_min_interval,
                login_timeout: opts.login_timeout,
            },
            op_lock: tokio::sync::Mutex::new(()),
            login_sessions: Mutex::new(HashMap::new()),
            quick,
            consent: opts.consent,
            consent_lock: tokio::sync::Mutex::new(()),
            presence: presence::PresenceState::default(),
            guard: config_guard::GuardState::new(boot, opts.accept_config),
            pair_limiter: Mutex::new(HashMap::new()),
            verify_log: verify::VerifyLog::default(),
            lease_logged: Mutex::new(HashSet::new()),
            hostname: sesa_platform::user::host_name(),
            desktop_id,
            own_uid: hardening::own_uid(),
            socket_inode: sesa_ipc::transport::endpoint_id(&opts.socket)?,
            last_activity: Mutex::new(Instant::now()),
            version: opts.version,
            gui: gui_launch::GuiOnDemand::new(opts.gui_launcher, opts.gui_graphical),
            ssh: sshagent::SshState::default(),
            hosts: hosts::HostsState::default(),
            vault: vault_api::VaultState::default(),
            oidc: oidc::OidcState::default(),
            helper: helper::HelperState::default(),
            hub: hub_state,
            hublinks: hublink::HubLinks::default(),
            daemon_socket: opts.socket.clone(),
            started_at,
            activity: activity::Activity::default(),
            containers: container::Containers::new(opts.container_proc_root),
            llm: review::llm::LlmState::default(),
            stop_requested: tokio::sync::Notify::new(),
        });
        if let Some(p) = opts.su_client_exe.take() {
            let _ = inner.ssh.su_client.set(p);
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = vec![tokio::spawn(transport::serve(inner.clone(), listener, shutdown_rx))];
        tasks.push(tokio::spawn(session_watch::run(inner.clone(), opts.session_source)));
        tasks.push(tokio::spawn(gui_launch::run(inner.clone())));
        // Writes the revocation list to the vault right after a revoke or narrowing (the
        // sweeper is the fallback, with backoff).
        let me = inner.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                me.grantkeys.flush_wake.notified().await;
                me.flush_all_revocations().await;
            }
        }));
        let me = inner.clone();
        tasks.push(tokio::spawn(async move {
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            loop {
                sweep.tick().await;
                me.sweep().await;
            }
        }));
        let d = Self { inner, socket: opts.socket, shutdown_tx, tasks: Mutex::new(tasks) };
        let hash = d.inner.start_hash(&opts.config);
        d.inner.startup_config(opts.config, hash).await;
        d.resume_kept_sessions();
        d.inner.hub_links_start();
        d.inner.remote_links_start();
        Ok(d)
    }

    /// Path of the IPC socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// The hub approver key (ADR 0028) from the vault of the default account; `create` makes
    /// it (and the vault item) when there is none. Needs the account unlocked. Tests and the
    /// attach flow use this; the key never leaves the daemon otherwise.
    ///
    /// # Errors
    ///
    /// If the key cannot be read or created, with the reason.
    pub async fn approver_key(
        &self,
        create: bool,
    ) -> std::result::Result<ed25519_dalek::SigningKey, String> {
        self.inner.approver_key(create).await.map_err(|e| e.text())
    }

    /// Whether the approver key is in memory right now.
    pub fn approver_key_cached(&self) -> bool {
        self.inner.hublinks.has_key()
    }

    /// Directory of the daemon state.
    pub fn state_dir(&self) -> &Path {
        &self.inner.state_dir
    }

    /// The grant database.
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The configured accounts.
    pub fn accounts(&self) -> &AccountManager {
        &self.inner.accounts
    }

    /// Snapshot of the active configuration.
    pub fn config(&self) -> Arc<Config> {
        self.inner.cfg()
    }

    /// Re-reads and validates the configuration file (SIGHUP). Invalid: the old configuration
    /// stays active and the error is returned and logged. Changes that weaken guarded settings
    /// are held until an approver confirms them (ADR 0024); see [`ReloadReport::held`].
    ///
    /// # Errors
    ///
    /// If there is no configuration file, or the new one cannot be read or is invalid.
    pub async fn reload_config(&self) -> Result<ReloadReport> {
        if self.inner.config_path.is_none() {
            return Err(Error::Other("no configuration file to reload".into()));
        }
        self.inner.reload_guarded().await
    }

    /// The configuration change held for a confirmation, if any.
    pub fn config_pending(&self) -> Option<sesa_ipc::proto::PendingConfigInfo> {
        self.inner.guard.pending_info()
    }

    /// Accepts or rejects the held change `hash` (what an approver does through the IPC
    /// request `config_decide`).
    ///
    /// # Errors
    ///
    /// If the daemon rejects the decision, with its message.
    pub async fn config_decide(&self, hash: &str, accept: bool) -> Result<ReloadReport> {
        self.inner.config_decide(hash, accept, config_guard::Actor::Api).await.map_err(
            |r| match r {
                Response::Error { message, .. } => Error::Other(message),
                _ => Error::Other("config decision failed".into()),
            },
        )
    }

    /// Drops the signing keys of `account` and loads them again (key item read, migration if
    /// it is still due). What an unlock does; used by tests and maintenance tools.
    pub async fn reopen_grant_keys(&self, account: &str) {
        let id = sesa_core::ids::AccountId::new(account.to_owned());
        self.inner.grant_keys_drop(&id);
        self.inner.grant_keys_open(&id).await;
    }

    /// Forgets the loaded grant keys of an account as a lock does (tests).
    pub fn drop_grant_keys(&self, account: &str) {
        let id = sesa_core::ids::AccountId::new(account.to_owned());
        self.inner.grant_keys_drop(&id);
    }

    /// Runs the unlock hook of the grant keys without dropping loaded keys first (tests: the
    /// sweeper may have loaded them before the hook ran).
    pub async fn open_grant_keys(&self, account: &str) {
        let id = sesa_core::ids::AccountId::new(account.to_owned());
        self.inner.grant_keys_open(&id).await;
    }

    /// Waits until the background cleanup of the old grant mirror (ADR 0039) is finished.
    pub async fn wait_for_grant_cleanup(&self) {
        self.inner.wait_for_cleanup().await;
    }

    /// Runs one maintenance pass now (normally every 30 s).
    pub async fn sweep_now(&self) {
        self.inner.sweep().await;
    }

    /// Completes when a client has asked the daemon to end (`Request::Shutdown`); the owner of
    /// the daemon then calls [`Daemon::shutdown`].
    pub async fn shutdown_requested(&self) {
        self.inner.stop_requested.notified().await;
    }

    /// Takes over the server sessions the last shutdown left in the keyring (ADR 0042), in
    /// the background: the keyring and the server must not delay the start.
    fn resume_kept_sessions(&self) {
        let resume = self.inner.cfg().daemon.restart_token_ttl_secs > 0;
        let mut tasks = self.tasks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (account, entry) in self.inner.accounts.all() {
            let inner = self.inner.clone();
            tasks.push(tokio::spawn(async move {
                match entry.raw.resume_kept_session(resume).await {
                    Ok(true) => {
                        let status = entry.backend.status().await;
                        let _ = inner.events.send(Event::LockStateChanged { account, status });
                    }
                    Ok(false) => {}
                    Err(e) => tracing::warn!(%account, "cannot resume the session: {e}"),
                }
            }));
        }
    }

    /// Only here, on an orderly stop: a lock keeps nothing outside the process.
    async fn keep_sessions_for_restart(&self) {
        let ttl = self.inner.cfg().daemon.restart_token_ttl();
        for (account, entry) in self.inner.accounts.all() {
            let kept = entry.raw.keep_session_for_restart(ttl);
            match tokio::time::timeout(KEEP_SESSION_TIMEOUT, kept).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!(%account, "cannot keep the session: {e}"),
                Err(_) => tracing::warn!(%account, "the keyring did not answer, session not kept"),
            }
        }
    }

    /// Locks all accounts, stops serving and removes the socket.
    pub async fn shutdown(&self) {
        let _ = self.inner.lock_accounts(None).await;
        let _ = self.shutdown_tx.send(true);
        self.keep_sessions_for_restart().await;
        self.inner.ssh.stop();
        self.inner.vault.stop();
        self.inner.hub.stop();
        self.inner.hublinks.stop();
        let tasks: Vec<_> = std::mem::take(
            &mut *self.tasks.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // Windows: let the answer to `Request::Shutdown` leave before the connections end.
        #[cfg(windows)]
        tokio::time::sleep(Duration::from_millis(50)).await;
        for t in tasks {
            t.abort();
            // Windows: the pipe of the daemon is free once its listener is gone.
            #[cfg(windows)]
            let _ = t.await;
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Daemon {
    /// Last `n` audit events (oldest first).
    pub fn audit_tail(&self, n: usize) -> Vec<AuditEvent> {
        self.inner.audit.tail(n)
    }
}
