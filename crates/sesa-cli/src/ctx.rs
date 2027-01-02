//! Shared context, error type with exit codes, and connection helpers.

use std::io::IsTerminal;
use std::path::PathBuf;

use sesa_client::proto::{ClientKind, ErrorCode};
use sesa_client::{Client, Resolved};

/// Success.
pub const EXIT_OK: u8 = 0;
/// General error.
pub const EXIT_ERROR: u8 = 1;
/// 2 is reserved by clap for usage errors.
pub const EXIT_DENIED: u8 = 3;
/// The daemon is not reachable.
pub const EXIT_UNREACHABLE: u8 = 4;
/// Account locked or not authorized.
pub const EXIT_LOCKED: u8 = 5;
/// Request pending (`--no-wait`).
pub const EXIT_PENDING: u8 = 6;
/// `sesa verify`: the candidate does not match.
pub const EXIT_NO_MATCH: u8 = 7;

/// A failure with its exit code.
#[derive(Debug)]
pub struct CliError {
    /// Process exit code.
    pub code: u8,
    /// Error message.
    pub msg: String,
    /// Suggestion printed after the message.
    pub hint: Option<String>,
}

/// Result of a CLI command.
pub type Res<T> = Result<T, CliError>;

impl CliError {
    /// Error with an exit code.
    pub fn new(code: u8, msg: impl Into<String>) -> Self {
        Self { code, msg: msg.into(), hint: None }
    }
    /// Error with exit code 1.
    pub fn err(msg: impl Into<String>) -> Self {
        Self::new(EXIT_ERROR, msg)
    }
    /// Adds a suggestion.
    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.hint = Some(h.into());
        self
    }
}

impl From<sesa_client::Error> for CliError {
    fn from(e: sesa_client::Error) -> Self {
        use sesa_client::Error as E;
        let code = match &e {
            E::Connect { .. } => EXIT_UNREACHABLE,
            E::Server {
                code:
                    ErrorCode::Locked
                    | ErrorCode::Unauthorized
                    | ErrorCode::Forbidden
                    | ErrorCode::PresenceRequired,
                ..
            }
            | E::Rejected { .. } => EXIT_LOCKED,
            _ => EXIT_ERROR,
        };
        let mut c = Self::new(code, e.to_string());
        match &e {
            E::Connect { .. } => {
                c.hint = Some("is `sesad` running? (see `sesa --help`, --socket)".into());
            }
            // the expired-session message already says what to do
            E::Server { code: ErrorCode::Locked, message }
                if !message.contains(sesa_client::SESSION_EXPIRED_MARK) =>
            {
                c.hint = Some("unlock the account with `sesa login <account>`".into());
            }
            E::Server { code: ErrorCode::PresenceRequired, .. } => {
                c.hint = Some("run `sesa approver unlock` on a terminal".into());
            }
            E::Server { message, .. } if message.starts_with(CLI_DISABLED) => {
                c.hint = cli_disabled_hint();
            }
            _ => {}
        }
        c
    }
}

/// How the daemon (and the CLI) refuse approver requests with `[approver] cli = false`.
pub const CLI_DISABLED: &str = "the CLI approver is disabled; use the sesa GUI";

/// Windows only, where `cli = false` is the default: how to switch the CLI approver on. Accepting
/// the change needs an approver, which is then only the GUI.
pub fn cli_disabled_hint() -> Option<String> {
    cfg!(windows).then(|| {
        "this is the default on Windows. To enable it: `sesa config set approver.cli true`, \
         then confirm the held change in the sesa GUI"
            .to_owned()
    })
}

/// What a message says about a file that only the user can read.
pub const PRIVATE_FILE: &str = if cfg!(windows) { "readable by you only" } else { "mode 0600" };

/// The error for a CLI approver that is switched off.
pub fn cli_disabled() -> CliError {
    let mut e = CliError::new(EXIT_LOCKED, CLI_DISABLED);
    e.hint = cli_disabled_hint();
    e
}

/// Implements `From` for error types that become a generic CLI error with their message.
macro_rules! from_err {
    ($($t:ty),*) => {$(
        impl From<$t> for CliError {
            fn from(e: $t) -> Self { Self::err(e.to_string()) }
        }
    )*};
}
from_err!(
    std::io::Error,
    serde_json::Error,
    sesa_core::config::ConfigError,
    sesa_core::duration::DurationError,
    sesa_core::mapping::MappingError,
    sesa_core::item_ref::ItemRefError,
    toml::de::Error,
    toml::ser::Error,
    dialoguer::Error,
    uuid::Error
);

/// What every command needs.
pub struct Ctx {
    /// Socket, state and config locations.
    pub paths: Resolved,
    /// `--json`.
    pub json: bool,
    /// Attached hub the approver commands act on (`--hub`, ADR 0028).
    pub hub: Option<String>,
}

/// The home directory: `HOME`, on Windows `USERPROFILE` (Git Bash sets `HOME` to a POSIX path).
pub fn home_dir_from(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    env(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// [`home_dir_from`] with the process environment.
pub fn home_dir() -> Option<PathBuf> {
    home_dir_from(|k| std::env::var(k).ok())
}

impl Ctx {
    /// Resolves the paths from flags and environment.
    pub fn new(socket: Option<PathBuf>, config: Option<PathBuf>, json: bool) -> Res<Self> {
        let paths = sesa_client::resolve(socket, config, |k| std::env::var(k).ok())?;
        Ok(Self { paths, json, hub: None })
    }

    /// Starts `sesad` if it is not running and autostart is enabled (config
    /// `autostart_daemon`, `SESA_NO_AUTOSTART`). A failure is reported on stderr; the
    /// following connect then fails with the usual "unreachable" error.
    pub async fn ensure_daemon(&self) {
        match sesa_client::daemon::ensure_running(&self.paths).await {
            Ok(sesa_client::daemon::Autostart::Spawned(pid)) => {
                if !self.json {
                    eprintln!(
                        "sesa: sesad was not running; started it (pid {pid}, log {})",
                        sesa_client::daemon::log_path(&self.paths.state_dir).display()
                    );
                }
            }
            Ok(sesa_client::daemon::Autostart::Service) => {
                if !self.json {
                    eprintln!(
                        "sesa: sesad was not running; started the systemd user unit sesad.service"
                    );
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("sesa: cannot start sesad automatically: {e}"),
        }
    }

    /// Prints the version-mismatch warning (once per process) to stderr.
    #[expect(clippy::unused_self, reason = "public method called on the context")]
    pub fn warn_version(&self, c: &Client) {
        static ONCE: std::sync::Once = std::sync::Once::new();
        if let Some(w) = c.version_warning() {
            ONCE.call_once(|| eprintln!("sesa: warning: {w}"));
        }
    }

    /// Approver connection after the presence check (ADR 0023): on a terminal the user is
    /// asked for the PIN / master password if the terminal holds no CLI approver session yet.
    pub async fn approver(&self) -> Res<Client> {
        let c = self.approver_raw().await?;
        crate::cmd::presence::ensure(self, &c).await?;
        Ok(c)
    }

    /// Approver connection without the presence check (`sesa approver ...`, `sesa login`).
    pub async fn approver_raw(&self) -> Res<Client> {
        self.ensure_daemon().await;
        let c =
            Client::connect_approver(&self.paths.socket, &self.paths.state_dir, ClientKind::Cli)
                .await?;
        self.warn_version(&c);
        if let Some(h) = &self.hub {
            c.set_target(h);
        }
        Ok(c)
    }

    /// Connects without credentials (pairing role), e.g. to read the daemon version. No
    /// autostart, no warning.
    pub async fn pairing(&self, name: &str) -> Res<Client> {
        Ok(Client::connect_pairing(&self.paths.socket, name, ClientKind::Cli).await?)
    }

    /// Pairing connection for `sesa pair` (autostart, version warning).
    pub async fn pairing_started(&self, name: &str) -> Res<Client> {
        self.ensure_daemon().await;
        let c = self.pairing(name).await?;
        self.warn_version(&c);
        Ok(c)
    }

    /// Connects as a paired agent (Ed25519 key or bearer token, see `sesa_client::load_creds`).
    pub async fn agent(&self, t: &crate::cli::TokenArg) -> Res<Client> {
        let creds = self.creds(t)?;
        self.ensure_daemon().await;
        let c = Client::connect_creds(&self.paths.socket, &creds, ClientKind::Cli).await?;
        self.warn_version(&c);
        Ok(c)
    }

    /// Credentials of the project paired through `.sesa/agent.toml` (same detection as
    /// `sesa mcp --agent auto`: `SESA_PROJECT`, else the git root of the working directory),
    /// used only when no explicit source (`--agent`, `--key-file`, `--token-file`,
    /// `SESA_AGENT`, `SESA_TOKEN_FILE`, `SESA_TOKEN`) is given.
    pub(crate) fn project_creds(
        &self,
        t: &crate::cli::TokenArg,
    ) -> Option<sesa_client::AgentCreds> {
        use sesa_client::project::{self, Pairing, RootInputs};
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        if t.agent.is_some()
            || t.key_file.is_some()
            || t.token_file.is_some()
            || t.oidc_token_env.is_some()
            || t.oidc_token_file.is_some()
            || env(sesa_client::ENV_AGENT).is_some()
            || env(sesa_client::ENV_TOKEN_FILE).is_some()
            || env(sesa_client::ENV_TOKEN).is_some()
        {
            return None;
        }
        let det = project::detect_root(&RootInputs {
            explicit: env(project::ENV_PROJECT).map(PathBuf::from),
            own_cwd: std::env::current_dir().ok(),
            home: home_dir_from(env),
            ..Default::default()
        })
        .ok()?;
        let Pairing::Paired { name, key_file, .. } =
            project::lookup(&self.config_dir(), &det.root, "agent")
        else {
            return None;
        };
        let key = sesa_client::AgentKey::load(&key_file).ok()?;
        if env("SESA_VERBOSE").is_some() {
            eprintln!(
                "sesa: using the agent identity {name} of the project {}",
                det.root.display()
            );
        }
        Some(sesa_client::AgentCreds::Key(key))
    }

    /// Agent credentials; a paired project wins over the default sources.
    pub fn creds(&self, t: &crate::cli::TokenArg) -> Res<sesa_client::AgentCreds> {
        if let Some(c) = self.project_creds(t) {
            return Ok(c);
        }
        Ok(sesa_client::load_creds(&t.sources(), &self.paths.config_file, |k| {
            std::env::var(k).ok()
        })?)
    }

    /// Windows with `[approver] cli` off (the default there): only the GUI approves, so
    /// messages do not name the approver commands. Never on Linux.
    pub fn gui_only(&self) -> bool {
        cfg!(windows)
            && !self.paths.config.as_ref().map_or_else(
                || sesa_core::config::ApproverConfig::default().cli,
                |c| c.approver.cli,
            )
    }

    /// Printed below "pending approval: request ...".
    pub fn how_to_approve(&self, request_id: impl std::fmt::Display) -> String {
        if self.gui_only() {
            "approve it in the sesa GUI".to_owned()
        } else {
            format!("approve with `sesa approve` or `sesa decide {request_id} --approve`")
        }
    }

    /// Directory of the config file (`$XDG_CONFIG_HOME/sesa`).
    pub fn config_dir(&self) -> PathBuf {
        self.paths.config_file.parent().map_or_else(|| PathBuf::from("."), PathBuf::from)
    }

    /// Interactive terminal on stdin and stderr, and not in `--json` mode.
    pub fn interactive(&self) -> bool {
        !self.json && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }
}

pub use sesa_client::fsutil::write_private;
