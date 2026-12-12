//! Shared context, error type with exit codes, and connection helpers.

use std::io::IsTerminal;
use std::path::PathBuf;

use sesa_client::proto::{ClientKind, ErrorCode};
use sesa_client::{Client, Resolved};

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
/// 2 is reserved by clap for usage errors.
pub const EXIT_DENIED: u8 = 3;
pub const EXIT_UNREACHABLE: u8 = 4;
pub const EXIT_LOCKED: u8 = 5;
pub const EXIT_PENDING: u8 = 6;

#[derive(Debug)]
pub struct CliError {
    pub code: u8,
    pub msg: String,
    pub hint: Option<String>,
}

pub type Res<T> = Result<T, CliError>;

impl CliError {
    pub fn new(code: u8, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            hint: None,
        }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Self::new(EXIT_ERROR, msg)
    }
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
                code: ErrorCode::Locked | ErrorCode::Unauthorized | ErrorCode::Forbidden,
                ..
            }
            | E::Rejected { .. } => EXIT_LOCKED,
            _ => EXIT_ERROR,
        };
        let mut c = Self::new(code, e.to_string());
        match &e {
            E::Connect { .. } => {
                c.hint = Some("is `sesad` running? (see `sesa --help`, --socket)".into())
            }
            E::Server {
                code: ErrorCode::Locked,
                ..
            } => c.hint = Some("unlock the account with `sesa login <account>`".into()),
            _ => {}
        }
        c
    }
}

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

pub struct Ctx {
    pub paths: Resolved,
    pub json: bool,
}

impl Ctx {
    pub fn new(socket: Option<PathBuf>, config: Option<PathBuf>, json: bool) -> Res<Self> {
        let paths = sesa_client::resolve(socket, config, |k| std::env::var(k).ok())?;
        Ok(Self { paths, json })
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
            Ok(_) => {}
            Err(e) => eprintln!("sesa: cannot start sesad automatically: {e}"),
        }
    }

    /// Prints the version-mismatch warning (once per process) to stderr.
    pub fn warn_version(&self, c: &Client) {
        static ONCE: std::sync::Once = std::sync::Once::new();
        if let Some(w) = c.version_warning() {
            ONCE.call_once(|| eprintln!("sesa: warning: {w}"));
        }
    }

    pub async fn approver(&self) -> Res<Client> {
        self.ensure_daemon().await;
        let c =
            Client::connect_approver(&self.paths.socket, &self.paths.state_dir, ClientKind::Cli)
                .await?;
        self.warn_version(&c);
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

    pub fn creds(&self, t: &crate::cli::TokenArg) -> Res<sesa_client::AgentCreds> {
        Ok(sesa_client::load_creds(
            &t.sources(),
            &self.paths.config_file,
            |k| std::env::var(k).ok(),
        )?)
    }

    /// Directory of the config file (`$XDG_CONFIG_HOME/sesa`).
    pub fn config_dir(&self) -> PathBuf {
        self.paths
            .config_file
            .parent()
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
    }

    /// Interactive terminal on stdin and stderr, and not in `--json` mode.
    pub fn interactive(&self) -> bool {
        !self.json && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }
}

pub use sesa_client::fsutil::write_private;
