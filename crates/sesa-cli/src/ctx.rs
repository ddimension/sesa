//! Shared context, error type with exit codes, and connection helpers.

use std::io::IsTerminal;
use std::path::PathBuf;

use secrecy::SecretString;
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
    toml_edit::TomlError,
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

    pub async fn approver(&self) -> Res<Client> {
        Ok(
            Client::connect_approver(&self.paths.socket, &self.paths.state_dir, ClientKind::Cli)
                .await?,
        )
    }

    pub async fn agent(&self, token_file: Option<&std::path::Path>) -> Res<Client> {
        let token = self.token(token_file)?;
        Ok(Client::connect_agent(&self.paths.socket, &token, ClientKind::Cli).await?)
    }

    pub fn token(&self, token_file: Option<&std::path::Path>) -> Res<SecretString> {
        let default = sesa_client::default_token_file(&self.paths.config_file);
        Ok(sesa_client::load_token(token_file, Some(&default), |k| {
            std::env::var(k).ok()
        })?)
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

/// Atomically writes `data` to `path` with mode 0600 (tmp file in the same directory + rename).
pub fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let name = path
        .file_name()
        .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}
