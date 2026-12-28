//! Socket, state and config locations, and the approver secret.

use std::path::{Path, PathBuf};

use secrecy::SecretString;
use sesa_core::config::{Config, Dirs};

use crate::error::{Error, Result};

/// Overrides the daemon socket path.
pub const ENV_SOCKET: &str = "SESA_SOCKET";
/// Overrides the state directory (where `approver.key` lives).
pub const ENV_STATE_DIR: &str = "SESA_STATE_DIR";

/// Resolved locations.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// `config.toml` in use.
    pub config_file: PathBuf,
    /// Daemon socket.
    pub socket: PathBuf,
    /// Directory with `approver.key`.
    pub state_dir: PathBuf,
    /// Parsed configuration if the file exists and is valid.
    pub config: Option<Config>,
    /// `autostart_daemon` of the config (default true) and not disabled by `SESA_NO_AUTOSTART`.
    pub autostart: bool,
}

/// Precedence for the socket: explicit argument, `SESA_SOCKET`, `[paths].socket`, XDG default.
/// State dir: `SESA_STATE_DIR`, `[paths].state_dir`, XDG default.
///
/// # Errors
///
/// Fails if the default directories cannot be determined.
pub fn resolve(
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<Resolved> {
    let dirs = Dirs::from_env_fn(&get_env).map_err(|e| Error::Config(e.to_string()))?;
    let config_file = config
        .or_else(|| get_env("SESA_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| dirs.config_file.clone());
    let cfg = Config::load(&config_file).ok();
    let socket = socket
        .or_else(|| get_env(ENV_SOCKET).filter(|s| !s.is_empty()).map(PathBuf::from))
        .or_else(|| cfg.as_ref().and_then(|c| c.paths.socket.clone()))
        .unwrap_or_else(|| dirs.socket.clone());
    let state_dir = get_env(ENV_STATE_DIR)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| cfg.as_ref().and_then(|c| c.paths.state_dir.clone()))
        .unwrap_or_else(|| dirs.state_dir.clone());
    let autostart = cfg.as_ref().is_none_or(|c| c.autostart_daemon)
        && !get_env(crate::daemon::ENV_NO_AUTOSTART).is_some_and(|v| !v.is_empty() && v != "0");
    Ok(Resolved { config_file, socket, state_dir, config: cfg, autostart })
}

/// Reads `state_dir/approver.key` (refuses files accessible by group/others).
///
/// # Errors
///
/// Fails if the key is missing, unreadable or accessible by group or others.
pub fn read_approver_secret(state_dir: &Path) -> Result<SecretString> {
    let path = state_dir.join("approver.key");
    #[cfg(unix)]
    let meta = std::fs::metadata(&path).map_err(|e| {
        Error::Config(format!(
            "cannot read approver key {}: {e} (is sesad running with this state dir?)",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
        return Err(Error::Config(format!(
            "{} must not be accessible by group/others",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        std::fs::metadata(&path).map_err(|e| {
            Error::Config(format!(
                "cannot read approver key {}: {e} (is sesad running with this state dir?)",
                path.display()
            ))
        })?;
        if let Some(why) = crate::fsutil::private_file_problem(&path) {
            return Err(Error::Config(format!("{} {why}", path.display())));
        }
    }
    let s = std::fs::read_to_string(&path)?.trim().to_owned();
    if s.len() < 32 {
        return Err(Error::Config(format!("{} is malformed", path.display())));
    }
    Ok(SecretString::from(s))
}

// Unix only: XDG paths.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn env_overrides() {
        let env = |k: &str| match k {
            "HOME" => Some("/home/u".to_owned()),
            ENV_SOCKET => Some("/tmp/x.sock".to_owned()),
            _ => None,
        };
        let r = resolve(None, None, env).unwrap();
        assert_eq!(r.socket, PathBuf::from("/tmp/x.sock"));
        assert_eq!(r.state_dir, PathBuf::from("/home/u/.local/state/sesa"));
        let r = resolve(Some("/a.sock".into()), None, env).unwrap();
        assert_eq!(r.socket, PathBuf::from("/a.sock"));
    }
}
