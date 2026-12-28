//! Update notification (ADR 0041): the latest release announced on GitHub and what was last seen
//! of it (`state_dir/update.json`, written by the GUI, read by `sesa doctor`).

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sesa_core::config::{Config, ConfigError};
use sesa_core::version::{is_newer, release_key};

/// Manifest of the latest release, in the format of the Tauri updater.
pub const LATEST_URL: &str =
    "https://github.com/ddimension/sesa/releases/latest/download/latest.json";
/// File in the state directory holding [`State`].
const STATE_FILE: &str = "update.json";
/// Manifest size limit in bytes.
const MAX_MANIFEST: usize = 256 * 1024;

/// A release as announced by the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Release {
    /// Version as `x.y.z`.
    pub version: String,
    /// Release notes, may be empty.
    #[serde(default)]
    pub notes: String,
}

/// What the GUI remembers between runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Newest version seen in the manifest.
    pub latest: Option<String>,
    /// Release notes of that version.
    pub notes: String,
    /// Version the user was notified about, so each one is announced once.
    pub notified: Option<String>,
}

/// `[update] check`, read from the file each time so that an opt-out applies at once. A missing
/// file means the default (on); a file that cannot be read means off.
#[must_use]
pub fn enabled(config_file: &Path) -> bool {
    match Config::load(config_file) {
        Ok(c) => c.update.check,
        Err(ConfigError::Io { source, .. }) => source.kind() == std::io::ErrorKind::NotFound,
        Err(_) => false,
    }
}

/// The default state if the file is missing or unreadable.
#[must_use]
pub fn load_state(state_dir: &Path) -> State {
    std::fs::read(state_dir.join(STATE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// # Errors
///
/// Fails if the file cannot be written.
pub fn save_state(state_dir: &Path, state: &State) -> std::io::Result<()> {
    let data = serde_json::to_vec(state)?;
    crate::fsutil::write_private(&state_dir.join(STATE_FILE), &data)
}

/// The known release that is newer than `current`, unless the check is switched off.
#[must_use]
pub fn available(config_file: &Path, state_dir: &Path, current: &str) -> Option<Release> {
    if !enabled(config_file) {
        return None;
    }
    let state = load_state(state_dir);
    let version = state.latest.filter(|v| release_key(v).is_some() && is_newer(v, current))?;
    Some(Release { version, notes: state.notes })
}

/// Parses the manifest; the version must be `x.y.z` (it becomes part of the release link).
///
/// # Errors
///
/// Returns a message for invalid JSON or a version that is not `x.y.z`.
pub fn parse_latest(body: &[u8]) -> Result<Release, String> {
    let r: Release = serde_json::from_slice(body).map_err(|e| format!("bad manifest: {e}"))?;
    if release_key(&r.version).is_none() {
        return Err("bad version in the manifest".to_owned());
    }
    Ok(r)
}

/// One GET of [`LATEST_URL`], without any identification beyond the program name.
///
/// # Errors
///
/// Returns a message for a failed request, an oversized or an invalid manifest.
pub async fn fetch_latest() -> Result<Release, String> {
    let err = |e: reqwest::Error| e.to_string();
    let tls = sesa_core::tls::http_client_config().map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .user_agent("sesa")
        .build()
        .map_err(err)?;
    let mut response = client
        .get(LATEST_URL)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(err)?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(err)? {
        if body.len() + chunk.len() > MAX_MANIFEST {
            return Err("manifest too large".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    parse_latest(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_updater_manifest() {
        let r = parse_latest(
            br#"{"version":"0.4.1","notes":"n","pub_date":"2026-12-28T00:00:00Z","platforms":{}}"#,
        )
        .unwrap();
        assert_eq!((r.version.as_str(), r.notes.as_str()), ("0.4.1", "n"));
        assert!(parse_latest(br#"{"version":"0.4.1/../x"}"#).is_err());
        assert!(parse_latest(b"<html>").is_err());
    }

    #[test]
    fn available_needs_a_newer_release_and_the_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let state = State { latest: Some("0.4.1".to_owned()), ..State::default() };
        save_state(dir.path(), &state).unwrap();
        assert_eq!(load_state(dir.path()), state);
        // no config file: the default is on
        assert!(available(&config, dir.path(), "0.4.0+abc").is_some());
        assert!(available(&config, dir.path(), "0.4.1").is_none());
        std::fs::write(&config, "[update]\ncheck = false\n").unwrap();
        assert!(!enabled(&config));
        assert!(available(&config, dir.path(), "0.4.0").is_none());
        std::fs::write(&config, "[update\n").unwrap();
        assert!(!enabled(&config));
    }
}
