//! Agent token sources: file, `SESA_TOKEN_FILE`, `SESA_TOKEN` (least preferred), default file.

use std::path::{Path, PathBuf};

use secrecy::SecretString;

use crate::error::{Error, Result};

/// Names a file that holds the agent token.
pub const ENV_TOKEN_FILE: &str = "SESA_TOKEN_FILE";
/// Least preferred: environment variables leak into child processes and `/proc/<pid>/environ`.
pub const ENV_TOKEN: &str = "SESA_TOKEN";

/// `<config dir>/sesa/token`, used when nothing else is given.
#[must_use]
pub fn default_token_file(config_file: &Path) -> PathBuf {
    config_file.with_file_name("token")
}

/// Refuses a token file that group or others can access.
#[cfg(unix)]
fn check_access(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| Error::Config(format!("cannot read token file {}: {e}", path.display())))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(Error::Config(format!(
            "token file {} must not be accessible by group/others (mode {:o}); run chmod 600",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

/// Refuses a token file whose access rules are not private.
#[cfg(windows)]
fn check_access(path: &Path) -> Result<()> {
    std::fs::metadata(path)
        .map_err(|e| Error::Config(format!("cannot read token file {}: {e}", path.display())))?;
    match crate::fsutil::private_file_problem(path) {
        Some(why) => Err(Error::Config(format!("token file {} {why}", path.display()))),
        None => Ok(()),
    }
}

/// Refuses a file that other users can access.
fn read_file(path: &Path) -> Result<SecretString> {
    check_access(path)?;
    let s = std::fs::read_to_string(path)?;
    let s = s.trim();
    if s.is_empty() {
        return Err(Error::Config(format!("token file {} is empty", path.display())));
    }
    Ok(SecretString::from(s.to_owned()))
}

/// Resolves the agent token: explicit file, then `SESA_TOKEN_FILE`, then `SESA_TOKEN`, then the
/// default file (if it exists).
///
/// # Errors
///
/// Fails if no token is found or a token file is unsafe, unreadable or empty.
pub fn load_token(
    explicit_file: Option<&Path>,
    default_file: Option<&Path>,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<SecretString> {
    if let Some(p) = explicit_file {
        return read_file(p);
    }
    if let Some(p) = get_env(ENV_TOKEN_FILE).filter(|s| !s.is_empty()) {
        return read_file(Path::new(&p));
    }
    if let Some(t) = get_env(ENV_TOKEN).filter(|s| !s.trim().is_empty()) {
        return Ok(SecretString::from(t.trim().to_owned()));
    }
    if let Some(p) = default_file.filter(|p| p.exists()) {
        return read_file(p);
    }
    Err(Error::Config(format!(
        "no agent token: use --token-file, {ENV_TOKEN_FILE} or {ENV_TOKEN} (run `sesa pair` first)"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn precedence_and_permissions() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("t");
        std::fs::write(&f, "sesa_file\n").unwrap();
        sesa_platform::fs::set_private(&f).unwrap();
        let env = |k: &str| match k {
            ENV_TOKEN => Some("sesa_env".to_owned()),
            _ => None,
        };
        assert_eq!(load_token(Some(&f), None, env).unwrap().expose_secret(), "sesa_file");
        assert_eq!(load_token(None, None, env).unwrap().expose_secret(), "sesa_env");
        let envf = |k: &str| (k == ENV_TOKEN_FILE).then(|| f.display().to_string());
        assert_eq!(load_token(None, None, envf).unwrap().expose_secret(), "sesa_file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_token(Some(&f), None, |_| None).is_err());
        }
        assert!(load_token(None, None, |_| None).is_err());
    }
}
