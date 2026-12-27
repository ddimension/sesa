//! Agent Ed25519 keys and credential resolution.
//!
//! Key file `<config dir>/sesa/agents/<name>.key` (mode 0600), two text lines:
//!
//! ```text
//! <base64 of the 32-byte Ed25519 seed>
//! agent_id: <uuid>        (written once the pairing was approved)
//! project: <path>         (project pairings, `sesa mcp --agent auto`)
//! ```

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use sesa_core::ids::AgentId;
use sesa_ipc::proto::auth_message;

use crate::error::{Error, Result};
use crate::fsutil::write_private;

/// Selects an agent key by name (instead of a bearer token).
pub const ENV_AGENT: &str = "SESA_AGENT";

/// Ed25519 identity of an agent. The seed is zeroized on drop (by `ed25519-dalek`).
pub struct AgentKey {
    signing: SigningKey,
    agent_id: Option<AgentId>,
    project: Option<PathBuf>,
}

impl std::fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentKey")
            .field("agent_id", &self.agent_id)
            .finish_non_exhaustive()
    }
}

impl AgentKey {
    /// New random key (OS-seeded CSPRNG), not yet bound to an agent id.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let k = Self::from_seed(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        k
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
            agent_id: None,
            project: None,
        }
    }

    /// Records the project root this key was created for.
    pub fn with_project(mut self, project: PathBuf) -> Self {
        self.project = Some(project);
        self
    }

    pub fn project(&self) -> Option<&Path> {
        self.project.as_deref()
    }

    pub fn with_agent_id(mut self, id: AgentId) -> Self {
        self.agent_id = Some(id);
        self
    }

    pub fn agent_id(&self) -> Option<AgentId> {
        self.agent_id
    }

    /// Base64 public key as sent in `PairStart`.
    pub fn public_key_b64(&self) -> String {
        B64.encode(self.signing.verifying_key().to_bytes())
    }

    /// Signs the auth message for a base64 `challenge` of the daemon whose socket has `inode`.
    pub fn sign_challenge(&self, challenge_b64: &str, inode: u64) -> Result<String> {
        let ch = B64
            .decode(challenge_b64)
            .map_err(|_| Error::Other("malformed challenge".into()))?;
        let sig = self.signing.sign(&auth_message(&ch, inode));
        Ok(B64.encode(sig.to_bytes()))
    }

    /// Signs a relay hello (ADR 0016) for a base64 `challenge` of the upstream.
    pub fn sign_relay(
        &self,
        challenge_b64: &str,
        hello: &sesa_ipc::proto::RelayHello,
    ) -> Result<String> {
        let ch = B64
            .decode(challenge_b64)
            .map_err(|_| Error::Other("malformed challenge".into()))?;
        let sig = self
            .signing
            .sign(&sesa_ipc::proto::relay_message(&ch, hello));
        Ok(B64.encode(sig.to_bytes()))
    }

    fn render(&self) -> SecretString {
        let mut s = B64.encode(self.signing.to_bytes());
        s.push('\n');
        if let Some(id) = self.agent_id {
            s.push_str(&format!("agent_id: {id}\n"));
        }
        if let Some(p) = &self.project {
            s.push_str(&format!("project: {}\n", p.display()));
        }
        SecretString::from(s)
    }

    /// Writes the key file atomically with mode 0600.
    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, self.render().expose_secret().as_bytes())?;
        Ok(())
    }

    /// Reads a key file (refuses files accessible by group/others).
    pub fn load(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)
            .map_err(|e| Error::Config(format!("cannot read key file {}: {e}", path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(Error::Config(format!(
                    "key file {} must not be accessible by group/others (mode {:o}); run chmod 600",
                    path.display(),
                    mode & 0o777
                )));
            }
        }
        #[cfg(windows)]
        {
            let _ = meta;
            if let Some(why) = crate::fsutil::private_file_problem(path) {
                return Err(Error::Config(format!("key file {} {why}", path.display())));
            }
        }
        let text = SecretString::from(std::fs::read_to_string(path)?);
        let malformed = || Error::Config(format!("key file {} is malformed", path.display()));
        let mut seed = None;
        let mut id = None;
        let mut project = None;
        for l in text.expose_secret().lines().map(str::trim) {
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some(v) = l.strip_prefix("agent_id:") {
                id = Some(v.trim().parse::<AgentId>().map_err(|_| malformed())?);
            } else if let Some(v) = l.strip_prefix("project:") {
                project = Some(PathBuf::from(v.trim()));
            } else {
                let mut b = B64.decode(l).map_err(|_| malformed())?;
                let arr = <[u8; 32]>::try_from(b.as_slice()).map_err(|_| malformed());
                zeroize::Zeroize::zeroize(&mut b);
                seed = Some(arr?);
            }
        }
        let mut seed = seed.ok_or_else(malformed)?;
        let mut k = Self::from_seed(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        k.agent_id = id;
        k.project = project;
        Ok(k)
    }
}

/// `<config dir>/agents`.
pub fn agents_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("agents")
}

/// Key file of the agent `name`.
pub fn key_path(config_dir: &Path, name: &str) -> Result<PathBuf> {
    // `@` is allowed for project agents (`claude-code@myproj`).
    if !crate::profile::valid_name(&name.replace('@', "-")) {
        return Err(Error::Config(format!(
            "invalid agent name `{name}` for a key file (use letters, digits, `_`, `-`, `.`)"
        )));
    }
    Ok(agents_dir(config_dir).join(format!("{name}.key")))
}

/// Resolved agent credentials.
#[allow(clippy::large_enum_variant)]
pub enum AgentCreds {
    Token(SecretString),
    Key(AgentKey),
    /// An OIDC token of a CI job (ADR 0029): a workload identity without a stored secret.
    Oidc(SecretString),
}

/// Explicit credential sources (command line / options).
#[derive(Debug, Clone, Default)]
pub struct CredSources {
    /// Agent name: key file `<config dir>/agents/<name>.key`.
    pub agent: Option<String>,
    pub key_file: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    /// Name of an environment variable that holds an OIDC token (`--oidc-token-env`).
    pub oidc_env: Option<String>,
    /// File that holds an OIDC token (`--oidc-token-file`).
    pub oidc_file: Option<PathBuf>,
}

/// Reads an OIDC token from the named environment variable or from a file; surrounding
/// whitespace is removed, an empty value is an error. The token is never taken from argv.
pub fn load_oidc_token(
    env_name: Option<&str>,
    file: Option<&Path>,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<SecretString> {
    let raw = match (env_name, file) {
        (Some(n), _) => get_env(n).ok_or_else(|| {
            Error::Config(format!(
                "the environment variable {n} (--oidc-token-env) is not set"
            ))
        })?,
        (None, Some(p)) => std::fs::read_to_string(p).map_err(|e| {
            Error::Config(format!("cannot read OIDC token file {}: {e}", p.display()))
        })?,
        (None, None) => return Err(Error::Config("no OIDC token source".into())),
    };
    let t = raw.trim();
    if t.is_empty() {
        return Err(Error::Config("the OIDC token is empty".into()));
    }
    Ok(SecretString::from(t.to_owned()))
}

/// Precedence: `--oidc-token-env` / `--oidc-token-file` (a CI job), `--key-file`, `--agent`, `--token-file`, then `SESA_AGENT`, then the bearer
/// sources of [`crate::load_token`] (`SESA_TOKEN_FILE`, `SESA_TOKEN`, default token file).
pub fn load_creds(
    src: &CredSources,
    config_file: &Path,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<AgentCreds> {
    let config_dir = config_file.parent().unwrap_or_else(|| Path::new("."));
    if src.oidc_env.is_some() || src.oidc_file.is_some() {
        return load_oidc_token(src.oidc_env.as_deref(), src.oidc_file.as_deref(), &get_env)
            .map(AgentCreds::Oidc);
    }
    if let Some(p) = &src.key_file {
        return AgentKey::load(p).map(AgentCreds::Key);
    }
    if let Some(n) = &src.agent {
        return AgentKey::load(&key_path(config_dir, n)?).map(AgentCreds::Key);
    }
    if src.token_file.is_none()
        && let Some(n) = get_env(ENV_AGENT).filter(|s| !s.is_empty())
    {
        return AgentKey::load(&key_path(config_dir, &n)?).map(AgentCreds::Key);
    }
    let default = crate::default_token_file(config_file);
    crate::load_token(src.token_file.as_deref(), Some(&default), get_env)
        .map_err(|e| match e {
            Error::Config(m) if m.starts_with("no agent token") => Error::Config(format!(
                "no agent credentials: use --agent NAME, --key-file, --token-file, {ENV_AGENT}, \
             SESA_TOKEN_FILE or SESA_TOKEN (run `sesa pair --name NAME` first)"
            )),
            other => other,
        })
        .map(AgentCreds::Token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_roundtrip_and_perms() {
        let d = tempfile::tempdir().unwrap();
        let p = key_path(d.path(), "codex").unwrap();
        let id = AgentId::new();
        let k = AgentKey::generate();
        let pk = k.public_key_b64();
        k.with_agent_id(id).save(&p).unwrap();
        sesa_platform::fs::check_private(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let l = AgentKey::load(&p).unwrap();
        assert_eq!(l.agent_id(), Some(id));
        assert_eq!(l.public_key_b64(), pk);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(AgentKey::load(&p).is_err());
        }
        assert!(key_path(d.path(), "../x").is_err());
    }

    #[test]
    fn creds_precedence() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("config.toml");
        let id = AgentId::new();
        AgentKey::generate()
            .with_agent_id(id)
            .save(&key_path(d.path(), "a").unwrap())
            .unwrap();
        let env = |k: &str| match k {
            ENV_AGENT => Some("a".to_owned()),
            "SESA_TOKEN" => Some("sesa_env".to_owned()),
            _ => None,
        };
        let AgentCreds::Key(k) = load_creds(&CredSources::default(), &cfg, env).unwrap() else {
            panic!("env agent")
        };
        assert_eq!(k.agent_id(), Some(id));
        // an explicit token file beats SESA_AGENT
        let tf = d.path().join("t");
        std::fs::write(&tf, "sesa_file\n").unwrap();
        sesa_platform::fs::set_private(&tf).unwrap();
        let src = CredSources {
            token_file: Some(tf),
            ..Default::default()
        };
        assert!(matches!(
            load_creds(&src, &cfg, env).unwrap(),
            AgentCreds::Token(_)
        ));
        // nothing configured
        assert!(load_creds(&CredSources::default(), &cfg, |_| None).is_err());
        // unknown agent
        let src = CredSources {
            agent: Some("nope".into()),
            ..Default::default()
        };
        assert!(load_creds(&src, &cfg, |_| None).is_err());
    }
}
