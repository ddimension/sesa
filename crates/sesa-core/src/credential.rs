//! Credential helpers (ADR 0017): pure logic shared by the daemon and the helper binaries.
//!
//! Covers the Docker credential-helper wire types, the `git credential` key/value format,
//! registry and host normalisation (Docker Hub aliases, ports, schemes), wildcard matching of
//! configured servers and the field specification of a configured entry. Nothing in here does
//! I/O and nothing logs values.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::selector::FieldSelector;

/// Canonical host of Docker Hub; every alias normalises to it.
pub const DOCKER_HUB_HOST: &str = "index.docker.io";
/// What docker-credential-helpers print when no credential exists.
pub const DOCKER_NOT_FOUND: &str = "credentials not found in native keychain";
/// Longest accepted server / host string.
pub const MAX_SERVER_LEN: usize = 255;
/// Prefix of a literal in `username` / `secret` of a configured entry.
pub const LITERAL_PREFIX: &str = "literal:";
/// Docker's marker for an identity token: the secret is a token, not a password.
pub const TOKEN_USERNAME: &str = "<token>";

/// Error of a credential-helper input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CredError(pub String);

/// Shorthand for an input error.
fn bad<T>(m: impl Into<String>) -> Result<T, CredError> {
    Err(CredError(m.into()))
}

// ---------------------------------------------------------------------------------------------
// Kinds and operations

/// The protocols the helpers speak, plus the Vault-compatible API (ADR 0026), which reuses the
/// request description (`HelperInfo`) of an approval but is not a credential helper: the
/// values go to the tool that asked through the Vault API, never to a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperKind {
    /// `docker-credential-sesa`.
    Docker,
    /// `git-credential-sesa`.
    Git,
    /// A read through the Vault-compatible API (`HelperInfo.target` is the path).
    Vault,
}

impl HelperKind {
    /// Name used on the wire and in output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Git => "git",
            Self::Vault => "vault",
        }
    }
    /// Name of the pseudo agent used when no registered agent matches.
    #[must_use]
    pub const fn pseudo_name(self) -> &'static str {
        match self {
            Self::Docker => "docker client",
            Self::Git => "git client",
            Self::Vault => "vault client",
        }
    }
    /// `Agent::agent_type` of the pseudo agent.
    #[must_use]
    pub const fn pseudo_type(self) -> &'static str {
        match self {
            Self::Docker => "docker-client",
            Self::Git => "git-client",
            Self::Vault => "vault-client",
        }
    }
    /// Command prefix a remembered grant's `command_pattern` is matched against.
    #[must_use]
    pub const fn command_name(self) -> &'static str {
        match self {
            Self::Docker => "docker-credential",
            Self::Git => "git-credential",
            Self::Vault => "vault-api",
        }
    }
    /// Protocol of a pseudo agent's type, if it is one.
    #[must_use]
    pub fn from_pseudo_type(t: &str) -> Option<Self> {
        match t {
            "docker-client" => Some(Self::Docker),
            "git-client" => Some(Self::Git),
            _ => None,
        }
    }
}

impl fmt::Display for HelperKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Operation of a credential helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperOp {
    /// Look up a credential.
    Get,
    /// Save a credential.
    Store,
    /// Delete a credential.
    Erase,
    /// List servers and user names.
    List,
}

impl HelperOp {
    /// Name used by the helper protocols.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Store => "store",
            Self::Erase => "erase",
            Self::List => "list",
        }
    }
    /// Reads a helper verb.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "get" => Some(Self::Get),
            "store" => Some(Self::Store),
            "erase" => Some(Self::Erase),
            "list" => Some(Self::List),
            _ => None,
        }
    }
}

impl fmt::Display for HelperOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------------------------
// Registry / host normalisation

/// Splits `host[:port]` (IPv6 literals in brackets) into lower-case host and optional port.
fn split_host_port(s: &str) -> Result<(String, Option<u16>), CredError> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) =
            rest.split_once(']').ok_or_else(|| CredError("invalid IPv6 literal".into()))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p),
            None if tail.is_empty() => None,
            None => return bad("invalid host"),
        };
        (format!("[{h}]"), port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_owned(), Some(p)),
            Some(_) => return bad("invalid host"),
            None => (s.to_owned(), None),
        }
    };
    let port = match port {
        Some(p) => Some(p.parse::<u16>().map_err(|_| CredError(format!("invalid port `{p}`")))?),
        None => None,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '[' | ']' | ':'))
    {
        return bad("invalid host name");
    }
    Ok((host, port))
}

/// Normalised `host[:port]` of a registry or git host given in any usual form: with or without
/// scheme, user info, path or query. The default port 443 is dropped; Docker Hub aliases
/// (`docker.io`, `index.docker.io`, `registry-1.docker.io`, `https://index.docker.io/v1/`)
/// become [`DOCKER_HUB_HOST`].
///
/// # Errors
///
/// A server string without a usable host or port.
pub fn normalize_server(input: &str) -> Result<String, CredError> {
    let s = input.trim();
    if s.is_empty() || s.len() > MAX_SERVER_LEN * 2 || s.chars().any(char::is_control) {
        return bad("empty or invalid server");
    }
    let rest = s.split_once("://").map_or(s, |(_, r)| r);
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = split_host_port(authority)?;
    if host.len() > MAX_SERVER_LEN {
        return bad("server name is too long");
    }
    if matches!(
        host.as_str(),
        "docker.io" | "index.docker.io" | "registry-1.docker.io" | "registry.hub.docker.com"
    ) {
        return Ok(DOCKER_HUB_HOST.to_owned());
    }
    Ok(match port {
        Some(443) | None => host,
        Some(p) => format!("{host}:{p}"),
    })
}

/// The URL used for URI matching of a docker server: `https://<host[:port]>`.
///
/// # Errors
///
/// An invalid server.
pub fn docker_uri(server: &str) -> Result<String, CredError> {
    Ok(format!("https://{}", normalize_server(server)?))
}

/// Does a configured `pattern` (`host`, `host:port`, `*.example.org`) match a normalised
/// `server`? A pattern without a port matches any port; a wildcard matches subdomains only
/// (not the apex domain).
#[must_use]
pub fn server_matches(pattern: &str, server: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let (pat_host, pat_port) = match pat.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_owned(), p.parse::<u16>().ok())
        }
        _ => (pat.clone(), None),
    };
    let Some((host, port)) = server
        .rsplit_once(':')
        .filter(|(h, p)| !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()))
        .map(|(h, p)| (h.to_owned(), p.parse::<u16>().ok()))
        .or_else(|| Some((server.to_owned(), None)))
    else {
        return false;
    };
    // The default port of a pattern is 443.
    let pat_port = pat_port.filter(|p| *p != 443);
    if pat_port.is_some() && pat_port != port {
        return false;
    }
    let pat_host = if matches!(
        pat_host.as_str(),
        "docker.io" | "registry-1.docker.io" | "registry.hub.docker.com"
    ) {
        DOCKER_HUB_HOST.to_owned()
    } else {
        pat_host
    };
    match pat_host.strip_prefix("*.") {
        Some(suffix) if !suffix.is_empty() => {
            host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"))
        }
        _ => host == pat_host,
    }
}

/// Validates a configured server pattern (`host[:port]`, optional `*.` prefix).
///
/// # Errors
///
/// A pattern that is not `host[:port]` with an optional `*.` prefix.
pub fn validate_server_pattern(p: &str) -> Result<(), CredError> {
    let t = p.trim();
    let base = t.strip_prefix("*.").unwrap_or(t);
    if base.contains('*') || base.contains("://") || base.contains('/') {
        return bad(format!("invalid server pattern `{p}` (host[:port] or *.domain)"));
    }
    split_host_port(base).map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// Field specification of a configured entry

/// `username` / `secret` of a configured entry: a field of the item or a literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredField {
    /// A field of the item.
    Selector(FieldSelector),
    /// `literal:<value>`; also a bare `<token>`.
    Literal(String),
}

impl CredField {
    /// Parses a configured `username` / `secret` value.
    ///
    /// # Errors
    ///
    /// An invalid selector.
    pub fn parse(s: &str) -> Result<Self, CredError> {
        let t = s.trim();
        if t == TOKEN_USERNAME {
            return Ok(Self::Literal(TOKEN_USERNAME.to_owned()));
        }
        if let Some(v) = t.strip_prefix(LITERAL_PREFIX) {
            if v.is_empty() || v.len() > 255 || v.chars().any(char::is_control) {
                return bad("invalid literal (1-255 printable characters)");
            }
            return Ok(Self::Literal(v.to_owned()));
        }
        t.parse::<FieldSelector>()
            .map(Self::Selector)
            .map_err(|e| CredError(format!("invalid field selector `{t}`: {e}")))
    }
}

// ---------------------------------------------------------------------------------------------
// Docker wire format

/// Payload of `docker-credential-* store` and answer of `get`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DockerCreds {
    /// Registry.
    #[serde(rename = "ServerURL", default)]
    pub server_url: String,
    /// User name.
    #[serde(default)]
    pub username: String,
    /// Password or identity token; never logged.
    #[serde(default)]
    pub secret: String,
}

impl fmt::Debug for DockerCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DockerCreds")
            .field("server_url", &self.server_url)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// git credential format

/// Parsed `git credential` input (only the attributes sesa uses are kept).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GitInput {
    /// `protocol` attribute.
    pub protocol: Option<String>,
    /// `host` attribute.
    pub host: Option<String>,
    /// `path` attribute.
    pub path: Option<String>,
    /// `username` attribute.
    pub username: Option<String>,
    /// `password` attribute; redacted in `Debug`.
    pub password: Option<String>,
    /// `capability[]` lines (names only).
    pub capabilities: Vec<String>,
}

#[expect(clippy::missing_fields_in_debug, reason = "`capabilities` is left out of the output")]
impl fmt::Debug for GitInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitInput")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("path", &self.path)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Most lines of a git credential input.
const MAX_GIT_LINES: usize = 200;
/// Longest value of a git credential attribute.
const MAX_GIT_VALUE: usize = 8192;

impl GitInput {
    /// Parses `key=value` lines up to an empty line or the end of the text. Unknown keys
    /// (`wwwauth[]`, `state[]`, ...) are ignored; a `url` attribute is expanded into
    /// protocol, host, path and username (git sends it with `credential.useHttpPath`).
    ///
    /// # Errors
    ///
    /// Oversized or malformed input.
    #[expect(clippy::many_single_char_names, reason = "conventional short names while parsing")]
    pub fn parse(text: &str) -> Result<Self, CredError> {
        let mut g = Self::default();
        for (n, line) in text.split('\n').enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                break;
            }
            if n >= MAX_GIT_LINES {
                return bad("too many credential attributes");
            }
            let Some((k, v)) = line.split_once('=') else {
                return bad("malformed credential line (expected key=value)");
            };
            if v.len() > MAX_GIT_VALUE || v.contains('\0') {
                return bad("credential attribute too long or invalid");
            }
            match k {
                "protocol" => g.protocol = Some(v.to_ascii_lowercase()),
                "host" => g.host = Some(v.to_owned()),
                "path" => g.path = Some(v.to_owned()).filter(|p| !p.is_empty()),
                "username" => g.username = Some(v.to_owned()),
                "password" => g.password = Some(v.to_owned()),
                "capability[]" => g.capabilities.push(v.to_owned()),
                "url" => {
                    let u = url::Url::parse(v)
                        .map_err(|_| CredError("invalid url attribute".into()))?;
                    g.protocol = Some(u.scheme().to_owned());
                    if let Some(h) = u.host_str() {
                        g.host = Some(match u.port() {
                            Some(p) => format!("{h}:{p}"),
                            None => h.to_owned(),
                        });
                    }
                    let p = u.path().trim_start_matches('/');
                    g.path = Some(p.to_owned()).filter(|p| !p.is_empty());
                    if !u.username().is_empty() {
                        g.username = Some(u.username().to_owned());
                    }
                }
                _ => {}
            }
        }
        Ok(g)
    }

    /// Host for matching and display (`host[:port]`, lower case, default port dropped).
    ///
    /// # Errors
    ///
    /// A missing or invalid host.
    pub fn server(&self) -> Result<String, CredError> {
        let h = self
            .host
            .as_deref()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| CredError("no host in the credential input".into()))?;
        normalize_server(h)
    }

    /// `protocol://host[/path]` of the request.
    ///
    /// # Errors
    ///
    /// A missing or invalid host.
    pub fn target(&self) -> Result<String, CredError> {
        let proto = self.protocol.as_deref().unwrap_or("https");
        let mut t = format!("{proto}://{}", self.server()?);
        if let Some(p) = &self.path {
            t.push('/');
            t.push_str(p.trim_start_matches('/'));
        }
        Ok(t)
    }
}

/// `username=...\npassword=...\n` answer of `git credential get`. Values with a line break or
/// NUL cannot be represented and are refused.
///
/// # Errors
///
/// A value containing a line break or NUL.
pub fn format_git_get(username: &str, password: &str) -> Result<String, CredError> {
    if [username, password].iter().any(|v| v.contains(['\n', '\r', '\0'])) {
        return bad("the credential contains a line break and cannot be passed to git");
    }
    Ok(format!("username={username}\npassword={password}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_hub_aliases_and_forms() {
        for s in [
            "https://index.docker.io/v1/",
            "index.docker.io",
            "docker.io",
            "registry-1.docker.io",
            "HTTPS://Index.Docker.IO/v1",
            "https://registry-1.docker.io:443/v2/",
        ] {
            assert_eq!(normalize_server(s).unwrap(), DOCKER_HUB_HOST, "{s}");
        }
        assert_eq!(normalize_server("registry.example.org").unwrap(), "registry.example.org");
        assert_eq!(
            normalize_server("registry.example.org:5000").unwrap(),
            "registry.example.org:5000"
        );
        assert_eq!(
            normalize_server("https://Registry.Example.org:5000/v2/foo").unwrap(),
            "registry.example.org:5000"
        );
        assert_eq!(
            normalize_server("https://registry.example.org:443").unwrap(),
            "registry.example.org"
        );
        assert_eq!(
            normalize_server("https://user:pw@registry.example.org/x").unwrap(),
            "registry.example.org"
        );
        assert_eq!(normalize_server("[::1]:5000").unwrap(), "[::1]:5000");
        assert!(normalize_server("").is_err());
        assert!(normalize_server("https://").is_err());
        assert!(normalize_server("a b").is_err());
        assert!(normalize_server("host:99999").is_err());
        assert_eq!(
            docker_uri("registry.example.org:5000").unwrap(),
            "https://registry.example.org:5000"
        );
        assert_eq!(docker_uri("docker.io").unwrap(), "https://index.docker.io");
    }

    #[test]
    fn server_patterns() {
        assert!(server_matches("registry.example.org", "registry.example.org"));
        assert!(server_matches("registry.example.org", "registry.example.org:5000"));
        assert!(!server_matches("registry.example.org:5000", "registry.example.org"));
        assert!(server_matches("registry.example.org:5000", "registry.example.org:5000"));
        assert!(server_matches("*.example.org", "a.example.org"));
        assert!(server_matches("*.example.org", "a.b.example.org:5000"));
        assert!(!server_matches("*.example.org", "example.org"));
        assert!(!server_matches("*.example.org", "badexample.org"));
        assert!(server_matches("docker.io", DOCKER_HUB_HOST));
        assert!(server_matches("*.EXAMPLE.org", "x.example.org"));
        assert!(validate_server_pattern("*.example.org").is_ok());
        assert!(validate_server_pattern("registry:5000").is_ok());
        assert!(validate_server_pattern("a.*.org").is_err());
        assert!(validate_server_pattern("https://x").is_err());
    }

    #[test]
    fn field_specs() {
        assert_eq!(
            CredField::parse("password").unwrap(),
            CredField::Selector(FieldSelector::Password)
        );
        assert_eq!(
            CredField::parse("field:deploy_token").unwrap(),
            CredField::Selector(FieldSelector::Custom("deploy_token".into()))
        );
        assert_eq!(
            CredField::parse("literal:oauth2").unwrap(),
            CredField::Literal("oauth2".into())
        );
        assert_eq!(CredField::parse("<token>").unwrap(), CredField::Literal("<token>".into()));
        assert!(CredField::parse("literal:").is_err());
        assert!(CredField::parse("nonsense-field").is_err());
    }

    #[test]
    fn git_input_parse_and_target() {
        let g = GitInput::parse(
            "protocol=https\nhost=GitLab.Example:8443\npath=group/repo.git\nusername=bob\n\
             capability[]=authtype\nwwwauth[]=Basic realm=\"x\"\n\nignored=1\n",
        )
        .unwrap();
        assert_eq!(g.protocol.as_deref(), Some("https"));
        assert_eq!(g.username.as_deref(), Some("bob"));
        assert_eq!(g.capabilities, ["authtype"]);
        assert_eq!(g.server().unwrap(), "gitlab.example:8443");
        assert_eq!(g.target().unwrap(), "https://gitlab.example:8443/group/repo.git");
        let g = GitInput::parse("protocol=https\nhost=github.com").unwrap();
        assert_eq!(g.target().unwrap(), "https://github.com");
        let g = GitInput::parse("url=https://alice@github.com/o/r\n").unwrap();
        assert_eq!(g.username.as_deref(), Some("alice"));
        assert_eq!(g.target().unwrap(), "https://github.com/o/r");
        assert!(GitInput::parse("novalue\n").is_err());
        assert!(GitInput::parse("host=a\0b\n").is_err());
        assert!(GitInput::default().server().is_err());
        // Debug never shows the password
        let g = GitInput::parse("password=hunter2\nhost=x\n").unwrap();
        assert!(!format!("{g:?}").contains("hunter2"));
    }

    #[test]
    fn git_output() {
        assert_eq!(format_git_get("u", "p").unwrap(), "username=u\npassword=p\n");
        assert!(format_git_get("u", "a\nb").is_err());
    }

    #[test]
    fn docker_json_roundtrip_and_redaction() {
        let c: DockerCreds =
            serde_json::from_str(r#"{"ServerURL":"r.example","Username":"u","Secret":"s3cr3t"}"#)
                .unwrap();
        assert_eq!(c.server_url, "r.example");
        assert!(!format!("{c:?}").contains("s3cr3t"));
        let j = serde_json::to_string(&c).unwrap();
        assert!(
            j.contains("\"ServerURL\"") && j.contains("\"Username\"") && j.contains("\"Secret\"")
        );
    }
}
