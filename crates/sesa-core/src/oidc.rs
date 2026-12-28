//! OIDC workload identity (H2, ADR 0029): the configuration of trusted issuers, the pure checks
//! of a JWT (header, claims, time rules), the identity template, and the claim constraints a
//! grant binds to.
//!
//! Pure logic only (no I/O, no signature verification: that needs the issuer's keys and lives
//! in `sesad`). Nothing in this module holds a token: callers pass the decoded header and
//! payload, and the types returned here carry claims (metadata), never the JWT.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{ConfigError, dur_str};

/// Default `max_token_age` of an issuer (age of `iat`): 1 hour.
pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3600;
/// Default `clock_skew` of an issuer: 60 seconds.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 60;
/// Longest `clock_skew`.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Longest `max_token_age`.
pub const MAX_TOKEN_AGE_CAP_SECS: u64 = 24 * 3600;
/// Default `[oidc] max_grant`: 30 days.
pub const DEFAULT_MAX_GRANT_SECS: u64 = 30 * 24 * 3600;
/// Longest `[oidc] max_grant`: one year.
pub const MAX_GRANT_CAP_SECS: u64 = 365 * 24 * 3600;
/// Largest accepted JWT in bytes (GitLab tokens are about 1.5 KiB).
pub const MAX_JWT_BYTES: usize = 16 * 1024;
/// Most claims kept from one token.
pub const MAX_CLAIMS: usize = 64;
/// Longest kept claim value in characters (longer values are cut).
pub const MAX_CLAIM_VALUE: usize = 256;
/// Longest identity (after applying the template).
pub const MAX_IDENTITY: usize = 200;

/// Algorithms an issuer may allow. `none` and the HMAC family are never accepted: with a shared
/// secret anyone who knows the public JWKS could forge tokens.
pub const SUPPORTED_ALGS: &[&str] =
    &["RS256", "RS384", "RS512", "ES256", "ES384", "PS256", "PS384", "PS512"];

/// Claims shown to the approver by default (the GitLab CI `id_token` claims).
pub const GITLAB_CLAIMS_DISPLAY: &[&str] = &[
    "project_path",
    "ref",
    "ref_type",
    "ref_protected",
    "environment",
    "environment_protected",
    "pipeline_source",
    "user_login",
    "job_id",
    "pipeline_id",
    "runner_id",
];

/// Claims proposed as constraints of a new grant when the approver does not edit them.
pub const PROPOSED_CLAIMS: &[&str] = &["project_path", "ref_protected", "environment"];

/// Serde default of `allowed_algs`.
fn default_algs() -> Vec<String> {
    vec!["RS256".to_owned(), "ES256".to_owned()]
}
/// Serde default of `max_token_age`.
const fn default_age() -> u64 {
    DEFAULT_MAX_TOKEN_AGE_SECS
}
/// Serde default of `clock_skew`.
const fn default_skew() -> u64 {
    DEFAULT_CLOCK_SKEW_SECS
}
/// Serde default of `claims_display`.
fn default_display() -> Vec<String> {
    GITLAB_CLAIMS_DISPLAY.iter().map(|s| (*s).to_owned()).collect()
}

/// One trusted issuer (`[[oidc.issuer]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcIssuerConfig {
    /// Short name (`gitlab`): the Vault API role, the part of the display name and of the login
    /// mount path `auth/<name>/login`.
    pub name: String,
    /// Issuer URL; the `iss` claim must equal it exactly. `https://`, or `http://` on loopback
    /// (tests).
    pub issuer: String,
    /// Accepted `aud` values (at least one must be in the token's `aud`).
    pub audiences: Vec<String>,
    /// Key set URL; default: `jwks_uri` of `<issuer>/.well-known/openid-configuration`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// Accepted signature algorithms (default RS256, ES256).
    #[serde(default = "default_algs")]
    pub allowed_algs: Vec<String>,
    /// Oldest accepted `iat` (default 1h).
    #[serde(default = "default_age", rename = "max_token_age", with = "dur_str")]
    pub max_token_age_secs: u64,
    /// Tolerance for `exp`, `nbf` and `iat` (default 60s).
    #[serde(default = "default_skew", rename = "clock_skew", with = "dur_str")]
    pub clock_skew_secs: u64,
    /// Claims shown in approvals (default: the GitLab CI claims).
    #[serde(default = "default_display")]
    pub claims_display: Vec<String>,
    /// Identity of a workload: a template over claims, e.g. `{project_path}` (default
    /// `{project_path}` when the token has that claim, else `{sub}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// Accept every token (`jti`) only once, until it expires (default false: a job presents
    /// the same `id_token` to several commands).
    #[serde(default, skip_serializing_if = "is_false")]
    pub jti_replay: bool,
}

/// Keeps the off state out of serialized entries.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "signature required by serde")]
const fn is_false(b: &bool) -> bool {
    !*b
}

impl OidcIssuerConfig {
    /// A GitLab-style issuer with defaults (tests and documentation).
    #[must_use]
    pub fn new(name: &str, issuer: &str, audience: &str) -> Self {
        Self {
            name: name.to_owned(),
            issuer: issuer.to_owned(),
            audiences: vec![audience.to_owned()],
            jwks_url: None,
            allowed_algs: default_algs(),
            max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            claims_display: default_display(),
            identity: None,
            jti_replay: false,
        }
    }

    /// Checks one issuer entry.
    ///
    /// # Errors
    ///
    /// An invalid name, URL, algorithm, audience or bound.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: String| Err(ConfigError::BadOidc(format!("issuer `{}`: {m}", self.name)));
        if !valid_name(&self.name) {
            return Err(ConfigError::BadOidc(format!(
                "issuer name `{}` must be 1 to 32 characters of a-z, 0-9, `-` and `_`",
                self.name
            )));
        }
        if let Err(m) = check_url(&self.issuer) {
            return bad(format!("issuer URL: {m}"));
        }
        if let Some(j) = &self.jwks_url
            && let Err(m) = check_url(j)
        {
            return bad(format!("jwks_url: {m}"));
        }
        if self.audiences.is_empty() || self.audiences.iter().any(|a| a.trim().is_empty()) {
            return bad("audiences must list at least one non-empty value".into());
        }
        if self.audiences.iter().any(|a| a.chars().any(char::is_control)) {
            return bad("audiences must not contain control characters".into());
        }
        if self.allowed_algs.is_empty() {
            return bad("allowed_algs must not be empty".into());
        }
        for a in &self.allowed_algs {
            if !SUPPORTED_ALGS.contains(&a.as_str()) {
                return bad(format!(
                    "algorithm `{a}` is not allowed (supported: {}; never none or HS*)",
                    SUPPORTED_ALGS.join(", ")
                ));
            }
        }
        if !(1..=MAX_TOKEN_AGE_CAP_SECS).contains(&self.max_token_age_secs) {
            return bad("max_token_age must be between 1s and 24h".into());
        }
        if self.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return bad("clock_skew must be at most 5m".into());
        }
        if self.claims_display.iter().any(|c| !valid_claim_name(c)) {
            return bad("claims_display lists an invalid claim name".into());
        }
        if let Some(t) = &self.identity
            && let Err(m) = check_template(t)
        {
            return bad(format!("identity: {m}"));
        }
        Ok(())
    }

    /// Does this configuration accept the algorithm (a JOSE `alg` header value)?
    #[must_use]
    pub fn allows_alg(&self, alg: &str) -> bool {
        SUPPORTED_ALGS.contains(&alg) && self.allowed_algs.iter().any(|a| a == alg)
    }

    /// The effective identity template for a token with these claims.
    #[must_use]
    pub fn template_for(&self, claims: &BTreeMap<String, String>) -> String {
        match &self.identity {
            Some(t) => t.clone(),
            None if claims.contains_key("project_path") => "{project_path}".to_owned(),
            None => "{sub}".to_owned(),
        }
    }
}

/// `[oidc]`: trusted issuers and the grant limit of workload agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    /// Longest validity of a grant of a workload agent (default 30d). Replaces
    /// `[relay] shared_max_grant` for them: the identity is proven by the JWT of every request,
    /// not by the Unix account of a shared relay host.
    #[serde(rename = "max_grant", with = "dur_str")]
    pub max_grant_secs: u64,
    /// Trusted issuers by name.
    #[serde(rename = "issuer")]
    pub issuers: Vec<OidcIssuerConfig>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self { max_grant_secs: DEFAULT_MAX_GRANT_SECS, issuers: Vec::new() }
    }
}

impl OidcConfig {
    /// Checks the grant limit and every issuer.
    ///
    /// # Errors
    ///
    /// An invalid entry or a duplicate name or URL.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(60..=MAX_GRANT_CAP_SECS).contains(&self.max_grant_secs) {
            return Err(ConfigError::BadOidc("max_grant must be between 1m and 365d".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for i in &self.issuers {
            i.validate()?;
            if !seen.insert(i.name.as_str()) {
                return Err(ConfigError::BadOidc(format!(
                    "issuer name `{}` is used twice",
                    i.name
                )));
            }
        }
        Ok(())
    }

    /// Issuer by its short name.
    #[must_use]
    pub fn issuer(&self, name: &str) -> Option<&OidcIssuerConfig> {
        self.issuers.iter().find(|i| i.name == name)
    }

    /// The issuer with this exact `iss` URL.
    #[must_use]
    pub fn issuer_by_url(&self, url: &str) -> Option<&OidcIssuerConfig> {
        self.issuers.iter().find(|i| i.issuer == url)
    }
}

/// Names are safe in URL paths and display names.
fn valid_name(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Claim names: `[A-Za-z0-9_.:-]{1,64}`.
#[must_use]
pub fn valid_claim_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

/// `https://...`, or `http://` on loopback (`localhost`, `127.0.0.1`, `[::1]`).
///
/// # Errors
///
/// Neither HTTPS nor loopback HTTP, or otherwise unusable.
pub fn check_url(u: &str) -> Result<(), String> {
    let url = url::Url::parse(u).map_err(|_| "not a valid URL".to_owned())?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("must not carry a query or fragment".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not carry credentials".into());
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let loop_host = match url.host() {
                Some(url::Host::Domain(d)) => d == "localhost",
                Some(url::Host::Ipv4(a)) => a.is_loopback(),
                Some(url::Host::Ipv6(a)) => a.is_loopback(),
                None => false,
            };
            if loop_host {
                Ok(())
            } else {
                Err("must be https (plain http only for localhost, 127.0.0.1 and ::1)".into())
            }
        }
        _ => Err("must be an https URL".into()),
    }
}

/// Checks the `{claim}` syntax of an identity template.
fn check_template(t: &str) -> Result<(), String> {
    let mut rest = t;
    let mut placeholders = 0;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let close = after.find('}').ok_or("unclosed `{`")?;
        if !valid_claim_name(&after[..close]) {
            return Err(format!("`{}` is not a claim name", &after[..close]));
        }
        placeholders += 1;
        rest = &after[close + 1..];
    }
    if rest.contains('}') {
        return Err("unmatched `}`".into());
    }
    if placeholders == 0 {
        return Err("needs at least one `{claim}` placeholder".into());
    }
    if t.len() > 200 || t.chars().any(char::is_control) {
        return Err("too long or contains control characters".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Errors

/// Why a token was refused. Messages never contain the token or claim values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcError {
    /// Not a well-formed JWT.
    #[error("malformed token: {0}")]
    Malformed(&'static str),
    /// Algorithm not accepted.
    #[error("algorithm `{0}` is not allowed for this issuer")]
    Alg(String),
    /// No configured issuer matches `iss`.
    #[error("the issuer is not trusted")]
    UnknownIssuer,
    /// Signature verification failed.
    #[error("the signature is not valid")]
    Signature,
    /// `iss` differs from the configured URL.
    #[error("wrong issuer")]
    Issuer,
    /// No accepted audience.
    #[error("wrong audience")]
    Audience,
    /// `exp` has passed.
    #[error("the token has expired")]
    Expired,
    /// `nbf` or `iat` lies in the future.
    #[error("the token is not valid yet")]
    NotYetValid,
    /// Older than `max_token_age`.
    #[error("the token is too old (iat older than max_token_age)")]
    TooOld,
    /// A required claim is absent.
    #[error("the token lacks the `{0}` claim")]
    MissingClaim(&'static str),
    /// The `jti` was already used.
    #[error("the token was already used (jti replay)")]
    Replay,
    /// No identity can be derived.
    #[error("identity: {0}")]
    Identity(String),
    /// The issuer keys cannot be used.
    #[error("key set: {0}")]
    Jwks(String),
}

// ---------------------------------------------------------------------------------------------
// Token structure

/// The three parts of a compact JWT.
#[derive(Debug, Clone, Copy)]
pub struct JwtParts<'a> {
    /// Encoded header.
    pub header_b64: &'a str,
    /// Encoded payload.
    pub payload_b64: &'a str,
    /// Encoded signature.
    pub signature_b64: &'a str,
    /// `header.payload`: the bytes the signature covers.
    pub signing_input: &'a str,
}

/// Splits a compact JWT into its three base64url parts (no decoding, no checks of the content).
///
/// # Errors
///
/// Not three base64url parts, too large or unsigned.
pub fn split_jwt(token: &str) -> Result<JwtParts<'_>, OidcError> {
    let token = token.trim();
    if token.is_empty() || token.len() > MAX_JWT_BYTES {
        return Err(OidcError::Malformed("empty or too large"));
    }
    if !token.is_ascii() {
        return Err(OidcError::Malformed("not ASCII"));
    }
    let mut it = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(OidcError::Malformed("not three parts"));
    };
    if h.is_empty() || p.is_empty() || s.is_empty() {
        // An empty signature is the `alg: none` shape: never accepted.
        return Err(OidcError::Malformed("empty part"));
    }
    let signing_len = h.len() + 1 + p.len();
    Ok(JwtParts {
        header_b64: h,
        payload_b64: p,
        signature_b64: s,
        signing_input: &token[..signing_len],
    })
}

/// Decoded protected header (only the fields sesa uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeader {
    /// Signature algorithm.
    pub alg: String,
    /// Id of the signing key.
    pub kid: Option<String>,
}

/// Decodes the header. Refuses `alg: none` and the HMAC family outright (before the issuer's
/// own list is consulted), headers that carry `crit`, and an embedded key (`jwk`, `jku`,
/// `x5u`): the keys come from the configured issuer only.
///
/// # Errors
///
/// An undecodable header or a forbidden algorithm or parameter.
pub fn parse_header(header_b64: &str) -> Result<JwtHeader, OidcError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| OidcError::Malformed("header is not base64url"))?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|_| OidcError::Malformed("header is not JSON"))?;
    let obj = v.as_object().ok_or(OidcError::Malformed("header is not an object"))?;
    let alg =
        obj.get("alg").and_then(Value::as_str).ok_or(OidcError::Malformed("header has no alg"))?;
    let lower = alg.to_ascii_lowercase();
    if lower == "none" || lower.starts_with("hs") || !SUPPORTED_ALGS.contains(&alg) {
        return Err(OidcError::Alg(alg.chars().take(16).collect()));
    }
    for k in ["crit", "jwk", "jku", "x5u", "x5c"] {
        if obj.contains_key(k) {
            return Err(OidcError::Malformed("header carries an unsupported parameter"));
        }
    }
    let kid = obj.get("kid").and_then(Value::as_str).map(str::to_owned);
    if kid.as_ref().is_some_and(|k| k.len() > 256) {
        return Err(OidcError::Malformed("kid too long"));
    }
    Ok(JwtHeader { alg: alg.to_owned(), kid })
}

/// The unverified `iss` of a payload: only used to select the configured issuer whose keys
/// then verify the signature.
pub fn unverified_issuer(payload_b64: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get("iss")?.as_str().map(str::to_owned)
}

/// Decodes the payload (after the signature was verified).
///
/// # Errors
///
/// Not base64url-encoded JSON object.
pub fn parse_payload(payload_b64: &str) -> Result<Value, OidcError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| OidcError::Malformed("payload is not base64url"))?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|_| OidcError::Malformed("payload is not JSON"))?;
    if v.is_object() { Ok(v) } else { Err(OidcError::Malformed("payload is not an object")) }
}

// ---------------------------------------------------------------------------------------------
// Claims

/// What the daemon knows about a validated token: attached to the connection (and to a Vault
/// token) of a workload, shown to approvers and matched by grant constraints. No token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcCaller {
    /// Name of the configured issuer.
    pub issuer: String,
    /// `sub` claim.
    pub subject: String,
    /// Identity from the template (the workload agent's key).
    pub identity: String,
    /// All scalar claims of the token as text (`ref_protected` = `true`).
    pub claims: BTreeMap<String, String>,
    /// Claim names to show to the approver (from the issuer's `claims_display`).
    #[serde(default)]
    pub display: Vec<String>,
    /// Expiry of the token.
    pub exp: DateTime<Utc>,
}

impl OidcCaller {
    /// Display name of the workload agent: `ci:<issuer>:<identity>` (at most 64 characters).
    #[must_use]
    pub fn agent_name(&self) -> String {
        let n = format!("ci:{}:{}", self.issuer, self.identity);
        n.chars().take(64).collect()
    }

    /// `(claim, value)` rows for approvals: the issuer's `display` claims that are present, in
    /// that order.
    #[must_use]
    pub fn display_rows(&self) -> Vec<(String, String)> {
        self.display
            .iter()
            .filter_map(|k| self.claims.get(k).map(|v| (k.clone(), v.clone())))
            .collect()
    }
}

/// Result of [`check_claims`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The accepted identity.
    pub caller: OidcCaller,
    /// Token id, for replay checks.
    pub jti: Option<String>,
}

/// Seconds as a duration.
fn secs(n: u64) -> Duration {
    Duration::seconds(i64::try_from(n).unwrap_or(i64::MAX / 4000))
}

/// Reads a `NumericDate` claim.
fn ts(v: &Value) -> Option<DateTime<Utc>> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "float to int saturates, then is range checked"
    )]
    let n = v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))?;
    Utc.timestamp_opt(n, 0).single()
}

/// Flattens the scalar claims of a payload to text (strings, booleans, numbers; arrays and
/// objects are dropped), bounded in number and length.
#[must_use]
pub fn flatten_claims(payload: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(o) = payload.as_object() else {
        return out;
    };
    for (k, v) in o {
        if out.len() >= MAX_CLAIMS || !valid_claim_name(k) {
            continue;
        }
        let text = match v {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        let text: String = text.chars().filter(|c| !c.is_control()).take(MAX_CLAIM_VALUE).collect();
        out.insert(k.clone(), text);
    }
    out
}

/// Applies the identity template: every `{claim}` must exist and be non-empty.
///
/// # Errors
///
/// A referenced claim is missing or the identity is unusable.
pub fn render_identity(
    template: &str,
    claims: &BTreeMap<String, String>,
) -> Result<String, OidcError> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let close = after.find('}').ok_or_else(|| OidcError::Identity("bad template".into()))?;
        let name = &after[..close];
        match claims.get(name).filter(|v| !v.is_empty()) {
            Some(v) => out.push_str(v),
            None => {
                return Err(OidcError::Identity(format!(
                    "the token lacks the claim `{name}` the identity needs"
                )));
            }
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    if out.is_empty() || out.chars().count() > MAX_IDENTITY {
        return Err(OidcError::Identity("empty or too long".into()));
    }
    Ok(out)
}

/// Checks the claims of a token whose signature was verified: `iss`, `aud`, `exp`, `nbf`,
/// `iat` with the issuer's tolerance and maximum age, and derives the identity.
///
/// # Errors
///
/// Any issuer, audience or time rule fails.
pub fn check_claims(
    cfg: &OidcIssuerConfig,
    payload: &Value,
    now: DateTime<Utc>,
) -> Result<Checked, OidcError> {
    let skew = secs(cfg.clock_skew_secs);
    if payload.get("iss").and_then(Value::as_str) != Some(cfg.issuer.as_str()) {
        return Err(OidcError::Issuer);
    }
    let aud_ok = match payload.get("aud") {
        Some(Value::String(a)) => cfg.audiences.iter().any(|x| x == a),
        Some(Value::Array(list)) => {
            list.iter().filter_map(Value::as_str).any(|a| cfg.audiences.iter().any(|x| x == a))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(OidcError::Audience);
    }
    let exp = payload.get("exp").and_then(ts).ok_or(OidcError::MissingClaim("exp"))?;
    if now >= exp + skew {
        return Err(OidcError::Expired);
    }
    if let Some(nbf) = payload.get("nbf") {
        let nbf = ts(nbf).ok_or(OidcError::Malformed("nbf is not a number"))?;
        if nbf > now + skew {
            return Err(OidcError::NotYetValid);
        }
    }
    let iat = payload.get("iat").and_then(ts).ok_or(OidcError::MissingClaim("iat"))?;
    if iat > now + skew {
        return Err(OidcError::NotYetValid);
    }
    if now - iat > secs(cfg.max_token_age_secs) + skew {
        return Err(OidcError::TooOld);
    }
    let subject = payload
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(OidcError::MissingClaim("sub"))?
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CLAIM_VALUE)
        .collect::<String>();
    let claims = flatten_claims(payload);
    let identity = render_identity(&cfg.template_for(&claims), &claims)?;
    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty() && j.len() <= 256)
        .map(str::to_owned);
    Ok(Checked {
        caller: OidcCaller {
            issuer: cfg.name.clone(),
            subject,
            identity,
            claims,
            display: cfg.claims_display.clone(),
            exp,
        },
        jti,
    })
}

// ---------------------------------------------------------------------------------------------
// Claim constraints of grants

/// One constraint of a grant: the named claim must be present and its text must match the
/// glob (`*`, `?`) completely.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ClaimConstraint {
    /// Claim name.
    pub claim: String,
    /// Glob the claim value must match.
    pub pattern: String,
}

impl ClaimConstraint {
    /// Parses `claim=pattern` (the first `=` splits).
    ///
    /// # Errors
    ///
    /// Not `claim=pattern` with a valid claim name.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (c, p) =
            s.split_once('=').ok_or_else(|| format!("`{s}` is not of the form claim=pattern"))?;
        let c = c.trim();
        if !valid_claim_name(c) {
            return Err(format!("`{c}` is not a valid claim name"));
        }
        if p.is_empty() || p.chars().count() > MAX_CLAIM_VALUE || p.chars().any(char::is_control) {
            return Err(format!(
                "the pattern of `{c}` is empty, too long or has control characters"
            ));
        }
        Ok(Self { claim: c.to_owned(), pattern: p.to_owned() })
    }

    /// Whether the claim is present and matches.
    #[must_use]
    pub fn matches(&self, claims: &BTreeMap<String, String>) -> bool {
        claims.get(&self.claim).is_some_and(|v| crate::model::glob_match(&self.pattern, v))
    }
}

impl fmt::Display for ClaimConstraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.claim, self.pattern)
    }
}

/// Parses a list of `claim=pattern` entries.
///
/// # Errors
///
/// An invalid entry.
pub fn parse_constraints<S: AsRef<str>>(items: &[S]) -> Result<Vec<ClaimConstraint>, String> {
    items.iter().map(|s| ClaimConstraint::parse(s.as_ref())).collect()
}

/// All constraints hold (an empty list holds for everyone, a caller without claims fails any
/// non-empty list).
#[must_use]
pub fn constraints_hold(cs: &[ClaimConstraint], caller: Option<&OidcCaller>) -> bool {
    cs.is_empty() || caller.is_some_and(|c| cs.iter().all(|k| k.matches(&c.claims)))
}

/// Text of a constraint list for the grant mirror (`claims:` line) and listings.
pub fn constraints_text(cs: &[ClaimConstraint]) -> String {
    cs.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

/// The constraints proposed for a request with these claims: `project_path`, `ref_protected`
/// and `environment`, each only if the token carries the claim, with the exact value.
#[must_use]
pub fn proposed_constraints(claims: &BTreeMap<String, String>) -> Vec<ClaimConstraint> {
    PROPOSED_CLAIMS
        .iter()
        .filter_map(|k| {
            claims.get(*k).filter(|v| !v.is_empty()).map(|v| ClaimConstraint {
                claim: (*k).to_owned(),
                // A literal value must not be read as a glob.
                pattern: v.replace('*', "?"),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> OidcIssuerConfig {
        OidcIssuerConfig::new("gitlab", "https://gitlab.example", "sesa")
    }

    fn now() -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000, 0).single().unwrap()
    }

    fn payload() -> Value {
        json!({
            "iss": "https://gitlab.example",
            "aud": "sesa",
            "sub": "project_path:infra/switches:ref_type:branch:ref:main",
            "exp": 1_800_000_000 + 300,
            "iat": 1_800_000_000 - 10,
            "nbf": 1_800_000_000 - 10,
            "jti": "abc",
            "project_path": "infra/switches",
            "ref": "main",
            "ref_protected": "true",
            "environment": "prod",
            "job_id": "42",
            "nested": {"x": 1},
        })
    }

    #[test]
    fn valid_token_yields_identity_and_claims() {
        let c = check_claims(&cfg(), &payload(), now()).unwrap();
        assert_eq!(c.caller.identity, "infra/switches");
        assert_eq!(c.caller.agent_name(), "ci:gitlab:infra/switches");
        assert_eq!(c.caller.claims["ref_protected"], "true");
        assert!(!c.caller.claims.contains_key("nested"));
        assert_eq!(c.jti.as_deref(), Some("abc"));
        let rows = c.caller.display_rows();
        assert_eq!(rows[0], ("project_path".into(), "infra/switches".into()));
        assert!(rows.iter().any(|(k, _)| k == "job_id"));
    }

    #[test]
    fn validation_matrix() {
        let mut p = payload();
        p["iss"] = json!("https://evil.example");
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::Issuer));
        let mut p = payload();
        p["aud"] = json!("other");
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::Audience));
        let mut p = payload();
        p["aud"] = json!(["x", "sesa"]);
        assert!(check_claims(&cfg(), &p, now()).is_ok());
        let mut p = payload();
        p.as_object_mut().unwrap().remove("aud");
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::Audience));
        // expired beyond the skew; inside the skew is accepted
        let mut p = payload();
        p["exp"] = json!(1_800_000_000 - 61);
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::Expired));
        p["exp"] = json!(1_800_000_000 - 30);
        assert!(check_claims(&cfg(), &p, now()).is_ok());
        // not before
        let mut p = payload();
        p["nbf"] = json!(1_800_000_000 + 120);
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::NotYetValid));
        // too old
        let mut p = payload();
        p["iat"] = json!(1_800_000_000 - 3600 - 120);
        p["exp"] = json!(1_800_000_000 + 3600);
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::TooOld));
        // issued in the future
        let mut p = payload();
        p["iat"] = json!(1_800_000_000 + 600);
        assert_eq!(check_claims(&cfg(), &p, now()), Err(OidcError::NotYetValid));
        // missing exp / iat / sub
        for k in ["exp", "iat", "sub"] {
            let mut p = payload();
            p.as_object_mut().unwrap().remove(k);
            assert!(matches!(check_claims(&cfg(), &p, now()), Err(OidcError::MissingClaim(_))));
        }
    }

    #[test]
    fn identity_template() {
        let mut c = cfg();
        // default: project_path, else sub
        let mut p = payload();
        assert_eq!(check_claims(&c, &p, now()).unwrap().caller.identity, "infra/switches");
        p.as_object_mut().unwrap().remove("project_path");
        assert!(check_claims(&c, &p, now()).unwrap().caller.identity.starts_with("project_path:"));
        c.identity = Some("{project_path}@{ref}".into());
        assert_eq!(
            check_claims(&c, &payload(), now()).unwrap().caller.identity,
            "infra/switches@main"
        );
        // a claim the template needs is missing
        assert!(matches!(check_claims(&c, &p, now()), Err(OidcError::Identity(_))));
        assert!(check_template("no placeholder").is_err());
        assert!(check_template("{a").is_err());
        assert!(check_template("{a b}").is_err());
        assert!(check_template("{project_path}/{ref}").is_ok());
    }

    #[test]
    fn header_rules() {
        let h = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let ok = parse_header(&h(json!({"alg": "RS256", "kid": "k1"}))).unwrap();
        assert_eq!((ok.alg.as_str(), ok.kid.as_deref()), ("RS256", Some("k1")));
        for alg in ["none", "None", "HS256", "hs512", "EdDSA", "RS1"] {
            assert!(
                matches!(parse_header(&h(json!({"alg": alg}))), Err(OidcError::Alg(_))),
                "{alg}"
            );
        }
        assert!(parse_header(&h(json!({"alg": "RS256", "jwk": {}}))).is_err());
        assert!(parse_header(&h(json!({"alg": "RS256", "jku": "https://x"}))).is_err());
        assert!(parse_header(&h(json!({"alg": "RS256", "crit": ["x"]}))).is_err());
        assert!(parse_header(&h(json!({"typ": "JWT"}))).is_err());
        assert!(parse_header("!!!").is_err());
    }

    #[test]
    fn split_rules() {
        assert!(split_jwt("a.b.c").is_ok());
        assert_eq!(split_jwt("a.b.c").unwrap().signing_input, "a.b");
        assert!(split_jwt("a.b.").is_err(), "empty signature (alg none shape)");
        assert!(split_jwt("a.b").is_err());
        assert!(split_jwt("a.b.c.d").is_err());
        assert!(split_jwt("").is_err());
        assert!(split_jwt(&"a".repeat(MAX_JWT_BYTES + 1)).is_err());
        assert_eq!(split_jwt("  a.b.c\n").unwrap().payload_b64, "b");
    }

    #[test]
    fn issuer_config_validation() {
        let ok = |c: &OidcIssuerConfig| c.validate().is_ok();
        assert!(ok(&cfg()));
        let mut c = cfg();
        c.issuer = "http://gitlab.example".into();
        assert!(!ok(&c));
        for loopback in ["http://localhost:8080", "http://127.0.0.1:9", "http://[::1]:1"] {
            c.issuer = loopback.into();
            assert!(ok(&c), "{loopback}");
        }
        let mut c = cfg();
        c.audiences.clear();
        assert!(!ok(&c));
        let mut c = cfg();
        c.allowed_algs = vec!["HS256".into()];
        assert!(!ok(&c));
        c.allowed_algs = vec!["none".into()];
        assert!(!ok(&c));
        let mut c = cfg();
        c.name = "Bad Name".into();
        assert!(!ok(&c));
        let mut c = cfg();
        c.jwks_url = Some("http://example.com/jwks".into());
        assert!(!ok(&c));
        let mut c = cfg();
        c.clock_skew_secs = 3600;
        assert!(!ok(&c));
        assert!(
            OidcConfig { issuers: vec![cfg(), cfg()], ..Default::default() }.validate().is_err()
        );
    }

    #[test]
    fn toml_roundtrip_and_defaults() {
        let c = crate::config::Config::from_toml_str(
            "[oidc]\nmax_grant = '14d'\n[[oidc.issuer]]\nname = 'gitlab'\nissuer = 'https://gitlab.example'\naudiences = ['sesa']\n",
        )
        .unwrap();
        assert_eq!(c.oidc.max_grant_secs, 14 * 86400);
        let i = c.oidc.issuer("gitlab").unwrap();
        assert_eq!(i.allowed_algs, ["RS256", "ES256"]);
        assert_eq!(i.max_token_age_secs, 3600);
        assert_eq!(i.clock_skew_secs, 60);
        assert!(i.claims_display.contains(&"project_path".to_owned()));
        assert_eq!(crate::config::Config::default().oidc.max_grant_secs, DEFAULT_MAX_GRANT_SECS);
        assert!(
            crate::config::Config::from_toml_str(
                "[[oidc.issuer]]\nname = 'g'\nissuer = 'https://g'\n"
            )
            .is_err()
        );
        assert!(
            crate::config::Config::from_toml_str(
                "[[oidc.issuer]]\nname = 'g'\nissuer = 'https://g'\naudiences = ['a']\nbogus = 1\n"
            )
            .is_err()
        );
    }

    #[test]
    fn constraints() {
        let c = check_claims(&cfg(), &payload(), now()).unwrap().caller;
        let ok = |s: &str| parse_constraints(&[s]).unwrap()[0].matches(&c.claims);
        assert!(ok("project_path=infra/switches"));
        assert!(ok("project_path=infra/*"));
        assert!(ok("ref_protected=true"));
        assert!(!ok("ref_protected=false"));
        assert!(!ok("environment=staging"));
        assert!(!ok("missing=*"), "an absent claim never matches");
        assert!(ClaimConstraint::parse("no-equals").is_err());
        assert!(ClaimConstraint::parse("=x").is_err());
        assert!(ClaimConstraint::parse("a b=x").is_err());
        assert!(ClaimConstraint::parse("a=").is_err());
        // value containing `=` keeps everything after the first one
        assert_eq!(ClaimConstraint::parse("sub=a=b").unwrap().pattern, "a=b");
        // lists: all must hold; none holds for everyone, but not without claims
        let all = parse_constraints(&["project_path=infra/*", "ref_protected=true"]).unwrap();
        assert!(constraints_hold(&all, Some(&c)));
        assert!(!constraints_hold(&all, None));
        assert!(constraints_hold(&[], None));
        let bad = parse_constraints(&["project_path=infra/*", "ref=dev"]).unwrap();
        assert!(!constraints_hold(&bad, Some(&c)));
        assert_eq!(constraints_text(&all), "project_path=infra/*; ref_protected=true");
    }

    #[test]
    fn proposal_uses_present_claims_only() {
        let c = check_claims(&cfg(), &payload(), now()).unwrap().caller;
        let p = proposed_constraints(&c.claims);
        assert_eq!(
            constraints_text(&p),
            "project_path=infra/switches; ref_protected=true; environment=prod"
        );
        assert!(constraints_hold(&p, Some(&c)));
        let mut p2 = payload();
        p2.as_object_mut().unwrap().remove("environment");
        let c2 = check_claims(&cfg(), &p2, now()).unwrap().caller;
        assert_eq!(proposed_constraints(&c2.claims).len(), 2);
        // a value with a wildcard character is not turned into a broader pattern
        let mut claims = BTreeMap::new();
        claims.insert("environment".to_owned(), "a*b".to_owned());
        let p = proposed_constraints(&claims);
        assert!(!p[0].matches(&BTreeMap::from([("environment".to_owned(), "axxb".to_owned())])));
    }
}
