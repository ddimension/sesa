//! Identity endpoints: prelogin, token (password, 2FA, SSO code, refresh).

use std::time::{Duration, Instant};

use bitwarden_crypto::{HashPurpose, Kdf, MasterKey};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sesa_backend::{BackendError, Result};
use uuid::Uuid;

use crate::http::{DEVICE_NAME, DEVICE_TYPE, Http, extract_message};

/// Two-factor provider ids used in `two_factor_provider`.
pub const PROVIDER_TOTP: &str = "0";
/// Provider id of the "remember this device" token.
pub const PROVIDER_REMEMBER: &str = "5";

/// Successful token response (secrets only as `SecretString`).
#[derive(Deserialize)]
pub struct TokenResponse {
    /// API access token.
    pub access_token: SecretString,
    /// Refresh token, if the grant issues one.
    #[serde(default)]
    pub refresh_token: Option<SecretString>,
    /// Lifetime of the access token in seconds.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Remember token, issued after a two-factor login that asked for it.
    #[serde(default, rename = "TwoFactorToken")]
    pub two_factor_token: Option<SecretString>,
}

/// Access/refresh tokens of a session.
pub struct Tokens {
    /// Bearer token.
    pub access: SecretString,
    /// Refresh token.
    pub refresh: Option<SecretString>,
    /// When the access token expires.
    pub expires_at: Instant,
}

impl Tokens {
    /// Takes the tokens over; assumes one hour if the server names no lifetime.
    pub fn from_response(r: &TokenResponse) -> Self {
        Self {
            access: r.access_token.clone(),
            refresh: r.refresh_token.clone(),
            expires_at: Instant::now() + Duration::from_secs(r.expires_in.unwrap_or(3600)),
        }
    }

    /// True if the access token expires within `margin`.
    pub fn expires_within(&self, margin: Duration) -> bool {
        Instant::now() + margin >= self.expires_at
    }
}

/// Why a token request failed.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// Two-factor needed; providers as reported by the server.
    TwoFactorRequired(Vec<String>),
    /// Wrong/reused TOTP code or rejected remember token.
    InvalidTwoFactor,
    /// Wrong email or master password.
    InvalidCredentials,
    /// HTTP 429.
    RateLimited,
    /// Any other status with the server's message.
    Other(u16, String),
}

/// Classifies an error response of `/identity/connect/token`.
pub fn classify_token_failure(status: u16, body: &Value) -> TokenFailure {
    let desc = body.get("error_description").and_then(Value::as_str).unwrap_or_default();
    let lower = desc.to_ascii_lowercase();
    if status == 429 {
        return TokenFailure::RateLimited;
    }
    if lower.contains("two factor required") {
        let providers =
            body.get("TwoFactorProviders").and_then(Value::as_array).map_or_default(|a| {
                a.iter().map(|p| p.as_str().map_or_else(|| p.to_string(), str::to_owned)).collect()
            });
        return TokenFailure::TwoFactorRequired(providers);
    }
    let msg = body.to_string();
    if lower.contains("invalid totp")
        || lower.contains("invalid two")
        || msg.to_ascii_lowercase().contains("invalid totp")
    {
        return TokenFailure::InvalidTwoFactor;
    }
    if lower.contains("username or password is incorrect")
        || lower.contains("invalid_username_or_password")
    {
        return TokenFailure::InvalidCredentials;
    }
    TokenFailure::Other(status, extract_message(&msg))
}

impl TokenFailure {
    /// Maps to the backend error shown to the user.
    pub fn into_error(self) -> BackendError {
        match self {
            Self::TwoFactorRequired(_) => BackendError::TwoFactorRequired,
            Self::InvalidTwoFactor => BackendError::Auth("invalid two-factor code".into()),
            Self::InvalidCredentials => {
                BackendError::Auth("invalid email or master password".into())
            }
            Self::RateLimited => BackendError::RateLimited { retry_after: None },
            Self::Other(s, m) => BackendError::Auth(format!("login failed (http {s}): {m}")),
        }
    }
}

/// Outcome of one token request.
pub enum TokenResult {
    /// Tokens were issued.
    Ok(TokenResponse),
    /// The server rejected the request.
    Failed(TokenFailure),
}

/// Form fields that answer a two-factor prompt with a TOTP code; `remember` asks the server for
/// a token that replaces the code at later sign-ins.
pub fn totp_fields(code: &str, remember: bool) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("two_factor_provider", PROVIDER_TOTP.to_owned()),
        ("two_factor_token", code.trim().to_owned()),
    ];
    if remember {
        v.push(("two_factor_remember", "1".to_owned()));
    }
    v
}

/// Fields identifying this device in token requests.
pub fn device_fields(device_id: Uuid) -> Vec<(&'static str, String)> {
    vec![
        ("device_identifier", device_id.to_string()),
        ("device_name", DEVICE_NAME.to_owned()),
        ("device_type", DEVICE_TYPE.to_owned()),
    ]
}

/// POSTs a form to `/identity/connect/token`.
pub async fn token_request(http: &Http, form: Vec<(&'static str, String)>) -> Result<TokenResult> {
    let url = http.identity("/connect/token");
    // Counted by the e2e test (quick unlock must not need a token request); only the grant type.
    let grant = form.iter().find(|(k, _)| *k == "grant_type").map_or("?", |(_, v)| v.as_str());
    tracing::info!(grant, "token request");
    let resp = http.send(|c| c.post(&url).form(&form)).await?;
    let status = resp.status().as_u16();
    if resp.status().is_success() {
        let t: TokenResponse = resp
            .json()
            .await
            .map_err(|e| BackendError::Internal(format!("token response: {}", e.without_url())))?;
        return Ok(TokenResult::Ok(t));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    Ok(TokenResult::Failed(classify_token_failure(status, &body)))
}

/// Only an explicit refusal ends the session: a restarting server or proxy (404, 502, 503) must
/// not cost the user the refresh token and with it a new sign-in with two-factor code.
#[expect(
    clippy::needless_pass_by_value,
    reason = "public signature; callers hand over the failure"
)]
pub fn refresh_failure(f: TokenFailure) -> BackendError {
    match f {
        TokenFailure::RateLimited => BackendError::RateLimited { retry_after: None },
        TokenFailure::Other(s, _) if !matches!(s, 400 | 401) => {
            BackendError::Network(format!("token refresh failed: http {s}"))
        }
        _ => BackendError::Auth("session expired".into()),
    }
}

/// Refresh-token grant. `Err(Auth)` if the refresh token is rejected.
pub async fn refresh(http: &Http, refresh_token: &SecretString) -> Result<TokenResponse> {
    let form = vec![
        ("grant_type", "refresh_token".to_owned()),
        ("client_id", "cli".to_owned()),
        ("refresh_token", refresh_token.expose_secret().to_owned()),
    ];
    match token_request(http, form).await? {
        TokenResult::Ok(t) => Ok(t),
        TokenResult::Failed(f) => Err(refresh_failure(f)),
    }
}

/// KDF parameters from a prelogin (or sync profile) JSON object.
pub fn kdf_from_json(v: &Value) -> Result<Kdf> {
    let get = |a: &str, b: &str| v.get(a).or_else(|| v.get(b)).and_then(Value::as_u64);
    let nz = |x: Option<u64>, d: u32| {
        std::num::NonZeroU32::new(x.and_then(|n| u32::try_from(n).ok()).unwrap_or(d))
            .ok_or_else(|| BackendError::Internal("invalid KDF parameter".into()))
    };
    if get("kdf", "Kdf").unwrap_or(0) == 0 {
        Ok(Kdf::PBKDF2 { iterations: nz(get("kdfIterations", "KdfIterations"), 600_000)? })
    } else {
        Ok(Kdf::Argon2id {
            iterations: nz(get("kdfIterations", "KdfIterations"), 3)?,
            memory: nz(get("kdfMemory", "KdfMemory"), 64)?,
            parallelism: nz(get("kdfParallelism", "KdfParallelism"), 4)?,
        })
    }
}

/// Fetches the KDF parameters of an account.
///
/// # Errors
/// The request fails or the parameters are invalid.
pub async fn prelogin(http: &Http, email: &str) -> Result<Kdf> {
    let url = http.identity("/accounts/prelogin");
    let body = json!({ "email": email });
    let resp = http.send(|c| c.post(&url).json(&body)).await?;
    if !resp.status().is_success() {
        let st = resp.status().as_u16();
        let txt = resp.text().await.unwrap_or_default();
        return Err(crate::http::map_api_error(st, &txt, None));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| BackendError::Internal(format!("prelogin response: {}", e.without_url())))?;
    kdf_from_json(&v)
}

/// Master-password hash for the server (`HashPurpose::ServerAuthorization`). CPU heavy.
pub fn server_password_hash(
    password: &SecretString,
    email: &str,
    kdf: &Kdf,
) -> Result<SecretString> {
    let mk = MasterKey::derive(password.expose_secret(), &email.trim().to_lowercase(), kdf)
        .map_err(|e| BackendError::Internal(format!("kdf: {e}")))?;
    Ok(mk
        .derive_master_key_hash(
            password.expose_secret().as_bytes(),
            HashPurpose::ServerAuthorization,
        )
        .to_string()
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refusal_expires_the_session() {
        let refused = |s| refresh_failure(TokenFailure::Other(s, String::new()));
        for s in [400, 401] {
            assert!(matches!(refused(s), BackendError::Auth(_)), "{s}");
        }
        for s in [404, 408, 500, 502, 503, 504] {
            assert!(matches!(refused(s), BackendError::Network(_)), "{s}");
        }
        assert!(matches!(
            refresh_failure(TokenFailure::RateLimited),
            BackendError::RateLimited { .. }
        ));
    }

    #[test]
    fn totp_answer_asks_to_be_remembered_only_when_allowed() {
        let has = |r| totp_fields(" 123456 ", r).iter().any(|f| f.0 == "two_factor_remember");
        assert!(has(true) && !has(false));
        assert_eq!(totp_fields(" 123456 ", true)[1].1, "123456");
    }

    #[test]
    fn classify() {
        let tf = json!({"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}});
        assert_eq!(
            classify_token_failure(400, &tf),
            TokenFailure::TwoFactorRequired(vec!["0".into()])
        );
        let bad = json!({"error":"invalid_grant","error_description":"Invalid TOTP code! Server time: 2026-01-01"});
        assert_eq!(classify_token_failure(400, &bad), TokenFailure::InvalidTwoFactor);
        let pw = json!({"error":"invalid_grant","error_description":"Username or password is incorrect. Try again."});
        assert_eq!(classify_token_failure(400, &pw), TokenFailure::InvalidCredentials);
        assert_eq!(classify_token_failure(429, &Value::Null), TokenFailure::RateLimited);
        assert!(matches!(classify_token_failure(500, &Value::Null), TokenFailure::Other(500, _)));
        assert!(matches!(TokenFailure::InvalidCredentials.into_error(), BackendError::Auth(_)));
    }

    #[test]
    fn kdf_parsing() {
        let k = kdf_from_json(&json!({"kdf":0,"kdfIterations":600_000})).unwrap();
        assert!(matches!(k, Kdf::PBKDF2 { iterations } if iterations.get() == 600_000));
        let k =
            kdf_from_json(&json!({"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4}))
                .unwrap();
        assert!(matches!(k, Kdf::Argon2id { .. }));
        assert!(kdf_from_json(&json!({"kdf":0,"kdfIterations":0})).is_err());
    }

    #[test]
    fn token_response_debug_free_and_parse() {
        let t: TokenResponse = serde_json::from_value(json!({
            "access_token":"a","refresh_token":"r","expires_in":3600,"TwoFactorToken":"t","token_type":"Bearer"
        })).unwrap();
        let tok = Tokens::from_response(&t);
        assert!(!tok.expires_within(Duration::from_secs(60)));
        assert!(tok.expires_within(Duration::from_secs(7200)));
        assert_eq!(t.two_factor_token.unwrap().expose_secret(), "t");
    }

    #[test]
    fn device_fields_contain_id() {
        let id = Uuid::new_v4();
        let f = device_fields(id);
        assert!(f.iter().any(|(k, v)| *k == "device_identifier" && v == &id.to_string()));
    }
}
