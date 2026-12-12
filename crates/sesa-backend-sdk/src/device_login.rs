//! "Login with device" (auth requests, ADR 0010, Spike C): this device asks an already
//! logged-in device of the same user (phone, desktop app) to approve the login. The approving
//! device encrypts the user key to the public key of the request; no master password is typed.
//!
//! Vaultwarden endpoints (all below `/api`): `POST /auth-requests` (unauthenticated, only for a
//! device id that already logged in once), `GET /auth-requests/{id}/response?code=<access code>`
//! (poll), `GET /auth-requests` (approver: pending requests), `PUT /auth-requests/{id}`
//! (approver: `{deviceIdentifier, key, requestApproved}`), then a password-less token request
//! with `authRequest=<id>` and the access code as `password`.

use std::time::{Duration, Instant};

use bitwarden_core::Client;
use bitwarden_crypto::{SpkiPublicKeyBytes, fingerprint};
use bitwarden_encoding::B64;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sesa_backend::{BackendError, Result};
use uuid::Uuid;

use crate::http::{Http, map_api_error};

/// How often the response is polled.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// A created auth request of this device.
pub struct NewRequest {
    pub id: Uuid,
    /// Fingerprint phrase the user compares on the approving device.
    pub fingerprint: String,
    /// Base64 DER private key; decrypts the answer.
    pub private_key: SecretString,
    /// Random secret that authorizes polling and the token request.
    pub access_code: SecretString,
}

#[derive(Deserialize)]
struct Created {
    id: Uuid,
}

/// Generates the key pair and registers the request at the server.
pub async fn create(http: &Http, sdk: &Client, email: &str, device_id: Uuid) -> Result<NewRequest> {
    let r = sdk
        .auth()
        .new_auth_request(email)
        .map_err(|e| BackendError::Internal(format!("auth request keys: {e}")))?;
    let body = json!({
        "email": email,
        "publicKey": r.public_key.to_string(),
        "deviceIdentifier": device_id.to_string(),
        "accessCode": r.access_code,
        "type": 0, // AuthenticateAndUnlock
    });
    let url = http.api("/auth-requests");
    let resp = http.send(|c| c.post(&url).json(&body)).await?;
    let st = resp.status().as_u16();
    let txt = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&st) {
        // Vaultwarden answers 400 "AuthRequest doesn't exist" for a device id it has not seen.
        return Err(BackendError::Auth(format!(
            "device login not available ({}); log in with the master password once from this device first",
            map_api_error(st, &txt, None)
        )));
    }
    let c: Created = serde_json::from_str(&txt)
        .map_err(|e| BackendError::Internal(format!("auth request response: {e}")))?;
    Ok(NewRequest {
        id: c.id,
        fingerprint: r.fingerprint,
        private_key: r.private_key.to_string().into(),
        access_code: r.access_code.into(),
    })
}

/// State of a request as seen by the requester.
pub enum Answer {
    Pending,
    Denied,
    /// The user key encrypted to our public key.
    Approved(SecretString),
}

/// One poll of `GET /auth-requests/{id}/response`.
pub async fn poll(http: &Http, id: Uuid, access_code: &SecretString) -> Result<Answer> {
    let url = http.api(&format!("/auth-requests/{id}/response"));
    let code = access_code.expose_secret().to_owned();
    let resp = http
        .send(|c| c.get(&url).query(&[("code", code.as_str())]))
        .await?;
    let st = resp.status().as_u16();
    let txt = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&st) {
        return Err(map_api_error(st, &txt, None));
    }
    let v: Value = serde_json::from_str(&txt)
        .map_err(|e| BackendError::Internal(format!("auth request response: {e}")))?;
    Ok(match v["requestApproved"].as_bool() {
        None => Answer::Pending,
        Some(false) => Answer::Denied,
        Some(true) => match v["key"].as_str() {
            Some(k) => Answer::Approved(k.to_owned().into()),
            None => Answer::Pending,
        },
    })
}

/// Pending request as listed to an approving device (no secrets).
#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub id: Uuid,
    pub public_key: String,
    pub fingerprint: String,
    pub answered: bool,
}

/// Fingerprint phrase of a request (same derivation as the other Bitwarden clients).
pub fn fingerprint_of(email: &str, public_key_b64: &str) -> Result<String> {
    let pk: B64 = public_key_b64
        .parse()
        .map_err(|_| BackendError::Internal("auth request: bad public key".into()))?;
    fingerprint(email, &SpkiPublicKeyBytes::from(&pk))
        .map_err(|e| BackendError::Internal(format!("fingerprint: {e}")))
}

/// Parses the list returned by `GET /auth-requests` (also `/pending`).
pub fn parse_pending(email: &str, v: &Value) -> Vec<PendingRequest> {
    let arr = v
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| v.as_array());
    arr.into_iter()
        .flatten()
        .filter_map(|r| {
            let id = r["id"].as_str().and_then(|s| Uuid::parse_str(s).ok())?;
            let pk = r["publicKey"].as_str()?.to_owned();
            Some(PendingRequest {
                id,
                fingerprint: fingerprint_of(email, &pk).ok()?,
                public_key: pk,
                answered: r["requestApproved"].as_bool().is_some()
                    || r["responseDate"].as_str().is_some(),
            })
        })
        .collect()
}

/// Waits for the answer until `timeout`; `cancelled` is checked between polls.
pub async fn wait(
    http: &Http,
    req: &NewRequest,
    timeout: Duration,
    cancelled: impl Fn() -> bool,
) -> Result<SecretString> {
    let deadline = Instant::now() + timeout;
    loop {
        if cancelled() {
            return Err(BackendError::Auth("device login cancelled".into()));
        }
        match poll(http, req.id, &req.access_code).await? {
            Answer::Approved(k) => return Ok(k),
            Answer::Denied => {
                return Err(BackendError::Auth(
                    "device login denied on the other device".into(),
                ));
            }
            Answer::Pending => {}
        }
        if Instant::now() >= deadline {
            return Err(BackendError::Auth(
                "device login timed out (not approved in time)".into(),
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
