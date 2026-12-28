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
use bitwarden_crypto::{PublicKey, calculate_fingerprint};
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
    /// Server id of the request.
    pub id: Uuid,
    /// Fingerprint phrase the user compares on the approving device.
    pub fingerprint: String,
    /// Base64 DER private key; decrypts the answer.
    pub private_key: SecretString,
    /// Random secret that authorizes polling and the token request.
    pub access_code: SecretString,
}

/// Reply to `POST /auth-requests`.
#[derive(Deserialize)]
struct Created {
    /// Server id of the request.
    id: Uuid,
}

/// Generates the key pair and registers the request at the server.
pub async fn create(http: &Http, sdk: &Client, email: &str, device_id: Uuid) -> Result<NewRequest> {
    let r = sdk
        .auth()
        .new_auth_request(email)
        .await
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
    /// Not answered yet.
    Pending,
    /// The approver refused.
    Denied,
    /// Vaultwarden deletes a request when it is denied or expires.
    Gone,
    /// The user key encrypted to our public key.
    Approved(SecretString),
}

/// One poll of `GET /auth-requests/{id}/response`.
pub async fn poll(http: &Http, id: Uuid, access_code: &SecretString) -> Result<Answer> {
    let url = http.api(&format!("/auth-requests/{id}/response"));
    let code = access_code.expose_secret().to_owned();
    let resp = http.send(|c| c.get(&url).query(&[("code", code.as_str())])).await?;
    let st = resp.status().as_u16();
    let txt = resp.text().await.unwrap_or_default();
    if is_gone(st, &txt) {
        return Ok(Answer::Gone);
    }
    if !(200..300).contains(&st) {
        return Err(map_api_error(st, &txt, None));
    }
    let v: Value = serde_json::from_str(&txt)
        .map_err(|e| BackendError::Internal(format!("auth request response: {e}")))?;
    Ok(answer_of(&v))
}

/// `requestApproved` of an open request is null up to Vaultwarden 1.37 and false since 1.38, so
/// only `responseDate` tells a refusal from a request nobody answered yet.
fn answer_of(v: &Value) -> Answer {
    match (v["requestApproved"].as_bool(), v["key"].as_str()) {
        (Some(true), Some(k)) => Answer::Approved(k.to_owned().into()),
        (Some(false), _) if v["responseDate"].is_string() => Answer::Denied,
        _ => Answer::Pending,
    }
}

/// Vaultwarden answers a poll for a deleted request with HTTP 400 "`AuthRequest` doesn't exist".
fn is_gone(status: u16, body: &str) -> bool {
    status == 404 || (status == 400 && body.contains("AuthRequest doesn't exist"))
}

/// Pending request as listed to an approving device (no secrets).
#[derive(Debug, Clone)]
pub struct PendingRequest {
    /// Request id.
    pub id: Uuid,
    /// Key the approver encrypts the user key to.
    pub public_key: String,
    /// Phrase the user compares.
    pub fingerprint: String,
    /// Whether someone already answered.
    pub answered: bool,
}

/// Fingerprint phrase of a request (same derivation as the other Bitwarden clients).
pub fn fingerprint_of(email: &str, public_key_b64: &str) -> Result<String> {
    let pk: B64 = public_key_b64
        .parse()
        .map_err(|_| BackendError::Internal("auth request: bad public key".into()))?;
    PublicKey::from_encoded(pk.as_bytes())
        .and_then(|k| calculate_fingerprint(email, &k))
        .map(|f| f.to_string())
        .map_err(|e| BackendError::Internal(format!("fingerprint: {e}")))
}

/// Parses the list returned by `GET /auth-requests` (also `/pending`).
pub fn parse_pending(email: &str, v: &Value) -> Vec<PendingRequest> {
    let arr = v.get("data").and_then(Value::as_array).or_else(|| v.as_array());
    arr.into_iter()
        .flatten()
        .filter_map(|r| {
            let id = r["id"].as_str().and_then(|s| Uuid::parse_str(s).ok())?;
            let pk = r["publicKey"].as_str()?.to_owned();
            Some(PendingRequest {
                id,
                fingerprint: fingerprint_of(email, &pk).ok()?,
                public_key: pk,
                answered: r["requestApproved"] == true || r["responseDate"].is_string(),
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
                return Err(BackendError::Auth("device login denied on the other device".into()));
            }
            Answer::Gone => {
                return Err(BackendError::Auth(
                    "device login: the login request expired or was deleted (or denied on the other device)"
                        .into(),
                ));
            }
            Answer::Pending => {}
        }
        if Instant::now() >= deadline {
            return Err(BackendError::Auth("device login timed out (not approved in time)".into()));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deleted_request_is_gone_and_other_errors_are_not() {
        assert!(is_gone(400, r#"{"message":"AuthRequest doesn't exist"}"#));
        assert!(is_gone(404, ""));
        assert!(!is_gone(400, r#"{"message":"invalid access code"}"#));
        assert!(!is_gone(500, "AuthRequest doesn't exist"));
        assert!(!is_gone(200, "{}"));
    }

    #[test]
    fn an_open_request_is_pending_on_old_and_new_servers() {
        let date = "2026-12-27T09:00:00.000000Z";
        let of = |approved: Value, key: Value, answered: Value| {
            answer_of(&json!({
                "requestApproved": approved, "key": key, "responseDate": answered,
            }))
        };
        assert!(matches!(of(Value::Null, Value::Null, Value::Null), Answer::Pending));
        assert!(matches!(of(json!(false), Value::Null, Value::Null), Answer::Pending));
        assert!(matches!(of(json!(false), Value::Null, json!(date)), Answer::Denied));
        assert!(matches!(of(json!(true), json!("4.key"), json!(date)), Answer::Approved(_)));
        assert!(matches!(of(json!(true), Value::Null, json!(date)), Answer::Pending));
    }

    /// Throwaway RSA public key (SPKI DER).
    const PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxpYTIHRGxT3U3+8tgsjgr9yVodsKuxS+93/3CY15WI5anox7wMeOHlMIlapolGeE2hKn0EykEjwrmp1KmxCbo7hzzEv5ZRi0t9wpg8ibVBpx5fPSq5fbPsutGRmKzn9PvQbrgJIsmstypUWwfisKABqyVZKezYIgGvflWYFEZObp0mOSVEETemRHYC+dvixpozrneJ+fUzkeqkJlBxYnGZRFJ77T4oJ0cohEfEZlTvKr44udsO8fr29hrX1JMCBzXSD33j2ngniSyZR7R5AcmwbSIpNbmjM/FSu8ThDSmFUHo9VqS3amarSsMe5XHbGCSEjMMfTmevf9ucxg914BiQIDAQAB";

    #[test]
    fn only_answered_requests_are_skipped_by_the_approver() {
        let req = |approved: Value, answered: Value| {
            json!({ "data": [{
                "id": "00000000-0000-0000-0000-000000000001",
                "publicKey": PUBLIC_KEY,
                "requestApproved": approved, "responseDate": answered,
            }]})
        };
        for (v, want) in [
            (req(Value::Null, Value::Null), false),
            (req(json!(false), Value::Null), false),
            (req(json!(false), json!("2026-12-27T09:00:00Z")), true),
            (req(json!(true), Value::Null), true),
        ] {
            let parsed = parse_pending("a@example.test", &v);
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].answered, want, "{v}");
        }
    }
}
