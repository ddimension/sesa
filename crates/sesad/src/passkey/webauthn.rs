//! The WebAuthn encodings of the daemon-side authenticator (ADR 0046): origin rules,
//! `clientDataJSON`, authenticator data, COSE keys, attestation objects and ES256 signatures.
//! Pure functions; nothing here logs, and errors never contain key material.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ciborium::value::Value;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use secrecy::{ExposeSecret, SecretString};
use sesa_backend::Passkey;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

/// User present.
const FLAG_UP: u8 = 0x01;
/// User verified.
const FLAG_UV: u8 = 0x04;
/// Backup eligible (a synced passkey).
const FLAG_BE: u8 = 0x08;
/// Backed up.
const FLAG_BS: u8 = 0x10;
/// Attested credential data is present.
const FLAG_AT: u8 = 0x40;
/// Flags of every assertion: the approval (or the grant) is the user verification.
const GET_FLAGS: u8 = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS;
/// Flags of a registration.
const CREATE_FLAGS: u8 = GET_FLAGS | FLAG_AT;

/// The AAGUID of sesa: all zero, as browsers send it with attestation `none`.
const AAGUID: [u8; 16] = [0; 16];

/// Longest accepted challenge (bytes).
const MAX_CHALLENGE: usize = 1024;
/// Longest user handle the WebAuthn specification allows (bytes).
const MAX_USER_HANDLE: usize = 64;
/// Longest credential id the specification allows (bytes).
const MAX_CREDENTIAL_ID: usize = 1023;

/// base64url without padding.
pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes base64url, padded or not.
pub fn unb64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    URL_SAFE_NO_PAD.decode(s).or_else(|_| URL_SAFE.decode(s)).ok()
}

/// The challenge of a relying party, normalized to unpadded base64url (as browsers put it into
/// `clientDataJSON`).
pub fn challenge(s: &str) -> Result<String, &'static str> {
    let raw = unb64(s).ok_or("the challenge is not base64url")?;
    if raw.is_empty() || raw.len() > MAX_CHALLENGE {
        return Err("the challenge must be 1 to 1024 bytes");
    }
    Ok(b64(&raw))
}

/// A user handle (base64url, 1 to 64 bytes).
pub fn user_handle(s: &str) -> Result<Vec<u8>, &'static str> {
    let raw = unb64(s).ok_or("user_id is not base64url")?;
    if raw.is_empty() || raw.len() > MAX_USER_HANDLE {
        return Err("user_id must be 1 to 64 bytes");
    }
    Ok(raw)
}

/// Raw credential ids from their base64url forms.
pub fn credential_ids(list: &[String]) -> Result<Vec<Vec<u8>>, &'static str> {
    if list.len() > 64 {
        return Err("too many credential ids (at most 64)");
    }
    list.iter()
        .map(|c| {
            unb64(c)
                .filter(|r| !r.is_empty() && r.len() <= MAX_CREDENTIAL_ID)
                .ok_or("a credential id is not base64url")
        })
        .collect()
}

/// The raw credential id of the Bitwarden form (a UUID, or `b64.<base64url>`).
pub fn raw_credential_id(stored: &str) -> Option<Vec<u8>> {
    match stored.strip_prefix("b64.") {
        Some(rest) => unb64(rest),
        None => Uuid::try_parse(stored).ok().map(|u| u.as_bytes().to_vec()),
    }
}

/// The relying party rules: `rp_id` is a lowercase host name (with a dot, or `localhost`) and
/// `origin` is a serialized origin (`https://host[:port]`, no path, no default port) whose host
/// is `rp_id` or a subdomain of it. `http://` is accepted only for `localhost` and
/// `127.0.0.1`.
pub fn check_origin(rp_id: &str, origin: &str) -> Result<(), &'static str> {
    let host_chars = |h: &str| {
        !h.is_empty()
            && h.len() <= 253
            && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
            && h.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
    };
    if !host_chars(rp_id) || (!rp_id.contains('.') && rp_id != "localhost") {
        return Err("rp_id must be a lowercase host name");
    }
    let url = url::Url::parse(origin).map_err(|_| "origin is not a URL")?;
    if url.origin().ascii_serialization() != origin {
        return Err("origin must be `scheme://host[:port]` without a path or default port");
    }
    let host = url.host_str().ok_or("origin has no host")?;
    let secure = url.scheme() == "https"
        || (url.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1"));
    if !secure {
        return Err("origin must be https (http only for localhost and 127.0.0.1)");
    }
    // An IP address has no subdomains.
    let subdomain =
        url.domain().is_some() && host.strip_suffix(rp_id).is_some_and(|p| p.ends_with('.'));
    if host != rp_id && !subdomain {
        return Err("the origin's host must be rp_id or a subdomain of it");
    }
    Ok(())
}

/// `clientDataJSON` of a ceremony; the field order is part of the format.
pub fn client_data_json(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct ClientData<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
        challenge: &'a str,
        origin: &'a str,
        #[serde(rename = "crossOrigin")]
        cross_origin: bool,
    }
    serde_json::to_vec(&ClientData { kind, challenge, origin, cross_origin: false })
        .unwrap_or_default()
}

/// `authenticatorData`: hash of the relying party id, flags, counter and optionally the
/// attested credential data.
fn auth_data(rp_id: &str, flags: u8, counter: u32, attested: &[u8]) -> Vec<u8> {
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(attested);
    out
}

/// Serializes a CBOR value.
fn cbor(v: &Value) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).map_err(|_| "CBOR encoding failed")?;
    Ok(out)
}

/// The DER encoded ES256 signature over `data`.
fn sign(key: &SigningKey, data: &[u8]) -> Vec<u8> {
    let sig: Signature = key.sign(data);
    sig.to_der().as_bytes().to_vec()
}

/// The private key of a stored passkey (ES256 only).
fn signing_key(p: &Passkey) -> Result<SigningKey, &'static str> {
    if p.key_type != "public-key" || p.key_algorithm != "ECDSA" || p.key_curve != "P-256" {
        return Err("the passkey is not an ECDSA P-256 key");
    }
    let der = Zeroizing::new(
        unb64(p.key_value.expose_secret()).ok_or("the stored private key cannot be read")?,
    );
    SigningKey::from_pkcs8_der(&der).map_err(|_| "the stored private key cannot be read")
}

/// A WebAuthn assertion, raw bytes.
pub struct Assertion {
    /// Raw credential id.
    pub credential_id: Vec<u8>,
    /// `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// `clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// DER encoded ECDSA signature.
    pub signature: Vec<u8>,
    /// User handle of the relying party.
    pub user_handle: Option<Vec<u8>>,
}

/// Signs one challenge with a stored passkey. The counter is sent as stored (ADR 0046).
pub fn assert(p: &Passkey, challenge: &str, origin: &str) -> Result<Assertion, &'static str> {
    let key = signing_key(p)?;
    let client_data_json = client_data_json("webauthn.get", challenge, origin);
    let authenticator_data = auth_data(&p.rp_id, GET_FLAGS, p.counter.parse().unwrap_or(0), &[]);
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data_json));
    Ok(Assertion {
        credential_id: raw_credential_id(&p.credential_id)
            .ok_or("the stored credential id cannot be read")?,
        signature: sign(&key, &signed),
        authenticator_data,
        client_data_json,
        user_handle: p.user_handle.as_ref().and_then(|h| unb64(h.expose_secret())),
    })
}

/// What a registration is made of.
pub struct NewCredential<'a> {
    /// Relying party id.
    pub rp_id: &'a str,
    /// Relying party name.
    pub rp_name: Option<&'a str>,
    /// Origin of the page.
    pub origin: &'a str,
    /// Normalized challenge (base64url).
    pub challenge: &'a str,
    /// User handle of the relying party.
    pub user_handle: &'a [u8],
    /// User name.
    pub user_name: &'a str,
    /// User display name.
    pub user_display_name: Option<&'a str>,
    /// Creation date.
    pub now: DateTime<Utc>,
}

/// A new passkey and the registration response for it.
pub struct Registration {
    /// What goes into the vault item (holds the private key).
    pub passkey: Passkey,
    /// Raw credential id.
    pub credential_id: Vec<u8>,
    /// CBOR attestation object.
    pub attestation_object: Vec<u8>,
    /// `clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// `SubjectPublicKeyInfo` (DER).
    pub public_key: Vec<u8>,
    /// `authenticatorData`.
    pub authenticator_data: Vec<u8>,
}

/// Generates a P-256 key and the `none` attestation for it.
pub fn register(n: &NewCredential<'_>) -> Result<Registration, &'static str> {
    let key = SigningKey::generate();
    let id = Uuid::new_v4();
    let pkcs8 = key.to_pkcs8_der().map_err(|_| "cannot encode the private key")?;
    let key_value = Zeroizing::new(b64(pkcs8.as_bytes()));
    let point = key.verifying_key().to_sec1_point(false);
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
        return Err("cannot encode the public key");
    };
    // COSE_Key (EC2, ES256, P-256) in CTAP2 canonical order.
    let cose = cbor(&Value::Map(vec![
        (Value::from(1), Value::from(2)),
        (Value::from(3), Value::from(-7)),
        (Value::from(-1), Value::from(1)),
        (Value::from(-2), Value::Bytes(x.to_vec())),
        (Value::from(-3), Value::Bytes(y.to_vec())),
    ]))?;
    let mut attested = AAGUID.to_vec();
    attested.extend_from_slice(&16u16.to_be_bytes());
    attested.extend_from_slice(id.as_bytes());
    attested.extend_from_slice(&cose);
    let authenticator_data = auth_data(n.rp_id, CREATE_FLAGS, 0, &attested);
    let attestation_object = cbor(&Value::Map(vec![
        (Value::from("fmt"), Value::from("none")),
        (Value::from("attStmt"), Value::Map(Vec::new())),
        (Value::from("authData"), Value::Bytes(authenticator_data.clone())),
    ]))?;
    let public_key = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| "cannot encode the public key")?
        .as_bytes()
        .to_vec();
    Ok(Registration {
        passkey: Passkey {
            credential_id: id.to_string(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: SecretString::from(key_value.as_str().to_owned()),
            rp_id: n.rp_id.to_owned(),
            rp_name: n.rp_name.map(str::to_owned),
            user_handle: Some(SecretString::from(b64(n.user_handle))),
            user_name: Some(n.user_name.to_owned()),
            user_display_name: n.user_display_name.map(str::to_owned),
            counter: "0".into(),
            discoverable: true,
            created: n.now,
        },
        credential_id: id.as_bytes().to_vec(),
        attestation_object,
        client_data_json: client_data_json("webauthn.create", n.challenge, n.origin),
        public_key,
        authenticator_data,
    })
}

#[cfg(test)]
mod tests;
