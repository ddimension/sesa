//! Bitwarden Send construction (P2.12).
//!
//! Re-implements the wire construction of the SDK crate `bitwarden-send` with the crypto
//! primitives that are available without extra dependencies (see `docs/vaultwarden-backends.md`).
//! Nothing in here logs or formats content, key, password or URL.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bitwarden_api_api::models::AuthType;
use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::{KeyStore, OctetStreamBytes, PrimitiveEncryptable};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sesa_backend::{BackendError, NewSend, NewSendContent, Result};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Hard upper bound for the plaintext of one Send (the daemon applies `[limits]` first).
pub(crate) const MAX_SEND_BYTES: usize = 16 * 1024 * 1024;
/// PBKDF2 iterations for the access password hash (Bitwarden `SEND_ITERATIONS`).
const SEND_ITERATIONS: u32 = 100_000;

/// A Send ready for the server: request body and, for file sends, the encrypted bytes.
pub(crate) struct BuiltSend {
    pub body: Value,
    /// Encrypted file bytes (file sends only); ciphertext, not secret.
    pub file_data: Option<Vec<u8>>,
    /// The send key `k` (goes into the URL fragment).
    pub key: Zeroizing<[u8; 16]>,
}

impl BuiltSend {
    pub fn is_file(&self) -> bool {
        self.file_data.is_some()
    }
}

fn crypto<E>(_: E) -> BackendError {
    // The underlying error is dropped on purpose: it could echo key material.
    BackendError::Internal("cannot encrypt send".into())
}

/// Refuses oversized content (`TooLarge`).
pub(crate) fn check_size(send: &NewSend) -> Result<()> {
    let size = match &send.content {
        NewSendContent::Text(t) => t.expose_secret().len(),
        NewSendContent::File { content, .. } => content.len(),
    };
    if size > MAX_SEND_BYTES {
        return Err(BackendError::TooLarge {
            field: "send".into(),
            size: size as u64,
            max: MAX_SEND_BYTES as u64,
        });
    }
    Ok(())
}

/// Fresh random send key.
pub(crate) fn new_key() -> Zeroizing<[u8; 16]> {
    bitwarden_crypto::generate_random_bytes::<[u8; 16]>()
}

fn hmac_sha256(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    for d in data {
        inner.update(d);
    }
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(ih);
    k.zeroize();
    outer.finalize().into()
}

/// PBKDF2-HMAC-SHA256 with a single 32-byte output block.
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut u = hmac_sha256(password, &[salt, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &[&u]);
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    u.zeroize();
    out
}

/// Server-side password value: base64(PBKDF2-HMAC-SHA256(password, salt = send key, 100000)).
pub(crate) fn password_hash(password: &str, key: &[u8; 16]) -> String {
    let mut h = pbkdf2_sha256(password.as_bytes(), key, SEND_ITERATIONS);
    let s = STANDARD.encode(h);
    h.zeroize();
    s
}

/// Access URL `<web base>/#/send/<accessId>/<base64url(k)>`.
pub(crate) fn access_url(web_base: &str, access_id: &str, key: &[u8; 16]) -> String {
    format!(
        "{}/#/send/{access_id}/{}",
        web_base.trim_end_matches('/'),
        URL_SAFE_NO_PAD.encode(key)
    )
}

fn enc(
    ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    s: &str,
) -> Result<String> {
    Ok(s.encrypt(ctx, key).map_err(crypto)?.to_string())
}

/// Builds the request model for `send` with the given send key (random in production).
/// `store` must hold the user key in `SymmetricKeySlotId::User`.
pub(crate) fn build(
    store: &KeyStore<KeySlotIds>,
    send: &NewSend,
    key: Zeroizing<[u8; 16]>,
) -> Result<BuiltSend> {
    check_size(send)?;
    let mut ctx = store.context();
    let send_key = ctx
        .derive_shareable_key(Zeroizing::new(*key), "send", Some("send"))
        .map_err(crypto)?;
    let name = enc(&mut ctx, send_key, &send.name)?;
    let notes = match send.notes.as_deref().filter(|n| !n.is_empty()) {
        Some(n) => Some(enc(&mut ctx, send_key, n)?),
        None => None,
    };
    let (kind, text, file, file_data, file_length) = match &send.content {
        NewSendContent::Text(t) => {
            let text = enc(&mut ctx, send_key, t.expose_secret())?;
            (
                0,
                Some(json!({ "text": text, "hidden": false })),
                None,
                None,
                None,
            )
        }
        NewSendContent::File { file_name, content } => {
            let buf = OctetStreamBytes::from(content.as_slice())
                .encrypt(&mut ctx, send_key)
                .map_err(crypto)?
                .to_buffer()
                .map_err(crypto)?;
            let len = buf.len();
            (
                1,
                None,
                Some(json!({ "fileName": enc(&mut ctx, send_key, file_name)? })),
                Some(buf),
                Some(len),
            )
        }
    };
    // The send key itself is wrapped with the user key.
    let wrapped = OctetStreamBytes::from(key.as_slice())
        .encrypt(&mut ctx, SymmetricKeySlotId::User)
        .map_err(crypto)?
        .to_string();
    // Required since Vaultwarden 1.38, ignored before.
    let auth_type = if send.password.is_some() {
        AuthType::Password
    } else {
        AuthType::None
    };
    let mut body = json!({
        "type": kind,
        "authType": auth_type,
        "name": name,
        "notes": notes,
        "key": wrapped,
        "maxAccessCount": send.max_access_count,
        "expirationDate": send.expiration.to_rfc3339(),
        "deletionDate": send.deletion.to_rfc3339(),
        "text": text,
        "file": file,
        "password": send.password.as_ref().map(|p| password_hash(p.expose_secret(), &key)),
        "disabled": false,
        "hideEmail": send.hide_email,
    });
    if let Some(len) = file_length {
        body["fileLength"] = json!(len);
    }
    Ok(BuiltSend {
        body,
        file_data,
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitwarden_crypto::{EncString, SymmetricKeyAlgorithm};
    use chrono::{Duration, Utc};
    use secrecy::SecretString;

    fn store() -> KeyStore<KeySlotIds> {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        {
            let mut ctx = store.context_mut();
            let k = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
            ctx.persist_symmetric_key(k, SymmetricKeySlotId::User)
                .unwrap();
        }
        store
    }

    fn new_send(content: NewSendContent, password: Option<&str>) -> NewSend {
        let now = Utc::now();
        NewSend {
            name: "sesa share demo".into(),
            notes: None,
            content,
            max_access_count: 1,
            expiration: now + Duration::days(1),
            deletion: now + Duration::days(2),
            password: password.map(|p| SecretString::from(p.to_owned())),
            hide_email: true,
        }
    }

    /// Independent receiver path: derive the shareable key again from the URL key.
    fn dec_with_url_key(store: &KeyStore<KeySlotIds>, url: &str, enc: &str) -> Vec<u8> {
        use bitwarden_crypto::Decryptable;
        let k = URL_SAFE_NO_PAD
            .decode(url.rsplit('/').next().unwrap())
            .unwrap();
        let mut ctx = store.context();
        let sk = ctx
            .derive_shareable_key(
                Zeroizing::new(k.as_slice().try_into().unwrap()),
                "send",
                Some("send"),
            )
            .unwrap();
        let e: EncString = enc.parse().unwrap();
        e.decrypt(&mut ctx, sk).unwrap()
    }

    #[test]
    fn text_roundtrip() {
        let st = store();
        let s = new_send(
            NewSendContent::Text(SecretString::from("p4ss: secret-value".to_owned())),
            None,
        );
        let b = build(&st, &s, new_key()).unwrap();
        let url = access_url("https://vw.example/", "AccessId", &b.key);
        assert_eq!(b.body["type"], 0);
        assert_eq!(b.body["authType"], 2, "no password");
        assert!(b.body["password"].is_null());
        let name = b.body["name"].as_str().unwrap();
        assert_eq!(dec_with_url_key(&st, &url, name), b"sesa share demo");
        let t = b.body["text"]["text"].as_str().unwrap();
        assert_eq!(dec_with_url_key(&st, &url, t), b"p4ss: secret-value");
        assert!(!b.body.to_string().contains("secret-value"));
        // The wrapped send key decrypts with the user key to the URL key.
        let wrapped: EncString = b.body["key"].as_str().unwrap().parse().unwrap();
        let mut ctx = st.context();
        let raw: Vec<u8> =
            bitwarden_crypto::Decryptable::decrypt(&wrapped, &mut ctx, SymmetricKeySlotId::User)
                .unwrap();
        assert_eq!(raw, b.key.as_slice());
    }

    #[test]
    fn file_roundtrip() {
        let st = store();
        let content = (0..5000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let s = new_send(
            NewSendContent::File {
                file_name: "a.bin".into(),
                content: Zeroizing::new(content.clone()),
            },
            Some("pw"),
        );
        let b = build(&st, &s, new_key()).unwrap();
        let url = access_url("http://localhost:18080", "AID", &b.key);
        assert_eq!(b.body["type"], 1);
        assert_eq!(b.body["authType"], 1, "password");
        let data = b.file_data.as_ref().unwrap();
        assert_eq!(b.body["fileLength"], data.len());
        let fname = b.body["file"]["fileName"].as_str().unwrap();
        assert_eq!(dec_with_url_key(&st, &url, fname), b"a.bin");
        // Encrypted buffer -> EncString -> decrypt with the shareable key.
        let enc = EncString::from_buffer(data).unwrap().to_string();
        assert_eq!(dec_with_url_key(&st, &url, &enc), content);
        assert_eq!(
            b.body["password"].as_str().unwrap(),
            password_hash("pw", &b.key)
        );
    }

    #[test]
    fn password_hash_vector() {
        // python3: base64(hashlib.pbkdf2_hmac('sha256', b'correct horse', bytes(range(16)), 100000))
        let k: [u8; 16] = std::array::from_fn(|i| i as u8);
        assert_eq!(
            password_hash("correct horse", &k),
            "V/LC8HOXSNUWQZsGKohGZjI8WD6krhZVBKgfe1PGKgk="
        );
    }

    #[test]
    fn url_shape() {
        let k = [7u8; 16];
        let u = access_url("https://vw.example/", "abc", &k);
        let re = regex::Regex::new(r"^https://vw\.example/#/send/abc/[A-Za-z0-9_-]{22}$").unwrap();
        assert!(re.is_match(&u), "{u}");
    }

    #[test]
    fn too_large() {
        let s = new_send(
            NewSendContent::File {
                file_name: "x".into(),
                content: Zeroizing::new(vec![0; MAX_SEND_BYTES + 1]),
            },
            None,
        );
        assert!(matches!(check_size(&s), Err(BackendError::TooLarge { .. })));
    }
}
