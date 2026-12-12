//! SSH key handling for the agent: public key metadata, host key verification of
//! `session-bind`, and signing with a private key held in zeroizing buffers.

use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, Signature};

use super::wire::{FLAG_RSA_SHA2_256, FLAG_RSA_SHA2_512};

/// Public key metadata of an identity (no secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubInfo {
    /// Wire blob as sent in `SSH_AGENT_IDENTITIES_ANSWER`.
    pub blob: Vec<u8>,
    pub fingerprint: String,
    pub key_type: String,
    /// OpenSSH line without comment (`ssh-ed25519 AAAA...`).
    pub openssh: String,
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("not a usable SSH key")]
    Parse,
    #[error("the private key is passphrase protected")]
    Encrypted,
    #[error("unsupported signature request")]
    Unsupported,
    #[error("signing failed")]
    Sign,
}

fn info(k: &PublicKey) -> Result<PubInfo, KeyError> {
    let mut stripped = k.clone();
    stripped.set_comment("");
    Ok(PubInfo {
        blob: k.to_bytes().map_err(|_| KeyError::Parse)?,
        fingerprint: k.fingerprint(HashAlg::Sha256).to_string(),
        key_type: k.algorithm().to_string(),
        openssh: stripped.to_openssh().map_err(|_| KeyError::Parse)?,
    })
}

/// Parses an OpenSSH public key line (`ssh-ed25519 AAAA... comment`).
pub fn parse_public(text: &str) -> Result<PubInfo, KeyError> {
    info(&PublicKey::from_openssh(text.trim()).map_err(|_| KeyError::Parse)?)
}

/// Parses a public key wire blob.
pub fn parse_blob(blob: &[u8]) -> Result<PubInfo, KeyError> {
    info(&PublicKey::from_bytes(blob).map_err(|_| KeyError::Parse)?)
}

/// Verifies the `session-bind` signature (`signature_blob` over `session_id`, made with the host
/// key `host_key_blob`) and returns the host key fingerprint. `None` = not verifiable.
pub fn verify_bind(
    host_key_blob: &[u8],
    session_id: &[u8],
    signature_blob: &[u8],
) -> Option<String> {
    use signature::Verifier;
    use ssh_key::public::KeyData;
    let key = PublicKey::from_bytes(host_key_blob).ok()?;
    let sig = decode_signature(signature_blob)?;
    let data: &KeyData = key.key_data();
    data.verify(session_id, &sig).ok()?;
    Some(key.fingerprint(HashAlg::Sha256).to_string())
}

fn decode_signature(blob: &[u8]) -> Option<Signature> {
    use ssh_encoding::Decode;
    let mut r = blob;
    let sig = Signature::decode(&mut r).ok()?;
    r.is_empty().then_some(sig)
}

/// Parses the private key (unencrypted OpenSSH format).
pub fn parse_private(text: &str) -> Result<PrivateKey, KeyError> {
    let k = PrivateKey::from_openssh(text).map_err(|_| KeyError::Parse)?;
    if k.is_encrypted() {
        return Err(KeyError::Encrypted);
    }
    Ok(k)
}

/// Signs `data` and returns the signature blob (`string algorithm, string signature`).
///
/// RSA keys sign with `rsa-sha2-256` / `rsa-sha2-512` according to the request flags; the
/// SHA-1 `ssh-rsa` signature is refused.
pub fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>, KeyError> {
    use ssh_encoding::Encode;
    let sig = match key.algorithm() {
        Algorithm::Rsa { .. } => sign_rsa(key, data, flags)?,
        Algorithm::Ed25519 | Algorithm::Ecdsa { .. } => {
            if flags & (FLAG_RSA_SHA2_256 | FLAG_RSA_SHA2_512) != 0 {
                return Err(KeyError::Unsupported);
            }
            signature::Signer::try_sign(key, data).map_err(|_| KeyError::Sign)?
        }
        _ => return Err(KeyError::Unsupported),
    };
    let mut out = Vec::new();
    sig.encode(&mut out).map_err(|_| KeyError::Sign)?;
    Ok(out)
}

fn sign_rsa(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Signature, KeyError> {
    use rsa::pkcs1v15::SigningKey as Pkcs1;
    use signature::{SignatureEncoding, Signer};
    let pair = key.key_data().rsa().ok_or(KeyError::Parse)?;
    // `rsa::RsaPrivateKey::try_from(&RsaKeypair)` of ssh-key 0.6.7 passes `p` twice, so the
    // key is assembled here from its components.
    let big = |m: &ssh_key::Mpint| rsa::BigUint::try_from(m).map_err(|_| KeyError::Parse);
    let sk = rsa::RsaPrivateKey::from_components(
        big(&pair.public.n)?,
        big(&pair.public.e)?,
        big(&pair.private.d)?,
        vec![big(&pair.private.p)?, big(&pair.private.q)?],
    )
    .map_err(|_| KeyError::Parse)?;
    sk.validate().map_err(|_| KeyError::Parse)?;
    let (hash, bytes) = if flags & FLAG_RSA_SHA2_512 != 0 {
        let s = Pkcs1::<sha2::Sha512>::new(sk)
            .try_sign(data)
            .map_err(|_| KeyError::Sign)?;
        (HashAlg::Sha512, s.to_vec())
    } else if flags & FLAG_RSA_SHA2_256 != 0 {
        let s = Pkcs1::<sha2::Sha256>::new(sk)
            .try_sign(data)
            .map_err(|_| KeyError::Sign)?;
        (HashAlg::Sha256, s.to_vec())
    } else {
        return Err(KeyError::Unsupported);
    };
    Signature::new(Algorithm::Rsa { hash: Some(hash) }, bytes).map_err(|_| KeyError::Sign)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::LineEnding;
    use ssh_key::rand_core::OsRng;

    fn keygen(alg: Algorithm) -> PrivateKey {
        PrivateKey::random(&mut OsRng, alg).unwrap()
    }

    fn pubkey(k: &PrivateKey) -> PublicKey {
        k.public_key().clone()
    }

    fn verify(k: &PublicKey, data: &[u8], blob: &[u8]) -> bool {
        let sig = decode_signature(blob).unwrap();
        signature::Verifier::verify(k.key_data(), data, &sig).is_ok()
    }

    #[test]
    fn ed25519_roundtrip() {
        let k = keygen(Algorithm::Ed25519);
        let text = k.to_openssh(LineEnding::LF).unwrap();
        let parsed = parse_private(&text).unwrap();
        let blob = sign(&parsed, b"payload", 0).unwrap();
        assert!(verify(&pubkey(&k), b"payload", &blob));
        assert!(!verify(&pubkey(&k), b"other", &blob));
        // The RSA flags make no sense for ed25519.
        assert!(sign(&parsed, b"x", FLAG_RSA_SHA2_256).is_err());
        let info = parse_public(&pubkey(&k).to_openssh().unwrap()).unwrap();
        assert!(info.fingerprint.starts_with("SHA256:"));
        assert_eq!(info.key_type, "ssh-ed25519");
        assert_eq!(parse_blob(&info.blob).unwrap(), info);
        assert!(!info.openssh.contains(' ') || info.openssh.split(' ').count() == 2);
    }

    #[test]
    fn rsa_sha2_256_and_512() {
        let k = PrivateKey::random(&mut OsRng, Algorithm::Rsa { hash: None });
        // Key generation of the ssh-key crate uses 3072 bits; fine for a test.
        let k = k.unwrap();
        for (flags, alg) in [
            (FLAG_RSA_SHA2_256, "rsa-sha2-256"),
            (FLAG_RSA_SHA2_512, "rsa-sha2-512"),
        ] {
            let blob = sign(&k, b"payload", flags).unwrap();
            let sig = decode_signature(&blob).unwrap();
            assert_eq!(sig.algorithm().as_str(), alg);
            assert!(verify(&pubkey(&k), b"payload", &blob), "{alg}");
            assert!(!verify(&pubkey(&k), b"tampered", &blob), "{alg}");
        }
        // The legacy SHA-1 signature is refused.
        assert!(matches!(sign(&k, b"x", 0), Err(KeyError::Unsupported)));
    }

    #[test]
    fn ecdsa_p256_and_p384() {
        for curve in [ssh_key::EcdsaCurve::NistP256, ssh_key::EcdsaCurve::NistP384] {
            let k = keygen(Algorithm::Ecdsa { curve });
            let blob = sign(&k, b"payload", 0).unwrap();
            assert!(verify(&pubkey(&k), b"payload", &blob), "{curve:?}");
        }
    }

    #[test]
    fn bind_signature_is_verified() {
        let host = keygen(Algorithm::Ed25519);
        let sid = [9u8; 32];
        let blob = sign(&host, &sid, 0).unwrap();
        let host_blob = pubkey(&host).to_bytes().unwrap();
        let fp = verify_bind(&host_blob, &sid, &blob).unwrap();
        assert_eq!(fp, pubkey(&host).fingerprint(HashAlg::Sha256).to_string());
        assert!(verify_bind(&host_blob, &[1u8; 32], &blob).is_none());
        assert!(verify_bind(b"junk", &sid, &blob).is_none());
    }

    #[test]
    fn encrypted_and_garbage_keys_are_rejected() {
        assert!(matches!(parse_private("nonsense"), Err(KeyError::Parse)));
        let k = keygen(Algorithm::Ed25519);
        let enc = k.encrypt(&mut OsRng, "pw").unwrap();
        let text = enc.to_openssh(LineEnding::LF).unwrap();
        assert!(matches!(parse_private(&text), Err(KeyError::Encrypted)));
    }
}
