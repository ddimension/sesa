//! SSH key handling for the agent: public key metadata, host key verification of
//! `session-bind`, and signing with a private key held in zeroizing buffers.

use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, Signature};

use super::wire::{FLAG_RSA_SHA2_256, FLAG_RSA_SHA2_512};

/// Public key metadata of an identity (no secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubInfo {
    /// Wire blob as sent in `SSH_AGENT_IDENTITIES_ANSWER`.
    pub blob: Vec<u8>,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// SSH algorithm name.
    pub key_type: String,
    /// OpenSSH line without comment (`ssh-ed25519 AAAA...`).
    pub openssh: String,
}

/// Why a key could not be used.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The text is not a usable key.
    #[error("not a usable SSH key")]
    Parse,
    /// The private key is passphrase protected.
    #[error("the private key is passphrase protected")]
    Encrypted,
    /// Key type or signature algorithm is not supported.
    #[error("unsupported signature request")]
    Unsupported,
    /// Signing failed.
    #[error("signing failed")]
    Sign,
}

/// Metadata of a public key; the comment is dropped.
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
///
/// # Errors
///
/// If the line is not a supported public key.
pub fn parse_public(text: &str) -> Result<PubInfo, KeyError> {
    info(&PublicKey::from_openssh(text.trim()).map_err(|_| KeyError::Parse)?)
}

/// Parses a public key wire blob.
///
/// # Errors
/// If the blob is not a usable public key.
pub fn parse_blob(blob: &[u8]) -> Result<PubInfo, KeyError> {
    info(&PublicKey::from_bytes(blob).map_err(|_| KeyError::Parse)?)
}

/// Verifies the `session-bind` signature (`signature_blob` over `session_id`, made with the host
/// key `host_key_blob`) and returns the host key fingerprint. `None` = not verifiable.
#[must_use]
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

/// Decodes an SSH signature blob.
fn decode_signature(blob: &[u8]) -> Option<Signature> {
    use ssh_encoding::{Decode, Decoder};
    let mut r = Decoder::new(blob).ok()?;
    let sig = Signature::decode(&mut r).ok()?;
    r.finish(sig).ok()
}

/// Parses the private key (unencrypted OpenSSH format).
///
/// # Errors
///
/// If the text is not a private key or it is encrypted.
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
///
/// # Errors
///
/// If the key type or flags are not supported, or signing fails.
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

/// RSA-SHA2 signature; SHA-1 is never used.
fn sign_rsa(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Signature, KeyError> {
    use rsa::pkcs1v15::SigningKey as Pkcs1;
    use signature::{SignatureEncoding, Signer};
    let pair = key.key_data().rsa().ok_or(KeyError::Parse)?;
    let sk = rsa::PrivateKey::try_from(pair).map_err(|_| KeyError::Parse)?;
    sk.validate().map_err(|_| KeyError::Parse)?;
    let (hash, bytes) = if flags & FLAG_RSA_SHA2_512 != 0 {
        let s = Pkcs1::<sha2::Sha512>::new(sk).try_sign(data).map_err(|_| KeyError::Sign)?;
        (HashAlg::Sha512, s.to_vec())
    } else if flags & FLAG_RSA_SHA2_256 != 0 {
        let s = Pkcs1::<sha2::Sha256>::new(sk).try_sign(data).map_err(|_| KeyError::Sign)?;
        (HashAlg::Sha256, s.to_vec())
    } else {
        return Err(KeyError::Unsupported);
    };
    Signature::new(Algorithm::Rsa { hash: Some(hash) }, bytes).map_err(|_| KeyError::Sign)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;
    use ssh_key::LineEnding;

    fn keygen(alg: Algorithm) -> PrivateKey {
        PrivateKey::random(&mut UnwrapErr(SysRng), alg).unwrap()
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
        let k = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Rsa { hash: None });
        // Key generation of the ssh-key crate uses 3072 bits; fine for a test.
        let k = k.unwrap();
        for (flags, alg) in
            [(FLAG_RSA_SHA2_256, "rsa-sha2-256"), (FLAG_RSA_SHA2_512, "rsa-sha2-512")]
        {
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
        let enc = k.encrypt(&mut UnwrapErr(SysRng), "pw").unwrap();
        let text = enc.to_openssh(LineEnding::LF).unwrap();
        assert!(matches!(parse_private(&text), Err(KeyError::Encrypted)));
    }

    /// Throw-away RSA key: the private key was deleted, only public data belongs in the repository.
    const RSA_PUBLIC: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQCluxhcuiGWI1t+12lQK2T1NIGiPOE/KUx4JoyqsxUp/Doehf2UVhZKTFujX487qB8U2r5lR0Fj38R6kgqeuPBf2klsI3U2XucS4SA85HPShnnOeLKbGKmToR1PmjUQVLJco36Fu547H0KY4U0Ra/mQUgkzAHq5zBtNJpo/SF5RQEAkYbEUbpj5CsGd5Y9wmLwnB/Le7QOiqkV/72iWj4PVV1Nm0UE2yqB+XKLZQ5rJ9TlXbqveAbaC97a27ST5FZkAMJpnIXAY/Vd6+eHvmVal7u7+vZR/PCeiPZFxvkr6G+RV80gN9gsjha2xm1DazRdxd0F25Whc4expp4B8lDGr";
    const RSA_SHA256_SIG: &str = "AAAADHJzYS1zaGEyLTI1NgAAAQBe3KG7Ut2Tm6K6cTcwE2a+pi2Wq66cpCvkvio4ufs4T1VvSN121PNSg/ssUnbiqVGx77DWHgPoIyCn+WLYmlt1tb5TvofMduftu7h7x7+6AS/IgfIube2EdD6VHkLZ5E/DOkJjGFIwVucvwF9pbHWuX4wBUwHXA710zPXwMiJv5svk37GjDz1ZEFTi0jH77k3BBnOLsolaf/2C2z+rZe6IbGnU010UvOdxlvfA5OPOMlVxeZTAm6jE56yfEZNgBpJVaRfsnVR2U/5U8Nc/3YTr4xk7bp8ehM3JQZL5s1DZPn8rYa7aFOBjy9KbHAs0d1fgMNYUw78PgGcSydXI0f5D";
    const RSA_SHA512_SIG: &str = "AAAADHJzYS1zaGEyLTUxMgAAAQBsGqcgN2yEdBBvNQEF0IqsGMeyxYtRAT64QgLK67QvL3EarvajbLmU7R0147DoZK5cvICBUjThocMHGukUDJThrJkMYt46dVJth3SQLJe4tNQXZzknh7VXyfCSOSuZ8lXn1SacIzwU8kqrITv7F221rmqFOcvJrLvq8jtprEp4a1A95oX5ftR+43iv+SkboTznhRoBllp3OkEek/MADcgNk6nB542UJ7BqNhanEIZc8YzFINMDw2ANwR4Ta9FEDSB50MiHxRXLN8P6KnXjOeaIKBcueV7u77k6H0zRwM9ub69+Ty933hiqCEGDkyi9+KAnCVpVnuZL7UOSTg+vB6b4";
    const RSA_SHA1_SIG: &str = "AAAAB3NzaC1yc2EAAAEAawziRf+mT5TGD3U6UjxWOe79PyBLR6x+4Dh3a70ZgOgQdHGyh7Oxg/2VgZepGGJ85P0rUQSqYRYjB+ch5jp0zf+G3V2CGwu0b3dxMo4CI0pAoxCSu1hYvk978sq6xMppzx057Zag64NsfXmIPBmIlNAyVR9vUWpS3dWSZStxC49sR8WwRo7Q343HDJiiZqvzqw7nosrxGnnxG9y3G5UnXZbTLmVk3LXLUAFIyknI1wtalaZRJ6T3/6oiPm8A1ahhbiij1wMl3/CS3of9ZVGbevTO4FASUiVuoL5hynuxSlutgyorKC2k2ITLxa+8+RFb8JFCZi2ABkoIvCFxaofpJw==";
    const MSG: &[u8] = b"sesa known-answer payload";

    fn b64(s: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.decode(s).unwrap()
    }

    /// Known answer from `openssl`, key from seed `[7; 32]`.
    #[test]
    fn ed25519_known_answer() {
        let k = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]));
        assert_eq!(
            pubkey(&k).to_bytes().unwrap(),
            b64("AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs")
        );
        assert_eq!(
            k.public_key().fingerprint(HashAlg::Sha256).to_string(),
            "SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE"
        );
        assert_eq!(
            sign(&k, MSG, 0).unwrap(),
            b64(
                "AAAAC3NzaC1lZDI1NTE5AAAAQB7ZPNcORS3OkOx8ynh3ptZcxfsOLI/xRE3QcSXPMwVfsELSLP7pxp5mGQC5VhJ/E17dSsXJzCHqyKY7n5VTZQU="
            )
        );
    }

    #[test]
    fn rsa_sha2_known_answers() {
        let k = PublicKey::from_bytes(&b64(RSA_PUBLIC)).unwrap();
        assert_eq!(
            k.fingerprint(HashAlg::Sha256).to_string(),
            "SHA256:F/lJIUuZ0eeeBfhhxu4rDB51kvv0ZrK30zazSCRMNPk"
        );
        for sig in [RSA_SHA256_SIG, RSA_SHA512_SIG] {
            assert!(verify(&k, MSG, &b64(sig)));
            assert!(!verify(&k, b"another payload", &b64(sig)));
        }
    }

    /// `ssh-key` would accept SHA-1 `ssh-rsa` if its `sha1` feature got enabled anywhere in the
    /// graph.
    #[test]
    fn sha1_rsa_host_signature_is_refused() {
        let host = b64(RSA_PUBLIC);
        assert_eq!(verify_bind(&host, MSG, &b64(RSA_SHA1_SIG)), None);
        assert!(verify_bind(&host, MSG, &b64(RSA_SHA256_SIG)).is_some());
    }
}
