//! Agent bearer tokens. Only the SHA-256 hash is ever stored.

use std::fmt;
use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Token prefix.
pub const TOKEN_PREFIX: &str = "sesa_";
/// Entropy of a token in bytes.
const TOKEN_BYTES: usize = 32;

/// Secret bearer token: `sesa_` + base64url (no padding) of 32 random bytes.
/// `Debug` never prints the value.
pub struct AgentToken(SecretString);

impl fmt::Debug for AgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentToken(<redacted>)")
    }
}

/// Error for malformed tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed agent token")]
pub struct TokenFormatError;

impl AgentToken {
    /// Generates a new random token (OS-seeded CSPRNG).
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; TOKEN_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        let s = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
        zeroize::Zeroize::zeroize(&mut bytes);
        Self(SecretString::from(s))
    }

    /// Wraps a presented token after a format check.
    ///
    /// # Errors
    ///
    /// Not a well-formed sesa token.
    pub fn from_secret(s: SecretString) -> Result<Self, TokenFormatError> {
        let v = s.expose_secret();
        let ok = v
            .strip_prefix(TOKEN_PREFIX)
            .and_then(|b| URL_SAFE_NO_PAD.decode(b).ok())
            .is_some_and(|d| d.len() == TOKEN_BYTES);
        if ok { Ok(Self(s)) } else { Err(TokenFormatError) }
    }

    /// Exposes the token (for handing it to the agent once, or for hashing).
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// Hash to store or compare; the token itself is never stored.
    #[must_use]
    pub fn hash(&self) -> TokenHash {
        TokenHash::of(self.expose())
    }
}

/// SHA-256 of a token as lowercase hex. Comparison is constant-time.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TokenHash(String);

impl TokenHash {
    /// SHA-256 of the token as lowercase hex.
    #[must_use]
    pub fn of(token: &str) -> Self {
        let d = Sha256::digest(token.as_bytes());
        Self(d.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }))
    }

    /// Wraps an already computed hex hash (e.g. loaded from storage).
    pub fn from_hex(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The hex digest.
    #[must_use]
    pub fn as_hex(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison (for equal-length inputs; the length is not secret).
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut acc = 0u8;
        for (x, y) in a.iter().zip(b) {
            acc |= x ^ y;
        }
        std::hint::black_box(acc) == 0
    }
}

impl PartialEq for TokenHash {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}
impl Eq for TokenHash {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_format_and_uniqueness() {
        let t = AgentToken::generate();
        assert!(t.expose().starts_with("sesa_"));
        assert_eq!(t.expose().len(), 5 + 43);
        assert_ne!(t.expose(), AgentToken::generate().expose());
        assert!(AgentToken::from_secret(SecretString::from(t.expose().to_owned())).is_ok());
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "sesa_",
            "sesa_abc",
            "xxxx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sesa_!!!",
        ] {
            assert!(AgentToken::from_secret(SecretString::from(bad.to_owned())).is_err(), "{bad}");
        }
    }

    #[test]
    fn hash_is_stable_and_compares() {
        let h = TokenHash::of("abc");
        assert_eq!(h.as_hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(h, TokenHash::of("abc"));
        assert_ne!(h, TokenHash::of("abd"));
        assert!(!h.ct_eq(&TokenHash::from_hex("short")));
    }

    #[test]
    fn debug_hides_value() {
        let t = AgentToken::generate();
        assert!(!format!("{t:?}").contains(t.expose()));
    }
}
