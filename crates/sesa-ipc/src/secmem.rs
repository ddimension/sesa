//! Memory hygiene for binary secrets (attachments): zeroizing buffers that are `mlock`ed on a
//! best-effort basis (P2.11, ADR 0014).
//!
//! `mlock` (`VirtualLock` on Windows) keeps the plaintext out of swap. It is best effort: when it fails (`EPERM`,
//! `ENOMEM` because of `RLIMIT_MEMLOCK`) a debug message is logged and the buffer is used
//! unlocked. The buffer is zeroized on drop either way.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use secrecy::SecretString;
use zeroize::Zeroizing;

/// Binary secret in zeroizing, best-effort locked memory.
pub struct LockedBytes {
    /// The plaintext, zeroized on drop.
    buf: Zeroizing<Vec<u8>>,
    /// Whether `munlock` is owed on drop.
    locked: bool,
}

impl LockedBytes {
    /// Takes ownership of `buf` and tries to lock it (`mlock` / `VirtualLock`).
    pub fn new(buf: Zeroizing<Vec<u8>>) -> Self {
        let mut locked = false;
        // The allocation is not moved or freed while `self` exists (the Vec is never grown).
        if !buf.is_empty() {
            match sesa_platform::mem::lock(&buf) {
                Ok(()) => locked = true,
                Err(e) => tracing::debug!(
                    "mlock of an attachment buffer failed (continuing unlocked): {e}"
                ),
            }
        }
        Self { buf, locked }
    }

    /// [`LockedBytes::new`] for a plain vector.
    #[must_use]
    pub fn from_vec(v: Vec<u8>) -> Self {
        Self::new(Zeroizing::new(v))
    }

    /// The secret bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True without content.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// True if `mlock` succeeded.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Standard base64 of the content as a `SecretString` (wire form of binary values).
    #[must_use]
    pub fn to_base64_secret(&self) -> SecretString {
        let mut out = String::with_capacity(self.buf.len().div_ceil(3) * 4);
        STANDARD.encode_string(self.buf.as_slice(), &mut out);
        SecretString::from(out)
    }

    /// Decodes the wire form (standard base64) into locked memory.
    ///
    /// # Errors
    /// If `text` is not standard base64.
    pub fn from_base64(text: &str) -> Result<Self, base64::DecodeError> {
        Ok(Self::from_vec(STANDARD.decode(text)?))
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        if self.locked {
            sesa_platform::mem::unlock(&self.buf);
        }
    }
}

impl std::fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LockedBytes(<{} bytes redacted>)", self.buf.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn base64_roundtrip() {
        let b = LockedBytes::from_vec(vec![0, 1, 2, 255, 254, 10, 13]);
        let t = b.to_base64_secret();
        let back = LockedBytes::from_base64(t.expose_secret()).unwrap();
        assert_eq!(back.as_slice(), &[0, 1, 2, 255, 254, 10, 13]);
        assert!(LockedBytes::from_base64("!!!").is_err());
    }

    #[test]
    fn empty_and_debug_are_safe() {
        let b = LockedBytes::from_vec(Vec::new());
        assert!(b.is_empty() && !b.is_locked());
        let b = LockedBytes::from_vec(b"topsecretbytes".to_vec());
        assert!(!format!("{b:?}").contains("topsecret"));
    }
}
