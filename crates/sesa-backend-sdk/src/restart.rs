//! The refresh token kept in the keyring while sesad restarts (ADR 0042): entry format,
//! verification and the split into keyring-sized pieces. Keyring only, never a file.

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::device::{SecretStore, StoreUnavailable};

/// The Windows Credential Manager takes 2560 bytes of UTF-16 per entry; an SSO refresh token
/// wraps the one of the identity provider and can be longer.
/// Characters per keyring entry.
const PIECE_CHARS: usize = 1000;
/// Upper bound of entries for one token.
const MAX_PIECES: usize = 16;
/// Format of the stored entry.
const VERSION: u32 = 1;

/// What an entry belongs to: a token is only used by the same account on the same server.
#[derive(Debug, Clone, Copy)]
pub struct Binding<'a> {
    /// Server URL.
    pub url: &'a str,
    /// Login e-mail.
    pub email: &'a str,
    /// Device id of this installation.
    pub device_id: Uuid,
}

/// Stored form of a kept refresh token.
#[derive(Serialize, Deserialize)]
struct Entry {
    /// Format version.
    version: u32,
    /// Server URL.
    url: String,
    /// Login e-mail.
    email: String,
    /// Device id.
    device_id: Uuid,
    /// Unix seconds.
    expires_at: u64,
    /// The refresh token.
    refresh_token: String,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry").field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

/// Why a stored entry is not used.
#[derive(Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Unreadable, of another version or without a token.
    Malformed,
    /// Of another account, server or device.
    OtherAccount,
    /// Past its expiry time.
    Expired,
}

/// Serializes the entry to store; the result holds the token.
pub fn encode(b: Binding<'_>, token: &SecretString, expires_at: u64) -> Zeroizing<String> {
    let e = Entry {
        version: VERSION,
        url: b.url.to_owned(),
        email: b.email.to_owned(),
        device_id: b.device_id,
        expires_at,
        refresh_token: token.expose_secret().to_owned(),
    };
    Zeroizing::new(serde_json::to_string(&e).unwrap_or_default())
}

/// Reads a stored entry and returns its token if it belongs to `b` and is not expired.
pub fn decode(data: &str, b: Binding<'_>, now: u64) -> Result<SecretString, Rejected> {
    let e: Entry = serde_json::from_str(data).map_err(|_| Rejected::Malformed)?;
    if e.version != VERSION || e.refresh_token.is_empty() {
        return Err(Rejected::Malformed);
    }
    if e.url != b.url || e.email != b.email || e.device_id != b.device_id {
        return Err(Rejected::OtherAccount);
    }
    if now >= e.expires_at {
        return Err(Rejected::Expired);
    }
    Ok(SecretString::from(e.refresh_token.clone()))
}

/// Keyring key of piece `n`.
fn piece_key(key: &str, n: usize) -> String {
    format!("{key}:{n}")
}

/// Writes `value` under `key`; the first entry carries the number of pieces and is written
/// last, so that a half written value is never read.
pub fn put(store: &dyn SecretStore, key: &str, value: &str) -> Result<(), StoreUnavailable> {
    let chars: Zeroizing<Vec<char>> = Zeroizing::new(value.chars().collect());
    let pieces: Vec<Zeroizing<String>> =
        chars.chunks(PIECE_CHARS).map(|c| Zeroizing::new(c.iter().collect())).collect();
    if pieces.is_empty() || pieces.len() > MAX_PIECES {
        return Err(StoreUnavailable("value does not fit the keyring".into()));
    }
    let res = (|| {
        for (n, p) in pieces.iter().enumerate().skip(1) {
            store.set(&piece_key(key, n), p)?;
        }
        let head = Zeroizing::new(format!("{}\n{}", pieces.len(), pieces[0].as_str()));
        store.set(key, &head)
    })();
    if res.is_err() {
        delete(store, key, pieces.len());
    }
    res
}

/// Removes the entry and its pieces; failures are only logged.
fn delete(store: &dyn SecretStore, key: &str, pieces: usize) {
    let keys = std::iter::once(key.to_owned()).chain((1..pieces).map(|n| piece_key(key, n)));
    for k in keys {
        if let Err(e) = store.delete(&k) {
            tracing::warn!("cannot delete a keyring entry: {}", e.0);
        }
    }
}

/// Reads the value of `key` and removes it, whatever it contains.
pub fn take(
    store: &dyn SecretStore,
    key: &str,
) -> Result<Option<Zeroizing<String>>, StoreUnavailable> {
    let Some(head) = store.get(key)?.map(Zeroizing::new) else {
        return Ok(None);
    };
    let parsed = head.split_once('\n').and_then(|(n, first)| {
        let n: usize = n.parse().ok().filter(|n| (1..=MAX_PIECES).contains(n))?;
        Some((n, first))
    });
    let Some((n, first)) = parsed else {
        delete(store, key, MAX_PIECES);
        return Ok(None);
    };
    let mut out = Zeroizing::new(String::from(first));
    let mut complete = true;
    for i in 1..n {
        match store.get(&piece_key(key, i)) {
            Ok(Some(p)) => out.push_str(&Zeroizing::new(p)),
            _ => complete = false,
        }
    }
    delete(store, key, n);
    Ok(complete.then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{MemoryStore, NoStore};

    fn binding() -> Binding<'static> {
        Binding {
            url: "https://vw.example.invalid",
            email: "a@example.invalid",
            device_id: Uuid::from_u128(1),
        }
    }

    fn entry(expires_at: u64) -> Zeroizing<String> {
        encode(binding(), &SecretString::from("dummy-refresh"), expires_at)
    }

    #[test]
    fn roundtrip_and_expiry() {
        let e = entry(100);
        assert_eq!(decode(&e, binding(), 99).unwrap().expose_secret(), "dummy-refresh");
        assert_eq!(decode(&e, binding(), 100).unwrap_err(), Rejected::Expired);
        assert_eq!(decode("{", binding(), 0).unwrap_err(), Rejected::Malformed);
    }

    #[test]
    fn bound_to_server_account_and_device() {
        let e = entry(100);
        let b = binding();
        for other in [
            Binding { url: "https://evil.example.invalid", ..b },
            Binding { email: "b@example.invalid", ..b },
            Binding { device_id: Uuid::from_u128(2), ..b },
        ] {
            assert_eq!(decode(&e, other, 1).unwrap_err(), Rejected::OtherAccount);
        }
    }

    #[test]
    fn debug_hides_the_token() {
        let e: Entry = serde_json::from_str(&entry(1)).unwrap();
        assert!(!format!("{e:?}").contains("dummy-refresh"));
    }

    #[test]
    fn long_values_are_split_and_read_once() {
        let st = MemoryStore::new();
        let long = "x".repeat(PIECE_CHARS * 2 + 7);
        put(&st, "k", &long).unwrap();
        assert!(st.get("k:2").unwrap().is_some());
        assert!(st.get("k").unwrap().unwrap().len() <= PIECE_CHARS + 3);
        assert_eq!(take(&st, "k").unwrap().unwrap().as_str(), long);
        for k in ["k", "k:1", "k:2"] {
            assert!(st.get(k).unwrap().is_none(), "{k}");
        }
        assert!(take(&st, "k").unwrap().is_none());
    }

    #[test]
    fn broken_entries_are_removed() {
        let st = MemoryStore::new();
        st.set("k", "nonsense").unwrap();
        assert!(take(&st, "k").unwrap().is_none());
        assert!(st.get("k").unwrap().is_none());
        st.set("k", "3\nabc").unwrap();
        assert!(take(&st, "k").unwrap().is_none(), "pieces are missing");
        assert!(st.get("k").unwrap().is_none());
    }

    #[test]
    fn no_keyring_is_an_error() {
        assert!(put(&NoStore, "k", "v").is_err());
        assert!(take(&NoStore, "k").is_err());
    }
}
