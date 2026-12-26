//! Signing of grant records (ADR 0039).
//!
//! Every grant row of the local store carries an HMAC-SHA256 over a canonical, versioned
//! serialization of the row. The key is a per-account secret that lives in the personal vault of
//! that account (item `sesa grant signing key`, see `grantkeys.rs`); it is only in memory while
//! the account is unlocked. This module is pure: canonical form, MAC, key ring.

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Domain separation and format version of the signed serialization.
pub const DOMAIN: &str = "sesa-grant-v1";

/// Length of a signing key in bytes.
pub const KEY_LEN: usize = 32;

/// A signing key with its public identifier.
#[derive(Clone)]
pub struct SigningKey {
    pub id: String,
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey({})", self.id)
    }
}

impl SigningKey {
    pub fn new(id: impl Into<String>, key: [u8; KEY_LEN]) -> Self {
        Self {
            id: id.into(),
            key: Zeroizing::new(key),
        }
    }

    /// A fresh random key with a random 16 hex digit id.
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut key = [0u8; KEY_LEN];
        rand::rng().fill_bytes(&mut key);
        let mut id = [0u8; 8];
        rand::rng().fill_bytes(&mut id);
        Self::new(hex(&id), key)
    }

    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    fn mac(&self, msg: &[u8]) -> Vec<u8> {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&*self.key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The keys of one account: the current one signs; the others (a pending rotation, duplicate key
/// items of several machines) only verify.
#[derive(Clone, Default)]
pub struct AccountKeys {
    pub current: Option<SigningKey>,
    pub others: Vec<SigningKey>,
}

impl AccountKeys {
    pub fn find(&self, key_id: &str) -> Option<&SigningKey> {
        self.current
            .iter()
            .chain(self.others.iter())
            .find(|k| k.id == key_id)
    }
}

/// Keys of all unlocked accounts (lives in the store, never serialized).
#[derive(Default)]
pub struct KeyRing(HashMap<String, AccountKeys>);

impl KeyRing {
    pub fn set(&mut self, account: &str, keys: AccountKeys) {
        self.0.insert(account.to_owned(), keys);
    }
    pub fn clear(&mut self, account: &str) {
        self.0.remove(account);
    }
    pub fn clear_all(&mut self) {
        self.0.clear();
    }
    pub fn get(&self, account: &str) -> Option<&AccountKeys> {
        self.0.get(account)
    }
}

/// The scalar columns of a grant row that are bound into the MAC next to its JSON.
#[derive(Debug, Clone, Copy)]
pub struct RowFields<'a> {
    pub id: &'a str,
    pub account: &'a str,
    pub agent_id: &'a str,
    pub item_id: &'a str,
    pub status: &'a str,
}

/// Canonical JSON: object keys sorted, no whitespace. Independent of the order and the
/// formatting the row was stored with.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&m[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The signed message: domain prefix, key id, the row's scalar columns and the canonical JSON of
/// the record, each length-prefixed so that fields cannot run into each other.
pub fn message(key_id: &str, row: &RowFields<'_>, data_json: &str) -> Option<Vec<u8>> {
    let data: Value = serde_json::from_str(data_json).ok()?;
    let canon = canonical_json(&data);
    let mut m = Vec::new();
    for part in [
        DOMAIN,
        key_id,
        row.id,
        row.account,
        row.agent_id,
        row.item_id,
        row.status,
        &canon,
    ] {
        m.extend_from_slice(&(part.len() as u64).to_be_bytes());
        m.extend_from_slice(part.as_bytes());
    }
    Some(m)
}

/// Hex MAC of a row under `key`.
pub fn sign(key: &SigningKey, row: &RowFields<'_>, data_json: &str) -> Option<String> {
    Some(hex(&key.mac(&message(&key.id, row, data_json)?)))
}

/// Why a row does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// No MAC (a row written by an old version or inserted from outside).
    Unsigned,
    /// The key id is not one of the account's keys.
    UnknownKey,
    /// The MAC does not match: the row was changed.
    BadMac,
    /// The stored JSON is unreadable.
    Unreadable,
}

impl Invalid {
    pub fn text(self) -> &'static str {
        match self {
            Self::Unsigned => "not signed",
            Self::UnknownKey => "signed with an unknown key",
            Self::BadMac => "signature does not match",
            Self::Unreadable => "record is unreadable",
        }
    }
}

/// Verifies a row against the keys of its account.
pub fn verify(
    keys: &AccountKeys,
    row: &RowFields<'_>,
    data_json: &str,
    mac: Option<&str>,
    key_id: Option<&str>,
) -> Result<(), Invalid> {
    let (Some(mac), Some(key_id)) = (mac, key_id) else {
        return Err(Invalid::Unsigned);
    };
    let key = keys.find(key_id).ok_or(Invalid::UnknownKey)?;
    let msg = message(key_id, row, data_json).ok_or(Invalid::Unreadable)?;
    let want = hex(&key.mac(&msg));
    if want.as_bytes().ct_eq(mac.as_bytes()).into() {
        Ok(())
    } else {
        Err(Invalid::BadMac)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"{"status":"active","id":"g1","nested":{"b":2,"a":[1,true,null,"x"]}}"#;

    fn row() -> RowFields<'static> {
        RowFields {
            id: "g1",
            account: "acct",
            agent_id: "ag",
            item_id: "it",
            status: "active",
        }
    }

    fn key() -> SigningKey {
        SigningKey::new("00112233445566ff", [7u8; KEY_LEN])
    }

    #[test]
    fn canonical_form_sorts_keys() {
        let v: Value = serde_json::from_str(DATA).unwrap();
        assert_eq!(
            canonical_json(&v),
            r#"{"id":"g1","nested":{"a":[1,true,null,"x"],"b":2},"status":"active"}"#
        );
    }

    /// Golden vector: the serialization and the MAC must never change silently (existing rows
    /// would stop verifying). Change DOMAIN instead of this value if the format must evolve.
    #[test]
    fn golden_vector() {
        let mac = sign(&key(), &row(), DATA).unwrap();
        assert_eq!(
            mac,
            "ce8e937c7ffea7df1c8dc64c00aa284ab213b1445b1f5e35893727611867027e"
        );
    }

    #[test]
    fn key_order_and_whitespace_do_not_matter() {
        let a = sign(&key(), &row(), DATA).unwrap();
        let b = sign(
            &key(),
            &row(),
            r#"{ "nested": {"a": [1, true, null, "x"], "b": 2}, "id": "g1", "status": "active" }"#,
        )
        .unwrap();
        assert_eq!(a, b);
    }

    fn keys() -> AccountKeys {
        AccountKeys {
            current: Some(key()),
            others: vec![],
        }
    }

    #[test]
    fn verifies_and_detects_every_change() {
        let k = key();
        let mac = sign(&k, &row(), DATA).unwrap();
        assert!(verify(&keys(), &row(), DATA, Some(&mac), Some(&k.id)).is_ok());
        // data changed
        let tampered = DATA.replace("\"b\":2", "\"b\":3");
        assert_eq!(
            verify(&keys(), &row(), &tampered, Some(&mac), Some(&k.id)),
            Err(Invalid::BadMac)
        );
        // columns changed
        for r in [
            RowFields { id: "g2", ..row() },
            RowFields {
                account: "other",
                ..row()
            },
            RowFields {
                agent_id: "x",
                ..row()
            },
            RowFields {
                item_id: "x",
                ..row()
            },
            RowFields {
                status: "revoked",
                ..row()
            },
        ] {
            assert_eq!(
                verify(&keys(), &r, DATA, Some(&mac), Some(&k.id)),
                Err(Invalid::BadMac)
            );
        }
        // key id swapped / unsigned
        assert_eq!(
            verify(&keys(), &row(), DATA, Some(&mac), Some("deadbeef")),
            Err(Invalid::UnknownKey)
        );
        assert_eq!(
            verify(&keys(), &row(), DATA, None, None),
            Err(Invalid::Unsigned)
        );
        // another key with the same id
        let other = AccountKeys {
            current: Some(SigningKey::new(k.id.clone(), [8u8; KEY_LEN])),
            others: vec![],
        };
        assert_eq!(
            verify(&other, &row(), DATA, Some(&mac), Some(&k.id)),
            Err(Invalid::BadMac)
        );
    }

    #[test]
    fn generated_keys_are_distinct() {
        let (a, b) = (SigningKey::generate(), SigningKey::generate());
        assert_ne!(a.bytes(), b.bytes());
        assert_eq!(a.id.len(), 16);
    }
}
