//! Signing of grant records (ADR 0039).
//!
//! Every grant row of the local store carries an HMAC-SHA256 over a canonical, versioned
//! serialization of the row. The key is a per-account secret that lives in the personal vault of
//! that account (item `sesa grant signing key`, see `grantkeys.rs`); it is only in memory while
//! the account is unlocked. This module is pure: canonical form, MAC, key ring.

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Domain separation of the signed serialization. The format binds the signing account and a
/// digest of the agent record ([`agent_digest`]). Format 1 (development builds) was never
/// released and is not verified any more.
pub const DOMAIN: &str = "sesa-grant-v2";
/// Value of the `mac_ver` column of rows in the current format; any other value is invalid.
pub const MAC_VERSION: i64 = 2;

/// Length of a signing key in bytes.
pub const KEY_LEN: usize = 32;

/// A signing key with its public identifier.
#[derive(Clone)]
pub struct SigningKey {
    /// Public key id stored with each row.
    pub id: String,
    /// HMAC key, zeroized on drop.
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey({})", self.id)
    }
}

impl SigningKey {
    /// Wraps key material.
    pub fn new(id: impl Into<String>, key: [u8; KEY_LEN]) -> Self {
        Self { id: id.into(), key: Zeroizing::new(key) }
    }

    /// A fresh random key with a random 16 hex digit id.
    #[must_use]
    pub fn generate() -> Self {
        use rand::Rng;
        let mut key = [0u8; KEY_LEN];
        rand::rng().fill_bytes(&mut key);
        let mut id = [0u8; 8];
        rand::rng().fill_bytes(&mut id);
        Self::new(hex(&id), key)
    }

    /// Raw key material.
    #[must_use]
    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// HMAC-SHA256 of `msg`.
    fn mac(&self, msg: &[u8]) -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new_from_slice(&*self.key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    }
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The keys of one account: the current one signs; the others (a pending rotation, duplicate key
/// items of several machines) only verify.
#[derive(Debug, Clone, Default)]
pub struct AccountKeys {
    /// Signing key.
    pub current: Option<SigningKey>,
    /// Verify-only keys.
    pub others: Vec<SigningKey>,
}

impl AccountKeys {
    /// Looks up a key by id.
    #[must_use]
    pub fn find(&self, key_id: &str) -> Option<&SigningKey> {
        self.current.iter().chain(self.others.iter()).find(|k| k.id == key_id)
    }
}

/// Keys of all unlocked accounts (lives in the store, never serialized).
#[derive(Debug, Default)]
pub struct KeyRing(HashMap<String, AccountKeys>);

impl KeyRing {
    /// Installs the keys of an account.
    pub fn set(&mut self, account: &str, keys: AccountKeys) {
        self.0.insert(account.to_owned(), keys);
    }
    /// Drops the keys of an account.
    pub fn clear(&mut self, account: &str) {
        self.0.remove(account);
    }
    /// Drops all keys.
    pub fn clear_all(&mut self) {
        self.0.clear();
    }
    /// Keys of an unlocked account.
    #[must_use]
    pub fn get(&self, account: &str) -> Option<&AccountKeys> {
        self.0.get(account)
    }
}

/// The scalar columns of a grant row that are bound into the MAC next to its JSON.
#[derive(Debug, Clone, Copy)]
pub struct RowFields<'a> {
    /// Grant id.
    pub id: &'a str,
    /// Account of the granted item.
    pub account: &'a str,
    /// Agent the grant belongs to.
    pub agent_id: &'a str,
    /// Granted item.
    pub item_id: &'a str,
    /// Grant status.
    pub status: &'a str,
    /// The account whose key signs the row (differs from `account` for `exec` grants).
    pub sig_account: &'a str,
    /// Digest of the agent record ([`agent_digest`]).
    pub agent_digest: &'a str,
}

/// Fields of the agent record that change routinely or are cosmetic and are therefore **not**
/// part of [`agent_digest`]:
///
/// - `lease_expires_at`: renewed all the time;
/// - `scope`: only widens what the agent can *list* (metadata), never what it can read
///   (residual risk, ADR 0039);
/// - `display_name`: a label for humans.
///
/// Everything else is covered, including `auth` (Ed25519 public key, OIDC issuer and
/// identity), `relay`, `token_hash`, `bindings`, `project`, `remote_trust`, `agent_type`,
/// `created_at` and `renew_interval_secs`.
pub const AGENT_VOLATILE_FIELDS: [&str; 3] = ["lease_expires_at", "scope", "display_name"];

/// Digest of the authorization material of an agent: SHA-256 over the canonical whole agent
/// record minus [`AGENT_VOLATILE_FIELDS`], and the separate token hash index column.
/// `agent_json` is the stored agent record; `column_token_hash` the index column.
#[must_use]
pub fn agent_digest(column_token_hash: &str, agent_json: Option<&str>) -> String {
    use sha2::Digest;
    let Some(json) = agent_json else {
        return "no-agent".into();
    };
    let mut v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    if let Value::Object(m) = &mut v {
        for k in AGENT_VOLATILE_FIELDS {
            m.remove(k);
        }
    }
    let mut h = Sha256::new();
    for part in ["sesa-agent-v2".to_owned(), column_token_hash.to_owned(), canonical_json(&v)] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex(&h.finalize())
}

/// Generation counter of a stored grant record (0 if absent).
#[must_use]
pub fn rev_of(data_json: &str) -> u64 {
    serde_json::from_str::<Value>(data_json)
        .ok()
        .and_then(|v| v.get("rev").and_then(Value::as_u64))
        .unwrap_or(0)
}

/// Canonical JSON: object keys sorted, no whitespace. Independent of the order and the
/// formatting the row was stored with.
#[must_use]
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

/// Appends the canonical form of `v`.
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
#[must_use]
pub fn message(key_id: &str, row: &RowFields<'_>, data_json: &str) -> Option<Vec<u8>> {
    let data: Value = serde_json::from_str(data_json).ok()?;
    let canon = canonical_json(&data);
    let parts: [&str; 10] = [
        DOMAIN,
        key_id,
        row.id,
        row.account,
        row.agent_id,
        row.item_id,
        row.status,
        &canon,
        row.sig_account,
        row.agent_digest,
    ];
    let mut m = Vec::new();
    for part in parts {
        m.extend_from_slice(&(part.len() as u64).to_be_bytes());
        m.extend_from_slice(part.as_bytes());
    }
    Some(m)
}

/// Hex MAC of a row under `key`.
#[must_use]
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
    /// Another state of this grant was already seen (or the grant was deleted, or its
    /// generation is below the minimum on the revocation list in the vault): an old row was
    /// put back.
    Replayed,
    /// The account that signed the row is no longer configured (not tampering).
    SignerRemoved,
}

impl Invalid {
    /// Reason shown to users.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Unsigned => "not signed",
            Self::UnknownKey => "signed with an unknown key",
            Self::BadMac => "signature does not match",
            Self::Unreadable => "record is unreadable",
            Self::Replayed => "an older state of the grant was put back (replay)",
            Self::SignerRemoved => "signer account removed",
        }
    }
}

/// Verifies a row against the keys of its account.
///
/// # Errors
/// The reason the row does not verify.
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
    if want.as_bytes().ct_eq(mac.as_bytes()).into() { Ok(()) } else { Err(Invalid::BadMac) }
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
            sig_account: "acct",
            agent_digest: "dg",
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
        assert_eq!(
            sign(&key(), &row(), DATA).unwrap(),
            "1f2e6fb16112f72455e258aa2c1aef5e9162fa13e7f168cef39317135b2c17d1"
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
        AccountKeys { current: Some(key()), others: vec![] }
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
            RowFields { account: "other", ..row() },
            RowFields { agent_id: "x", ..row() },
            RowFields { item_id: "x", ..row() },
            RowFields { status: "revoked", ..row() },
            RowFields { sig_account: "other", ..row() },
            RowFields { agent_digest: "other", ..row() },
        ] {
            assert_eq!(verify(&keys(), &r, DATA, Some(&mac), Some(&k.id)), Err(Invalid::BadMac));
        }
        // key id swapped / unsigned
        assert_eq!(
            verify(&keys(), &row(), DATA, Some(&mac), Some("deadbeef")),
            Err(Invalid::UnknownKey)
        );
        assert_eq!(verify(&keys(), &row(), DATA, None, None), Err(Invalid::Unsigned));
        // another key with the same id
        let other = AccountKeys {
            current: Some(SigningKey::new(k.id.clone(), [8u8; KEY_LEN])),
            others: vec![],
        };
        assert_eq!(verify(&other, &row(), DATA, Some(&mac), Some(&k.id)), Err(Invalid::BadMac));
    }

    const AGENT: &str = r#"{"id":"a1","display_name":"n","token_hash":"aa","lease_expires_at":"x","created_at":"c","bindings":{"a":1},"auth":{"kind":"ed25519","public_key":"K1"},"project":"/p","scope":{},"relay":null,"remote_trust":null}"#;

    #[test]
    fn agent_digest_covers_the_whole_record_except_volatile_fields() {
        let d = agent_digest("aa", Some(AGENT));
        // lease, scope and display name do not matter
        let volatile = AGENT
            .replace("\"x\"", "\"y\"")
            .replace("\"scope\":{}", "\"scope\":{\"q\":1}")
            .replace("\"display_name\":\"n\"", "\"display_name\":\"m\"");
        assert_eq!(d, agent_digest("aa", Some(&volatile)));
        // key order and whitespace do not matter
        assert_eq!(
            d,
            agent_digest(
                "aa",
                Some(
                    &serde_json::to_string_pretty(&serde_json::from_str::<Value>(AGENT).unwrap())
                        .unwrap()
                )
            )
        );
        // everything else does: column, token hash, bindings, project, remote trust, auth
        // (public key), relay, any new field
        assert_ne!(d, agent_digest("bb", Some(AGENT)));
        for (from, to) in [
            ("\"token_hash\":\"aa\"", "\"token_hash\":\"cc\""),
            ("\"a\":1", "\"a\":2"),
            ("/p", "/q"),
            ("\"remote_trust\":null", "\"remote_trust\":\"shared\""),
            ("K1", "K2"),
            ("\"relay\":null", "\"relay\":{\"trust\":\"personal\"}"),
            ("\"created_at\":\"c\"", "\"created_at\":\"d\""),
            ("\"id\":\"a1\"", "\"id\":\"a2\""),
        ] {
            assert_ne!(d, agent_digest("aa", Some(&AGENT.replace(from, to))), "{from}");
        }
        assert_ne!(
            d,
            agent_digest("aa", Some(&AGENT.replace("\"relay\":null", "\"relay\":null,\"x\":1")))
        );
        assert_ne!(d, agent_digest("aa", None));
    }

    /// Golden vector of the agent digest (change the domain string if the format evolves).
    #[test]
    fn agent_digest_golden_vector() {
        assert_eq!(
            agent_digest("aa", Some(AGENT)),
            "6d57e075fb8c9b44ae294333420b1056970cfa208a6757507cbb36fac9e6edb8"
        );
    }

    #[test]
    fn rev_is_read_from_the_record() {
        assert_eq!(rev_of(r#"{"rev":7}"#), 7);
        assert_eq!(rev_of("{}"), 0);
        assert_eq!(rev_of("nonsense"), 0);
    }

    #[test]
    fn generated_keys_are_distinct() {
        let (a, b) = (SigningKey::generate(), SigningKey::generate());
        assert_ne!(a.bytes(), b.bytes());
        assert_eq!(a.id.len(), 16);
    }
}
