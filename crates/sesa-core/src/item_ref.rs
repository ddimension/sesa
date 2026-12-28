//! Item references: `vw://<instance>/<account>/<scope>/<item>`.
//!
//! Segments are percent-encoded (everything except `A-Za-z0-9-._~`).

use std::fmt;
use std::fmt::Write as _;
use std::str::FromStr;

use uuid::Uuid;

use crate::ids::{AccountId, InstanceId};
use crate::serde_via_str;

/// URI scheme of item references.
const SCHEME: &str = "vw://";

/// Error parsing an item reference.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ItemRefError {
    /// Missing `vw://`.
    #[error("missing `vw://` scheme")]
    NoScheme,
    /// Wrong number of path segments.
    #[error("wrong number of path segments")]
    Segments,
    /// An empty segment.
    #[error("empty path segment")]
    Empty,
    /// Invalid percent escape or non-UTF-8.
    #[error("invalid percent-encoding")]
    Encoding,
    /// Unrecognized scope segment.
    #[error("invalid scope segment `{0}`")]
    Scope(String),
    /// A part required for a full reference is missing.
    #[error("reference is not fully qualified (missing {0})")]
    Incomplete(&'static str),
}

/// Percent-encodes a segment.
#[must_use]
pub fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Decodes a percent-encoded segment (must yield valid UTF-8).
///
/// # Errors
///
/// An invalid escape or non-UTF-8 result.
pub fn decode_segment(s: &str) -> Result<String, ItemRefError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or(ItemRefError::Encoding)?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| ItemRefError::Encoding)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ItemRefError::Encoding)
}

/// Where in a vault an item lives.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultScope {
    /// The account's personal vault.
    Personal,
    /// Organization (name or UUID), optionally narrowed to a collection (name or UUID).
    Org {
        /// Organization name or UUID.
        org: String,
        /// Collection name or UUID.
        collection: Option<String>,
    },
}

/// Item identity: UUID or (not yet resolved) name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ItemKey {
    /// Resolved item.
    Id(Uuid),
    /// Not yet resolved.
    Name(String),
}

impl ItemKey {
    /// Segment form of the scope.
    fn encode(&self) -> String {
        match self {
            Self::Id(u) => u.hyphenated().to_string(),
            Self::Name(n) => {
                let e = encode_segment(n);
                // A name that looks like a UUID must not be re-parsed as an id:
                // escape its first character.
                if Uuid::parse_str(&e).is_ok() {
                    format!("%{:02X}{}", e.as_bytes()[0], &e[1..])
                } else {
                    e
                }
            }
        }
    }

    /// Parses a raw (still encoded) segment. A raw segment that is a UUID is an id.
    fn parse_segment(raw: &str) -> Result<Self, ItemRefError> {
        if raw.is_empty() {
            return Err(ItemRefError::Empty);
        }
        if let Ok(u) = Uuid::parse_str(raw) {
            return Ok(Self::Id(u));
        }
        Ok(Self::Name(decode_segment(raw)?))
    }

    /// Bare (unencoded) user input: UUID or name.
    fn from_bare(s: &str) -> Self {
        Uuid::parse_str(s).map_or_else(|_| Self::Name(s.to_owned()), Self::Id)
    }
}

impl VaultScope {
    /// Segment form of the item.
    fn encode(&self) -> String {
        match self {
            Self::Personal => "personal".to_owned(),
            Self::Org { org, collection: None } => format!("org:{}", encode_segment(org)),
            Self::Org { org, collection: Some(c) } => {
                format!("org:{}/col:{}", encode_segment(org), encode_segment(c))
            }
        }
    }
}

/// Parses the `org:` part of a scope.
fn parse_org(seg: &str) -> Result<String, ItemRefError> {
    let v = seg.strip_prefix("org:").ok_or_else(|| ItemRefError::Scope(seg.to_owned()))?;
    if v.is_empty() {
        return Err(ItemRefError::Empty);
    }
    decode_segment(v)
}

/// Parses the `col:` part of a scope.
fn parse_col(seg: &str) -> Result<String, ItemRefError> {
    let v = seg.strip_prefix("col:").ok_or_else(|| ItemRefError::Scope(seg.to_owned()))?;
    if v.is_empty() {
        return Err(ItemRefError::Empty);
    }
    decode_segment(v)
}

/// Fully qualified reference to an item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ItemRef {
    /// Server.
    pub instance: InstanceId,
    /// Account on it.
    pub account: AccountId,
    /// Personal or organization vault.
    pub scope: VaultScope,
    /// The item.
    pub item: ItemKey,
}

impl fmt::Display for ItemRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SCHEME}{}/{}/{}/{}",
            encode_segment(self.instance.as_str()),
            encode_segment(self.account.as_str()),
            self.scope.encode(),
            self.item.encode()
        )
    }
}

impl ItemRef {
    /// Stable reference an agent can remember (`secret_id`, ADR 0019): the item UUID without
    /// the vault scope, so it survives renames and moves between folders, collections and
    /// vaults. `None` while the item is still addressed by name.
    #[must_use]
    pub fn stable(&self) -> Option<String> {
        let ItemKey::Id(id) = &self.item else {
            return None;
        };
        Some(format!(
            "{SCHEME}{}/{}/{}",
            encode_segment(self.instance.as_str()),
            encode_segment(self.account.as_str()),
            id.hyphenated()
        ))
    }
}

impl FromStr for ItemRef {
    type Err = ItemRefError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let input: ItemRefInput = s.parse()?;
        input.into_full()
    }
}

serde_via_str!(ItemRef);

/// Possibly partial reference as typed by a user or agent. Missing parts are resolved later
/// (default account, search across scopes).
///
/// Accepted forms: full URI, `vw://<instance>/<account>/<item>` (scope omitted),
/// or a bare item name / UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ItemRefInput {
    /// Server, if given.
    pub instance: Option<InstanceId>,
    /// Account, if given.
    pub account: Option<AccountId>,
    /// Vault scope, if given.
    pub scope: Option<VaultScope>,
    /// The item.
    pub item: ItemKey,
}

impl ItemRefInput {
    /// Converts into a full reference if nothing is missing.
    ///
    /// # Errors
    ///
    /// A part is missing.
    pub fn into_full(self) -> Result<ItemRef, ItemRefError> {
        Ok(ItemRef {
            instance: self.instance.ok_or(ItemRefError::Incomplete("instance"))?,
            account: self.account.ok_or(ItemRefError::Incomplete("account"))?,
            scope: self.scope.ok_or(ItemRefError::Incomplete("scope"))?,
            item: self.item,
        })
    }

    /// True if nothing needs to be resolved.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.instance.is_some() && self.account.is_some() && self.scope.is_some()
    }
}

impl From<ItemRef> for ItemRefInput {
    fn from(r: ItemRef) -> Self {
        Self {
            instance: Some(r.instance),
            account: Some(r.account),
            scope: Some(r.scope),
            item: r.item,
        }
    }
}

impl fmt::Display for ItemRefInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Some(i), Some(a)) = (&self.instance, &self.account) else {
            // Bare form (only meaningful when nothing but the item is set).
            return match &self.item {
                ItemKey::Id(u) => write!(f, "{}", u.hyphenated()),
                ItemKey::Name(n) => f.write_str(n),
            };
        };
        write!(f, "{SCHEME}{}/{}/", encode_segment(i.as_str()), encode_segment(a.as_str()))?;
        if let Some(s) = &self.scope {
            write!(f, "{}/", s.encode())?;
        }
        f.write_str(&self.item.encode())
    }
}

impl FromStr for ItemRefInput {
    type Err = ItemRefError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let Some(rest) = s.strip_prefix(SCHEME) else {
            if s.is_empty() {
                return Err(ItemRefError::Empty);
            }
            return Ok(Self {
                instance: None,
                account: None,
                scope: None,
                item: ItemKey::from_bare(s),
            });
        };
        let segs: Vec<&str> = rest.split('/').collect();
        if segs.iter().any(|x| x.is_empty()) {
            return Err(ItemRefError::Empty);
        }
        let scope_of = |a: &str, b: Option<&str>| -> Result<VaultScope, ItemRefError> {
            if a == "personal" && b.is_none() {
                Ok(VaultScope::Personal)
            } else {
                Ok(VaultScope::Org {
                    org: parse_org(a)?,
                    collection: b.map(parse_col).transpose()?,
                })
            }
        };
        let (scope, item_seg) = match segs.as_slice() {
            [_, _, item] => (None, *item),
            [_, _, sc, item] => (Some(scope_of(sc, None)?), *item),
            [_, _, org, col, item] => (Some(scope_of(org, Some(col))?), *item),
            _ => return Err(ItemRefError::Segments),
        };
        Ok(Self {
            instance: Some(InstanceId::new(decode_segment(segs[0])?)),
            account: Some(AccountId::new(decode_segment(segs[1])?)),
            scope,
            item: ItemKey::parse_segment(item_seg)?,
        })
    }
}

serde_via_str!(ItemRefInput);

#[cfg(test)]
mod tests {
    use super::*;

    fn r(scope: VaultScope, item: ItemKey) -> ItemRef {
        ItemRef { instance: "home".into(), account: "alice".into(), scope, item }
    }

    #[test]
    fn roundtrip_table() {
        let id = Uuid::parse_str("7c1e0000-0000-4000-8000-000000000001").unwrap();
        let cases = [
            r(VaultScope::Personal, ItemKey::Id(id)),
            r(VaultScope::Personal, ItemKey::Name("DB prod/main".into())),
            r(
                VaultScope::Org { org: "Acme Inc".into(), collection: None },
                ItemKey::Name("x".into()),
            ),
            r(
                VaultScope::Org { org: "a:b".into(), collection: Some("Ops/Prod".into()) },
                ItemKey::Name("ü€".into()),
            ),
            r(
                VaultScope::Org { org: id.to_string(), collection: Some(id.to_string()) },
                ItemKey::Id(id),
            ),
            // a name that looks like a uuid stays a name
            r(VaultScope::Personal, ItemKey::Name(id.to_string())),
        ];
        for c in cases {
            let text = c.to_string();
            assert_eq!(text.parse::<ItemRef>().unwrap(), c, "{text}");
        }
    }

    #[test]
    fn known_strings() {
        let c = r(
            VaultScope::Org { org: "Acme Inc".into(), collection: Some("ops".into()) },
            ItemKey::Name("db".into()),
        );
        assert_eq!(c.to_string(), "vw://home/alice/org:Acme%20Inc/col:ops/db");
        let p = "vw://home/alice/personal/github".parse::<ItemRef>().unwrap();
        assert_eq!(p.scope, VaultScope::Personal);
        assert_eq!(p.item, ItemKey::Name("github".into()));
    }

    #[test]
    fn partial_forms() {
        let i: ItemRefInput = "github".parse().unwrap();
        assert!(!i.is_full());
        assert_eq!(i.item, ItemKey::Name("github".into()));
        let u = "7c1e0000-0000-4000-8000-000000000001";
        assert!(matches!(u.parse::<ItemRefInput>().unwrap().item, ItemKey::Id(_)));
        let i: ItemRefInput = "vw://home/alice/github".parse().unwrap();
        assert!(i.scope.is_none() && i.instance.is_some());
        assert_eq!(i.to_string(), "vw://home/alice/github");
        assert_eq!("github".parse::<ItemRefInput>().unwrap().to_string(), "github");
        assert_eq!(i.into_full().unwrap_err(), ItemRefError::Incomplete("scope"));
        assert!("github".parse::<ItemRef>().is_err());
    }

    #[test]
    fn errors() {
        for bad in [
            "vw://home/alice",
            "vw://home//personal/x",
            "vw://home/alice/other/x",
            "vw://home/alice/org:/x",
            "vw://home/alice/org:a/x/y/z",
            "vw://home/alice/org:a/nocol/x",
            "vw://home/alice/personal/%zz",
            "vw://home/alice/personal/%FF",
            "",
        ] {
            assert!(bad.parse::<ItemRefInput>().is_err(), "{bad}");
        }
    }

    #[test]
    fn serde_string() {
        let c = r(VaultScope::Personal, ItemKey::Name("a b".into()));
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(j, "\"vw://home/alice/personal/a%20b\"");
        assert_eq!(serde_json::from_str::<ItemRef>(&j).unwrap(), c);
    }
}
