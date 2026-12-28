//! Per-agent search scope (ADR 0011): which items an agent may *list* (metadata only) and,
//! optionally, request.
//!
//! A scope is a list of entries of mixed kinds (instance, account, personal vault, organization,
//! collection, folder, single item). Entries store ids; names are resolved when displayed.
//! Folders and collections are flat in Vaultwarden, nesting is by name with `/`: a folder or
//! collection entry is *recursive* by default and covers every folder/collection of the same
//! account/organization whose current name equals the entry's current name or starts with
//! `<name>/`. [`SearchScope::resolve`] evaluates this against the current names, so renames and
//! new subfolders are followed dynamically.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{AccountId, InstanceId};

/// What one scope entry points at (ids only).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScopeTarget {
    /// Every account of the instance.
    Instance {
        /// Configured instance.
        instance: InstanceId,
    },
    /// Everything the account can see.
    Account {
        /// Configured account.
        account: AccountId,
    },
    /// The personal vault of the account.
    Vault {
        /// Owning account.
        account: AccountId,
    },
    /// All items of an organization.
    Org {
        /// Account that sees it.
        account: AccountId,
        /// Organization id.
        org: Uuid,
    },
    /// A collection (and, unless `this_level_only`, its sub-collections by name).
    Collection {
        /// Account that sees it.
        account: AccountId,
        /// Organization id.
        org: Uuid,
        /// Collection id.
        collection: Uuid,
    },
    /// A personal folder (and, unless `this_level_only`, its sub-folders by name).
    Folder {
        /// Owning account.
        account: AccountId,
        /// Folder id.
        folder: Uuid,
    },
    /// A single item.
    Item {
        /// Account that sees it.
        account: AccountId,
        /// Item id.
        item: Uuid,
    },
}

impl ScopeTarget {
    /// True for the kinds that support `this_level_only` (folders and collections).
    #[must_use]
    pub const fn is_tree(&self) -> bool {
        matches!(self, Self::Collection { .. } | Self::Folder { .. })
    }
}

/// One entry of a scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopeEntry {
    /// What the entry covers.
    #[serde(flatten)]
    pub target: ScopeTarget,
    /// Folders/collections only: do not include sub-folders/sub-collections.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub this_level_only: bool,
}

impl ScopeEntry {
    /// Entry with default options.
    #[must_use]
    pub const fn new(target: ScopeTarget) -> Self {
        Self { target, this_level_only: false }
    }
}

/// The scope of one agent plus its two options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchScope {
    /// Entries; an item is in scope if any covers it.
    #[serde(default)]
    pub entries: Vec<ScopeEntry>,
    /// `list_items` may show URI hosts (never full URIs).
    #[serde(default)]
    pub show_uri_hosts: bool,
    /// Access requests for items outside the scope are denied.
    #[serde(default)]
    pub restrict_requests_to_scope: bool,
}

/// An id with its current name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedId {
    /// Object id.
    pub id: Uuid,
    /// Current name.
    pub name: String,
}

/// A collection of an organization with its current name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCollection {
    /// Collection id.
    pub id: Uuid,
    /// Owning organization.
    pub org: Uuid,
    /// Full name, nesting separated by `/`.
    pub name: String,
}

/// Names of one account (folders, organizations, collections) at one point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCatalog {
    /// Instance of the account.
    pub instance: InstanceId,
    /// The account.
    pub account: AccountId,
    /// Personal folders.
    pub folders: Vec<NamedId>,
    /// Organizations.
    pub orgs: Vec<NamedId>,
    /// Collections of those organizations.
    pub collections: Vec<CatalogCollection>,
}

/// Where an item lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemPlacement {
    /// Item id.
    pub id: Uuid,
    /// Folder of the item.
    pub folder: Option<Uuid>,
    /// Organization of the item.
    pub org: Option<Uuid>,
    /// Collections holding the item.
    pub collections: Vec<Uuid>,
}

/// True if `candidate` is `base` itself or below it (`base/...`). With `this_level_only` only
/// `base` itself matches.
#[must_use]
pub fn name_in_tree(base: &str, candidate: &str, this_level_only: bool) -> bool {
    if candidate == base {
        return true;
    }
    !this_level_only && candidate.strip_prefix(base).is_some_and(|rest| rest.starts_with('/'))
}

/// A scope evaluated for one account: sets of covered ids.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedScope {
    /// Everything of the account is covered (instance or account entry).
    pub all: bool,
    /// The whole personal vault is covered.
    pub personal: bool,
    /// Organizations covered as a whole.
    pub orgs: HashSet<Uuid>,
    /// Covered collections.
    pub collections: HashSet<Uuid>,
    /// Covered folders.
    pub folders: HashSet<Uuid>,
    /// Covered single items.
    pub items: HashSet<Uuid>,
}

impl ResolvedScope {
    /// True if nothing is covered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.all
            && !self.personal
            && self.orgs.is_empty()
            && self.collections.is_empty()
            && self.folders.is_empty()
            && self.items.is_empty()
    }

    /// Is the item covered? An item in several matching collections is covered once (this is a
    /// plain predicate, callers iterate items, so duplicates cannot arise).
    #[must_use]
    pub fn contains(&self, p: &ItemPlacement) -> bool {
        if self.all || self.items.contains(&p.id) {
            return true;
        }
        match p.org {
            None => self.personal || p.folder.is_some_and(|f| self.folders.contains(&f)),
            Some(o) => {
                self.orgs.contains(&o) || p.collections.iter().any(|c| self.collections.contains(c))
            }
        }
    }
}

impl SearchScope {
    /// True if the scope has no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evaluates the entries that concern `cat.account` against the current names.
    #[must_use]
    pub fn resolve(&self, cat: &VaultCatalog) -> ResolvedScope {
        let mut r = ResolvedScope::default();
        for e in &self.entries {
            match &e.target {
                ScopeTarget::Instance { instance } if *instance == cat.instance => r.all = true,
                ScopeTarget::Account { account } if *account == cat.account => r.all = true,
                ScopeTarget::Vault { account } if *account == cat.account => r.personal = true,
                ScopeTarget::Org { account, org } if *account == cat.account => {
                    r.orgs.insert(*org);
                }
                ScopeTarget::Item { account, item } if *account == cat.account => {
                    r.items.insert(*item);
                }
                ScopeTarget::Folder { account, folder } if *account == cat.account => {
                    if let Some(base) = cat.folders.iter().find(|f| f.id == *folder) {
                        r.folders.extend(
                            cat.folders
                                .iter()
                                .filter(|f| name_in_tree(&base.name, &f.name, e.this_level_only))
                                .map(|f| f.id),
                        );
                    }
                }
                ScopeTarget::Collection { account, org, collection } if *account == cat.account => {
                    if let Some(base) = cat.collections.iter().find(|c| c.id == *collection) {
                        r.collections.extend(
                            cat.collections
                                .iter()
                                .filter(|c| {
                                    c.org == *org
                                        && name_in_tree(&base.name, &c.name, e.this_level_only)
                                })
                                .map(|c| c.id),
                        );
                    }
                }
                _ => {}
            }
        }
        r
    }
}

// ---------------------------------------------------------------------------------------------
// Textual entry syntax

/// An entry as typed by a user, names not yet resolved to ids.
///
/// Syntax: `instance:<id>`, `account:<id>`, `vault:<account>[/personal]`,
/// `org:<account>/<org name|uuid>`, `collection:<account>/<org name|uuid>/<collection path>`,
/// `folder:<account>/<folder path>`, `item:<item ref>` (a `vw://...` reference or
/// `<account>/<item uuid>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeRef {
    /// Instance id.
    Instance(String),
    /// Account id.
    Account(String),
    /// Account of the personal vault.
    Vault(String),
    /// `org:<account>/<org>`.
    Org {
        /// Account id.
        account: String,
        /// Organization name or UUID.
        org: String,
    },
    /// `collection:<account>/<org>/<path>`.
    Collection {
        /// Account id.
        account: String,
        /// Organization name or UUID.
        org: String,
        /// Collection name path.
        path: String,
    },
    /// `folder:<account>/<path>`.
    Folder {
        /// Account id.
        account: String,
        /// Folder name path.
        path: String,
    },
    /// Item reference.
    Item(String),
}

/// What is wrong with the entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid scope entry: {0}")]
pub struct ScopeRefError(pub String);

impl ScopeRef {
    /// Accepted forms, for help and error texts.
    pub const SYNTAX: &'static str = "instance:<id> | account:<id> | vault:<account>[/personal] | \
        org:<account>/<org> | collection:<account>/<org>/<collection path> | \
        folder:<account>/<folder path> | item:<item ref>";

    /// Parses one typed entry.
    ///
    /// # Errors
    ///
    /// Unknown kind or malformed parts.
    pub fn parse(s: &str) -> Result<Self, ScopeRefError> {
        let bad = |m: &str| ScopeRefError(format!("`{s}`: {m} (syntax: {})", Self::SYNTAX));
        let (kind, rest) = s.split_once(':').ok_or_else(|| bad("missing kind"))?;
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(bad("empty value"));
        }
        let parts = |n: usize| -> Result<Vec<String>, ScopeRefError> {
            let v: Vec<String> = rest.splitn(n, '/').map(|p| p.trim().to_owned()).collect();
            if v.len() < n || v.iter().any(String::is_empty) {
                Err(bad("incomplete"))
            } else {
                Ok(v)
            }
        };
        Ok(match kind.trim() {
            "instance" => Self::Instance(rest.to_owned()),
            "account" => Self::Account(rest.to_owned()),
            "vault" => {
                let a = rest.strip_suffix("/personal").unwrap_or(rest);
                if a.is_empty() || a.contains('/') {
                    return Err(bad("expected <account>[/personal]"));
                }
                Self::Vault(a.to_owned())
            }
            "org" => {
                let mut p = parts(2)?;
                Self::Org { org: p.pop().unwrap_or_default(), account: p.pop().unwrap_or_default() }
            }
            "collection" => {
                let mut p = parts(3)?;
                Self::Collection {
                    path: p.pop().unwrap_or_default(),
                    org: p.pop().unwrap_or_default(),
                    account: p.pop().unwrap_or_default(),
                }
            }
            "folder" => {
                let mut p = parts(2)?;
                Self::Folder {
                    path: p.pop().unwrap_or_default(),
                    account: p.pop().unwrap_or_default(),
                }
            }
            "item" => Self::Item(rest.to_owned()),
            _ => return Err(bad("unknown kind")),
        })
    }
}

impl fmt::Display for ScopeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Instance(i) => write!(f, "instance:{i}"),
            Self::Account(a) => write!(f, "account:{a}"),
            Self::Vault(a) => write!(f, "vault:{a}/personal"),
            Self::Org { account, org } => write!(f, "org:{account}/{org}"),
            Self::Collection { account, org, path } => {
                write!(f, "collection:{account}/{org}/{path}")
            }
            Self::Folder { account, path } => write!(f, "folder:{account}/{path}"),
            Self::Item(i) => write!(f, "item:{i}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }
    fn cat() -> VaultCatalog {
        let col = |id: u128, org: u128, name: &str| CatalogCollection {
            id: u(id),
            org: u(org),
            name: name.into(),
        };
        let nm = |id: u128, name: &str| NamedId { id: u(id), name: name.into() };
        VaultCatalog {
            instance: InstanceId::new("home"),
            account: AccountId::new("alice"),
            folders: vec![
                nm(1, "Infra"),
                nm(2, "Infra/Switches"),
                nm(3, "Infra/Switches/Core"),
                nm(4, "Infrastructure"),
            ],
            orgs: vec![nm(100, "Org")],
            collections: vec![
                col(10, 100, "Infra"),
                col(11, 100, "Infra/Switches"),
                col(12, 100, "Infra/Switches/Core"),
                col(13, 100, "Infrastructure"),
                col(14, 101, "Infra/Other"),
            ],
        }
    }
    fn scope(t: ScopeTarget, level: bool) -> SearchScope {
        SearchScope {
            entries: vec![ScopeEntry { target: t, this_level_only: level }],
            ..Default::default()
        }
    }
    fn item(id: u128, folder: Option<u128>, org: Option<u128>, cols: &[u128]) -> ItemPlacement {
        ItemPlacement {
            id: u(id),
            folder: folder.map(u),
            org: org.map(u),
            collections: cols.iter().map(|c| u(*c)).collect(),
        }
    }
    fn acc() -> AccountId {
        AccountId::new("alice")
    }

    #[test]
    fn folder_recursive_by_prefix() {
        let s = scope(ScopeTarget::Folder { account: acc(), folder: u(2) }, false);
        let r = s.resolve(&cat());
        assert!(r.contains(&item(1000, Some(2), None, &[])));
        assert!(r.contains(&item(1001, Some(3), None, &[])));
        assert!(!r.contains(&item(1002, Some(1), None, &[])));
        assert!(!r.contains(&item(1003, Some(4), None, &[])));
    }

    #[test]
    fn folder_prefix_needs_slash_boundary() {
        let s = scope(ScopeTarget::Folder { account: acc(), folder: u(1) }, false);
        let r = s.resolve(&cat());
        assert!(r.contains(&item(1, Some(3), None, &[])));
        // "Infrastructure" starts with "Infra" but is not below it.
        assert!(!r.contains(&item(2, Some(4), None, &[])));
    }

    #[test]
    fn this_level_only() {
        let s = scope(ScopeTarget::Folder { account: acc(), folder: u(2) }, true);
        let r = s.resolve(&cat());
        assert!(r.contains(&item(1, Some(2), None, &[])));
        assert!(!r.contains(&item(2, Some(3), None, &[])));
    }

    #[test]
    fn collection_recursive_same_org_only() {
        let s = scope(
            ScopeTarget::Collection { account: acc(), org: u(100), collection: u(10) },
            false,
        );
        let r = s.resolve(&cat());
        for c in [10, 11, 12] {
            assert!(r.contains(&item(5, None, Some(100), &[c])), "{c}");
        }
        assert!(!r.contains(&item(6, None, Some(100), &[13])));
        // Same name prefix in another organization is not covered.
        assert!(!r.contains(&item(7, None, Some(101), &[14])));
        // Personal items are never covered by a collection entry.
        assert!(!r.contains(&item(8, Some(1), None, &[])));
    }

    #[test]
    fn rename_follows_id() {
        let s = scope(ScopeTarget::Folder { account: acc(), folder: u(2) }, false);
        let mut c = cat();
        // Rename "Infra/Switches" -> "Net" and "Infra/Switches/Core" -> "Net/Core".
        c.folders[1].name = "Net".into();
        c.folders[2].name = "Net/Core".into();
        c.folders.push(NamedId { id: u(9), name: "Net/New".into() });
        let r = s.resolve(&c);
        assert!(r.contains(&item(1, Some(2), None, &[])));
        assert!(r.contains(&item(2, Some(3), None, &[])));
        assert!(r.contains(&item(3, Some(9), None, &[])), "new subfolder");
        assert!(!r.contains(&item(4, Some(1), None, &[])));
    }

    #[test]
    fn deleted_base_covers_nothing() {
        let s = scope(ScopeTarget::Folder { account: acc(), folder: u(77) }, false);
        assert!(s.resolve(&cat()).is_empty());
    }

    #[test]
    fn multi_collection_item_matches() {
        let s =
            scope(ScopeTarget::Collection { account: acc(), org: u(100), collection: u(11) }, true);
        let r = s.resolve(&cat());
        assert!(r.contains(&item(1, None, Some(100), &[13, 11])));
    }

    #[test]
    fn other_kinds() {
        let c = cat();
        let all = scope(ScopeTarget::Instance { instance: InstanceId::new("home") }, false);
        assert!(all.resolve(&c).contains(&item(1, None, Some(100), &[])));
        let other = scope(ScopeTarget::Instance { instance: InstanceId::new("work") }, false);
        assert!(other.resolve(&c).is_empty());
        let acct = scope(ScopeTarget::Account { account: acc() }, false);
        assert!(acct.resolve(&c).contains(&item(1, Some(4), None, &[])));
        let vault = scope(ScopeTarget::Vault { account: acc() }, false).resolve(&c);
        assert!(vault.contains(&item(1, None, None, &[])));
        assert!(!vault.contains(&item(2, None, Some(100), &[10])));
        let org = scope(ScopeTarget::Org { account: acc(), org: u(100) }, false).resolve(&c);
        assert!(org.contains(&item(3, None, Some(100), &[])));
        assert!(!org.contains(&item(4, None, None, &[])));
        let one = scope(ScopeTarget::Item { account: acc(), item: u(42) }, false).resolve(&c);
        assert!(one.contains(&item(42, None, None, &[])));
        assert!(!one.contains(&item(43, None, None, &[])));
        let wrong_acct = scope(ScopeTarget::Account { account: AccountId::new("bob") }, false);
        assert!(wrong_acct.resolve(&c).is_empty());
    }

    #[test]
    fn ref_syntax_roundtrip() {
        for s in [
            "instance:home",
            "account:alice",
            "vault:alice/personal",
            "org:alice/My Org",
            "collection:alice/My Org/Infra/Switches",
            "folder:alice/Infra/Switches",
            "item:vw://home/alice/personal/item-1",
        ] {
            let r = ScopeRef::parse(s).unwrap();
            assert_eq!(r.to_string(), s);
        }
        assert_eq!(ScopeRef::parse("vault:alice").unwrap(), ScopeRef::Vault("alice".into()));
        assert_eq!(
            ScopeRef::parse("collection:a/o/x/y").unwrap(),
            ScopeRef::Collection { account: "a".into(), org: "o".into(), path: "x/y".into() }
        );
        for bad in ["", "foo", "org:alice", "collection:a/b", "x:y", "folder:", "vault:a/b"] {
            assert!(ScopeRef::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn serde_forms() {
        let e = ScopeEntry {
            target: ScopeTarget::Folder { account: acc(), folder: u(1) },
            this_level_only: true,
        };
        let j = serde_json::to_value(&e).unwrap();
        assert_eq!(j["type"], "folder");
        assert_eq!(j["this_level_only"], true);
        assert_eq!(serde_json::from_value::<ScopeEntry>(j).unwrap(), e);
        let plain = ScopeEntry::new(ScopeTarget::Account { account: acc() });
        let j = serde_json::to_value(&plain).unwrap();
        assert!(j.get("this_level_only").is_none());
        assert_eq!(serde_json::from_value::<ScopeEntry>(j).unwrap(), plain);
    }
}
