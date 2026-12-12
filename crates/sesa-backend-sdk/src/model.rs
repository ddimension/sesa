//! Decrypted in-memory item model: extraction from SDK views, selectors, summaries.

use std::collections::HashMap;

use bitwarden_vault::{CipherType, CipherView, FieldType};
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use sesa_backend::{
    BackendError, FieldDescriptor, FieldUnavailableReason, ItemKind, ItemSummary, Result,
};
use sesa_core::item_ref::VaultScope;
use sesa_core::selector::FieldSelector;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    Hidden,
    Boolean,
    Linked,
}

pub struct CustomField {
    pub name: String,
    pub value: SecretString,
    pub kind: FieldKind,
}

/// Collection metadata from `/api/sync` (name decrypted).
#[derive(Debug, Clone)]
pub struct CollInfo {
    pub name: String,
    pub read_only: bool,
}

/// Lookup tables used while building items.
#[derive(Default)]
pub struct Ctx {
    pub orgs: HashMap<Uuid, String>,
    pub collections: HashMap<Uuid, CollInfo>,
}

/// One decrypted item. Secret values are `SecretString` (zeroized on drop).
pub struct ItemData {
    pub id: Uuid,
    pub name: String,
    pub org_id: Option<Uuid>,
    pub org_name: Option<String>,
    pub collection_ids: Vec<Uuid>,
    /// Collection names, sorted.
    pub collections: Vec<String>,
    pub kind: ItemKind,
    pub reprompt: bool,
    pub writable: bool,
    pub revision: DateTime<Utc>,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
    pub totp: Option<SecretString>,
    pub notes: Option<SecretString>,
    pub uris: Vec<String>,
    pub ssh_private: Option<SecretString>,
    pub ssh_public: Option<SecretString>,
    pub card_number: Option<SecretString>,
    pub card_code: Option<SecretString>,
    pub card_expiry: Option<String>,
    pub card_holder: Option<String>,
    /// Custom fields except `agent_*`.
    pub custom: Vec<CustomField>,
    /// `agent_*` Text fields (grant mirror), name and value.
    pub agent: Vec<(String, String)>,
    /// Encrypted cipher JSON as received from the server (no plaintext).
    pub raw: Value,
}

impl std::fmt::Debug for ItemData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemData")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn secret(s: &Option<String>) -> Option<SecretString> {
    s.as_ref()
        .filter(|x| !x.is_empty())
        .map(|x| SecretString::from(x.clone()))
}

fn plain(s: &Option<String>) -> Option<String> {
    s.as_ref().filter(|x| !x.is_empty()).cloned()
}

impl ItemData {
    /// Builds an item from a decrypted view. `raw` is the encrypted JSON it came from.
    pub fn from_view(v: &CipherView, raw: Value, ctx: &Ctx) -> Option<Self> {
        let id = Uuid::from(v.id?);
        let org_id = v.organization_id.map(Uuid::from);
        let collection_ids: Vec<Uuid> = v.collection_ids.iter().map(|c| Uuid::from(*c)).collect();
        let mut collections: Vec<String> = collection_ids
            .iter()
            .filter_map(|c| ctx.collections.get(c).map(|i| i.name.clone()))
            .collect();
        collections.sort();
        let writable = match org_id {
            None => true,
            Some(_) => {
                let col_ok = collection_ids.is_empty()
                    || collection_ids
                        .iter()
                        .any(|c| ctx.collections.get(c).is_none_or(|i| !i.read_only));
                v.edit && v.view_password && col_ok
            }
        };
        let kind = match v.r#type {
            CipherType::Login => ItemKind::Login,
            CipherType::SecureNote => ItemKind::SecureNote,
            CipherType::Card => ItemKind::Card,
            CipherType::Identity => ItemKind::Identity,
            CipherType::SshKey => ItemKind::SshKey,
            _ => ItemKind::Other,
        };
        let mut custom = Vec::new();
        let mut agent = Vec::new();
        for f in v.fields.iter().flatten() {
            let Some(name) = f.name.clone().filter(|n| !n.is_empty()) else {
                continue;
            };
            let value = f.value.clone().unwrap_or_default();
            if FieldSelector::is_agent_field(&name) {
                if f.r#type == FieldType::Text {
                    agent.push((name, value));
                }
                continue;
            }
            let kind = match f.r#type {
                FieldType::Text => FieldKind::Text,
                FieldType::Hidden => FieldKind::Hidden,
                FieldType::Boolean => FieldKind::Boolean,
                _ => FieldKind::Linked,
            };
            custom.push(CustomField {
                name,
                value: value.into(),
                kind,
            });
        }
        let login = v.login.as_ref();
        let card = v.card.as_ref();
        let expiry = card.and_then(|c| match (plain(&c.exp_month), plain(&c.exp_year)) {
            (Some(m), Some(y)) => Some(format!("{m}/{y}")),
            (Some(m), None) => Some(m),
            (None, Some(y)) => Some(y),
            _ => None,
        });
        Some(Self {
            id,
            name: v.name.clone(),
            org_id,
            org_name: org_id.map(|o| ctx.orgs.get(&o).cloned().unwrap_or_else(|| o.to_string())),
            collection_ids,
            collections,
            kind,
            reprompt: !matches!(v.reprompt, bitwarden_vault::CipherRepromptType::None),
            writable,
            revision: v.revision_date,
            username: login.and_then(|l| secret(&l.username)),
            password: login.and_then(|l| secret(&l.password)),
            totp: login.and_then(|l| secret(&l.totp)),
            notes: secret(&v.notes),
            uris: login
                .and_then(|l| l.uris.as_ref())
                .map(|u| u.iter().filter_map(|x| plain(&x.uri)).collect())
                .unwrap_or_default(),
            ssh_private: v
                .ssh_key
                .as_ref()
                .and_then(|s| secret(&Some(s.private_key.clone()))),
            ssh_public: v
                .ssh_key
                .as_ref()
                .and_then(|s| secret(&Some(s.public_key.clone()))),
            card_number: card.and_then(|c| secret(&c.number)),
            card_code: card.and_then(|c| secret(&c.code)),
            card_expiry: expiry,
            card_holder: card.and_then(|c| plain(&c.cardholder_name)),
            custom,
            agent,
            raw,
        })
    }

    pub fn scope(&self) -> VaultScope {
        match &self.org_name {
            None => VaultScope::Personal,
            Some(org) => VaultScope::Org {
                org: org.clone(),
                collection: self.collections.first().cloned(),
            },
        }
    }

    /// Does the item live in `scope` (org and collection by name or id, case-insensitive)?
    pub fn in_scope(&self, scope: &VaultScope) -> bool {
        match scope {
            VaultScope::Personal => self.org_id.is_none(),
            VaultScope::Org { org, collection } => {
                let Some(oid) = self.org_id else { return false };
                let org_ok = org.eq_ignore_ascii_case(&oid.to_string())
                    || self
                        .org_name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(org));
                org_ok
                    && collection.as_ref().is_none_or(|c| {
                        self.collections.iter().any(|n| n.eq_ignore_ascii_case(c))
                            || self
                                .collection_ids
                                .iter()
                                .any(|i| i.to_string().eq_ignore_ascii_case(c))
                    })
            }
        }
    }

    /// Concrete selectors for all readable fields (what `*` expands to); empty values are skipped.
    pub fn expand_all(&self) -> Vec<FieldSelector> {
        let sec =
            |o: &Option<SecretString>| o.as_ref().is_some_and(|s| !s.expose_secret().is_empty());
        let txt = |o: &Option<String>| o.as_ref().is_some_and(|s| !s.is_empty());
        let mut v = Vec::new();
        let head = [
            (sec(&self.username), FieldSelector::Username),
            (sec(&self.password), FieldSelector::Password),
            (sec(&self.totp), FieldSelector::Totp),
            (sec(&self.notes), FieldSelector::Notes),
        ];
        v.extend(head.into_iter().filter(|(p, _)| *p).map(|(_, s)| s));
        v.extend(
            self.uris
                .iter()
                .enumerate()
                .filter(|(_, u)| !u.is_empty())
                .map(|(i, _)| FieldSelector::Uri(i)),
        );
        let tail = [
            (sec(&self.ssh_private), FieldSelector::SshPrivateKey),
            (sec(&self.ssh_public), FieldSelector::SshPublicKey),
            (sec(&self.card_number), FieldSelector::CardNumber),
            (sec(&self.card_code), FieldSelector::CardCode),
            (txt(&self.card_expiry), FieldSelector::CardExpiry),
            (txt(&self.card_holder), FieldSelector::CardHolder),
        ];
        v.extend(tail.into_iter().filter(|(p, _)| *p).map(|(_, s)| s));
        for c in self
            .custom
            .iter()
            .filter(|c| c.kind != FieldKind::Linked && !c.value.expose_secret().is_empty())
        {
            v.push(FieldSelector::Custom(c.name.clone()));
        }
        v
    }

    /// Value of one concrete selector. `All` is not accepted here.
    pub fn read(&self, sel: &FieldSelector) -> Result<SecretString> {
        let unavailable = |r| BackendError::FieldUnavailable {
            field: sel.to_string(),
            reason: r,
        };
        let check = |v: Option<&str>| match v {
            None => Err(unavailable(FieldUnavailableReason::Missing)),
            Some("") => Err(unavailable(FieldUnavailableReason::Empty)),
            Some(s) => Ok(SecretString::from(s.to_owned())),
        };
        let clone = |o: &Option<SecretString>| check(o.as_ref().map(|s| s.expose_secret()));
        let from_str = |o: &Option<String>| check(o.as_deref());
        match sel {
            FieldSelector::Username => clone(&self.username),
            FieldSelector::Password => clone(&self.password),
            FieldSelector::Notes => clone(&self.notes),
            FieldSelector::Totp => {
                let s = clone(&self.totp)?;
                let r = bitwarden_vault::generate_totp(s.expose_secret().to_owned(), None)
                    .map_err(|_| BackendError::Internal("cannot compute TOTP code".into()))?;
                Ok(r.code.into())
            }
            FieldSelector::Uri(n) => check(self.uris.get(*n).map(String::as_str)),
            FieldSelector::Custom(name) => {
                if FieldSelector::is_agent_field(name) {
                    return Err(BackendError::Forbidden);
                }
                check(
                    self.custom
                        .iter()
                        .find(|c| c.name == *name && c.kind != FieldKind::Linked)
                        .map(|c| c.value.expose_secret()),
                )
            }
            FieldSelector::SshPrivateKey => clone(&self.ssh_private),
            FieldSelector::SshPublicKey => clone(&self.ssh_public),
            FieldSelector::CardNumber => clone(&self.card_number),
            FieldSelector::CardCode => clone(&self.card_code),
            FieldSelector::CardExpiry => from_str(&self.card_expiry),
            FieldSelector::CardHolder => from_str(&self.card_holder),
            FieldSelector::All => Err(BackendError::Internal("unexpanded selector".into())),
        }
    }

    /// Reads several selectors; `All` expands in place; `agent_*` is `Forbidden`.
    pub fn read_many(&self, sels: &[FieldSelector]) -> Result<Vec<(FieldSelector, SecretString)>> {
        let mut out: Vec<(FieldSelector, SecretString)> = Vec::new();
        for s in sels {
            if s.touches_agent_field() {
                return Err(BackendError::Forbidden);
            }
            let concrete = if matches!(s, FieldSelector::All) {
                self.expand_all()
            } else {
                vec![s.clone()]
            };
            for c in concrete {
                if out.iter().any(|(x, _)| *x == c) {
                    continue;
                }
                let v = self.read(&c)?;
                out.push((c, v));
            }
        }
        Ok(out)
    }

    pub fn summary(&self) -> ItemSummary {
        let mut fields = Vec::new();
        for s in self.expand_all() {
            let (label, secret) = match &s {
                FieldSelector::Username => ("Username".to_owned(), false),
                FieldSelector::Password => ("Password".into(), true),
                FieldSelector::Totp => ("TOTP code".into(), true),
                FieldSelector::Notes => ("Notes".into(), false),
                FieldSelector::Uri(n) => (format!("URI {}", n + 1), false),
                FieldSelector::Custom(n) => {
                    let hidden = self
                        .custom
                        .iter()
                        .any(|c| c.name == *n && c.kind == FieldKind::Hidden);
                    (n.clone(), hidden)
                }
                FieldSelector::SshPrivateKey => ("SSH private key".into(), true),
                FieldSelector::SshPublicKey => ("SSH public key".into(), false),
                FieldSelector::CardNumber => ("Card number".into(), true),
                FieldSelector::CardCode => ("Card security code".into(), true),
                FieldSelector::CardExpiry => ("Card expiry".into(), false),
                FieldSelector::CardHolder => ("Card holder".into(), false),
                FieldSelector::All => continue,
            };
            fields.push(FieldDescriptor {
                selector: s,
                label,
                secret,
            });
        }
        ItemSummary {
            id: self.id,
            name: self.name.clone(),
            scope: self.scope(),
            kind: self.kind,
            fields,
            reprompt: self.reprompt,
            writable: self.writable,
            revision: self.revision,
        }
    }
}

#[cfg(test)]
pub(crate) fn test_item(name: &str) -> ItemData {
    ItemData {
        id: Uuid::new_v4(),
        name: name.to_owned(),
        org_id: None,
        org_name: None,
        collection_ids: vec![],
        collections: vec![],
        kind: ItemKind::Login,
        reprompt: false,
        writable: true,
        revision: Utc::now(),
        username: Some("alice".to_owned().into()),
        password: Some("hunter2".to_owned().into()),
        totp: Some("JBSWY3DPEHPK3PXP".to_owned().into()),
        notes: None,
        uris: vec!["https://a.example".into(), "https://b.example".into()],
        ssh_private: None,
        ssh_public: None,
        card_number: None,
        card_code: None,
        card_expiry: None,
        card_holder: None,
        custom: vec![
            CustomField {
                name: "region".into(),
                value: "eu".to_owned().into(),
                kind: FieldKind::Text,
            },
            CustomField {
                name: "api_secret".into(),
                value: "s3".to_owned().into(),
                kind: FieldKind::Hidden,
            },
        ],
        agent: vec![("agent_x".into(), "grant: 1".into())],
        raw: Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_selectors() {
        let i = test_item("DB");
        let r = |s| i.read(&s).map(|v| v.expose_secret().to_owned());
        assert_eq!(r(FieldSelector::Username).unwrap(), "alice");
        assert_eq!(r(FieldSelector::Uri(1)).unwrap(), "https://b.example");
        assert!(matches!(
            r(FieldSelector::Uri(2)),
            Err(BackendError::FieldUnavailable { .. })
        ));
        assert!(matches!(
            r(FieldSelector::Notes),
            Err(BackendError::FieldUnavailable { .. })
        ));
        assert_eq!(r(FieldSelector::Custom("region".into())).unwrap(), "eu");
        assert!(matches!(
            r(FieldSelector::Custom("Region".into())),
            Err(BackendError::FieldUnavailable {
                reason: FieldUnavailableReason::Missing,
                ..
            })
        ));
        assert!(matches!(
            r(FieldSelector::Custom("agent_x".into())),
            Err(BackendError::Forbidden)
        ));
        let code = r(FieldSelector::Totp).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn expand_all_hides_agent_fields_and_dedups() {
        let i = test_item("DB");
        let all = i
            .read_many(&[FieldSelector::All, FieldSelector::Username])
            .unwrap();
        let sels: Vec<_> = all.iter().map(|(s, _)| s.to_string()).collect();
        assert_eq!(
            sels,
            [
                "username",
                "password",
                "totp",
                "uri",
                "uri[1]",
                "field:region",
                "field:api_secret"
            ]
        );
        assert!(
            i.read_many(&[FieldSelector::Custom("AGENT_x".into())])
                .is_err()
        );
    }

    #[test]
    fn summary_has_no_values_or_agent_fields() {
        let i = test_item("DB");
        let s = i.summary();
        let dbg = format!("{s:?} {i:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("agent_x") && !dbg.contains("s3"));
        assert!(
            s.fields
                .iter()
                .any(|f| f.selector == FieldSelector::Password && f.secret)
        );
        assert!(s.fields.iter().any(|f| f.label == "api_secret" && f.secret));
        assert!(s.fields.iter().any(|f| f.label == "region" && !f.secret));
        assert_eq!(s.scope, VaultScope::Personal);
    }

    #[test]
    fn empty_fields_are_unavailable_and_not_described() {
        let mut i = test_item("DB");
        i.username = Some(SecretString::from(String::new()));
        let err = i.read(&FieldSelector::Username).unwrap_err();
        assert!(matches!(
            err,
            BackendError::FieldUnavailable {
                reason: FieldUnavailableReason::Empty,
                ..
            }
        ));
        assert_eq!(err.to_string(), "field \"username\" is empty");
        assert!(!i.expand_all().contains(&FieldSelector::Username));
        assert!(
            !i.summary()
                .fields
                .iter()
                .any(|f| f.selector == FieldSelector::Username)
        );
        assert!(i.read_many(&[FieldSelector::All]).is_ok());
    }

    #[test]
    fn scopes() {
        let mut i = test_item("O");
        let org = Uuid::new_v4();
        i.org_id = Some(org);
        i.org_name = Some("Team".into());
        i.collections = vec!["agents".into()];
        i.collection_ids = vec![Uuid::new_v4()];
        assert!(i.in_scope(&VaultScope::Org {
            org: "team".into(),
            collection: None
        }));
        assert!(i.in_scope(&VaultScope::Org {
            org: org.to_string(),
            collection: Some("AGENTS".into())
        }));
        assert!(!i.in_scope(&VaultScope::Org {
            org: "team".into(),
            collection: Some("x".into())
        }));
        assert!(!i.in_scope(&VaultScope::Personal));
        assert_eq!(
            i.scope(),
            VaultScope::Org {
                org: "Team".into(),
                collection: Some("agents".into())
            }
        );
    }
}
