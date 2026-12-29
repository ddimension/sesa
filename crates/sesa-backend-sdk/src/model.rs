//! Decrypted in-memory item model: extraction from SDK views, selectors, summaries.

use std::collections::HashMap;

use bitwarden_vault::{CipherType, CipherView, FieldType, FieldView, PasswordHistoryView};
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use sesa_backend::{
    BackendError, FieldDescriptor, FieldUnavailableReason, ItemKind, ItemSummary, Result,
};
use sesa_core::item_ref::VaultScope;
use sesa_core::selector::{FieldSelector, IdentityField};
use uuid::Uuid;

/// Custom field type as Bitwarden defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Visible text.
    Text,
    /// Concealed text.
    Hidden,
    /// `true` / `false`.
    Boolean,
    /// Reference to another property of the item.
    Linked,
}

/// Property of the item a linked custom field points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkedTarget {
    /// A property addressable by selector.
    /// A value the item itself has.
    Selector(FieldSelector),
    /// Identity full name: first, middle and last name joined by spaces.
    FullName,
}

impl LinkedTarget {
    /// Maps the Bitwarden `linkedId` (100/101 login, 3xx card, 4xx identity) to a property
    /// (`None` for ids this version does not know).
    pub const fn from_linked_id(id: u64) -> Option<Self> {
        use FieldSelector as F;
        use IdentityField as I;
        let sel = match id {
            100 => F::Username,
            101 => F::Password,
            300 => F::CardHolder,
            301 => F::CardExpMonth,
            302 => F::CardExpYear,
            303 => F::CardCode,
            304 => F::CardBrand,
            305 => F::CardNumber,
            400 => F::Identity(I::Title),
            401 => F::Identity(I::MiddleName),
            402 => F::Identity(I::Address1),
            403 => F::Identity(I::Address2),
            404 => F::Identity(I::Address3),
            405 => F::Identity(I::City),
            406 => F::Identity(I::State),
            407 => F::Identity(I::PostalCode),
            408 => F::Identity(I::Country),
            409 => F::Identity(I::Company),
            410 => F::Identity(I::Email),
            411 => F::Identity(I::Phone),
            412 => F::Identity(I::Ssn),
            413 => F::Identity(I::Username),
            414 => F::Identity(I::PassportNumber),
            415 => F::Identity(I::LicenseNumber),
            416 => F::Identity(I::FirstName),
            417 => F::Identity(I::LastName),
            418 => return Some(Self::FullName),
            _ => return None,
        };
        Some(Self::Selector(sel))
    }

    /// Display form (`password`, `card.number`, `identity.full_name`).
    pub fn label(&self) -> String {
        match self {
            Self::Selector(s) => s.to_string(),
            Self::FullName => "identity.full_name".to_owned(),
        }
    }
}

/// A custom field of an item.
pub struct CustomField {
    /// Decrypted field name.
    pub name: String,
    /// Decrypted value.
    pub value: SecretString,
    /// Field type.
    pub kind: FieldKind,
    /// For `FieldKind::Linked`: the property it points to (`None` = unknown link).
    pub linked: Option<LinkedTarget>,
}

/// Collection metadata from `/api/sync` (name decrypted).
#[derive(Debug, Clone)]
pub struct CollInfo {
    /// Decrypted collection name.
    pub name: String,
    /// Owning organization.
    pub org_id: Option<Uuid>,
    /// The account may not write to it.
    pub read_only: bool,
    /// Why it is read-only (`None` when writable).
    pub reason: Option<String>,
}

/// Lookup tables used while building items.
#[derive(Default, Clone)]
pub struct Ctx {
    /// Organization names by id.
    pub orgs: HashMap<Uuid, String>,
    /// Collections by id.
    pub collections: HashMap<Uuid, CollInfo>,
    /// Personal folders (decrypted names).
    pub folders: HashMap<Uuid, String>,
    /// Organization role data: may the account create collections (`reason` when not), and its
    /// membership flags (I1).
    pub org_rules: HashMap<Uuid, OrgRule>,
}

/// What the account may do in an organization (from the `/api/sync` profile).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrgRule {
    /// Organization user type: 0 owner, 1 admin, 2 user, 3 manager (custom roles arrive as 4).
    pub user_type: i64,
    /// The account may create collections.
    pub can_create_collections: bool,
    /// Why not, `None` if it may.
    pub reason: Option<String>,
}

impl OrgRule {
    /// Vaultwarden 1.37.5 (`post_organization_collections`, `ManagerHeadersLoose`): owners,
    /// admins and managers may create collections; so may a custom role with the permission
    /// `createNewCollections`. A manager is assigned to the new collection by the server.
    pub fn from_profile(o: &serde_json::Value) -> Self {
        let ty = o["type"].as_i64().unwrap_or(2);
        let perm = o["permissions"]["createNewCollections"].as_bool() == Some(true);
        let can = ty <= 1 || ty == 3 || perm;
        Self {
            user_type: ty,
            can_create_collections: can,
            reason: (!can).then(|| {
                "your role in this organization may not create collections (owner, admin, manager or \"create new collections\" permission needed)".to_owned()
            }),
        }
    }
}

/// Metadata of one attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachInfo {
    /// Server attachment id.
    pub id: String,
    /// Decrypted file name.
    pub name: String,
    /// Size in bytes, if known.
    pub size: Option<u64>,
}

/// One decrypted item. Secret values are `SecretString` (zeroized on drop).
pub struct ItemData {
    /// Cipher id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// Organization, `None` for personal items.
    pub org_id: Option<Uuid>,
    /// Organization name.
    pub org_name: Option<String>,
    /// Personal folder.
    pub folder_id: Option<Uuid>,
    /// Raw text of the `sesa_secret_id` / `sesa_inbox` fields (never delivered).
    pub secret_ids: Option<String>,
    /// Raw text of the `sesa_inbox` field.
    pub inbox: Option<String>,
    /// Raw text of the `sesa_policy` field (item policy, never delivered).
    pub policy: Option<String>,
    /// Collections holding the item.
    pub collection_ids: Vec<Uuid>,
    /// Collection names, sorted.
    pub collections: Vec<String>,
    /// Item type.
    pub kind: ItemKind,
    /// Requires master password re-prompt.
    pub reprompt: bool,
    /// The account may write to the item.
    pub writable: bool,
    /// Server revision date.
    pub revision: DateTime<Utc>,
    /// Creation date of the cipher, if the server sent one.
    pub created: Option<DateTime<Utc>>,
    /// Login user name.
    pub username: Option<SecretString>,
    /// Login password.
    pub password: Option<SecretString>,
    /// TOTP seed.
    pub totp: Option<SecretString>,
    /// Notes.
    pub notes: Option<SecretString>,
    /// Login URIs.
    pub uris: Vec<String>,
    /// Match type of each URI (parallel to `uris`; `None` = default).
    pub uri_match: Vec<Option<sesa_core::secret::UriMatch>>,
    /// Attachment ids, names and sizes (never content).
    pub attachments: Vec<AttachInfo>,
    /// SSH private key.
    pub ssh_private: Option<SecretString>,
    /// SSH public key.
    pub ssh_public: Option<SecretString>,
    /// Card number.
    pub card_number: Option<SecretString>,
    /// Card security code.
    pub card_code: Option<SecretString>,
    /// Card expiry, month and year joined.
    pub card_expiry: Option<String>,
    /// Cardholder name.
    pub card_holder: Option<String>,
    /// Card brand.
    pub card_brand: Option<String>,
    /// Expiry month.
    pub card_exp_month: Option<String>,
    /// Expiry year.
    pub card_exp_year: Option<String>,
    /// Non-empty identity properties.
    pub identity: Vec<(IdentityField, SecretString)>,
    /// Custom fields except `agent_*`.
    pub custom: Vec<CustomField>,
    /// `agent_*` Text fields (grant mirror), name and value.
    pub agent: Vec<(String, String)>,
    /// Passkeys of a login item (private keys included, for the daemon only).
    pub passkeys: Vec<sesa_backend::Passkey>,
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

/// A decrypted `fido2Credential` as the daemon uses it.
fn passkey_of(c: &bitwarden_vault::Fido2CredentialView) -> sesa_backend::Passkey {
    sesa_backend::Passkey {
        credential_id: c.credential_id.clone(),
        key_type: c.key_type.clone(),
        key_algorithm: c.key_algorithm.clone(),
        key_curve: c.key_curve.clone(),
        key_value: c.key_value.clone().into(),
        rp_id: c.rp_id.clone(),
        rp_name: c.rp_name.clone(),
        user_handle: c.user_handle.clone().map(Into::into),
        user_name: c.user_name.clone(),
        user_display_name: c.user_display_name.clone(),
        counter: c.counter.clone(),
        discoverable: c.discoverable.eq_ignore_ascii_case("true"),
        created: c.creation_date,
    }
}

/// The SDK view of a passkey, for storing it.
fn passkey_view(p: &sesa_backend::Passkey) -> bitwarden_vault::Fido2CredentialView {
    bitwarden_vault::Fido2CredentialView {
        credential_id: p.credential_id.clone(),
        key_type: p.key_type.clone(),
        key_algorithm: p.key_algorithm.clone(),
        key_curve: p.key_curve.clone(),
        key_value: p.key_value.expose_secret().to_owned(),
        rp_id: p.rp_id.clone(),
        user_handle: p.user_handle.as_ref().map(|h| h.expose_secret().to_owned()),
        user_name: p.user_name.clone(),
        counter: p.counter.clone(),
        rp_name: p.rp_name.clone(),
        user_display_name: p.user_display_name.clone(),
        discoverable: p.discoverable.to_string(),
        creation_date: p.created,
    }
}

/// Replaces the passkeys of a login view with `passkey`.
pub fn apply_passkey(view: &mut CipherView, passkey: &sesa_backend::Passkey) -> Result<()> {
    let login = view.login.as_mut().ok_or(BackendError::Unsupported)?;
    login.fido2_credentials = Some(vec![passkey_view(passkey)]);
    Ok(())
}

/// Maps the SDK URI match type to ours.
const fn uri_match_of(m: bitwarden_vault::UriMatchType) -> sesa_core::secret::UriMatch {
    use bitwarden_vault::UriMatchType as T;
    use sesa_core::secret::UriMatch as U;
    match m {
        T::Domain => U::Domain,
        T::Host => U::Host,
        T::StartsWith => U::StartsWith,
        T::Exact => U::Exact,
        T::RegularExpression => U::Regex,
        T::Never => U::Never,
    }
}

#[expect(clippy::ref_option, reason = "callers pass their `Option<String>` fields by reference")]
/// A non-empty value as a secret.
fn secret(s: &Option<String>) -> Option<SecretString> {
    s.as_ref().filter(|x| !x.is_empty()).map(|x| SecretString::from(x.clone()))
}

#[expect(clippy::ref_option, reason = "callers pass their `Option<String>` fields by reference")]
/// A non-empty value.
fn plain(s: &Option<String>) -> Option<String> {
    s.as_ref().filter(|x| !x.is_empty()).cloned()
}

impl ItemData {
    /// Builds an item from a decrypted view. `raw` is the encrypted JSON it came from.
    #[expect(clippy::too_many_lines, reason = "one field-by-field conversion of the view")]
    pub fn from_view(v: &CipherView, raw: Value, ctx: &Ctx) -> Option<Self> {
        let id = Uuid::from(v.id?);
        let org_id = v.organization_id.map(Uuid::from);
        let collection_ids: Vec<Uuid> = v.collection_ids.iter().map(|c| Uuid::from(*c)).collect();
        let mut collections: Vec<String> = collection_ids
            .iter()
            .filter_map(|c| ctx.collections.get(c).map(|i| i.name.clone()))
            .collect();
        collections.sort();
        let writable = if org_id.is_none() {
            true
        } else {
            let col_ok = collection_ids.is_empty()
                || collection_ids
                    .iter()
                    .any(|c| ctx.collections.get(c).is_none_or(|i| !i.read_only));
            v.edit && v.view_password && col_ok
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
        let mut secret_ids = None;
        let mut inbox = None;
        let mut policy = None;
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
            if sesa_core::secret::is_meta_field(&name) {
                if f.r#type == FieldType::Text {
                    if name.eq_ignore_ascii_case(sesa_core::secret::SECRET_ID_FIELD) {
                        secret_ids = Some(value);
                    } else if name.eq_ignore_ascii_case(sesa_core::item_policy::POLICY_FIELD) {
                        policy = Some(value);
                    } else {
                        inbox = Some(value);
                    }
                }
                continue;
            }
            let kind = match f.r#type {
                FieldType::Text => FieldKind::Text,
                FieldType::Hidden => FieldKind::Hidden,
                FieldType::Boolean => FieldKind::Boolean,
                FieldType::Linked => FieldKind::Linked,
            };
            let linked = if kind == FieldKind::Linked {
                serde_json::to_value(f.linked_id)
                    .ok()
                    .and_then(|v| v.as_u64())
                    .and_then(LinkedTarget::from_linked_id)
            } else {
                None
            };
            custom.push(CustomField { name, value: value.into(), kind, linked });
        }
        let login = v.login.as_ref();
        let login_uris: &[bitwarden_vault::LoginUriView] =
            login.and_then(|l| l.uris.as_deref()).unwrap_or_default();
        let identity: Vec<(IdentityField, SecretString)> =
            v.identity.as_ref().map_or_default(|i| {
                let pick = |f: IdentityField| match f {
                    IdentityField::Title => &i.title,
                    IdentityField::FirstName => &i.first_name,
                    IdentityField::MiddleName => &i.middle_name,
                    IdentityField::LastName => &i.last_name,
                    IdentityField::Address1 => &i.address1,
                    IdentityField::Address2 => &i.address2,
                    IdentityField::Address3 => &i.address3,
                    IdentityField::City => &i.city,
                    IdentityField::State => &i.state,
                    IdentityField::PostalCode => &i.postal_code,
                    IdentityField::Country => &i.country,
                    IdentityField::Company => &i.company,
                    IdentityField::Email => &i.email,
                    IdentityField::Phone => &i.phone,
                    IdentityField::Ssn => &i.ssn,
                    IdentityField::Username => &i.username,
                    IdentityField::PassportNumber => &i.passport_number,
                    IdentityField::LicenseNumber => &i.license_number,
                };
                IdentityField::ALL.into_iter().filter_map(|f| Some((f, secret(pick(f))?))).collect()
            });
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
            folder_id: v.folder_id.map(Uuid::from),
            secret_ids,
            inbox,
            policy,
            collection_ids,
            collections,
            kind,
            reprompt: !matches!(v.reprompt, bitwarden_vault::CipherRepromptType::None),
            writable,
            revision: v.revision_date,
            created: Some(v.creation_date),
            username: login.and_then(|l| secret(&l.username)),
            password: login.and_then(|l| secret(&l.password)),
            totp: login.and_then(|l| secret(&l.totp)),
            notes: secret(&v.notes),
            uris: login_uris.iter().filter_map(|x| plain(&x.uri)).collect(),
            uri_match: login_uris
                .iter()
                .filter(|x| plain(&x.uri).is_some())
                .map(|x| x.r#match.map(uri_match_of))
                .collect(),
            attachments: v
                .attachments
                .iter()
                .flatten()
                .filter_map(|a| {
                    Some(AttachInfo {
                        id: a.id.clone().filter(|i| !i.is_empty())?,
                        name: a.file_name.clone().filter(|n| !n.is_empty())?,
                        size: a.size.as_deref().and_then(|s| s.parse().ok()),
                    })
                })
                .collect(),
            ssh_private: v.ssh_key.as_ref().and_then(|s| secret(&Some(s.private_key.clone()))),
            ssh_public: v.ssh_key.as_ref().and_then(|s| secret(&Some(s.public_key.clone()))),
            card_number: card.and_then(|c| secret(&c.number)),
            card_code: card.and_then(|c| secret(&c.code)),
            card_expiry: expiry,
            card_holder: card.and_then(|c| plain(&c.cardholder_name)),
            card_brand: card.and_then(|c| plain(&c.brand)),
            card_exp_month: card.and_then(|c| plain(&c.exp_month)),
            card_exp_year: card.and_then(|c| plain(&c.exp_year)),
            identity,
            custom,
            agent,
            passkeys: login
                .and_then(|l| l.fido2_credentials.as_deref())
                .unwrap_or_default()
                .iter()
                .map(passkey_of)
                .collect(),
            raw,
        })
    }

    /// Vault scope used in item references.
    pub fn scope(&self) -> VaultScope {
        match &self.org_name {
            None => VaultScope::Personal,
            Some(org) => {
                VaultScope::Org { org: org.clone(), collection: self.collections.first().cloned() }
            }
        }
    }

    /// Does the item live in `scope` (org and collection by name or id, case-insensitive)?
    pub fn in_scope(&self, scope: &VaultScope) -> bool {
        match scope {
            VaultScope::Personal => self.org_id.is_none(),
            VaultScope::Org { org, collection } => {
                let Some(oid) = self.org_id else { return false };
                let org_ok = org.eq_ignore_ascii_case(&oid.to_string())
                    || self.org_name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(org));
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
            (txt(&self.card_brand), FieldSelector::CardBrand),
            (txt(&self.card_exp_month), FieldSelector::CardExpMonth),
            (txt(&self.card_exp_year), FieldSelector::CardExpYear),
        ];
        v.extend(tail.into_iter().filter(|(p, _)| *p).map(|(_, s)| s));
        v.extend(
            self.identity
                .iter()
                .filter(|(_, x)| !x.expose_secret().is_empty())
                .map(|(f, _)| FieldSelector::Identity(*f)),
        );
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
        let unavailable = |r| BackendError::FieldUnavailable { field: sel.to_string(), reason: r };
        let check = |v: Option<&str>| match v {
            None => Err(unavailable(FieldUnavailableReason::Missing)),
            Some("") => Err(unavailable(FieldUnavailableReason::Empty)),
            Some(s) => Ok(SecretString::from(s.to_owned())),
        };
        let clone =
            |o: &Option<SecretString>| check(o.as_ref().map(secrecy::ExposeSecret::expose_secret));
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
                if sesa_core::secret::is_reserved_field_name(name) {
                    return Err(BackendError::Forbidden);
                }
                let field = self.custom.iter().find(|c| c.name == *name);
                match field {
                    // A linked field reads the property it points to.
                    Some(c) if c.kind == FieldKind::Linked => match &c.linked {
                        Some(LinkedTarget::Selector(t)) => self.read(t).map_err(|e| match e {
                            BackendError::FieldUnavailable { reason, .. } => unavailable(reason),
                            other => other,
                        }),
                        Some(LinkedTarget::FullName) => {
                            let part = |f: IdentityField| {
                                self.identity
                                    .iter()
                                    .find(|(k, _)| *k == f)
                                    .map(|(_, v)| v.expose_secret().to_owned())
                            };
                            let name: Vec<String> = [
                                IdentityField::FirstName,
                                IdentityField::MiddleName,
                                IdentityField::LastName,
                            ]
                            .into_iter()
                            .filter_map(part)
                            .filter(|p| !p.is_empty())
                            .collect();
                            check((!name.is_empty()).then(|| name.join(" ")).as_deref())
                        }
                        None => Err(unavailable(FieldUnavailableReason::Missing)),
                    },
                    other => check(other.map(|c| c.value.expose_secret())),
                }
            }
            FieldSelector::SshPrivateKey => clone(&self.ssh_private),
            FieldSelector::SshPublicKey => clone(&self.ssh_public),
            // Signing happens in the daemon; there is no value to read.
            FieldSelector::SshSign | FieldSelector::Passkey => Err(BackendError::Forbidden),
            FieldSelector::CardNumber => clone(&self.card_number),
            FieldSelector::CardCode => clone(&self.card_code),
            FieldSelector::CardExpiry => from_str(&self.card_expiry),
            FieldSelector::CardHolder => from_str(&self.card_holder),
            FieldSelector::CardBrand => from_str(&self.card_brand),
            FieldSelector::CardExpMonth => from_str(&self.card_exp_month),
            FieldSelector::CardExpYear => from_str(&self.card_exp_year),
            FieldSelector::Identity(f) => {
                check(self.identity.iter().find(|(k, _)| k == f).map(|(_, v)| v.expose_secret()))
            }
            FieldSelector::Attachment(_) | FieldSelector::AttachmentId(_) => {
                Err(BackendError::Internal("attachments are read with read_attachment".into()))
            }
            FieldSelector::All => Err(BackendError::Internal("unexpanded selector".into())),
        }
    }

    /// Reads several selectors; `All` expands in place; `agent_*` is `Forbidden`.
    #[expect(clippy::similar_names, reason = "`sels` and `s` are the usual names for selectors")]
    pub fn read_many(&self, sels: &[FieldSelector]) -> Result<Vec<(FieldSelector, SecretString)>> {
        let mut out: Vec<(FieldSelector, SecretString)> = Vec::new();
        for s in sels {
            if s.touches_agent_field() {
                return Err(BackendError::Forbidden);
            }
            let concrete =
                if matches!(s, FieldSelector::All) { self.expand_all() } else { vec![s.clone()] };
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

    /// Metadata for the agent search scope; no values.
    pub fn meta(&self) -> sesa_backend::ItemMeta {
        sesa_backend::ItemMeta {
            id: self.id,
            name: self.name.clone(),
            kind: self.kind,
            folder: self.folder_id,
            org: self.org_id,
            collections: self.collection_ids.clone(),
            fields: self
                .summary()
                .fields
                .into_iter()
                .filter(|f| {
                    !matches!(f.selector, FieldSelector::Uri(_)) && !f.selector.is_attachment()
                })
                .map(|f| match f.selector {
                    // Card and identity properties are listed by selector name so that an
                    // agent can use them in a mapping.
                    FieldSelector::Identity(_)
                    | FieldSelector::CardNumber
                    | FieldSelector::CardCode
                    | FieldSelector::CardExpiry
                    | FieldSelector::CardHolder
                    | FieldSelector::CardBrand
                    | FieldSelector::CardExpMonth
                    | FieldSelector::CardExpYear
                    | FieldSelector::Passkey => f.selector.to_string(),
                    _ => f.label,
                })
                .collect(),
            uris: self
                .uris
                .iter()
                .zip(self.uri_match.iter().copied().chain(std::iter::repeat(None)))
                .map(|(u, m)| sesa_core::secret::UriSpec { uri: u.clone(), match_type: m })
                .collect(),
            attachments: self
                .attachments
                .iter()
                .map(|a| sesa_backend::AttachmentMeta {
                    name: a.name.clone(),
                    size: a.size,
                    id: Some(a.id.clone()),
                })
                .collect(),
            created: self.created,
        }
    }

    /// Listing entry without values.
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
                    let hidden =
                        self.custom.iter().any(|c| c.name == *n && c.kind == FieldKind::Hidden);
                    (n.clone(), hidden)
                }
                FieldSelector::SshPrivateKey => ("SSH private key".into(), true),
                FieldSelector::SshPublicKey => ("SSH public key".into(), false),
                FieldSelector::CardNumber => ("Card number".into(), true),
                FieldSelector::CardCode => ("Card security code".into(), true),
                FieldSelector::CardExpiry => ("Card expiry".into(), false),
                FieldSelector::CardHolder => ("Cardholder name".into(), false),
                FieldSelector::CardBrand => ("Card brand".into(), false),
                FieldSelector::CardExpMonth => ("Card expiry month".into(), false),
                FieldSelector::CardExpYear => ("Card expiry year".into(), false),
                FieldSelector::Identity(f) => (f.label().to_owned(), f.is_secret()),
                FieldSelector::All
                | FieldSelector::SshSign
                | FieldSelector::Passkey
                | FieldSelector::Attachment(_)
                | FieldSelector::AttachmentId(_) => continue,
            };
            fields.push(FieldDescriptor {
                selector: s,
                label,
                secret,
                linked_to: None,
                size: None,
            });
        }
        // Passkeys (ADR 0046) are listed as a marker, never readable and not part of `*`.
        if !self.passkeys.is_empty() {
            fields.push(FieldDescriptor {
                selector: FieldSelector::Passkey,
                label: "Passkey".into(),
                secret: true,
                linked_to: None,
                size: None,
            });
        }
        // Attachments are listed with name and size, but are not part of `*`.
        for a in &self.attachments {
            fields.push(FieldDescriptor {
                selector: FieldSelector::Attachment(a.name.clone()),
                label: format!("Attachment: {}", a.name),
                secret: true,
                linked_to: None,
                size: a.size,
            });
        }
        // Linked custom fields resolve to the property they point to (not part of `*`).
        for c in self.custom.iter().filter(|c| c.kind == FieldKind::Linked) {
            let sel = FieldSelector::Custom(c.name.clone());
            let Ok(v) = self.read(&sel) else { continue };
            let _ = v;
            let secret = match &c.linked {
                Some(LinkedTarget::Selector(t)) => match t {
                    FieldSelector::Password
                    | FieldSelector::CardNumber
                    | FieldSelector::CardCode => true,
                    FieldSelector::Identity(f) => f.is_secret(),
                    _ => false,
                },
                _ => false,
            };
            fields.push(FieldDescriptor {
                selector: sel,
                label: c.name.clone(),
                secret,
                linked_to: c.linked.as_ref().map(LinkedTarget::label),
                size: None,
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

// ---- write helpers (pure functions on decrypted views) ----

/// Entries a password history keeps.
const MAX_HISTORY: usize = 5;

/// Appends replaced passwords / hidden field values of `original` to the history of `view`
/// (same rules as the Bitwarden clients: newest first, at most five entries).
pub fn apply_history(view: &mut CipherView, original: &CipherView) {
    let now = Utc::now();
    let mut changes: Vec<PasswordHistoryView> = Vec::new();
    let old_pw = original.login.as_ref().and_then(|l| l.password.as_deref()).unwrap_or("");
    let new_pw = view.login.as_ref().and_then(|l| l.password.as_deref()).unwrap_or("");
    if !old_pw.is_empty() && old_pw != new_pw {
        changes.push(PasswordHistoryView { password: old_pw.to_owned(), last_used_date: now });
    }
    let hidden = |v: &CipherView| -> Vec<(String, String)> {
        v.fields
            .iter()
            .flatten()
            .filter(|f| f.r#type == FieldType::Hidden)
            .filter_map(|f| match (&f.name, &f.value) {
                (Some(n), Some(x)) if !n.is_empty() && !x.is_empty() => {
                    Some((n.clone(), x.clone()))
                }
                _ => None,
            })
            .collect()
    };
    let current = hidden(view);
    for (n, old) in hidden(original) {
        if !current.iter().any(|(cn, cv)| *cn == n && *cv == old) {
            changes
                .push(PasswordHistoryView { password: format!("{n}: {old}"), last_used_date: now });
        }
    }
    if changes.is_empty() {
        return;
    }
    let hist: Vec<PasswordHistoryView> = changes
        .into_iter()
        .rev()
        .chain(original.password_history.iter().flatten().cloned())
        .take(MAX_HISTORY)
        .collect();
    view.password_history = Some(hist);
}

/// One custom field in `CipherView` JSON form.
fn field_json(name: &str, value: &str, kind: u8) -> Value {
    serde_json::json!({ "name": name, "value": value, "type": kind })
}

/// Number of the match type in `CipherView` JSON.
const fn match_num(m: sesa_core::secret::UriMatch) -> u8 {
    use sesa_core::secret::UriMatch::{Domain, Exact, Host, Never, Regex, StartsWith};
    match m {
        Domain => 0,
        Host => 1,
        StartsWith => 2,
        Exact => 3,
        Regex => 4,
        Never => 5,
    }
}

/// `login.uris` in `CipherView` JSON form.
fn uris_json(uris: &[sesa_core::secret::UriSpec]) -> Value {
    Value::Array(
        uris.iter()
            .map(|u| match u.match_type {
                Some(m) => serde_json::json!({ "uri": u.uri, "match": match_num(m) }),
                None => serde_json::json!({ "uri": u.uri }),
            })
            .collect(),
    )
}

/// Number of the custom field type in `CipherView` JSON.
const fn custom_kind(k: sesa_core::secret::CustomFieldKind) -> u8 {
    match k {
        sesa_core::secret::CustomFieldKind::Text => 0,
        sesa_core::secret::CustomFieldKind::Boolean => 2,
    }
}

/// JSON of the `CipherView` for a new item (deserialized by the caller).
pub fn new_view_json(item: &sesa_backend::CreateItem) -> Result<Value> {
    use sesa_core::secret::NewItemKind;
    for f in &item.fields {
        sesa_core::secret::validate_custom_name(&f.name).map_err(|_| BackendError::Forbidden)?;
    }
    if item.meta.iter().any(|(n, _)| !sesa_core::secret::is_meta_field(n)) {
        return Err(BackendError::Forbidden);
    }
    let secret = item.secret_value.expose_secret();
    let mut fields: Vec<Value> =
        item.fields.iter().map(|f| field_json(&f.name, &f.value, custom_kind(f.kind))).collect();
    fields.extend(item.meta.iter().map(|(n, v)| field_json(n, v, 0)));
    let ssh = item.kind == NewItemKind::SshKey;
    let mut notes = if ssh { None } else { item.notes.clone() };
    let mut username = if ssh { None } else { item.username.clone() };
    let mut password = None;
    let mut totp = None;
    match &item.secret_selector {
        FieldSelector::Password if item.kind == sesa_core::secret::NewItemKind::Login => {
            password = Some(secret.to_owned());
        }
        FieldSelector::Totp if item.kind == NewItemKind::Login => totp = Some(secret.to_owned()),
        FieldSelector::Username if item.kind == NewItemKind::Login => {
            username = Some(secret.to_owned());
        }
        FieldSelector::Notes => notes = Some(secret.to_owned()),
        FieldSelector::SshPrivateKey if item.kind == NewItemKind::SshKey => {}
        FieldSelector::Custom(n) => {
            sesa_core::secret::validate_custom_name(n).map_err(|_| BackendError::Forbidden)?;
            fields.push(field_json(n, secret, 1));
        }
        // The attachment is uploaded after the item exists (`add_attachment`).
        FieldSelector::Attachment(_) => {}
        _ => return Err(BackendError::Unsupported),
    }
    let mut v = serde_json::json!({
        "collectionIds": [], "name": item.name, "favorite": false, "reprompt": 0,
        "organizationUseTotp": false, "edit": true, "viewPassword": true,
        "creationDate": Utc::now(), "revisionDate": Utc::now(),
        "fields": fields,
    });
    if let Some(n) = notes {
        v["notes"] = n.into();
    }
    if let Some(f) = item.folder {
        v["folderId"] = f.to_string().into();
    }
    match item.kind {
        NewItemKind::Login => {
            v["type"] = 1.into();
            v["login"] = serde_json::json!({
                "username": username, "password": password, "totp": totp,
                "uris": uris_json(&item.uris),
            });
        }
        NewItemKind::SecureNote => {
            v["type"] = 2.into();
            v["secureNote"] = serde_json::json!({ "type": 0 });
        }
        NewItemKind::SshKey => {
            // username = public key line, notes = fingerprint (see `NewItemKind::SshKey`); the
            // item shows only the key in the Bitwarden clients, no notes.
            v["type"] = 5.into();
            v["notes"] = serde_json::Value::Null;
            v["sshKey"] = serde_json::json!({
                "privateKey": secret,
                "publicKey": item.username.clone().unwrap_or_default(),
                "fingerprint": item.notes.clone().unwrap_or_default(),
            });
        }
    }
    Ok(v)
}

/// Sets one secret field. `Ok(false)` = unchanged.
pub fn apply_secret(view: &mut CipherView, sel: &FieldSelector, value: &str) -> Result<bool> {
    let login = |view: &mut CipherView| -> Result<()> {
        if view.login.is_none() {
            return Err(BackendError::Unsupported);
        }
        Ok(())
    };
    match sel {
        FieldSelector::Password => {
            login(view)?;
            let l = view.login.as_mut().ok_or(BackendError::Unsupported)?;
            if l.password.as_deref() == Some(value) {
                return Ok(false);
            }
            l.password = Some(value.to_owned());
            l.password_revision_date = Some(Utc::now());
        }
        FieldSelector::Totp => {
            login(view)?;
            let l = view.login.as_mut().ok_or(BackendError::Unsupported)?;
            if l.totp.as_deref() == Some(value) {
                return Ok(false);
            }
            l.totp = Some(value.to_owned());
        }
        FieldSelector::Username => {
            login(view)?;
            let l = view.login.as_mut().ok_or(BackendError::Unsupported)?;
            if l.username.as_deref() == Some(value) {
                return Ok(false);
            }
            l.username = Some(value.to_owned());
        }
        FieldSelector::Notes => {
            if view.notes.as_deref() == Some(value) {
                return Ok(false);
            }
            view.notes = Some(value.to_owned());
        }
        FieldSelector::Custom(n) => {
            let fields = view.fields.get_or_insert_with(Vec::new);
            match fields
                .iter_mut()
                .find(|f| f.name.as_deref() == Some(n.as_str()) && f.r#type != FieldType::Linked)
            {
                Some(f) => {
                    if f.r#type == FieldType::Hidden && f.value.as_deref() == Some(value) {
                        return Ok(false);
                    }
                    f.value = Some(value.to_owned());
                    f.r#type = FieldType::Hidden;
                }
                None => fields.push(FieldView {
                    name: Some(n.clone()),
                    value: Some(value.to_owned()),
                    r#type: FieldType::Hidden,
                    linked_id: None,
                }),
            }
        }
        _ => return Err(BackendError::Unsupported),
    }
    Ok(true)
}

/// Applies non-secret edits. `Ok(false)` = unchanged.
pub fn apply_update(view: &mut CipherView, e: &sesa_backend::UpdateItem) -> Result<bool> {
    let mut changed = false;
    if let Some(n) = &e.name
        && view.name != *n
    {
        view.name.clone_from(n);
        changed = true;
    }
    if let Some(n) = &e.notes
        && view.notes.as_deref() != Some(n.as_str())
    {
        view.notes = Some(n.clone());
        changed = true;
    }
    if let Some(u) = &e.username {
        let l = view.login.as_mut().ok_or(BackendError::Unsupported)?;
        if l.username.as_deref() != Some(u.as_str()) {
            l.username = Some(u.clone());
            changed = true;
        }
    }
    if let Some(uris) = &e.uris {
        let l = view.login.as_mut().ok_or(BackendError::Unsupported)?;
        l.uris = serde_json::from_value(uris_json(uris)).ok();
        changed = true;
    }
    for f in &e.set_fields {
        let fields = view.fields.get_or_insert_with(Vec::new);
        let kind = if custom_kind(f.kind) == 2 { FieldType::Boolean } else { FieldType::Text };
        if let Some(x) = fields.iter_mut().find(|x| x.name.as_deref() == Some(f.name.as_str())) {
            if x.r#type == FieldType::Hidden {
                return Err(BackendError::Forbidden);
            }
            if x.value.as_deref() != Some(f.value.as_str()) || x.r#type != kind {
                x.value = Some(f.value.clone());
                x.r#type = kind;
                changed = true;
            }
        } else {
            fields.push(FieldView {
                name: Some(f.name.clone()),
                value: Some(f.value.clone()),
                r#type: kind,
                linked_id: None,
            });
            changed = true;
        }
    }
    Ok(changed)
}

/// Puts a personal view into an organization with collections (before encrypting for the
/// share call; the item key is re-wrapped with the org key at encrypt time).
pub fn prepare_share(view: &mut CipherView, org: Uuid, collections: &[Uuid]) -> Result<()> {
    view.move_to_organization(bitwarden_core::OrganizationId::new(org))
        .map_err(|e| BackendError::Internal(format!("share: {e}")))?;
    view.collection_ids = collections
        .iter()
        .map(|c| bitwarden_collections::collection::CollectionId::new(*c))
        .collect();
    Ok(())
}

/// Non-secret data of a view as a proposal (no hidden fields, no reserved fields).
pub fn proposal_of(v: &CipherView) -> sesa_core::secret::NewItemSpec {
    use sesa_core::secret::{
        CustomFieldKind, CustomFieldSpec, NewItemKind, NewItemSpec, UriMatch, UriSpec,
    };
    let login = v.login.as_ref();
    NewItemSpec {
        name: v.name.clone(),
        kind: if v.r#type == CipherType::SecureNote {
            NewItemKind::SecureNote
        } else {
            NewItemKind::Login
        },
        username: login.and_then(|l| plain(&l.username)),
        uris: login.and_then(|l| l.uris.as_ref()).map_or_default(|u| {
            u.iter()
                .filter_map(|x| {
                    Some(UriSpec {
                        uri: plain(&x.uri)?,
                        match_type: x.r#match.and_then(|m| match m as u8 {
                            0 => Some(UriMatch::Domain),
                            1 => Some(UriMatch::Host),
                            2 => Some(UriMatch::StartsWith),
                            3 => Some(UriMatch::Exact),
                            4 => Some(UriMatch::Regex),
                            5 => Some(UriMatch::Never),
                            _ => None,
                        }),
                    })
                })
                .collect()
        }),
        notes: plain(&v.notes),
        fields: v
            .fields
            .iter()
            .flatten()
            .filter(|f| matches!(f.r#type, FieldType::Text | FieldType::Boolean))
            .filter_map(|f| {
                let name = f.name.clone().filter(|n| !n.is_empty())?;
                if sesa_core::secret::is_reserved_field_name(&name) {
                    return None;
                }
                Some(CustomFieldSpec {
                    name,
                    value: f.value.clone().unwrap_or_default(),
                    kind: if f.r#type == FieldType::Boolean {
                        CustomFieldKind::Boolean
                    } else {
                        CustomFieldKind::Text
                    },
                })
            })
            .collect(),
        hints: sesa_core::secret::PlacementHints::default(),
    }
}

#[cfg(test)]
#[expect(clippy::redundant_pub_crate, reason = "marks the test helper as crate-internal")]
pub(crate) fn test_item(name: &str) -> ItemData {
    ItemData {
        id: Uuid::new_v4(),
        name: name.to_owned(),
        org_id: None,
        org_name: None,
        folder_id: None,
        secret_ids: None,
        inbox: None,
        policy: None,
        collection_ids: vec![],
        collections: vec![],
        kind: ItemKind::Login,
        reprompt: false,
        writable: true,
        revision: Utc::now(),
        created: None,
        username: Some("alice".to_owned().into()),
        password: Some("hunter2".to_owned().into()),
        totp: Some("JBSWY3DPEHPK3PXP".to_owned().into()),
        notes: None,
        uris: vec!["https://a.example".into(), "https://b.example".into()],
        attachments: Vec::new(),
        ssh_private: None,
        ssh_public: None,
        card_number: None,
        card_code: None,
        card_expiry: None,
        card_holder: None,
        card_brand: None,
        card_exp_month: None,
        card_exp_year: None,
        identity: Vec::new(),
        uri_match: vec![None, Some(sesa_core::secret::UriMatch::Host)],
        custom: vec![
            CustomField {
                name: "region".into(),
                value: "eu".to_owned().into(),
                kind: FieldKind::Text,
                linked: None,
            },
            CustomField {
                name: "api_secret".into(),
                value: "s3".to_owned().into(),
                kind: FieldKind::Hidden,
                linked: None,
            },
        ],
        agent: vec![("agent_x".into(), "grant: 1".into())],
        passkeys: Vec::new(),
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
        assert!(matches!(r(FieldSelector::Uri(2)), Err(BackendError::FieldUnavailable { .. })));
        assert!(matches!(r(FieldSelector::Notes), Err(BackendError::FieldUnavailable { .. })));
        assert_eq!(r(FieldSelector::Custom("region".into())).unwrap(), "eu");
        assert!(matches!(
            r(FieldSelector::Custom("Region".into())),
            Err(BackendError::FieldUnavailable { reason: FieldUnavailableReason::Missing, .. })
        ));
        assert!(matches!(r(FieldSelector::Custom("agent_x".into())), Err(BackendError::Forbidden)));
        let code = r(FieldSelector::Totp).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    /// Ten digits are more than a `u32` can hold.
    #[test]
    fn totp_with_ten_digits() {
        let mut i = test_item("DB");
        let uri = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=10";
        i.totp = Some(uri.to_owned().into());
        let code = i.read(&FieldSelector::Totp).unwrap();
        let code = code.expose_secret();
        assert_eq!(code.len(), 10);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn linked_fields_resolve_to_their_property() {
        let mut i = test_item("DB");
        i.custom.push(CustomField {
            name: "pw link".into(),
            value: String::new().into(),
            kind: FieldKind::Linked,
            linked: LinkedTarget::from_linked_id(101),
        });
        i.custom.push(CustomField {
            name: "dangling".into(),
            value: String::new().into(),
            kind: FieldKind::Linked,
            linked: LinkedTarget::from_linked_id(999),
        });
        i.custom.push(CustomField {
            name: "no notes".into(),
            value: String::new().into(),
            kind: FieldKind::Linked,
            linked: LinkedTarget::from_linked_id(100),
        });
        i.username = None;
        let r = |n: &str| {
            i.read(&FieldSelector::Custom(n.into())).map(|v| v.expose_secret().to_owned())
        };
        assert_eq!(r("pw link").unwrap(), "hunter2");
        assert!(matches!(r("dangling"), Err(BackendError::FieldUnavailable { .. })));
        assert!(matches!(
            r("no notes"),
            Err(BackendError::FieldUnavailable { reason: FieldUnavailableReason::Missing, .. })
        ));
        // `*` does not duplicate the property under the linked name
        assert!(!i.expand_all().contains(&FieldSelector::Custom("pw link".into())));
        let sum = i.summary();
        let d = sum.fields.iter().find(|f| f.label == "pw link").expect("descriptor");
        assert_eq!(d.linked_to.as_deref(), Some("password"));
        assert!(d.secret);
        assert!(sum.fields.iter().all(|f| f.label != "dangling"));
        assert!(i.meta().fields.iter().any(|f| f == "pw link"));
    }

    #[test]
    fn linked_ids_and_full_name() {
        for id in [100, 101, 300, 301, 302, 303, 304, 305] {
            assert!(LinkedTarget::from_linked_id(id).is_some(), "{id}");
        }
        for id in 400..=418 {
            assert!(LinkedTarget::from_linked_id(id).is_some(), "{id}");
        }
        assert!(LinkedTarget::from_linked_id(0).is_none());
        assert!(LinkedTarget::from_linked_id(306).is_none());
        let mut i = test_item("Person");
        i.kind = ItemKind::Identity;
        i.identity = vec![
            (IdentityField::FirstName, "Ada".to_owned().into()),
            (IdentityField::LastName, "Lovelace".to_owned().into()),
            (IdentityField::Ssn, "000-00-0000".to_owned().into()),
        ];
        i.custom.push(CustomField {
            name: "who".into(),
            value: String::new().into(),
            kind: FieldKind::Linked,
            linked: LinkedTarget::from_linked_id(418),
        });
        let r = |s: FieldSelector| i.read(&s).map(|v| v.expose_secret().to_owned());
        assert_eq!(r(FieldSelector::Custom("who".into())).unwrap(), "Ada Lovelace");
        assert_eq!(r(FieldSelector::Identity(IdentityField::FirstName)).unwrap(), "Ada");
        assert!(r(FieldSelector::Identity(IdentityField::City)).is_err());
        let sum = i.summary();
        let ssn = sum
            .fields
            .iter()
            .find(|f| f.selector == FieldSelector::Identity(IdentityField::Ssn))
            .unwrap();
        assert!(ssn.secret);
        assert!(i.meta().fields.iter().any(|f| f == "identity.first_name"));
    }

    #[test]
    fn card_selectors() {
        let mut i = test_item("Visa");
        i.kind = ItemKind::Card;
        i.card_number = Some("4111 1111 1111 1111".to_owned().into());
        i.card_brand = Some("Visa".into());
        i.card_exp_month = Some("07".into());
        i.card_exp_year = Some("2031".into());
        i.card_holder = Some("A Tester".into());
        let r = |s: FieldSelector| i.read(&s).map(|v| v.expose_secret().to_owned());
        assert_eq!(r(FieldSelector::CardBrand).unwrap(), "Visa");
        assert_eq!(r(FieldSelector::CardExpMonth).unwrap(), "07");
        assert_eq!(r(FieldSelector::CardExpYear).unwrap(), "2031");
        assert_eq!(r(FieldSelector::CardHolder).unwrap(), "A Tester");
        assert!(r(FieldSelector::CardCode).is_err());
        assert!(i.meta().fields.iter().any(|f| f == "card.number"));
    }

    #[test]
    fn expand_all_hides_agent_fields_and_dedups() {
        let i = test_item("DB");
        let all = i.read_many(&[FieldSelector::All, FieldSelector::Username]).unwrap();
        let sels: Vec<_> = all.iter().map(|(s, _)| s.to_string()).collect();
        assert_eq!(
            sels,
            ["username", "password", "totp", "uri", "uri[1]", "field:region", "field:api_secret"]
        );
        assert!(i.read_many(&[FieldSelector::Custom("AGENT_x".into())]).is_err());
    }

    #[test]
    fn summary_has_no_values_or_agent_fields() {
        let i = test_item("DB");
        let s = i.summary();
        let dbg = format!("{s:?} {i:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("agent_x") && !dbg.contains("s3"));
        assert!(s.fields.iter().any(|f| f.selector == FieldSelector::Password && f.secret));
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
            BackendError::FieldUnavailable { reason: FieldUnavailableReason::Empty, .. }
        ));
        assert_eq!(err.to_string(), "field \"username\" is empty");
        assert!(!i.expand_all().contains(&FieldSelector::Username));
        assert!(!i.summary().fields.iter().any(|f| f.selector == FieldSelector::Username));
        assert!(i.read_many(&[FieldSelector::All]).is_ok());
    }

    #[test]
    fn meta_fields_are_never_readable() {
        let mut i = test_item("DB");
        i.secret_ids = Some("x".into());
        i.inbox = Some("y".into());
        for n in ["sesa_secret_id", "SESA_INBOX"] {
            assert!(matches!(
                i.read_many(&[FieldSelector::Custom(n.into())]),
                Err(BackendError::Forbidden)
            ));
        }
        let all = i.read_many(&[FieldSelector::All]).unwrap();
        assert!(all.iter().all(|(s, _)| !s.to_string().contains("sesa_")));
        assert!(!format!("{:?}", i.summary()).contains("sesa_"));
    }

    fn new_item(
        sel: FieldSelector,
        kind: sesa_core::secret::NewItemKind,
    ) -> sesa_backend::CreateItem {
        sesa_backend::CreateItem {
            name: "sw1".into(),
            kind,
            username: Some("admin".into()),
            uris: vec![sesa_core::secret::UriSpec {
                uri: "https://sw1".into(),
                match_type: Some(sesa_core::secret::UriMatch::Host),
            }],
            notes: None,
            fields: vec![sesa_core::secret::CustomFieldSpec {
                name: "site".into(),
                value: "dc1".into(),
                kind: sesa_core::secret::CustomFieldKind::Text,
            }],
            secret_selector: sel,
            secret_value: "p4ss-dummy".to_owned().into(),
            meta: vec![("sesa_secret_id".into(), "x: password".into())],
            folder: None,
        }
    }

    fn view_of(i: &sesa_backend::CreateItem) -> CipherView {
        serde_json::from_value(new_view_json(i).unwrap()).unwrap()
    }

    #[test]
    fn new_view_for_an_ssh_key() {
        use sesa_core::secret::NewItemKind::SshKey;
        let mut i = new_item(FieldSelector::SshPrivateKey, SshKey);
        i.username = Some("ssh-ed25519 AAAA test".into());
        i.notes = Some("SHA256:dummy".into());
        i.uris.clear();
        i.meta.clear();
        i.fields.clear();
        let v = view_of(&i);
        assert_eq!(v.r#type, CipherType::SshKey);
        let k = v.ssh_key.as_ref().unwrap();
        assert_eq!(k.private_key, "p4ss-dummy");
        assert_eq!(k.public_key, "ssh-ed25519 AAAA test");
        assert!(v.login.is_none() && v.notes.is_none());
    }

    #[test]
    fn new_view_for_login_and_note() {
        use sesa_core::secret::NewItemKind::*;
        let v = view_of(&new_item(FieldSelector::Password, Login));
        let l = v.login.as_ref().unwrap();
        assert_eq!(l.password.as_deref(), Some("p4ss-dummy"));
        assert_eq!(l.username.as_deref(), Some("admin"));
        assert_eq!(l.uris.as_ref().unwrap().len(), 1);
        assert!(
            v.fields.as_ref().unwrap().iter().any(|f| f.name.as_deref() == Some("sesa_secret_id"))
        );
        let v = view_of(&new_item(FieldSelector::Custom("token".into()), SecureNote));
        assert!(v.login.is_none());
        let f = v.fields.unwrap();
        let t = f.iter().find(|f| f.name.as_deref() == Some("token")).unwrap();
        assert_eq!((t.r#type, t.value.as_deref()), (FieldType::Hidden, Some("p4ss-dummy")));
        // note + password is not possible; reserved names are refused
        assert!(new_view_json(&new_item(FieldSelector::Password, SecureNote)).is_err());
        assert!(matches!(
            new_view_json(&new_item(FieldSelector::Custom("agent_x".into()), Login)),
            Err(BackendError::Forbidden)
        ));
        let mut bad = new_item(FieldSelector::Password, Login);
        bad.meta = vec![("other".into(), "x".into())];
        assert!(matches!(new_view_json(&bad), Err(BackendError::Forbidden)));
    }

    #[test]
    fn password_and_hidden_field_history() {
        use sesa_core::secret::NewItemKind::Login;
        let orig = view_of(&new_item(FieldSelector::Password, Login));
        let mut v = orig.clone();
        assert!(!apply_secret(&mut v, &FieldSelector::Password, "p4ss-dummy").unwrap());
        assert!(apply_secret(&mut v, &FieldSelector::Password, "n3w").unwrap());
        apply_history(&mut v, &orig);
        let h = v.password_history.clone().unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].password, "p4ss-dummy");
        // hidden field created, then overwritten: history gets "name: old"
        let mut v2 = v.clone();
        let base = v.clone();
        assert!(apply_secret(&mut v2, &FieldSelector::Custom("tok".into()), "t1").unwrap());
        apply_history(&mut v2, &base);
        assert_eq!(v2.password_history.as_ref().unwrap().len(), 1, "creation adds no history");
        let base2 = v2.clone();
        assert!(apply_secret(&mut v2, &FieldSelector::Custom("tok".into()), "t2").unwrap());
        apply_history(&mut v2, &base2);
        let h = v2.password_history.unwrap();
        assert_eq!(h[0].password, "tok: t1");
        assert_eq!(h.len(), 2);
        // limited to five
        let mut v3 = base2;
        for i in 0..8 {
            let o = v3.clone();
            apply_secret(&mut v3, &FieldSelector::Password, &format!("pw{i}")).unwrap();
            apply_history(&mut v3, &o);
        }
        assert_eq!(v3.password_history.unwrap().len(), 5);
        // password on a note is unsupported
        let mut note = view_of(&new_item(
            FieldSelector::Custom("t".into()),
            sesa_core::secret::NewItemKind::SecureNote,
        ));
        assert!(apply_secret(&mut note, &FieldSelector::Password, "x").is_err());
    }

    #[test]
    fn update_and_proposal() {
        use sesa_core::secret::NewItemKind::Login;
        let mut v = view_of(&new_item(FieldSelector::Password, Login));
        let e = sesa_backend::UpdateItem {
            name: Some("sw1-admin".into()),
            notes: Some("n".into()),
            set_fields: vec![sesa_core::secret::CustomFieldSpec {
                name: "site".into(),
                value: "dc2".into(),
                kind: sesa_core::secret::CustomFieldKind::Text,
            }],
            ..Default::default()
        };
        assert!(apply_update(&mut v, &e).unwrap());
        assert!(!apply_update(&mut v, &e).unwrap());
        let p = proposal_of(&v);
        assert_eq!(p.name, "sw1-admin");
        assert_eq!(p.uris[0].match_type, Some(sesa_core::secret::UriMatch::Host));
        assert_eq!(p.fields.len(), 1, "meta and hidden fields are not part of a proposal");
        assert_eq!(p.fields[0].value, "dc2");
        assert!(!format!("{p:?}").contains("p4ss-dummy"));
    }

    #[test]
    fn scopes() {
        let mut i = test_item("O");
        let org = Uuid::new_v4();
        i.org_id = Some(org);
        i.org_name = Some("Team".into());
        i.collections = vec!["agents".into()];
        i.collection_ids = vec![Uuid::new_v4()];
        assert!(i.in_scope(&VaultScope::Org { org: "team".into(), collection: None }));
        assert!(i.in_scope(&VaultScope::Org {
            org: org.to_string(),
            collection: Some("AGENTS".into())
        }));
        assert!(!i.in_scope(&VaultScope::Org { org: "team".into(), collection: Some("x".into()) }));
        assert!(!i.in_scope(&VaultScope::Personal));
        assert_eq!(
            i.scope(),
            VaultScope::Org { org: "Team".into(), collection: Some("agents".into()) }
        );
    }
}
