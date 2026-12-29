//! Mappings from environment-style target names to field selectors.
//!
//! Grammar: see `docs/design/interfaces.md`.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use crate::selector::{FieldSelector, SelectorError};
use crate::serde_via_str;

/// Error building or parsing a mapping.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MappingError {
    /// No entries at all.
    #[error("empty mapping")]
    Empty,
    /// An empty entry between commas.
    #[error("empty mapping entry")]
    EmptyEntry,
    /// Not a valid environment variable name.
    #[error("invalid target name `{0}` (expected [A-Za-z_][A-Za-z0-9_]*)")]
    BadTarget(String),
    /// Two entries share a target.
    #[error("duplicate target `{0}`")]
    DuplicateTarget(String),
    /// A bare selector without a prefix to derive the target from.
    #[error("entry `{0}` has no target and no prefix was given")]
    NeedsPrefix(String),
    /// Invalid selector.
    #[error(transparent)]
    Selector(#[from] SelectorError),
}

/// Validated environment variable name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnvName(String);

impl EnvName {
    /// Validates an environment variable name.
    ///
    /// # Errors
    ///
    /// Not a valid name.
    pub fn new(s: &str) -> Result<Self, MappingError> {
        let mut c = s.chars();
        let ok = c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
            && c.all(|x| x.is_ascii_alphanumeric() || x == '_');
        if ok { Ok(Self(s.to_owned())) } else { Err(MappingError::BadTarget(s.to_owned())) }
    }
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EnvName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl FromStr for EnvName {
    type Err = MappingError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}
serde_via_str!(EnvName);

/// One `TARGET=selector` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingEntry {
    /// Environment variable to set.
    pub target: EnvName,
    /// Field that fills it.
    pub selector: FieldSelector,
}

/// Ordered list of entries with unique targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping(Vec<MappingEntry>);

/// Slugifies for environment names: uppercase, non-alphanumerics become `_`, runs collapse,
/// edges are trimmed, and a leading digit gets a `_` prefix. May return an empty string.
#[must_use]
pub fn env_slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let t = out.trim_matches('_');
    if t.starts_with(|c: char| c.is_ascii_digit()) { format!("_{t}") } else { t.to_owned() }
}

/// Conventional environment variable suffix for the attachment `file_name`, derived from its
/// stem and extension: `client.pem` -> `CLIENT_CERT_FILE`, `tls.key` -> `TLS_KEY_FILE`,
/// `kubeconfig.yaml` -> `KUBECONFIG`, `id_ed25519` -> `ID_ED25519_SSH_KEY_FILE`, anything
/// else `<NAME>_FILE`. Used for suggestions only; the user can rename the target.
#[must_use]
pub fn attachment_target_suffix(file_name: &str) -> String {
    let lower = file_name.to_ascii_lowercase();
    let (stem, ext) = match lower.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_owned(), e.to_owned()),
        _ => (lower.clone(), String::new()),
    };
    if lower.contains("kubeconfig") || lower.contains("kube.config") {
        return "KUBECONFIG".into();
    }
    let slug = env_slug(&stem);
    let kind = match ext.as_str() {
        "pem" | "crt" | "cer" | "der" | "cert" => {
            if stem.contains("key") {
                "KEY_FILE"
            } else {
                "CERT_FILE"
            }
        }
        "key" => "KEY_FILE",
        "p12" | "pfx" => "PKCS12_FILE",
        "ppk" => "SSH_KEY_FILE",
        "gpg" | "asc" | "pgp" => "GPG_FILE",
        "" if stem.starts_with("id_") => "SSH_KEY_FILE",
        _ => "FILE",
    };
    if slug.is_empty() {
        return kind.to_owned();
    }
    // `cert.pem` -> CERT_FILE, not CERT_CERT_FILE
    if kind.starts_with(&slug) {
        return kind.to_owned();
    }
    format!("{slug}_{kind}")
}

/// Target suffix for a selector.
fn suffix(sel: &FieldSelector) -> String {
    match sel {
        FieldSelector::Username => "USER".into(),
        FieldSelector::Password => "PASS".into(),
        FieldSelector::Totp => "TOTP".into(),
        FieldSelector::Notes => "NOTES".into(),
        FieldSelector::Uri(0) => "URI".into(),
        FieldSelector::Uri(n) => format!("URI_{n}"),
        FieldSelector::Custom(n) => env_slug(n),
        FieldSelector::Attachment(n) => attachment_target_suffix(n),
        FieldSelector::AttachmentId(i) => format!("FILE_{}", env_slug(i)),
        FieldSelector::SshPrivateKey => "SSH_PRIVATE_KEY".into(),
        FieldSelector::SshPublicKey => "SSH_PUBLIC_KEY".into(),
        FieldSelector::SshSign => "SSH_SIGN".into(),
        FieldSelector::Passkey => "PASSKEY".into(),
        FieldSelector::CardNumber => "CARD_NUMBER".into(),
        FieldSelector::CardCode => "CARD_CODE".into(),
        FieldSelector::CardExpiry => "CARD_EXPIRY".into(),
        FieldSelector::CardHolder => "CARD_HOLDER".into(),
        FieldSelector::CardBrand => "CARD_BRAND".into(),
        FieldSelector::CardExpMonth => "CARD_EXP_MONTH".into(),
        FieldSelector::CardExpYear => "CARD_EXP_YEAR".into(),
        FieldSelector::Identity(i) => format!("IDENTITY_{}", i.name().to_ascii_uppercase()),
        FieldSelector::All => String::new(),
    }
}

/// Derives the conventional target name for `selector` below `prefix`.
/// For `All` the target is the prefix itself (the bundle name).
///
/// # Errors
///
/// The derived name is not a valid variable name.
pub fn auto_target(prefix: &str, selector: &FieldSelector) -> Result<EnvName, MappingError> {
    let p = env_slug(prefix);
    let s = suffix(selector);
    let joined = match (p.is_empty(), s.is_empty()) {
        (_, true) => p,
        (true, false) => s,
        (false, false) => format!("{p}_{s}"),
    };
    EnvName::new(&joined)
}

impl Mapping {
    /// Builds a mapping, rejecting duplicate targets and empty input.
    ///
    /// # Errors
    ///
    /// Duplicate targets or no entries.
    pub fn new(entries: Vec<MappingEntry>) -> Result<Self, MappingError> {
        if entries.is_empty() {
            return Err(MappingError::Empty);
        }
        let mut seen = HashSet::new();
        for e in &entries {
            if !seen.insert(e.target.as_str()) {
                return Err(MappingError::DuplicateTarget(e.target.to_string()));
            }
        }
        Ok(Self(entries))
    }

    /// Entries in order.
    #[must_use]
    pub fn entries(&self) -> &[MappingEntry] {
        &self.0
    }

    /// Selected fields in order.
    pub fn selectors(&self) -> impl Iterator<Item = &FieldSelector> {
        self.0.iter().map(|e| &e.selector)
    }

    /// True if any entry names a reserved `agent_*` field.
    pub fn touches_agent_field(&self) -> bool {
        self.selectors().any(FieldSelector::touches_agent_field)
    }

    /// Parses a mapping; bare selectors get targets derived from `prefix`.
    ///
    /// # Errors
    ///
    /// An invalid entry, a duplicate target or a missing prefix.
    pub fn parse_with_prefix(s: &str, prefix: Option<&str>) -> Result<Self, MappingError> {
        if s.trim().is_empty() {
            return Err(MappingError::Empty);
        }
        let mut entries = Vec::new();
        for raw in split_commas(s) {
            let raw = raw.trim();
            if raw.is_empty() {
                return Err(MappingError::EmptyEntry);
            }
            let (target, sel) = match find_top_level(raw, '=') {
                Some(i) => (Some(raw[..i].trim()), &raw[i + 1..]),
                None => (None, raw),
            };
            let selector: FieldSelector = sel.parse()?;
            let target = match target {
                Some(t) => EnvName::new(t)?,
                None => auto_target(
                    prefix.ok_or_else(|| MappingError::NeedsPrefix(raw.to_owned()))?,
                    &selector,
                )?,
            };
            entries.push(MappingEntry { target, selector });
        }
        Self::new(entries)
    }

    /// True if every selector of `other` is granted by `self`. Targets are ignored.
    /// `All` covers everything except `agent_*` fields, which are never covered.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        let has_all = self.selectors().any(|s| *s == FieldSelector::All);
        other.selectors().all(|want| {
            !want.touches_agent_field()
                // `*` never covers attachments or passkeys: they must be granted by name.
                && ((has_all && !want.is_attachment() && *want != FieldSelector::Passkey)
                    || self.selectors().any(|h| {
                        h == want
                            // Access to the private key includes signing with it.
                            || (*want == FieldSelector::SshSign
                                && *h == FieldSelector::SshPrivateKey)
                    }))
        })
    }
}

/// One wanted target of an item-less request: the environment variable name and, optionally,
/// the field the agent suggests for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSpec {
    /// Environment variable name.
    pub target: EnvName,
    /// Field suggested by the agent.
    pub selector: Option<FieldSelector>,
}

/// Parses the targets of an item-less request: comma separated `NAME` or `NAME=selector`
/// entries (`DB_USER,DB_PASS=password`). Targets must be unique; the list must not be empty.
///
/// # Errors
///
/// An empty list, a duplicate or an invalid entry.
pub fn parse_targets(s: &str) -> Result<Vec<TargetSpec>, MappingError> {
    if s.trim().is_empty() {
        return Err(MappingError::Empty);
    }
    let mut out: Vec<TargetSpec> = Vec::new();
    for raw in split_commas(s) {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(MappingError::EmptyEntry);
        }
        let (name, sel) = match find_top_level(raw, '=') {
            Some(i) => (raw[..i].trim(), Some(raw[i + 1..].trim())),
            None => (raw, None),
        };
        let target = EnvName::new(name)?;
        if out.iter().any(|t| t.target == target) {
            return Err(MappingError::DuplicateTarget(target.to_string()));
        }
        let selector =
            sel.filter(|x| !x.is_empty()).map(str::parse::<FieldSelector>).transpose()?;
        out.push(TargetSpec { target, selector });
    }
    Ok(out)
}

/// Position of the first `sep` outside double quotes (backslash escapes inside quotes).
fn find_top_level(s: &str, sep: char) -> Option<usize> {
    let (mut in_q, mut esc) = (false, false);
    for (i, c) in s.char_indices() {
        if in_q {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_q = false;
            }
        } else if c == '"' {
            in_q = true;
        } else if c == sep {
            return Some(i);
        }
    }
    None
}

/// Splits at commas outside double quotes.
fn split_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = find_top_level(rest, ',') {
        out.push(&rest[..i]);
        rest = &rest[i + 1..];
    }
    out.push(rest);
    out
}

impl fmt::Display for Mapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}={}", e.target, e.selector)?;
        }
        Ok(())
    }
}

impl FromStr for Mapping {
    type Err = MappingError;
    /// Parses a mapping where every entry has an explicit target.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_with_prefix(s, None)
    }
}
serde_via_str!(Mapping);

/// Suggests a mapping by convention for the field picker (`--auto`).
/// `All` and `agent_*` fields are skipped; target collisions get a numeric suffix.
/// Returns `None` if nothing remains.
#[must_use]
pub fn suggest_mapping(prefix: &str, available: &[FieldSelector]) -> Option<Mapping> {
    let mut used = HashSet::new();
    let mut entries = Vec::new();
    for sel in available {
        if *sel == FieldSelector::All || sel.touches_agent_field() {
            continue;
        }
        let Ok(base) = auto_target(prefix, sel) else {
            continue;
        };
        let mut name = base.as_str().to_owned();
        let mut n = 2;
        while !used.insert(name.clone()) {
            name = format!("{}_{n}", base.as_str());
            n += 1;
        }
        let Ok(target) = EnvName::new(&name) else {
            continue;
        };
        entries.push(MappingEntry { target, selector: sel.clone() });
    }
    Mapping::new(entries).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn attachment_target_suggestions() {
        use super::attachment_target_suffix as t;
        assert_eq!(t("client.pem"), "CLIENT_CERT_FILE");
        assert_eq!(t("cert.pem"), "CERT_FILE");
        assert_eq!(t("tls.key"), "TLS_KEY_FILE");
        assert_eq!(t("server-key.pem"), "SERVER_KEY_KEY_FILE");
        assert_eq!(t("bundle.p12"), "BUNDLE_PKCS12_FILE");
        assert_eq!(t("my.kubeconfig"), "KUBECONFIG");
        assert_eq!(t("id_ed25519"), "ID_ED25519_SSH_KEY_FILE");
        assert_eq!(t("notes.txt"), "NOTES_FILE");
        assert_eq!(
            auto_target("prod", &FieldSelector::Attachment("client.pem".into())).unwrap().as_str(),
            "PROD_CLIENT_CERT_FILE"
        );
    }

    #[test]
    fn star_never_covers_attachments() {
        let all = Mapping::parse_with_prefix("A=*", None).unwrap();
        let att = Mapping::parse_with_prefix("F=attachment:x.pem", None).unwrap();
        let pw = Mapping::parse_with_prefix("P=password", None).unwrap();
        assert!(all.covers(&pw));
        assert!(!all.covers(&att));
        assert!(att.covers(&att));
        let both = Mapping::parse_with_prefix("A=*,F=attachment:x.pem", None).unwrap();
        assert!(both.covers(&att) && both.covers(&pw));
    }

    #[test]
    fn itemless_targets() {
        let t = parse_targets("DB_USER, DB_PASS=password,TOK=field:api key").unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(t[0].target.as_str(), "DB_USER");
        assert_eq!(t[0].selector, None);
        assert_eq!(t[1].selector, Some(FieldSelector::Password));
        assert!(matches!(t[2].selector, Some(FieldSelector::Custom(_))));
        assert!(parse_targets("").is_err());
        assert!(parse_targets("A,,B").is_err());
        assert!(parse_targets("A,A").is_err());
        assert!(parse_targets("1A").is_err());
        assert!(parse_targets("A=nonsense:x").is_err());
        // an empty selector is just no hint
        assert_eq!(parse_targets("A=").unwrap()[0].selector, None);
    }

    use super::*;
    use crate::selector::IdentityField;
    use FieldSelector::*;

    fn m(s: &str) -> Mapping {
        s.parse().unwrap()
    }

    #[test]
    fn parse_explicit_and_whitespace() {
        let x = m(" DB_USER = username ,DB_PASS=password,  K=field:\"a,b=c\" ");
        assert_eq!(x.entries().len(), 3);
        assert_eq!(x.entries()[2].selector, Custom("a,b=c".into()));
        assert_eq!(m(&x.to_string()), x);
    }

    #[test]
    fn parse_bare_uses_prefix() {
        let x = Mapping::parse_with_prefix(
            "username, password, uri[2], field:api key, X=totp",
            Some("My DB"),
        )
        .unwrap();
        let t: Vec<_> = x.entries().iter().map(|e| e.target.as_str()).collect();
        assert_eq!(t, ["MY_DB_USER", "MY_DB_PASS", "MY_DB_URI_2", "MY_DB_API_KEY", "X"]);
        assert_eq!(
            Mapping::parse_with_prefix("password", None).unwrap_err(),
            MappingError::NeedsPrefix("password".into())
        );
        let all = Mapping::parse_with_prefix("*", Some("db")).unwrap();
        assert_eq!(all.entries()[0].target.as_str(), "DB");
    }

    #[test]
    fn parse_errors() {
        for bad in [
            "",
            " ",
            "A=password,",
            ",A=password",
            "A=password,A=username",
            "1A=password",
            "A-B=password",
            "A=nope",
            "A=",
            "=password",
        ] {
            assert!(bad.parse::<Mapping>().is_err(), "{bad}");
        }
    }

    #[test]
    fn auto_target_table() {
        for (p, s, want) in [
            ("db", Username, "DB_USER"),
            ("db", Password, "DB_PASS"),
            ("db", Totp, "DB_TOTP"),
            ("db", Notes, "DB_NOTES"),
            ("db", Uri(0), "DB_URI"),
            ("db", Uri(1), "DB_URI_1"),
            ("db-prod", Custom("api.key".into()), "DB_PROD_API_KEY"),
            ("db", SshPrivateKey, "DB_SSH_PRIVATE_KEY"),
            ("db", SshPublicKey, "DB_SSH_PUBLIC_KEY"),
            ("db", CardNumber, "DB_CARD_NUMBER"),
            ("db", CardCode, "DB_CARD_CODE"),
            ("db", CardExpiry, "DB_CARD_EXPIRY"),
            ("db", CardHolder, "DB_CARD_HOLDER"),
            ("db", CardExpMonth, "DB_CARD_EXP_MONTH"),
            ("db", Identity(IdentityField::FirstName), "DB_IDENTITY_FIRST_NAME"),
            ("1pw", Password, "_1PW_PASS"),
            ("", Password, "PASS"),
        ] {
            assert_eq!(auto_target(p, &s).unwrap().as_str(), want);
        }
    }

    #[test]
    fn suggest_skips_and_dedupes() {
        let s = suggest_mapping(
            "gh",
            &[
                Username,
                Password,
                Custom("agent_x_1".into()),
                All,
                Custom("a b".into()),
                Custom("a_b".into()),
            ],
        )
        .unwrap();
        assert_eq!(
            s.to_string(),
            "GH_USER=username, GH_PASS=password, GH_A_B=field:\"a b\", GH_A_B_2=field:a_b"
        );
        assert!(suggest_mapping("x", &[All]).is_none());
    }

    #[test]
    fn covers_table() {
        for (have, want, expect) in [
            ("A=password,B=username", "X=password", true),
            ("A=password", "X=password,Y=username", false),
            ("A=*", "X=password,Y=field:foo", true),
            ("A=*", "X=field:agent_x_1", false),
            ("A=field:agent_x_1", "X=field:agent_x_1", false),
            ("A=password", "X=*", false),
            ("A=*", "X=*", true),
            ("A=uri", "X=uri[0]", true),
            ("A=uri[1]", "X=uri", false),
        ] {
            assert_eq!(m(have).covers(&m(want)), expect, "{have} covers {want}");
        }
    }

    #[test]
    fn agent_field_detection() {
        assert!(m("A=field:agent_x").touches_agent_field());
        assert!(!m("A=password").touches_agent_field());
    }

    #[test]
    fn serde_string() {
        let x = m("A=password");
        assert_eq!(serde_json::to_string(&x).unwrap(), "\"A=password\"");
        assert_eq!(serde_json::from_str::<Mapping>("\"A=password\"").unwrap(), x);
    }
}
