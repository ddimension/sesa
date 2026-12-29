//! Field selectors: which field of an item is requested.

use std::fmt;
use std::str::FromStr;

use crate::{GRANT_FIELD_PREFIX, serde_via_str};

/// Selection of one field (or all fields) of a vault item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FieldSelector {
    /// Login user name.
    Username,
    /// Login password.
    Password,
    /// Current TOTP code.
    Totp,
    /// Item notes.
    Notes,
    /// URI by index; `uri` is `Uri(0)`.
    Uri(usize),
    /// Custom field by name (`field:<name>`).
    Custom(String),
    /// Private key of an SSH key item.
    SshPrivateKey,
    /// Public key of an SSH key item.
    SshPublicKey,
    /// Signing with the SSH key through the ssh-agent (never returns key material).
    SshSign,
    /// The passkey of a login item: only used to compute WebAuthn responses inside the daemon
    /// (ADR 0046), never read or returned.
    Passkey,
    /// Card number.
    CardNumber,
    /// Card security code.
    CardCode,
    /// `MM/YYYY` (combination of month and year).
    CardExpiry,
    /// Name on the card (`card.cardholder`; `card.holder` is accepted as an alias).
    CardHolder,
    /// Card brand.
    CardBrand,
    /// Expiry month.
    CardExpMonth,
    /// Expiry year.
    CardExpYear,
    /// Property of an identity item (`identity.<name>`).
    Identity(IdentityField),
    /// Attachment of the item by file name (`attachment:<file name>`).
    Attachment(String),
    /// Attachment of the item by its Vaultwarden attachment id (`attachment#<id>`).
    AttachmentId(String),
    /// `*`: everything except `agent_*` fields (and except attachments).
    All,
}

/// Properties of an identity item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityField {
    /// Salutation.
    Title,
    /// Given name.
    FirstName,
    /// Middle name.
    MiddleName,
    /// Family name.
    LastName,
    /// First address line.
    Address1,
    /// Second address line.
    Address2,
    /// Third address line.
    Address3,
    /// City.
    City,
    /// State or province.
    State,
    /// Postal code.
    PostalCode,
    /// Country.
    Country,
    /// Company name.
    Company,
    /// Email address.
    Email,
    /// Phone number.
    Phone,
    /// Social security number.
    Ssn,
    /// User name of the identity.
    Username,
    /// Passport number.
    PassportNumber,
    /// Driver license number.
    LicenseNumber,
}

impl IdentityField {
    /// Every identity property.
    pub const ALL: [Self; 18] = [
        Self::Title,
        Self::FirstName,
        Self::MiddleName,
        Self::LastName,
        Self::Address1,
        Self::Address2,
        Self::Address3,
        Self::City,
        Self::State,
        Self::PostalCode,
        Self::Country,
        Self::Company,
        Self::Email,
        Self::Phone,
        Self::Ssn,
        Self::Username,
        Self::PassportNumber,
        Self::LicenseNumber,
    ];

    /// Name after `identity.`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::FirstName => "first_name",
            Self::MiddleName => "middle_name",
            Self::LastName => "last_name",
            Self::Address1 => "address1",
            Self::Address2 => "address2",
            Self::Address3 => "address3",
            Self::City => "city",
            Self::State => "state",
            Self::PostalCode => "postal_code",
            Self::Country => "country",
            Self::Company => "company",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Ssn => "ssn",
            Self::Username => "username",
            Self::PassportNumber => "passport_number",
            Self::LicenseNumber => "license_number",
        }
    }

    /// Parses an `identity.<name>` property name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == s)
    }

    /// Human label for pickers.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Title => "Title",
            Self::FirstName => "First name",
            Self::MiddleName => "Middle name",
            Self::LastName => "Last name",
            Self::Address1 => "Address 1",
            Self::Address2 => "Address 2",
            Self::Address3 => "Address 3",
            Self::City => "City",
            Self::State => "State / province",
            Self::PostalCode => "ZIP / postal code",
            Self::Country => "Country",
            Self::Company => "Company",
            Self::Email => "Email",
            Self::Phone => "Phone",
            Self::Ssn => "Social security number",
            Self::Username => "Username",
            Self::PassportNumber => "Passport number",
            Self::LicenseNumber => "License number",
        }
    }

    /// Values that are sensitive (hidden in pickers by default).
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Ssn | Self::PassportNumber | Self::LicenseNumber)
    }
}

/// Error parsing a selector.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    /// Not a known selector.
    #[error("unknown selector `{0}`")]
    Unknown(String),
    /// URI index that is not a number.
    #[error("invalid uri index in `{0}`")]
    BadIndex(String),
    /// Custom field selector without a name.
    #[error("empty custom field name")]
    EmptyName,
    /// Unbalanced quoting.
    #[error("malformed quoted field name `{0}`")]
    BadQuote(String),
}

impl FieldSelector {
    /// True for custom field names reserved for grant mirror fields (`agent_*`).
    /// Such fields are never served to agents. The check is case-insensitive.
    #[must_use]
    pub fn is_agent_field(name: &str) -> bool {
        name.len() >= GRANT_FIELD_PREFIX.len()
            && name[..GRANT_FIELD_PREFIX.len()].eq_ignore_ascii_case(GRANT_FIELD_PREFIX)
    }

    /// True for `attachment:<name>` and `attachment#<id>`.
    #[must_use]
    pub const fn is_attachment(&self) -> bool {
        matches!(self, Self::Attachment(_) | Self::AttachmentId(_))
    }

    /// True if this selector names a reserved `agent_*` field.
    #[must_use]
    pub fn touches_agent_field(&self) -> bool {
        matches!(self, Self::Custom(n) if Self::is_agent_field(n) || crate::secret::is_meta_field(n))
    }
}

/// Writes a field name, quoted where needed to parse back.
fn write_name(f: &mut fmt::Formatter<'_>, n: &str) -> fmt::Result {
    if is_plain_name(n) {
        return f.write_str(n);
    }
    f.write_str("\"")?;
    for c in n.chars() {
        if matches!(c, '"' | '\\') {
            f.write_str("\\")?;
        }
        write!(f, "{c}")?;
    }
    f.write_str("\"")
}

/// True if the name needs no quoting.
fn is_plain_name(n: &str) -> bool {
    !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

impl fmt::Display for FieldSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Username => f.write_str("username"),
            Self::Password => f.write_str("password"),
            Self::Totp => f.write_str("totp"),
            Self::Notes => f.write_str("notes"),
            Self::Uri(0) => f.write_str("uri"),
            Self::Uri(n) => write!(f, "uri[{n}]"),
            Self::Custom(n) if is_plain_name(n) => write!(f, "field:{n}"),
            Self::Custom(n) => {
                f.write_str("field:\"")?;
                for c in n.chars() {
                    if matches!(c, '"' | '\\') {
                        f.write_str("\\")?;
                    }
                    write!(f, "{c}")?;
                }
                f.write_str("\"")
            }
            Self::Attachment(n) => {
                f.write_str("attachment:")?;
                write_name(f, n)
            }
            Self::AttachmentId(i) => write!(f, "attachment#{i}"),
            Self::SshPrivateKey => f.write_str("ssh.private_key"),
            Self::SshPublicKey => f.write_str("ssh.public_key"),
            Self::SshSign => f.write_str("ssh.sign"),
            Self::Passkey => f.write_str("passkey"),
            Self::CardNumber => f.write_str("card.number"),
            Self::CardCode => f.write_str("card.code"),
            Self::CardExpiry => f.write_str("card.expiry"),
            Self::CardHolder => f.write_str("card.cardholder"),
            Self::CardBrand => f.write_str("card.brand"),
            Self::CardExpMonth => f.write_str("card.exp_month"),
            Self::CardExpYear => f.write_str("card.exp_year"),
            Self::Identity(i) => write!(f, "identity.{}", i.name()),
            Self::All => f.write_str("*"),
        }
    }
}

/// Parses a quoted string starting at `s` (which must start with `"`); returns the content.
fn unquote(s: &str) -> Result<String, SelectorError> {
    let bad = || SelectorError::BadQuote(s.to_owned());
    let mut chars = s.strip_prefix('"').ok_or_else(bad)?.chars();
    let mut out = String::new();
    loop {
        match chars.next().ok_or_else(bad)? {
            '"' => {
                return if chars.next().is_none() { Ok(out) } else { Err(bad()) };
            }
            '\\' => out.push(chars.next().ok_or_else(bad)?),
            c => out.push(c),
        }
    }
}

impl FromStr for FieldSelector {
    type Err = SelectorError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("field:") {
            let name = if rest.starts_with('"') { unquote(rest)? } else { rest.to_owned() };
            return if name.is_empty() {
                Err(SelectorError::EmptyName)
            } else {
                Ok(Self::Custom(name))
            };
        }
        if let Some(rest) = s.strip_prefix("attachment:") {
            let name = if rest.starts_with('"') { unquote(rest)? } else { rest.to_owned() };
            return if name.is_empty() {
                Err(SelectorError::EmptyName)
            } else {
                Ok(Self::Attachment(name))
            };
        }
        if let Some(rest) = s.strip_prefix("attachment#") {
            return if rest.is_empty() {
                Err(SelectorError::EmptyName)
            } else {
                Ok(Self::AttachmentId(rest.to_owned()))
            };
        }
        if let Some(rest) = s.strip_prefix("uri[") {
            let idx =
                rest.strip_suffix(']').ok_or_else(|| SelectorError::BadIndex(s.to_owned()))?;
            let n = idx.parse().map_err(|_| SelectorError::BadIndex(s.to_owned()))?;
            return Ok(Self::Uri(n));
        }
        if let Some(i) = s.strip_prefix("identity.") {
            return IdentityField::parse(i)
                .map(Self::Identity)
                .ok_or_else(|| SelectorError::Unknown(s.to_owned()));
        }
        Ok(match s {
            "username" => Self::Username,
            "password" => Self::Password,
            "totp" => Self::Totp,
            "notes" => Self::Notes,
            "uri" => Self::Uri(0),
            "ssh.private_key" => Self::SshPrivateKey,
            "ssh.public_key" => Self::SshPublicKey,
            "ssh.sign" => Self::SshSign,
            "passkey" => Self::Passkey,
            "card.number" => Self::CardNumber,
            "card.code" => Self::CardCode,
            "card.expiry" => Self::CardExpiry,
            "card.cardholder" | "card.holder" => Self::CardHolder,
            "card.brand" => Self::CardBrand,
            "card.exp_month" => Self::CardExpMonth,
            "card.exp_year" => Self::CardExpYear,
            "*" => Self::All,
            other => return Err(SelectorError::Unknown(other.to_owned())),
        })
    }
}

serde_via_str!(FieldSelector);

#[cfg(test)]
mod tests {
    use super::*;
    use FieldSelector::*;

    #[test]
    fn card_and_identity_forms() {
        assert_eq!("card.holder".parse::<FieldSelector>().unwrap(), CardHolder);
        assert_eq!(CardHolder.to_string(), "card.cardholder");
        for f in IdentityField::ALL {
            let t = format!("identity.{}", f.name());
            assert_eq!(t.parse::<FieldSelector>().unwrap(), Identity(f), "{t}");
        }
        assert!("identity.shoe_size".parse::<FieldSelector>().is_err());
        assert!("identity.".parse::<FieldSelector>().is_err());
        assert_eq!("card.exp_month".parse::<FieldSelector>().unwrap(), CardExpMonth);
    }

    #[test]
    fn roundtrip_table() {
        let all = [
            Username,
            Password,
            Totp,
            Notes,
            Uri(0),
            Uri(3),
            Custom("api_key".into()),
            Custom("with space".into()),
            Custom("a,b=c".into()),
            Custom("q\"uote\\".into()),
            Attachment("id_rsa.pem".into()),
            Attachment("my file.pem".into()),
            Attachment("a,b\"c".into()),
            AttachmentId("0a1b-2c".into()),
            SshPrivateKey,
            SshPublicKey,
            SshSign,
            Passkey,
            CardNumber,
            CardCode,
            CardExpiry,
            CardHolder,
            CardBrand,
            CardExpMonth,
            CardExpYear,
            Identity(IdentityField::FirstName),
            Identity(IdentityField::PassportNumber),
            All,
        ];
        for s in all {
            let text = s.to_string();
            assert_eq!(text.parse::<FieldSelector>().unwrap(), s, "{text}");
        }
    }

    #[test]
    fn display_forms() {
        assert_eq!(Uri(0).to_string(), "uri");
        assert_eq!(Uri(2).to_string(), "uri[2]");
        assert_eq!(Custom("x y".into()).to_string(), "field:\"x y\"");
        assert_eq!("uri[0]".parse::<FieldSelector>().unwrap(), Uri(0));
    }

    #[test]
    fn parse_errors() {
        for bad in
            ["", "pass", "uri[x]", "uri[1", "field:", "field:\"\"", "field:\"abc", "field:\"a\"b"]
        {
            assert!(bad.parse::<FieldSelector>().is_err(), "{bad}");
        }
    }

    #[test]
    fn agent_fields() {
        assert!(FieldSelector::is_agent_field("agent_x_1"));
        assert!(FieldSelector::is_agent_field("AGENT_x"));
        assert!(!FieldSelector::is_agent_field("agent"));
        assert!(!FieldSelector::is_agent_field("my_agent_x"));
        assert!(Custom("agent_a".into()).touches_agent_field());
        assert!(!Password.touches_agent_field());
    }

    #[test]
    fn attachment_forms() {
        assert_eq!(
            "attachment:id_rsa.pem".parse::<FieldSelector>().unwrap(),
            Attachment("id_rsa.pem".into())
        );
        assert_eq!("attachment#abc".parse::<FieldSelector>().unwrap(), AttachmentId("abc".into()));
        assert_eq!(Attachment("my file".into()).to_string(), "attachment:\"my file\"");
        assert!("attachment:".parse::<FieldSelector>().is_err());
        assert!("attachment#".parse::<FieldSelector>().is_err());
        assert!(Attachment("x".into()).is_attachment());
        assert!(!Password.is_attachment());
    }

    #[test]
    fn serde_string() {
        assert_eq!(serde_json::to_string(&Uri(1)).unwrap(), "\"uri[1]\"");
        assert_eq!(serde_json::from_str::<FieldSelector>("\"*\"").unwrap(), All);
    }
}
