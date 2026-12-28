//! Per-item policy stored in the vault item (`sesa_policy`, I1, ADR 0020) and validation of
//! folder / collection names created while placing.
//!
//! `sesa_policy` is a text custom field in the `format: sesa/1` line format. Unknown keys are
//! preserved when sesa rewrites it; an unknown format major version makes the field unreadable
//! (it is then ignored and never rewritten).

use serde::{Deserialize, Serialize};

use crate::grant_field::{FORMAT_VALUE, TextFormat, text_format};

/// Name of the sesa-managed custom field that holds the item policy.
pub const POLICY_FIELD: &str = "sesa_policy";

/// Longest accepted folder / collection name (characters, nested `Parent/Child` included).
pub const MAX_CONTAINER_NAME: usize = 200;

/// When an item needs a confirmation although a live grant covers the request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmMode {
    /// No extra confirmation (default).
    #[default]
    Off,
    /// Every use needs a fresh confirmation.
    Always,
}

impl ConfirmMode {
    /// Spelling in the policy field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Always => "always",
        }
    }
}

impl std::str::FromStr for ConfirmMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "never" => Ok(Self::Off),
            "always" | "on" => Ok(Self::Always),
            other => Err(format!("unknown confirm mode `{other}` (use always|off)")),
        }
    }
}

impl std::fmt::Display for ConfirmMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a use needs a confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmReason {
    /// The item carries `sesa_policy` with `confirm: always`.
    ItemPolicy,
    /// The grant has `confirm_each_use`.
    GrantFlag,
}

impl ConfirmReason {
    /// Name used in prompts and audit.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ItemPolicy => "item_policy",
            Self::GrantFlag => "grant_flag",
        }
    }
}

/// Parsed `sesa_policy` field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemPolicy {
    /// Confirmation requirement.
    pub confirm: ConfirmMode,
    /// Unknown `key: value` lines (added by a human), preserved in order.
    pub extra: Vec<(String, String)>,
}

/// Keeps a value on one line so it cannot inject further keys.
fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_owned()
}

impl ItemPolicy {
    /// True if the policy equals the default (nothing to store).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.confirm == ConfirmMode::Off && self.extra.is_empty()
    }

    /// Lenient parse. `None` for an unknown format major version (unreadable: ignore, never
    /// rewrite). An unreadable `confirm` value counts as `always` (fail closed).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if matches!(text_format(text), TextFormat::Unsupported(_)) {
            return None;
        }
        let mut p = Self::default();
        for l in text.lines() {
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "format" | "" => {}
                "confirm" => p.confirm = v.parse().unwrap_or(ConfirmMode::Always),
                _ => p.extra.push((k.to_owned(), v.to_owned())),
            }
        }
        Some(p)
    }

    /// Text of the field.
    #[must_use]
    pub fn render(&self) -> String {
        let mut v: Vec<(String, String)> = vec![("format".into(), FORMAT_VALUE.into())];
        if self.confirm != ConfirmMode::Off {
            v.push(("confirm".into(), self.confirm.as_str().into()));
        }
        v.extend(self.extra.iter().cloned());
        v.into_iter()
            .map(|(k, x)| format!("{}: {}", one_line(&k), one_line(&x)))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Validates the name of a folder or collection to create: not empty, no leading or trailing
/// `/` (also not around a segment), no `//`, no control characters, at most
/// [`MAX_CONTAINER_NAME`] characters. Returns the trimmed name.
///
/// # Errors
///
/// An empty, too long or malformed name.
pub fn validate_container_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("the name must not be empty".into());
    }
    if n.chars().count() > MAX_CONTAINER_NAME {
        return Err(format!("the name is too long (at most {MAX_CONTAINER_NAME} characters)"));
    }
    if n.chars().any(char::is_control) {
        return Err("the name must not contain control characters".into());
    }
    if n.starts_with('/') || n.ends_with('/') {
        return Err("the name must not start or end with `/`".into());
    }
    if n.contains("//") {
        return Err("the name must not contain `//`".into());
    }
    if n.split('/').any(|s| s.trim().is_empty()) {
        return Err("the name must not contain an empty path segment".into());
    }
    Ok(n.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_roundtrip_and_unknown_keys() {
        let p = ItemPolicy::parse("format: sesa/1\nconfirm: always\nnote: keep me").unwrap();
        assert_eq!(p.confirm, ConfirmMode::Always);
        assert_eq!(p.extra, vec![("note".into(), "keep me".into())]);
        let t = p.render();
        assert_eq!(t, "format: sesa/1\nconfirm: always\nnote: keep me");
        assert_eq!(ItemPolicy::parse(&t).unwrap(), p);
    }

    #[test]
    fn policy_off_and_unreadable() {
        let off = ItemPolicy::default();
        assert!(off.is_default());
        assert_eq!(off.render(), "format: sesa/1");
        assert!(ItemPolicy::parse("format: sesa/2\nconfirm: always").is_none());
        // fail closed on a garbled value
        assert_eq!(ItemPolicy::parse("confirm: sometimes").unwrap().confirm, ConfirmMode::Always);
        assert_eq!("always".parse::<ConfirmMode>().unwrap(), ConfirmMode::Always);
        assert!("x".parse::<ConfirmMode>().is_err());
    }

    #[test]
    fn container_names() {
        assert_eq!(validate_container_name(" Infra/Switches ").unwrap(), "Infra/Switches");
        for bad in ["", "  ", "/a", "a/", "a//b", "a/ /b", "a\nb"] {
            assert!(validate_container_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_container_name(&"x".repeat(201)).is_err());
        assert!(validate_container_name(&"x".repeat(200)).is_ok());
    }
}
