//! Inventory entry of one host and its (de)serialisation to the custom fields of a secure note
//! (ADR 0038, X2). The note lives in the vault folder `sesa hosts`; the fields are:
//!
//! | field | content |
//! |---|---|
//! | `inventory_format` | `sesa-host/1` |
//! | `host` | name as the agent or user gave it (`web1`) |
//! | `hostname`, `port`, `user` | the destination `ssh -G` resolved |
//! | `via` | jump hosts the host is reached through (`-J` list, outermost first; ADR 0038, J1) |
//! | `host_keys` | one line per key: `<type> <base64 blob>` (`known_hosts` format without host) |
//! | `host_key_fingerprints` | derived, for humans: `<type> SHA256:...` per line |
//! | `key_item`, `key_ref`, `key_fingerprint` | the vault key that authenticated (name, reference, SHA256) |
//! | `password_item`, `password_ref` | the vault login whose password authenticated (name, reference; never the password) |
//! | `su_items` | JSON list of the login items whose password `su` accepted, one per su user (`user`, `item`, `ref`) |
//! | `local_agent` | `true` when the caller's own ssh-agent was used |
//! | `first_seen`, `first_seen_by`, `first_seen_on` | time (RFC 3339), agent name, machine |
//! | `last_seen`, `last_seen_by`, `last_seen_on` | the same for the last successful use |
//! | `forward_agent_used` | time (RFC 3339) of the last successful run that forwarded the agent (F1) |
//! | `facts_uname`, `facts_os_id`, `facts_os_version_id`, `facts_os_pretty_name`, `facts_hostname`, `facts_at`, `facts_shell` | system facts |
//! | `facts_error` | why the last facts collection failed |
//!
//! Empty fields are absent when read.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sesa_core::ids::AccountId;
use sesa_core::secret::{CustomFieldKind, CustomFieldSpec};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{HostFacts, HostInfo, HostKeyInfo, HostSeen, HostSuItem};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Value of the `inventory_format` field.
pub const FORMAT: &str = "sesa-host/1";

/// One host key (the public key, never secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    /// Algorithm name, such as `ssh-ed25519`.
    pub key_type: String,
    /// Base64 of the wire blob (as in `known_hosts`).
    pub b64: String,
}

impl HostKey {
    /// Parses `<type> <base64>`; rejects anything that is not a plausible public key.
    #[must_use]
    pub fn parse(key_type: &str, b64: &str) -> Option<Self> {
        let ok_type = !key_type.is_empty()
            && key_type.len() <= 64
            && key_type
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '@' | '.' | '_'));
        let blob = B64.decode(b64).ok()?;
        (ok_type && !blob.is_empty() && blob.len() <= 16 * 1024)
            .then(|| Self { key_type: key_type.to_owned(), b64: b64.to_owned() })
    }

    /// Decoded key blob; empty if the stored base64 is invalid.
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        B64.decode(&self.b64).unwrap_or_default()
    }

    /// `SHA256:<unpadded base64>` like `ssh-keygen -l`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.blob())
    }

    /// Key type and fingerprint for reports.
    #[must_use]
    pub fn info(&self) -> HostKeyInfo {
        HostKeyInfo { key_type: self.key_type.clone(), fingerprint: self.fingerprint() }
    }
}

/// `SHA256:...` fingerprint of a wire blob.
#[must_use]
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", B64_NO_PAD.encode(Sha256::digest(blob)))
}

/// The key a host was reached with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyLink {
    /// Vault item name.
    pub item_name: Option<String>,
    /// Vault item reference.
    pub item_ref: Option<String>,
    /// SHA256 fingerprint of the key.
    pub fingerprint: Option<String>,
    /// The caller's own ssh-agent was used.
    pub local_agent: bool,
}

/// The login item whose password worked for a host (X3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PwLink {
    /// Vault item name.
    pub item_name: Option<String>,
    /// Vault item reference.
    pub item_ref: Option<String>,
}

/// The login item whose password `su` accepted for one su user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuLink {
    /// The su target user.
    pub user: String,
    /// Vault item name.
    #[serde(rename = "item")]
    pub item_name: String,
    /// Vault item reference.
    #[serde(rename = "ref")]
    pub item_ref: String,
}

/// Most su links kept per host (the oldest is dropped).
pub const MAX_SU_LINKS: usize = 8;

/// An inventory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRecord {
    /// Name given by the agent or user.
    pub name: String,
    /// Resolved destination host.
    pub hostname: String,
    /// SSH port.
    pub port: u16,
    /// Remote user.
    pub user: Option<String>,
    /// Accepted host keys.
    pub keys: Vec<HostKey>,
    /// The jump hosts the host is reached through (`-J` list, outermost first, J1).
    pub via: Option<String>,
    /// Key that authenticated.
    pub key: KeyLink,
    /// The login whose password worked (X3).
    pub password: PwLink,
    /// Su password items that `su` accepted, one per su user.
    pub su: Vec<SuLink>,
    /// First successful use.
    pub first_seen: Option<HostSeen>,
    /// Last successful use.
    pub last_seen: Option<HostSeen>,
    /// The last successful run with `forward_agent` (F1).
    pub forward_agent_used: Option<DateTime<Utc>>,
    /// System facts.
    pub facts: Option<HostFacts>,
    /// Why the last facts collection failed.
    pub facts_error: Option<String>,
    /// Where the item lives.
    pub account: AccountId,
    /// Vault item id.
    pub item_id: Uuid,
}

/// Text custom field.
fn text(name: &str, value: impl Into<String>) -> CustomFieldSpec {
    CustomFieldSpec { name: name.to_owned(), value: value.into(), kind: CustomFieldKind::Text }
}

/// Replaces control characters and trims.
fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_owned()
}

/// RFC 3339 time in whole seconds; empty if unknown.
#[expect(clippy::ref_option, reason = "private helper; the callers hold an `Option`")]
fn time(t: &Option<DateTime<Utc>>) -> String {
    t.map_or_default(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// Appends the three fields (time, agent, machine) of one sighting.
#[expect(clippy::ref_option, reason = "private helper; the callers hold an `Option`")]
fn seen_fields(prefix: &str, s: &Option<HostSeen>, out: &mut Vec<CustomFieldSpec>) {
    out.push(text(prefix, time(&s.as_ref().map(|s| s.at))));
    out.push(text(&format!("{prefix}_by"), s.as_ref().map_or_default(|s| one_line(&s.agent))));
    out.push(text(&format!("{prefix}_on"), s.as_ref().map_or_default(|s| one_line(&s.machine))));
}

impl HostRecord {
    /// The custom fields of the inventory note (empty values clear a field on update).
    pub fn to_fields(&self) -> Vec<CustomFieldSpec> {
        let mut f = vec![
            text("inventory_format", FORMAT),
            text("host", one_line(&self.name)),
            text("hostname", one_line(&self.hostname)),
            text("port", self.port.to_string()),
            text("user", self.user.as_deref().map_or_default(one_line)),
            text("via", self.via.as_deref().map_or_default(one_line)),
            text(
                "host_keys",
                self.keys
                    .iter()
                    .map(|k| format!("{} {}", k.key_type, k.b64))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            text(
                "host_key_fingerprints",
                self.keys
                    .iter()
                    .map(|k| format!("{} {}", k.key_type, k.fingerprint()))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            text("key_item", self.key.item_name.as_deref().map_or_default(one_line)),
            text("key_ref", self.key.item_ref.as_deref().map_or_default(one_line)),
            text("key_fingerprint", self.key.fingerprint.as_deref().map_or_default(one_line)),
            text("local_agent", if self.key.local_agent { "true" } else { "" }),
            text("password_item", self.password.item_name.as_deref().map_or_default(one_line)),
            text("password_ref", self.password.item_ref.as_deref().map_or_default(one_line)),
            text(
                "su_items",
                if self.su.is_empty() {
                    String::new()
                } else {
                    serde_json::to_string(&self.su).unwrap_or_default()
                },
            ),
        ];
        seen_fields("first_seen", &self.first_seen, &mut f);
        seen_fields("last_seen", &self.last_seen, &mut f);
        f.push(text("forward_agent_used", time(&self.forward_agent_used)));
        let facts = self.facts.clone().unwrap_or_default();
        let opt = |v: &Option<String>| v.as_deref().map_or_default(one_line);
        f.push(text("facts_uname", opt(&facts.uname)));
        f.push(text("facts_os_id", opt(&facts.os_id)));
        f.push(text("facts_os_version_id", opt(&facts.os_version_id)));
        f.push(text("facts_os_pretty_name", opt(&facts.os_pretty_name)));
        f.push(text("facts_hostname", opt(&facts.hostname)));
        f.push(text("facts_at", time(&facts.collected_at)));
        f.push(text("facts_shell", facts.shell.map_or_default(|s| s.as_str().to_owned())));
        f.push(text("facts_error", opt(&self.facts_error)));
        f
    }

    /// Reads an inventory note; `None` when it is not a (valid) host entry.
    #[must_use]
    pub fn from_fields(
        account: AccountId,
        item_id: Uuid,
        fields: &[(FieldSelector, String)],
    ) -> Option<Self> {
        let get = |n: &str| -> Option<String> {
            fields.iter().find_map(|(k, v)| match k {
                FieldSelector::Custom(c) if c == n && !v.trim().is_empty() => {
                    Some(v.trim().to_owned())
                }
                _ => None,
            })
        };
        if get("inventory_format")? != FORMAT {
            return None;
        }
        let keys: Vec<HostKey> = get("host_keys")?
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                HostKey::parse(w.next()?, w.next()?)
            })
            .collect();
        if keys.is_empty() {
            return None;
        }
        let seen = |p: &str| -> Option<HostSeen> {
            let at = DateTime::parse_from_rfc3339(&get(p)?).ok()?.with_timezone(&Utc);
            Some(HostSeen {
                at,
                agent: get(&format!("{p}_by")).unwrap_or_default(),
                machine: get(&format!("{p}_on")).unwrap_or_default(),
            })
        };
        let facts = HostFacts {
            uname: get("facts_uname"),
            os_id: get("facts_os_id"),
            os_version_id: get("facts_os_version_id"),
            os_pretty_name: get("facts_os_pretty_name"),
            hostname: get("facts_hostname"),
            collected_at: get("facts_at")
                .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
                .map(|t| t.with_timezone(&Utc)),
            shell: get("facts_shell").and_then(|s| s.parse().ok()),
        };
        let has_facts = facts != HostFacts::default();
        Some(Self {
            name: get("host")?,
            hostname: get("hostname")?,
            port: get("port")?.parse().ok().filter(|p| *p != 0)?,
            user: get("user"),
            keys,
            via: get("via"),
            key: KeyLink {
                item_name: get("key_item"),
                item_ref: get("key_ref"),
                fingerprint: get("key_fingerprint"),
                local_agent: get("local_agent").as_deref() == Some("true"),
            },
            password: PwLink { item_name: get("password_item"), item_ref: get("password_ref") },
            su: get("su_items").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
            first_seen: seen("first_seen"),
            last_seen: seen("last_seen"),
            forward_agent_used: get("forward_agent_used")
                .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
                .map(|t| t.with_timezone(&Utc)),
            facts: has_facts.then_some(facts),
            facts_error: get("facts_error"),
            account,
            item_id,
        })
    }

    /// The view for IPC: `full` for approvers (references, who and when, location), otherwise
    /// the agent's view (names, hostnames, keys, facts; the NAME of the key item only).
    pub fn info(&self, full: bool) -> HostInfo {
        HostInfo {
            name: self.name.clone(),
            hostname: self.hostname.clone(),
            port: self.port,
            user: self.user.clone(),
            host_keys: self.keys.iter().map(HostKey::info).collect(),
            via: self.via.clone(),
            local_agent: self.key.local_agent,
            key_item: self.key.item_name.clone(),
            key_fingerprint: self.key.fingerprint.clone(),
            key_ref: full.then(|| self.key.item_ref.clone()).flatten(),
            password_item: self.password.item_name.clone(),
            password_ref: full.then(|| self.password.item_ref.clone()).flatten(),
            su_items: self
                .su
                .iter()
                .map(|l| HostSuItem {
                    user: l.user.clone(),
                    item: l.item_name.clone(),
                    item_ref: full.then(|| l.item_ref.clone()),
                })
                .collect(),
            first_seen: full.then(|| self.first_seen.clone()).flatten(),
            last_seen: full.then(|| self.last_seen.clone()).flatten(),
            forward_agent_used: self.forward_agent_used,
            facts: self.facts.clone(),
            facts_error: self.facts_error.clone(),
            account: full.then(|| self.account.to_string()),
            item_id: full.then(|| self.item_id.to_string()),
        }
    }

    /// Whether `q` (case-insensitive) occurs in the name, hostname, user, fingerprints or facts.
    pub fn matches(&self, q: &str) -> bool {
        let q = q.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        let mut hay = vec![
            self.name.clone(),
            self.hostname.clone(),
            self.user.clone().unwrap_or_default(),
            self.key.item_name.clone().unwrap_or_default(),
        ];
        hay.extend(self.keys.iter().map(HostKey::fingerprint));
        if let Some(f) = &self.facts {
            hay.extend(
                [&f.uname, &f.os_id, &f.os_version_id, &f.os_pretty_name, &f.hostname]
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
        }
        hay.iter().any(|h| h.to_lowercase().contains(&q))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[expect(clippy::redundant_pub_crate, reason = "shared with other test modules of this crate")]
    pub(crate) fn key(n: u8) -> HostKey {
        HostKey { key_type: "ssh-ed25519".into(), b64: B64.encode([n; 32]) }
    }

    #[expect(clippy::redundant_pub_crate, reason = "shared with other test modules of this crate")]
    pub(crate) fn record() -> HostRecord {
        HostRecord {
            name: "web1".into(),
            hostname: "web1.example.org".into(),
            port: 2222,
            user: Some("root".into()),
            keys: vec![key(1), HostKey { key_type: "ssh-rsa".into(), b64: B64.encode([2u8; 64]) }],
            via: None,
            key: KeyLink {
                item_name: Some("deploy key".into()),
                item_ref: Some("vw://home/alice/deploy".into()),
                fingerprint: Some("SHA256:abc".into()),
                local_agent: false,
            },
            password: PwLink {
                item_name: Some("web1 root".into()),
                item_ref: Some("vw://home/alice/pw".into()),
            },
            su: vec![SuLink {
                user: "postgres".into(),
                item_name: "db \"admin\" pw".into(),
                item_ref: "vw://home/alice/My Vault/su".into(),
            }],
            first_seen: Some(HostSeen {
                at: "2026-12-21T10:00:00Z".parse().unwrap(),
                agent: "claude".into(),
                machine: "desk".into(),
            }),
            last_seen: Some(HostSeen {
                at: "2026-12-22T10:00:00Z".parse().unwrap(),
                agent: "codex".into(),
                machine: "hub".into(),
            }),
            forward_agent_used: Some("2026-12-23T09:00:00Z".parse().unwrap()),
            facts: Some(HostFacts {
                uname: Some("Linux 6.1.0 x86_64".into()),
                os_id: Some("debian".into()),
                os_version_id: Some("12".into()),
                os_pretty_name: Some("Debian GNU/Linux 12".into()),
                hostname: Some("web1".into()),
                collected_at: Some("2026-12-21T10:00:05Z".parse().unwrap()),
                shell: Some(sesa_ipc::proto::RemoteShell::Cmd),
            }),
            facts_error: None,
            account: AccountId::new("alice"),
            item_id: Uuid::nil(),
        }
    }

    fn as_selectors(f: Vec<CustomFieldSpec>) -> Vec<(FieldSelector, String)> {
        f.into_iter().map(|c| (FieldSelector::Custom(c.name), c.value)).collect()
    }

    #[test]
    fn fields_round_trip() {
        let r = record();
        let back =
            HostRecord::from_fields(r.account.clone(), r.item_id, &as_selectors(r.to_fields()))
                .unwrap();
        assert_eq!(back, r);
        // local agent, no facts, a facts error
        let mut r2 = r;
        r2.key = KeyLink { local_agent: true, ..Default::default() };
        r2.su = Vec::new();
        r2.facts = None;
        r2.facts_error = Some("timeout".into());
        r2.user = None;
        let back =
            HostRecord::from_fields(r2.account.clone(), r2.item_id, &as_selectors(r2.to_fields()))
                .unwrap();
        assert_eq!(back, r2);
    }

    #[test]
    fn old_and_broken_su_items_read_as_none() {
        let r = record();
        let mut f = as_selectors(r.to_fields());
        // a note written before the field existed
        f.retain(|(k, _)| *k != FieldSelector::Custom("su_items".into()));
        let back = HostRecord::from_fields(r.account.clone(), r.item_id, &f).unwrap();
        assert_eq!(back.su.len(), 0);
        f.push((FieldSelector::Custom("su_items".into()), "not json".into()));
        let back = HostRecord::from_fields(r.account.clone(), r.item_id, &f).unwrap();
        assert_eq!(back.su.len(), 0);
    }

    #[test]
    fn invalid_notes_are_ignored() {
        let r = record();
        let mut f = as_selectors(r.to_fields());
        f.retain(|(k, _)| *k != FieldSelector::Custom("host_keys".into()));
        assert!(HostRecord::from_fields(r.account.clone(), r.item_id, &f).is_none());
        let mut f = as_selectors(r.to_fields());
        for (k, v) in &mut f {
            if *k == FieldSelector::Custom("inventory_format".into()) {
                *v = "sesa-host/9".into();
            }
        }
        assert!(HostRecord::from_fields(r.account.clone(), r.item_id, &f).is_none());
        let mut f = as_selectors(r.to_fields());
        for (k, v) in &mut f {
            if *k == FieldSelector::Custom("port".into()) {
                *v = "0".into();
            }
        }
        assert!(HostRecord::from_fields(r.account, r.item_id, &f).is_none());
    }

    #[test]
    fn fingerprint_matches_ssh_keygen_format() {
        let k = key(1);
        let fp = k.fingerprint();
        assert!(fp.starts_with("SHA256:") && !fp.ends_with('='), "{fp}");
        assert_eq!(fp.len(), "SHA256:".len() + 43);
    }

    #[test]
    fn agent_view_hides_references_and_people() {
        let r = record();
        let a = r.info(false);
        assert!(a.key_ref.is_none() && a.first_seen.is_none() && a.last_seen.is_none());
        assert!(a.account.is_none() && a.item_id.is_none());
        assert_eq!(a.key_item.as_deref(), Some("deploy key"));
        assert_eq!(a.host_keys.len(), 2);
        assert_eq!(a.su_items[0].user, "postgres");
        assert!(a.su_items[0].item_ref.is_none());
        let f = r.info(true);
        assert_eq!(f.key_ref.as_deref(), Some("vw://home/alice/deploy"));
        assert_eq!(f.last_seen.unwrap().agent, "codex");
        assert!(f.su_items[0].item_ref.is_some());
    }

    #[test]
    fn query_matches_name_facts_and_fingerprint() {
        let r = record();
        assert!(r.matches("WEB"));
        assert!(r.matches("debian"));
        assert!(r.matches(&r.keys[0].fingerprint()));
        assert!(r.matches(""));
        assert!(!r.matches("db1"));
    }
}
