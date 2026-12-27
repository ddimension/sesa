//! Host inventory types of `ssh_exec` (ADR 0038, package X2): what `list_hosts`, `sesa hosts`
//! and the GUI page "Hosts" show. Never contains secrets: host key fingerprints and system
//! facts only.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A host key as the inventory knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyInfo {
    /// `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`, ...
    pub key_type: String,
    /// `SHA256:...` (unpadded base64, like `ssh-keygen -l`).
    pub fingerprint: String,
}

/// When, through which agent and from which machine a host was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSeen {
    pub at: DateTime<Utc>,
    pub agent: String,
    pub machine: String,
}

/// System facts collected by sesa itself (read-only commands, never by the agent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    /// `uname -srm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uname: Option<String>,
    /// `ID` of `/etc/os-release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_pretty_name: Option<String>,
    /// `hostname` as the remote system reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_at: Option<DateTime<Utc>>,
}

/// One host of the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    /// The host as the agent or user named it (`web1`, an alias of the ssh config).
    pub name: String,
    /// The resolved `HostName` (what ssh connects to).
    pub hostname: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub host_keys: Vec<HostKeyInfo>,
    /// The jump hosts this host is reached through (`-J` list, outermost first), J1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The remembered key was the caller's own ssh-agent (no vault key).
    #[serde(default)]
    pub local_agent: bool,
    /// Name of the remembered vault key item (never its reference for agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_item: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    /// Reference of the remembered key item (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<String>,
    /// Name of the remembered login item whose password worked here (X3); never the
    /// reference for agents, never the password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_item: Option<String>,
    /// Reference of the remembered login item (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<String>,
    /// First and last use (approvers only: they name agents and machines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<HostSeen>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<HostSeen>,
    /// The last successful run that forwarded the agent to this host (ADR 0038, F1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_agent_used: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<HostFacts>,
    /// Why collecting the facts failed (the last attempt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_error: Option<String>,
    /// Account and item of the inventory entry (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
}

/// Answer of a rekey preview: the stored and the currently scanned keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyPreview {
    pub old: Vec<HostKeyInfo>,
    pub new: Vec<HostKeyInfo>,
}

/// The text of a host key discovery's approved string in place of a remote command (J1): the
/// discovery connects as far as the key exchange and never authenticates, so it is never run.
pub const DISCOVER_COMMAND: &str = sesa_core::model::DISCOVER_COMMAND;

/// The fixed read-only command sesa runs itself to collect the system facts (never agent
/// text): `uname -srm`, `/etc/os-release`, `hostname`, separated by `---` lines. Plain POSIX
/// shell; a missing `/etc/os-release` gives an empty middle section.
pub const FACTS_COMMAND: &str =
    "uname -srm; echo ---; cat /etc/os-release 2>/dev/null; echo ---; hostname";

/// Longest probe output the daemon accepts.
pub const MAX_FACTS_OUTPUT: usize = 16 * 1024;
