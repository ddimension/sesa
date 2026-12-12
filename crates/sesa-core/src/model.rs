//! Domain model: agents, grants, requests, caller context, audit events.
//!
//! No type in this module holds a secret value.

use std::fmt;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, GrantId, RequestId};
use crate::item_ref::{ItemKey, ItemRef, ItemRefInput, VaultScope};
use crate::mapping::Mapping;
use crate::token::TokenHash;

/// How an agent authenticates. Open for later methods (SSH signature, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentAuthKind {
    /// Bearer token; only its hash is stored.
    BearerToken,
    /// Ed25519 proof of possession (challenge-response); the daemon stores the public key.
    Ed25519 {
        /// Base64 (standard alphabet) of the 32-byte public key.
        public_key: String,
    },
}

impl AgentAuthKind {
    /// Short label used in the grant mirror (`auth:` line) and in listings.
    pub fn label(&self) -> &'static str {
        match self {
            Self::BearerToken => "bearer",
            Self::Ed25519 { .. } => "ed25519",
        }
    }
}

/// Process/host context of a caller, gathered by the daemon (not claimed by the client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerContext {
    pub pid: u32,
    pub uid: u32,
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    /// Executable of the anchor process (e.g. the agent CLI the call originates from).
    pub anchor_exe: Option<PathBuf>,
    pub anchor_label: Option<String>,
    pub host: Option<String>,
    /// True if the request arrived through a relay (remote host). Everything else in this
    /// struct is then REPORTED by the relay (unverified), see [`RemoteCaller`].
    pub remote: bool,
    /// Details reported by the relay for a remote caller (ADR 0016).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RemoteCaller>,
}

/// A process of the remote caller chain, as reported by the relay (unverified).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedProcess {
    pub pid: u32,
    pub exe: Option<String>,
    #[serde(default)]
    pub cmdline: Vec<String>,
}

/// What the relay (a paired, signed peer) tells about the remote caller. The relay vouches
/// for its own identity (key); the process data is only as trustworthy as the remote host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCaller {
    /// Id of the paired relay.
    pub relay_id: crate::ids::AgentId,
    pub relay_host: String,
    pub relay_user: String,
    /// Reported chain, innermost first.
    #[serde(default)]
    pub chain: Vec<ReportedProcess>,
    /// Reported project root of the caller, if it found one.
    #[serde(default)]
    pub project: Option<PathBuf>,
}

/// Identity a relay claims at pairing (shown to the approver together with the key
/// fingerprint) and the daemon stores for the paired relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    pub host: String,
    pub user: String,
    pub machine_id: String,
}

/// Host binding value that matches every caller, local or remote ("widened" grants).
pub const HOST_ANY: &str = "*";

impl CallerContext {
    /// Short human-readable summary for approval prompts and audit (no values).
    pub fn summary(&self) -> String {
        let who = self
            .anchor_label
            .clone()
            .or_else(|| self.exe.as_ref().map(|p| p.display().to_string()))
            .unwrap_or_else(|| format!("pid {}", self.pid));
        let host = self
            .host
            .as_deref()
            .map(|h| format!("@{h}"))
            .unwrap_or_default();
        let cwd = self
            .cwd
            .as_ref()
            .map(|c| format!(" in {}", c.display()))
            .unwrap_or_default();
        if self.remote {
            // Reported by the relay, not verified by the daemon.
            let h = self.host.as_deref().unwrap_or("?");
            return format!("{who}{cwd} [remote: {h}]");
        }
        format!("{who}{host}{cwd}")
    }
}

/// Restrictions on where a grant/agent may be used. `None` = unrestricted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bindings {
    /// Caller's cwd must be below this directory.
    pub cwd_prefix: Option<PathBuf>,
    /// Caller's anchor executable must equal this path.
    pub anchor_exe: Option<PathBuf>,
    /// Caller's host must equal this name. `None` = local callers only (a remote caller never
    /// matches); [`HOST_ANY`] (`*`) = any caller. Grants and agents that come from a remote
    /// request are bound to the relay host.
    pub host: Option<String>,
}

impl Bindings {
    pub fn is_empty(&self) -> bool {
        self.cwd_prefix.is_none() && self.anchor_exe.is_none() && self.host.is_none()
    }

    /// True if every configured restriction is satisfied. A restriction whose caller
    /// attribute is unknown does not match.
    pub fn matches(&self, c: &CallerContext) -> bool {
        let cwd_ok = self
            .cwd_prefix
            .as_ref()
            .is_none_or(|p| c.cwd.as_ref().is_some_and(|cwd| cwd.starts_with(p)));
        let exe_ok = self
            .anchor_exe
            .as_ref()
            .is_none_or(|p| c.anchor_exe.as_ref() == Some(p));
        let host_ok = match self.host.as_deref() {
            Some(HOST_ANY) => true,
            Some(h) => c.host.as_deref() == Some(h),
            None => !c.remote,
        };
        cwd_ok && exe_ok && host_ok
    }
}

/// A registered agent. Holds only the token hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub id: AgentId,
    pub display_name: String,
    pub renew_interval_secs: u64,
    /// Bearer agents only; key-paired (Ed25519) agents have none.
    #[serde(default)]
    pub token_hash: Option<TokenHash>,
    pub lease_expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub bindings: Bindings,
    pub auth: AgentAuthKind,
    /// Project root this agent was paired for (`sesa mcp --agent auto`); requests from
    /// outside it need approval.
    #[serde(default)]
    pub project: Option<PathBuf>,
    /// Agent type from the anchor process (`claude-code`, `codex`, ...).
    #[serde(default)]
    pub agent_type: Option<String>,
    /// Search scope and its options (ADR 0011); absent in old records = no scope.
    #[serde(default)]
    pub scope: crate::scope::SearchScope,
    /// Set for a paired relay (ADR 0016): the record is a transport identity, not an agent. It
    /// authenticates only the relay handshake and never an agent connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayInfo>,
}

/// Grant lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Active,
    Revoked,
    Expired,
    /// A `once` grant that has been used.
    Consumed,
}

impl fmt::Display for GrantStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
        })
    }
}

/// Item with its resolved identity and a display name (for UI/audit/mirror).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedItem {
    /// Always carries `ItemKey::Id`.
    pub item_ref: ItemRef,
    pub display_name: String,
}

/// Approval of an agent for fields of one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub id: GrantId,
    pub agent_id: AgentId,
    pub item: ResolvedItem,
    pub mapping: Mapping,
    pub reason: String,
    pub granted_at: DateTime<Utc>,
    pub granted_by: String,
    /// `None` = unlimited.
    pub expires_at: Option<DateTime<Utc>>,
    pub once: bool,
    pub uses: u64,
    pub last_access_at: Option<DateTime<Utc>>,
    pub bindings: Bindings,
    pub status: GrantStatus,
    /// What of the command's output the agent may see. Set by the approver only.
    #[serde(default)]
    pub output_mode: OutputMode,
    /// Glob (`*`, `?`) over the whole command line; `None` = any command.
    #[serde(default)]
    pub command_pattern: Option<String>,
    /// Set for the automatic grant of an agent-created secret: the grant follows the secret
    /// (resolved through the daemon's secret index), not the item it currently lives in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<crate::ids::SecretId>,
    /// `Secret` (default): access to fields of one item. `Exec`: a remembered approval of
    /// capture-only commands (`command_pattern` only); never grants secret access.
    #[serde(default, skip_serializing_if = "GrantKind::is_secret")]
    pub kind: GrantKind,
}

/// What a [`Grant`] approves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    /// Access to fields of one item.
    #[default]
    Secret,
    /// Item-less approval to run commands matching `command_pattern` (capture-only runs).
    /// `item` and `mapping` are placeholders.
    Exec,
}

impl GrantKind {
    pub fn is_secret(&self) -> bool {
        *self == Self::Secret
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Exec => "exec",
        }
    }
}

impl Grant {
    /// Placeholder item of an [`GrantKind::Exec`] grant.
    pub fn exec_placeholder() -> (ResolvedItem, Mapping) {
        (
            ResolvedItem {
                item_ref: ItemRef {
                    instance: "sesa".into(),
                    account: "exec".into(),
                    scope: VaultScope::Personal,
                    item: ItemKey::Id(uuid::Uuid::nil()),
                },
                display_name: "(command only, no secret access)".into(),
            },
            "SESA_EXEC=password"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
        )
    }

    /// True if the time limit has passed (independent of `status`).
    pub fn is_time_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }
}

/// How much of a command's output an agent may see (grant property, set by the approver).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputMode {
    /// stdout/stderr with secret values masked.
    #[default]
    Masked,
    /// Only the exit code.
    ExitCodeOnly,
    /// Only success/failure; no output, no exit code detail.
    None,
}

impl OutputMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Masked => "masked",
            Self::ExitCodeOnly => "exit-code-only",
            Self::None => "none",
        }
    }
}

impl fmt::Display for OutputMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for OutputMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "masked" => Ok(Self::Masked),
            "exit-code-only" | "exit_code_only" => Ok(Self::ExitCodeOnly),
            "none" => Ok(Self::None),
            o => Err(format!(
                "unknown output mode `{o}` (masked, exit-code-only, none)"
            )),
        }
    }
}

/// Glob match of `pattern` against the whole of `text`: `*` = any run (also empty),
/// `?` = exactly one character, everything else literal.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) && p[pi] != '*' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// How the values are to be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Injected into a child process; never shown.
    Exec,
    /// Returned to the caller in plain form (needs `allow_reveal`).
    Reveal,
}

/// An agent's request for access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub id: RequestId,
    pub agent_id: AgentId,
    pub item: ItemRefInput,
    pub mapping: Mapping,
    pub reason: String,
    pub mode: AccessMode,
    pub caller: CallerContext,
    pub created_at: DateTime<Utc>,
    /// Command line the agent wants to run (for command-bound grants and approval prompts).
    #[serde(default)]
    pub command: Option<String>,
}

/// Kind of an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    AccessAllowed,
    AccessDenied,
    ApprovalRequested,
    ApprovalGranted,
    ApprovalDenied,
    ApprovalTimedOut,
    GrantRevoked,
    /// An approver edited a grant (detail lists the changed attributes, never values).
    GrantUpdated,
    LeaseRenewed,
    LeaseExpired,
    AgentPaired,
    AgentRemoved,
    Unlocked,
    Locked,
    MirrorFailed,
    /// An agent created a secret with a generated value (detail: names only).
    SecretCreated,
    /// A command's output was stored as a secret (capture).
    SecretCaptured,
    /// An approver placed an inbox entry.
    SecretPlaced,
    /// An approver discarded an inbox entry.
    SecretDiscarded,
    /// An agent listed items inside its search scope (detail: query and count, no names).
    ItemsListed,
    /// An approver changed the search scope or its options of an agent.
    ScopeChanged,
    /// The ssh-agent signed (or refused to sign) a request (detail: key fingerprint, host,
    /// outcome; never the data).
    SshSign,
    /// A Send was created for a third party (detail: id, type, field names, limits; the URL
    /// is logged without its fragment, never the key or the content).
    SendCreated,
    /// A Send was revoked (deleted on the server) by an approver.
    SendRevoked,
    /// A connection forwarded by an ssh client did not start with a valid relay hello and was
    /// rejected (detail: peer exe and pid, reason; no secrets).
    RelayBypassRejected,
    /// A docker / git credential helper request (detail: helper, op, target host, outcome;
    /// never values or paths with tokens).
    CredentialHelper,
}

/// Audit log entry. Never contains secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: AuditKind,
    pub agent_id: Option<AgentId>,
    pub grant_id: Option<GrantId>,
    /// Display name of the item (and requested selectors), never values.
    pub item: Option<String>,
    /// [`CallerContext::summary`].
    pub caller: Option<String>,
    /// Free-form detail (deny reason, error text without secrets).
    pub detail: Option<String>,
}

impl AuditEvent {
    pub fn new(timestamp: DateTime<Utc>, kind: AuditKind) -> Self {
        Self {
            timestamp,
            kind,
            agent_id: None,
            grant_id: None,
            item: None,
            caller: None,
            detail: None,
        }
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use crate::DEFAULT_RENEW_SECS;
    use crate::item_ref::{ItemKey, VaultScope};

    pub fn t(h: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + h * 3600, 0).unwrap()
    }

    pub fn caller() -> CallerContext {
        CallerContext {
            pid: 1,
            uid: 1000,
            exe: Some("/usr/bin/sesa".into()),
            cwd: Some("/home/u/proj/x".into()),
            anchor_exe: Some("/usr/bin/claude".into()),
            anchor_label: Some("claude-code".into()),
            host: Some("laptop".into()),
            remote: false,
            relay: None,
        }
    }

    pub fn agent(lease_h: i64) -> Agent {
        Agent {
            id: AgentId::new(),
            display_name: "Claude Code".into(),
            renew_interval_secs: DEFAULT_RENEW_SECS,
            token_hash: Some(TokenHash::of("x")),
            lease_expires_at: t(lease_h),
            created_at: t(-100),
            bindings: Bindings::default(),
            auth: AgentAuthKind::BearerToken,
            project: None,
            agent_type: None,
            scope: Default::default(),
            relay: None,
        }
    }

    pub fn item_ref() -> ItemRef {
        ItemRef {
            instance: "home".into(),
            account: "alice".into(),
            scope: VaultScope::Personal,
            item: ItemKey::Id(uuid::Uuid::from_u128(42)),
        }
    }

    pub fn grant(agent: &Agent, mapping: &str) -> Grant {
        Grant {
            id: GrantId::new(),
            agent_id: agent.id,
            item: ResolvedItem {
                item_ref: item_ref(),
                display_name: "DB prod".into(),
            },
            mapping: mapping.parse().unwrap(),
            reason: "migrate".into(),
            granted_at: t(0),
            granted_by: "andre@laptop".into(),
            expires_at: Some(t(10)),
            once: false,
            uses: 0,
            last_access_at: None,
            bindings: Bindings::default(),
            status: GrantStatus::Active,
            output_mode: OutputMode::Masked,
            command_pattern: None,
            secret_id: None,
            kind: GrantKind::Secret,
        }
    }

    pub fn request(agent: &Agent, mapping: &str) -> AccessRequest {
        AccessRequest {
            id: RequestId::new(),
            agent_id: agent.id,
            item: item_ref().into(),
            mapping: mapping.parse().unwrap(),
            reason: "migrate".into(),
            mode: AccessMode::Exec,
            caller: caller(),
            created_at: t(1),
            command: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn agent_without_token_hash_deserializes() {
        let mut v = serde_json::to_value(agent(1)).unwrap();
        v.as_object_mut().unwrap().remove("token_hash");
        let a: Agent = serde_json::from_value(v).unwrap();
        assert!(a.token_hash.is_none());
        // Rows written before the field became optional still load.
        let old = serde_json::to_value(agent(1)).unwrap();
        assert!(
            serde_json::from_value::<Agent>(old)
                .unwrap()
                .token_hash
                .is_some()
        );
    }

    #[test]
    fn glob_table() {
        for (p, t, want) in [
            ("*", "", true),
            ("npm *", "npm test", true),
            ("npm *", "npm", false),
            ("npm test", "npm test", true),
            ("npm test", "npm test x", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("*x*y*", "1x2y3", true),
            ("*x*y*", "1y2x3", false),
            ("psql -c *", "psql -c 'select 1'", true),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(glob_match(p, t), want, "{p} vs {t}");
        }
    }

    #[test]
    fn output_mode_roundtrip() {
        for m in [
            OutputMode::Masked,
            OutputMode::ExitCodeOnly,
            OutputMode::None,
        ] {
            assert_eq!(m.to_string().parse::<OutputMode>().unwrap(), m);
        }
        assert!("x".parse::<OutputMode>().is_err());
    }

    #[test]
    fn bindings_match_table() {
        let c = caller();
        let cases = [
            (Bindings::default(), true),
            (
                Bindings {
                    cwd_prefix: Some("/home/u/proj".into()),
                    ..Default::default()
                },
                true,
            ),
            (
                Bindings {
                    cwd_prefix: Some("/home/u/pro".into()),
                    ..Default::default()
                },
                false,
            ),
            (
                Bindings {
                    cwd_prefix: Some("/other".into()),
                    ..Default::default()
                },
                false,
            ),
            (
                Bindings {
                    anchor_exe: Some("/usr/bin/claude".into()),
                    ..Default::default()
                },
                true,
            ),
            (
                Bindings {
                    anchor_exe: Some("/usr/bin/codex".into()),
                    ..Default::default()
                },
                false,
            ),
            (
                Bindings {
                    host: Some("laptop".into()),
                    ..Default::default()
                },
                true,
            ),
            (
                Bindings {
                    host: Some("server".into()),
                    ..Default::default()
                },
                false,
            ),
            (
                Bindings {
                    cwd_prefix: Some("/home".into()),
                    anchor_exe: Some("/usr/bin/claude".into()),
                    host: Some("server".into()),
                },
                false,
            ),
        ];
        for (b, want) in cases {
            assert_eq!(b.matches(&c), want, "{b:?}");
        }
        let mut unknown = caller();
        unknown.cwd = None;
        assert!(
            !Bindings {
                cwd_prefix: Some("/".into()),
                ..Default::default()
            }
            .matches(&unknown)
        );
        assert!(Bindings::default().is_empty());
    }

    #[test]
    fn caller_summary() {
        assert_eq!(caller().summary(), "claude-code@laptop in /home/u/proj/x");
        let mut r = caller();
        r.remote = true;
        r.host = Some("build-1".into());
        assert_eq!(
            r.summary(),
            "claude-code in /home/u/proj/x [remote: build-1]"
        );
    }

    #[test]
    fn host_binding_local_remote_and_widened() {
        let local = caller();
        let mut remote = caller();
        remote.remote = true;
        remote.host = Some("build-1".into());
        let none = Bindings::default();
        assert!(none.matches(&local));
        // A local grant does not match a remote caller unless it is widened.
        assert!(!none.matches(&remote));
        let bound = |h: &str| Bindings {
            host: Some(h.into()),
            ..Default::default()
        };
        assert!(bound("build-1").matches(&remote));
        assert!(!bound("build-2").matches(&remote));
        // A relay-host binding does not match a local caller of another name.
        assert!(!bound("build-1").matches(&local));
        assert!(bound("laptop").matches(&local));
        assert!(bound(HOST_ANY).matches(&remote));
        assert!(bound(HOST_ANY).matches(&local));
    }

    #[test]
    fn serde_roundtrip() {
        let a = agent(5);
        let g = grant(&a, "A=password");
        let j = serde_json::to_string(&g).unwrap();
        assert_eq!(serde_json::from_str::<Grant>(&j).unwrap(), g);
        let r = request(&a, "A=password");
        let j = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<AccessRequest>(&j).unwrap(), r);
        let aj = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Agent>(&aj).unwrap(), a);
        let e = AuditEvent::new(t(0), AuditKind::MirrorFailed);
        assert!(serde_json::to_string(&e).unwrap().contains("mirror_failed"));
    }

    #[test]
    fn time_expiry() {
        let a = agent(5);
        let g = grant(&a, "A=password");
        assert!(!g.is_time_expired(t(9)));
        assert!(g.is_time_expired(t(10)));
    }
}
