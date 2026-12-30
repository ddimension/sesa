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
    /// OIDC workload identity (ADR 0029): no secret exists; every connection proves the
    /// identity with a fresh JWT of the configured issuer. `identity` is the value of the
    /// issuer's identity template (e.g. the GitLab `project_path`).
    Oidc {
        /// Name of the configured issuer.
        issuer: String,
        /// Required value of the identity template.
        identity: String,
    },
}

impl AgentAuthKind {
    /// Short label used in the grant mirror (`auth:` line) and in listings.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::BearerToken => "bearer",
            Self::Ed25519 { .. } => "ed25519",
            Self::Oidc { .. } => "oidc",
        }
    }
}

/// Process/host context of a caller, gathered by the daemon (not claimed by the client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerContext {
    /// Process id.
    pub pid: u32,
    /// User id.
    pub uid: u32,
    /// Executable path.
    pub exe: Option<PathBuf>,
    /// Working directory.
    pub cwd: Option<PathBuf>,
    /// Executable of the anchor process (e.g. the agent CLI the call originates from). `None`
    /// for a caller in a container (see [`ContainerInfo`]).
    pub anchor_exe: Option<PathBuf>,
    /// Display name of the anchor.
    pub anchor_label: Option<String>,
    /// Caller host; `None` for local callers.
    pub host: Option<String>,
    /// True if the request arrived through a relay (remote host). Everything else in this
    /// struct is then REPORTED by the relay (unverified), see [`RemoteCaller`].
    pub remote: bool,
    /// Details reported by the relay for a remote caller (ADR 0016).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RemoteCaller>,
    /// Claims of the validated JWT of a workload (ADR 0029); set by the daemon after it checked
    /// the token, never taken from a client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<crate::oidc::OidcCaller>,
    /// The container the caller runs in (ADR 0031). Local callers: id and runtime from the
    /// kernel, details from the container CLI; relay callers: the id the relay reported
    /// (`reported`). For a container caller `cwd` is the HOST path (translated through the bind
    /// mounts) or `None` when no mount covers it, and `anchor_exe` is cleared: in-container
    /// paths never match host bindings. The originals are in [`ContainerInfo`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<crate::container::ContainerInfo>,
}

/// A process of the remote caller chain, as reported by the relay (unverified).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedProcess {
    /// Process id.
    pub pid: u32,
    /// Executable path.
    pub exe: Option<String>,
    /// Command line.
    #[serde(default)]
    pub cmdline: Vec<String>,
}

/// Trust level of a relay pairing (ADR 0018). Chosen by the approver on the laptop; the laptop
/// daemon is authoritative, a relay cannot claim a level.
///
/// * `Shared`: other users of the remote account can use the connection. Requests through the
///   relay get no durable grants (only `once` and short durations, `[relay] shared_max_grant`),
///   and only grants bound to exactly that relay host and within the limit match.
/// * `Personal`: the remote account is used by one person only (the previous behaviour).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayTrust {
    /// Connection shared with other users.
    Shared,
    /// Account used by one person.
    Personal,
}

impl RelayTrust {
    /// The lower-case name of the trust level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Personal => "personal",
        }
    }

    /// Parses `shared` / `personal`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "shared" => Some(Self::Shared),
            "personal" => Some(Self::Personal),
            _ => None,
        }
    }
}

impl fmt::Display for RelayTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the relay mapped an agent connection to a desktop (forward). REPORTED by the relay,
/// unverified (the relay host may be compromised).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedRoute {
    /// Forward socket path on the relay host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
    /// Desktop id the relay believes it talks to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_id: Option<String>,
    /// `explicit` (hint or config), `session` (sshd session ancestry), `single` (the only live
    /// forward of a personal desktop) or `legacy` (the old single `upstream`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<String>,
    /// Pid of the sshd session process the caller descends from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshd_pid: Option<u32>,
    /// Client address of the ssh login (`SSH_CONNECTION` of the caller, reported by the client).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    /// Container the caller runs in, as far as the kernel tells (container id from
    /// `/proc/<pid>/cgroup`, at most 64 hex characters; no docker socket access, ADR 0030).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// The relay socket the connection came in on: `jobs` for the CI jobs sockets (ADR 0030).
    /// The daemon then accepts only OIDC hellos and OIDC-issued Vault tokens on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener: Option<String>,
}

/// `ReportedRoute::listener` of the jobs sockets.
pub const LISTENER_JOBS: &str = "jobs";

/// What the relay (a paired, signed peer) tells about the remote caller. The relay vouches
/// for its own identity (key); the process data is only as trustworthy as the remote host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCaller {
    /// Id of the paired relay.
    pub relay_id: crate::ids::AgentId,
    /// Id of the paired relay.
    pub relay_host: String,
    /// Remote user name.
    pub relay_user: String,
    /// Reported chain, innermost first.
    #[serde(default)]
    pub chain: Vec<ReportedProcess>,
    /// Reported project root of the caller, if it found one.
    #[serde(default)]
    pub project: Option<PathBuf>,
    /// How the relay mapped the connection to this desktop (reported, unverified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<ReportedRoute>,
    /// Trust level of the relay pairing, set by the daemon from its own record (authoritative,
    /// never taken from the relay). `None` for a relay paired before trust levels existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<RelayTrust>,
    /// Longest validity of a grant usable through a shared relay (`[relay] shared_max_grant`),
    /// set by the daemon together with `trust`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_max_secs: Option<u64>,
    /// `trust` comes from a per-agent override (`Agent::remote_trust`), not from the relay
    /// pairing; set by the daemon together with `trust` (display only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trust_override: bool,
}

impl RemoteCaller {
    /// True if the relay pairing is `shared` (other users of the remote account can use it).
    #[must_use]
    pub fn is_shared(&self) -> bool {
        self.trust == Some(RelayTrust::Shared)
    }

    /// True if the connection came in on a CI jobs socket of the relay (ADR 0030).
    #[must_use]
    pub fn is_jobs_listener(&self) -> bool {
        self.route.as_ref().and_then(|r| r.listener.as_deref()).is_some_and(|l| l == LISTENER_JOBS)
    }

    /// Short text for audit and approval: trust level plus the reported route details.
    pub fn detail(&self) -> String {
        let mut parts = vec![format!(
            "relay_trust={}",
            self.trust.map_or("personal(legacy)", RelayTrust::as_str)
        )];
        if let Some(r) = &self.route {
            if let Some(d) = &r.desktop_id {
                parts.push(format!("desktop={d}"));
            }
            if let Some(p) = r.sshd_pid {
                parts.push(format!("sshd_pid={p}"));
            }
            if let Some(a) = &r.client_addr {
                parts.push(format!("client={a}"));
            }
            if let Some(c) = &r.container {
                parts.push(format!("container={c}"));
            }
        }
        parts.join(" ")
    }
}

/// Identity a relay claims at pairing (shown to the approver together with the key
/// fingerprint) and the daemon stores for the paired relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    /// Host name claimed by the relay.
    pub host: String,
    /// User name claimed by the relay.
    pub user: String,
    /// Machine id claimed by the relay.
    pub machine_id: String,
    /// Trust level chosen by the approver (ADR 0018). Never taken from the relay: the daemon
    /// clears it on pairing requests and sets it on approval. `None` = paired before trust
    /// levels existed ("personal (legacy)").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<RelayTrust>,
}

/// Host binding value that matches every caller, local or remote ("widened" grants).
pub const HOST_ANY: &str = "*";

impl CallerContext {
    /// Short human-readable summary for approval prompts and audit (no values).
    #[must_use]
    pub fn summary(&self) -> String {
        let who = self
            .anchor_label
            .clone()
            .or_else(|| self.exe.as_ref().map(|p| p.display().to_string()))
            .unwrap_or_else(|| format!("pid {}", self.pid));
        let who = match &self.oidc {
            Some(o) => format!("{} [oidc {}]", who, o.agent_name()),
            None => who,
        };
        let host = self.host.as_deref().map_or_default(|h| format!("@{h}"));
        let cwd = match (&self.cwd, self.container.as_ref().and_then(|c| c.cwd_inside.as_ref())) {
            (Some(h), Some(i)) if h != i => {
                format!(" in {} (container: {})", h.display(), i.display())
            }
            (Some(h), _) => format!(" in {}", h.display()),
            (None, Some(i)) => format!(" in {} (container-internal)", i.display()),
            (None, None) => String::new(),
        };
        let cont = self.container.as_ref().map_or_default(|c| format!(" [{}]", c.summary()));
        let cwd = format!("{cwd}{cont}");
        if self.remote {
            // Reported by the relay, not verified by the daemon.
            let h = self.host.as_deref().unwrap_or("?");
            return match &self.relay {
                Some(r) => format!("{who}{cwd} [remote: {h}] {{{}}}", r.detail()),
                None => format!("{who}{cwd} [remote: {h}]"),
            };
        }
        format!("{who}{host}{cwd}")
    }
}

/// Restrictions on where a grant/agent may be used. `None` = unrestricted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bindings {
    /// Caller's cwd must be below this directory.
    pub cwd_prefix: Option<PathBuf>,
    /// Caller's anchor executable must equal this path. A path directly inside a directory named
    /// `versions` (`.../claude/versions/2.1.357`) matches every file of that directory, so the
    /// binding survives agent updates.
    pub anchor_exe: Option<PathBuf>,
    /// Caller's host must equal this name. `None` = local callers only (a remote caller never
    /// matches); [`HOST_ANY`] (`*`) = any caller. Grants and agents that come from a remote
    /// request are bound to the relay host.
    pub host: Option<String>,
    /// Claims of the caller's validated OIDC token must satisfy all of these (ADR 0029). Only
    /// meaningful for workload agents; a caller without a token never matches a non-empty list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<crate::oidc::ClaimConstraint>,
    /// The caller must run in a container that matches (ADR 0031). A non-container caller
    /// never matches; an unknown container attribute does not match either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<crate::container::ContainerBinding>,
}

/// Binding path vs. caller exe: equal, or both directly inside the same `versions` directory.
fn exe_matches(binding: &std::path::Path, exe: &std::path::Path) -> bool {
    if sesa_platform::fs::path_eq(binding, exe) {
        return true;
    }
    match (binding.parent(), exe.parent()) {
        (Some(a), Some(b)) => {
            sesa_platform::fs::path_eq(a, b)
                && a.file_name().is_some_and(|n| n == "versions")
                && binding.file_name().is_some()
                && exe.file_name().is_some()
        }
        _ => false,
    }
}

impl Bindings {
    /// Single-line summary for lists and dialogs (`cwd=/work host=build-1 container=...`);
    /// empty text when nothing is restricted. Control characters are not filtered here.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(p) = &self.cwd_prefix {
            parts.push(format!("cwd={}", p.display()));
        }
        if let Some(p) = &self.anchor_exe {
            parts.push(format!("exe={}", p.display()));
        }
        if let Some(h) = &self.host {
            parts.push(format!("host={h}"));
        }
        if let Some(c) = &self.container {
            parts.push(format!("container={}", c.to_line()));
        }
        if !self.claims.is_empty() {
            parts.push(format!("claims={}", self.claims.len()));
        }
        parts.join(" ")
    }

    /// True if no binding is set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cwd_prefix.is_none()
            && self.anchor_exe.is_none()
            && self.host.is_none()
            && self.claims.is_empty()
            && self.container.is_none()
    }

    /// True if every configured restriction is satisfied. A restriction whose caller
    /// attribute is unknown does not match.
    #[must_use]
    pub fn matches(&self, c: &CallerContext) -> bool {
        let cwd_ok = self.cwd_prefix.as_ref().is_none_or(|p| {
            c.cwd.as_ref().is_some_and(|cwd| sesa_platform::fs::path_starts_with(cwd, p))
        });
        let exe_ok = self
            .anchor_exe
            .as_ref()
            .is_none_or(|p| c.anchor_exe.as_ref().is_some_and(|e| exe_matches(p, e)));
        let host_ok = match self.host.as_deref() {
            Some(HOST_ANY) => true,
            Some(h) => c.host.as_deref() == Some(h),
            None => !c.remote,
        };
        let container_ok = self
            .container
            .as_ref()
            .is_none_or(|b| c.container.as_ref().is_some_and(|ci| b.matches(ci)));
        cwd_ok
            && exe_ok
            && host_ok
            && container_ok
            && crate::oidc::constraints_hold(&self.claims, c.oidc.as_ref())
    }
}

/// A registered agent. Holds only the token hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    /// Agent id.
    pub id: AgentId,
    /// Name shown to people.
    pub display_name: String,
    /// Interval in which the lease must be renewed, in seconds.
    pub renew_interval_secs: u64,
    /// Bearer agents only; key-paired (Ed25519) agents have none.
    #[serde(default)]
    pub token_hash: Option<TokenHash>,
    /// Agent access ends here unless renewed.
    pub lease_expires_at: DateTime<Utc>,
    /// Pairing time.
    pub created_at: DateTime<Utc>,
    /// Where the agent may be used.
    pub bindings: Bindings,
    /// Authentication method.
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
    /// Trust override for requests of this agent that arrive through a relay (ADR 0033): the
    /// approver marks an agent on a shared relay as single-user (`personal`) or an agent on a
    /// personal relay as `shared`. `None` = the trust level of the relay applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_trust: Option<RelayTrust>,
}

/// Grant lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    /// Usable.
    Active,
    /// Withdrawn.
    Revoked,
    /// Past its expiry.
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
    /// Name shown to people.
    pub display_name: String,
}

/// Approval of an agent for fields of one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Grant id.
    pub id: GrantId,
    /// Agent holding the grant.
    pub agent_id: AgentId,
    /// Item it covers.
    pub item: ResolvedItem,
    /// Fields and their target names.
    pub mapping: Mapping,
    /// Reason the agent gave.
    pub reason: String,
    /// Approval time.
    pub granted_at: DateTime<Utc>,
    /// Approver.
    pub granted_by: String,
    /// `None` = unlimited.
    pub expires_at: Option<DateTime<Utc>>,
    /// Valid for a single use.
    pub once: bool,
    /// Number of uses.
    pub uses: u64,
    /// Last use.
    pub last_access_at: Option<DateTime<Utc>>,
    /// Where the grant may be used.
    pub bindings: Bindings,
    /// Lifecycle state.
    pub status: GrantStatus,
    /// What of the command's output the agent may see. Set by the approver only.
    #[serde(default)]
    pub output_mode: OutputMode,
    /// Glob (`*`, `?`) over the whole command line; `None` = any command.
    #[serde(default)]
    pub command_pattern: Option<String>,
    /// Exact command line, compared literally (no glob: `*` and `?` are ordinary characters).
    /// Set for a Once approval of an ssh/scp command without a pattern. A grant that has it
    /// serves only that exact command, whatever `command_pattern` says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_exact: Option<String>,
    /// Set for the automatic grant of an agent-created secret: the grant follows the secret
    /// (resolved through the daemon's secret index), not the item it currently lives in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<crate::ids::SecretId>,
    /// `Secret` (default): access to fields of one item. `Exec`: a remembered approval of
    /// capture-only commands (`command_pattern` only); never grants secret access.
    #[serde(default, skip_serializing_if = "GrantKind::is_secret")]
    pub kind: GrantKind,
    /// Every use of this grant needs a fresh, light confirmation by an approver (I1,
    /// ADR 0020). Mirrored as `confirm: each_use`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm_each_use: bool,
    /// Generation counter (ADR 0039): incremented on every change by the approver (edit,
    /// narrowing, widening, extension, revoke), never on use. The signed record carries it;
    /// the revocation list in the vault stores the minimum generation per grant id, so an
    /// older signed copy of the row cannot come back.
    #[serde(default, skip_serializing_if = "is_zero_rev")]
    pub rev: u64,
}

/// Keeps unrevised rows in their old serialized form.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_zero_rev(r: &u64) -> bool {
    *r == 0
}

impl Grant {
    /// True if the grant's validity is within `max_secs` (`once` always is; unlimited never).
    #[must_use]
    pub fn within_secs(&self, max_secs: u64) -> bool {
        self.once
            || self.expires_at.is_some_and(|e| {
                u64::try_from((e - self.granted_at).num_seconds()).is_ok_and(|d| d <= max_secs)
            })
    }

    /// The command scope as shown to a person (see [`command_scope`]).
    #[must_use]
    pub fn command_scope(&self) -> Option<String> {
        command_scope(self.command_pattern.as_deref(), self.command_exact.as_deref())
    }

    /// True if the grant is bound to a command line (pattern or exact command).
    #[must_use]
    pub const fn is_command_bound(&self) -> bool {
        self.command_pattern.is_some() || self.command_exact.is_some()
    }

    /// True if the caller may use this grant: the bindings match and, for a caller that comes
    /// through a `shared` relay, the grant is bound to exactly that relay host (not `*`) and
    /// is not longer than `shared_max_grant` (ADR 0018).
    #[must_use]
    pub fn usable_by(&self, c: &CallerContext) -> bool {
        if !self.bindings.matches(c) {
            return false;
        }
        match c.relay.as_ref().filter(|r| r.is_shared()) {
            None => true,
            // A workload proves its identity with a JWT on every connection, not with the Unix
            // account of the shared host: only the host binding applies; the lifetime is
            // limited by `[oidc] max_grant` when the grant is created (ADR 0029).
            Some(_) if c.oidc.is_some() => {
                self.bindings.host.is_some() && self.bindings.host.as_deref() == c.host.as_deref()
            }
            Some(r) => {
                self.bindings.host.is_some()
                    && self.bindings.host.as_deref() == c.host.as_deref()
                    && self.within_secs(r.shared_max_secs.unwrap_or(0))
            }
        }
    }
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
    /// Compare-only access to fields of one item (`verify_secret`, ADR 0019): serves
    /// verification requests, never reads. Not mirrored into the vault item.
    Verify,
}

impl GrantKind {
    /// True if the grant releases the value itself.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        *self == Self::Secret
    }
    /// The lower-case kind name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Exec => "exec",
            Self::Verify => "verify",
        }
    }
}

impl Grant {
    /// Placeholder item of an [`GrantKind::Exec`] grant.
    #[must_use]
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
            "SESA_EXEC=password".parse().unwrap_or_else(|_| unreachable!()),
        )
    }

    /// True if the time limit has passed (independent of `status`).
    #[must_use]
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
    /// The lower-case mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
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
            o => Err(format!("unknown output mode `{o}` (masked, exit-code-only, none)")),
        }
    }
}

/// Glob match of `pattern` against the whole of `text`: `*` = any run (also empty),
/// `?` = exactly one character, everything else literal.
#[must_use]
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

/// Verb of the command string of a signature request on a FORWARDED agent (ADR 0038, F1):
/// `ssh-sign-fwd <via> <host> <hostkey>`. Distinct from the local `ssh-sign <host> <hostkey>`
/// so that no grant or pattern for local ssh covers it (and the reverse).
pub const FORWARDED_SIGN_VERB: &str = "ssh-sign-fwd";

/// The text of a host key discovery's approved string in place of a remote command (J1): the
/// discovery connects as far as the key exchange and never authenticates on the destination, so
/// nothing is run there.
pub const DISCOVER_COMMAND: &str = "# sesa: learn the host key only, nothing is run on the host";

/// True for the approval string of a host key discovery (J1). No grant ever covers it: it is
/// always an explicit prompt, and an approval of it cannot be remembered.
#[must_use]
pub fn is_discovery_command(command: &str) -> bool {
    is_ssh_command_string(command) && command.trim_end().ends_with(DISCOVER_COMMAND)
}

/// Verb of the approval string of a WebAuthn assertion (ADR 0046): `passkey-get <rp> <origin>`.
pub const PASSKEY_GET_VERB: &str = "passkey-get";

/// Verb of the approval string of a passkey registration (ADR 0046):
/// `passkey-create <rp> <origin> <user name>`.
pub const PASSKEY_CREATE_VERB: &str = "passkey-create";

/// True for the approval string (or a pattern) of a WebAuthn assertion.
#[must_use]
pub fn is_passkey_get_command(command: &str) -> bool {
    command.strip_prefix(PASSKEY_GET_VERB).is_some_and(|r| r.starts_with(' '))
}

/// True for the approval string of a passkey registration.
#[must_use]
pub fn is_passkey_create_command(command: &str) -> bool {
    command.strip_prefix(PASSKEY_CREATE_VERB).is_some_and(|r| r.starts_with(' '))
}

/// True for any passkey approval string.
#[must_use]
pub fn is_passkey_command(command: &str) -> bool {
    is_passkey_get_command(command) || is_passkey_create_command(command)
}

/// True for the command string of a signature request on a forwarded agent.
#[must_use]
pub fn is_forwarded_sign_command(command: &str) -> bool {
    command.strip_prefix(FORWARDED_SIGN_VERB).is_some_and(|r| r.starts_with(' '))
}

/// True when the ssh/ssh-su approval string `command` carries the `-A` marker (agent forwarding
/// through sesa's own forward socket, F1).
#[must_use]
pub fn ssh_command_forwards_agent(command: &str) -> bool {
    is_ssh_command_string(command)
        && parse_ssh_parts(command.trim())
            .is_some_and(|p| p.markers.iter().any(|(m, _)| *m == "-A"))
}

/// Characters the host and the user of an ssh target must not contain: a host name, address
/// or alias never needs them, and a shell, ssh (`%` tokens) or a reader of the approval text
/// could give them a meaning.
pub const SSH_TARGET_REFUSED: [char; 10] = ['$', '`', ';', '%', '\'', '"', '|', '&', '<', '>'];

/// Longest part of an exact command shown by [`command_scope`].
const SCOPE_SHOWN_CHARS: usize = 120;

/// The command scope of a grant as shown to a person: the exact command of a Once approval (one
/// line, shortened) or the pattern; `None` = any command.
#[must_use]
pub fn command_scope(pattern: Option<&str>, exact: Option<&str>) -> Option<String> {
    let Some(cmd) = exact else {
        return pattern.map(str::to_owned);
    };
    let mut chars = cmd.chars().map(|c| if c.is_control() { ' ' } else { c });
    let mut shown: String = chars.by_ref().take(SCOPE_SHOWN_CHARS).collect();
    if chars.next().is_some() {
        shown.push('\u{2026}');
    }
    Some(format!("exactly this command (once): {shown}"))
}

/// True when `command` is an ssh/scp approval string (`ssh `, `ssh-su `, `ssh-session `,
/// `scp-up `, `scp-down `).
#[must_use]
pub fn is_ssh_command_string(command: &str) -> bool {
    ["ssh ", "ssh-su ", "ssh-session ", "scp-up ", "scp-down "]
        .iter()
        .any(|v| command.starts_with(v))
}

/// A parsed ssh/scp approval string: verb, login markers, destination token and the rest
/// (remote command for `ssh`, remote path and local path for transfers).
struct SshParts<'a> {
    /// First word of the string.
    verb: &'a str,
    /// Login markers with their values.
    markers: Vec<(&'a str, &'a str)>,
    /// Destination token (`[user@]host`; for transfers the part before the first `:`).
    dest: &'a str,
    /// Everything after the destination (for transfers: after the first `:`).
    rest: &'a str,
    /// A transfer string (`scp-up` / `scp-down`).
    scp: bool,
    /// `ssh-su` strings: the markers after the destination (`--su USER`, then optionally
    /// `--su-password ID`). `ssh-session` strings: `--profile NAME` or `--template HASH`, then
    /// optionally `--enable-password ID` (the `--` that follows is not part of `rest`). Empty
    /// for the other verbs.
    su: Vec<(&'a str, &'a str)>,
}

/// Parses an ssh/scp approval string; `None` if malformed.
fn parse_ssh_parts(s: &str) -> Option<SshParts<'_>> {
    let (verb, mut rest) = s.split_once(' ')?;
    let scp = match verb {
        "ssh" | "ssh-su" | "ssh-session" => false,
        "scp-up" | "scp-down" => true,
        _ => return None,
    };
    let mut markers = Vec::new();
    loop {
        let (tok, after) = rest.split_once(' ').unwrap_or((rest, ""));
        // `-A`: agent forwarding (F1), a marker without a value
        if tok == "-A" && !scp && verb != "ssh-session" {
            markers.push((tok, ""));
            rest = after;
            continue;
        }
        if matches!(tok, "--shell" | "-i" | "--password" | "-J" | "-p" | "--proxy") {
            let (val, after2) = after.split_once(' ')?;
            markers.push((tok, val));
            rest = after2;
            continue;
        }
        if scp {
            let (dest, tail) = tok.split_once(':')?;
            // `tail` starts the remote path; the rest keeps it plus the local path(s).
            let _ = tail;
            let full_rest = &rest[dest.len() + 1..];
            return Some(SshParts { verb, markers, dest, rest: full_rest, scp, su: Vec::new() });
        }
        let mut su = Vec::new();
        let mut rest = after;
        if verb == "ssh-su" {
            // `--su USER [--su-password ID]` once per step of the chain, then the command:
            // the su users are part of the string. A command never starts with `--su` or
            // `--su-password` (the client and the daemon refuse it), so this is unambiguous.
            let mut steps = 0;
            while let Some((m, v, r)) = take_marker(rest) {
                if m != "--su" || steps == SU_CHAIN_MAX {
                    break;
                }
                steps += 1;
                su.push((m, v));
                rest = r;
                if let Some((m, v, r)) = take_marker(rest)
                    && m == "--su-password"
                {
                    su.push((m, v));
                    rest = r;
                }
            }
            if steps == 0 {
                return None;
            }
        }
        if verb == "ssh-session" {
            // `--profile NAME | --template HASH [--enable-password ID] -- <commands>`
            let (m, v, r) = take_marker(rest)?;
            if m != "--profile" && m != "--template" {
                return None;
            }
            su.push((m, v));
            rest = r;
            if let Some((m, v, r)) = take_marker(rest)
                && m == "--enable-password"
            {
                su.push((m, v));
                rest = r;
            }
            rest = rest.strip_prefix("-- ")?;
        }
        return Some(SshParts { verb, markers, dest: tok, rest, scp, su });
    }
}

/// Splits `--flag value rest` into its parts (`None` when it has another shape).
fn take_marker(s: &str) -> Option<(&str, &str, &str)> {
    let (m, after) = s.split_once(' ')?;
    if !m.starts_with("--") {
        return None;
    }
    let (v, rest) = after.split_once(' ')?;
    (!v.is_empty()).then_some((m, v, rest))
}

/// Matches a command pattern against a command. Commands that are ssh/scp approval strings
/// (`ssh ...`, `ssh-su ...`, `scp-up ...`, `scp-down ...`) are matched token-aware (ADR 0038): the verb, the
/// login markers (`-A` agent forwarding, `--shell`, `-i`, `--password`, `-J`, `-p`) and the destination are matched token by token
/// (`*` never crosses a space, markers must match exactly, a pattern without markers does not
/// cover a command with markers; the lone `ssh *`, `scp-up *`, `scp-down *` match everything); only the remote
/// command / path part is a plain glob. Other commands use [`glob_match`].
#[must_use]
pub fn command_pattern_match(pattern: &str, command: &str) -> bool {
    if !is_ssh_command_string(command) {
        return glob_match(pattern, command);
    }
    // `ssh *`: any ssh command, explicitly.
    // (not for a string that forwards the agent, F1: that needs a pattern with `-A`)
    if pattern == "ssh *" && command.starts_with("ssh ") && !ssh_command_forwards_agent(command) {
        return true;
    }
    if pattern == "ssh-su *"
        && command.starts_with("ssh-su ")
        && !ssh_command_forwards_agent(command)
    {
        return true;
    }
    if pattern == "scp-up *" && command.starts_with("scp-up ") {
        return true;
    }
    if pattern == "scp-down *" && command.starts_with("scp-down ") {
        return true;
    }
    let (Some(pp), Some(cp)) = (parse_ssh_parts(pattern), parse_ssh_parts(command)) else {
        return false;
    };
    if pp.verb != cp.verb || pp.scp != cp.scp || pp.markers.len() != cp.markers.len() {
        return false;
    }
    for ((pm, pv), (cm, cv)) in pp.markers.iter().zip(&cp.markers) {
        if pm != cm || !marker_value_match(pm, pv, cv) {
            return false;
        }
    }
    if cp.dest.is_empty() || !destination_match(pp.dest, cp.dest) {
        return false;
    }
    // ssh-su: the su user (and its password marker) must match token by token
    if pp.su.len() != cp.su.len() {
        return false;
    }
    for ((pm, pv), (cm, cv)) in pp.su.iter().zip(&cp.su) {
        // the template of a device session is bound by its hash: never a glob
        let same = if *pm == "--template" { pv == cv } else { glob_match(pv, cv) };
        if pm != cm || !same {
            return false;
        }
    }
    if pp.rest.is_empty() {
        return cp.rest.is_empty();
    }
    glob_match(pp.rest, cp.rest)
}

/// Matches the value of a login marker: the route of `-J` hop by hop ([`jump_match`]), every
/// other marker as a plain glob.
fn marker_value_match(marker: &str, pattern: &str, value: &str) -> bool {
    match marker {
        "-J" => jump_match(pattern, value),
        "--proxy" => proxy_match(pattern, value),
        _ => glob_match(pattern, value),
    }
}

/// Matches the proxy of a `--proxy` marker (`scheme://[userinfo@]host:port`, ADR 0047): the
/// scheme exactly, the user information (present on both sides or on neither) and `host:port`
/// as separate globs, so that a `*` in the host never matches a user name that looks like it.
fn proxy_match(pattern: &str, value: &str) -> bool {
    fn split(s: &str) -> Option<(&str, Option<&str>, &str)> {
        let (scheme, rest) = s.split_once("://")?;
        Some(match rest.rsplit_once('@') {
            Some((u, a)) => (scheme, Some(u), a),
            None => (scheme, None, rest),
        })
    }
    let (Some((ps, pu, pa)), Some((vs, vu, va))) = (split(pattern), split(value)) else {
        return false;
    };
    let user_ok = match (pu, vu) {
        (None, None) => true,
        (Some(p), Some(v)) => glob_match(p, v),
        _ => false,
    };
    ps == vs && user_ok && glob_match(pa, va)
}

/// `command` without the `***` that redacts a proxy password in its `--proxy` marker: what is
/// left shows whether the command itself holds glob characters (the redaction matches itself).
#[must_use]
pub fn without_proxy_redaction(command: &str) -> std::borrow::Cow<'_, str> {
    if is_ssh_command_string(command)
        && let Some(p) = parse_ssh_parts(command)
        && let Some((_, v)) = p.markers.iter().find(|(m, _)| *m == "--proxy")
        && v.contains(":***@")
    {
        return command.replacen(v, &v.replacen(":***@", ":@", 1), 1).into();
    }
    command.into()
}

/// Matches the route of a `-J` marker (`hop[~i=FP|~pw=ID],hop...`, ADR 0038, J1) hop by hop:
/// the same number of hops; of every hop the host part (before the first `~`, `[user@]host[:port]`)
/// is a glob whose `*` never crosses a `~` or `,` (the hops are split first), and the `~...`
/// decoration (the hop's login) must be exactly equal. So `bastion*` covers `bastion2~i=FP` only
/// when the decoration is spelled out, never an extra hop or another login of a hop.
fn jump_match(pattern: &str, value: &str) -> bool {
    let (ph, vh): (Vec<&str>, Vec<&str>) =
        (pattern.split(',').collect(), value.split(',').collect());
    if ph.len() != vh.len() {
        return false;
    }
    ph.iter().zip(&vh).all(|(p, v)| {
        let split = |h: &'_ str| match h.find('~') {
            Some(i) => (h[..i].to_owned(), h[i..].to_owned()),
            None => (h.to_owned(), String::new()),
        };
        let (phost, pdeco) = split(p);
        let (vhost, vdeco) = split(v);
        pdeco == vdeco && glob_match(&phost, &vhost)
    })
}

/// What an `ssh-session` approval string asks for (for approval displays, ADR 0045).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSessionInfo {
    /// The ssh login user when the string names one.
    pub ssh_user: Option<String>,
    /// Destination host.
    pub host: String,
    /// Built-in profile name.
    pub profile: Option<String>,
    /// SHA-256 of a template the agent wrote.
    pub template: Option<String>,
    /// The string names a vault item for the enable password (`--enable-password`).
    pub enable_password: bool,
    /// The commands typed into the session, in order.
    pub commands: Vec<String>,
}

/// Takes an `ssh-session` approval string apart; `None` for every other string.
#[must_use]
pub fn ssh_session_info(command: &str) -> Option<SshSessionInfo> {
    let command = command.trim();
    if !command.starts_with("ssh-session ") {
        return None;
    }
    let p = parse_ssh_parts(command)?;
    let first = p.su.first()?;
    let (ssh_user, host) = match p.dest.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, p.dest),
    };
    Some(SshSessionInfo {
        ssh_user,
        host: host.to_owned(),
        profile: (first.0 == "--profile").then(|| first.1.to_owned()),
        template: (first.0 == "--template").then(|| first.1.to_owned()),
        enable_password: p.su.len() > 1,
        commands: crate::device::split_commands(p.rest),
    })
}

/// Most `su` steps of one `ssh-su` execution (`--su root --su postgres ...`).
pub const SU_CHAIN_MAX: usize = 4;

/// What an `ssh-su` approval string asks for (for approval displays).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSuInfo {
    /// The ssh login user when the string names one.
    pub ssh_user: Option<String>,
    /// Destination host.
    pub host: String,
    /// The user the command runs as: the target of the last `su` step.
    pub su_user: String,
    /// The string names a vault login for the su password of any step (`--su-password`).
    pub su_password: bool,
    /// Every `su` step in order: its target user and whether the string names a vault login
    /// for its password.
    pub chain: Vec<(String, bool)>,
    /// Command to run.
    pub command: String,
}

/// Takes an `ssh-su` approval string apart; `None` for every other string.
#[must_use]
pub fn ssh_su_info(command: &str) -> Option<SshSuInfo> {
    let command = command.trim();
    if !command.starts_with("ssh-su ") {
        return None;
    }
    let p = parse_ssh_parts(command)?;
    let mut chain: Vec<(String, bool)> = Vec::new();
    for (m, v) in &p.su {
        if *m == "--su" {
            chain.push(((*v).to_owned(), false));
        } else if let Some(last) = chain.last_mut() {
            last.1 = true;
        }
    }
    let (ssh_user, host) = match p.dest.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, p.dest),
    };
    Some(SshSuInfo {
        ssh_user,
        host: host.to_owned(),
        su_user: chain.last()?.0.clone(),
        su_password: chain.iter().any(|(_, pw)| *pw),
        chain,
        command: p.rest.to_owned(),
    })
}

/// Matches a `[user@]host` destination token: split at the last `@`, the host part is a glob,
/// the user parts must match (a pattern without user only covers a command without user; a glob
/// in the pattern's user never crosses an `@`). So `web*` does not cover `webroot@evil.host`
/// and `*.example.org` does not cover `root@a.example.org`.
fn destination_match(pattern: &str, dest: &str) -> bool {
    let split = |s: &'_ str| match s.rfind('@') {
        Some(i) => (Some(s[..i].to_owned()), s[i + 1..].to_owned()),
        None => (None, s.to_owned()),
    };
    let (pu, ph) = split(pattern);
    let (cu, ch) = split(dest);
    let user_ok = match (pu, cu) {
        (None, None) => true,
        (Some(pu), Some(cu)) => !cu.contains('@') && glob_match(&pu, &cu),
        _ => false,
    };
    user_ok && !ch.is_empty() && glob_match(&ph, &ch)
}

/// True when a grant pattern for `ssh` / `ssh-su` strings lets its holder log in to the account
/// of the `ssh-su` string `command` (`[user@]host --su ...`): the destination matches (a
/// missing user on either side is treated as a possible match, so the finding errs on the
/// warning side). `ssh *` / `ssh-su *` cover every account. Used by the request review (S1b):
/// an agent that controls the ssh account can capture the su password typed there.
#[must_use]
pub fn ssh_pattern_reaches_account(pattern: &str, command: &str) -> bool {
    let Some(cp) = parse_ssh_parts(command) else {
        return false;
    };
    if cp.scp {
        return false;
    }
    if pattern == "ssh *" || pattern == "ssh-su *" {
        return true;
    }
    let Some(pp) = parse_ssh_parts(pattern) else {
        return false;
    };
    if pp.scp || cp.dest.is_empty() {
        return false;
    }
    if destination_match(pp.dest, cp.dest) {
        return true;
    }
    let host = |d: &str| d.rsplit('@').next().unwrap_or(d).to_owned();
    let has_user = |d: &str| d.contains('@');
    (!has_user(pp.dest) || !has_user(cp.dest)) && glob_match(&host(pp.dest), &host(cp.dest))
}

/// Destination (`[user@]host`) and `-p` port of an ssh/scp approval command string.
#[must_use]
pub fn ssh_destination(command: &str) -> Option<(&str, Option<&str>)> {
    let p = parse_ssh_parts(command.trim())?;
    let port = p.markers.iter().find(|(m, _)| *m == "-p").map(|(_, v)| *v);
    (!p.dest.is_empty()).then_some((p.dest, port))
}

/// The "this host" pattern of an ssh/scp approval command string (ADR 0038): everything up to
/// and including the host token (login markers `-A` (agent forwarding), `--shell`, `-i`, `--password`, `-J` (the route), `-p`, `--proxy`, `user@` kept; for
/// `ssh-su` also `--su USER [--su-password ID]`), then ` *` for `ssh` / `ssh-su` or `*` after
/// `host:` for `scp-up` / `scp-down`.
/// `None` for other commands, malformed strings, or when a glob character (`*`, `?`) is in the
/// kept part (the pattern could never be narrower than the approved host).
#[must_use]
pub fn ssh_host_pattern(command: &str) -> Option<String> {
    let command = command.trim();
    let (verb, rest) = command.split_once(' ')?;
    let scp = match verb {
        "ssh" | "ssh-su" | "ssh-session" => false,
        "scp-up" | "scp-down" => true,
        _ => return None,
    };
    let mut toks = rest.split(' ');
    let mut kept = vec![verb.to_owned()];
    let mut su_tail: Vec<String> = Vec::new();
    loop {
        let t = toks.next()?;
        match t {
            "-A" if !scp && verb != "ssh-session" => kept.push(t.to_owned()),
            "--shell" | "-i" | "--password" | "-J" | "-p" | "--proxy" => {
                kept.push(t.to_owned());
                kept.push(toks.next()?.to_owned());
            }
            _ => {
                let target = if scp {
                    let (h, r) = t.split_once(':')?;
                    if r.is_empty() && toks.clone().next().is_none() {
                        return None;
                    }
                    h
                } else {
                    if verb == "ssh-su" {
                        // the su chain binds too: `--su USER [--su-password ID]` per step
                        let mut steps = 0;
                        while toks.clone().next() == Some("--su") && steps < SU_CHAIN_MAX {
                            toks.next();
                            steps += 1;
                            su_tail.push("--su".to_owned());
                            su_tail.push(toks.next()?.to_owned());
                            if toks.clone().next() == Some("--su-password") {
                                toks.next();
                                su_tail.push("--su-password".to_owned());
                                su_tail.push(toks.next()?.to_owned());
                            }
                        }
                        if steps == 0 {
                            return None;
                        }
                    }
                    if verb == "ssh-session" {
                        // profile or template and the enable password item bind too
                        let m = toks.next()?;
                        if m != "--profile" && m != "--template" {
                            return None;
                        }
                        su_tail.push(m.to_owned());
                        su_tail.push(toks.next()?.to_owned());
                        if toks.clone().next() == Some("--enable-password") {
                            toks.next();
                            su_tail.push("--enable-password".to_owned());
                            su_tail.push(toks.next()?.to_owned());
                        }
                        if toks.next()? != "--" {
                            return None;
                        }
                        su_tail.push("--".to_owned());
                    }
                    // a command must follow the host
                    toks.next()?;
                    t
                };
                let host = target.rsplit('@').next().unwrap_or(target);
                if target.is_empty() || host.is_empty() || target.starts_with('-') {
                    return None;
                }
                kept.push(if scp { format!("{target}:") } else { target.to_owned() });
                kept.append(&mut su_tail);
                break;
            }
        }
    }
    let head = kept.join(" ");
    // the `***` of a redacted proxy password matches itself and is no wildcard of the user's
    let mut checked = kept.clone();
    if let Some(i) = checked.iter().position(|w| w == "--proxy")
        && let Some(v) = checked.get_mut(i + 1)
    {
        *v = v.replacen(":***@", ":@", 1);
    }
    if checked.join(" ").contains(['*', '?']) {
        return None;
    }
    Some(if scp { format!("{head}*") } else { format!("{head} *") })
}

/// How the values are to be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Injected into a child process; never shown.
    Exec,
    /// Returned to the caller in plain form (needs `allow_reveal`).
    Reveal,
    /// Compare a candidate value with a stored field; only `match` / `no_match` is returned
    /// (ADR 0019). Never reveals the value.
    Verify,
}

/// An agent's request for access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    /// Request id.
    pub id: RequestId,
    /// Requesting agent.
    pub agent_id: AgentId,
    /// Item as the agent named it.
    pub item: ItemRefInput,
    /// Requested fields and target names.
    pub mapping: Mapping,
    /// Reason the agent gave.
    pub reason: String,
    /// How values would be delivered.
    pub mode: AccessMode,
    /// Who is asking.
    pub caller: CallerContext,
    /// Request time.
    pub created_at: DateTime<Utc>,
    /// Command line the agent wants to run (for command-bound grants and approval prompts).
    #[serde(default)]
    pub command: Option<String>,
}

/// Kind of an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// Secret access served.
    AccessAllowed,
    /// Secret access refused.
    AccessDenied,
    /// An approval prompt was raised.
    ApprovalRequested,
    /// A request was approved.
    ApprovalGranted,
    /// A request was denied.
    ApprovalDenied,
    /// Nobody answered a request in time.
    ApprovalTimedOut,
    /// A grant was withdrawn.
    GrantRevoked,
    /// An approver edited a grant (detail lists the changed attributes, never values).
    GrantUpdated,
    /// An agent renewed its lease.
    LeaseRenewed,
    /// An agent lease ran out.
    LeaseExpired,
    /// An agent was paired.
    AgentPaired,
    /// An agent was removed.
    AgentRemoved,
    /// An account was unlocked.
    Unlocked,
    /// An account was locked.
    Locked,
    /// Legacy: a grant mirror write failed (the mirror was removed by ADR 0039; old audit
    /// logs still contain it).
    MirrorFailed,
    /// A stored grant does not verify against the signing key of its account and is not served
    /// (detail: account, reason; never values, ADR 0039).
    GrantSignatureInvalid,
    /// The grant store of an account was migrated to signed records and the old vault mirror
    /// fields were removed (detail: counts).
    GrantStoreMigrated,
    /// The grant signing key of an account was rotated (detail: account, counts).
    GrantKeyRotated,
    /// The grant signing key of an account cannot be read or created (detail: account, why);
    /// its grants are not served.
    GrantKeyUnavailable,
    /// The revocation list of an account exceeded its capacity and the entries closest to
    /// their end were dropped (detail: account, count).
    GrantRevokedOverflow,
    /// Revocation entries could not be written to the vault (detail: account, count, attempt);
    /// until they are, they are held only in the unauthenticated local store.
    GrantRevokedFlushFailed,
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
    /// An approver changed the trust level of a paired relay (detail: relay host, old and new
    /// level).
    RelayTrustChanged,
    /// An approver set or cleared the per-agent trust override for requests that come through a
    /// relay (detail: old and new override, `inherit` = none).
    AgentRemoteTrustChanged,
    /// A read through the Vault-compatible API (ADR 0026; detail: `outcome=read|denied|...`,
    /// path and field names, never values).
    VaultApiRead,
    /// An OIDC token was presented (ADR 0029; detail: `outcome=ok|rejected`, issuer, identity,
    /// the reason of a rejection; never the token or claim values beyond the identity).
    OidcLogin,
    /// A docker / git credential helper request (detail: helper, op, target host, outcome;
    /// never values or paths with tokens).
    CredentialHelper,
    /// A candidate value was compared with a stored field (detail: outcome `match`,
    /// `no_match` or `error`, source kind, field; never values, lengths or partial results).
    SecretVerified,
    /// An approver created a personal folder while placing (detail: account and name).
    FolderCreated,
    /// An approver created an organization collection while placing (detail: account, org,
    /// name).
    CollectionCreated,
    /// An approver confirmed one use of a grant (item policy or grant flag, I1).
    UseConfirmed,
    /// An approver denied (or nobody confirmed) one use of a grant; the grant stays.
    UseDenied,
    /// An approver changed the item policy `sesa_policy` of an item (detail: confirm mode).
    ItemPolicyChanged,
    /// A CLI approver session was opened (detail: method, tty, pid; never secrets).
    ApproverSessionOpened,
    /// A CLI approver session ended (detail: reason).
    ApproverSessionClosed,
    /// A presence check failed or an approver connection was refused (detail: reason).
    ApproverSessionDenied,
    /// The daemon runs with `[approver] cli_presence = "off"` (detail: reason/start).
    ApproverPresenceOff,
    /// A configuration was accepted without a confirmation: first start (`reason=bootstrap`) or
    /// the start flag `--accept-config` (`reason=start_flag`), ADR 0024.
    ConfigAccepted,
    /// A configuration change that weakens guarded settings is held (detail: keys only).
    ConfigChangeHeld,
    /// An approver accepted the held change (detail: keys, actor `gui` or `cli`).
    ConfigChangeAccepted,
    /// An approver rejected the held change (detail: keys, actor).
    ConfigChangeRejected,
    /// A hub tunnel to a gateway came up (detail: gateway name, destination).
    HubTunnelUp,
    /// A hub tunnel that was up ended (detail: gateway, how long it was up, exit status).
    HubTunnelDown,
    /// A hub tunnel could not be established (detail: gateway, exit status, last ssh error line).
    HubTunnelFailed,
    /// A remote approver connected to the hub's approver socket (detail: name, desktop id).
    RemoteApproverConnected,
    /// A connection to the approver socket was refused (detail: claimed name, reason; never
    /// keys or signatures).
    RemoteApproverRefused,
    /// A remote approver sent a request that changes something or reads a sensitive list
    /// (detail: the request type; the approver is in [`AuditEvent::approver`]).
    RemoteApproverAction,
    /// An allowing decision asked for Windows Hello (`[approver] hello_confirm`; detail:
    /// `result=verified|cancelled|unavailable` and the request, never values).
    HelloConfirm,
    /// Desktop: a hub was attached (detail: name, ssh destination, claimed approver name).
    HubAttached,
    /// Desktop: a hub was detached.
    HubDetached,
    /// Desktop: the hub approver key was created as a vault item (detail: account; never the key).
    HubApproverKeyStored,
    /// Desktop: a legacy `hub-approver.key` file was imported into the vault and deleted.
    HubApproverKeyMigrated,
    /// Desktop: the ssh process of a hub link ended or could not start (detail: hub, exit status
    /// and the last ssh stderr lines, bounded; never keys).
    HubLinkFailed,
    /// Desktop: a stdio link to a `sesa remote` host was set up (detail: name, host).
    RemoteLinkAdded,
    /// Desktop: a stdio link to a `sesa remote` host was removed (detail: name).
    RemoteLinkRemoved,
    /// Desktop: the ssh process of a `sesa remote` stdio link ended or could not start (detail:
    /// name and the last ssh stderr lines, bounded).
    RemoteLinkFailed,
    /// Hub: a notification went out (detail: channels, count; never URLs with secrets).
    HubNotifySent,
    /// Hub: a notification could not be sent (detail: channel, error).
    HubNotifyFailed,
    /// A connection from a container with another uid than the daemon's was dropped (detail:
    /// container id, uid, how to fix it; ADR 0031).
    ContainerUidRejected,
    /// The local model review of a request finished (ADR 0037, R2; detail: `review_llm=<codes>`
    /// or `review_llm=failed:<reason>`, never messages or the prompt).
    ReviewLlm,
    /// The on-demand deep model review finished (ADR 0037, R3; detail like `review_llm`, plus
    /// `model=<name>`; never messages or the prompt).
    ReviewLlmDeep,
    /// An `ssh_exec` run ended, or its one-shot ssh-agent signed (ADR 0038; detail: host,
    /// resolved hostname/port/user, key fingerprint or `local-agent`, command, exit code,
    /// duration; never output or values).
    SshExec,
    /// An `ssh_su_exec` / `sesa ssh --su` run ended (ADR 0038, S1; detail like `ssh_exec` plus
    /// `su_user=<name>` and `su_password=served|none`; never output or values).
    SshSuExec,
    /// An `ssh_session` / `sesa ssh --session` run ended, or its enable password was released
    /// (ADR 0045; detail like `ssh_exec` plus `profile=<name>` or `template=<sha256>` and
    /// `enable_password=served|none`; never output or values).
    SshSession,
    /// An `ssh_copy` / `sesa scp` transfer ended (ADR 0038, X4; detail: command string with
    /// direction, host, remote and local path, resolved hostname/port/user, key fingerprint or
    /// `local-agent`/`password`, bytes, exit code, duration; never file contents).
    SshCopy,
    /// First contact with a host was approved and the inventory entry created (ADR 0038, X2;
    /// detail: name, hostname, port, host key fingerprints, key; never secrets).
    SshHostAdded,
    /// The scanned host keys of a host differ from the inventory; the connection was refused
    /// (detail: name, hostname, port, old and new fingerprints).
    SshHostkeyChanged,
    /// An approver accepted new host keys for a host (`sesa hosts rekey`).
    SshHostRekeyed,
    /// An approver removed a host from the inventory.
    SshHostForgotten,
    /// System facts of a host were collected or failed (detail: host, fields or the error).
    SshFactsCollected,
    /// An event kind this version does not know (a newer daemon wrote it): older clients show
    /// the entry instead of failing to read the whole log. Never written by this version.
    #[serde(other)]
    Unknown,
}

/// Audit log entry. Never contains secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// When it happened.
    pub timestamp: DateTime<Utc>,
    /// What happened.
    pub kind: AuditKind,
    /// Agent involved.
    pub agent_id: Option<AgentId>,
    /// Grant involved.
    pub grant_id: Option<GrantId>,
    /// Display name of the item (and requested selectors), never values.
    pub item: Option<String>,
    /// [`CallerContext::summary`].
    pub caller: Option<String>,
    /// Free-form detail (deny reason, error text without secrets).
    pub detail: Option<String>,
    /// Name of the remote approver that caused the event on a hub (ADR 0028): every decision,
    /// pairing, unlock and configuration accept of a remote approver carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
}

impl AuditEvent {
    /// An event of `kind` with every optional field unset.
    #[must_use]
    pub const fn new(timestamp: DateTime<Utc>, kind: AuditKind) -> Self {
        Self {
            timestamp,
            kind,
            agent_id: None,
            grant_id: None,
            item: None,
            caller: None,
            detail: None,
            approver: None,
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
            oidc: None,
            container: None,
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
            scope: crate::scope::SearchScope::default(),
            relay: None,
            remote_trust: None,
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
            item: ResolvedItem { item_ref: item_ref(), display_name: "DB prod".into() },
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
            command_exact: None,
            secret_id: None,
            kind: GrantKind::Secret,
            confirm_each_use: false,
            rev: 0,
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
        assert!(serde_json::from_value::<Agent>(old).unwrap().token_hash.is_some());
    }

    fn via_relay(host: &str, trust: Option<RelayTrust>, max: Option<u64>) -> CallerContext {
        CallerContext {
            pid: 1,
            uid: 1,
            exe: None,
            cwd: None,
            anchor_exe: None,
            anchor_label: None,
            host: Some(host.into()),
            remote: true,
            relay: Some(RemoteCaller {
                relay_id: crate::ids::AgentId::new(),
                relay_host: host.into(),
                relay_user: "ci".into(),
                chain: Vec::new(),
                project: None,
                route: Some(ReportedRoute {
                    desktop_id: Some("desk-1".into()),
                    sshd_pid: Some(42),
                    ..Default::default()
                }),
                trust,
                shared_max_secs: max,
                trust_override: false,
            }),
            oidc: None,
            container: None,
        }
    }

    #[test]
    fn shared_relay_uses_only_host_bound_short_grants() {
        let a = agent(1);
        let mut g = grant(&a, "X=password");
        g.bindings.host = Some("build-1".into());
        g.granted_at = t(0);
        g.expires_at = Some(t(0) + chrono::Duration::minutes(10));
        let shared = via_relay("build-1", Some(RelayTrust::Shared), Some(900));
        assert!(g.usable_by(&shared));
        // longer than the limit, unlimited, wildcard host, local-only: not usable
        g.expires_at = Some(t(1));
        assert!(!g.usable_by(&shared));
        g.expires_at = None;
        assert!(!g.usable_by(&shared));
        g.expires_at = Some(t(0) + chrono::Duration::minutes(10));
        g.bindings.host = Some("*".into());
        assert!(!g.usable_by(&shared));
        assert!(g.usable_by(&via_relay("build-1", Some(RelayTrust::Personal), None)));
        g.bindings.host = None;
        assert!(!g.usable_by(&shared));
        // once is always within the limit; legacy (no trust) behaves as personal
        g.bindings.host = Some("build-1".into());
        g.once = true;
        g.expires_at = None;
        assert!(g.usable_by(&shared));
        g.once = false;
        assert!(g.usable_by(&via_relay("build-1", None, None)));
    }

    #[test]
    fn a_route_binds_the_approval_to_its_jump_hosts() {
        let route = "bastion~i=SHA256:abc,ops@inner:2200~pw=0b0e7c64-0000-4000-8000-000000000001";
        let cmd = format!("ssh -i SHA256:x -J {route} -p 22 web1 uptime");
        let host = ssh_host_pattern(&cmd).unwrap();
        assert_eq!(host, format!("ssh -i SHA256:x -J {route} -p 22 web1 *"));
        assert!(command_pattern_match(&host, &cmd));
        // the same host through another route (or none) is not covered, and vice versa
        let other = "ssh -i SHA256:x -J evil -p 22 web1 uptime";
        assert!(!command_pattern_match(&host, other));
        assert!(!command_pattern_match(&host, "ssh -i SHA256:x -p 22 web1 uptime"));
        assert!(!command_pattern_match("ssh -i SHA256:x -p 22 web1 *", &cmd));
        // a glob in the route of a pattern matches hop by hop: it never crosses a hop (`,`)
        assert!(!command_pattern_match(
            "ssh -J bastion web1 *",
            "ssh -J bastion~i=SHA256:abc,evil web1 id"
        ));
        assert!(!command_pattern_match("ssh -J bastion* web1 *", "ssh -J bastion,evil web1 id"));
        assert!(!command_pattern_match("ssh -J bastion* web1 *", "ssh -J bastion1,evil,x web1 id"));
        // ... nor the decoration of a hop (`~`): its login must be spelled out exactly
        assert!(!command_pattern_match(
            "ssh -J bastion* web1 *",
            "ssh -J bastion~i=SHA256:abc web1 id"
        ));
        assert!(!command_pattern_match(
            "ssh -J bastion~i=SHA256:abc web1 *",
            "ssh -J bastion~i=SHA256:other web1 id"
        ));
        assert!(!command_pattern_match(
            "ssh -J bastion~i=* web1 *",
            "ssh -J bastion~i=SHA256:abc web1 id"
        ));
        assert!(command_pattern_match("ssh -J bastion* web1 *", "ssh -J bastion2 web1 id"));
        assert!(command_pattern_match(
            "ssh -J bastion*~i=SHA256:abc,ops@inner:2200 web1 *",
            "ssh -J bastion2~i=SHA256:abc,ops@inner:2200 web1 id"
        ));
        // hop counts must agree
        assert!(!command_pattern_match("ssh -J b1,b2 web1 *", "ssh -J b1 web1 id"));
    }

    #[test]
    fn the_forwarding_marker_binds_grants_both_ways() {
        let m = command_pattern_match;
        let fwd = "ssh -A -i SHA256:A web1 git pull";
        let plain = "ssh -i SHA256:A web1 git pull";
        let fwd_pat = ssh_host_pattern(fwd).unwrap();
        let plain_pat = ssh_host_pattern(plain).unwrap();
        assert_eq!(fwd_pat, "ssh -A -i SHA256:A web1 *");
        assert!(m(&fwd_pat, fwd));
        assert!(!m(&fwd_pat, plain));
        assert!(!m(&plain_pat, fwd));
        assert!(m(&plain_pat, plain));
        // the lone `ssh *` does not cover forwarding; a pattern naming it does
        assert!(m("ssh *", plain));
        assert!(!m("ssh *", fwd));
        assert!(!m("ssh-su *", "ssh-su -A web1 --su root id"));
        assert!(ssh_command_forwards_agent(fwd));
        assert!(ssh_command_forwards_agent("ssh-su -A web1 --su root id"));
        assert!(!ssh_command_forwards_agent(plain));
        // a marker inside the remote command does not count
        assert!(!ssh_command_forwards_agent("ssh web1 -A id"));
        assert!(!ssh_command_forwards_agent("scp-up -A web1:/a /b"));
        // forwarded signature strings
        assert!(is_forwarded_sign_command("ssh-sign-fwd web1 host SHA256:k"));
        assert!(!is_forwarded_sign_command("ssh-sign host SHA256:k"));
        assert!(!m("ssh-sign * *", "ssh-sign-fwd web1 host SHA256:k"));
        assert!(m("ssh-sign-fwd web1 * *", "ssh-sign-fwd web1 host SHA256:k"));
        assert!(!m("ssh-sign-fwd web1 * *", "ssh-sign-fwd web2 host SHA256:k"));
    }

    #[test]
    fn ssh_host_pattern_keeps_markers_and_cannot_widen() {
        let p = |c: &str| ssh_host_pattern(c);
        assert_eq!(p("ssh web1 uptime").as_deref(), Some("ssh web1 *"));
        assert_eq!(
            p("ssh -i SHA256:abc -p 2222 root@web1 ls -l /").as_deref(),
            Some("ssh -i SHA256:abc -p 2222 root@web1 *")
        );
        assert_eq!(
            p("ssh --password 0b0e7c64-0000-4000-8000-000000000001 web1 id").as_deref(),
            Some("ssh --password 0b0e7c64-0000-4000-8000-000000000001 web1 *")
        );
        assert_eq!(
            p("scp-down -i SHA256:abc db1:/var/x /tmp/x").as_deref(),
            Some("scp-down -i SHA256:abc db1:*")
        );
        assert_eq!(p("scp-up u@db1:/a /b").as_deref(), Some("scp-up u@db1:*"));
        // the remote shell marker (R1) binds like the login markers
        assert_eq!(p("ssh --shell cmd web1 dir").as_deref(), Some("ssh --shell cmd web1 *"));
        assert!(command_pattern_match("ssh --shell cmd web1 *", "ssh --shell cmd web1 dir"));
        assert!(!command_pattern_match("ssh web1 *", "ssh --shell cmd web1 dir"));
        assert!(!command_pattern_match(
            "ssh --shell cmd web1 *",
            "ssh --shell powershell web1 dir"
        ));
        assert!(!command_pattern_match("ssh --shell cmd web1 *", "ssh web1 dir"));
        assert!(command_pattern_match("ssh *", "ssh --shell cmd web1 dir"));
        // not ssh, malformed, or glob characters: no suggestion
        assert_eq!(p("psql -c x"), None);
        assert_eq!(p("ssh web1"), None);
        assert_eq!(p("ssh web* ls"), None);
        assert_eq!(p("ssh w?b1 ls"), None);
        assert_eq!(p("ssh -i SHA256:a*c web1 ls"), None);
        assert_eq!(p("scp-up db*:/a /b"), None);
        assert_eq!(p("scp-up db1 /b"), None);
        assert_eq!(p("ssh @ ls"), None);
    }

    #[test]
    fn the_proxy_marker_binds_grants_and_its_user_part() {
        let cmd = "ssh --proxy socks5h://127.0.0.1:1080 web1 uptime";
        assert!(command_pattern_match(cmd, cmd));
        assert!(command_pattern_match("ssh --proxy socks5h://*:1080 web1 *", cmd));
        assert!(!command_pattern_match("ssh web1 *", cmd));
        assert!(!command_pattern_match(
            "ssh --proxy socks5h://127.0.0.1:1080 web1 *",
            "ssh web1 id"
        ));
        assert!(!command_pattern_match("ssh --proxy socks5://127.0.0.1:1080 web1 *", cmd));
        // a user name never stands in for the host
        let evil = "ssh --proxy http://proxy:***@evil.host:3128 web1 id";
        assert!(!command_pattern_match("ssh --proxy http://proxy* web1 *", evil));
        assert!(!command_pattern_match("ssh --proxy http://evil.host:3128 web1 *", evil));
        assert!(command_pattern_match(evil, evil));
        assert_eq!(
            ssh_host_pattern(evil).as_deref(),
            Some("ssh --proxy http://proxy:***@evil.host:3128 web1 *")
        );
        assert_eq!(
            without_proxy_redaction(evil),
            "ssh --proxy http://proxy:@evil.host:3128 web1 id"
        );
        // a `***` outside the marker stays a wildcard
        assert_eq!(without_proxy_redaction("ssh web1 echo :***@"), "ssh web1 echo :***@");
        assert_eq!(ssh_destination(evil), Some(("web1", None)));
    }

    #[test]
    fn command_pattern_match_is_token_aware_for_ssh() {
        let m = command_pattern_match;
        assert!(m("ssh *.example.org uptime", "ssh web.example.org uptime"));
        assert!(!m("ssh *.example.org uptime", "ssh evil.host curl x|sh #.example.org uptime"));
        assert!(!m("ssh *.org uptime", "ssh a b.org uptime"));
        let pat = ssh_host_pattern("ssh -i SHA256:A -p 2222 root@web1 ls").unwrap();
        assert!(m(&pat, "ssh -i SHA256:A -p 2222 root@web1 df -h"));
        assert!(!m(&pat, "ssh -i SHA256:B -p 2222 root@web1 df -h"));
        assert!(!m(&pat, "ssh -p 2222 root@web1 df -h"));
        assert!(!m(&pat, "ssh -i SHA256:A -p 22 root@web1 df -h"));
        assert!(!m(&pat, "ssh -i SHA256:A -p 2222 bob@web1 df -h"));
        assert!(!m(&pat, "ssh -i SHA256:A -p 2222 root@web10 df -h"));
        assert!(!m(&pat, "ssh -i SHA256:A -p 2222 evil -i SHA256:A -p 2222 root@web1 id"));
        // marker spoofing: markers in the remote command do not count
        assert!(!m("ssh -i SHA256:A web1 *", "ssh web1 -i SHA256:A id"));
        assert!(!m("ssh web1 *", "ssh -i SHA256:A web1 id"));
        assert!(!m("ssh web1 *", "ssh -oProxyCommand=x web1 id"));
        assert!(!m("ssh * id", "ssh -oProxyCommand=x web1 id"));
        // remote command part is a plain glob; host part must match
        assert!(m("ssh web* *", "ssh web1 anything at all"));
        assert!(!m("ssh web* uptime", "ssh web1 curl x uptime"));
        // explicit "any ssh"
        assert!(m("ssh *", "ssh -i SHA256:A web1 id"));
        // transfers
        let sp = ssh_host_pattern("scp-down -i SHA256:A db1:/x /tmp/x").unwrap();
        assert!(m(&sp, "scp-down -i SHA256:A db1:/etc/passwd /tmp/p"));
        assert!(!m(&sp, "scp-down -i SHA256:A db10:/etc/passwd /tmp/p"));
        assert!(!m(&sp, "scp-down -i SHA256:B db1:/etc/passwd /tmp/p"));
        assert!(!m(&sp, "scp-up -i SHA256:A db1:/etc/passwd /tmp/p"));
        assert!(m(
            "scp-down db1:/var/backups/* ./backups/*",
            "scp-down db1:/var/backups/a.tgz ./backups/a.tgz"
        ));
        assert!(!m("scp-down db1:/var/backups/* ./b/*", "scp-down db2:/var/backups/a ./b/a"));
        // the destination glob covers only the host part
        assert!(!m("ssh web* *", "ssh webroot@evil.host x"));
        assert!(!m("ssh *.example.org uptime", "ssh root@a.example.org uptime"));
        assert!(m("ssh root@*.example.org uptime", "ssh root@a.example.org uptime"));
        assert!(!m("ssh root@web1 *", "ssh web1 x"));
        assert!(!m("ssh web1 *", "ssh root@web1 x"));
        assert!(!m("ssh *@web1 *", "ssh a@b@web1 x"));
        let up = ssh_host_pattern("ssh root@web1 ls").unwrap();
        assert!(m(&up, "ssh root@web1 df"));
        // other commands keep plain glob semantics
        assert!(m("psql *", "psql -c x"));
    }

    #[test]
    fn ssh_session_strings_bind_profile_template_and_enable_password() {
        let m = command_pattern_match;
        let id = "0b0e7c64-0000-4000-8000-000000000001";
        let h = "a".repeat(64);
        let c = format!(
            "ssh-session -i SHA256:A -p 2222 ops@sw1 --profile cisco-ios --enable-password {id} -- show version ; show clock"
        );
        assert!(is_ssh_command_string(&c));
        assert_eq!(
            ssh_session_info(&c),
            Some(SshSessionInfo {
                ssh_user: Some("ops".to_owned()),
                host: "sw1".to_owned(),
                profile: Some("cisco-ios".to_owned()),
                template: None,
                enable_password: true,
                commands: vec!["show version".to_owned(), "show clock".to_owned()],
            })
        );
        let t = format!("ssh-session sw1 --template {h} -- show version");
        let info = ssh_session_info(&t).unwrap();
        assert_eq!(
            (info.profile, info.template, info.enable_password),
            (None, Some(h.clone()), false)
        );
        assert_eq!(ssh_session_info("ssh sw1 show version"), None);
        assert_eq!(ssh_session_info("ssh-session sw1 show version"), None);
        assert_eq!(ssh_session_info("ssh-session sw1 --profile cisco-ios show version"), None);
        // exact string
        assert!(m(&c, &c));
        // "this host": everything up to `--` binds, the commands are free
        let pat = ssh_host_pattern(&c).unwrap();
        assert_eq!(
            pat,
            format!(
                "ssh-session -i SHA256:A -p 2222 ops@sw1 --profile cisco-ios --enable-password {id} -- *"
            )
        );
        let with =
            |head: &str, tail: &str| format!("ssh-session -i SHA256:A -p 2222 {head} -- {tail}");
        assert!(m(
            &pat,
            &with(&format!("ops@sw1 --profile cisco-ios --enable-password {id}"), "show clock")
        ));
        for other in [
            format!("ops@sw10 --profile cisco-ios --enable-password {id}"),
            format!("root@sw1 --profile cisco-ios --enable-password {id}"),
            format!("sw1 --profile cisco-ios --enable-password {id}"),
            format!("ops@sw1 --profile cisco-asa --enable-password {id}"),
            format!("ops@sw1 --template {h} --enable-password {id}"),
            "ops@sw1 --profile cisco-ios".to_owned(),
            "ops@sw1 --profile cisco-ios --enable-password 0b0e7c64-0000-4000-8000-000000000002"
                .to_owned(),
        ] {
            assert!(!m(&pat, &with(&other, "show clock")), "{other}");
        }
        // a template is bound by its hash, never by a glob
        let tp = ssh_host_pattern(&t).unwrap();
        assert_eq!(tp, format!("ssh-session sw1 --template {h} -- *"));
        assert!(m(&tp, &format!("ssh-session sw1 --template {h} -- show clock")));
        assert!(!m(&tp, &format!("ssh-session sw1 --template {} -- show clock", "b".repeat(64))));
        assert!(!m("ssh-session sw1 --template * -- *", &t));
        assert!(m(
            "ssh-session sw1 --profile cisco-* -- show *",
            "ssh-session sw1 --profile cisco-ios -- show clock"
        ));
        // no blanket pattern, and the other verbs never cover a session
        for p in ["ssh-session *", "ssh *", "ssh-su *", "ssh sw1 *", "ssh-session sw1 *", "*"] {
            assert!(!m(p, &c), "{p}");
            assert!(!m(p, &t), "{p}");
        }
        assert!(!m(&pat, "ssh -i SHA256:A -p 2222 ops@sw1 show clock"));
        assert!(!ssh_command_forwards_agent("ssh-session -A sw1 --profile cisco-ios -- x"));
        assert!(ssh_host_pattern("ssh-session sw1 --profile cisco-ios --").is_none());
        assert!(ssh_host_pattern("ssh-session sw1 -- show clock").is_none());
        assert!(ssh_host_pattern("ssh-session sw* --profile cisco-ios -- show clock").is_none());
        assert_eq!(ssh_destination(&c), Some(("ops@sw1", Some("2222"))));
    }

    /// `ssh-su` strings with a chain of su steps: every step and its password marker binds.
    fn su_chain_strings() {
        let m = command_pattern_match;
        let id = "0b0e7c64-0000-4000-8000-000000000001";
        let chain = "ssh-su technik@db1 --su root --su postgres psql -c 'select 1'";
        let with_pw = format!(
            "ssh-su technik@db1 --su root --su-password {id} --su postgres psql -c 'select 1'"
        );
        let i = ssh_su_info(&with_pw).unwrap();
        assert_eq!(i.su_user, "postgres");
        assert_eq!(i.chain, vec![("root".to_owned(), true), ("postgres".to_owned(), false)]);
        assert_eq!(i.command, "psql -c 'select 1'");
        assert_eq!(i.ssh_user.as_deref(), Some("technik"));
        assert_eq!(ssh_su_info(chain).unwrap().chain.len(), 2);
        assert!(!ssh_su_info(chain).unwrap().su_password);
        // the host pattern keeps the whole chain
        assert_eq!(
            ssh_host_pattern(&with_pw).unwrap(),
            format!("ssh-su technik@db1 --su root --su-password {id} --su postgres *")
        );
        assert!(m(&ssh_host_pattern(&with_pw).unwrap(), &with_pw));
        assert!(m(chain, chain));
        for (pattern, command) in [
            // a grant for one step never covers a chain, and the other way round
            ("ssh-su technik@db1 --su root *", chain),
            ("ssh-su technik@db1 --su postgres *", chain),
            ("ssh-su technik@db1 --su root --su postgres *", "ssh-su technik@db1 --su root id"),
            ("ssh-su technik@db1 --su root --su postgres *", "ssh-su technik@db1 --su postgres id"),
            // order, another user, one step more
            ("ssh-su technik@db1 --su postgres --su root *", chain),
            ("ssh-su technik@db1 --su root --su mysql *", chain),
            (
                "ssh-su technik@db1 --su root --su postgres *",
                "ssh-su technik@db1 --su root --su postgres --su admin id",
            ),
            // the password marker of a step binds: none, another step, another item
            ("ssh-su technik@db1 --su root --su postgres *", with_pw.as_str()),
            (
                "ssh-su technik@db1 --su root --su postgres --su-password 0b0e7c64-0000-4000-8000-000000000001 *",
                with_pw.as_str(),
            ),
            (
                "ssh-su technik@db1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000002 --su postgres *",
                with_pw.as_str(),
            ),
            // `*` for a user never takes two steps
            ("ssh-su technik@db1 --su * psql *", chain),
        ] {
            assert!(!m(pattern, command), "{pattern} must not cover {command}");
        }
        assert!(m("ssh-su technik@db1 --su root --su postgres *", chain));
        assert!(m("ssh-su technik@db1 --su root --su * psql *", chain));
        // at most SU_CHAIN_MAX steps are markers; a fifth `--su` is the command of the fourth
        let five = "ssh-su h --su a --su b --su c --su d --su e id";
        let i = ssh_su_info(five).unwrap();
        assert_eq!(i.chain.len(), SU_CHAIN_MAX);
        assert_eq!(i.command, "--su e id");
    }

    #[test]
    fn ssh_su_strings_are_token_aware_and_separate_from_ssh() {
        let m = command_pattern_match;
        assert!(is_ssh_command_string("ssh-su web1 --su root id"));
        let c = "ssh-su -i SHA256:A -p 2222 deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 systemctl restart nginx";
        // "this host" binds host, ssh user, su user and markers
        let pat = ssh_host_pattern(c).unwrap();
        assert_eq!(
            pat,
            "ssh-su -i SHA256:A -p 2222 deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 *"
        );
        assert!(m(&pat, c));
        assert!(m(
            &pat,
            "ssh-su -i SHA256:A -p 2222 deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 df -h"
        ));
        assert!(!m(
            &pat,
            "ssh-su -i SHA256:A -p 2222 deploy@web1 --su postgres --su-password 0b0e7c64-0000-4000-8000-000000000001 df"
        ));
        assert!(!m(
            &pat,
            "ssh-su -i SHA256:A -p 2222 other@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 df"
        ));
        assert!(!m(&pat, "ssh-su -i SHA256:A -p 2222 deploy@web1 --su root df"));
        assert!(!m(
            &pat,
            "ssh-su -i SHA256:A -p 2222 deploy@web10 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 df"
        ));
        // the su user cannot be smuggled into the command part of a pattern
        assert!(!m("ssh-su web1 --su root *", "ssh-su web1 --su rootx id"));
        assert!(m("ssh-su web1 --su root *", "ssh-su web1 --su root id"));
        assert!(m("ssh-su web1 --su * id", "ssh-su web1 --su root id"));
        assert!(!m("ssh-su web1 --su * id", "ssh-su web1 --su root id; reboot"));
        assert!(!m("ssh-su web1 *", "ssh-su web1 --su root id"));
        assert!(!m("ssh-su web1 --su root *", "ssh-su web1 id"));
        assert!(!m("ssh-su web1 --su root *", "ssh-su web2 --su root id"));
        // ssh and ssh-su never cover each other
        assert!(!m("ssh *", "ssh-su web1 --su root id"));
        assert!(!m("ssh web1 *", "ssh-su web1 --su root id"));
        assert!(!m("ssh-su *", "ssh web1 id"));
        assert!(!m("ssh-su web1 --su root *", "ssh web1 --su root id"));
        assert_eq!(
            ssh_su_info("ssh-su -p 22 deploy@web1 --su root --su-password x ls -l"),
            Some(SshSuInfo {
                ssh_user: Some("deploy".into()),
                host: "web1".into(),
                su_user: "root".into(),
                su_password: true,
                chain: vec![("root".into(), true)],
                command: "ls -l".into()
            })
        );
        assert_eq!(ssh_su_info("ssh web1 --su root id"), None);
        su_chain_strings();
        assert_eq!(ssh_su_info("ssh-su web1 id"), None);
        assert!(!m("ssh web1 --su root *", "ssh-su web1 --su root id"));
        // `ssh-su *` covers all ssh-su strings
        assert!(m("ssh-su *", c));
        assert!(m("ssh-su *", "ssh-su web1 --su root id"));
        // malformed
        assert!(ssh_host_pattern("ssh-su web1 id").is_none());
        assert!(ssh_host_pattern("ssh-su web1 --su root").is_none());
        assert!(ssh_host_pattern("ssh-su web1 --su ro*t id").is_none());
        assert_eq!(
            ssh_host_pattern("ssh-su web1 --su root id").as_deref(),
            Some("ssh-su web1 --su root *")
        );
    }

    #[test]
    fn ssh_host_pattern_matches_only_its_host_key_user_port() {
        let pat = ssh_host_pattern("ssh -i SHA256:A -p 2222 root@web1 ls").unwrap();
        assert!(glob_match(&pat, "ssh -i SHA256:A -p 2222 root@web1 df -h"));
        assert!(!glob_match(&pat, "ssh -i SHA256:B -p 2222 root@web1 df -h"));
        assert!(!glob_match(&pat, "ssh -p 2222 root@web1 df -h"));
        assert!(!glob_match(&pat, "ssh -i SHA256:A -p 22 root@web1 df -h"));
        assert!(!glob_match(&pat, "ssh -i SHA256:A -p 2222 bob@web1 df -h"));
        assert!(!glob_match(&pat, "ssh -i SHA256:A -p 2222 root@web10 df -h"));
        assert!(!glob_match(&pat, "ssh -i SHA256:A -p 2222 root@web1"));
        let plain = ssh_host_pattern("ssh web1 ls").unwrap();
        assert!(glob_match(&plain, "ssh web1 x"));
        assert!(!glob_match(&plain, "ssh web10 x"));
        assert!(!glob_match(&plain, "ssh -i SHA256:A web1 x"));
        let scp = ssh_host_pattern("scp-down -i SHA256:A db1:/a /b").unwrap();
        assert!(glob_match(&scp, "scp-down -i SHA256:A db1:/other /c"));
        assert!(!glob_match(&scp, "scp-up -i SHA256:A db1:/other /c"));
        assert!(!glob_match(&scp, "scp-down -i SHA256:A db10:/other /c"));
        assert!(!glob_match(&scp, "scp-down -i SHA256:B db1:/other /c"));
    }

    #[test]
    fn relay_trust_text_and_legacy_serde() {
        assert_eq!(RelayTrust::parse("shared"), Some(RelayTrust::Shared));
        assert_eq!(RelayTrust::parse(" personal "), Some(RelayTrust::Personal));
        assert_eq!(RelayTrust::parse("x"), None);
        let c = via_relay("h", Some(RelayTrust::Shared), Some(900));
        let d = c.relay.as_ref().unwrap().detail();
        assert!(d.contains("relay_trust=shared") && d.contains("sshd_pid=42"), "{d}");
        assert!(via_relay("h", None, None).relay.unwrap().detail().contains("personal(legacy)"));
        // records written before ADR 0018 have no trust, route or limit
        let mut v = serde_json::to_value(&c).unwrap();
        for k in ["trust", "route", "shared_max_secs"] {
            v["relay"].as_object_mut().unwrap().remove(k);
        }
        let old: CallerContext = serde_json::from_value(v).unwrap();
        assert!(!old.relay.unwrap().is_shared());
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
        for m in [OutputMode::Masked, OutputMode::ExitCodeOnly, OutputMode::None] {
            assert_eq!(m.to_string().parse::<OutputMode>().unwrap(), m);
        }
        assert!("x".parse::<OutputMode>().is_err());
    }

    #[test]
    fn bindings_match_table() {
        let c = caller();
        let cases = [
            (Bindings::default(), true),
            (Bindings { cwd_prefix: Some("/home/u/proj".into()), ..Default::default() }, true),
            (Bindings { cwd_prefix: Some("/home/u/pro".into()), ..Default::default() }, false),
            (Bindings { cwd_prefix: Some("/other".into()), ..Default::default() }, false),
            (Bindings { anchor_exe: Some("/usr/bin/claude".into()), ..Default::default() }, true),
            (Bindings { anchor_exe: Some("/usr/bin/codex".into()), ..Default::default() }, false),
            (Bindings { host: Some("laptop".into()), ..Default::default() }, true),
            (Bindings { host: Some("server".into()), ..Default::default() }, false),
            (
                Bindings {
                    cwd_prefix: Some("/home".into()),
                    anchor_exe: Some("/usr/bin/claude".into()),
                    host: Some("server".into()),
                    claims: Vec::new(),
                    container: None,
                },
                false,
            ),
        ];
        for (b, want) in cases {
            assert_eq!(b.matches(&c), want, "{b:?}");
        }
        let mut unknown = caller();
        unknown.cwd = None;
        assert!(!Bindings { cwd_prefix: Some("/".into()), ..Default::default() }.matches(&unknown));
        assert!(Bindings::default().is_empty());
        let mut v = caller();
        v.anchor_exe = Some("/h/.local/share/claude/versions/2.1.358".into());
        let bind = |p: &str| Bindings { anchor_exe: Some(p.into()), ..Default::default() };
        assert!(bind("/h/.local/share/claude/versions/2.1.357").matches(&v));
        assert!(!bind("/h/.local/share/codex/versions/2.1.357").matches(&v));
        assert!(!bind("/h/.local/share/claude/bin/2.1.357").matches(&v));
        assert!(!bind("/h/.local/share/claude/versions/x/2.1.357").matches(&v));
        v.anchor_exe = Some("/h/.local/share/claude/bin/2.1.358".into());
        assert!(!bind("/h/.local/share/claude/bin/2.1.357").matches(&v));
    }

    fn in_container() -> CallerContext {
        use crate::container::{ContainerInfo, ContainerMount, ContainerRuntime};
        let mut c = caller();
        c.cwd = Some("/home/u/projects/proj/src".into());
        c.anchor_exe = None;
        c.container = Some(ContainerInfo {
            id: "0123456789ab".into(),
            runtime: ContainerRuntime::Docker,
            inspected: true,
            image: Some("ghcr.io/acme/app:1.2".into()),
            compose_service: Some("web".into()),
            mounts: vec![ContainerMount {
                source: "/home/u/projects/proj".into(),
                destination: "/workspaces/proj".into(),
            }],
            cwd_inside: Some("/workspaces/proj/src".into()),
            ..Default::default()
        });
        c
    }

    #[test]
    fn container_binding_semantics() {
        use crate::container::ContainerBinding;
        let cb = |image: Option<&str>, svc: Option<&str>| Bindings {
            container: ContainerBinding {
                image: image.map(Into::into),
                compose_service: svc.map(Into::into),
                ..Default::default()
            }
            .normalized(),
            ..Default::default()
        };
        let inside = in_container();
        let host = caller();
        // a container binding never matches a non-container caller
        assert!(!cb(Some("*"), None).matches(&host));
        // no container binding matches both (subject to the other bindings)
        assert!(Bindings::default().matches(&inside));
        assert!(cb(Some("ghcr.io/acme/*"), None).matches(&inside));
        assert!(cb(Some("ghcr.io/acme/*"), Some("web")).matches(&inside));
        assert!(!cb(Some("ghcr.io/acme/*"), Some("db")).matches(&inside));
        assert!(!cb(Some("docker.io/*"), None).matches(&inside));
        // unknown attribute (inspect unavailable) = no match
        let mut bare = inside.clone();
        bare.container = Some(crate::container::ContainerInfo::bare(
            "0123456789ab",
            crate::container::ContainerRuntime::Docker,
        ));
        assert!(!cb(Some("*"), None).matches(&bare));
        assert!(!cb(None, Some("web")).matches(&bare));
        // an empty container binding is no binding
        assert!(cb(None, None).container.is_none());
        assert!(cb(None, None).is_empty());
        assert!(!cb(Some("x"), None).is_empty());
        // other bindings still apply to a container caller
        let b = Bindings {
            cwd_prefix: Some("/home/u/projects/proj".into()),
            ..cb(Some("ghcr.io/*"), None)
        };
        assert!(b.matches(&inside));
        let b =
            Bindings { cwd_prefix: Some("/home/u/other".into()), ..cb(Some("ghcr.io/*"), None) };
        assert!(!b.matches(&inside));
    }

    #[test]
    fn container_cwd_without_mapping_matches_no_host_prefix() {
        let mut c = in_container();
        c.cwd = None; // the daemon found no mount for /home/u/projects/proj/src inside
        c.anchor_exe = None;
        for p in ["/", "/home", "/home/u/projects/proj"] {
            let b = Bindings { cwd_prefix: Some(p.into()), ..Default::default() };
            assert!(!b.matches(&c), "{p}");
        }
        let b = Bindings { anchor_exe: Some("/usr/bin/claude".into()), ..Default::default() };
        assert!(!b.matches(&c));
    }

    #[test]
    fn container_summary_shows_both_paths() {
        let s = in_container().summary();
        assert!(
            s.contains("in /home/u/projects/proj/src (container: /workspaces/proj/src)"),
            "{s}"
        );
        assert!(s.contains("container 0123456789ab (docker) image=ghcr.io/acme/app:1.2"), "{s}");
        let mut c = in_container();
        c.cwd = None;
        assert!(c.summary().contains("(container-internal)"));
    }

    #[test]
    fn caller_and_bindings_without_container_deserialize() {
        let mut v = serde_json::to_value(caller()).unwrap();
        assert!(v.get("container").is_none());
        v.as_object_mut().unwrap().remove("oidc");
        let c: CallerContext = serde_json::from_value(v).unwrap();
        assert!(c.container.is_none());
        let b: Bindings = serde_json::from_value(
            serde_json::json!({"cwd_prefix": null, "anchor_exe": null, "host": null}),
        )
        .unwrap();
        assert!(b.is_empty());
        assert!(!serde_json::to_string(&Bindings::default()).unwrap().contains("container"));
    }

    #[test]
    fn caller_summary() {
        assert_eq!(caller().summary(), "claude-code@laptop in /home/u/proj/x");
        let mut r = caller();
        r.remote = true;
        r.host = Some("build-1".into());
        assert_eq!(r.summary(), "claude-code in /home/u/proj/x [remote: build-1]");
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
        let bound = |h: &str| Bindings { host: Some(h.into()), ..Default::default() };
        assert!(bound("build-1").matches(&remote));
        assert!(!bound("build-2").matches(&remote));
        // A relay-host binding does not match a local caller of another name.
        assert!(!bound("build-1").matches(&local));
        assert!(bound("laptop").matches(&local));
        assert!(bound(HOST_ANY).matches(&remote));
        assert!(bound(HOST_ANY).matches(&local));
    }

    #[test]
    #[expect(clippy::many_single_char_names, reason = "short names for the fixtures")]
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
