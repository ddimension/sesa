//! Wire protocol between clients (CLI, MCP server, GUI, web, relay) and `sesad`.
//!
//! Transport: a stream (Unix socket) carrying frames, see [`frame`]. The connection starts with
//! [`ClientHello`] / [`HelloReply`]; afterwards the client sends [`RequestEnvelope`]s and the
//! server answers with [`ServerMessage`]s (responses correlated by `id`, plus pushed events).
//! Which requests a connection may use depends on its [`Role`]; the server enforces it.

pub mod frame;
pub mod hosts;
pub mod relay;

use std::fmt;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sesa_backend::{BackendStatus, ItemSummary};
use sesa_core::config::{QuickMethod, UnlockMethod};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId, GrantId, InstanceId, RequestId, SecretId};
use sesa_core::item_ref::ItemRefInput;
use sesa_core::mapping::Mapping;
use sesa_core::model::{
    AccessMode, AuditEvent, Bindings, CallerContext, Grant, GrantKind, GrantStatus, OutputMode,
};
use sesa_core::policy::{ApprovalReason, GrantRejection};
use sesa_core::scope::ScopeEntry;
use sesa_core::secret::{
    CustomFieldSpec, GenSpec, InboxKind, NewItemSpec, PlacementHints, SecretOrigin, SecretSource,
    SecretTarget, UriSpec,
};
use uuid::Uuid;

pub use frame::{
    FrameError, Lenient, MAX_ATTACHMENT_BYTES, MAX_FRAME_LEN, read_frame, read_frame_lenient,
    read_frame_raw, write_frame, write_frame_raw,
};
pub use hosts::{
    HostFacts, HostInfo, HostKeyInfo, HostSeen, HostSuItem, RekeyPreview, RemoteShell, SuStepResult,
};
pub use relay::{
    MAX_RELAY_CHAIN, RELAY_DOMAIN, RelayHello, RelayPeer, RelayProc, key_fingerprint, relay_message,
};
pub use sesa_core::credential::{HelperKind, HelperOp};

/// Current protocol version. Version 2 adds the Ed25519 challenge-response handshake
/// ([`ClientAuth::Ed25519`], [`HelloReply::Challenge`], [`ClientProof`]); version 1 clients
/// (bearer, approver, pairing without a key) are still accepted.
pub const PROTOCOL_VERSION: u32 = 2;
/// Oldest protocol version the daemon still accepts.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

/// Domain separator of the Ed25519 proof of possession.
pub const AUTH_DOMAIN: &[u8] = b"sesa-auth-v1";
/// Length of the server challenge in bytes.
pub const CHALLENGE_LEN: usize = 32;

/// Message signed by the agent: `"sesa-auth-v1" || challenge || socket_inode (u64, big endian)`.
///
/// The socket inode binds the signature to this daemon's socket, so a signature obtained by a
/// rogue server on another socket is useless against the real daemon.
#[must_use]
pub fn auth_message(challenge: &[u8], socket_inode: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(AUTH_DOMAIN.len() + challenge.len() + 8);
    m.extend_from_slice(AUTH_DOMAIN);
    m.extend_from_slice(challenge);
    m.extend_from_slice(&socket_inode.to_be_bytes());
    m
}

/// Domain separator of the remote approver proof (ADR 0028).
pub const APPROVER_DOMAIN: &[u8] = b"sesa-approver-v1";

/// Message a remote approver signs: `"sesa-approver-v1" || challenge || len(hub_id) || hub_id ||
/// len(desktop_id) || desktop_id || len(name) || name` (lengths as u32, big endian).
///
/// The hub id (its `desktop_id`) binds the signature to one hub, the desktop id and the name to
/// the claimed identity, the fresh challenge to this connection: a proof captured on one
/// connection or for another hub is useless elsewhere.
#[must_use]
pub fn approver_message(challenge: &[u8], hub_id: &str, desktop_id: &str, name: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(APPROVER_DOMAIN.len() + challenge.len() + 64);
    m.extend_from_slice(APPROVER_DOMAIN);
    m.extend_from_slice(challenge);
    for part in [hub_id, desktop_id, name] {
        m.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        m.extend_from_slice(part.as_bytes());
    }
    m
}

/// A secret string on the wire.
///
/// `SecretString` deliberately does not implement `Serialize`. Secrets must cross the socket
/// (token on pairing, values on access, master password during login), so this wrapper
/// serializes via `expose_secret` and is the only place in the workspace that does so. `Debug`
/// is redacted. Equality is not constant-time and exists for tests only.
pub struct SecretValue(SecretString);

impl SecretValue {
    /// Wraps a secret string.
    pub fn new(s: impl Into<String>) -> Self {
        Self(SecretString::from(s.into()))
    }
    /// The secret text.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
    /// Unwraps without copying the secret.
    #[must_use]
    pub fn into_inner(self) -> SecretString {
        self.0
    }
}
impl From<SecretString> for SecretValue {
    fn from(s: SecretString) -> Self {
        Self(s)
    }
}
impl Clone for SecretValue {
    fn clone(&self) -> Self {
        Self::new(self.expose())
    }
}
impl PartialEq for SecretValue {
    fn eq(&self, o: &Self) -> bool {
        self.expose() == o.expose()
    }
}
impl Eq for SecretValue {}
impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}
impl Serialize for SecretValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.expose())
    }
}
impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

/// Lets serde leave out unset flags.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_false(b: &bool) -> bool {
    !*b
}

// ---------------------------------------------------------------------------------------------
// Handshake

/// What kind of program a client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// Command-line client.
    Cli,
    /// MCP server.
    Mcp,
    /// Desktop GUI.
    Gui,
    /// Web UI.
    Web,
    /// Relay on a remote host.
    Relay,
}

/// How a client authenticates in its hello.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "the relay hello is built once per connection; boxing would change the API"
)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientAuth {
    /// Agent bearer token (`sesa_...`).
    AgentToken {
        /// The bearer token.
        token: SecretValue,
    },
    /// Approver secret (GUI, CLI on a TTY, web UI).
    Approver {
        /// The approver secret.
        secret: SecretValue,
    },
    /// Unknown agent asking to be paired; may only use `PairStart`/`PairWait`.
    Pairing {
        /// Name the agent asks to be listed as.
        display_name: String,
    },
    /// Paired agent with an Ed25519 key (protocol v2): the server answers with a
    /// [`HelloReply::Challenge`] and expects a [`ClientProof`].
    Ed25519 {
        /// Id of the paired agent.
        agent_id: AgentId,
    },
    /// A docker / git credential helper without an agent identity (ADR 0017): the daemon
    /// attributes the caller itself (registered agent by binding, else a pseudo agent). The
    /// role may only send [`Request::HelperCredential`].
    Helper {
        /// Which helper calls.
        helper: HelperKind,
    },
    /// A paired relay forwarding the connection of a remote agent (ADR 0016): the server
    /// answers with a [`HelloReply::Challenge`] and expects a [`ClientProof`] over
    /// [`relay_message`]. After `Accepted` the connection carries the agent's own
    /// [`ClientHello`] (never `Approver`: refused over a relay).
    Relay {
        /// Id of the paired relay.
        relay_id: AgentId,
        /// What the relay reports about its client.
        hello: RelayHello,
    },
    /// Only valid as the hello that follows an accepted relay hello (ADR 0022): the relay
    /// forwards one ssh-agent client. After `Accepted` with [`Role::SshAgent`] the connection
    /// carries raw OpenSSH agent protocol frames (4-byte length + payload) in both directions;
    /// no sesa requests are possible on it.
    SshAgent,
    /// Only valid as the hello that follows an accepted relay hello (ADR 0026): the relay
    /// forwards one client of its Vault API socket. After `Accepted` with [`Role::VaultApi`]
    /// the connection carries raw HTTP/1.1 in both directions; no sesa requests are possible.
    VaultApi,
    /// A remote approver on a hub's approver socket (ADR 0028): the daemon of an enrolled
    /// desktop. The server answers with a [`HelloReply::Challenge`] (carrying its hub id) and
    /// expects a [`ClientProof`] over [`approver_message`]. Only valid on the approver socket,
    /// and the only auth that socket accepts.
    RemoteApprover {
        /// Approver name claimed on the hub.
        name: String,
        /// Id of the desktop.
        desktop_id: String,
    },
    /// OIDC workload identity (ADR 0029): a JWT of a configured issuer (GitLab CI `id_token`).
    /// The daemon validates it (signature, issuer, audience, time, claims), maps it to a
    /// workload agent (asking an approver the first time) and answers `Accepted` with
    /// [`Role::Agent`]. Protocol v2, additive. The connection carries the claims; a token that
    /// expires ends the connection's rights.
    Oidc {
        /// The signed token of the issuer.
        jwt: SecretValue,
    },
}

/// Second client frame of the Ed25519 handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientProof {
    /// Base64 (standard) of the 64-byte signature over [`auth_message`].
    pub signature: String,
}

/// First client frame of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    /// Protocol version the client speaks.
    pub version: u32,
    /// Self-reported client program.
    pub client: ClientKind,
    /// Credentials that decide the role.
    pub auth: ClientAuth,
    /// Facts the client reports about itself (additive; older clients omit them). A relay
    /// uses them to map the connection to a desktop (ADR 0018); they are reported data, never
    /// trusted on their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hints: Option<ClientHints>,
    /// Optional protocol features the client understands (additive; older clients omit the
    /// list). The daemon sends an event that older clients cannot decode only to connections
    /// that announced its feature, see [`FEATURE_APPROVAL_UPDATED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// Feature: the client understands [`Event::ApprovalUpdated`] (ADR 0037, R2).
pub const FEATURE_APPROVAL_UPDATED: &str = "approval_updated";

/// Features announced by this build of the client library.
#[must_use]
pub fn client_features() -> Vec<String> {
    vec![FEATURE_APPROVAL_UPDATED.to_owned()]
}

/// Reported by the client in its hello.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHints {
    /// Value of `SESA_UPSTREAM` in the client's environment (a forward socket path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Value of `SSH_CONNECTION` in the client's environment (client address of the login).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_connection: Option<String>,
}

impl ClientHints {
    /// Hints from the environment of this process; `None` if neither variable is set.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty() && v.len() <= 1024 && !v.chars().any(char::is_control))
        };
        let h = Self { upstream: get("SESA_UPSTREAM"), ssh_connection: get("SSH_CONNECTION") };
        (h != Self::default()).then_some(h)
    }
}

/// Rights the server assigned to a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Role {
    /// An authenticated agent.
    Agent {
        /// The authenticated agent.
        agent_id: AgentId,
    },
    /// May decide requests and manage the daemon.
    Approver,
    /// May only pair.
    Pairing,
    /// Credential helper (ADR 0017): attributed per request, only `helper_credential` allowed.
    Helper,
    /// Authenticated relay; the next frame is the forwarded agent's [`ClientHello`].
    Relay {
        /// The authenticated relay.
        relay_id: AgentId,
    },
    /// A relayed ssh-agent client (ADR 0022): the connection speaks the OpenSSH agent protocol.
    SshAgent,
    /// A relayed Vault API client (ADR 0026): the connection speaks HTTP/1.1.
    VaultApi,
}

/// Accepted-handshake data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    /// Protocol version of the daemon.
    pub version: u32,
    /// Role assigned to the connection.
    pub role: Role,
    /// Build version of the daemon (`0.0.1` or `0.0.1+<git id>`); absent from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    /// Answer to a relay handshake: the trust level of this pairing on the laptop (ADR 0018).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_trust: Option<sesa_core::model::RelayTrust>,
    /// The pairing predates trust levels: behaves as `personal` ("personal (legacy)").
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay_trust_legacy: bool,
    /// `[mcp]` exec timeouts, sent to MCP clients only (`ClientKind::Mcp`); absent from older
    /// daemons and for other clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_exec: Option<McpExecLimits>,
    /// `[ssh_exec]` settings (ADR 0038); absent from older daemons (clients assume the
    /// defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_exec: Option<SshExecSettings>,
    /// `[exec] shell` as the daemon accepted it (ADR 0040), sent to CLI and MCP clients on this
    /// machine. Its presence also says that the daemon knows [`Request::ExecShell`]. Absent
    /// from older daemons (clients then use `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_shell: Option<String>,
}

/// Where `sesa hosts probe` connects (answer of `host_probe_open`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTarget {
    /// Host name in the inventory.
    pub name: String,
    /// Network name or address to connect to.
    pub hostname: String,
    /// SSH port.
    pub port: u16,
    /// Remote login user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// A jump host of an `ssh_exec` route as the client resolved it with `ssh -G` (ADR 0038, J1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHop {
    /// The hop as it stands in the `-J` list of the command string (`[user@]host[:port]`).
    pub name: String,
    /// The resolved `HostName` (what ssh connects to) and port.
    pub hostname: String,
    /// Resolved port.
    pub port: u16,
    /// The remote user (`user@` of the token, else `ssh -G`'s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// `skip_serializing_if` helper: the default step is not sent (older daemons then still
/// understand the request).
#[expect(clippy::trivially_copy_pass_by_ref, reason = "the signature serde asks for")]
const fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// One jump host of an announced route with its own login (ADR 0038, J1): the same fields as the
/// destination's `ssh_exec_agent`, per hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshExecHop {
    /// Execution id of the hop (its sockets belong to it; `ssh_exec_password` for sshpass is
    /// not offered for hops).
    pub id: String,
    /// Hop name as in the `-J` list.
    pub name: String,
    /// Resolved host name.
    pub hostname: String,
    /// Resolved port.
    pub port: u16,
    /// Remote login user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// One-shot ssh-agent socket with the hop's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// Fingerprint of the hop's vault key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Name of the key item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    /// OpenSSH public key line, for `IdentityFile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Managed `known_hosts` file for this hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts: Option<PathBuf>,
    /// The host is new to the inventory.
    #[serde(default)]
    pub first_contact: bool,
    /// ssh may use the caller's own ssh-agent.
    #[serde(default = "yes")]
    pub local_agent: bool,
    /// Vault login whose password ssh gets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_item: Option<String>,
    /// One-shot askpass helper socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub askpass_socket: Option<PathBuf>,
}

/// The host whose key a discovery run learns (ADR 0038, J1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshExecDiscover {
    /// Host name as announced.
    pub name: String,
    /// Resolved host name.
    pub hostname: String,
    /// Resolved port.
    pub port: u16,
}

/// How a client hands a vault password to `ssh` (ADR 0038, X3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordDelivery {
    /// `SSH_ASKPASS` with sesa's helper (OpenSSH 8.4+); the helper asks the daemon over a
    /// one-shot socket.
    Askpass,
    /// `sshpass -e` with `SSHPASS` in the ssh child's environment (older OpenSSH); the client
    /// fetches the password once with `ssh_exec_password`.
    Sshpass,
}

/// `[ssh_exec]` as the daemon applies it, sent with the hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshExecSettings {
    /// `ssh` may use the caller's own ssh-agent when no vault key is given.
    pub local_agent: bool,
    /// `run_with_secrets` / `sesa run` refuse ssh, scp, sftp and sshpass.
    pub refuse_in_run: bool,
}

impl Default for SshExecSettings {
    fn default() -> Self {
        Self { local_agent: true, refuse_in_run: true }
    }
}

/// Effective `[mcp]` timeouts of `run_with_secrets` in seconds (`default_secs` <= `max_secs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpExecLimits {
    /// Timeout if the call names none.
    pub default_secs: u64,
    /// Upper bound for a requested timeout.
    pub max_secs: u64,
}

/// Server answer to [`ClientHello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelloReply {
    /// Ed25519 handshake step: sign this challenge, send a [`ClientProof`].
    Challenge {
        /// Base64 (standard) of [`CHALLENGE_LEN`] random bytes.
        challenge: String,
        /// Remote approver handshake (ADR 0028): the id of the hub the proof is bound to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hub_id: Option<String>,
    },
    /// The connection has a role.
    Accepted(ServerHello),
    /// The handshake failed; the connection closes.
    Rejected {
        /// Machine-readable cause.
        code: ErrorCode,
        /// Human-readable cause.
        message: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Shared payload types

/// Machine-readable cause of an error response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Malformed or invalid request.
    BadRequest,
    /// Unsupported protocol version.
    VersionMismatch,
    /// Authentication failed.
    Unauthorized,
    /// Request not allowed for this role.
    Forbidden,
    /// The referenced object does not exist.
    NotFound,
    /// A reference matches several objects.
    Ambiguous,
    /// The vault is locked.
    Locked,
    /// The state changed or already exists.
    Conflict,
    /// Too many requests.
    RateLimited,
    /// Not available on this system or daemon.
    Unsupported,
    /// Daemon-side failure.
    Internal,
    /// Daemon or upstream not reachable (relay without an active SSH forward).
    Unavailable,
    /// The approver connection is not the sesa GUI and holds no CLI approver session
    /// (ADR 0023): run `sesa approver unlock` on a terminal.
    PresenceRequired,
}

/// Handle of a grant as shown to an agent: no values, no internal ids beyond the grant id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantHandle {
    /// Id of the grant.
    pub grant_id: GrantId,
    /// Item reference.
    pub item: String,
    /// Display name of the item.
    #[serde(default)]
    pub item_name: String,
    /// Target names of the mapping.
    pub targets: Vec<String>,
    /// The mapping (`NAME=selector,...`); field selectors only, never values.
    #[serde(default)]
    pub mapping: String,
    /// End of validity; `None` = no time limit.
    pub expires_at: Option<DateTime<Utc>>,
    /// Consumed by the first use.
    pub once: bool,
    /// Current state of the grant.
    pub status: GrantStatus,
    /// What output the agent may see.
    #[serde(default)]
    pub output_mode: OutputMode,
    /// Glob a command line must match.
    #[serde(default)]
    pub command_pattern: Option<String>,
    /// Exact command line (compared literally) of a Once approval without a pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_exact: Option<String>,
    /// Lease expiry of the owning agent.
    #[serde(default)]
    pub lease_expires_at: Option<DateTime<Utc>>,
    /// `secret` (default), `exec` (remembered capture-only command approval; no item) or
    /// `verify` (compare only).
    #[serde(default, skip_serializing_if = "GrantKind::is_secret")]
    pub kind: GrantKind,
    /// Stable reference of the item to remember and pass back as `item` (ADR 0019).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
}

impl GrantHandle {
    /// The command scope as shown to a person (see [`sesa_core::model::command_scope`]).
    #[must_use]
    pub fn command_scope(&self) -> Option<String> {
        sesa_core::model::command_scope(
            self.command_pattern.as_deref(),
            self.command_exact.as_deref(),
        )
    }
}

/// Result of a compare (`verify_secret`). Nothing else about the value is ever returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyResult {
    /// Candidate equals the stored value.
    Match,
    /// Candidate differs.
    NoMatch,
}

impl VerifyResult {
    /// The name used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::NoMatch => "no_match",
        }
    }
}

/// Where the candidate of a compare came from (shown to the approver and audited; never the
/// candidate itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerifySource {
    /// A file inside the agent's project (path as given).
    File {
        /// Path of the file.
        path: String,
    },
    /// The output of an approved command.
    Command {
        /// The command line.
        command: String,
    },
    /// Standard input of `sesa verify` (a human or a script, not the model).
    Stdin,
    /// A value that went through the model (`agent-supplied`).
    Literal,
}

impl VerifySource {
    /// Label for logs and approval prompts.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::File { .. } => "file",
            Self::Command { .. } => "command",
            Self::Stdin => "stdin",
            Self::Literal => "agent-supplied",
        }
    }
}

/// Compare-only details of a pending access approval (ADR 0019). No candidate, no value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyInfo {
    /// Selector of the compared field.
    pub field: String,
    /// Where the candidate came from.
    pub source: VerifySource,
    /// More compares than `[policy] verify_max_per_hour` within the hour.
    #[serde(default)]
    pub many_compares: bool,
}

/// Lock state of one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStatus {
    /// Configured account.
    pub account: AccountId,
    /// Server instance of the account.
    pub instance: InstanceId,
    /// Locked or unlocked.
    pub status: BackendStatus,
    /// Quick unlock state; `None` when it is not enabled for the account (or from old daemons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<QuickUnlockInfo>,
    /// Unlock methods allowed for a full unlock, in the order offered.
    #[serde(default)]
    pub unlock_methods: Vec<UnlockMethod>,
    /// The server refused the refresh token: sign in again (the keys may still be loaded).
    #[serde(default)]
    pub session_expired: bool,
    /// `None` from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_updates: Option<LiveUpdates>,
}

/// What [`Request::Reconnect`] did for one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectOutcome {
    /// An attempt starts now.
    Reconnecting,
    /// Nothing to do: the live updates are connected.
    Connected,
    /// The account is locked.
    Locked,
    /// The account is signed out.
    SignedOut,
    /// The server session expired.
    SessionExpired,
    /// The backend of this account has no live updates.
    Unsupported,
}

/// Result of a reconnect for one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconnectResult {
    /// The account asked for.
    pub account: AccountId,
    /// What was done.
    pub outcome: ReconnectOutcome,
}

/// State of the live updates of an account (see `sesa_backend::SyncInfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveUpdates {
    /// Connection state.
    pub state: sesa_backend::NotificationsState,
    /// Why it is not connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<sesa_backend::NotificationsReason>,
    /// When the next connection attempt is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_retry_at: Option<DateTime<Utc>>,
}

/// Window of the status counters (`Request::StatusReport`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatusWindow {
    /// Last hour.
    #[serde(rename = "1h")]
    Hour,
    /// Last 24 hours.
    #[default]
    #[serde(rename = "24h")]
    Day,
    /// Last 7 days.
    #[serde(rename = "7d")]
    Week,
}

impl StatusWindow {
    /// All windows, shortest first.
    pub const ALL: [Self; 3] = [Self::Hour, Self::Day, Self::Week];

    /// Length of the window in seconds.
    #[must_use]
    pub const fn secs(self) -> i64 {
        match self {
            Self::Hour => 3600,
            Self::Day => 24 * 3600,
            Self::Week => 7 * 24 * 3600,
        }
    }

    /// The short name (`1h`, `24h`, `7d`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::Day => "24h",
            Self::Week => "7d",
        }
    }

    /// The window with the short name `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|w| w.as_str() == s)
    }
}

/// Daemon facts of the status report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonReport {
    /// Build version.
    pub version: String,
    /// [`PROTOCOL_VERSION`] of the daemon.
    pub protocol_version: u32,
    /// Process id.
    pub pid: u32,
    /// Start time.
    pub started_at: DateTime<Utc>,
    /// Seconds since start.
    pub uptime_secs: u64,
    /// Path of the client socket.
    pub socket: String,
    /// Configuration file the daemon reloads on SIGHUP; `None` = started without one.
    #[serde(default)]
    pub config_path: Option<String>,
    /// Stable id of this daemon for relays (ADR 0018).
    pub desktop_id: String,
    /// Host name of the daemon's machine.
    #[serde(default)]
    pub hostname: Option<String>,
}

/// State of the signed grant store of one account (ADR 0039). No key material, only the public
/// key id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantStoreReport {
    /// `ready` (signing key loaded), `unavailable` (key item cannot be read or created: the
    /// account's grants are not served; see `detail`) or `locked` (nothing to verify with).
    pub state: String,
    /// Public id of the signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Grants whose signature does not verify (not served).
    #[serde(default)]
    pub invalid: u32,
    /// Why the store is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Grant rows without a signature (an upgrade on a second machine): not served until the
    /// approver adopts them (`sesa grants adopt`).
    #[serde(default)]
    pub unsigned: u32,
    /// Other items that carry the reserved key item name (planted or duplicated): ignored.
    #[serde(default)]
    pub unexpected_key_items: u32,
    /// Grant rows whose signer account is no longer configured (purgeable, not tampering).
    #[serde(default)]
    pub signer_removed: u32,
    /// Revocation entries not yet written to the vault: until they are, they are held only in
    /// the unauthenticated local store (a restored old row could pass after tampering).
    #[serde(default)]
    pub pending_revocations: u32,
}

/// One grant row without a signature, listed for the approver to adopt (ADR 0039). Everything
/// shown comes from the daemon's own data, resolved at listing time: the item name is read
/// from the vault through the row's item reference (not taken from the row), the agent from
/// the agents table. `digest` identifies exactly this content: the sign request must send it
/// back and the daemon refuses a row that changed in between.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedGrant {
    /// Grant id of the row.
    pub id: GrantId,
    /// Account that would sign it.
    pub account: AccountId,
    /// Agent display name from the agents table (or the id if the agent is unknown).
    pub agent: String,
    /// How the agent authenticates: `bearer`, `ed25519`, `oidc` or `unknown agent`.
    #[serde(default)]
    pub agent_auth: String,
    /// Agent id, project and creation date from the agents table. The display name above is
    /// not covered by any digest (it can be edited by anyone with write access to the
    /// database), these identify the agent record that is.
    #[serde(default)]
    pub agent_id: String,
    /// Project root of the agent.
    #[serde(default)]
    pub agent_project: Option<String>,
    /// Registration time.
    #[serde(default)]
    pub agent_created: Option<DateTime<Utc>>,
    /// Item name as the vault reports it for the row's item reference; `(not resolvable)` if
    /// the vault does not know the item (or is not reachable).
    pub item: String,
    /// Field names the grant maps (no values).
    pub fields: Vec<String>,
    /// Command glob of the grant.
    #[serde(default)]
    pub command_pattern: Option<String>,
    /// End of validity.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Single use.
    #[serde(default)]
    pub once: bool,
    /// `secret`, `exec` or `verify`.
    #[serde(default)]
    pub kind: String,
    /// `masked`, `exit_code_only`, ...
    #[serde(default)]
    pub output_mode: String,
    /// Single-line summary of the bindings (`cwd=... host=...`); empty = none.
    #[serde(default)]
    pub bindings: String,
    /// Every use needs a fresh confirmation.
    #[serde(default)]
    pub confirm_each_use: bool,
    /// Digest of the grant record and of the agent record (hex). Send it back to adopt.
    #[serde(default)]
    pub digest: String,
}

/// A row chosen for adoption: its id and the digest shown in the listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptSelection {
    /// Grant id.
    pub id: GrantId,
    /// Digest from the listing.
    pub digest: String,
}

/// Answer of [`Request::GrantsAdopt`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantsAdoptReport {
    /// The unsigned rows found (a listing request) or the rows that were adopted.
    pub rows: Vec<UnsignedGrant>,
    /// Rows signed by this request (0 for a listing).
    #[serde(default)]
    pub adopted: u64,
    /// Rows that were not signed because they changed after the listing (digest mismatch) or
    /// are no longer unsigned.
    #[serde(default)]
    pub changed: Vec<GrantId>,
    /// Failures as text.
    #[serde(default)]
    pub errors: Vec<String>,
}

/// One row removed by [`Request::GrantsPurgeInvalid`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgedGrant {
    /// Id as stored; may be malformed.
    pub id: String,
    /// Account of the row.
    pub account: String,
    /// Why it did not verify.
    pub reason: String,
}

/// Outcome of a grant key rotation for one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyedAccount {
    /// The rotated account.
    pub account: AccountId,
    /// Id of the key now in use (public).
    pub key_id: String,
    /// Grants signed again.
    pub resigned: u64,
    /// Grants that did not verify and were left alone.
    pub skipped: u64,
    /// The request dropped the previous key instead of rotating.
    #[serde(default)]
    pub previous_dropped: bool,
}

/// Answer of [`Request::GrantsRekey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantsRekeyed {
    /// Per-account results.
    pub accounts: Vec<RekeyedAccount>,
    /// Accounts that failed (text, no secrets).
    #[serde(default)]
    pub errors: Vec<String>,
}

/// One account in the status report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountReport {
    /// Signed grant store of this account (ADR 0039).
    #[serde(default)]
    pub grant_store: GrantStoreReport,
    /// Configured account.
    pub account: AccountId,
    /// Server instance.
    pub instance: InstanceId,
    /// Server URL.
    pub instance_url: String,
    /// `password`, `sso` or `api_key`.
    pub auth: String,
    /// Lock state.
    pub status: BackendStatus,
    /// `None` if not enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<QuickUnlockInfo>,
    /// Last successful sync; `None` while locked or when the backend does not report it.
    #[serde(default)]
    pub last_sync: Option<DateTime<Utc>>,
    /// State of the notification hub.
    pub notifications: sesa_backend::NotificationsState,
    /// Why they are not running (see [`LiveUpdates::reason`]); additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notifications_reason: Option<sesa_backend::NotificationsReason>,
    /// When the next connection attempt is due; additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_retry_at: Option<DateTime<Utc>>,
    /// Last sync / notification error (short, no secrets).
    #[serde(default)]
    pub last_error: Option<String>,
    /// Unlock methods allowed for a full unlock, in the order offered.
    #[serde(default)]
    pub unlock_methods: Vec<UnlockMethod>,
    /// Last successful check of the server revision date.
    #[serde(default)]
    pub last_revision_check: Option<DateTime<Utc>>,
    /// `live` (hub connected), `polling` (hub down, revision polled) or `off`.
    #[serde(default)]
    pub sync_mode: sesa_backend::SyncMode,
    /// Full syncs, single-item refreshes and failed requests since unlock.
    #[serde(default)]
    pub full_syncs: u64,
    /// Single-item refreshes.
    #[serde(default)]
    pub item_refreshes: u64,
    /// Failed requests.
    #[serde(default)]
    pub server_errors: u64,
    /// Consecutive failed notification hub handshakes.
    #[serde(default)]
    pub hub_failures: u32,
    /// Why the hub is not connected (short, no secrets).
    #[serde(default)]
    pub hub_error: Option<String>,
    /// Poll interval in seconds while the hub is down.
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
    /// An error that has been resolved since (history, not a current problem; additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_error: Option<String>,
    /// When `recovered_error` was resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_at: Option<DateTime<Utc>>,
    /// See [`AccountStatus::session_expired`].
    #[serde(default)]
    pub session_expired: bool,
}

/// A paired relay (remote host) in the status report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayReport {
    /// Agent record of the relay.
    pub id: AgentId,
    /// Remote host name.
    pub host: String,
    /// Remote user.
    pub user: String,
    /// Machine id of the remote host.
    pub machine_id: String,
    /// `shared`, `personal` or `legacy` (paired before trust levels existed; behaves as personal).
    pub trust: String,
    /// At least one forwarded connection is open.
    pub connected: bool,
    /// Number of forwarded connections.
    pub open_connections: u32,
    /// Last request or connection change through this relay (since the daemon started).
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    /// Desktop id the relay reported on its last connection (unverified).
    #[serde(default)]
    pub reported_desktop_id: Option<String>,
}

/// Shown with every [`OrphanRelay`].
pub const ORPHAN_RELAY_HINT: &str = "paired relay without a remote entry (set up by hand, or left over from a removed remote host); \
     if it is not in use, revoke it on the Agents page (`sesa agents remove <id>`)";

/// A paired relay that no remote host set up with `sesa remote add` accounts for: left over, or
/// paired by hand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanRelay {
    /// Agent record of the relay.
    pub relay_id: String,
    /// Remote host name.
    pub host: String,
    /// Remote user.
    pub user: String,
}

/// The relays of `reports` whose id is none of `recorded`.
#[must_use]
pub fn orphan_relays(reports: &[RelayReport], recorded: &[&str]) -> Vec<OrphanRelay> {
    reports
        .iter()
        .map(|r| OrphanRelay {
            relay_id: r.id.to_string(),
            host: r.host.clone(),
            user: r.user.clone(),
        })
        .filter(|o| !recorded.contains(&o.relay_id.as_str()))
        .collect()
}

/// An agent that is active now (open connection or access within the last 15 minutes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReport {
    /// Agent id.
    pub id: AgentId,
    /// Display name.
    pub name: String,
    /// Open connections now.
    pub open_connections: u32,
    /// Last delivery to this agent (from the audit log, at most 7 days back).
    #[serde(default)]
    pub last_access: Option<DateTime<Utc>>,
    /// End of the lease.
    pub lease_expires_at: DateTime<Utc>,
    /// The lease has not expired.
    pub lease_active: bool,
    /// Number of active grants.
    pub active_grants: u32,
    /// Host of the relay the agent was paired through, if any.
    #[serde(default)]
    pub relay_host: Option<String>,
    /// Container of the agent's last local connection (summary; ADR 0031).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

/// Deliveries per kind within a window. `files` is a subset of `access` and `run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryCounts {
    /// Values returned to the caller (`reveal`, and uses without a recorded mode).
    pub access: u64,
    /// Uses injected into a command (`sesa run`, exec mode).
    pub run: u64,
    /// SSH signatures.
    pub ssh_sign: u64,
    /// Reads through the Vault-compatible API (ADR 0026) answered with values.
    #[serde(default)]
    pub vault_api: u64,
    /// docker / git credential helper `get` requests answered with a credential.
    pub credential_helper: u64,
    /// Compares (`sesa verify`) that completed with `match` or `no_match`.
    pub verify: u64,
    /// Sends created for third parties.
    pub send: u64,
    /// Access deliveries that carried at least one attachment (subset of access/run).
    pub files: u64,
}

/// Problem events within a window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemCounts {
    /// Denied by policy, by the approver, or an unusable ssh / helper request.
    pub denied: u64,
    /// No decision in time.
    pub timed_out: u64,
    /// Failures: verify, ssh signing or credential helper errors.
    pub errors: u64,
    /// Rejected attempts to bypass a relay.
    pub relay_bypass_rejected: u64,
    /// Legacy (grant mirror, removed by ADR 0039): only events of older versions are counted.
    pub mirror_failed: u64,
    /// Verifies that exceeded the compare rate limit and needed a confirmation.
    pub rate_limited: u64,
}

/// Counters of one window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountersReport {
    /// Which window.
    pub window: StatusWindow,
    /// Start of the window (minute resolution).
    pub since: DateTime<Utc>,
    /// Deliveries by kind.
    pub deliveries: DeliveryCounts,
    /// Problems by kind.
    pub problems: ProblemCounts,
}

/// State of the ssh-agent endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEndpointReport {
    /// Enabled in the configuration.
    pub enabled: bool,
    /// Currently listening.
    pub running: bool,
    /// Socket path.
    pub socket: String,
    /// Number of keys offered.
    pub identities: u32,
}

/// State of the Vault-compatible API (ADR 0026).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEndpointReport {
    /// Enabled in the configuration.
    pub enabled: bool,
    /// Currently listening.
    pub running: bool,
    /// Socket path.
    pub socket: String,
    /// Opt-in loopback listener, if configured (the GUI shows a warning).
    #[serde(default)]
    pub tcp: Option<String>,
    /// Tokens that are valid now.
    pub active_tokens: u32,
}

/// Local endpoints and queues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointsReport {
    /// ssh-agent endpoint.
    pub ssh_agent: SshEndpointReport,
    /// Vault-compatible API.
    #[serde(default)]
    pub vault_api: VaultEndpointReport,
    /// Configured `[[credential_helpers.docker]]` entries.
    pub docker_entries: u32,
    /// Configured `[[credential_helpers.git]]` entries.
    pub git_entries: u32,
    /// Approvals waiting.
    pub pending_approvals: u32,
    /// Inbox entries.
    pub inbox: u32,
}

/// One gateway of a hub in the status report (ADR 0027). No secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubGatewayReport {
    /// Gateway name.
    pub name: String,
    /// ssh destination as configured.
    pub ssh: String,
    /// Trust level configured for pairings through this tunnel.
    pub trust: String,
    /// `connecting`, `up`, `backoff` or `stopped`.
    pub state: String,
    /// Since when the tunnel is in this state.
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    /// Last time the tunnel came up.
    #[serde(default)]
    pub last_connect: Option<DateTime<Utc>>,
    /// Last ssh error line (sanitized, shortened).
    #[serde(default)]
    pub last_error: Option<String>,
    /// Failed attempts in a row (the back-off exponent).
    #[serde(default)]
    pub failures: u32,
    /// When the next attempt starts (state `backoff`).
    #[serde(default)]
    pub next_retry: Option<DateTime<Utc>>,
    /// A relay paired through this tunnel is known.
    #[serde(default)]
    pub paired: bool,
    /// Host name the paired relay reported (unverified) and its trust level on this hub.
    #[serde(default)]
    pub relay_host: Option<String>,
    /// Trust level on this hub.
    #[serde(default)]
    pub relay_trust: Option<String>,
    /// Last request or connection through the paired relay.
    #[serde(default)]
    pub relay_last_seen: Option<DateTime<Utc>>,
}

/// Hub section of the status report (ADR 0027): present when the daemon runs as a hub.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubReport {
    /// The daemon is a desktop (GUI launcher, screen-lock locking) that also runs the hub
    /// features (`[hub] desktop = true`, ADR 0036); false = headless hub. Additive.
    #[serde(default)]
    pub desktop: bool,
    /// Configured gateways.
    pub gateways: Vec<HubGatewayReport>,
    /// Enrolled remote approvers and whether they are connected (ADR 0028).
    #[serde(default)]
    pub approvers: Vec<HubApproverReport>,
    /// Path of the approver socket, if it is open.
    #[serde(default)]
    pub approver_socket: Option<String>,
    /// Notification channels as `ntfy`, `webhook` (no URLs).
    #[serde(default)]
    pub notify: Vec<String>,
}

/// One enrolled remote approver in the status report (ADR 0028). No keys, only a fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubApproverReport {
    /// Approver name.
    pub name: String,
    /// Key fingerprint.
    pub fingerprint: String,
    /// May unlock the hub.
    pub can_unlock: bool,
    /// Open approver connections of this approver.
    #[serde(default)]
    pub connections: u32,
    /// Last activity.
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
}

/// A stdio link to a `sesa remote` host (ADR 0040 point 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLinkInfo {
    /// Name of the link.
    pub name: String,
    /// ssh destination.
    pub host: String,
    /// `connecting`, `up`, `ssh_down` or `update_needed`.
    pub state: String,
    /// The forward socket on the host.
    pub socket: String,
    /// Last connection error.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Start of the current state.
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
}

/// An attached hub as the desktop daemon sees it (ADR 0028): the target list of the GUI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubTargetInfo {
    /// Hub name.
    pub name: String,
    /// `connecting`, `attached`, `ssh_down`, `vault_locked`, `not_enrolled` or `refused`.
    pub state: String,
    /// The hub is attached and its vault is locked (`None` = unknown).
    #[serde(default)]
    pub locked: Option<bool>,
    /// The enrolled approver may unlock the hub.
    #[serde(default)]
    pub can_unlock: bool,
    /// Approvals waiting on the hub.
    #[serde(default)]
    pub pending: u32,
    /// Id of the hub daemon (learned at the first handshake).
    #[serde(default)]
    pub hub_id: Option<String>,
    /// ssh destination of the attach record.
    #[serde(default)]
    pub ssh: Option<String>,
    /// The name this desktop claims on the hub.
    pub approver_name: String,
    /// Local socket the ssh forward creates.
    pub socket: String,
    /// Approver socket on the hub.
    pub remote_socket: String,
    /// Last connection error.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Start of the current state.
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
}

/// Answer of [`Request::SelfCheck`] (`sesa doctor`): facts only the daemon can know. No secrets,
/// no values; paths and names only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools, reason = "independent facts of the report")]
pub struct SelfCheckInfo {
    /// Build version of the daemon.
    pub version: String,
    /// Daemon process id.
    pub pid: u32,
    /// Executable of the daemon (`/proc/self/exe`), without a ` (deleted)` suffix.
    #[serde(default)]
    pub exe: Option<String>,
    /// The file of the running binary was replaced or removed on disk since the start.
    #[serde(default)]
    pub exe_deleted: bool,
    /// Pid of the calling process (the doctor).
    pub peer_pid: u32,
    /// The daemon can read `/proc/<peer pid>/exe` and `/proc/<peer pid>/fd` (needed for the
    /// presence check and the GUI trust check). False in a sandboxed unit.
    pub proc_inspect_ok: bool,
    /// Why the inspection failed (`proc_inspect_ok == false`).
    #[serde(default)]
    pub proc_error: Option<String>,
    /// systemd unit the daemon runs in (from its cgroup), e.g. `sesad.service`; `None` = not
    /// started by systemd.
    #[serde(default)]
    pub systemd_unit: Option<String>,
    /// Installed `sesa-gui` paths the daemon accepts as approver GUI (`[approver] gui_path` or
    /// next to its own binary).
    #[serde(default)]
    pub gui_candidates: Vec<String>,
    /// The daemon runs hub features (`--hub` or `[hub]`).
    #[serde(default)]
    pub hub: bool,
    /// `[hub] desktop = true`.
    #[serde(default)]
    pub hub_desktop: bool,
    /// Approver socket of the hub, if open.
    #[serde(default)]
    pub approver_socket: Option<String>,
    /// Enrolled remote approvers (name, fingerprint, connections).
    #[serde(default)]
    pub approvers: Vec<HubApproverReport>,
    /// Keys of configuration changes held by the guard (no values).
    #[serde(default)]
    pub held_keys: Vec<String>,
    /// Attached hubs (desktop side).
    #[serde(default)]
    pub hub_targets: Vec<HubTargetInfo>,
    /// Build version the attached hubs reported in their handshake (`hub name`, version);
    /// absent for hubs that are not connected or too old to report one.
    #[serde(default)]
    pub hub_versions: Vec<(String, String)>,
    /// Problems of the signed grant store (ADR 0039): an account whose signing key is not
    /// available, grants whose signature does not verify. No values, no key material.
    #[serde(default)]
    pub grant_problems: Vec<String>,
    /// See [`ApproverReport::hello_warning`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_warning: Option<String>,
}

/// Answer of [`Request::StatusReport`] (approver only). Field names are stable: monitoring
/// scripts read them through `sesa status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// Time of the report.
    pub generated_at: DateTime<Utc>,
    /// Daemon facts.
    pub daemon: DaemonReport,
    /// Per configured account.
    pub accounts: Vec<AccountReport>,
    /// Paired relays.
    pub relays: Vec<RelayReport>,
    /// Active agents.
    pub agents: Vec<AgentReport>,
    /// Delivery and problem counts.
    pub counters: CountersReport,
    /// Endpoints and queues.
    pub endpoints: EndpointsReport,
    /// CLI approver state (ADR 0023).
    #[serde(default)]
    pub approver: ApproverReport,
    /// Held configuration changes (ADR 0024).
    #[serde(default)]
    pub config: ConfigGuardReport,
    /// Hub mode: the gateways and their tunnels (ADR 0027); `None` on a normal daemon.
    #[serde(default)]
    pub hub: Option<HubReport>,
}

/// A configuration change the daemon holds until an approver confirms it (ADR 0024). The `hash`
/// is the hex SHA-256 of the configuration file bytes it was read from (`sesa_core::config_guard::hash_bytes`);
/// a client that wrote the file itself can compute it and pass it to [`Request::ConfigDecide`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConfigInfo {
    /// Hex SHA-256 of the file bytes read, to pass to [`Request::ConfigDecide`].
    pub hash: String,
    /// Settings that would weaken protection.
    pub weakenings: Vec<sesa_core::config_guard::Weakening>,
    /// When the change was detected.
    pub requested_at: DateTime<Utc>,
}

/// State of the configuration guard in the status report (ADR 0024).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGuardReport {
    /// Number of held settings (0 = nothing waits for a confirmation).
    #[serde(default)]
    pub pending: u32,
    /// Keys of the held settings (no values).
    #[serde(default)]
    pub pending_keys: Vec<String>,
    /// The daemon was started with `--accept-config` (it accepted the file unchecked).
    #[serde(default)]
    pub accept_flag: bool,
}

/// An open CLI approver session (no secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverSessionInfo {
    /// Presence check that opened it.
    pub method: sesa_core::config::PresenceMethod,
    /// Controlling terminal, e.g. `pts/3`.
    pub tty: String,
    /// Process that unlocked.
    pub pid: u32,
    /// When the session opened.
    pub opened_at: DateTime<Utc>,
    /// End of the session lifetime.
    pub expires_at: DateTime<Utc>,
    /// The session ends then unless used.
    pub idle_expires_at: DateTime<Utc>,
}

/// CLI approver state of the daemon (ADR 0023).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverReport {
    /// `[approver] cli`: other approvers than the GUI are accepted.
    pub cli_enabled: bool,
    /// `[approver] cli_presence = "off"`: CLI approvers need no presence check (test mode).
    pub presence_off: bool,
    /// Open sessions.
    pub sessions: Vec<ApproverSessionInfo>,
    /// Windows: approvals are not confirmed with Windows Hello, or cannot be given (ADR 0040
    /// point 12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_warning: Option<String>,
}

impl Default for ApproverReport {
    fn default() -> Self {
        Self { cli_enabled: true, presence_off: false, sessions: Vec::new(), hello_warning: None }
    }
}

/// What kind of approver the daemon classified a connection as (ADR 0023).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproverClassInfo {
    /// The installed `sesa-gui`: trusted approver UI, no presence check.
    Gui,
    /// Any other process: needs a CLI approver session (unless presence is off).
    Cli,
    /// A remote approver on a hub (ADR 0028): the presence check happened on its desktop.
    Remote,
}

/// Answer of [`Request::ApproverPresence`], [`Request::ApproverUnlock`] and
/// [`Request::ApproverLock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverPresenceInfo {
    /// How the connection is classified.
    pub class: ApproverClassInfo,
    /// Non-GUI approvers accepted.
    pub cli_enabled: bool,
    /// No presence check (test mode).
    pub presence_off: bool,
    /// Methods that can be used now, in the order offered.
    pub methods: Vec<sesa_core::config::PresenceMethod>,
    /// The session this connection's terminal holds (not for the GUI).
    pub session: Option<ApproverSessionInfo>,
}

/// Quick unlock state of one account (ADR 0010). Never contains key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickUnlockInfo {
    /// Configured method.
    pub method: QuickMethod,
    /// A wrapped key is held in memory: a quick unlock can be tried (when locked).
    pub available: bool,
    /// Enabled with a PIN but no wrapped key yet (set the PIN while unlocked).
    pub needs_pin: bool,
    /// Maximum lifetime since the last full unlock, seconds.
    pub lifetime_secs: u64,
    /// When the quick unlock expires (end of the lifetime), if a key is held.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Failed PIN attempts left before the key is wiped.
    pub attempts_left: u32,
}

/// Result of [`Request::QuickUnlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuickUnlockOutcome {
    /// The account is unlocked.
    Unlocked,
    /// The PIN was wrong.
    WrongPin {
        /// Attempts before the key is wiped.
        attempts_left: u32,
    },
    /// polkit / fingerprint authentication was refused.
    Denied {
        /// Why it was refused.
        message: String,
    },
    /// The wrapped key was wiped (too many attempts, lifetime over, session gone): a full
    /// unlock is required.
    Wiped {
        /// Why it was wiped.
        reason: String,
    },
    /// Not possible (nothing armed, method unavailable on this system).
    Unavailable {
        /// Why it is not possible.
        message: String,
    },
}

/// Registered agent as shown to approvers (never the token hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Agent id.
    pub id: AgentId,
    /// Name shown to the approver.
    pub display_name: String,
    /// Lease renewal interval in seconds.
    pub renew_interval_secs: u64,
    /// End of the current lease.
    pub lease_expires_at: DateTime<Utc>,
    /// Registration time.
    pub created_at: DateTime<Utc>,
    /// Restrictions on the caller.
    pub bindings: Bindings,
    /// Authentication method label (`bearer` / `ed25519`); empty from older daemons.
    #[serde(default)]
    pub auth: String,
    /// Project root the agent was paired for, if any.
    #[serde(default)]
    pub project: Option<PathBuf>,
    /// Kind of agent, e.g. `claude-code`.
    #[serde(default)]
    pub agent_type: Option<String>,
    /// Search scope entries (ids with resolved display names).
    #[serde(default)]
    pub scope: Vec<ScopeEntryInfo>,
    /// `list_items` may show URI hosts.
    #[serde(default)]
    pub show_uri_hosts: bool,
    /// Access requests outside the scope are denied.
    #[serde(default)]
    pub restrict_requests: bool,
    /// Set for a paired relay (ADR 0016); such a record is not an agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<sesa_core::model::RelayInfo>,
    /// Set for a workload agent (ADR 0029).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadInfo>,
    /// Trust override for requests of this agent through a relay (ADR 0033); `None` = the
    /// relay's level applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_trust: Option<sesa_core::model::RelayTrust>,
}

/// A configured OIDC issuer as shown by `sesa oidc issuers` (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIssuerInfo {
    /// Name in the configuration.
    pub name: String,
    /// `iss` URL.
    pub issuer: String,
    /// Accepted `aud` values.
    pub audiences: Vec<String>,
    /// Key set URL, if configured.
    pub jwks_url: Option<String>,
    /// Accepted signature algorithms.
    pub allowed_algs: Vec<String>,
    /// Maximum token age in seconds.
    pub max_token_age_secs: u64,
    /// Tolerated clock skew in seconds.
    pub clock_skew_secs: u64,
    /// Claims shown to the approver.
    pub claims_display: Vec<String>,
    /// Identity template (`None` = the default).
    pub identity: Option<String>,
    /// Workload agents of this issuer.
    pub agents: usize,
}

/// Result of validating a token with `sesa oidc test` (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcTestInfo {
    /// Configured issuer name.
    pub issuer: String,
    /// `sub` claim.
    pub subject: String,
    /// Template result.
    pub identity: String,
    /// Name the workload agent gets.
    pub agent_name: String,
    /// Token expiry.
    pub expires_at: DateTime<Utc>,
    /// All scalar claims, in the issuer's display order first.
    pub claims: Vec<(String, String)>,
    /// The workload agent for this identity, if one exists.
    pub agent: Option<AgentId>,
    /// Constraints the approval window would propose.
    pub proposed: Vec<String>,
}

/// A scope entry with the names it resolves to now (ADR 0011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeEntryInfo {
    /// The stored entry.
    pub entry: ScopeEntry,
    /// Human readable form in the entry syntax (`collection:alice/Org/Infra`), resolved with the
    /// current names; falls back to ids when the target is unknown or its account locked.
    pub display: String,
    /// The target does not exist (any more) or could not be resolved.
    #[serde(default)]
    pub stale: bool,
}

/// One account of the scope catalog (picker data; metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogAccount {
    /// Account id.
    pub account: AccountId,
    /// Server instance.
    pub instance: InstanceId,
    /// Locked accounts have no folders, collections and items.
    pub unlocked: bool,
    /// Personal folders.
    pub folders: Vec<sesa_backend::FolderInfo>,
    /// Organizations.
    pub orgs: Vec<sesa_backend::OrgInfo>,
    /// Collections.
    pub collections: Vec<sesa_backend::CollectionInfo>,
    /// Item names and placement.
    pub items: Vec<CatalogItem>,
}

/// Item of the scope catalog: name and placement only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogItem {
    /// Item id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// Item type.
    pub kind: sesa_backend::ItemKind,
    /// Folder id.
    pub folder: Option<Uuid>,
    /// Organization id.
    pub org: Option<Uuid>,
    /// Collection ids.
    pub collections: Vec<Uuid>,
}

/// One item of a scope preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePreviewItem {
    /// Account of the item.
    pub account: AccountId,
    /// Item id.
    pub id: Uuid,
    /// Item name.
    pub name: String,
    /// `instance > account > vault/org > collection(s) or folder`.
    pub path: String,
}

/// One hit of an agent's `search_items` (metadata only, see ADR 0011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// Reference to use in `request_access`.
    pub item_ref: String,
    /// Stable reference to remember and pass back as `item` (ADR 0019); equal to `item_ref`
    /// for items that were not created by an agent.
    #[serde(default)]
    pub secret_id: String,
    /// Item name.
    pub name: String,
    /// Item type.
    pub kind: sesa_backend::ItemKind,
    /// Placement path.
    pub path: String,
    /// Names of the non-empty fields (never values).
    pub fields: Vec<String>,
    /// Attachment metadata.
    pub attachments: Vec<sesa_backend::AttachmentMeta>,
    /// URI hosts; only when the agent's `show_uri_hosts` option is on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_hosts: Vec<String>,
}

/// What an ssh-agent signature request is about (ADR 0012). Metadata only: never the data to
/// sign, never key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignInfo {
    /// Item name of the key.
    pub key_name: String,
    /// `SHA256:...` fingerprint of the key.
    pub fingerprint: String,
    /// `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ...
    pub key_type: String,
    /// Destination host name, when `known_hosts` attests one for the verified host key of the
    /// session-bind (plain entry, or hashed entry matched against the client's command line).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// `SHA256:...` fingerprint of the destination host key (verified `session-bind`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// The agent connection was forwarded (`ssh -A`) according to `session-bind`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded: Option<bool>,
    /// The signature is requested on the forward socket of an `ssh_exec` with `forward_agent`
    /// (ADR 0038, F1): the destination host the agent was forwarded to. The request then has
    /// its own command string (`ssh-sign-fwd <via> <host> <hostkey>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_via: Option<String>,
    /// `forwarded_via` is verified: the destination's host key was checked by sesad through the
    /// session-bind of the execution's own login. Otherwise the name is reported by the client.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forwarded_via_verified: bool,
    /// The route to that destination as text (`bastion -> web1`), for the approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_route: Option<String>,
    /// The request came through a relay (ADR 0022): host name of the relay host. Not the same
    /// as `forwarded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// `host` was taken from the ssh command line reported by the relay, not attested by a
    /// `known_hosts` file of this desktop: unverified.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_reported: bool,
    /// `ssh_userauth`, `sshsig` or `unknown`.
    pub data_kind: String,
    /// SSH user name (`ssh_userauth`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// SSHSIG namespace (`git`, `file`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Executables of the requesting process chain, innermost first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_chain: Vec<String>,
    /// The command string a remembered grant is matched against (`ssh-sign <host> <hostkey>`).
    pub command: String,
}

/// One identity the ssh-agent exposes (or could expose), see `Request::SshAgentInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshIdentityInfo {
    /// Account of the key.
    pub account: AccountId,
    /// Item id.
    pub item_id: Uuid,
    /// Item name.
    pub item_name: String,
    /// SSH algorithm name.
    pub key_type: String,
    /// `SHA256:...` of the key.
    pub fingerprint: String,
    /// Public key as an OpenSSH line without comment.
    pub public_key: String,
    /// An ssh signing grant exists for this item.
    pub granted: bool,
    /// The identity is currently listed to ssh clients (depends on `expose`).
    pub exposed: bool,
}

/// What a credential-helper request is about (ADR 0017). Metadata only, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperInfo {
    /// Helper protocol.
    pub helper: HelperKind,
    /// Helper operation.
    pub op: HelperOp,
    /// Normalised registry or host (`host[:port]`).
    pub target: String,
    /// git: protocol and repository path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// git repository path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The command string a remembered grant is matched against.
    pub command: String,
    /// Executables of the requesting process chain, innermost first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_chain: Vec<String>,
}

/// Outcome of a credential-helper request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperOutcome {
    /// `get`: username and secret are set.
    Found,
    /// `get`: no item matches.
    NotFound,
    /// `store`: an inbox entry was created.
    Stored,
    /// `store`: nothing changed (credential already served by sesa, or already in the inbox).
    Unchanged,
    /// `erase`: audited, nothing deleted.
    Erased,
    /// `list`: `list` is set.
    Listed,
}

/// One entry of a `list` answer: registry and user name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperListEntry {
    /// Registry.
    pub server: String,
    /// User name.
    pub username: String,
}

// ---------------------------------------------------------------------------------------------
// Sends (P2.12, ADR 0015)

/// Who receives the Send URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendDeliver {
    /// The URL goes to the agent (only when `[send] url_to_agent = true`).
    Agent,
    /// The URL is shown only to the approver, who forwards it; the agent gets the Send id.
    Approver,
}

impl SendDeliver {
    /// The lower-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Approver => "approver",
        }
    }
}

/// Type of a Send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendKind {
    /// Text Send.
    Text,
    /// File Send.
    File,
}

/// State of a Send as far as sesad knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendState {
    /// Usable.
    Active,
    /// The expiration date has passed.
    Expired,
    /// The maximum access count is reached.
    Exhausted,
    /// Revoked (deleted on the server) through sesa.
    Revoked,
    /// No longer on the server (deleted there or after its deletion date).
    Gone,
}

/// A Send created by sesad (metadata only: never the URL, the key, the content or the
/// password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendInfo {
    /// Server id of the Send (used for `revoke_send`).
    pub id: String,
    /// Agent that asked.
    pub agent_id: AgentId,
    /// Its name.
    pub agent_name: String,
    /// Account that created it.
    pub account: AccountId,
    /// Display name of the shared item.
    pub item: String,
    /// Shared field labels or the attachment name (`attachment:<name>`).
    pub fields: Vec<String>,
    /// Text or file.
    pub kind: SendKind,
    /// Intended recipient, as the agent stated.
    pub recipient_hint: String,
    /// Reason the agent stated.
    pub reason: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Expiry time.
    pub expires_at: DateTime<Utc>,
    /// Access limit.
    pub max_access_count: u32,
    /// Access count reported by the server at the last refresh (`None` = not known).
    #[serde(default)]
    pub access_count: Option<u32>,
    /// A password is set.
    pub password_protected: bool,
    /// Who got the URL.
    pub deliver: SendDeliver,
    /// Current state.
    pub state: SendState,
}

/// Limits the approver chose for a Send (every field `None` = as requested). Values above the
/// policy maximum are clamped by the daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendDecision {
    /// Access limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_access_count: Option<u32>,
    /// Lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u64>,
    /// Require a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_protect: Option<bool>,
    /// Hide the sender's email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hide_email: Option<bool>,
    /// The approver may only downgrade `agent` to `approver`, never the reverse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deliver: Option<SendDeliver>,
}

/// An attachment that a Send shares (name and size only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendAttachmentInfo {
    /// File name.
    pub name: String,
    /// Bytes.
    #[serde(default)]
    pub size: Option<u64>,
}

/// What the `candidates` of a [`PendingKind::PickItem`] are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidatesKind {
    /// Items whose URI matches (`uri:` request, or `ssh://` login URI of a login pick).
    UriMatches,
    /// Items with the name the agent gave.
    SameName,
    /// Items with a passkey for the relying party.
    Passkey,
    /// SSH keys sesa suggests for the destination.
    SshKeys,
}

/// What an approver is asked to decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PendingKind {
    /// Access to the values of one item.
    Access {
        /// Requesting agent.
        agent_id: AgentId,
        /// Item as referenced.
        item: ItemRefInput,
        /// Display name of the resolved item, if resolution succeeded.
        item_display: Option<String>,
        /// Targets and selectors.
        mapping: Mapping,
        /// Stated by the agent.
        reason: String,
        /// Requested access mode.
        mode: AccessMode,
        /// Why approval is needed.
        why: ApprovalReason,
        /// Command line the agent wants to run, if it said so.
        #[serde(default)]
        command: Option<String>,
        /// The grant handle the agent used (`access --grant`), if any.
        #[serde(default)]
        grant: Option<GrantId>,
        /// The agent's live grants for this item, so that an approver can extend one of them
        /// (`Decide::extend_grant`) instead of creating a new grant.
        #[serde(default)]
        existing_grants: Vec<GrantHandle>,
        /// Template names of the files the command wants rendered (`--render`); names only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        renders: Vec<String>,
        /// Set for ssh-agent signature requests (ADR 0012): the request is for signing with the
        /// key (`ssh.sign`), no value is ever returned.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssh: Option<Box<SshSignInfo>>,
        /// Set for docker / git credential-helper requests (ADR 0017).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        helper: Option<Box<HelperInfo>>,
        /// The item is outside the agent's search scope while the agent's "warn when outside
        /// scope" switch is on (ADR 0011 amendment); approving anyway is an override.
        #[serde(default, skip_serializing_if = "is_false")]
        outside_scope: bool,
        /// Set for compare-only requests (`mode` is `verify`, ADR 0019).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify: Option<Box<VerifyInfo>>,
        /// sesa-supplied line for the approver, e.g. the key of an `ssh_exec` (ADR 0038);
        /// never agent text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        /// Set when a live grant covers the request but the item policy or the grant asks for
        /// a fresh confirmation of this use (I1): only "allow once" or "deny" apply, no
        /// duration, no new grant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_use: Option<ConfirmUseInfo>,
        /// Set for passkey assertions (`passkey_get`, ADR 0046): the field is `passkey`, no
        /// value is returned, only the response to one challenge.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey: Option<Box<PasskeyInfo>>,
    },
    /// The agent asked for access without naming an item: the approver picks the item and
    /// maps every target to a field (`Decide::item` + `Decide::mapping`).
    PickItem {
        /// Requesting agent.
        agent_id: AgentId,
        /// Environment variable names the agent wants filled.
        targets: Vec<TargetHint>,
        /// Free-text search hint for the item (`netbox`, `prod db`, ...).
        #[serde(default)]
        hint: Option<String>,
        /// The URL or host of a `uri:` request that matched several items (ADR 0013); the
        /// picker offers only `candidates` (unless `login` is set).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
        /// Item references (`vw://<instance>/<account>/<uuid>`) the approver is offered; empty =
        /// any item. With `login` they are only listed first: any other item may be picked.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        candidates: Vec<String>,
        /// Stated by the agent.
        reason: String,
        /// Requested access mode.
        mode: AccessMode,
        /// Command the agent wants to run.
        #[serde(default)]
        command: Option<String>,
        /// Always true; lets simple clients branch on a flag instead of the kind.
        #[serde(default = "yes")]
        needs_item_pick: bool,
        /// Template names of the files the command wants rendered (`--render`); names only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        renders: Vec<String>,
        /// Set for docker / git credential-helper requests (ADR 0017).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        helper: Option<Box<HelperInfo>>,
        /// The item the agent named could not be found (name, `uri:` without a match, stale
        /// `secret_id`); holds the term as given (control characters removed). The picker is
        /// prefilled with it (ADR 0019).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_found: Option<String>,
        /// The term was a remembered id (`secret_id`) that is no longer valid.
        #[serde(default, skip_serializing_if = "is_false")]
        stale_id: bool,
        /// sesa-supplied line for the approver; set when the pick chooses the key or password
        /// login of an `ssh_exec` (ADR 0038, X3). Never agent text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        /// True when the pick chooses the key or password login of an `ssh_exec` (ADR 0038):
        /// it creates no grant, so duration and command pattern have no effect. Absent from
        /// older daemons (false).
        #[serde(default, skip_serializing_if = "is_false")]
        login: bool,
        /// What `candidates` are (absent: none, or an older daemon).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidates_kind: Option<CandidatesKind>,
    },
    /// One combined approval for a request with several parts (`sesa run --grant G1 --grant
    /// G2`, repeated `--item/--map`). `parts` lists every part that names an item or a grant
    /// (those already covered by a live grant are marked `covered`); item-less targets of all
    /// parts are merged into `pick_targets`, the approver answers them with
    /// `Decide::groups` (one item per group of targets). One decision approves or denies the
    /// whole request.
    Multi {
        /// Requesting agent.
        agent_id: AgentId,
        /// Parts naming an item or grant, including covered ones.
        parts: Vec<PendingPart>,
        /// Item-less targets still waiting for an item (empty when every part names its item).
        #[serde(default)]
        pick_targets: Vec<TargetHint>,
        /// Free-text item hint.
        #[serde(default)]
        hint: Option<String>,
        /// Stated by the agent.
        reason: String,
        /// Requested access mode.
        mode: AccessMode,
        /// Command the agent wants to run.
        #[serde(default)]
        command: Option<String>,
        /// `--render` template names only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        renders: Vec<String>,
        /// True when `pick_targets` is not empty.
        #[serde(default)]
        needs_item_pick: bool,
        /// sesa-supplied line for the approver (see `Access`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
    },
    /// A capture-only command wants to run outside the agent's sandbox (no secret injected).
    /// Decision: approve once (`duration` once) or remember (`duration` + `command_pattern`
    /// in the decision options); remembering creates an `exec` grant.
    CaptureCommand {
        /// Requesting agent.
        agent_id: AgentId,
        /// Command line as it will run.
        command: String,
        /// Working directory.
        #[serde(default)]
        cwd: Option<PathBuf>,
        /// Names of the secrets to store.
        #[serde(default)]
        captures: Vec<String>,
        /// Stated by the agent.
        reason: String,
        /// One line of sesa-supplied context for the approver (`ssh_exec`: the key that
        /// authenticates, ADR 0038); never agent text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        /// `ssh_exec` / `ssh_copy`: the vault items the announced execution logs in with
        /// (`key: <name>`, `password: <name>`, ...) for the request summary; never agent text.
        /// `None` when no vault item is used.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_login: Option<String>,
        /// The destination of the announced execution logs in through the caller's own
        /// ssh-agent, so a missing `vault_login` does not mean that no key is used.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        local_agent: bool,
        /// Set for a passkey registration (`passkey_create`, ADR 0046): approve once only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey: Option<Box<PasskeyInfo>>,
    },
    /// An agent wants to share a secret with a third party through a Bitwarden Send (ADR 0015).
    /// Always needs a fresh decision (never covered by a grant). The decision carries
    /// [`SendDecision`]; the answer to the approver is [`Response::SendCreated`].
    Send {
        /// Requesting agent.
        agent_id: AgentId,
        /// Item as referenced.
        item: ItemRefInput,
        /// Display name of the item.
        item_display: String,
        /// Labels of the fields to share (`Password`, `field:token`, ...); empty for an
        /// attachment send.
        #[serde(default)]
        fields: Vec<String>,
        /// Attachment to share.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment: Option<SendAttachmentInfo>,
        /// Intended recipient, as the agent stated.
        recipient_hint: String,
        /// Stated by the agent.
        reason: String,
        /// Limits as requested by the agent, already clamped to the policy.
        max_access_count: u32,
        /// Lifetime in seconds.
        expires_in_secs: u64,
        /// Require a password.
        password_protect: bool,
        /// Hide the sender's email.
        hide_email: bool,
        /// Effective delivery (never `agent` unless `[send] url_to_agent` is true).
        deliver: SendDeliver,
        /// Policy limits the approver may not exceed.
        max_expiry_secs: u64,
        /// Highest allowed access count.
        max_access_cap: u32,
        /// The policy would allow `deliver = agent` (so the approver can only downgrade).
        url_to_agent: bool,
        /// The item is outside the agent's search scope while the agent warns about that.
        #[serde(default, skip_serializing_if = "is_false")]
        outside_scope: bool,
    },
    /// An agent, relay or CI job asks to be registered.
    Pairing {
        /// Six-character code shown by the agent and by the approver.
        code: String,
        /// Project root of a self-initiated project pairing (`sesa mcp --agent auto`).
        #[serde(default)]
        project: Option<PathBuf>,
        /// Agent type derived from the anchor process (`claude-code`, `codex`, ...).
        #[serde(default)]
        agent_type: Option<String>,
        /// Search scope proposed by the agent (`sesa pair --scope`), resolved where possible.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        proposed_scope: Vec<ScopeEntryInfo>,
        /// Proposed entries that could not be resolved (shown as typed).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        proposed_unresolved: Vec<String>,
        /// Set when a relay asks to be registered (ADR 0016): the claimed identity (self
        /// reported) and the fingerprint of its public key (compare it on the remote host).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay: Option<sesa_core::model::RelayInfo>,
        /// Fingerprint of the public key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        /// Set when a CI job asks for a workload identity (ADR 0029): issuer and identity as
        /// the daemon validated them; the claims are in the request's `caller`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workload: Option<WorkloadInfo>,
    },
}

/// What a passkey request does (ADR 0046).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyOperation {
    /// A WebAuthn assertion (sign-in).
    Get,
    /// A registration: a new passkey is created and stored.
    Create,
}

/// The passkey request an approver decides about. No key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyInfo {
    /// Sign-in or registration.
    pub operation: PasskeyOperation,
    /// Relying party id.
    pub rp_id: String,
    /// Origin that goes into the signed client data.
    pub origin: String,
    /// User name: of the stored passkey (sign-in) or as the agent stated it (registration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    /// Item that holds, or will hold, the passkey.
    pub item_name: String,
    /// Registration only: a new login item is created.
    #[serde(default, skip_serializing_if = "is_false")]
    pub new_item: bool,
}

/// Result of a WebAuthn assertion (all binary values base64url without padding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    /// Item that holds the passkey.
    pub item_name: String,
    /// Raw credential id.
    pub credential_id: String,
    /// `authenticatorData`.
    pub authenticator_data: String,
    /// `clientDataJSON`.
    pub client_data_json: String,
    /// ECDSA signature (DER).
    pub signature: String,
    /// User handle of this credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
}

/// Result of a passkey registration (all binary values base64url without padding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegistration {
    /// Item that holds the new passkey.
    pub item_name: String,
    /// Raw credential id.
    pub credential_id: String,
    /// CBOR attestation object (format `none`).
    pub attestation_object: String,
    /// `clientDataJSON`.
    pub client_data_json: String,
    /// Public key (`SubjectPublicKeyInfo`, DER).
    pub public_key: String,
    /// `authenticatorData`.
    pub authenticator_data: String,
}

/// A workload identity (ADR 0029): issuer name and identity (template result).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadInfo {
    /// Configured issuer name.
    pub issuer: String,
    /// Template result.
    pub identity: String,
}

/// Serde default for flags that are on.
const fn yes() -> bool {
    true
}

/// One named part of a [`PendingKind::Multi`] request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPart {
    /// Item as referenced.
    pub item: ItemRefInput,
    /// Display name of the resolved item.
    #[serde(default)]
    pub item_display: Option<String>,
    /// Targets and selectors.
    pub mapping: Mapping,
    /// The grant handle the agent used for this part, if any.
    #[serde(default)]
    pub grant: Option<GrantId>,
    /// `None`: the part is already covered by a live grant (shown for context, nothing to
    /// decide); otherwise why it needs approval.
    #[serde(default)]
    pub why: Option<ApprovalReason>,
    /// Outside the agent's search scope while the agent warns about that (ADR 0011).
    #[serde(default, skip_serializing_if = "is_false")]
    pub outside_scope: bool,
}

/// One item of a decision on an item-less request: `mapping` holds `TARGET=selector` entries
/// of this item. Several groups let the approver pick a different item per target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickGroup {
    /// Item reference.
    pub item: String,
    /// `TARGET=selector` entries.
    pub mapping: String,
}

/// One part of a multi-part [`Request::Access`] (`parts`): the same three forms as the
/// single-part request (item + mapping, grant handle, item-less targets + hint).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPart {
    /// Item reference.
    #[serde(default)]
    pub item: Option<String>,
    /// Mapping grammar.
    #[serde(default)]
    pub mapping: String,
    /// Grant handle.
    #[serde(default)]
    pub grant: Option<GrantId>,
    /// What the wanted item is about.
    #[serde(default)]
    pub hint: Option<String>,
}

/// Per-part result of a multi-part [`Response::AccessGranted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedPart {
    /// Grant used.
    pub grant_id: GrantId,
    /// Item name.
    #[serde(default)]
    pub item_name: Option<String>,
    /// Target names this part contributed to `values`.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Stable reference of the part's item (ADR 0019).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
}

/// One target of an item-less request: the environment variable name and, optionally, the
/// field the agent suggests (`DB_PASS=password`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetHint {
    /// Environment variable name.
    pub target: String,
    /// Suggested selector.
    #[serde(default)]
    pub selector: Option<String>,
}

/// Who produced a [`ReviewFinding`] (ADR 0037).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewSource {
    /// Deterministic local rules.
    Rules,
    /// A local language model (ADR 0037, package R2).
    Llm,
}

/// State of the asynchronous review by a local language model (ADR 0037, package R2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    /// No model review for this request (disabled, or a kind that is not reviewed).
    #[default]
    None,
    /// The model is still reviewing; its findings follow in an `approval_updated` event.
    Running,
    /// The model answered; its findings (if any) are in `findings`.
    Done,
    /// The model review failed (the failure is also listed as an info finding).
    Failed,
}

impl ReviewState {
    /// True without a review.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// How much attention a [`ReviewFinding`] deserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewSeverity {
    /// For information.
    Info,
    /// Worth a look.
    Warn,
    /// Likely risky.
    High,
}

/// An advisory observation about an approval request (ADR 0037). Findings never approve, deny
/// or block anything; `message` may quote a short sanitized excerpt of agent-controlled text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFinding {
    /// Rules or model.
    pub source: ReviewSource,
    /// How much attention it deserves.
    pub severity: ReviewSeverity,
    /// Stable `snake_case` identifier of the check (`network_exfil`, `encoding`, ...).
    pub code: String,
    /// Human-readable text.
    pub message: String,
    /// The part of the request this finding is about, quoted by the model and verified by the
    /// daemon to occur in the request text (R3). `None` for rule findings and for model
    /// findings that quoted nothing (shown as unverified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// Whether the command serves the stated reason, according to the model (R3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFit {
    /// Serves the reason.
    Match,
    /// Serves it partly.
    Partial,
    /// Does not serve it.
    Mismatch,
}

/// The prose part of a model review (R3): what the command does and whether it fits the
/// reason. A deep review (`PendingApproval::deep`) also carries its own findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDetail {
    /// Model that produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// What the command does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Whether it fits the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fit: Option<ReviewFit>,
    /// Why it fits or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fit_reason: Option<String>,
    /// A narrower command or field set that would still serve the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrower: Option<String>,
    /// Findings of a deep review (the quick review's findings are `PendingApproval::findings`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ReviewFinding>,
    /// Findings the daemon dropped because their evidence is not in the request.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub dropped: u32,
}

/// Lets serde leave out a zero count.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// A request awaiting a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// Id to decide on.
    pub id: RequestId,
    /// Name of the agent.
    pub agent_name: String,
    /// Process information about the caller.
    pub caller: CallerContext,
    /// When it was requested.
    pub created_at: DateTime<Utc>,
    /// When it times out.
    pub expires_at: DateTime<Utc>,
    /// What is asked.
    pub kind: PendingKind,
    /// Advisory review findings (ADR 0037); empty when nothing stood out or review is off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ReviewFinding>,
    /// State of the local model review (`none` is omitted).
    #[serde(default, skip_serializing_if = "ReviewState::is_none")]
    pub review_state: ReviewState,
    /// Prose of the quick model review (summary, fit, narrower), R3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewDetail>,
    /// An on-demand deep review can be requested (`review_deep`): `[review.llm] deep_model` is set.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deep_available: bool,
    /// State of the deep review (`none` is omitted).
    #[serde(default, skip_serializing_if = "ReviewState::is_none")]
    pub deep_state: ReviewState,
    /// Result of the deep review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep: Option<ReviewDetail>,
    /// Logins of an ssh execution the approver may choose again instead of approving
    /// (`decide_repick`): the request is then withdrawn and asked again with the new login.
    /// Empty for every other request and from older daemons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repick: Vec<Repick>,
}

/// A login of an ssh execution that the approver can choose again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepickWhat {
    /// Pick the SSH key item (any key of the vault).
    Key,
    /// Pick the login item whose password ssh gets (any login item).
    Password,
    /// Use the caller's own ssh-agent instead of a vault login.
    LocalAgent,
    /// Pick the item with the su password of an `ssh-su` execution.
    SuPassword,
    /// Pick the item with the enable password of an `ssh-session` execution.
    EnablePassword,
}

impl RepickWhat {
    /// Wire and command line name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Password => "password",
            Self::LocalAgent => "local_agent",
            Self::SuPassword => "su_password",
            Self::EnablePassword => "enable_password",
        }
    }
}

/// One choice the approver can make again: what, and for which host of the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Repick {
    /// What is chosen again.
    pub what: RepickWhat,
    /// Index of the jump host (0 = outermost) whose login is meant; absent: the destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop: Option<u8>,
}

/// An item for the picker, metadata only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedItem {
    /// Account of the item.
    pub account: AccountId,
    /// Metadata summary.
    pub item: ItemSummary,
    /// Picker for an agent with "warn when outside scope": the item is outside its search
    /// scope (ADR 0011 amendment).
    #[serde(default, skip_serializing_if = "is_false")]
    pub outside_scope: bool,
    /// The item carries `sesa_policy` with `confirm: always` (I1).
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_always: bool,
}

/// Next step of an interactive login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LoginPromptKind {
    /// Send the master password.
    MasterPassword,
    /// Send the one-time code.
    Totp,
    /// Sign in with SSO at `url`. With `relay` the daemon is on another machine than the
    /// approver (hub login of a remote approver): the redirect to `http://localhost:<port>`
    /// ends up on the approver's machine, which has to catch it and answer with `login_input`
    /// `sso_callback:<query string>` (ADR 0028 amendment). Old clients ignore `relay`.
    OpenBrowser {
        /// Page to open.
        url: String,
        /// The daemon is on another machine than the approver.
        #[serde(default, skip_serializing_if = "is_false")]
        relay: bool,
    },
    /// Several unlock methods are allowed: answer with `login_input` `password` or `device`.
    ChooseMethod {
        /// Allowed methods.
        methods: Vec<UnlockMethod>,
    },
    /// "Login with device": confirm on the other device that it shows this fingerprint phrase.
    /// No input is expected; the next prompt is `done` or `failed`. Cancel with `login_cancel`.
    DeviceApproval {
        /// Phrase the other device must show.
        fingerprint: String,
        /// Seconds to approve.
        timeout_secs: u64,
    },
    /// Login succeeded.
    Done,
    /// Login failed.
    Failed {
        /// Why it failed.
        message: String,
    },
}

/// How an approval request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    /// Approved.
    Approved,
    /// Denied.
    Denied,
    /// No decision in time.
    TimedOut,
}

// ---------------------------------------------------------------------------------------------
// Agent-created secrets and inbox (P2.7a, additive)

/// Where a secret currently is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStatus {
    /// Staged in the inbox, waiting for an approver.
    Inbox,
    /// Lives in a regular item.
    Placed,
}

/// Metadata of one agent-created secret (never a value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInfo {
    /// Stable id of the secret.
    pub secret_id: SecretId,
    /// Field selector inside its item (`password`, `field:token`, ...). For a staged
    /// existing-item target this is the target field, not the staging field.
    pub selector: String,
    /// Account of the item.
    pub account: AccountId,
    /// Item id.
    pub item_id: uuid::Uuid,
    /// Item name.
    pub item_name: String,
    /// Inbox or placed.
    pub status: SecretStatus,
    /// How the value came to be.
    #[serde(default)]
    pub origin: Option<SecretOrigin>,
    /// Stated by the agent.
    #[serde(default)]
    pub purpose: Option<String>,
    /// `<time> by <agent>`.
    #[serde(default)]
    pub created: Option<String>,
    /// The automatic grant of the creating agent, if it still exists.
    #[serde(default)]
    pub grant_id: Option<GrantId>,
}

/// An inbox entry for approvers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntry {
    /// Secret metadata.
    pub secret: SecretInfo,
    /// Kind of entry.
    pub kind: InboxKind,
    /// Creating agent.
    #[serde(default)]
    pub agent_id: Option<AgentId>,
    /// Its name.
    pub agent_name: String,
    /// Placement proposed by the agent.
    #[serde(default)]
    pub hints: PlacementHints,
    /// Existing-item target: display text (`<item name> / <field>`) and the item reference.
    #[serde(default)]
    pub target: Option<String>,
    /// Item reference of the target.
    #[serde(default)]
    pub target_item: Option<String>,
    /// Field of the target.
    #[serde(default)]
    pub target_field: Option<String>,
    /// New-item proposal (non-secret data of the staged cipher).
    #[serde(default)]
    pub proposal: Option<NewItemSpec>,
    /// Size of the staged attachment in bytes (attachment secrets only; never the content).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_size: Option<u64>,
    /// The automatic grant of the creating agent, if one exists (ADR 0032).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_grant: Option<AutoGrantInfo>,
    /// The `[inbox]` settings that decide the place dialog's preselection (ADR 0032).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_grant_setting: Option<AutoGrantSetting>,
}

/// Summary of the automatic grant of an inbox entry (no values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoGrantInfo {
    /// Grant id.
    pub grant_id: GrantId,
    /// Current state.
    pub status: GrantStatus,
    /// `None` = no time limit.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Every use needs confirmation.
    #[serde(default)]
    pub confirm_each_use: bool,
    /// Output the agent may see.
    pub output_mode: OutputMode,
    /// Restrictions on the caller.
    #[serde(default)]
    pub bindings: Bindings,
    /// One-line rendering of `bindings` (empty = unrestricted).
    #[serde(default)]
    pub bindings_summary: String,
}

/// `[inbox] auto_grant` and `existing_item_grant_expiry` as the daemon runs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoGrantSetting {
    /// Whether and how a grant is created.
    pub mode: sesa_core::config::AutoGrant,
    /// Validity in seconds of grants on existing-item targets.
    pub existing_expiry_secs: u64,
}

/// What the approver decides about the automatic grant when placing (ADR 0032). Absent in a
/// [`Placement`] = the behaviour of `[inbox] auto_grant`. Applied after a successful placement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoGrantAdjust {
    /// `false` revokes the grant; `true` keeps it (with the changes below).
    pub keep: bool,
    /// New validity counted from now (`unlimited` = never expires); `None` = unchanged.
    /// `once` is not allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<GrantDuration>,
    /// Every use of the kept grant needs a fresh confirmation.
    #[serde(default)]
    pub confirm_each_use: bool,
}

/// Edits of the proposal made by the approver when placing a new item (absent = keep).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemEdits {
    /// Item name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Login user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Item notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Login URIs, replacing the proposed ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uris: Option<Vec<UriSpec>>,
    /// Non-secret custom fields to add or overwrite.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_fields: Vec<CustomFieldSpec>,
}

/// The approver's decision where a new item goes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    /// Target account (default: the inbox account; another account moves the item there).
    #[serde(default)]
    pub account: Option<AccountId>,
    /// Organization name or id; absent = personal vault.
    #[serde(default)]
    pub org: Option<String>,
    /// Collection names or ids of that organization (needs `org`).
    #[serde(default)]
    pub collections: Vec<String>,
    /// Folder name or id (personal folders).
    #[serde(default)]
    pub folder: Option<String>,
    /// Create the folder if it does not exist (the `new_folder` form: `folder` is then the
    /// name to create, `Parent/Child` nests by name; an existing folder of that name is
    /// selected instead of creating a second one).
    #[serde(default)]
    pub create_folder: bool,
    /// Collections to create in `org` (I1); names nest as `Parent/Child`. An existing
    /// collection of that name is selected instead (and reported in `Placed::notes`). Only for
    /// organizations the account may create collections in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_collections: Vec<String>,
    /// Item policy to store with the placed item (`sesa_policy`): `Some(Always)` sets
    /// `confirm: always`; `None` / `Some(Off)` leave the item without a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<sesa_core::item_policy::ConfirmMode>,
    /// Changes to the proposal.
    #[serde(default)]
    pub edits: ItemEdits,
    /// The approver's decision about the automatic grant of the creating agent (ADR 0032).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_grant: Option<AutoGrantAdjust>,
}

/// Why and for which grant a pending request only asks for a light confirmation (I1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmUseInfo {
    /// The grant that covers the request and is used when confirmed.
    pub grant_id: GrantId,
    /// Why confirmation is needed.
    pub reason: sesa_core::item_policy::ConfirmReason,
}

/// Folders, organizations and collections of one account (picker data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPlacements {
    /// Account id.
    pub account: AccountId,
    /// Personal folders.
    pub folders: Vec<sesa_backend::FolderInfo>,
    /// Organizations.
    pub orgs: Vec<sesa_backend::OrgInfo>,
    /// Only collections the user can write to.
    pub collections: Vec<sesa_backend::CollectionInfo>,
}

// ---------------------------------------------------------------------------------------------
// Requests

/// Client request. Agent requests first, then approver requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    // --- agent / pairing role ---
    /// Ask for values. `item` is an item reference (full URI or bare name/UUID), `mapping`
    /// the mapping grammar. With `wait`, the server holds the response until decided.
    ///
    /// Two more forms: with `grant` the daemon uses exactly that grant (its item, mapping,
    /// command pattern and output mode; `item` and `mapping` may be omitted); without `item`
    /// and `grant` the request is item-less: `mapping` then lists the wanted targets
    /// (`DB_USER,DB_PASS=password`, selectors are only hints) and `hint` may name the item,
    /// and the approver picks item and fields.
    Access {
        /// Item URI, name or UUID.
        #[serde(default)]
        item: Option<String>,
        /// Mapping grammar.
        #[serde(default)]
        mapping: String,
        /// Shown to the approver.
        reason: String,
        /// Requested access mode.
        mode: AccessMode,
        /// Block until decided.
        wait: bool,
        /// Command line the agent intends to run (policy for command-bound grants).
        #[serde(default)]
        command: Option<String>,
        /// Dry run: full policy evaluation and approval, creates/updates the grant, but reads no
        /// values, counts no use and does not consume `once` grants (`values` stay empty).
        #[serde(default)]
        dry_run: bool,
        /// Grant handle to use.
        #[serde(default)]
        grant: Option<GrantId>,
        /// Item-less requests: what the item is about.
        #[serde(default)]
        hint: Option<String>,
        /// Multi-part request: when not empty, `item`/`mapping`/`grant`/`hint` are ignored and
        /// every part is evaluated on its own; one combined approval covers all parts that
        /// need one. Target names must be unique across the parts. Single-part requests leave
        /// this empty (and it is not serialized then).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        parts: Vec<AccessPart>,
        /// Template names of the files the command wants rendered (`--render`); shown to the
        /// approver and audited, no content.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        renders: Vec<String>,
    },
    /// Compare a candidate with a stored field without revealing it (ADR 0019). Covered by a
    /// live grant, otherwise a compare-only approval. Answered with [`Response::Verified`],
    /// `access_pending` (use `wait_decision`), `access_denied` or an error. `item` or `grant`
    /// names the item (`item` accepts every reference form, also a remembered `secret_id`),
    /// `field` is one selector (`password`, `field:token`, `attachment:<name>`, ...).
    /// `candidate` is the text to compare, or the standard base64 of the bytes with `binary`
    /// (attachments, compared by SHA-256). The candidate is held in memory only.
    VerifySecret {
        /// Any item reference, including a `secret_id`.
        #[serde(default)]
        item: Option<String>,
        /// Grant handle instead of an item.
        #[serde(default)]
        grant: Option<GrantId>,
        /// One field selector.
        field: String,
        /// Held in memory only.
        candidate: SecretValue,
        /// `candidate` is standard base64, compared by SHA-256.
        #[serde(default, skip_serializing_if = "is_false")]
        binary: bool,
        /// Where the candidate came from.
        source: VerifySource,
        /// Shown to the approver.
        reason: String,
        /// Block until decided.
        wait: bool,
    },
    /// Docker / git credential helper request (ADR 0017); allowed for the `helper` role and
    /// for agents. The daemon resolves the item (configured entry or URI match), runs the
    /// normal access flow (policy, grants, approval; waits for the decision) and answers with
    /// [`Response::Helper`]. `target` is the docker server (any form) or the git host;
    /// `store` carries the credential to keep (`secret` never leaves the daemon again).
    HelperCredential {
        /// Helper protocol.
        helper: HelperKind,
        /// Helper operation.
        op: HelperOp,
        /// docker: server as given by docker; git: `host`. Empty for `list`.
        #[serde(default)]
        target: String,
        /// git: `protocol` and `path` of the request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<String>,
        /// git repository path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// git `get`: a user name given by git (only items with this user match);
        /// `store`/`erase`: the user name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// `store`: the secret to keep.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<SecretValue>,
        /// `store` by `sesa docker import` (origin `docker-config-import`).
        #[serde(default, skip_serializing_if = "is_false")]
        import: bool,
    },
    /// Wait for a pending access decision.
    WaitDecision {
        /// The pending request.
        request_id: RequestId,
    },
    /// Issue a short-lived Vault token bound to this agent (ADR 0026). `ttl_secs` is clamped
    /// to `[vault_api] token_ttl`.
    VaultToken {
        /// Clamped to `[vault_api] token_ttl`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
    },
    /// Revoke a Vault token of this agent (`sesa run --vault` after the command).
    VaultTokenRevoke {
        /// Token to revoke.
        token: SecretValue,
    },
    /// Extend the lease.
    Renew,
    /// Own grants (handles only).
    ListGrants,
    /// Pairing role: ask to be registered.
    PairStart {
        /// Name shown to the approver.
        display_name: String,
        /// Base64 Ed25519 public key: pair with proof of possession instead of a bearer token.
        #[serde(default)]
        public_key: Option<String>,
        /// Project root this agent is paired for (additive field, protocol stays v2).
        #[serde(default)]
        project: Option<PathBuf>,
        /// Agent type (`claude-code`, `codex`, `opencode`, `gemini`, `agent`).
        #[serde(default)]
        agent_type: Option<String>,
        /// Proposed search scope entries (entry syntax, additive). The approver can accept or
        /// edit them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scope: Vec<String>,
        /// A relay asks to be registered instead of an agent (needs `public_key`; ADR 0016).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay: Option<sesa_core::model::RelayInfo>,
    },
    /// Pairing role: wait for the approval of a pairing request.
    PairWait {
        /// The pairing request.
        request_id: RequestId,
    },
    /// Agent-created secret (P2.7a): exactly one of `generate` or `value`. No approval needed;
    /// answered with `secret_created`. `captured` marks values taken from command output
    /// (set by the client library); otherwise a given `value` is `agent-supplied`.
    CreateSecret {
        /// Where the secret should end up.
        target: SecretTarget,
        /// Let the daemon generate the value.
        #[serde(default)]
        generate: Option<GenSpec>,
        /// Value given by the client.
        #[serde(default)]
        value: Option<SecretValue>,
        /// Set by the client library for command output.
        #[serde(default)]
        captured: bool,
        /// Where a given `value` came from (`stdin`, or a project file; additive). Absent: the
        /// value is `agent-supplied` (it went through the model).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<SecretSource>,
        /// Stated by the agent.
        #[serde(default)]
        purpose: String,
        /// `value` is the standard base64 of binary content (attachment targets only).
        #[serde(default, skip_serializing_if = "is_false")]
        binary: bool,
    },
    /// Approval of a capture-only command (no secret is injected; the command runs outside
    /// the agent's sandbox and its output is stored as new secrets). Answered with `ok`
    /// (approved, or covered by a remembered `exec` grant), `access_pending` or
    /// `access_denied`; with `wait` the answer is held until decided (otherwise use
    /// `wait_decision`).
    CaptureCommand {
        /// Command line as it will be run.
        command: String,
        /// Working directory.
        #[serde(default)]
        cwd: Option<PathBuf>,
        /// Names of the secrets the run will store (no values).
        #[serde(default)]
        captures: Vec<String>,
        /// Shown to the approver.
        reason: String,
        /// Block until decided.
        wait: bool,
    },
    /// `ssh_exec` announces its key (ADR 0038). Sent BEFORE the approval of the command
    /// (`ssh <host> <command>`, a granted `access` or approved `capture_command`) so that the
    /// daemon can show the key to the approver. With a vault `key` it opens a one-shot ssh-agent
    /// socket that lists only that key and signs only after that approval; without a key the
    /// call only records "local ssh-agent" for the approval text. Answered with
    /// `ssh_exec_agent`. Vault keys are not available through a relay.
    SshExecAgentOpen {
        /// Reference of the SSH-key item; `None` = the caller's own ssh-agent.
        #[serde(default)]
        key: Option<String>,
        /// The approved command string (`ssh <host> <command>`).
        command: String,
        /// Destination as resolved with `ssh -G`: the daemon scans its host keys and looks it
        /// up in the inventory (X2).
        #[serde(default)]
        hostname: Option<String>,
        /// Resolved port.
        #[serde(default)]
        port: Option<u16>,
        /// Remote login user.
        #[serde(default)]
        user: Option<String>,
        /// The host as the agent named it (inventory name, X2).
        #[serde(default)]
        name: Option<String>,
        /// Block until the approver answered a login picker (X3); otherwise a picker answers
        /// `access_pending` and the call is repeated after the pick.
        #[serde(default)]
        wait: bool,
        /// The caller has a usable ssh-agent (`SSH_AUTH_SOCK`); older clients: assumed.
        #[serde(default = "yes")]
        local_agent: bool,
        /// How the client can hand a vault password to ssh; `None` = it cannot (no password
        /// logins, older clients).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery: Option<PasswordDelivery>,
        /// The jump hosts of the route (J1), outermost first, as the client resolved them with
        /// `ssh -G`; one per `-J` token of `command`. Empty: the destination is reached directly.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        route: Vec<RouteHop>,
        /// The destination goes through a `ProxyCommand` of the user's ssh configuration that sesa
        /// does not harden (approval text only).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        via_proxy_command: bool,
        /// Forward the agent's own ssh-agent identity to the destination (ADR 0038, F1): the
        /// daemon opens a dedicated forward socket (`SshExecAgent::forward_socket`) and puts
        /// the `-A` marker into the string to approve.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        forward_agent: bool,
        /// The remote shell the caller asked for (R1); `None`: what the inventory detected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<RemoteShell>,
        /// The run hands secrets or files to the remote command, so sesa's wrapper (and with it
        /// the requested shell) applies; without them the login shell runs the command.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        wraps_secrets: bool,
        /// `ssh-session` with a template the agent wrote (ADR 0045): the canonical JSON of the
        /// profile; the command names its SHA-256 (`--template HASH`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_template: Option<String>,
    },
    /// The host keys an approved discovery run (`SshExecAgent::discover`) saw (J1): `known_hosts`
    /// lines. The daemon keeps them for the next announcement of the same agent as the scanned
    /// keys of a first contact. Answered with `ok`.
    SshExecLearn {
        /// Execution id.
        id: String,
        /// `known_hosts` lines.
        keys: Vec<String>,
    },
    /// The vault password of an approved `ssh_exec` execution, once, for clients that deliver
    /// it with `sshpass -e` (`PasswordDelivery::Sshpass`). Only after the command was approved,
    /// only to the announcing client. Answered with `ssh_exec_password`.
    SshExecPassword {
        /// Execution id.
        id: String,
        /// `ssh-su` (S1): the password of the SU user (the login item named by the string's
        /// `--su-password` marker), once, for the client to type into su's prompt. Absent: the
        /// ssh login password (`sshpass -e`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        su: bool,
        /// With `su`: the step of a chain of su steps whose password is asked for (0 = the
        /// first, the only one of a single `--su`).
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        step: u8,
    },
    /// WebAuthn assertion with a passkey stored in a login item (ADR 0046). Approved like an
    /// access request (the answer is held until then); answered with `passkey_assertion` or
    /// `access_denied`.
    PasskeyGet {
        /// Relying party id.
        rp_id: String,
        /// Origin of the page (`https://host[:port]`).
        origin: String,
        /// Challenge of the relying party (base64url).
        challenge: String,
        /// Raw credential ids (base64url) the relying party allows.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow_credentials: Vec<String>,
        /// Item that holds the passkey; without it sesa searches the agent's scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item: Option<String>,
        /// Shown to the approver.
        reason: String,
    },
    /// Registers a new passkey in a login item (ADR 0046). Always approved by a human (once);
    /// answered with `passkey_registration` or `access_denied`.
    PasskeyCreate {
        /// Relying party id.
        rp_id: String,
        /// Relying party name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rp_name: Option<String>,
        /// Origin of the page.
        origin: String,
        /// Challenge of the relying party (base64url).
        challenge: String,
        /// User handle of the relying party (base64url).
        user_id: String,
        /// User name.
        user_name: String,
        /// User display name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_display_name: Option<String>,
        /// Raw credential ids (base64url) that must not exist already.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_credentials: Vec<String>,
        /// Existing login item that receives the passkey; without it a new login item is
        /// created in the inbox like `create_secret`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item: Option<String>,
        /// Name of the new login item (default: the relying party name or id).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Placement suggestions for the new item.
        #[serde(default)]
        placement: PlacementHints,
        /// Shown to the approver.
        reason: String,
    },
    /// Asks whether the approver answered the approval of this announced execution with
    /// "choose another login" (`decide_repick`): the client then announces the execution again
    /// and the daemon asks for the pick. Answered with `ssh_exec_repick`.
    SshExecRepick {
        /// Execution id.
        id: String,
    },
    /// Closes a one-shot agent early (it also ends with the connection and after its lifetime).
    SshExecAgentClose {
        /// Execution id.
        id: String,
    },
    /// Reports the end of an `ssh_exec` run for the audit log (no output, no values).
    SshExecDone {
        /// Id of the announced execution (`ssh_exec_agent`); lets the daemon update the
        /// inventory entry (X2). Absent from older clients.
        #[serde(default)]
        id: Option<String>,
        /// The approved command string.
        command: String,
        /// Resolved host name.
        #[serde(default)]
        hostname: Option<String>,
        /// Resolved port.
        #[serde(default)]
        port: Option<u16>,
        /// Remote login user.
        #[serde(default)]
        user: Option<String>,
        /// Key fingerprint, or `local-agent` / `none`.
        key: String,
        /// Exit status of ssh.
        exit_code: i32,
        /// Run time in milliseconds.
        duration_ms: u64,
        /// `ssh_copy` (X4): bytes transferred, measured on the local side.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bytes: Option<u64>,
        /// `ssh_su_exec` with secrets (S1b): what the client reports about the private remote
        /// directory (`su_secrets=staged cleanup=ok|failed`); audited as reported text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        /// `ssh_su_exec`: what happened at each su step (in chain order); decides which su
        /// password item the inventory remembers or forgets.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        su_steps: Vec<SuStepResult>,
    },
    /// Facts of an announced execution's host, collected by sesa itself after the first
    /// successful connection (ADR 0038, X2): the raw output of the fixed read-only probe, or
    /// the reason it failed. The daemon parses it and stores it in the inventory.
    HostFacts {
        /// Execution id.
        id: String,
        /// Raw probe output.
        #[serde(default)]
        output: Option<String>,
        /// Why the probe failed.
        #[serde(default)]
        error: Option<String>,
    },
    /// Lists the inventory for an agent (`list_hosts`): names, hostnames, ports, users, host
    /// key fingerprints, facts and the NAME of the remembered key item; no references, agents
    /// or machines. Answered with `hosts`.
    ListHosts {
        /// Filter.
        #[serde(default)]
        query: Option<String>,
    },
    /// Share a secret with a third party through a Bitwarden Send (P2.12, ADR 0015). Always
    /// needs a fresh approval (the value leaves the machine). `fields` are selectors
    /// (`password`, `field:token`, ...) or `attachment` is an attachment name; exactly one of
    /// them. Answered with `access_pending` (or, with `wait`, held until decided and then
    /// `send_shared` / `access_denied`; use `wait_decision` otherwise). Limits above the policy
    /// are clamped; defaults: 1 access, 24 h, no password, email hidden.
    ShareViaSend {
        /// Item reference.
        item: String,
        /// Field selectors.
        #[serde(default)]
        fields: Vec<String>,
        /// Attachment name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment: Option<String>,
        /// Intended recipient, shown to the approver.
        #[serde(default)]
        recipient_hint: String,
        /// Shown to the approver.
        reason: String,
        /// Default 1.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_access_count: Option<u32>,
        /// Default 24 h.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in_secs: Option<u64>,
        /// Default off.
        #[serde(default)]
        password_protect: bool,
        /// Default on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hide_email: Option<bool>,
        /// Who receives the URL.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deliver: Option<SendDeliver>,
        /// Block until decided.
        wait: bool,
    },
    /// The agent's own secrets (metadata only).
    ListSecrets,
    /// Search the items inside the agent's search scope (metadata only, ADR 0011). Answered
    /// with [`Response::SearchResults`]; an agent without a scope gets an error.
    SearchItems {
        /// Search text.
        #[serde(default)]
        query: Option<String>,
        /// Item type filter (`login`, `secure_note`, `card`, `identity`, `ssh_key`).
        #[serde(default)]
        kind: Option<String>,
        /// Folder/collection path prefix.
        #[serde(default)]
        path: Option<String>,
        /// Only items with a login URI that matches this URL or host (Bitwarden match types,
        /// ADR 0013).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
        /// Page size.
        #[serde(default)]
        limit: Option<usize>,
        /// Page cursor.
        #[serde(default)]
        cursor: Option<String>,
    },

    // --- approver role ---
    /// The host inventory (ADR 0038, X2), complete (account, item, references, who/when).
    /// Answered with `hosts`.
    HostsList {
        /// Filter.
        #[serde(default)]
        query: Option<String>,
    },
    /// Removes a host from the inventory (the vault item is deleted); the next `ssh_exec` is a
    /// first contact again.
    HostForget {
        /// Host name.
        host: String,
    },
    /// Re-scans the host keys of a host. Without `confirm`: answered with `host_rekey` (old and
    /// new keys) and nothing changes. With `confirm` (the fingerprints the approver saw): the
    /// daemon scans again, and only when the keys are exactly those it replaces the stored keys.
    HostRekey {
        /// Host name.
        host: String,
        /// Fingerprints the approver saw.
        #[serde(default)]
        confirm: Option<Vec<String>>,
    },
    /// Opens a pre-approved one-shot agent for `sesa hosts probe`: the approver's CLI then runs
    /// the read-only facts probe with the remembered key (or its own ssh-agent). Answered with
    /// `ssh_exec_agent`; close with `host_probe_close`.
    HostProbeOpen {
        /// Host name.
        host: String,
    },
    /// Result of a probe (like [`Request::HostFacts`], from the approver).
    HostProbeFacts {
        /// Execution id.
        id: String,
        /// Raw probe output.
        #[serde(default)]
        output: Option<String>,
        /// Why the probe failed.
        #[serde(default)]
        error: Option<String>,
    },
    /// Ends a probe.
    HostProbeClose {
        /// Execution id.
        id: String,
    },
    /// Lists the inbox.
    InboxList,
    /// Moves an inbox secret to its item.
    InboxPlace {
        /// Inbox entry.
        secret_id: SecretId,
        /// Where it goes.
        #[serde(default)]
        placement: Placement,
    },
    /// Deletes an inbox secret.
    InboxDiscard {
        /// Inbox entry.
        secret_id: SecretId,
    },
    /// Folders/orgs/collections for the place dialog (`account` absent = all unlocked accounts).
    PlacementOptions {
        /// Restrict to one account.
        #[serde(default)]
        account: Option<AccountId>,
    },
    /// Lock state of all accounts.
    Status,
    /// Full status report for the status page and `sesa status --verbose/--json`.
    StatusReport {
        /// Counter window.
        #[serde(default)]
        window: Option<StatusWindow>,
    },
    /// Starts an interactive login.
    LoginStart {
        /// Account to log in.
        account: AccountId,
    },
    /// Answers a login prompt.
    LoginInput {
        /// Login session.
        session: Uuid,
        /// Password, code or choice.
        value: SecretValue,
    },
    /// Locks the vault.
    Lock {
        /// `None` = all accounts.
        account: Option<AccountId>,
    },
    /// Connect the live updates of one or all accounts now instead of at the next scheduled
    /// attempt. Answered with [`Response::Reconnected`]; a locked account is reported, never
    /// unlocked.
    Reconnect {
        /// Only this account; `None` = all.
        #[serde(default)]
        account: Option<AccountId>,
    },
    /// Aborts a running login (e.g. the wait for the other device).
    LoginCancel {
        /// Login session.
        session: Uuid,
    },
    /// Enables/disables quick unlock of an unlocked account, changes method or lifetime. With
    /// method `pin` and `pin` set, the key is wrapped now (the PIN is never stored).
    SetQuickUnlock {
        /// Unlocked account.
        account: AccountId,
        /// Enable or disable.
        enable: bool,
        /// Unlock method.
        #[serde(default)]
        method: Option<QuickMethod>,
        /// New PIN.
        #[serde(default)]
        pin: Option<SecretValue>,
        /// Lifetime in seconds.
        #[serde(default)]
        lifetime_secs: Option<u64>,
    },
    /// Unlocks a locked account from the wrapped key held in memory. Answered with
    /// [`Response::QuickUnlock`].
    QuickUnlock {
        /// Locked account.
        account: AccountId,
        /// PIN, if the method needs one.
        #[serde(default)]
        pin: Option<SecretValue>,
    },
    /// Lists open approval requests.
    ListPending,
    /// Asks for the deep model review of an open request (ADR 0037, R3). Answered with
    /// [`Response::Ok`] at once; the result follows in an `approval_updated` event.
    ReviewDeep {
        /// Open request.
        request_id: RequestId,
    },
    /// Identity of the laptop daemon (desktop id and name): lets a relay pick its key for this
    /// forward. Allowed for the `pairing` role, also through an ssh forward (ADR 0018).
    DesktopInfo,
    /// Answers the approval of an ssh execution with "choose another login" (one of the
    /// request's `repick` entries): the request is withdrawn (the agent side sees a denial with
    /// that reason), the client announces the execution again, the approver picks the item (or
    /// the caller's ssh-agent is taken) and the command is asked again with the new login.
    DecideRepick {
        /// Request answered.
        request_id: RequestId,
        /// What to choose again.
        repick: Repick,
    },
    /// Approves or denies an open request.
    Decide {
        /// Request decided.
        request_id: RequestId,
        /// `false` denies.
        approve: bool,
        /// Validity of the grant.
        duration: GrantDuration,
        /// Lease renewal interval in seconds.
        renew_secs: Option<u64>,
        /// Narrowed mapping replacing the requested one.
        mapping: Option<String>,
        /// Restrictions on the caller.
        bindings: Option<Bindings>,
        /// Approver note.
        note: Option<String>,
        /// Output the agent may see (default masked).
        #[serde(default)]
        output_mode: Option<OutputMode>,
        /// Glob over the whole command line; `None` = any command.
        #[serde(default)]
        command_pattern: Option<String>,
        /// Extend this existing grant of the agent (replace its settings, merge the mapping)
        /// instead of creating a new one. `None` (default) = a new, independent grant.
        #[serde(default)]
        extend_grant: Option<GrantId>,
        /// Item chosen by the approver for a [`PendingKind::PickItem`] request (reference
        /// string); `mapping` then holds the chosen `TARGET=selector` entries.
        #[serde(default)]
        item: Option<String>,
        /// Item-less requests with several targets: one item per group of targets (validated
        /// like `item` + `mapping`; every requested target in exactly one group). Takes
        /// precedence over `item`/`mapping` when not empty.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        groups: Vec<PickGroup>,
        /// Pairing requests: the search scope for the new agent. `None` = apply the proposal
        /// of the pairing request; `Some` = exactly these entries (empty = no scope).
        #[serde(default)]
        scope: Option<Vec<ScopeEntry>>,
        /// Relay pairing requests: the trust level of the relay (ADR 0018). `None` = `shared`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_trust: Option<sesa_core::model::RelayTrust>,
        /// New grants: every use needs a fresh confirmation (`confirm_each_use`, I1).
        #[serde(default, skip_serializing_if = "is_false")]
        confirm_each_use: bool,
        /// Requests through a relay: set the trust override of the requesting agent (for a
        /// pairing, the new agent) with this decision (ADR 0033). `None` = unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_trust: Option<sesa_core::model::RelayTrust>,
    },
    /// Approves a [`PendingKind::Send`] request with the limits the approver chose (ADR 0015);
    /// creates the Send and answers with [`Response::SendCreated`] (URL and password only for
    /// the approver). Denying uses `decide` with `approve = false`; `decide` with
    /// `approve = true` is refused for send requests.
    DecideSend {
        /// Send request.
        request_id: RequestId,
        /// Chosen limits.
        #[serde(default)]
        decision: SendDecision,
    },
    /// Sends created through sesa, newest first, with the access count refreshed from the
    /// server where possible. Answered with [`Response::Sends`].
    ListSends,
    /// Deletes a Send on the server (the link stops working at once); the record stays with
    /// state `revoked`.
    RevokeSend {
        /// Send id.
        id: String,
    },
    /// Lists registered agents.
    ListAgents,
    /// State of the ssh-agent and the identities of all unlocked accounts (ADR 0012).
    SshAgentInfo,
    /// Names and placement of all items per unlocked account, for the scope picker.
    ScopeCatalog,
    /// Items covered by the given entries (count and the first `limit` names).
    ScopePreview {
        /// Scope to preview.
        entries: Vec<ScopeEntry>,
        /// Maximum items returned.
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Resolves an entry in the entry syntax to ids.
    ScopeResolve {
        /// Entry text.
        spec: String,
        /// Exclude sub-folders.
        #[serde(default)]
        this_level_only: bool,
    },
    /// Sets the scope and/or its options of an agent (`None` = unchanged).
    SetAgentScope {
        /// Agent to change.
        agent_id: AgentId,
        /// New scope.
        #[serde(default)]
        entries: Option<Vec<ScopeEntry>>,
        /// Show URI hosts in listings.
        #[serde(default)]
        show_uri_hosts: Option<bool>,
        /// Deny requests outside the scope.
        #[serde(default)]
        restrict_requests: Option<bool>,
    },
    /// Deletes an agent.
    RemoveAgent {
        /// Agent to delete.
        agent_id: AgentId,
    },
    /// Changes the trust level of a paired relay (ADR 0018); audited. Answered with
    /// [`Response::Ok`].
    SetRelayTrust {
        /// Relay.
        agent_id: AgentId,
        /// New trust level.
        trust: sesa_core::model::RelayTrust,
    },
    /// Sets or clears (`trust: None` = inherit the relay's level) the trust override of an
    /// agent for requests that arrive through a relay (ADR 0033); audited. Answered with
    /// [`Response::Ok`].
    SetRemoteTrust {
        /// Agent.
        agent_id: AgentId,
        /// Override.
        #[serde(default)]
        trust: Option<sesa_core::model::RelayTrust>,
    },
    /// Changes the lease interval.
    SetRenewInterval {
        /// Agent.
        agent_id: AgentId,
        /// Interval in seconds.
        renew_secs: u64,
    },
    /// Lists all grants.
    ListAllGrants,
    /// The configured OIDC issuers and the workload grant limit (ADR 0029). Answered with
    /// [`Response::OidcIssuers`].
    OidcIssuers,
    /// Validates a JWT against the configuration (signature, claims) and answers with
    /// [`Response::OidcTested`]; creates nothing and consumes no `jti`.
    OidcTest {
        /// Issuer name; `None` = the one the token's `iss` names.
        #[serde(default)]
        issuer: Option<String>,
        /// Token to test.
        jwt: SecretValue,
    },
    /// Revokes a grant.
    Revoke {
        /// Grant to revoke.
        grant_id: GrantId,
    },
    /// Edit an active grant (additive, protocol stays v2). Answered with
    /// [`Response::GrantUpdated`].
    UpdateGrant {
        /// Grant to edit.
        grant_id: GrantId,
        /// Attributes to change.
        changes: GrantChanges,
    },
    /// Create a grant for an agent without a request (`sesa grants add`, duplicate). Answered
    /// with [`Response::GrantCreated`].
    CreateGrant {
        /// Agent that gets it.
        agent_id: AgentId,
        /// Item reference.
        item: String,
        /// Mapping grammar.
        mapping: String,
        /// Defaults to a generic text when the policy does not require a reason.
        #[serde(default)]
        reason: Option<String>,
        /// Validity.
        duration: GrantDuration,
        /// Output the agent may see.
        #[serde(default)]
        output_mode: Option<OutputMode>,
        /// Command glob.
        #[serde(default)]
        command_pattern: Option<String>,
        /// Directory the caller must be in.
        #[serde(default)]
        cwd_prefix: Option<PathBuf>,
        /// Container binding (ADR 0031): the caller must run in a matching container.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container: Option<sesa_core::container::ContainerBinding>,
        /// Host binding (relay host or `*`); default: the agent's own host binding.
        #[serde(default)]
        host: Option<String>,
        /// `reprompt-confirmed` for items that require a master password re-prompt.
        #[serde(default)]
        note: Option<String>,
        /// Every use of the grant needs a fresh confirmation (I1).
        #[serde(default, skip_serializing_if = "is_false")]
        confirm_each_use: bool,
        /// Claim constraints for the grant of a workload agent (ADR 0029).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        claims: Vec<sesa_core::oidc::ClaimConstraint>,
    },
    /// Sets the item policy `sesa_policy` of an item (approver only, I1): `always` = every use
    /// of the item needs a fresh confirmation, `off` removes the policy. Answered with
    /// [`Response::ItemPolicy`].
    SetItemPolicy {
        /// Item reference (full URI, id or unique name).
        item: String,
        /// `always` or `off`.
        confirm: sesa_core::item_policy::ConfirmMode,
    },
    /// Items (metadata only) for the field picker.
    ListItems {
        /// Restrict to one account.
        account: Option<AccountId>,
        /// Only items inside this agent's search scope (picker for `restrict_requests`).
        #[serde(default)]
        scope_of: Option<AgentId>,
    },
    /// Latest audit events.
    AuditTail {
        /// Number of events.
        n: usize,
    },
    /// Receive pushed [`Event`]s on this connection.
    Subscribe,
    /// Approver class of this connection and its CLI session (allowed without a session).
    ApproverPresence,
    /// Opens a CLI approver session for the caller's terminal after a presence check (ADR 0023).
    /// `secret` is the PIN or the master password; polkit / fprint need none.
    ApproverUnlock {
        /// Presence check.
        method: sesa_core::config::PresenceMethod,
        /// PIN or master password; none for polkit / fprint.
        #[serde(default)]
        secret: Option<SecretValue>,
        /// Account the PIN / master password belongs to (default: the first one that fits).
        #[serde(default)]
        account: Option<AccountId>,
    },
    /// Ends the CLI approver session of the caller's terminal.
    ApproverLock,
    /// The held configuration change, if any (ADR 0024). Answered with
    /// [`Response::ConfigPending`].
    ConfigPending,
    /// The effective settings of the daemon's configuration, read-only (package A1b). Approver
    /// only; remote approvers may read it. Answered with [`Response::Settings`]; the values
    /// never contain secrets (see `sesa_core::config_schema::public_values`).
    SettingsGet,
    /// Accepts (`accept = true`) or rejects the held configuration change. `hash` must be the
    /// hash of the pending change (answered with `conflict` otherwise). Accepting re-reads the
    /// file and installs it only if it still has that hash. Answered with
    /// [`Response::ConfigPending`] (the state after the decision).
    ConfigDecide {
        /// Hash of the pending change.
        hash: String,
        /// `false` rejects.
        accept: bool,
    },
    /// Rotates the grant signing key of `account` (all accounts if `None`): new key, all grants
    /// signed again, key item in the vault updated (ADR 0039). With `drop_previous` the
    /// previous key is removed from the key item instead (after the other machines of the user
    /// have followed). Approver only. Answered with [`Response::GrantsRekeyed`].
    GrantsRekey {
        /// `None` = all accounts.
        #[serde(default)]
        account: Option<AccountId>,
        /// Only after the other machines have followed.
        #[serde(default)]
        drop_previous: bool,
    },
    /// Adopts unsigned grant rows (ADR 0039): rows of an upgraded store on a machine that did
    /// not create the signing key. `rows = None` only lists the rows (agent and how it
    /// authenticates, item name from the vault, fields, command pattern, output mode,
    /// bindings, kind, expiry, each with a digest) for the approver to confirm; `rows =
    /// Some(..)` signs exactly those rows if they are still unsigned **and** their digest
    /// still equals the one listed (compared inside the signing transaction; a changed row is
    /// refused and reported in `changed`). Approver only, needs the unlock right. Answered
    /// with [`Response::GrantsAdopted`].
    GrantsAdopt {
        /// `None` = all accounts.
        #[serde(default)]
        account: Option<AccountId>,
        /// Rows to sign.
        #[serde(default)]
        rows: Option<Vec<AdoptSelection>>,
    },
    /// Deletes grant rows that do not verify (tampered, unsigned, signed with an unknown key,
    /// replayed, signer account removed) of `account` (all unlocked accounts if `None`).
    /// Deleting needs no signature. Approver only, needs the unlock right. Answered with
    /// [`Response::GrantsPurged`].
    GrantsPurgeInvalid {
        /// `None` = all unlocked accounts.
        #[serde(default)]
        account: Option<AccountId>,
    },
    /// Hub mode: ends the ssh process of the gateway's tunnel so that it reconnects at once
    /// (ADR 0027). Answered with [`Response::Ok`].
    HubTunnelRestart {
        /// Gateway name.
        name: String,
    },
    /// Desktop daemon (ADR 0028): runs `request` on the attached hub `hub` with this desktop's
    /// approver key. The request is checked for presence like the inner request would be; the
    /// answer(s) are the hub's own responses to it (`login_start` streams several).
    Hub {
        /// Hub name.
        hub: String,
        /// The request for the hub.
        request: Box<Self>,
    },
    /// Desktop daemon: the attached hubs and their states. Answered with
    /// [`Response::HubTargets`].
    HubTargets,
    /// Read-only self diagnosis for `sesa doctor` (approver role, no approver session needed):
    /// version, own executable, whether the daemon can inspect the calling process, systemd unit,
    /// hub state. No secrets. Answered with [`Response::SelfCheck`].
    SelfCheck,
    /// Re-reads the configuration file (what `SIGHUP` does; Windows has no signals). Answered
    /// with [`Response::Ok`]; a daemon too old for it answers `unsupported`. Only for the local
    /// user of the daemon: see [`Request::is_local_control`].
    ReloadConfig,
    /// Ends the daemon gracefully (what `SIGTERM` does): accounts are locked, then it exits.
    /// Answered with [`Response::Ok`] before that. See [`Request::is_local_control`].
    Shutdown,
    /// Desktop daemon: attaches a hub (writes the attach record, creates the approver key when
    /// missing). The ssh configuration is the client's business. Answered with
    /// [`Response::HubAttached`].
    HubAttach {
        /// Hub name.
        name: String,
        /// ssh destination (`[user@]host`), `None` = the forward is managed by the user.
        #[serde(default)]
        ssh: Option<String>,
        /// Name to claim on the hub (default: this host's name).
        #[serde(default)]
        approver_name: Option<String>,
        /// Approver socket path on the hub.
        #[serde(default)]
        remote_socket: Option<String>,
    },
    /// Desktop daemon: removes the attach record (the key stays).
    HubDetach {
        /// Hub name.
        name: String,
    },
    /// Desktop daemon (ADR 0040 point 9): keeps an ssh connection to the `sesa remote` host
    /// `host` that runs `sesa link-stdio` and serves a forward socket there. Replaces a link of
    /// the same name (and reconnects). Answered with [`Response::RemoteLinks`] (that link).
    RemoteLinkSet {
        /// Name of the link.
        name: String,
        /// ssh destination as for `ssh <host>`.
        host: String,
        /// `ssh -F` file, `None` = the default configuration.
        #[serde(default)]
        ssh_config: Option<String>,
        /// Directory of `sesa` on the host.
        bin_dir: String,
        /// Forward directory on the host (`%r` already replaced).
        forward_dir: String,
    },
    /// Desktop daemon: ends and forgets a link of [`Request::RemoteLinkSet`].
    RemoteLinkRemove {
        /// Name of the link.
        name: String,
    },
    /// Desktop daemon: the links of [`Request::RemoteLinkSet`] and their states. Answered with
    /// [`Response::RemoteLinks`].
    RemoteLinks,
    /// The current accepted `[exec] shell`, for clients on long-lived connections (ADR 0040).
    /// Only sent to daemons whose hello carried [`ServerHello::exec_shell`].
    ExecShell,
}

impl Request {
    /// Wire name of the variant (safe for logs: no payload).
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Access { .. } => "access",
            Self::HelperCredential { .. } => "helper_credential",
            Self::WaitDecision { .. } => "wait_decision",
            Self::Renew => "renew",
            Self::VaultToken { .. } => "vault_token",
            Self::VaultTokenRevoke { .. } => "vault_token_revoke",
            Self::ListGrants => "list_grants",
            Self::PairStart { .. } => "pair_start",
            Self::PairWait { .. } => "pair_wait",
            Self::CreateSecret { .. } => "create_secret",
            Self::CaptureCommand { .. } => "capture_command",
            Self::SshExecAgentOpen { .. } => "ssh_exec_agent_open",
            Self::SshExecAgentClose { .. } => "ssh_exec_agent_close",
            Self::SshExecLearn { .. } => "ssh_exec_learn",
            Self::SshExecDone { .. } => "ssh_exec_done",
            Self::SshExecPassword { .. } => "ssh_exec_password",
            Self::SshExecRepick { .. } => "ssh_exec_repick",
            Self::PasskeyGet { .. } => "passkey_get",
            Self::PasskeyCreate { .. } => "passkey_create",
            Self::HostFacts { .. } => "host_facts",
            Self::ListHosts { .. } => "list_hosts",
            Self::HostsList { .. } => "hosts_list",
            Self::HostForget { .. } => "host_forget",
            Self::HostRekey { .. } => "host_rekey",
            Self::HostProbeOpen { .. } => "host_probe_open",
            Self::HostProbeFacts { .. } => "host_probe_facts",
            Self::HostProbeClose { .. } => "host_probe_close",
            Self::ShareViaSend { .. } => "share_via_send",
            Self::VerifySecret { .. } => "verify_secret",
            Self::DecideSend { .. } => "decide_send",
            Self::ListSends => "list_sends",
            Self::RevokeSend { .. } => "revoke_send",
            Self::ListSecrets => "list_secrets",
            Self::SearchItems { .. } => "search_items",
            Self::SshAgentInfo => "ssh_agent_info",
            Self::ScopeCatalog => "scope_catalog",
            Self::ScopePreview { .. } => "scope_preview",
            Self::ScopeResolve { .. } => "scope_resolve",
            Self::SetAgentScope { .. } => "set_agent_scope",
            Self::InboxList => "inbox_list",
            Self::InboxPlace { .. } => "inbox_place",
            Self::InboxDiscard { .. } => "inbox_discard",
            Self::PlacementOptions { .. } => "placement_options",
            Self::Status => "status",
            Self::StatusReport { .. } => "status_report",
            Self::LoginStart { .. } => "login_start",
            Self::LoginInput { .. } => "login_input",
            Self::Lock { .. } => "lock",
            Self::Reconnect { .. } => "reconnect",
            Self::LoginCancel { .. } => "login_cancel",
            Self::SetQuickUnlock { .. } => "set_quick_unlock",
            Self::QuickUnlock { .. } => "quick_unlock",
            Self::ListPending => "list_pending",
            Self::ReviewDeep { .. } => "review_deep",
            Self::DesktopInfo => "desktop_info",
            Self::SetRelayTrust { .. } => "set_relay_trust",
            Self::SetRemoteTrust { .. } => "set_remote_trust",
            Self::Decide { .. } => "decide",
            Self::DecideRepick { .. } => "decide_repick",
            Self::ListAgents => "list_agents",
            Self::RemoveAgent { .. } => "remove_agent",
            Self::SetRenewInterval { .. } => "set_renew_interval",
            Self::ListAllGrants => "list_all_grants",
            Self::OidcIssuers => "oidc_issuers",
            Self::OidcTest { .. } => "oidc_test",
            Self::Revoke { .. } => "revoke",
            Self::UpdateGrant { .. } => "update_grant",
            Self::CreateGrant { .. } => "create_grant",
            Self::SetItemPolicy { .. } => "set_item_policy",
            Self::ListItems { .. } => "list_items",
            Self::AuditTail { .. } => "audit_tail",
            Self::Subscribe => "subscribe",
            Self::ApproverPresence => "approver_presence",
            Self::ApproverUnlock { .. } => "approver_unlock",
            Self::ApproverLock => "approver_lock",
            Self::ConfigPending => "config_pending",
            Self::SettingsGet => "settings_get",
            Self::ConfigDecide { .. } => "config_decide",
            Self::GrantsRekey { .. } => "grants_rekey",
            Self::GrantsAdopt { .. } => "grants_adopt",
            Self::GrantsPurgeInvalid { .. } => "grants_purge_invalid",
            Self::HubTunnelRestart { .. } => "hub_tunnel_restart",
            Self::Hub { .. } => "hub",
            Self::HubTargets => "hub_targets",
            Self::SelfCheck => "self_check",
            Self::ReloadConfig => "reload_config",
            Self::Shutdown => "shutdown",
            Self::HubAttach { .. } => "hub_attach",
            Self::HubDetach { .. } => "hub_detach",
            Self::RemoteLinkSet { .. } => "remote_link_set",
            Self::RemoteLinkRemove { .. } => "remote_link_remove",
            Self::RemoteLinks => "remote_links",
            Self::ExecShell => "exec_shell",
        }
    }

    /// True for requests only approvers may send.
    #[must_use]
    pub const fn is_approver_only(&self) -> bool {
        !matches!(
            self,
            Self::Access { .. }
                | Self::HelperCredential { .. }
                | Self::WaitDecision { .. }
                | Self::Renew
                | Self::VaultToken { .. }
                | Self::VaultTokenRevoke { .. }
                | Self::ListGrants
                | Self::CreateSecret { .. }
                | Self::CaptureCommand { .. }
                | Self::SshExecAgentOpen { .. }
                | Self::SshExecAgentClose { .. }
                | Self::SshExecLearn { .. }
                | Self::SshExecDone { .. }
                | Self::SshExecPassword { .. }
                | Self::SshExecRepick { .. }
                | Self::PasskeyGet { .. }
                | Self::PasskeyCreate { .. }
                | Self::HostFacts { .. }
                | Self::ListHosts { .. }
                | Self::ShareViaSend { .. }
                | Self::VerifySecret { .. }
                | Self::ListSecrets
                | Self::SearchItems { .. }
                | Self::PairStart { .. }
                | Self::PairWait { .. }
                | Self::DesktopInfo
                | Self::ExecShell
        )
    }
}

impl Request {
    /// Control of the daemon process itself (reload, stop): approvers, and the pairing role of
    /// a process of the daemon's user on this machine, which could send the signals anyway.
    /// Never agents, helpers, relays, containers or remote approvers. No presence session is
    /// needed.
    #[must_use]
    pub const fn is_local_control(&self) -> bool {
        matches!(self, Self::ReloadConfig | Self::Shutdown)
    }

    /// Requests a remote approver may send to a hub (ADR 0028): everything an approver decides
    /// or reads, but nothing that is local to the hub host (presence sessions, quick unlock),
    /// changes the item policy or chains to another hub. The inbox (list, place, discard) is
    /// allowed but needs the `can_unlock` right (ADR 0036, [`Self::needs_unlock_right`]).
    #[must_use]
    pub const fn remote_approver_allowed(&self) -> bool {
        self.is_approver_only()
            && !matches!(
                self,
                Self::ApproverPresence
                    | Self::ApproverUnlock { .. }
                    | Self::ApproverLock
                    | Self::SetQuickUnlock { .. }
                    | Self::QuickUnlock { .. }
                    | Self::SetItemPolicy { .. }
                    | Self::Hub { .. }
                    | Self::HubTargets
                    | Self::SelfCheck
                    | Self::ReloadConfig
                    | Self::Shutdown
                    | Self::HubAttach { .. }
                    | Self::HubDetach { .. }
                    | Self::RemoteLinkSet { .. }
                    | Self::RemoteLinkRemove { .. }
                    | Self::RemoteLinks
                    | Self::OidcTest { .. }
                    // the facts probe runs ssh on the approver's machine, with its socket paths
                    | Self::HostProbeOpen { .. }
                    | Self::HostProbeFacts { .. }
                    | Self::HostProbeClose { .. }
            )
    }

    /// Requests that need the `can_unlock` right of a remote approver: they carry or follow the
    /// master password, lock the vault or use the inbox (place, discard, list: they write to or
    /// reveal the vault's new items, ADR 0036).
    #[must_use]
    pub const fn needs_unlock_right(&self) -> bool {
        matches!(
            self,
            Self::LoginStart { .. }
                | Self::LoginInput { .. }
                | Self::LoginCancel { .. }
                | Self::Lock { .. }
                | Self::InboxList
                | Self::InboxPlace { .. }
                | Self::InboxDiscard { .. }
                | Self::PlacementOptions { .. }
                | Self::HostForget { .. }
                | Self::HostRekey { .. }
                | Self::GrantsRekey { .. }
                | Self::GrantsAdopt { .. }
                | Self::GrantsPurgeInvalid { .. }
        )
    }
}

/// The effective settings of a daemon as the settings page shows them read-only (answer of
/// [`Request::SettingsGet`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsView {
    /// Effective values by `config.toml` key (secret-like keys are omitted).
    pub values: serde_json::Map<String, serde_json::Value>,
    /// The daemon runs as a relay (`[relay]` section with relay keys).
    #[serde(default)]
    pub relay_mode: bool,
}

/// Attributes of a grant an approver may change. `None` = leave unchanged; for the nullable
/// attributes `Some(None)` (JSON `null`) clears the value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantChanges {
    /// New validity, counted from now (`once` and `unlimited` included).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<GrantDuration>,
    /// New mapping (same syntax as for access requests); replaces the old one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<String>,
    /// New reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Output the agent may see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_mode: Option<OutputMode>,
    /// `Some(None)` removes the command restriction.
    #[serde(default, deserialize_with = "double_option", skip_serializing_if = "Option::is_none")]
    pub command_pattern: Option<Option<String>>,
    /// Bindings: caller's cwd must be below this directory; `Some(None)` removes it.
    #[serde(default, deserialize_with = "double_option", skip_serializing_if = "Option::is_none")]
    pub cwd_prefix: Option<Option<PathBuf>>,
    /// Container binding (ADR 0031); `Some(None)` removes it.
    #[serde(default, deserialize_with = "double_option", skip_serializing_if = "Option::is_none")]
    pub container: Option<Option<sesa_core::container::ContainerBinding>>,
    /// Host binding: the relay host a remote grant is bound to; `Some(Some("*"))` widens it to
    /// every caller, `Some(None)` limits the grant to local callers.
    #[serde(default, deserialize_with = "double_option", skip_serializing_if = "Option::is_none")]
    pub host: Option<Option<String>>,
    /// Every use needs a fresh confirmation (I1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_each_use: Option<bool>,
    /// Replaces the claim constraints of a workload grant (ADR 0029); empty removes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<sesa_core::oidc::ClaimConstraint>>,
}

impl GrantChanges {
    /// True if nothing is to be changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Keeps "absent", `null` and a value apart.
#[expect(clippy::option_option, reason = "absent, null and a value mean different things")]
fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// A request with its correlation id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Echoed in the response.
    pub id: u64,
    /// The request.
    pub body: Request,
}

// ---------------------------------------------------------------------------------------------
// Responses and events

/// Answers of the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "`SshExecAgent` carries the route (J1); responses are short-lived"
)]
pub enum Response {
    /// Generic acknowledgement (Lock, `RemoveAgent`, Revoke, Subscribe, ...).
    Ok,
    /// Answer to [`Request::Reconnect`], one entry per account asked for.
    Reconnected {
        /// One entry per account.
        accounts: Vec<ReconnectResult>,
    },
    /// The request failed.
    Error {
        /// Machine-readable cause.
        code: ErrorCode,
        /// Human-readable cause.
        message: String,
    },
    /// `values` are `(target name, value)` pairs in mapping order.
    AccessGranted {
        /// Grant used.
        grant_id: GrantId,
        /// `(target name, value)` pairs.
        values: Vec<(String, SecretValue)>,
        /// End of the agent's lease.
        lease_expires_at: DateTime<Utc>,
        /// Output the agent may show; clients must enforce it.
        #[serde(default)]
        output_mode: OutputMode,
        /// Display name of the item the grant belongs to (names are no secrets).
        #[serde(default)]
        item_name: Option<String>,
        /// Multi-part requests: one entry per part (grant id, item, targets); `grant_id`
        /// is then the first part's grant, `values` hold all values and `output_mode` the
        /// most restrictive mode of the parts. Empty for single-part requests.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        parts: Vec<GrantedPart>,
        /// Names of the targets in `values` whose value is the standard base64 of binary
        /// attachment content (attachments, P2.11). The client decodes them and delivers them
        /// as files; empty for requests without attachments.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        binary: Vec<String>,
        /// Stable reference to remember and pass back as `item` (ADR 0019); for multi-part
        /// requests see `parts`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_id: Option<String>,
    },
    /// Answer of `verify_secret`: only the result, never the value, its length or a part.
    Verified {
        /// Match or no match.
        result: VerifyResult,
        /// Grant that covered the compare.
        #[serde(default)]
        grant_id: Option<GrantId>,
        /// Item name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_name: Option<String>,
        /// Stable item reference.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_id: Option<String>,
    },
    /// Answer of `helper_credential` (ADR 0017). `secret` is set for `found` only.
    Helper {
        /// What happened.
        outcome: HelperOutcome,
        /// Normalised registry / host.
        #[serde(default)]
        server: String,
        /// User name of the credential.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// The credential itself.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<SecretValue>,
        /// Item it came from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_name: Option<String>,
        /// Answer of `list`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        list: Vec<HelperListEntry>,
    },
    /// The grant handle of an access request cannot be used; `code` is machine-readable
    /// (`unknown_grant`, `revoked`, `expired`, `consumed`): request access again.
    GrantRejected {
        /// Machine-readable cause.
        code: GrantRejection,
        /// Human-readable cause.
        reason: String,
    },
    /// An approval is pending.
    AccessPending {
        /// Id for `wait_decision`.
        request_id: RequestId,
    },
    /// The request was denied.
    AccessDenied {
        /// Why it was denied.
        reason: String,
    },
    /// The lease was extended.
    Renewed {
        /// New end of the lease.
        lease_expires_at: DateTime<Utc>,
    },
    /// Answer of `vault_token` (ADR 0026). The token is shown once; the daemon keeps only its
    /// hash.
    VaultToken {
        /// The bearer token.
        token: SecretValue,
        /// Expiry time.
        expires_at: DateTime<Utc>,
        /// Lifetime in seconds.
        ttl_secs: u64,
        /// Socket of the Vault API this token is for, as the client sees it (`None`: the
        /// endpoint is not enabled here, the token is useless until it is).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket: Option<String>,
    },
    /// The agent's grants.
    Grants {
        /// Handles only.
        grants: Vec<GrantHandle>,
    },
    /// Pairing waits for approval.
    PairPending {
        /// Id for `PairWait`.
        request_id: RequestId,
        /// Code to compare with the approver's.
        code: String,
    },
    /// Answer to [`Request::DesktopInfo`].
    Desktop {
        /// Stable id of this daemon (`[A-Za-z0-9_-]`, at most 64 characters).
        desktop_id: String,
        /// Name shown to the admin (the laptop's host name).
        name: String,
        /// The daemon is a hub (`sesad --hub`, ADR 0027). Absent = false (older daemons).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hub: bool,
    },
    /// Pairing was approved.
    Paired {
        /// Id of the new agent.
        agent_id: AgentId,
        /// Bearer token; `None` when the agent was paired with a public key.
        #[serde(default)]
        token: Option<SecretValue>,
    },
    /// Lock state.
    Status {
        /// Per account.
        accounts: Vec<AccountStatus>,
    },
    /// Full status.
    StatusReport {
        /// The report.
        report: Box<StatusReport>,
    },
    /// Next login step.
    LoginPrompt {
        /// Login session.
        session: Uuid,
        /// What is needed.
        kind: LoginPromptKind,
    },
    /// Answer of [`Request::QuickUnlock`].
    QuickUnlock {
        /// Result of the attempt.
        outcome: QuickUnlockOutcome,
    },
    /// Open approval requests.
    Pending {
        /// The requests.
        requests: Vec<PendingApproval>,
    },
    /// Registered agents.
    Agents {
        /// The agents.
        agents: Vec<AgentInfo>,
    },
    /// Grants of all agents.
    AllGrants {
        /// The grants.
        grants: Vec<Grant>,
    },
    /// The grant after an [`Request::UpdateGrant`].
    GrantUpdated {
        /// The grant.
        grant: Box<Grant>,
    },
    /// The grant after a [`Request::CreateGrant`].
    GrantCreated {
        /// The grant.
        grant: Box<Grant>,
    },
    /// Picker items.
    Items {
        /// Metadata only.
        items: Vec<ListedItem>,
    },
    /// Answer of the approver presence requests (ADR 0023).
    ApproverPresence {
        /// Class and session.
        info: ApproverPresenceInfo,
    },
    /// Answer of [`Request::OidcIssuers`].
    OidcIssuers {
        /// Configured issuers.
        issuers: Vec<OidcIssuerInfo>,
        /// Workload grant limit in seconds.
        max_grant_secs: u64,
    },
    /// Answer of [`Request::OidcTest`]: what a valid token means here. No token, no signature.
    OidcTested {
        /// What a valid token means here.
        info: Box<OidcTestInfo>,
    },
    /// Answer of [`Request::SettingsGet`].
    Settings {
        /// Effective settings.
        view: SettingsView,
    },
    /// Answer of [`Request::ConfigPending`] and [`Request::ConfigDecide`].
    ConfigPending {
        /// Held change, if any.
        pending: Option<PendingConfigInfo>,
    },
    /// Answer of [`Request::GrantsAdopt`].
    GrantsAdopted {
        /// Rows and outcome.
        report: GrantsAdoptReport,
    },
    /// Answer of [`Request::GrantsPurgeInvalid`].
    GrantsPurged {
        /// Removed rows.
        purged: Vec<PurgedGrant>,
    },
    /// Answer of [`Request::GrantsRekey`].
    GrantsRekeyed {
        /// Per-account outcome.
        result: GrantsRekeyed,
    },
    /// Answer of [`Request::RemoteLinks`] and [`Request::RemoteLinkSet`].
    RemoteLinks {
        /// The links and their states.
        links: Vec<RemoteLinkInfo>,
    },
    /// Answer of [`Request::ExecShell`].
    ExecShell {
        /// The configured shell.
        shell: String,
    },
    /// Answer of [`Request::HubTargets`] (ADR 0028).
    HubTargets {
        /// Public half of this desktop's approver key (`ssh-ed25519 ...`), `None` before the
        /// first attach.
        #[serde(default)]
        public_key: Option<String>,
        /// Attached hubs.
        targets: Vec<HubTargetInfo>,
    },
    /// Answer of [`Request::SelfCheck`].
    SelfCheck {
        /// Facts for `sesa doctor`.
        info: Box<SelfCheckInfo>,
    },
    /// Answer of [`Request::HubAttach`]: the record and the key to enroll on the hub.
    HubAttached {
        /// The attach record.
        target: HubTargetInfo,
        /// Key to enroll on the hub.
        public_key: String,
    },
    /// Audit log tail.
    Audit {
        /// Audit events.
        events: Vec<AuditEvent>,
    },
    /// Answer of `create_secret`: ids only, never the value.
    SecretCreated {
        /// Id of the new secret.
        secret_id: SecretId,
        /// `None` when `[inbox] auto_grant = "off"`: request access with the `secret_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_id: Option<GrantId>,
        /// Field selector.
        selector: String,
        /// Item name.
        item_name: String,
        /// Inbox or placed.
        status: SecretStatus,
        /// How the value came to be.
        origin: SecretOrigin,
        /// Explains what the agent has to do when it got no usable grant (ADR 0032).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    /// The agent's secrets.
    Secrets {
        /// Metadata only.
        secrets: Vec<SecretInfo>,
    },
    /// Inbox listing.
    Inbox {
        /// Inbox entries.
        entries: Vec<InboxEntry>,
    },
    /// Answer of `inbox_place`.
    Placed {
        /// Account of the item.
        account: AccountId,
        /// Item id.
        item_id: uuid::Uuid,
        /// Item name.
        item_name: String,
        /// What happened besides placing: created folders / collections and existing ones
        /// that were selected instead of creating a duplicate (I1). Names only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notes: Vec<String>,
    },
    /// Answer of `set_item_policy`.
    ItemPolicy {
        /// Account of the item.
        account: AccountId,
        /// Item id.
        item_id: uuid::Uuid,
        /// Item name.
        item_name: String,
        /// Policy now in effect.
        confirm: sesa_core::item_policy::ConfirmMode,
    },
    /// Placement choices.
    Placements {
        /// Per account.
        accounts: Vec<AccountPlacements>,
    },
    /// Answer of `search_items`.
    SearchResults {
        /// Hits of this page.
        items: Vec<SearchHit>,
        /// Number of matches before paging.
        total: usize,
        /// Cursor of the next page.
        #[serde(default)]
        next_cursor: Option<String>,
    },
    /// Scope picker data.
    ScopeCatalog {
        /// Per account.
        accounts: Vec<CatalogAccount>,
    },
    /// Answer of `ssh_exec_agent_open`: the one-shot agent socket (`IdentityAgent`).
    SshExecAgent {
        /// Execution id.
        id: String,
        /// Socket for `IdentityAgent`; `None` when no key was asked for.
        #[serde(default)]
        socket: Option<PathBuf>,
        /// Key fingerprint.
        #[serde(default)]
        fingerprint: Option<String>,
        /// Key item name.
        #[serde(default)]
        key_name: Option<String>,
        /// OpenSSH public key line of the key (for `IdentityFile`: ssh then picks exactly this
        /// key from the agent).
        #[serde(default)]
        public_key: Option<String>,
        /// The command string the approval must name: with a vault key the daemon inserts
        /// `-i <fingerprint>` after `ssh`, so a grant for one key (or for the local ssh-agent)
        /// never covers another key. `None` from daemons that do not rewrite it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
        /// sesa-managed `known_hosts` file for `UserKnownHostsFile` (generated by the daemon from
        /// the inventory plus, for a first contact, the scanned keys of the destination; it is
        /// only used once the approval was given). `None` from daemons without an inventory:
        /// the user's `known_hosts` then applies (X1 behaviour).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known_hosts: Option<PathBuf>,
        /// The host is new to the inventory: the approval is a first contact and the daemon
        /// creates the entry after it.
        #[serde(default)]
        first_contact: bool,
        /// sesa should collect the system facts after the first successful connection
        /// (`host_facts`).
        #[serde(default)]
        facts_wanted: bool,
        /// Destination of a probe (`host_probe_open`): hostname, port, user, the key to use.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        probe: Option<ProbeTarget>,
        /// ssh may use the caller's own ssh-agent (no vault key was found, X3). Older daemons
        /// do not send it: the local agent applies when there is no `socket`.
        #[serde(default = "yes")]
        local_agent: bool,
        /// The remote user the daemon decided on (taken from the password item when the agent
        /// named none); the client passes it as `-l`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        /// Name of the vault login whose password ssh gets (X3); the approval names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password_item: Option<String>,
        /// One-shot socket of sesa's askpass helper (`SSH_ASKPASS`, `PasswordDelivery::Askpass`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        askpass_socket: Option<PathBuf>,
        /// `ssh-su`: the user the command runs as (S1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        su_user: Option<String>,
        /// `ssh-su`: name of the vault login whose password goes into su's prompt; the approval
        /// names it. `None`: su must not ask for a password.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        su_password_item: Option<String>,
        /// `ssh-su` with a chain of su steps: for every step after the first whether sesa has
        /// a vault login for its password (in chain order). Empty for a single step.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        su_tail: Vec<bool>,
        /// The jump hosts of the route (J1) with their own login, one-shot sockets and managed
        /// `known_hosts` files, outermost first.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hops: Vec<SshExecHop>,
        /// This is not the announced command but a host key discovery (J1): the host's key is
        /// unknown and cannot be scanned from the daemon, so the client first connects through the
        /// (known) hops up to the key exchange only. `command` is the string to approve.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        discover: Option<SshExecDiscover>,
        /// The inventory remembers that this destination is reached through a route; the client
        /// repeats the announcement with it (J1). Nothing else of the answer is valid then.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        route_hint: Vec<String>,
        /// Agent forwarding (F1): the dedicated forward socket of this execution. The client
        /// passes it as `-o ForwardAgent=<path>` to the destination's ssh only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forward_socket: Option<PathBuf>,
        /// A Windows remote shell (R1): `command` carries the `--shell` marker and the client
        /// uses the matching wrapper. `None`: POSIX.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<RemoteShell>,
    },
    /// Answer of `ssh_exec_password`.
    SshExecPassword {
        /// The vault password.
        password: SecretValue,
    },
    /// Answer of `passkey_get`.
    PasskeyAssertion(PasskeyAssertion),
    /// Answer of `passkey_create`.
    PasskeyRegistration(PasskeyRegistration),
    /// Answer of `ssh_exec_repick`.
    SshExecRepick {
        /// The approver wants to choose another login for this execution.
        asked: bool,
    },
    /// Answer of `hosts_list` / `list_hosts`.
    Hosts {
        /// Inventory entries.
        hosts: Vec<HostInfo>,
    },
    /// Answer of `host_rekey` without `confirm`.
    HostRekey {
        /// Old and new keys.
        preview: RekeyPreview,
    },
    /// Answer of `ssh_agent_info`.
    SshAgentInfo {
        /// Enabled in the configuration.
        enabled: bool,
        /// The socket is currently listening.
        running: bool,
        /// Socket path.
        socket: String,
        /// Which keys are offered.
        expose: String,
        /// Identities of unlocked accounts.
        identities: Vec<SshIdentityInfo>,
    },
    /// Answer of `scope_preview`.
    ScopePreview {
        /// Number of covered items.
        total: usize,
        /// The first of them.
        items: Vec<ScopePreviewItem>,
    },
    /// Answer of `scope_resolve`.
    ScopeResolved {
        /// Resolved entry.
        entry: ScopeEntryInfo,
    },
    /// Answer to the AGENT for an approved `share_via_send`. `url` is set only when the
    /// delivery is `agent` (policy `[send] url_to_agent`); otherwise the approver has the URL.
    SendShared {
        /// Send id.
        send_id: String,
        /// Link with the key.
        #[serde(default)]
        url: Option<SecretValue>,
        /// Expiry time.
        expires_at: DateTime<Utc>,
        /// Access limit.
        max_access_count: u32,
        /// A password is set.
        password_protected: bool,
        /// Who got the URL.
        deliver: SendDeliver,
    },
    /// Answer to the APPROVER's `decide` of a send request: the URL (with the key in the
    /// fragment) and the generated password, if any. Never sent to an agent.
    SendCreated {
        /// Send metadata.
        send: SendInfo,
        /// Link with the key in the fragment.
        url: SecretValue,
        /// Generated password.
        #[serde(default)]
        password: Option<SecretValue>,
    },
    /// Answer of `list_sends`.
    Sends {
        /// Newest first.
        sends: Vec<SendInfo>,
    },
}

impl Response {
    /// The wire name of the variant.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Reconnected { .. } => "reconnected",
            Self::Error { .. } => "error",
            Self::AccessGranted { .. } => "access_granted",
            Self::Verified { .. } => "verified",
            Self::Helper { .. } => "helper",
            Self::GrantRejected { .. } => "grant_rejected",
            Self::AccessPending { .. } => "access_pending",
            Self::AccessDenied { .. } => "access_denied",
            Self::Renewed { .. } => "renewed",
            Self::VaultToken { .. } => "vault_token",
            Self::Grants { .. } => "grants",
            Self::PairPending { .. } => "pair_pending",
            Self::Paired { .. } => "paired",
            Self::Desktop { .. } => "desktop",
            Self::Status { .. } => "status",
            Self::StatusReport { .. } => "status_report",
            Self::LoginPrompt { .. } => "login_prompt",
            Self::QuickUnlock { .. } => "quick_unlock",
            Self::Pending { .. } => "pending",
            Self::Agents { .. } => "agents",
            Self::AllGrants { .. } => "all_grants",
            Self::GrantUpdated { .. } => "grant_updated",
            Self::GrantCreated { .. } => "grant_created",
            Self::Items { .. } => "items",
            Self::ApproverPresence { .. } => "approver_presence",
            Self::OidcIssuers { .. } => "oidc_issuers",
            Self::OidcTested { .. } => "oidc_tested",
            Self::ConfigPending { .. } => "config_pending",
            Self::Settings { .. } => "settings",
            Self::GrantsRekeyed { .. } => "grants_rekeyed",
            Self::GrantsAdopted { .. } => "grants_adopted",
            Self::GrantsPurged { .. } => "grants_purged",
            Self::RemoteLinks { .. } => "remote_links",
            Self::ExecShell { .. } => "exec_shell",
            Self::HubTargets { .. } => "hub_targets",
            Self::SelfCheck { .. } => "self_check",
            Self::HubAttached { .. } => "hub_attached",
            Self::Audit { .. } => "audit",
            Self::SecretCreated { .. } => "secret_created",
            Self::Secrets { .. } => "secrets",
            Self::Inbox { .. } => "inbox",
            Self::Placed { .. } => "placed",
            Self::ItemPolicy { .. } => "item_policy",
            Self::Placements { .. } => "placements",
            Self::SearchResults { .. } => "search_results",
            Self::SshAgentInfo { .. } => "ssh_agent_info",
            Self::SshExecAgent { .. } => "ssh_exec_agent",
            Self::SshExecPassword { .. } => "ssh_exec_password",
            Self::SshExecRepick { .. } => "ssh_exec_repick",
            Self::PasskeyAssertion(_) => "passkey_assertion",
            Self::PasskeyRegistration(_) => "passkey_registration",
            Self::Hosts { .. } => "hosts",
            Self::HostRekey { .. } => "host_rekey",
            Self::ScopeCatalog { .. } => "scope_catalog",
            Self::ScopePreview { .. } => "scope_preview",
            Self::ScopeResolved { .. } => "scope_resolved",
            Self::SendShared { .. } => "send_shared",
            Self::SendCreated { .. } => "send_created",
            Self::Sends { .. } => "sends",
        }
    }
}

/// A response with its correlation id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Id of the request.
    pub id: u64,
    /// The response.
    pub body: Response,
}

/// Server push to subscribed approvers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A request awaits a decision.
    NewApprovalRequest {
        /// The request.
        pending: Box<PendingApproval>,
    },
    /// A request was closed.
    ApprovalResolved {
        /// Which request.
        request_id: RequestId,
        /// How it ended.
        outcome: ApprovalOutcome,
    },
    /// An open request changed: the local model review finished and added findings
    /// (ADR 0037, R2). Only sent while `[review.llm]` is enabled; approvers replace the
    /// request with the same id. Older peers do not know this event.
    ApprovalUpdated {
        /// The updated request.
        pending: Box<PendingApproval>,
    },
    /// A grant's status changed.
    GrantChanged {
        /// Which grant.
        grant_id: GrantId,
        /// New status.
        status: GrantStatus,
    },
    /// An account was locked or unlocked.
    LockStateChanged {
        /// Which account.
        account: AccountId,
        /// New state.
        status: BackendStatus,
    },
    /// A new audit event.
    Audit {
        /// The event.
        event: AuditEvent,
    },
    /// The inbox changed (entry added, placed or discarded); approvers refresh their list.
    InboxChanged,
    /// An ssh client asked for a key of a locked account (ADR 0012). At most one per minute;
    /// approvers show a notice so the user can unlock.
    UnlockNeeded {
        /// The locked account.
        account: AccountId,
        /// Text for the notice.
        reason: String,
    },
    /// The held configuration change appeared, changed or was decided (`None`); ADR 0024.
    ConfigPendingChanged {
        /// Held change.
        pending: Option<PendingConfigInfo>,
    },
    /// Hub: another approver decided request `request_id` first (ADR 0028). Follows
    /// [`Event::ApprovalResolved`]; local decisions on the hub carry no such event.
    ApprovalDecidedBy {
        /// Which request.
        request_id: RequestId,
        /// Who decided.
        by: String,
        /// How.
        outcome: ApprovalOutcome,
    },
    /// Desktop daemon: an event of the attached hub `hub`, passed on unchanged (ADR 0028).
    Hub {
        /// Hub name.
        hub: String,
        /// The event of the hub.
        event: Box<Self>,
    },
    /// Desktop daemon: the state of an attached hub changed.
    HubState {
        /// New state.
        target: HubTargetInfo,
    },
    /// A security-relevant notice for the desktop (ADR 0038, X2: a changed ssh host key).
    /// Older clients ignore it (`Unknown`).
    SecurityNotice {
        /// Notice title.
        title: String,
        /// Notice text.
        message: String,
    },
    /// An event type this build does not know (a newer daemon). Clients ignore it.
    #[serde(other)]
    Unknown,
}

impl Event {
    /// Whether a connection that announced `features` may receive this event. Events that
    /// older clients cannot decode are held back from them (also when wrapped in `Hub`).
    #[must_use]
    pub fn wanted_by(&self, features: &[String]) -> bool {
        match self {
            Self::ApprovalUpdated { .. } => features.iter().any(|f| f == FEATURE_APPROVAL_UPDATED),
            Self::Hub { event, .. } => event.wanted_by(features),
            _ => true,
        }
    }

    /// The wire name of the variant.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::NewApprovalRequest { .. } => "new_approval_request",
            Self::ApprovalResolved { .. } => "approval_resolved",
            Self::ApprovalUpdated { .. } => "approval_updated",
            Self::GrantChanged { .. } => "grant_changed",
            Self::LockStateChanged { .. } => "lock_state_changed",
            Self::Audit { .. } => "audit",
            Self::InboxChanged => "inbox_changed",
            Self::UnlockNeeded { .. } => "unlock_needed",
            Self::SecurityNotice { .. } => "security_notice",
            Self::ConfigPendingChanged { .. } => "config_pending_changed",
            Self::ApprovalDecidedBy { .. } => "approval_decided_by",
            Self::Hub { .. } => "hub",
            Self::HubState { .. } => "hub_state",
            Self::Unknown => "unknown",
        }
    }
}

/// Everything the server writes after the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[expect(clippy::large_enum_variant, reason = "wraps `Response`")]
pub enum ServerMessage {
    /// Answer to a request.
    Response(ResponseEnvelope),
    /// Unsolicited push.
    Event(Event),
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod orphan_tests {
    use super::*;

    #[test]
    fn relays_without_a_remote_entry_are_orphans() {
        let report = |id: AgentId| -> RelayReport {
            serde_json::from_value(serde_json::json!({
                "id": id, "host": "h", "user": "u", "machine_id": "m", "trust": "shared",
                "connected": false, "open_connections": 0,
            }))
            .unwrap()
        };
        let (a, b) = (AgentId::new(), AgentId::new());
        let reports = [report(a), report(b)];
        let o = orphan_relays(&reports, &[&a.to_string()]);
        assert_eq!(o.len(), 1);
        assert_eq!((o[0].relay_id.clone(), o[0].user.as_str()), (b.to_string(), "u"));
        assert_eq!(orphan_relays(&reports, &[&a.to_string(), &b.to_string()]), []);
        assert_eq!(orphan_relays(&reports, &[]).len(), 2);
    }
}
