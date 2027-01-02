//! Connection to `sesad`: handshake, request/response correlation by envelope id, multi-response
//! streams, event broadcast and typed request methods.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sesa_core::config::QuickMethod;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId, GrantId, RequestId, SecretId};
use sesa_core::model::{AccessMode, AuditEvent, Bindings, Grant, OutputMode};
use sesa_core::policy::GrantRejection;
use sesa_core::secret::{GenSpec, SecretOrigin, SecretSource, SecretTarget};
use sesa_ipc::proto::{
    AccessPart, AccountPlacements, AccountStatus, AgentInfo, ClientAuth, ClientHello, ClientKind,
    ClientProof, ErrorCode, Event, GrantChanges, GrantHandle, GrantedPart, HelloReply, InboxEntry,
    ListedItem, LoginPromptKind, PROTOCOL_VERSION, PendingApproval, PickGroup, Placement,
    QuickUnlockOutcome, ReconnectResult, Request, RequestEnvelope, Response, Role, SecretInfo,
    SecretStatus, SecretValue, SendDecision, SendDeliver, SendInfo, ServerMessage, read_frame,
    write_frame,
};
use sesa_ipc::transport::LocalStream;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::agent_key::{AgentCreds, AgentKey};
use crate::error::{Error, Result};

/// Response channels of the requests in flight, by envelope id.
type Pending = HashMap<u64, mpsc::UnboundedSender<Response>>;

/// Read half of the daemon connection.
#[cfg(unix)]
type ReadHalf = tokio::net::unix::OwnedReadHalf;
/// Write half of the daemon connection.
#[cfg(unix)]
type OwnedWriteHalf = tokio::net::unix::OwnedWriteHalf;
/// Read half of the daemon connection.
#[cfg(windows)]
type ReadHalf = tokio::io::ReadHalf<LocalStream>;
/// Write half of the daemon connection.
#[cfg(windows)]
type OwnedWriteHalf = tokio::io::WriteHalf<LocalStream>;

/// Splits the connection so that reading and writing run independently.
fn split(stream: LocalStream) -> (ReadHalf, OwnedWriteHalf) {
    #[cfg(unix)]
    {
        stream.into_unix().into_split()
    }
    #[cfg(windows)]
    {
        tokio::io::split(stream)
    }
}

/// State shared by all clones of a [`Client`].
struct Shared {
    /// Locked so that frames of concurrent requests do not interleave.
    wr: tokio::sync::Mutex<OwnedWriteHalf>,
    /// Next envelope id.
    next: AtomicU64,
    /// Requests awaiting responses.
    pending: Mutex<Pending>,
    /// Events pushed by the daemon.
    events: broadcast::Sender<Event>,
    /// Set once the reader task ended; checked under the `pending` lock before adding a request.
    closed: AtomicBool,
    /// Attached hub whose daemon this client talks to (`--hub`, ADR 0028): requests are wrapped
    /// in [`Request::Hub`] and only the events of that hub are delivered (unwrapped).
    target: std::sync::OnceLock<String>,
    /// The socket this client connected to (for the second connection of a stop).
    socket: std::path::PathBuf,
}

impl Shared {
    /// Events for a client that targets a hub: only that hub's events, unwrapped.
    fn map_event(&self, e: Event) -> Option<Event> {
        let Some(t) = self.target.get() else {
            return Some(e);
        };
        match e {
            Event::Hub { hub, event } if hub == *t => Some(*event),
            Event::HubState { .. } => Some(e),
            _ => None,
        }
    }

    /// A poisoned lock is still used: the map stays consistent.
    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Parameters of [`Client::create_secret`].
#[derive(Debug, Clone)]
pub struct CreateSecretParams {
    /// Item and field to write.
    pub target: SecretTarget,
    /// Let the daemon generate the value.
    pub generate: Option<GenSpec>,
    /// Value supplied by the agent.
    pub value: Option<SecretValue>,
    /// The value is the output of a command (set by [`crate::exec`]).
    pub captured: bool,
    /// Where a plain `value` came from (stdin, project file); `None` = typed by the agent.
    pub source: Option<SecretSource>,
    /// Why the secret is needed; shown to the user.
    pub purpose: String,
    /// `value` is base64 of binary content (attachment targets).
    pub binary: bool,
}

/// An announced `ssh_exec` execution (see [`Client::ssh_exec_open`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExecAgent {
    /// Execution id for the follow-up requests.
    pub id: String,
    /// Socket for `IdentityAgent`; `None` without a vault key.
    pub socket: Option<std::path::PathBuf>,
    /// Fingerprint of the vault key.
    pub fingerprint: Option<String>,
    /// Name of the vault key item.
    pub key_name: Option<String>,
    /// OpenSSH public key line.
    pub public_key: Option<String>,
    /// The command string to approve (with `-i <fingerprint>` for a vault key).
    pub command: Option<String>,
    /// sesa-managed `known_hosts` file for `UserKnownHostsFile` (ADR 0038, X2); `None` from
    /// older daemons.
    pub known_hosts: Option<std::path::PathBuf>,
    /// The host is new to the inventory (the approval is a first contact).
    pub first_contact: bool,
    /// sesa should collect the system facts after the first successful connection.
    pub facts_wanted: bool,
    /// Destination of a probe (`sesa hosts probe`).
    pub probe: Option<sesa_ipc::proto::ProbeTarget>,
    /// ssh may use the caller's own ssh-agent (no vault key was found).
    pub local_agent: bool,
    /// The remote user the daemon decided on (from the password item when the agent named
    /// none); passed to ssh as `-l`.
    pub user: Option<String>,
    /// Name of the vault login whose password ssh gets.
    pub password_item: Option<String>,
    /// One-shot socket of the askpass helper.
    pub askpass_socket: Option<std::path::PathBuf>,
    /// `ssh-su`: the user the command runs as.
    pub su_user: Option<String>,
    /// `ssh-su`: name of the vault login whose password goes into su's prompt.
    pub su_password_item: Option<String>,
    /// `ssh-su` with a chain: whether sesa has a password for each step after the first.
    pub su_tail: Vec<bool>,
    /// The jump hosts of the route with their own login (J1), outermost first.
    pub hops: Vec<sesa_ipc::proto::SshExecHop>,
    /// A host key discovery instead of the announced command (J1).
    pub discover: Option<sesa_ipc::proto::SshExecDiscover>,
    /// The inventory remembers a route for this destination (J1): announce again with it.
    pub route_hint: Vec<String>,
    /// The forward socket of an execution with `forward_agent` (F1).
    pub forward_socket: Option<std::path::PathBuf>,
    /// The Windows remote shell of this execution (R1); `None`: POSIX.
    pub shell: Option<sesa_ipc::proto::RemoteShell>,
}

/// Answer of [`Client::ssh_exec_open`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "answer of one call, matched at once; `Open` is the usual variant"
)]
pub enum SshExecOpen {
    /// The execution may start.
    Open(SshExecAgent),
    /// The approver has to choose the key or password login first; repeat the call after the
    /// decision (`request_id`).
    Pending {
        /// Request to wait on.
        request_id: RequestId,
    },
    /// Refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
}

/// Parameters of [`Client::ssh_exec_open`].
#[expect(clippy::struct_excessive_bools, reason = "independent request options")]
#[derive(Debug, Clone)]
pub struct SshExecOpenParams {
    /// Explicitly requested vault key.
    pub key: Option<String>,
    /// Remote command line.
    pub command: String,
    /// Destination host.
    pub hostname: Option<String>,
    /// Destination port.
    pub port: Option<u16>,
    /// Remote user named by the agent.
    pub user: Option<String>,
    /// Destination as typed (e.g. an ssh config alias).
    pub name: Option<String>,
    /// Hold the answer until the approver decided.
    pub wait: bool,
    /// The caller has its own ssh-agent.
    pub local_agent: bool,
    /// How a vault password may reach ssh.
    pub delivery: Option<sesa_ipc::proto::PasswordDelivery>,
    /// The resolved jump hosts (J1), outermost first.
    pub route: Vec<sesa_ipc::proto::RouteHop>,
    /// The destination goes through a `ProxyCommand` of the ssh configuration.
    pub via_proxy_command: bool,
    /// Forward the agent's own ssh-agent identity to the destination (F1).
    pub forward_agent: bool,
    /// The requested remote shell (R1).
    pub shell: Option<sesa_ipc::proto::RemoteShell>,
    /// The run hands secrets or files to the remote command.
    pub wraps_secrets: bool,
    /// `ssh-session` with a template (ADR 0045): the canonical JSON of the profile.
    pub session_template: Option<String>,
}

/// Result of a capture-only command approval ([`Client::capture_command_blocking`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureApproval {
    /// Approved once, or covered by a remembered `exec` grant.
    Approved,
    /// Not decided yet.
    Pending {
        /// Request to wait on.
        request_id: RequestId,
    },
    /// Refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
}

/// Parameters of a `share_via_send` request (P2.12).
#[derive(Debug, Clone, Default)]
pub struct ShareParams {
    /// Item reference.
    pub item: String,
    /// Fields to share.
    pub fields: Vec<String>,
    /// Attachment to share.
    pub attachment: Option<String>,
    /// Who the Send is for; shown to the user.
    pub recipient_hint: String,
    /// Why; shown to the user.
    pub reason: String,
    /// Limit of downloads.
    pub max_access_count: Option<u32>,
    /// Lifetime in seconds.
    pub expires_in_secs: Option<u64>,
    /// Protect the Send with a generated password.
    pub password_protect: bool,
    /// Hide the sender's e-mail address from the recipient.
    pub hide_email: Option<bool>,
    /// Who gets the URL.
    pub deliver: Option<SendDeliver>,
    /// Hold the answer until the approver decided.
    pub wait: bool,
}

/// Result of a `share_via_send` request for the AGENT side.
#[derive(Debug, Clone)]
pub enum ShareOutcome {
    /// The Send was created.
    Shared {
        /// Send id on the server.
        send_id: String,
        /// `Some` only when the daemon delivers the URL to the agent.
        url: Option<SecretString>,
        /// When the Send expires.
        expires_at: DateTime<Utc>,
        /// Limit of downloads.
        max_access_count: u32,
        /// A password is needed to open it.
        password_protected: bool,
        /// Who gets the URL.
        deliver: SendDeliver,
    },
    /// Not decided yet.
    Pending {
        /// Request to wait on.
        request_id: RequestId,
    },
    /// Refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
}

/// Approver-side result of approving a send request: URL and password (if any) are for the
/// approver only.
#[derive(Debug, Clone)]
pub struct SendApproved {
    /// The created Send.
    pub send: SendInfo,
    /// Access URL (secret).
    pub url: SecretString,
    /// Access password, if protected.
    pub password: Option<SecretString>,
}

/// Answer of [`Client::create_secret`] (ids only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedSecret {
    /// Id of the new secret.
    pub secret_id: SecretId,
    /// `None` when the daemon creates no automatic grant (`[inbox] auto_grant = "off"`).
    pub grant_id: Option<GrantId>,
    /// Selector the agent uses to request it.
    pub selector: String,
    /// Name of the vault item.
    pub item_name: String,
    /// Inbox state.
    pub status: SecretStatus,
    /// How the value was produced.
    pub origin: SecretOrigin,
    /// What the agent has to do without a grant (ADR 0032).
    pub hint: Option<String>,
}

/// Parameters of [`Client::helper_credential`].
pub struct HelperParams {
    /// Which credential helper asks.
    pub helper: sesa_ipc::proto::HelperKind,
    /// Helper operation.
    pub op: sesa_ipc::proto::HelperOp,
    /// Registry or git host.
    pub target: String,
    /// Git protocol.
    pub protocol: Option<String>,
    /// Git repository path.
    pub path: Option<String>,
    /// User name given by the tool.
    pub username: Option<String>,
    /// Secret to store.
    pub secret: Option<SecretString>,
    /// Import existing credentials.
    pub import: bool,
}

/// Leaves out what can carry a credential: a token may be the user name or part of a URL.
impl std::fmt::Debug for HelperParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperParams")
            .field("helper", &self.helper)
            .field("op", &self.op)
            .field("protocol", &self.protocol)
            .field("import", &self.import)
            .finish_non_exhaustive()
    }
}

/// Connection to the daemon. Cheap to clone; all clones share the connection and may issue
/// requests concurrently.
#[derive(Clone)]
pub struct Client {
    /// Connection state.
    shared: Arc<Shared>,
    /// Role granted in the handshake.
    role: Role,
    /// From the socket's peer credentials.
    daemon_pid: Option<u32>,
    /// `None` for older daemons.
    daemon_version: Option<String>,
    /// MCP exec timeouts, MCP clients only.
    mcp_exec: Option<sesa_ipc::proto::McpExecLimits>,
    /// `ssh_exec` settings from the handshake.
    ssh_exec: sesa_ipc::proto::SshExecSettings,
    /// `[exec] shell` as accepted at the handshake; `None` for older daemons.
    exec_shell: Option<String>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("role", &self.role)
            .field("daemon_pid", &self.daemon_pid)
            .field("daemon_version", &self.daemon_version)
            .finish_non_exhaustive()
    }
}

/// Responses of one request. Most requests have exactly one; `login_start` streams several.
pub struct ResponseStream {
    /// Envelope id of the request.
    id: u64,
    /// Responses routed here by the reader task.
    rx: mpsc::UnboundedReceiver<Response>,
    /// Needed to unregister on drop.
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ResponseStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseStream").field("id", &self.id).finish_non_exhaustive()
    }
}

impl ResponseStream {
    /// Next response of this request (raw, including `Response::Error`).
    ///
    /// # Errors
    ///
    /// Fails once the connection is closed.
    pub async fn next(&mut self) -> Result<Response> {
        self.rx.recv().await.ok_or(Error::Closed)
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        self.shared.pending().remove(&self.id);
    }
}

/// Turns an error response into [`Error::Server`].
fn check(r: Response) -> Result<Response> {
    match r {
        Response::Error { code, message } => Err(Error::Server { code, message }),
        other => Ok(other),
    }
}

/// Parameters of an `access` request.
///
/// Three forms: `item` + `mapping`; `grant` (handle; item and mapping may stay empty); or
/// neither `item` nor `grant` (item-less: `mapping` lists the wanted targets, `hint` names the
/// item, the approver picks both).
#[derive(Debug, Clone)]
pub struct AccessParams {
    /// Item reference.
    pub item: Option<String>,
    /// Targets to fill, e.g. `ENV=field`.
    pub mapping: String,
    /// Existing grant handle.
    pub grant: Option<GrantId>,
    /// Names the wanted item in an item-less request.
    pub hint: Option<String>,
    /// Why; shown to the user.
    pub reason: String,
    /// Requested kind of access.
    pub mode: AccessMode,
    /// Hold the answer until the approver decided.
    pub wait: bool,
    /// Command line the agent intends to run (command-bound grants, approval prompt).
    pub command: Option<String>,
    /// Dry run: evaluate policy and obtain approval, but read no values and use up nothing.
    pub dry_run: bool,
    /// Multi-part request: when not empty `item`/`mapping`/`grant`/`hint` are ignored.
    pub parts: Vec<AccessPart>,
    /// Template names of the files the command renders (`--render`); names only.
    pub renders: Vec<String>,
}

/// Answer to an `access` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessOutcome {
    /// Access granted.
    Granted {
        /// Grant behind the values.
        grant_id: GrantId,
        /// `(target, value)` in mapping order.
        values: Vec<(String, SecretValue)>,
        /// End of the agent's lease.
        lease_expires_at: DateTime<Utc>,
        /// How command output must be treated.
        output_mode: OutputMode,
        /// Display name of the item behind the grant.
        item_name: Option<String>,
        /// Multi-part requests: one entry per part (grant id, item name, targets).
        parts: Vec<GrantedPart>,
        /// Targets whose value is base64 of binary attachment content.
        binary: Vec<String>,
        /// Stable reference of the item to remember and pass back as `item` (ADR 0019).
        secret_id: Option<String>,
    },
    /// Not decided yet.
    Pending {
        /// Request to wait on.
        request_id: RequestId,
    },
    /// Refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
    /// The grant handle cannot be used (`unknown_grant`, `revoked`, `expired`, `consumed`);
    /// the agent has to request access again.
    GrantRejected {
        /// Why the handle is unusable.
        code: GrantRejection,
        /// Human-readable reason.
        reason: String,
    },
}

/// Parameters of a `verify_secret` request (ADR 0019).
#[derive(Debug, Clone)]
pub struct VerifyParams {
    /// Item reference.
    pub item: Option<String>,
    /// Grant handle.
    pub grant: Option<GrantId>,
    /// Field to compare.
    pub field: String,
    /// Value to compare (secret).
    pub candidate: SecretValue,
    /// `candidate` is the standard base64 of bytes (attachments).
    pub binary: bool,
    /// Where the candidate came from.
    pub source: sesa_ipc::proto::VerifySource,
    /// Why; shown to the user.
    pub reason: String,
    /// Hold the answer until the approver decided.
    pub wait: bool,
}

/// Result of a `verify_secret` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The comparison ran.
    Verified {
        /// Match or mismatch.
        result: sesa_ipc::proto::VerifyResult,
        /// Grant that covered it.
        grant_id: Option<GrantId>,
        /// Item display name.
        item_name: Option<String>,
        /// Stable item reference.
        secret_id: Option<String>,
    },
    /// Not decided yet.
    Pending {
        /// Request to wait on.
        request_id: RequestId,
    },
    /// Refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
}

/// An approver's decision on a pending request.
#[derive(Debug, Clone)]
pub struct DecideParams {
    /// Request being decided.
    pub request_id: RequestId,
    /// Approve or deny.
    pub approve: bool,
    /// Lifetime of the grant.
    pub duration: GrantDuration,
    /// Lease renewal interval in seconds.
    pub renew_secs: Option<u64>,
    /// Changed field mapping.
    pub mapping: Option<String>,
    /// Limits on where the grant may be used.
    pub bindings: Option<Bindings>,
    /// Note stored with the decision.
    pub note: Option<String>,
    /// Output handling of the grant.
    pub output_mode: Option<OutputMode>,
    /// Commands the grant is limited to.
    pub command_pattern: Option<String>,
    /// Extend this existing grant instead of creating a new one.
    pub extend_grant: Option<GrantId>,
    /// Item chosen for an item-less request (reference); `mapping` then holds the choice.
    pub item: Option<String>,
    /// Item-less requests with several targets: one item per group of targets.
    pub groups: Vec<PickGroup>,
    /// Pairing: scope for the new agent (`None` = the agent's proposal).
    pub scope: Option<Vec<sesa_core::scope::ScopeEntry>>,
    /// Relay pairing: trust level (`None` = `shared`, ADR 0018).
    pub relay_trust: Option<sesa_core::model::RelayTrust>,
    /// New grants: every use needs a fresh confirmation (I1).
    pub confirm_each_use: bool,
    /// Requests through a relay: set the trust override of the requesting agent (ADR 0033).
    pub remote_trust: Option<sesa_core::model::RelayTrust>,
}

impl DecideParams {
    /// A denial with every option unset.
    #[must_use]
    pub const fn deny(request_id: RequestId) -> Self {
        Self {
            request_id,
            approve: false,
            duration: GrantDuration::Once,
            renew_secs: None,
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: None,
            extend_grant: None,
            item: None,
            groups: Vec::new(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        }
    }
}

/// Parameters of [`Client::search_items`].
#[derive(Debug, Clone, Default)]
pub struct SearchParams {
    /// Free text.
    pub query: Option<String>,
    /// Item type.
    pub kind: Option<String>,
    /// Folder or collection path.
    pub path: Option<String>,
    /// Only items with a login URI matching this URL or host (ADR 0013).
    pub uri: Option<String>,
    /// Page size.
    pub limit: Option<usize>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// One page of search results.
#[derive(Debug, Clone)]
pub struct SearchPage {
    /// Matches of this page.
    pub items: Vec<sesa_ipc::proto::SearchHit>,
    /// Number of all matches.
    pub total: usize,
    /// Set if there are more.
    pub next_cursor: Option<String>,
}

/// Note the daemon requires to approve or create a grant for a master password re-prompt item.
/// The approver's own action is the confirmation, so the clients add it themselves.
pub const REPROMPT_NOTE: &str = "reprompt-confirmed";

/// True if the daemon refused only because the re-prompt note is missing (it refuses before
/// it changes anything, so the call can be repeated with the note).
fn wants_reprompt_note(note: Option<&str>, e: &Error) -> bool {
    note.is_none() && e.to_string().contains(REPROMPT_NOTE)
}

/// Parameters of an approver-created grant (`sesa grants add`).
#[derive(Debug, Clone)]
pub struct CreateGrantParams {
    /// Agent the grant is for.
    pub agent_id: AgentId,
    /// Item reference.
    pub item: String,
    /// Field mapping.
    pub mapping: String,
    /// Reason stored with the grant.
    pub reason: Option<String>,
    /// Lifetime of the grant.
    pub duration: GrantDuration,
    /// Output handling.
    pub output_mode: Option<OutputMode>,
    /// Commands the grant is limited to.
    pub command_pattern: Option<String>,
    /// Working directory the grant is limited to.
    pub cwd_prefix: Option<std::path::PathBuf>,
    /// Container binding (ADR 0031).
    pub container: Option<sesa_core::container::ContainerBinding>,
    /// Host binding (relay host, `*` = any); `None` inherits the agent's.
    pub host: Option<String>,
    /// Note stored with the grant.
    pub note: Option<String>,
    /// Every use of the grant needs a fresh confirmation (I1).
    pub confirm_each_use: bool,
    /// Claim constraints of a workload agent's grant (ADR 0029).
    pub claims: Vec<sesa_core::oidc::ClaimConstraint>,
}

/// Answer to a pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairOutcome {
    /// The user accepted the agent.
    Paired {
        /// Id of the new agent.
        agent_id: AgentId,
        /// Bearer token; `None` when the agent was paired with a public key.
        token: Option<SecretValue>,
    },
    /// The user refused the pairing.
    Denied {
        /// Why it was refused.
        reason: String,
    },
}

/// How long a stop request may take.
const CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How [`Client::reload_daemon`] reached the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reload {
    /// The daemon answered the request: the new configuration is in place.
    Done,
    /// An older daemon was sent `SIGHUP`.
    Signalled,
}

/// Stream of login prompts of one `login_start`.
pub struct LoginStream {
    /// For answering prompts.
    client: Client,
    /// Prompts of this login.
    stream: ResponseStream,
}

impl std::fmt::Debug for LoginStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginStream").finish_non_exhaustive()
    }
}

impl LoginStream {
    /// Next prompt `(session, kind)`; ends after `Done` or `Failed`.
    ///
    /// # Errors
    ///
    /// Fails on a daemon error, an unexpected response or a closed connection.
    pub async fn next(&mut self) -> Result<(Uuid, LoginPromptKind)> {
        match check(self.stream.next().await?)? {
            Response::LoginPrompt { session, kind } => Ok((session, kind)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// A handle for answering or cancelling from another task (relayed SSO sign-in).
    #[must_use]
    pub fn client(&self) -> Client {
        self.client.clone()
    }

    /// Answers a master password / TOTP prompt.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn input(&self, session: Uuid, value: SecretValue) -> Result<()> {
        self.client.login_input(session, value).await
    }
}

impl Client {
    /// Connects and performs the handshake.
    ///
    /// # Errors
    ///
    /// Fails if the socket cannot be reached or the daemon rejects the hello.
    pub async fn connect(socket: &Path, hello: ClientHello) -> Result<Self> {
        Self::connect_signed(socket, hello, None).await
    }

    /// Connects and performs the handshake; `key` answers an Ed25519 challenge.
    ///
    /// # Errors
    ///
    /// Fails if the socket cannot be reached, the daemon rejects the hello, or a challenge cannot be signed.
    pub async fn connect_signed(
        socket: &Path,
        hello: ClientHello,
        key: Option<&AgentKey>,
    ) -> Result<Self> {
        let stream = LocalStream::connect(socket)
            .await
            .map_err(|source| Error::Connect { path: socket.display().to_string(), source })?;
        // Credentials of the daemon (the peer of our socket): its pid is needed for reloads.
        let daemon_pid = stream.peer_cred().ok().map(|c| c.pid);
        let (mut rd, mut wr) = split(stream);
        write_frame(&mut wr, &hello).await?;
        let mut reply: HelloReply = read_frame(&mut rd).await?;
        if let HelloReply::Challenge { challenge, .. } = &reply {
            let key = key.ok_or_else(|| Error::Other("daemon asked for a signature".into()))?;
            let inode = sesa_ipc::transport::endpoint_id(socket)?;
            let signature = key.sign_challenge(challenge, inode)?;
            write_frame(&mut wr, &ClientProof { signature }).await?;
            reply = read_frame(&mut rd).await?;
        }
        let (role, daemon_version, mcp_exec, ssh_exec, exec_shell) = match reply {
            HelloReply::Accepted(h) => {
                (h.role, h.daemon_version, h.mcp_exec, h.ssh_exec.unwrap_or_default(), h.exec_shell)
            }
            HelloReply::Rejected { code, message } => {
                return Err(Error::Rejected { code, message });
            }
            HelloReply::Challenge { .. } => {
                return Err(Error::Other("unexpected second challenge".into()));
            }
        };
        let (events, _) = broadcast::channel(256);
        let shared = Arc::new(Shared {
            wr: tokio::sync::Mutex::new(wr),
            next: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            events,
            closed: AtomicBool::new(false),
            target: std::sync::OnceLock::new(),
            socket: socket.to_owned(),
        });
        let s = shared.clone();
        tokio::spawn(async move {
            while let Ok(m) = read_frame::<_, ServerMessage>(&mut rd).await {
                match m {
                    ServerMessage::Response(r) => {
                        let mut p = s.pending();
                        if let Some(tx) = p.get(&r.id)
                            && tx.send(r.body).is_err()
                        {
                            p.remove(&r.id);
                        }
                    }
                    ServerMessage::Event(e) => {
                        if let Some(e) = s.map_event(e) {
                            drop(s.events.send(e));
                        }
                    }
                }
            }
            let mut p = s.pending();
            s.closed.store(true, Ordering::SeqCst);
            p.clear();
        });
        Ok(Self { shared, role, daemon_pid, daemon_version, mcp_exec, ssh_exec, exec_shell })
    }

    /// Handshake message with this build's features.
    fn hello(kind: ClientKind, auth: ClientAuth) -> ClientHello {
        ClientHello {
            features: sesa_ipc::proto::client_features(),
            version: PROTOCOL_VERSION,
            client: kind,
            auth,
            // Reported to a relay so that it can map the connection to a desktop (ADR 0018).
            hints: sesa_ipc::proto::ClientHints::from_env(),
        }
    }

    /// Connects as approver with the secret in `state_dir/approver.key`.
    ///
    /// # Errors
    ///
    /// Fails if the approver secret is unreadable or the handshake fails.
    pub async fn connect_approver(
        socket: &Path,
        state_dir: &Path,
        kind: ClientKind,
    ) -> Result<Self> {
        let secret = crate::paths::read_approver_secret(state_dir)?;
        Self::connect(
            socket,
            Self::hello(
                kind,
                ClientAuth::Approver { secret: SecretValue::new(secret.expose_secret()) },
            ),
        )
        .await
    }

    /// Connects as a paired agent.
    ///
    /// # Errors
    ///
    /// Fails if the handshake fails.
    pub async fn connect_agent(
        socket: &Path,
        token: &SecretString,
        kind: ClientKind,
    ) -> Result<Self> {
        Self::connect(
            socket,
            Self::hello(
                kind,
                ClientAuth::AgentToken { token: SecretValue::new(token.expose_secret()) },
            ),
        )
        .await
    }

    /// Connects as a paired agent holding an Ed25519 key (protocol v2 challenge-response).
    ///
    /// # Errors
    ///
    /// Fails if the key has no agent id or the handshake fails.
    pub async fn connect_agent_key(
        socket: &Path,
        key: &AgentKey,
        kind: ClientKind,
    ) -> Result<Self> {
        let agent_id = key.agent_id().ok_or_else(|| {
            Error::Config("the key file has no agent id; run `sesa pair` first".into())
        })?;
        Self::connect_signed(socket, Self::hello(kind, ClientAuth::Ed25519 { agent_id }), Some(key))
            .await
    }

    /// Connects as a CI workload with an OIDC token (ADR 0029). The daemon validates the token
    /// and, the first time, asks an approver before the answer comes: this call can take as
    /// long as an approval.
    ///
    /// # Errors
    ///
    /// Fails if the handshake fails or the token is refused.
    pub async fn connect_oidc(socket: &Path, jwt: &SecretString, kind: ClientKind) -> Result<Self> {
        Self::connect(
            socket,
            Self::hello(kind, ClientAuth::Oidc { jwt: SecretValue::new(jwt.expose_secret()) }),
        )
        .await
    }

    /// Connects as a paired agent with whatever credentials were resolved.
    ///
    /// # Errors
    ///
    /// Fails if the handshake fails.
    pub async fn connect_creds(
        socket: &Path,
        creds: &AgentCreds,
        kind: ClientKind,
    ) -> Result<Self> {
        match creds {
            AgentCreds::Token(t) => Self::connect_agent(socket, t, kind).await,
            AgentCreds::Key(k) => Self::connect_agent_key(socket, k, kind).await,
            AgentCreds::Oidc(j) => Self::connect_oidc(socket, j, kind).await,
        }
    }

    /// Connects as a credential helper without an agent identity (ADR 0017): the daemon
    /// attributes the caller itself.
    ///
    /// # Errors
    ///
    /// Fails if the handshake fails.
    pub async fn connect_helper(
        socket: &Path,
        helper: sesa_ipc::proto::HelperKind,
        kind: ClientKind,
    ) -> Result<Self> {
        Self::connect(socket, Self::hello(kind, ClientAuth::Helper { helper })).await
    }

    /// Connects as a not yet paired agent.
    ///
    /// # Errors
    ///
    /// Fails if the handshake fails.
    pub async fn connect_pairing(socket: &Path, name: &str, kind: ClientKind) -> Result<Self> {
        Self::connect(
            socket,
            Self::hello(kind, ClientAuth::Pairing { display_name: name.to_owned() }),
        )
        .await
    }

    /// True once the connection to the daemon is gone.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    /// Role the daemon assigned to this connection.
    #[must_use]
    pub const fn role(&self) -> &Role {
        &self.role
    }

    /// Pid of the daemon, from the peer credentials of this connection.
    #[must_use]
    pub const fn daemon_pid(&self) -> Option<u32> {
        self.daemon_pid
    }

    /// Build version the daemon reported in the handshake (`None` for older daemons).
    /// `[mcp]` exec timeouts the daemon sent with the hello of an MCP client (`None`: older
    /// daemon or another client kind).
    #[must_use]
    pub const fn mcp_exec_limits(&self) -> Option<sesa_ipc::proto::McpExecLimits> {
        self.mcp_exec
    }

    /// `[ssh_exec]` settings the daemon reported in the handshake (defaults for older daemons).
    #[must_use]
    pub const fn ssh_exec_settings(&self) -> sesa_ipc::proto::SshExecSettings {
        self.ssh_exec
    }

    /// `[exec] shell` the daemon accepted when this connection was made (`None`: older daemon,
    /// or a client that runs no commands).
    #[must_use]
    pub fn exec_shell_at_connect(&self) -> Option<&str> {
        self.exec_shell.as_deref()
    }

    /// The accepted `[exec] shell` as of now (`None`: older daemon, use `auto`).
    pub async fn exec_shell(&self) -> Option<String> {
        // only a daemon that sent the value knows the request
        let at_connect = self.exec_shell.clone()?;
        match self.call(Request::ExecShell).await {
            Ok(Response::ExecShell { shell }) => Some(shell),
            _ => Some(at_connect),
        }
    }

    /// Build version from the handshake; `None` for older daemons.
    #[must_use]
    pub fn daemon_version(&self) -> Option<&str> {
        self.daemon_version.as_deref()
    }

    /// Warning text if the daemon's version differs from this client's build, else `None`.
    #[must_use]
    pub fn version_warning(&self) -> Option<String> {
        sesa_core::version::mismatch_warning(self.daemon_version(), &sesa_core::version::current())
    }

    /// Asks the daemon to shut down gracefully (lock all accounts, remove the socket): the
    /// [`Request::Shutdown`] request on a connection of its own. On Unix `SIGTERM` is the
    /// fallback for a daemon that does not know the request or does not take it from us (an
    /// older one, a relay). The process may take a moment to exit; see
    /// [`crate::daemon::wait_gone`].
    ///
    /// Blocks until the daemon has answered; a daemon running inside the calling runtime cannot
    /// answer.
    ///
    /// # Errors
    ///
    /// Fails if the daemon does not take the request and, on Unix, cannot be signaled either.
    pub fn stop_daemon(&self) -> Result<()> {
        let socket = self.shared.socket.clone();
        // Its own thread and runtime: this function is synchronous and may be called from one.
        let answer = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                    rt.block_on(async {
                        tokio::time::timeout(CONTROL_TIMEOUT, async {
                            let c =
                                Self::connect_pairing(&socket, "sesa-daemon-stop", ClientKind::Cli)
                                    .await?;
                            c.control(Request::Shutdown).await
                        })
                        .await
                        .map_err(|_| Error::Other("sesad did not answer the stop request".into()))?
                    })
                })
                .join()
                .unwrap_or_else(|_| Err(Error::Other("the stop request failed".into())))
        });
        match answer {
            Ok(true) => Ok(()),
            #[cfg(unix)]
            _ => {
                // SIGTERM
                crate::sys::signal_process(self.required_pid()?, 15)?;
                Ok(())
            }
            #[cfg(windows)]
            Ok(false) => {
                Err(Error::Other("sesad does not take the stop request from this process".into()))
            }
            #[cfg(windows)]
            Err(e) => Err(e),
        }
    }

    /// Asks the daemon to re-read its configuration ([`Request::ReloadConfig`]); on Unix
    /// `SIGHUP` is the fallback for a daemon that does not know the request or does not take it
    /// from this connection (an older one, a relay). `Ok` once a current daemon has reloaded.
    ///
    /// # Errors
    ///
    /// Fails if the daemon refuses or cannot be reached and, on Unix, cannot be signaled.
    pub async fn reload_daemon(&self) -> Result<Reload> {
        if self.control(Request::ReloadConfig).await? {
            return Ok(Reload::Done);
        }
        #[cfg(unix)]
        {
            crate::sys::reload_daemon(self.required_pid()?)?;
            Ok(Reload::Signalled)
        }
        #[cfg(windows)]
        Err(Error::Other(
            "this sesad does not take the reload request; restart it (`sesa daemon restart`)"
                .into(),
        ))
    }

    /// Sends a control request. `Ok(false)`: the daemon does not know or does not allow it.
    async fn control(&self, request: Request) -> Result<bool> {
        match self.call(request).await {
            Ok(Response::Ok) => Ok(true),
            Ok(r) => Err(Error::Unexpected(r.type_name())),
            Err(Error::Server { code: ErrorCode::Unsupported | ErrorCode::Forbidden, .. }) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Pid to signal; an error if the handshake gave none.
    #[cfg(unix)]
    fn required_pid(&self) -> Result<u32> {
        self.daemon_pid.ok_or_else(|| Error::Other("daemon pid unknown".into()))
    }

    /// Makes this client (and all its clones) talk to the attached hub `hub` instead of the
    /// local daemon: every request except the presence requests is sent through
    /// [`Request::Hub`], and only the hub's events are delivered (ADR 0028). The local daemon
    /// still applies its approver rules (GUI class or CLI presence) before it signs for the hub.
    pub fn set_target(&self, hub: &str) {
        let _ = self.shared.target.set(hub.to_owned());
    }

    /// The hub this client targets, if any.
    pub fn target(&self) -> Option<&str> {
        self.shared.target.get().map(String::as_str)
    }

    /// Receiver of pushed events (call [`Client::subscribe`] to make the daemon send them).
    #[must_use]
    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    /// Sends a request and returns the stream of its responses.
    ///
    /// # Errors
    ///
    /// Fails if the connection is closed or the request cannot be written.
    pub async fn call_stream(&self, body: Request) -> Result<ResponseStream> {
        // Windows: an approver request can make the daemon ask for Windows Hello
        // (`[approver] hello_confirm`, quick unlock, remote links). Its dialog may only come to
        // the front if the foreground process (the terminal or the GUI) allows it.
        #[cfg(windows)]
        if matches!(self.role, Role::Approver)
            && let Some(pid) = self.daemon_pid
        {
            // SAFETY: plain call; it fails harmlessly when this process is not in front.
            #[expect(unsafe_code, reason = "std cannot grant the foreground to the daemon")]
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid)
            };
        }
        let body = match self.shared.target.get() {
            Some(hub)
                if !matches!(
                    body,
                    Request::ApproverPresence
                        | Request::ApproverUnlock { .. }
                        | Request::ApproverLock
                        | Request::Subscribe
                        | Request::Hub { .. }
                        | Request::HubTargets
                        | Request::SelfCheck
                        | Request::HubAttach { .. }
                        | Request::HubDetach { .. }
                        | Request::RemoteLinkSet { .. }
                        | Request::RemoteLinkRemove { .. }
                        | Request::RemoteLinks
                ) =>
            {
                Request::Hub { hub: hub.clone(), request: Box::new(body) }
            }
            _ => body,
        };
        let id = self.shared.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut p = self.shared.pending();
            if self.shared.closed.load(Ordering::SeqCst) {
                return Err(Error::Closed);
            }
            p.insert(id, tx);
        }
        let stream = ResponseStream { id, rx, shared: self.shared.clone() };
        let mut wr = self.shared.wr.lock().await;
        write_frame(&mut *wr, &RequestEnvelope { id, body }).await?;
        drop(wr);
        Ok(stream)
    }

    /// Sends a request and waits for its (first) response; `error` responses become [`Error::Server`].
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn call(&self, body: Request) -> Result<Response> {
        let mut s = self.call_stream(body).await?;
        check(s.next().await?)
    }

    /// For requests answered by a bare `Ok`.
    async fn call_ok(&self, body: Request) -> Result<()> {
        match self.call(body).await? {
            Response::Ok => Ok(()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Maps a response to an `access` outcome.
    fn access_outcome(r: Response) -> Result<AccessOutcome> {
        match r {
            Response::AccessGranted {
                grant_id,
                values,
                lease_expires_at,
                output_mode,
                item_name,
                parts,
                binary,
                secret_id,
            } => Ok(AccessOutcome::Granted {
                grant_id,
                values,
                lease_expires_at,
                output_mode,
                item_name,
                parts,
                binary,
                secret_id,
            }),
            Response::GrantRejected { code, reason } => {
                Ok(AccessOutcome::GrantRejected { code, reason })
            }
            Response::AccessPending { request_id } => Ok(AccessOutcome::Pending { request_id }),
            Response::AccessDenied { reason } => Ok(AccessOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    // --- agent / pairing role ---

    /// Requests access to secrets.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn access(&self, p: AccessParams) -> Result<AccessOutcome> {
        let r = self
            .call(Request::Access {
                item: p.item,
                mapping: p.mapping,
                reason: p.reason,
                mode: p.mode,
                wait: p.wait,
                command: p.command,
                dry_run: p.dry_run,
                grant: p.grant,
                hint: p.hint,
                parts: p.parts,
                renders: p.renders,
            })
            .await?;
        Self::access_outcome(r)
    }

    /// Maps a response to a verify outcome.
    fn verify_outcome(r: Response) -> Result<VerifyOutcome> {
        match check(r)? {
            Response::Verified { result, grant_id, item_name, secret_id } => {
                Ok(VerifyOutcome::Verified { result, grant_id, item_name, secret_id })
            }
            Response::AccessPending { request_id } => Ok(VerifyOutcome::Pending { request_id }),
            Response::AccessDenied { reason } => Ok(VerifyOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Compares a candidate with a stored field (covered by a grant, or after a compare-only
    /// approval); with `wait` the daemon holds the answer until decided.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn verify(&self, p: VerifyParams) -> Result<VerifyOutcome> {
        Self::verify_outcome(
            self.call(Request::VerifySecret {
                item: p.item,
                grant: p.grant,
                field: p.field,
                candidate: p.candidate,
                binary: p.binary,
                source: p.source,
                reason: p.reason,
                wait: p.wait,
            })
            .await?,
        )
    }

    /// Like [`Client::verify`], waiting for the decision (loops over `wait_decision`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn verify_blocking(&self, mut p: VerifyParams) -> Result<VerifyOutcome> {
        p.wait = true;
        let mut out = self.verify(p).await?;
        while let VerifyOutcome::Pending { request_id } = out {
            out = Self::verify_outcome(self.call(Request::WaitDecision { request_id }).await?)?;
        }
        Ok(out)
    }

    /// Waits until a pending access request is decided.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn wait_decision(&self, request_id: RequestId) -> Result<AccessOutcome> {
        Self::access_outcome(self.call(Request::WaitDecision { request_id }).await?)
    }

    /// Requests and, if needed, waits for approval (loops over `wait_decision`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn access_blocking(&self, mut p: AccessParams) -> Result<AccessOutcome> {
        p.wait = true;
        let mut out = self.access(p).await?;
        while let AccessOutcome::Pending { request_id } = out {
            out = self.wait_decision(request_id).await?;
        }
        Ok(out)
    }

    /// Maps a response to a capture approval.
    fn capture_outcome(r: Response) -> Result<CaptureApproval> {
        match check(r)? {
            Response::Ok => Ok(CaptureApproval::Approved),
            Response::AccessPending { request_id } => Ok(CaptureApproval::Pending { request_id }),
            Response::AccessDenied { reason } => Ok(CaptureApproval::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Asks for the approval of a capture-only command (no secret is injected). With `wait`
    /// the daemon holds the answer until decided.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn capture_command(
        &self,
        command: String,
        cwd: Option<std::path::PathBuf>,
        captures: Vec<String>,
        reason: String,
        wait: bool,
    ) -> Result<CaptureApproval> {
        Self::capture_outcome(
            self.call(Request::CaptureCommand { command, cwd, captures, reason, wait }).await?,
        )
    }

    /// Like [`Client::capture_command`], waiting for the decision (loops over `wait_decision`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn capture_command_blocking(
        &self,
        command: String,
        cwd: Option<std::path::PathBuf>,
        captures: Vec<String>,
        reason: String,
    ) -> Result<CaptureApproval> {
        let mut out = self.capture_command(command, cwd, captures, reason, true).await?;
        while let CaptureApproval::Pending { request_id } = out {
            out = Self::capture_outcome(self.call(Request::WaitDecision { request_id }).await?)?;
        }
        Ok(out)
    }

    /// Announces an `ssh_exec` execution before its approval (ADR 0038). The daemon chooses the
    /// login (explicit `key`, remembered key, `ssh_hosts`, password login, local ssh-agent) and
    /// returns the command string to approve; an ambiguous choice becomes a picker for the
    /// approver (`Pending` unless `wait`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_exec_open(&self, p: SshExecOpenParams) -> Result<SshExecOpen> {
        let r = self
            .call(Request::SshExecAgentOpen {
                key: p.key,
                command: p.command,
                hostname: p.hostname,
                port: p.port,
                user: p.user,
                name: p.name,
                wait: p.wait,
                local_agent: p.local_agent,
                delivery: p.delivery,
                route: p.route,
                via_proxy_command: p.via_proxy_command,
                forward_agent: p.forward_agent,
                shell: p.shell,
                wraps_secrets: p.wraps_secrets,
                session_template: p.session_template,
            })
            .await?;
        Ok(match r {
            Response::AccessPending { request_id } => SshExecOpen::Pending { request_id },
            Response::AccessDenied { reason } => SshExecOpen::Denied { reason },
            r => SshExecOpen::Open(Self::exec_agent(r)?),
        })
    }

    /// The vault password of an approved `ssh_exec` execution, once (for `sshpass -e`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_exec_password(&self, id: String) -> Result<SecretValue> {
        match check(self.call(Request::SshExecPassword { id, su: false, step: 0 }).await?)? {
            Response::SshExecPassword { password } => Ok(password),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The password of the su user of an approved `ssh-su` execution, once (the client types it
    /// into su's prompt).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_exec_su_password(&self, id: String) -> Result<SecretValue> {
        self.ssh_exec_su_password_step(id, 0).await
    }

    /// [`Client::ssh_exec_su_password`] for step `step` of a chain of su steps (0 = the first).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_exec_su_password_step(&self, id: String, step: u8) -> Result<SecretValue> {
        match check(self.call(Request::SshExecPassword { id, su: true, step }).await?)? {
            Response::SshExecPassword { password } => Ok(password),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Whether the approver answered the approval of the announced execution `id` with
    /// "choose another login" (`decide_repick`); false from daemons that do not know it.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable.
    pub async fn ssh_exec_repick(&self, id: String) -> Result<bool> {
        match self.call(Request::SshExecRepick { id }).await? {
            Response::SshExecRepick { asked } => Ok(asked),
            _ => Ok(false),
        }
    }

    /// Maps the daemon's exec agent response.
    fn exec_agent(r: Response) -> Result<SshExecAgent> {
        match check(r)? {
            Response::SshExecAgent {
                id,
                socket,
                fingerprint,
                key_name,
                public_key,
                command,
                known_hosts,
                first_contact,
                facts_wanted,
                probe,
                local_agent,
                user,
                password_item,
                askpass_socket,
                su_user,
                su_password_item,
                su_tail,
                hops,
                discover,
                route_hint,
                forward_socket,
                shell,
            } => Ok(SshExecAgent {
                id,
                socket,
                fingerprint,
                key_name,
                public_key,
                command,
                known_hosts,
                first_contact,
                facts_wanted,
                probe,
                local_agent,
                user,
                password_item,
                askpass_socket,
                su_user,
                su_password_item,
                su_tail,
                hops,
                discover,
                route_hint,
                forward_socket,
                shell,
            }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Reports the host keys an approved discovery run saw (J1): `known_hosts` lines.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_exec_learn(&self, id: String, keys: Vec<String>) -> Result<()> {
        self.call_ok(Request::SshExecLearn { id, keys }).await
    }

    /// Reports the system facts (raw probe output, or why it failed) of the host of an
    /// announced execution (ADR 0038, X2).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_facts(
        &self,
        id: String,
        output: Option<String>,
        error: Option<String>,
    ) -> Result<()> {
        self.call_ok(Request::HostFacts { id, output, error }).await
    }

    /// `list_hosts` of an agent: the inventory without references, agents or machines.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_hosts(
        &self,
        query: Option<String>,
    ) -> Result<Vec<sesa_ipc::proto::HostInfo>> {
        match check(self.call(Request::ListHosts { query }).await?)? {
            Response::Hosts { hosts } => Ok(hosts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The complete inventory (approvers).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn hosts_list(
        &self,
        query: Option<String>,
    ) -> Result<Vec<sesa_ipc::proto::HostInfo>> {
        match check(self.call(Request::HostsList { query }).await?)? {
            Response::Hosts { hosts } => Ok(hosts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Removes a host from the inventory (approvers).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_forget(&self, host: String) -> Result<()> {
        self.call_ok(Request::HostForget { host }).await
    }

    /// Scans the host again and returns the stored and the current keys; nothing changes.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_rekey_preview(&self, host: String) -> Result<sesa_ipc::proto::RekeyPreview> {
        match check(self.call(Request::HostRekey { host, confirm: None }).await?)? {
            Response::HostRekey { preview } => Ok(preview),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Replaces the stored keys when a fresh scan returns exactly the `confirmed` fingerprints.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_rekey(&self, host: String, confirmed: Vec<String>) -> Result<()> {
        self.call_ok(Request::HostRekey { host, confirm: Some(confirmed) }).await
    }

    /// Opens the pre-approved agent of a facts probe (approvers).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_probe_open(&self, host: String) -> Result<SshExecAgent> {
        Self::exec_agent(self.call(Request::HostProbeOpen { host }).await?)
    }

    /// Reports the result of a facts probe.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_probe_facts(
        &self,
        id: String,
        output: Option<String>,
        error: Option<String>,
    ) -> Result<()> {
        self.call_ok(Request::HostProbeFacts { id, output, error }).await
    }

    /// Closes the agent of a facts probe.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn host_probe_close(&self, id: String) -> Result<()> {
        self.call_ok(Request::HostProbeClose { id }).await
    }

    /// Closes the one-shot agent of an `ssh_exec` execution.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_exec_close(&self, id: String) -> Result<()> {
        match check(self.call(Request::SshExecAgentClose { id }).await?)? {
            Response::Ok => Ok(()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Reports the end of an `ssh_exec` run for the audit log.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    #[expect(clippy::too_many_arguments, reason = "mirrors the fields of `Request::SshExecDone`")]
    pub async fn ssh_exec_done(
        &self,
        id: Option<String>,
        command: String,
        hostname: Option<String>,
        port: Option<u16>,
        user: Option<String>,
        key: String,
        exit_code: i32,
        duration_ms: u64,
        bytes: Option<u64>,
        note: Option<String>,
        su_steps: Vec<sesa_ipc::proto::SuStepResult>,
    ) -> Result<()> {
        match check(
            self.call(Request::SshExecDone {
                id,
                command,
                hostname,
                port,
                user,
                key,
                exit_code,
                duration_ms,
                bytes,
                note,
                su_steps,
            })
            .await?,
        )? {
            Response::Ok => Ok(()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Maps a response to a share outcome.
    fn share_outcome(r: Response) -> Result<ShareOutcome> {
        match check(r)? {
            Response::SendShared {
                send_id,
                url,
                expires_at,
                max_access_count,
                password_protected,
                deliver,
            } => Ok(ShareOutcome::Shared {
                send_id,
                url: url.map(sesa_ipc::proto::SecretValue::into_inner),
                expires_at,
                max_access_count,
                password_protected,
                deliver,
            }),
            Response::AccessPending { request_id } => Ok(ShareOutcome::Pending { request_id }),
            Response::AccessDenied { reason } => Ok(ShareOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Asks to share secrets with a third party through a Send (always needs an approval).
    /// With `wait` the daemon holds the answer until decided.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn share_via_send(&self, p: ShareParams) -> Result<ShareOutcome> {
        Self::share_outcome(
            self.call(Request::ShareViaSend {
                item: p.item,
                fields: p.fields,
                attachment: p.attachment,
                recipient_hint: p.recipient_hint,
                reason: p.reason,
                max_access_count: p.max_access_count,
                expires_in_secs: p.expires_in_secs,
                password_protect: p.password_protect,
                hide_email: p.hide_email,
                deliver: p.deliver,
                wait: p.wait,
            })
            .await?,
        )
    }

    /// Like [`Client::share_via_send`], waiting for the decision (loops over `wait_decision`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn share_via_send_blocking(&self, mut p: ShareParams) -> Result<ShareOutcome> {
        p.wait = true;
        let mut out = self.share_via_send(p).await?;
        while let ShareOutcome::Pending { request_id } = out {
            out = Self::share_outcome(self.call(Request::WaitDecision { request_id }).await?)?;
        }
        Ok(out)
    }

    /// Extends this agent's lease; returns its new end.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn renew(&self) -> Result<DateTime<Utc>> {
        match self.call(Request::Renew).await? {
            Response::Renewed { lease_expires_at } => Ok(lease_expires_at),
            Response::AccessDenied { reason } => {
                Err(Error::Other(format!("renew denied: {reason}")))
            }
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Docker / git credential helper request (ADR 0017); waits for an approval if needed.
    /// The answer is [`Response::Helper`]; a denial is [`Response::AccessDenied`].
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn helper_credential(&self, p: HelperParams) -> Result<Response> {
        self.call(Request::HelperCredential {
            helper: p.helper,
            op: p.op,
            target: p.target,
            protocol: p.protocol,
            path: p.path,
            username: p.username,
            secret: p.secret.map(|s| SecretValue::new(s.expose_secret())),
            import: p.import,
        })
        .await
    }

    /// Grant handles of this agent.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_grants(&self) -> Result<Vec<GrantHandle>> {
        match self.call(Request::ListGrants).await? {
            Response::Grants { grants } => Ok(grants),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Returns `(request id, pairing code)`.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn pair_start(&self, display_name: &str) -> Result<(RequestId, String)> {
        self.pair_start_with_key(display_name, None).await
    }

    /// Like [`Client::pair_start`]; with `public_key` (base64 Ed25519) the agent is paired
    /// for proof of possession and receives no bearer token.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn pair_start_with_key(
        &self,
        display_name: &str,
        public_key: Option<String>,
    ) -> Result<(RequestId, String)> {
        self.pair_start_project(display_name, public_key, None, None).await
    }

    /// Like [`Client::pair_start_with_key`], additionally naming the project root and agent
    /// type (`sesa mcp --agent auto`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn pair_start_project(
        &self,
        display_name: &str,
        public_key: Option<String>,
        project: Option<std::path::PathBuf>,
        agent_type: Option<String>,
    ) -> Result<(RequestId, String)> {
        self.pair_start_scoped(display_name, public_key, project, agent_type, Vec::new()).await
    }

    /// Like [`Client::pair_start_project`], additionally proposing a search scope (entry
    /// syntax, see `sesa pair --scope`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn pair_start_scoped(
        &self,
        display_name: &str,
        public_key: Option<String>,
        project: Option<std::path::PathBuf>,
        agent_type: Option<String>,
        scope: Vec<String>,
    ) -> Result<(RequestId, String)> {
        match self
            .call(Request::PairStart {
                display_name: display_name.to_owned(),
                public_key,
                project,
                agent_type,
                scope,
                relay: None,
            })
            .await?
        {
            Response::PairPending { request_id, code } => Ok((request_id, code)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Registers a relay (ADR 0016): pairing with a public key and the relay's identity.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn pair_start_relay(
        &self,
        display_name: &str,
        public_key: String,
        relay: sesa_core::model::RelayInfo,
    ) -> Result<(RequestId, String)> {
        match self
            .call(Request::PairStart {
                display_name: display_name.to_owned(),
                public_key: Some(public_key),
                project: None,
                agent_type: None,
                scope: Vec::new(),
                relay: Some(relay),
            })
            .await?
        {
            Response::PairPending { request_id, code } => Ok((request_id, code)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Waits for the user's answer to a pairing.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn pair_wait(&self, request_id: RequestId) -> Result<PairOutcome> {
        match self.call(Request::PairWait { request_id }).await? {
            Response::Paired { agent_id, token } => Ok(PairOutcome::Paired { agent_id, token }),
            Response::AccessDenied { reason } => Ok(PairOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    // --- approver role ---

    /// State of the configured accounts.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn status(&self) -> Result<Vec<AccountStatus>> {
        match self.call(Request::Status).await? {
            Response::Status { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Full status report (approver); `window` selects the counters window (default 24 h).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn status_report(
        &self,
        window: Option<sesa_ipc::proto::StatusWindow>,
    ) -> Result<sesa_ipc::proto::StatusReport> {
        match self.call(Request::StatusReport { window }).await? {
            Response::StatusReport { report } => Ok(*report),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Starts a login; prompts arrive on the returned stream (all with the request id).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn login_start(&self, account: AccountId) -> Result<LoginStream> {
        let stream = self.call_stream(Request::LoginStart { account }).await?;
        Ok(LoginStream { client: self.clone(), stream })
    }

    /// Answers a login prompt.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn login_input(&self, session: Uuid, value: SecretValue) -> Result<()> {
        self.call_ok(Request::LoginInput { session, value }).await
    }

    /// Approver class of this connection and the CLI approver session of this terminal
    /// (ADR 0023). Allowed without a session.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn approver_presence(&self) -> Result<sesa_ipc::proto::ApproverPresenceInfo> {
        match self.call(Request::ApproverPresence).await? {
            Response::ApproverPresence { info } => Ok(info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Opens a CLI approver session for this terminal after a presence check.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn approver_unlock(
        &self,
        method: sesa_core::config::PresenceMethod,
        secret: Option<SecretValue>,
        account: Option<AccountId>,
    ) -> Result<sesa_ipc::proto::ApproverPresenceInfo> {
        match self.call(Request::ApproverUnlock { method, secret, account }).await? {
            Response::ApproverPresence { info } => Ok(info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Ends the CLI approver session of this terminal.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn approver_lock(&self) -> Result<sesa_ipc::proto::ApproverPresenceInfo> {
        match self.call(Request::ApproverLock).await? {
            Response::ApproverPresence { info } => Ok(info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The configuration change the daemon holds for confirmation (ADR 0024).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn config_pending(&self) -> Result<Option<sesa_ipc::proto::PendingConfigInfo>> {
        match self.call(Request::ConfigPending).await? {
            Response::ConfigPending { pending } => Ok(pending),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The daemon's effective settings, read-only and without secrets (package A1b).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn settings_get(&self) -> Result<sesa_ipc::proto::SettingsView> {
        match self.call(Request::SettingsGet).await? {
            Response::Settings { view } => Ok(view),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Accepts or rejects the held configuration change identified by `hash`; returns the
    /// pending change after the decision (ADR 0024).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn config_decide(
        &self,
        hash: &str,
        accept: bool,
    ) -> Result<Option<sesa_ipc::proto::PendingConfigInfo>> {
        match self.call(Request::ConfigDecide { hash: hash.to_owned(), accept }).await? {
            Response::ConfigPending { pending } => Ok(pending),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Rotates the grant signing key of `account` (all accounts if `None`) or, with
    /// `drop_previous`, removes the previous key from the key item (ADR 0039).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn grants_rekey(
        &self,
        account: Option<sesa_core::ids::AccountId>,
        drop_previous: bool,
    ) -> Result<sesa_ipc::proto::GrantsRekeyed> {
        match self.call(Request::GrantsRekey { account, drop_previous }).await? {
            Response::GrantsRekeyed { result } => Ok(result),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Hub mode: restarts the ssh tunnel of a gateway (ADR 0027).
    /// Attached hubs of this desktop and the public key to enroll (ADR 0028).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn hub_targets(
        &self,
    ) -> Result<(Option<String>, Vec<sesa_ipc::proto::HubTargetInfo>)> {
        match self.call(Request::HubTargets).await? {
            Response::HubTargets { public_key, targets } => Ok((public_key, targets)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Self diagnosis of the daemon for `sesa doctor` (no approver session needed).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn self_check(&self) -> Result<sesa_ipc::proto::SelfCheckInfo> {
        match self.call(Request::SelfCheck).await? {
            Response::SelfCheck { info } => Ok(*info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Attaches a hub (the daemon keeps the record and the key; the ssh files are written with
    /// [`crate::hub_attach`]).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn hub_attach(
        &self,
        name: &str,
        ssh: Option<&str>,
        approver_name: Option<&str>,
        remote_socket: Option<&str>,
    ) -> Result<(sesa_ipc::proto::HubTargetInfo, String)> {
        match self
            .call(Request::HubAttach {
                name: name.to_owned(),
                ssh: ssh.map(str::to_owned),
                approver_name: approver_name.map(str::to_owned),
                remote_socket: remote_socket.map(str::to_owned),
            })
            .await?
        {
            Response::HubAttached { target, public_key } => Ok((target, public_key)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Removes an attached hub.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn hub_detach(&self, name: &str) -> Result<()> {
        self.call_ok(Request::HubDetach { name: name.to_owned() }).await
    }

    /// The stdio links of the daemon to `sesa remote` hosts (ADR 0040 point 9).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn remote_links(&self) -> Result<Vec<sesa_ipc::proto::RemoteLinkInfo>> {
        match self.call(Request::RemoteLinks).await? {
            Response::RemoteLinks { links } => Ok(links),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Creates or restarts a stdio link; see [`Request::RemoteLinkSet`].
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn remote_link_set(
        &self,
        name: &str,
        host: &str,
        ssh_config: Option<&std::path::Path>,
        bin_dir: &str,
        forward_dir: &str,
    ) -> Result<sesa_ipc::proto::RemoteLinkInfo> {
        match self
            .call(Request::RemoteLinkSet {
                name: name.to_owned(),
                host: host.to_owned(),
                ssh_config: ssh_config.map(|p| p.display().to_string()),
                bin_dir: bin_dir.to_owned(),
                forward_dir: forward_dir.to_owned(),
            })
            .await?
        {
            Response::RemoteLinks { mut links } if !links.is_empty() => Ok(links.remove(0)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn remote_link_remove(&self, name: &str) -> Result<()> {
        self.call_ok(Request::RemoteLinkRemove { name: name.to_owned() }).await
    }

    /// Restarts the ssh tunnel to a hub.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn hub_tunnel_restart(&self, name: &str) -> Result<()> {
        self.call_ok(Request::HubTunnelRestart { name: name.to_owned() }).await
    }

    /// Locks one account, or all with `None`.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn lock(&self, account: Option<AccountId>) -> Result<()> {
        self.call_ok(Request::Lock { account }).await
    }

    /// Starts the next live update attempt of one or all accounts now.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn reconnect(&self, account: Option<AccountId>) -> Result<Vec<ReconnectResult>> {
        match self.call(Request::Reconnect { account }).await? {
            Response::Reconnected { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Aborts a running login (e.g. the wait for approval on the other device).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn login_cancel(&self, session: Uuid) -> Result<()> {
        self.call_ok(Request::LoginCancel { session }).await
    }

    /// Enables/disables quick unlock; with a `pin` the key is wrapped now (account unlocked).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn set_quick_unlock(
        &self,
        account: AccountId,
        enable: bool,
        method: Option<QuickMethod>,
        pin: Option<SecretValue>,
        lifetime_secs: Option<u64>,
    ) -> Result<()> {
        self.call_ok(Request::SetQuickUnlock { account, enable, method, pin, lifetime_secs }).await
    }

    /// Unlocks a locked account from the key held in memory (PIN, or polkit / fingerprint).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn quick_unlock(
        &self,
        account: AccountId,
        pin: Option<SecretValue>,
    ) -> Result<QuickUnlockOutcome> {
        match self.call(Request::QuickUnlock { account, pin }).await? {
            Response::QuickUnlock { outcome } => Ok(outcome),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Requests waiting for a decision.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_pending(&self) -> Result<Vec<PendingApproval>> {
        match self.call(Request::ListPending).await? {
            Response::Pending { requests } => Ok(requests),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Starts the deep model review of an open request (approvers); the result arrives in the
    /// `deep` field of the pending request (event `approval_updated`).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn review_deep(&self, request_id: RequestId) -> Result<()> {
        self.call_ok(Request::ReviewDeep { request_id }).await
    }

    /// [`Self::decide`], repeated once with [`REPROMPT_NOTE`] if the daemon refuses an
    /// approval without a note because of a re-prompt item. A given note is left alone.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn decide_confirming(&self, mut d: DecideParams) -> Result<()> {
        match self.decide(d.clone()).await {
            Err(e) if d.approve && wants_reprompt_note(d.note.as_deref(), &e) => {
                d.note = Some(REPROMPT_NOTE.into());
                self.decide(d).await
            }
            r => r,
        }
    }

    /// [`Self::create_grant`] with the same re-prompt handling as [`Self::decide_confirming`].
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn create_grant_confirming(&self, mut p: CreateGrantParams) -> Result<Grant> {
        match self.create_grant(p.clone()).await {
            Err(e) if wants_reprompt_note(p.note.as_deref(), &e) => {
                p.note = Some(REPROMPT_NOTE.into());
                self.create_grant(p).await
            }
            r => r,
        }
    }

    /// Sends a decision.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn decide(&self, d: DecideParams) -> Result<()> {
        self.call_ok(Request::Decide {
            request_id: d.request_id,
            approve: d.approve,
            duration: d.duration,
            renew_secs: d.renew_secs,
            mapping: d.mapping,
            bindings: d.bindings,
            note: d.note,
            output_mode: d.output_mode,
            command_pattern: d.command_pattern,
            extend_grant: d.extend_grant,
            item: d.item,
            groups: d.groups,
            scope: d.scope,
            relay_trust: d.relay_trust,
            confirm_each_use: d.confirm_each_use,
            remote_trust: d.remote_trust,
        })
        .await
    }

    /// Answers the approval of an ssh execution with "choose another login" (one of the
    /// request's `repick` entries): the request is withdrawn and asked again after the pick.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or the request does not offer the choice.
    pub async fn decide_repick(
        &self,
        request_id: RequestId,
        repick: sesa_ipc::proto::Repick,
    ) -> Result<()> {
        self.call_ok(Request::DecideRepick { request_id, repick }).await
    }

    /// Approves a send request with the chosen limits; returns the URL and password for the
    /// approver.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn decide_send(
        &self,
        request_id: RequestId,
        decision: SendDecision,
    ) -> Result<SendApproved> {
        match self.call(Request::DecideSend { request_id, decision }).await? {
            Response::SendCreated { send, url, password } => Ok(SendApproved {
                send,
                url: url.into_inner(),
                password: password.map(sesa_ipc::proto::SecretValue::into_inner),
            }),
            r => check(r).and_then(|r| Err(Error::Unexpected(r.type_name()))),
        }
    }

    /// Sends created through sesa (newest first).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_sends(&self) -> Result<Vec<SendInfo>> {
        match self.call(Request::ListSends).await? {
            Response::Sends { sends } => Ok(sends),
            r => check(r).and_then(|r| Err(Error::Unexpected(r.type_name()))),
        }
    }

    /// Deletes a Send on the server.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn revoke_send(&self, id: &str) -> Result<()> {
        self.call_ok(Request::RevokeSend { id: id.to_owned() }).await
    }

    /// Paired agents.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_agents(&self) -> Result<Vec<AgentInfo>> {
        match self.call(Request::ListAgents).await? {
            Response::Agents { agents } => Ok(agents),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Changes the trust level of a paired relay (ADR 0018).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn set_relay_trust(
        &self,
        agent_id: AgentId,
        trust: sesa_core::model::RelayTrust,
    ) -> Result<()> {
        self.call_ok(Request::SetRelayTrust { agent_id, trust }).await
    }

    /// Sets or clears (`None` = inherit) the trust override of an agent for requests through a
    /// relay (ADR 0033).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn set_remote_trust(
        &self,
        agent_id: AgentId,
        trust: Option<sesa_core::model::RelayTrust>,
    ) -> Result<()> {
        self.call_ok(Request::SetRemoteTrust { agent_id, trust }).await
    }

    /// `(desktop id, name)` of the daemon behind this connection (pairing role, ADR 0018).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn desktop_info(&self) -> Result<(String, String)> {
        match self.call(Request::DesktopInfo).await? {
            Response::Desktop { desktop_id, name, .. } => Ok((desktop_id, name)),
            r => check(r).and_then(|r| Err(Error::Unexpected(r.type_name()))),
        }
    }

    /// Unpairs an agent.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn remove_agent(&self, agent_id: AgentId) -> Result<()> {
        self.call_ok(Request::RemoveAgent { agent_id }).await
    }

    /// Changes how often an agent must renew its lease.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn set_renew_interval(&self, agent_id: AgentId, renew_secs: u64) -> Result<()> {
        self.call_ok(Request::SetRenewInterval { agent_id, renew_secs }).await
    }

    /// Grants of all agents (approver).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_all_grants(&self) -> Result<Vec<Grant>> {
        match self.call(Request::ListAllGrants).await? {
            Response::AllGrants { grants } => Ok(grants),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Revokes a grant.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn revoke(&self, grant_id: GrantId) -> Result<()> {
        self.revoke_checked(grant_id).await.map(|_| ())
    }

    /// Revokes a grant. If the row did not verify (never served), the daemon deletes it and
    /// the answer says what it was (ADR 0039).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn revoke_checked(
        &self,
        grant_id: GrantId,
    ) -> Result<Option<sesa_ipc::proto::PurgedGrant>> {
        match self.call(Request::Revoke { grant_id }).await? {
            Response::Ok => Ok(None),
            Response::GrantsPurged { purged } => Ok(purged.into_iter().next()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Lists (`rows = None`) or adopts unsigned grant rows (ADR 0039): the rows to adopt carry
    /// the digests of the listing.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn grants_adopt(
        &self,
        account: Option<sesa_core::ids::AccountId>,
        rows: Option<Vec<sesa_ipc::proto::AdoptSelection>>,
    ) -> Result<sesa_ipc::proto::GrantsAdoptReport> {
        match self.call(Request::GrantsAdopt { account, rows }).await? {
            Response::GrantsAdopted { report } => Ok(report),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Deletes the grant rows that do not verify (ADR 0039).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn grants_purge_invalid(
        &self,
        account: Option<sesa_core::ids::AccountId>,
    ) -> Result<Vec<sesa_ipc::proto::PurgedGrant>> {
        match self.call(Request::GrantsPurgeInvalid { account }).await? {
            Response::GrantsPurged { purged } => Ok(purged),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Edits an active grant; returns the updated grant.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn update_grant(&self, grant_id: GrantId, changes: GrantChanges) -> Result<Grant> {
        match self.call(Request::UpdateGrant { grant_id, changes }).await? {
            Response::GrantUpdated { grant } => Ok(*grant),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Creates a grant for an agent without a request; returns the new grant.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn create_grant(&self, p: CreateGrantParams) -> Result<Grant> {
        match self
            .call(Request::CreateGrant {
                agent_id: p.agent_id,
                item: p.item,
                mapping: p.mapping,
                reason: p.reason,
                duration: p.duration,
                output_mode: p.output_mode,
                command_pattern: p.command_pattern,
                cwd_prefix: p.cwd_prefix,
                container: p.container,
                host: p.host,
                note: p.note,
                confirm_each_use: p.confirm_each_use,
                claims: p.claims,
            })
            .await?
        {
            Response::GrantCreated { grant } => Ok(*grant),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Items of one account, or all with `None`.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_items(&self, account: Option<AccountId>) -> Result<Vec<ListedItem>> {
        self.list_items_scoped(account, None).await
    }

    /// Like [`Client::list_items`]; with `scope_of` only items inside that agent's search scope.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_items_scoped(
        &self,
        account: Option<AccountId>,
        scope_of: Option<AgentId>,
    ) -> Result<Vec<ListedItem>> {
        match self.call(Request::ListItems { account, scope_of }).await? {
            Response::Items { items } => Ok(items),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Agent role: search the items inside the agent's search scope (metadata only).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn search_items(&self, p: SearchParams) -> Result<SearchPage> {
        match self
            .call(Request::SearchItems {
                query: p.query,
                kind: p.kind,
                path: p.path,
                uri: p.uri,
                limit: p.limit,
                cursor: p.cursor,
            })
            .await?
        {
            Response::SearchResults { items, total, next_cursor } => {
                Ok(SearchPage { items, total, next_cursor })
            }
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// State of the ssh-agent and its identities (approver).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn ssh_agent_info(&self) -> Result<SshAgentStatus> {
        match self.call(Request::SshAgentInfo).await? {
            Response::SshAgentInfo { enabled, running, socket, expose, identities } => {
                Ok(SshAgentStatus { enabled, running, socket, expose, identities })
            }
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Accounts, folders and collections a scope can name.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn scope_catalog(&self) -> Result<Vec<sesa_ipc::proto::CatalogAccount>> {
        match self.call(Request::ScopeCatalog).await? {
            Response::ScopeCatalog { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Number and sample of the items the scope entries match.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn scope_preview(
        &self,
        entries: Vec<sesa_core::scope::ScopeEntry>,
        limit: Option<usize>,
    ) -> Result<(usize, Vec<sesa_ipc::proto::ScopePreviewItem>)> {
        match self.call(Request::ScopePreview { entries, limit }).await? {
            Response::ScopePreview { total, items } => Ok((total, items)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Resolves an entry in the entry syntax (`collection:alice/Org/Infra`) to ids.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn scope_resolve(
        &self,
        spec: &str,
        this_level_only: bool,
    ) -> Result<sesa_ipc::proto::ScopeEntryInfo> {
        match self.call(Request::ScopeResolve { spec: spec.to_owned(), this_level_only }).await? {
            Response::ScopeResolved { entry } => Ok(entry),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Sets the scope entries and/or options of an agent (`None` = unchanged).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn set_agent_scope(
        &self,
        agent_id: AgentId,
        entries: Option<Vec<sesa_core::scope::ScopeEntry>>,
        show_uri_hosts: Option<bool>,
        restrict_requests: Option<bool>,
    ) -> Result<()> {
        self.call_ok(Request::SetAgentScope {
            agent_id,
            entries,
            show_uri_hosts,
            restrict_requests,
        })
        .await
    }

    /// The last `n` audit events.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn audit_tail(&self, n: usize) -> Result<Vec<AuditEvent>> {
        match self.call(Request::AuditTail { n }).await? {
            Response::Audit { events } => Ok(events),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    // --- agent-created secrets and inbox (P2.7a) ---

    /// Creates a secret (no approval). Exactly one of `generate` / `value`. The answer carries
    /// ids only, never the value.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn create_secret(&self, p: CreateSecretParams) -> Result<CreatedSecret> {
        match self
            .call(Request::CreateSecret {
                target: p.target,
                generate: p.generate,
                value: p.value,
                captured: p.captured,
                source: p.source,
                purpose: p.purpose,
                binary: p.binary,
            })
            .await?
        {
            Response::SecretCreated {
                secret_id,
                grant_id,
                selector,
                item_name,
                status,
                origin,
                hint,
            } => {
                Ok(CreatedSecret { secret_id, grant_id, selector, item_name, status, origin, hint })
            }
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The agent's own secrets (metadata only).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn list_secrets(&self) -> Result<Vec<SecretInfo>> {
        match self.call(Request::ListSecrets).await? {
            Response::Secrets { secrets } => Ok(secrets),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Agent-created secrets awaiting placement.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn inbox_list(&self) -> Result<Vec<InboxEntry>> {
        match self.call(Request::InboxList).await? {
            Response::Inbox { entries } => Ok(entries),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Moves an inbox secret to its place; returns account, item id and name.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn inbox_place(
        &self,
        secret_id: SecretId,
        placement: Placement,
    ) -> Result<(AccountId, Uuid, String)> {
        let (a, i, n, _) = self.inbox_place_notes(secret_id, placement).await?;
        Ok((a, i, n))
    }

    /// Like [`Client::inbox_place`], plus the notes of the daemon (created folders and
    /// collections, existing ones selected instead of duplicates; names only).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn inbox_place_notes(
        &self,
        secret_id: SecretId,
        placement: Placement,
    ) -> Result<(AccountId, Uuid, String, Vec<String>)> {
        match self.call(Request::InboxPlace { secret_id, placement }).await? {
            Response::Placed { account, item_id, item_name, notes } => {
                Ok((account, item_id, item_name, notes))
            }
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Sets the item policy `sesa_policy` (`always` = confirm every use, `off` = remove).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn set_item_policy(
        &self,
        item: String,
        confirm: sesa_core::item_policy::ConfirmMode,
    ) -> Result<(AccountId, Uuid, String)> {
        match self.call(Request::SetItemPolicy { item, confirm }).await? {
            Response::ItemPolicy { account, item_id, item_name, .. } => {
                Ok((account, item_id, item_name))
            }
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Discards an inbox secret.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn inbox_discard(&self, secret_id: SecretId) -> Result<()> {
        self.call_ok(Request::InboxDiscard { secret_id }).await
    }

    /// Folders and collections an inbox secret can be placed in.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn placement_options(
        &self,
        account: Option<AccountId>,
    ) -> Result<Vec<AccountPlacements>> {
        match self.call(Request::PlacementOptions { account }).await? {
            Response::Placements { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Asks the daemon to push events and returns the receiver (created before the request, so
    /// no event is missed).
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or refuses the request.
    pub async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        let rx = self.events();
        self.call_ok(Request::Subscribe).await?;
        Ok(rx)
    }
}

/// Answer of [`Client::ssh_agent_info`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SshAgentStatus {
    /// The ssh-agent is enabled in the configuration.
    pub enabled: bool,
    /// The agent socket is being served.
    pub running: bool,
    /// Socket path.
    pub socket: String,
    /// Which keys are exposed.
    pub expose: String,
    /// Keys the agent offers.
    pub identities: Vec<sesa_ipc::proto::SshIdentityInfo>,
}
