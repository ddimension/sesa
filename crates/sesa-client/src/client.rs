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

type Pending = HashMap<u64, mpsc::UnboundedSender<Response>>;

#[cfg(unix)]
type ReadHalf = tokio::net::unix::OwnedReadHalf;
#[cfg(unix)]
type OwnedWriteHalf = tokio::net::unix::OwnedWriteHalf;
#[cfg(windows)]
type ReadHalf = tokio::io::ReadHalf<LocalStream>;
#[cfg(windows)]
type OwnedWriteHalf = tokio::io::WriteHalf<LocalStream>;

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

struct Shared {
    wr: tokio::sync::Mutex<OwnedWriteHalf>,
    next: AtomicU64,
    pending: Mutex<Pending>,
    events: broadcast::Sender<Event>,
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

    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Parameters of [`Client::create_secret`].
#[derive(Debug, Clone)]
pub struct CreateSecretParams {
    pub target: SecretTarget,
    pub generate: Option<GenSpec>,
    pub value: Option<SecretValue>,
    /// The value is the output of a command (set by [`crate::exec`]).
    pub captured: bool,
    /// Where a plain `value` came from (stdin, project file); `None` = typed by the agent.
    pub source: Option<SecretSource>,
    pub purpose: String,
    /// `value` is base64 of binary content (attachment targets).
    pub binary: bool,
}

/// An announced `ssh_exec` execution (see [`Client::ssh_exec_open`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExecAgent {
    pub id: String,
    /// Socket for `IdentityAgent`; `None` without a vault key.
    pub socket: Option<std::path::PathBuf>,
    pub fingerprint: Option<String>,
    pub key_name: Option<String>,
    /// OpenSSH public key line.
    pub public_key: Option<String>,
    /// The command string to approve (with `-i <fingerprint>` for a vault key).
    pub command: Option<String>,
    /// sesa-managed known_hosts file for `UserKnownHostsFile` (ADR 0038, X2); `None` from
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
#[allow(clippy::large_enum_variant)]
pub enum SshExecOpen {
    Open(SshExecAgent),
    /// The approver has to choose the key or password login first; repeat the call after the
    /// decision (`request_id`).
    Pending {
        request_id: RequestId,
    },
    Denied {
        reason: String,
    },
}

/// Parameters of [`Client::ssh_exec_open`].
#[derive(Debug, Clone)]
pub struct SshExecOpenParams {
    pub key: Option<String>,
    pub command: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub name: Option<String>,
    pub wait: bool,
    pub local_agent: bool,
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
}

/// Result of a capture-only command approval ([`Client::capture_command_blocking`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureApproval {
    /// Approved once, or covered by a remembered `exec` grant.
    Approved,
    Pending {
        request_id: RequestId,
    },
    Denied {
        reason: String,
    },
}

/// Parameters of a `share_via_send` request (P2.12).
#[derive(Debug, Clone, Default)]
pub struct ShareParams {
    pub item: String,
    pub fields: Vec<String>,
    pub attachment: Option<String>,
    pub recipient_hint: String,
    pub reason: String,
    pub max_access_count: Option<u32>,
    pub expires_in_secs: Option<u64>,
    pub password_protect: bool,
    pub hide_email: Option<bool>,
    pub deliver: Option<SendDeliver>,
    pub wait: bool,
}

/// Result of a `share_via_send` request for the AGENT side.
#[derive(Debug, Clone)]
pub enum ShareOutcome {
    Shared {
        send_id: String,
        /// `Some` only when the daemon delivers the URL to the agent.
        url: Option<SecretString>,
        expires_at: DateTime<Utc>,
        max_access_count: u32,
        password_protected: bool,
        deliver: SendDeliver,
    },
    Pending {
        request_id: RequestId,
    },
    Denied {
        reason: String,
    },
}

/// Approver-side result of approving a send request: URL and password (if any) are for the
/// approver only.
#[derive(Debug, Clone)]
pub struct SendApproved {
    pub send: SendInfo,
    pub url: SecretString,
    pub password: Option<SecretString>,
}

/// Answer of [`Client::create_secret`] (ids only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedSecret {
    pub secret_id: SecretId,
    /// `None` when the daemon creates no automatic grant (`[inbox] auto_grant = "off"`).
    pub grant_id: Option<GrantId>,
    pub selector: String,
    pub item_name: String,
    pub status: SecretStatus,
    pub origin: SecretOrigin,
    /// What the agent has to do without a grant (ADR 0032).
    pub hint: Option<String>,
}

/// Parameters of [`Client::helper_credential`].
pub struct HelperParams {
    pub helper: sesa_ipc::proto::HelperKind,
    pub op: sesa_ipc::proto::HelperOp,
    pub target: String,
    pub protocol: Option<String>,
    pub path: Option<String>,
    pub username: Option<String>,
    pub secret: Option<SecretString>,
    pub import: bool,
}

/// Connection to the daemon. Cheap to clone; all clones share the connection and may issue
/// requests concurrently.
#[derive(Clone)]
pub struct Client {
    shared: Arc<Shared>,
    role: Role,
    daemon_pid: Option<u32>,
    daemon_version: Option<String>,
    mcp_exec: Option<sesa_ipc::proto::McpExecLimits>,
    ssh_exec: sesa_ipc::proto::SshExecSettings,
    exec_shell: Option<String>,
}

/// Responses of one request. Most requests have exactly one; `login_start` streams several.
pub struct ResponseStream {
    id: u64,
    rx: mpsc::UnboundedReceiver<Response>,
    shared: Arc<Shared>,
}

impl ResponseStream {
    /// Next response of this request (raw, including `Response::Error`).
    pub async fn next(&mut self) -> Result<Response> {
        self.rx.recv().await.ok_or(Error::Closed)
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        self.shared.pending().remove(&self.id);
    }
}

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
    pub item: Option<String>,
    pub mapping: String,
    pub grant: Option<GrantId>,
    pub hint: Option<String>,
    pub reason: String,
    pub mode: AccessMode,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessOutcome {
    Granted {
        grant_id: GrantId,
        /// `(target, value)` in mapping order.
        values: Vec<(String, SecretValue)>,
        lease_expires_at: DateTime<Utc>,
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
    Pending {
        request_id: RequestId,
    },
    Denied {
        reason: String,
    },
    /// The grant handle cannot be used (`unknown_grant`, `revoked`, `expired`, `consumed`);
    /// the agent has to request access again.
    GrantRejected {
        code: GrantRejection,
        reason: String,
    },
}

/// Parameters of a `verify_secret` request (ADR 0019).
#[derive(Debug, Clone)]
pub struct VerifyParams {
    pub item: Option<String>,
    pub grant: Option<GrantId>,
    pub field: String,
    pub candidate: SecretValue,
    /// `candidate` is the standard base64 of bytes (attachments).
    pub binary: bool,
    pub source: sesa_ipc::proto::VerifySource,
    pub reason: String,
    pub wait: bool,
}

/// Result of a `verify_secret` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Verified {
        result: sesa_ipc::proto::VerifyResult,
        grant_id: Option<GrantId>,
        item_name: Option<String>,
        secret_id: Option<String>,
    },
    Pending {
        request_id: RequestId,
    },
    Denied {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct DecideParams {
    pub request_id: RequestId,
    pub approve: bool,
    pub duration: GrantDuration,
    pub renew_secs: Option<u64>,
    pub mapping: Option<String>,
    pub bindings: Option<Bindings>,
    pub note: Option<String>,
    pub output_mode: Option<OutputMode>,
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
    pub fn deny(request_id: RequestId) -> Self {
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
    pub query: Option<String>,
    pub kind: Option<String>,
    pub path: Option<String>,
    /// Only items with a login URI matching this URL or host (ADR 0013).
    pub uri: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// One page of search results.
#[derive(Debug, Clone)]
pub struct SearchPage {
    pub items: Vec<sesa_ipc::proto::SearchHit>,
    pub total: usize,
    pub next_cursor: Option<String>,
}

/// Parameters of an approver-created grant (`sesa grants add`).
#[derive(Debug, Clone)]
pub struct CreateGrantParams {
    pub agent_id: AgentId,
    pub item: String,
    pub mapping: String,
    pub reason: Option<String>,
    pub duration: GrantDuration,
    pub output_mode: Option<OutputMode>,
    pub command_pattern: Option<String>,
    pub cwd_prefix: Option<std::path::PathBuf>,
    /// Container binding (ADR 0031).
    pub container: Option<sesa_core::container::ContainerBinding>,
    /// Host binding (relay host, `*` = any); `None` inherits the agent's.
    pub host: Option<String>,
    pub note: Option<String>,
    /// Every use of the grant needs a fresh confirmation (I1).
    pub confirm_each_use: bool,
    /// Claim constraints of a workload agent's grant (ADR 0029).
    pub claims: Vec<sesa_core::oidc::ClaimConstraint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairOutcome {
    Paired {
        agent_id: AgentId,
        /// Bearer token; `None` when the agent was paired with a public key.
        token: Option<SecretValue>,
    },
    Denied {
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
    client: Client,
    stream: ResponseStream,
}

impl LoginStream {
    /// Next prompt `(session, kind)`; ends after `Done` or `Failed`.
    pub async fn next(&mut self) -> Result<(Uuid, LoginPromptKind)> {
        match check(self.stream.next().await?)? {
            Response::LoginPrompt { session, kind } => Ok((session, kind)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// A handle for answering or cancelling from another task (relayed SSO sign-in).
    pub fn client(&self) -> Client {
        self.client.clone()
    }

    /// Answers a master password / TOTP prompt.
    pub async fn input(&self, session: Uuid, value: SecretValue) -> Result<()> {
        self.client.login_input(session, value).await
    }
}

impl Client {
    /// Connects and performs the handshake.
    pub async fn connect(socket: &Path, hello: ClientHello) -> Result<Self> {
        Self::connect_signed(socket, hello, None).await
    }

    /// Connects and performs the handshake; `key` answers an Ed25519 challenge.
    pub async fn connect_signed(
        socket: &Path,
        hello: ClientHello,
        key: Option<&AgentKey>,
    ) -> Result<Self> {
        let stream = LocalStream::connect(socket)
            .await
            .map_err(|source| Error::Connect {
                path: socket.display().to_string(),
                source,
            })?;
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
            HelloReply::Accepted(h) => (
                h.role,
                h.daemon_version,
                h.mcp_exec,
                h.ssh_exec.unwrap_or_default(),
                h.exec_shell,
            ),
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
        Ok(Self {
            shared,
            role,
            daemon_pid,
            daemon_version,
            mcp_exec,
            ssh_exec,
            exec_shell,
        })
    }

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
                ClientAuth::Approver {
                    secret: SecretValue::new(secret.expose_secret()),
                },
            ),
        )
        .await
    }

    /// Connects as a paired agent.
    pub async fn connect_agent(
        socket: &Path,
        token: &SecretString,
        kind: ClientKind,
    ) -> Result<Self> {
        Self::connect(
            socket,
            Self::hello(
                kind,
                ClientAuth::AgentToken {
                    token: SecretValue::new(token.expose_secret()),
                },
            ),
        )
        .await
    }

    /// Connects as a paired agent holding an Ed25519 key (protocol v2 challenge-response).
    pub async fn connect_agent_key(
        socket: &Path,
        key: &AgentKey,
        kind: ClientKind,
    ) -> Result<Self> {
        let agent_id = key.agent_id().ok_or_else(|| {
            Error::Config("the key file has no agent id; run `sesa pair` first".into())
        })?;
        Self::connect_signed(
            socket,
            Self::hello(kind, ClientAuth::Ed25519 { agent_id }),
            Some(key),
        )
        .await
    }

    /// Connects as a CI workload with an OIDC token (ADR 0029). The daemon validates the token
    /// and, the first time, asks an approver before the answer comes: this call can take as
    /// long as an approval.
    pub async fn connect_oidc(socket: &Path, jwt: &SecretString, kind: ClientKind) -> Result<Self> {
        Self::connect(
            socket,
            Self::hello(
                kind,
                ClientAuth::Oidc {
                    jwt: SecretValue::new(jwt.expose_secret()),
                },
            ),
        )
        .await
    }

    /// Connects as a paired agent with whatever credentials were resolved.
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
    pub async fn connect_helper(
        socket: &Path,
        helper: sesa_ipc::proto::HelperKind,
        kind: ClientKind,
    ) -> Result<Self> {
        Self::connect(socket, Self::hello(kind, ClientAuth::Helper { helper })).await
    }

    /// Connects as a not yet paired agent.
    pub async fn connect_pairing(socket: &Path, name: &str, kind: ClientKind) -> Result<Self> {
        Self::connect(
            socket,
            Self::hello(
                kind,
                ClientAuth::Pairing {
                    display_name: name.to_owned(),
                },
            ),
        )
        .await
    }

    /// True once the connection to the daemon is gone.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    pub fn role(&self) -> &Role {
        &self.role
    }

    /// Pid of the daemon, from the peer credentials of this connection.
    pub fn daemon_pid(&self) -> Option<u32> {
        self.daemon_pid
    }

    /// Build version the daemon reported in the handshake (`None` for older daemons).
    /// `[mcp]` exec timeouts the daemon sent with the hello of an MCP client (`None`: older
    /// daemon or another client kind).
    pub fn mcp_exec_limits(&self) -> Option<sesa_ipc::proto::McpExecLimits> {
        self.mcp_exec
    }

    /// `[ssh_exec]` settings the daemon reported in the handshake (defaults for older daemons).
    pub fn ssh_exec_settings(&self) -> sesa_ipc::proto::SshExecSettings {
        self.ssh_exec
    }

    /// `[exec] shell` the daemon accepted when this connection was made (`None`: older daemon,
    /// or a client that runs no commands).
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

    pub fn daemon_version(&self) -> Option<&str> {
        self.daemon_version.as_deref()
    }

    /// Warning text if the daemon's version differs from this client's build, else `None`.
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
    pub fn stop_daemon(&self) -> Result<()> {
        let socket = self.shared.socket.clone();
        // Its own thread and runtime: this function is synchronous and may be called from one.
        let answer = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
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
            Ok(false) => Err(Error::Other(
                "sesad does not take the stop request from this process".into(),
            )),
            #[cfg(windows)]
            Err(e) => Err(e),
        }
    }

    /// Asks the daemon to re-read its configuration ([`Request::ReloadConfig`]); on Unix
    /// `SIGHUP` is the fallback for a daemon that does not know the request or does not take it
    /// from this connection (an older one, a relay). `Ok` once a current daemon has reloaded.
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
            Err(Error::Server {
                code: ErrorCode::Unsupported | ErrorCode::Forbidden,
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    #[cfg(unix)]
    fn required_pid(&self) -> Result<u32> {
        self.daemon_pid
            .ok_or_else(|| Error::Other("daemon pid unknown".into()))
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
    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    /// Sends a request and returns the stream of its responses.
    pub async fn call_stream(&self, body: Request) -> Result<ResponseStream> {
        // Windows: an approver request can make the daemon ask for Windows Hello
        // (`[approver] hello_confirm`, quick unlock, remote links). Its dialog may only come to
        // the front if the foreground process (the terminal or the GUI) allows it.
        #[cfg(windows)]
        if matches!(self.role, Role::Approver)
            && let Some(pid) = self.daemon_pid
        {
            // SAFETY: plain call; it fails harmlessly when this process is not in front.
            unsafe { windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid) };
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
                Request::Hub {
                    hub: hub.clone(),
                    request: Box::new(body),
                }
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
        let stream = ResponseStream {
            id,
            rx,
            shared: self.shared.clone(),
        };
        let mut wr = self.shared.wr.lock().await;
        write_frame(&mut *wr, &RequestEnvelope { id, body }).await?;
        drop(wr);
        Ok(stream)
    }

    /// Sends a request and waits for its (first) response; `error` responses become [`Error::Server`].
    pub async fn call(&self, body: Request) -> Result<Response> {
        let mut s = self.call_stream(body).await?;
        check(s.next().await?)
    }

    async fn call_ok(&self, body: Request) -> Result<()> {
        match self.call(body).await? {
            Response::Ok => Ok(()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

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

    fn verify_outcome(r: Response) -> Result<VerifyOutcome> {
        match check(r)? {
            Response::Verified {
                result,
                grant_id,
                item_name,
                secret_id,
            } => Ok(VerifyOutcome::Verified {
                result,
                grant_id,
                item_name,
                secret_id,
            }),
            Response::AccessPending { request_id } => Ok(VerifyOutcome::Pending { request_id }),
            Response::AccessDenied { reason } => Ok(VerifyOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Compares a candidate with a stored field (covered by a grant, or after a compare-only
    /// approval); with `wait` the daemon holds the answer until decided.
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
    pub async fn verify_blocking(&self, mut p: VerifyParams) -> Result<VerifyOutcome> {
        p.wait = true;
        let mut out = self.verify(p).await?;
        while let VerifyOutcome::Pending { request_id } = out {
            out = Self::verify_outcome(self.call(Request::WaitDecision { request_id }).await?)?;
        }
        Ok(out)
    }

    pub async fn wait_decision(&self, request_id: RequestId) -> Result<AccessOutcome> {
        Self::access_outcome(self.call(Request::WaitDecision { request_id }).await?)
    }

    /// Requests and, if needed, waits for approval (loops over `wait_decision`).
    pub async fn access_blocking(&self, mut p: AccessParams) -> Result<AccessOutcome> {
        p.wait = true;
        let mut out = self.access(p).await?;
        while let AccessOutcome::Pending { request_id } = out {
            out = self.wait_decision(request_id).await?;
        }
        Ok(out)
    }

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
    pub async fn capture_command(
        &self,
        command: String,
        cwd: Option<std::path::PathBuf>,
        captures: Vec<String>,
        reason: String,
        wait: bool,
    ) -> Result<CaptureApproval> {
        Self::capture_outcome(
            self.call(Request::CaptureCommand {
                command,
                cwd,
                captures,
                reason,
                wait,
            })
            .await?,
        )
    }

    /// Like [`Client::capture_command`], waiting for the decision (loops over `wait_decision`).
    pub async fn capture_command_blocking(
        &self,
        command: String,
        cwd: Option<std::path::PathBuf>,
        captures: Vec<String>,
        reason: String,
    ) -> Result<CaptureApproval> {
        let mut out = self
            .capture_command(command, cwd, captures, reason, true)
            .await?;
        while let CaptureApproval::Pending { request_id } = out {
            out = Self::capture_outcome(self.call(Request::WaitDecision { request_id }).await?)?;
        }
        Ok(out)
    }

    /// Announces an `ssh_exec` execution before its approval (ADR 0038). The daemon chooses the
    /// login (explicit `key`, remembered key, `ssh_hosts`, password login, local ssh-agent) and
    /// returns the command string to approve; an ambiguous choice becomes a picker for the
    /// approver (`Pending` unless `wait`).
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
            })
            .await?;
        Ok(match r {
            Response::AccessPending { request_id } => SshExecOpen::Pending { request_id },
            Response::AccessDenied { reason } => SshExecOpen::Denied { reason },
            r => SshExecOpen::Open(Self::exec_agent(r)?),
        })
    }

    /// The vault password of an approved `ssh_exec` execution, once (for `sshpass -e`).
    pub async fn ssh_exec_password(&self, id: String) -> Result<SecretValue> {
        match check(
            self.call(Request::SshExecPassword { id, su: false })
                .await?,
        )? {
            Response::SshExecPassword { password } => Ok(password),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The password of the su user of an approved `ssh-su` execution, once (the client types it
    /// into su's prompt).
    pub async fn ssh_exec_su_password(&self, id: String) -> Result<SecretValue> {
        match check(self.call(Request::SshExecPassword { id, su: true }).await?)? {
            Response::SshExecPassword { password } => Ok(password),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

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
                hops,
                discover,
                route_hint,
                forward_socket,
                shell,
            }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Reports the host keys an approved discovery run saw (J1): known_hosts lines.
    pub async fn ssh_exec_learn(&self, id: String, keys: Vec<String>) -> Result<()> {
        self.call_ok(Request::SshExecLearn { id, keys }).await
    }

    /// Reports the system facts (raw probe output, or why it failed) of the host of an
    /// announced execution (ADR 0038, X2).
    pub async fn host_facts(
        &self,
        id: String,
        output: Option<String>,
        error: Option<String>,
    ) -> Result<()> {
        self.call_ok(Request::HostFacts { id, output, error }).await
    }

    /// `list_hosts` of an agent: the inventory without references, agents or machines.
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
    pub async fn host_forget(&self, host: String) -> Result<()> {
        self.call_ok(Request::HostForget { host }).await
    }

    /// Scans the host again and returns the stored and the current keys; nothing changes.
    pub async fn host_rekey_preview(&self, host: String) -> Result<sesa_ipc::proto::RekeyPreview> {
        match check(
            self.call(Request::HostRekey {
                host,
                confirm: None,
            })
            .await?,
        )? {
            Response::HostRekey { preview } => Ok(preview),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Replaces the stored keys when a fresh scan returns exactly the `confirmed` fingerprints.
    pub async fn host_rekey(&self, host: String, confirmed: Vec<String>) -> Result<()> {
        self.call_ok(Request::HostRekey {
            host,
            confirm: Some(confirmed),
        })
        .await
    }

    /// Opens the pre-approved agent of a facts probe (approvers).
    pub async fn host_probe_open(&self, host: String) -> Result<SshExecAgent> {
        Self::exec_agent(self.call(Request::HostProbeOpen { host }).await?)
    }

    pub async fn host_probe_facts(
        &self,
        id: String,
        output: Option<String>,
        error: Option<String>,
    ) -> Result<()> {
        self.call_ok(Request::HostProbeFacts { id, output, error })
            .await
    }

    pub async fn host_probe_close(&self, id: String) -> Result<()> {
        self.call_ok(Request::HostProbeClose { id }).await
    }

    /// Closes the one-shot agent of an `ssh_exec` execution.
    pub async fn ssh_exec_close(&self, id: String) -> Result<()> {
        match check(self.call(Request::SshExecAgentClose { id }).await?)? {
            Response::Ok => Ok(()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Reports the end of an `ssh_exec` run for the audit log.
    #[allow(clippy::too_many_arguments)]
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
            })
            .await?,
        )? {
            Response::Ok => Ok(()),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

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
                url: url.map(|u| u.into_inner()),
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
    pub async fn share_via_send_blocking(&self, mut p: ShareParams) -> Result<ShareOutcome> {
        p.wait = true;
        let mut out = self.share_via_send(p).await?;
        while let ShareOutcome::Pending { request_id } = out {
            out = Self::share_outcome(self.call(Request::WaitDecision { request_id }).await?)?;
        }
        Ok(out)
    }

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

    pub async fn list_grants(&self) -> Result<Vec<GrantHandle>> {
        match self.call(Request::ListGrants).await? {
            Response::Grants { grants } => Ok(grants),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Returns `(request id, pairing code)`.
    pub async fn pair_start(&self, display_name: &str) -> Result<(RequestId, String)> {
        self.pair_start_with_key(display_name, None).await
    }

    /// Like [`Client::pair_start`]; with `public_key` (base64 Ed25519) the agent is paired
    /// for proof of possession and receives no bearer token.
    pub async fn pair_start_with_key(
        &self,
        display_name: &str,
        public_key: Option<String>,
    ) -> Result<(RequestId, String)> {
        self.pair_start_project(display_name, public_key, None, None)
            .await
    }

    /// Like [`Client::pair_start_with_key`], additionally naming the project root and agent
    /// type (`sesa mcp --agent auto`).
    pub async fn pair_start_project(
        &self,
        display_name: &str,
        public_key: Option<String>,
        project: Option<std::path::PathBuf>,
        agent_type: Option<String>,
    ) -> Result<(RequestId, String)> {
        self.pair_start_scoped(display_name, public_key, project, agent_type, Vec::new())
            .await
    }

    /// Like [`Client::pair_start_project`], additionally proposing a search scope (entry
    /// syntax, see `sesa pair --scope`).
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

    pub async fn pair_wait(&self, request_id: RequestId) -> Result<PairOutcome> {
        match self.call(Request::PairWait { request_id }).await? {
            Response::Paired { agent_id, token } => Ok(PairOutcome::Paired { agent_id, token }),
            Response::AccessDenied { reason } => Ok(PairOutcome::Denied { reason }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    // --- approver role ---

    pub async fn status(&self) -> Result<Vec<AccountStatus>> {
        match self.call(Request::Status).await? {
            Response::Status { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Full status report (approver); `window` selects the counters window (default 24 h).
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
    pub async fn login_start(&self, account: AccountId) -> Result<LoginStream> {
        let stream = self.call_stream(Request::LoginStart { account }).await?;
        Ok(LoginStream {
            client: self.clone(),
            stream,
        })
    }

    pub async fn login_input(&self, session: Uuid, value: SecretValue) -> Result<()> {
        self.call_ok(Request::LoginInput { session, value }).await
    }

    /// Approver class of this connection and the CLI approver session of this terminal
    /// (ADR 0023). Allowed without a session.
    pub async fn approver_presence(&self) -> Result<sesa_ipc::proto::ApproverPresenceInfo> {
        match self.call(Request::ApproverPresence).await? {
            Response::ApproverPresence { info } => Ok(info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Opens a CLI approver session for this terminal after a presence check.
    pub async fn approver_unlock(
        &self,
        method: sesa_core::config::PresenceMethod,
        secret: Option<SecretValue>,
        account: Option<AccountId>,
    ) -> Result<sesa_ipc::proto::ApproverPresenceInfo> {
        match self
            .call(Request::ApproverUnlock {
                method,
                secret,
                account,
            })
            .await?
        {
            Response::ApproverPresence { info } => Ok(info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Ends the CLI approver session of this terminal.
    pub async fn approver_lock(&self) -> Result<sesa_ipc::proto::ApproverPresenceInfo> {
        match self.call(Request::ApproverLock).await? {
            Response::ApproverPresence { info } => Ok(info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The configuration change the daemon holds for confirmation (ADR 0024).
    pub async fn config_pending(&self) -> Result<Option<sesa_ipc::proto::PendingConfigInfo>> {
        match self.call(Request::ConfigPending).await? {
            Response::ConfigPending { pending } => Ok(pending),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The daemon's effective settings, read-only and without secrets (package A1b).
    pub async fn settings_get(&self) -> Result<sesa_ipc::proto::SettingsView> {
        match self.call(Request::SettingsGet).await? {
            Response::Settings { view } => Ok(view),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Accepts or rejects the held configuration change identified by `hash`; returns the
    /// pending change after the decision (ADR 0024).
    pub async fn config_decide(
        &self,
        hash: &str,
        accept: bool,
    ) -> Result<Option<sesa_ipc::proto::PendingConfigInfo>> {
        match self
            .call(Request::ConfigDecide {
                hash: hash.to_owned(),
                accept,
            })
            .await?
        {
            Response::ConfigPending { pending } => Ok(pending),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Rotates the grant signing key of `account` (all accounts if `None`) or, with
    /// `drop_previous`, removes the previous key from the key item (ADR 0039).
    pub async fn grants_rekey(
        &self,
        account: Option<sesa_core::ids::AccountId>,
        drop_previous: bool,
    ) -> Result<sesa_ipc::proto::GrantsRekeyed> {
        match self
            .call(Request::GrantsRekey {
                account,
                drop_previous,
            })
            .await?
        {
            Response::GrantsRekeyed { result } => Ok(result),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Hub mode: restarts the ssh tunnel of a gateway (ADR 0027).
    /// Attached hubs of this desktop and the public key to enroll (ADR 0028).
    pub async fn hub_targets(
        &self,
    ) -> Result<(Option<String>, Vec<sesa_ipc::proto::HubTargetInfo>)> {
        match self.call(Request::HubTargets).await? {
            Response::HubTargets {
                public_key,
                targets,
            } => Ok((public_key, targets)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Self diagnosis of the daemon for `sesa doctor` (no approver session needed).
    pub async fn self_check(&self) -> Result<sesa_ipc::proto::SelfCheckInfo> {
        match self.call(Request::SelfCheck).await? {
            Response::SelfCheck { info } => Ok(*info),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Attaches a hub (the daemon keeps the record and the key; the ssh files are written with
    /// [`crate::hub_attach`]).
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

    pub async fn hub_detach(&self, name: &str) -> Result<()> {
        self.call_ok(Request::HubDetach {
            name: name.to_owned(),
        })
        .await
    }

    /// The stdio links of the daemon to `sesa remote` hosts (ADR 0040 point 9).
    pub async fn remote_links(&self) -> Result<Vec<sesa_ipc::proto::RemoteLinkInfo>> {
        match self.call(Request::RemoteLinks).await? {
            Response::RemoteLinks { links } => Ok(links),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Creates or restarts a stdio link; see [`Request::RemoteLinkSet`].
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

    pub async fn remote_link_remove(&self, name: &str) -> Result<()> {
        self.call_ok(Request::RemoteLinkRemove {
            name: name.to_owned(),
        })
        .await
    }

    pub async fn hub_tunnel_restart(&self, name: &str) -> Result<()> {
        self.call_ok(Request::HubTunnelRestart {
            name: name.to_owned(),
        })
        .await
    }

    pub async fn lock(&self, account: Option<AccountId>) -> Result<()> {
        self.call_ok(Request::Lock { account }).await
    }

    /// Starts the next live update attempt of one or all accounts now.
    pub async fn reconnect(&self, account: Option<AccountId>) -> Result<Vec<ReconnectResult>> {
        match self.call(Request::Reconnect { account }).await? {
            Response::Reconnected { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Aborts a running login (e.g. the wait for approval on the other device).
    pub async fn login_cancel(&self, session: Uuid) -> Result<()> {
        self.call_ok(Request::LoginCancel { session }).await
    }

    /// Enables/disables quick unlock; with a `pin` the key is wrapped now (account unlocked).
    pub async fn set_quick_unlock(
        &self,
        account: AccountId,
        enable: bool,
        method: Option<QuickMethod>,
        pin: Option<SecretValue>,
        lifetime_secs: Option<u64>,
    ) -> Result<()> {
        self.call_ok(Request::SetQuickUnlock {
            account,
            enable,
            method,
            pin,
            lifetime_secs,
        })
        .await
    }

    /// Unlocks a locked account from the key held in memory (PIN, or polkit / fingerprint).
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

    pub async fn list_pending(&self) -> Result<Vec<PendingApproval>> {
        match self.call(Request::ListPending).await? {
            Response::Pending { requests } => Ok(requests),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Starts the deep model review of an open request (approvers); the result arrives in the
    /// `deep` field of the pending request (event `approval_updated`).
    pub async fn review_deep(&self, request_id: RequestId) -> Result<()> {
        self.call_ok(Request::ReviewDeep { request_id }).await
    }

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

    /// Approves a send request with the chosen limits; returns the URL and password for the
    /// approver.
    pub async fn decide_send(
        &self,
        request_id: RequestId,
        decision: SendDecision,
    ) -> Result<SendApproved> {
        match self
            .call(Request::DecideSend {
                request_id,
                decision,
            })
            .await?
        {
            Response::SendCreated {
                send,
                url,
                password,
            } => Ok(SendApproved {
                send,
                url: url.into_inner(),
                password: password.map(|p| p.into_inner()),
            }),
            r => check(r).and_then(|r| Err(Error::Unexpected(r.type_name()))),
        }
    }

    /// Sends created through sesa (newest first).
    pub async fn list_sends(&self) -> Result<Vec<SendInfo>> {
        match self.call(Request::ListSends).await? {
            Response::Sends { sends } => Ok(sends),
            r => check(r).and_then(|r| Err(Error::Unexpected(r.type_name()))),
        }
    }

    /// Deletes a Send on the server.
    pub async fn revoke_send(&self, id: &str) -> Result<()> {
        self.call_ok(Request::RevokeSend { id: id.to_owned() })
            .await
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentInfo>> {
        match self.call(Request::ListAgents).await? {
            Response::Agents { agents } => Ok(agents),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Changes the trust level of a paired relay (ADR 0018).
    pub async fn set_relay_trust(
        &self,
        agent_id: AgentId,
        trust: sesa_core::model::RelayTrust,
    ) -> Result<()> {
        self.call_ok(Request::SetRelayTrust { agent_id, trust })
            .await
    }

    /// Sets or clears (`None` = inherit) the trust override of an agent for requests through a
    /// relay (ADR 0033).
    pub async fn set_remote_trust(
        &self,
        agent_id: AgentId,
        trust: Option<sesa_core::model::RelayTrust>,
    ) -> Result<()> {
        self.call_ok(Request::SetRemoteTrust { agent_id, trust })
            .await
    }

    /// `(desktop id, name)` of the daemon behind this connection (pairing role, ADR 0018).
    pub async fn desktop_info(&self) -> Result<(String, String)> {
        match self.call(Request::DesktopInfo).await? {
            Response::Desktop {
                desktop_id, name, ..
            } => Ok((desktop_id, name)),
            r => check(r).and_then(|r| Err(Error::Unexpected(r.type_name()))),
        }
    }

    pub async fn remove_agent(&self, agent_id: AgentId) -> Result<()> {
        self.call_ok(Request::RemoveAgent { agent_id }).await
    }

    pub async fn set_renew_interval(&self, agent_id: AgentId, renew_secs: u64) -> Result<()> {
        self.call_ok(Request::SetRenewInterval {
            agent_id,
            renew_secs,
        })
        .await
    }

    pub async fn list_all_grants(&self) -> Result<Vec<Grant>> {
        match self.call(Request::ListAllGrants).await? {
            Response::AllGrants { grants } => Ok(grants),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    pub async fn revoke(&self, grant_id: GrantId) -> Result<()> {
        self.revoke_checked(grant_id).await.map(|_| ())
    }

    /// Revokes a grant. If the row did not verify (never served), the daemon deletes it and
    /// the answer says what it was (ADR 0039).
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
    pub async fn update_grant(&self, grant_id: GrantId, changes: GrantChanges) -> Result<Grant> {
        match self
            .call(Request::UpdateGrant { grant_id, changes })
            .await?
        {
            Response::GrantUpdated { grant } => Ok(*grant),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Creates a grant for an agent without a request; returns the new grant.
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

    pub async fn list_items(&self, account: Option<AccountId>) -> Result<Vec<ListedItem>> {
        self.list_items_scoped(account, None).await
    }

    /// Like [`Client::list_items`]; with `scope_of` only items inside that agent's search scope.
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
            Response::SearchResults {
                items,
                total,
                next_cursor,
            } => Ok(SearchPage {
                items,
                total,
                next_cursor,
            }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// State of the ssh-agent and its identities (approver).
    pub async fn ssh_agent_info(&self) -> Result<SshAgentStatus> {
        match self.call(Request::SshAgentInfo).await? {
            Response::SshAgentInfo {
                enabled,
                running,
                socket,
                expose,
                identities,
            } => Ok(SshAgentStatus {
                enabled,
                running,
                socket,
                expose,
                identities,
            }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    pub async fn scope_catalog(&self) -> Result<Vec<sesa_ipc::proto::CatalogAccount>> {
        match self.call(Request::ScopeCatalog).await? {
            Response::ScopeCatalog { accounts } => Ok(accounts),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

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
    pub async fn scope_resolve(
        &self,
        spec: &str,
        this_level_only: bool,
    ) -> Result<sesa_ipc::proto::ScopeEntryInfo> {
        match self
            .call(Request::ScopeResolve {
                spec: spec.to_owned(),
                this_level_only,
            })
            .await?
        {
            Response::ScopeResolved { entry } => Ok(entry),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Sets the scope entries and/or options of an agent (`None` = unchanged).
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

    pub async fn audit_tail(&self, n: usize) -> Result<Vec<AuditEvent>> {
        match self.call(Request::AuditTail { n }).await? {
            Response::Audit { events } => Ok(events),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    // --- agent-created secrets and inbox (P2.7a) ---

    /// Creates a secret (no approval). Exactly one of `generate` / `value`. The answer carries
    /// ids only, never the value.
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
            } => Ok(CreatedSecret {
                secret_id,
                grant_id,
                selector,
                item_name,
                status,
                origin,
                hint,
            }),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// The agent's own secrets (metadata only).
    pub async fn list_secrets(&self) -> Result<Vec<SecretInfo>> {
        match self.call(Request::ListSecrets).await? {
            Response::Secrets { secrets } => Ok(secrets),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    pub async fn inbox_list(&self) -> Result<Vec<InboxEntry>> {
        match self.call(Request::InboxList).await? {
            Response::Inbox { entries } => Ok(entries),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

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
    pub async fn inbox_place_notes(
        &self,
        secret_id: SecretId,
        placement: Placement,
    ) -> Result<(AccountId, Uuid, String, Vec<String>)> {
        match self
            .call(Request::InboxPlace {
                secret_id,
                placement,
            })
            .await?
        {
            Response::Placed {
                account,
                item_id,
                item_name,
                notes,
            } => Ok((account, item_id, item_name, notes)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    /// Sets the item policy `sesa_policy` (`always` = confirm every use, `off` = remove).
    pub async fn set_item_policy(
        &self,
        item: String,
        confirm: sesa_core::item_policy::ConfirmMode,
    ) -> Result<(AccountId, Uuid, String)> {
        match self.call(Request::SetItemPolicy { item, confirm }).await? {
            Response::ItemPolicy {
                account,
                item_id,
                item_name,
                ..
            } => Ok((account, item_id, item_name)),
            r => Err(Error::Unexpected(r.type_name())),
        }
    }

    pub async fn inbox_discard(&self, secret_id: SecretId) -> Result<()> {
        self.call_ok(Request::InboxDiscard { secret_id }).await
    }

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
    pub async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        let rx = self.events();
        self.call_ok(Request::Subscribe).await?;
        Ok(rx)
    }
}

/// Answer of [`Client::ssh_agent_info`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SshAgentStatus {
    pub enabled: bool,
    pub running: bool,
    pub socket: String,
    pub expose: String,
    pub identities: Vec<sesa_ipc::proto::SshIdentityInfo>,
}
