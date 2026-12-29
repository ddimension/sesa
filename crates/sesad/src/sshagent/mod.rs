//! ssh-agent served by the daemon (ADR 0012).
//!
//! A second Unix socket speaks the OpenSSH agent protocol (read only: list identities and sign).
//! Identities are the SSH-key items (cipher type 5) of the unlocked accounts; the private key
//! never leaves the daemon. Every signature goes through the normal grant model: a request for
//! the pseudo field `ssh.sign` is evaluated against the grants of the attributed agent and
//! otherwise needs an approval, exactly like a secret access.

mod choose;
pub mod keys;
pub mod known_hosts;
pub mod login;
mod oneshot;
pub mod wire;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sesa_backend::{BackendStatus, ItemKind, ItemSummary, VaultBackend};
use sesa_core::config::SshExpose;
use sesa_core::ids::{AccountId, AgentId, GrantId, RequestId};
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput};
use sesa_core::mapping::Mapping;
use sesa_core::model::{AccessMode, AccessRequest, Agent, AuditKind, CallerContext};
use sesa_core::policy::Decision;
use sesa_core::selector::FieldSelector;
use sesa_ipc::peer::{PeerCred, ProcessInfo};
use sesa_ipc::proto::{Event, Response, SshIdentityInfo, SshSignInfo};
use sesa_ipc::transport::{LocalListener, LocalStream};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::Inner;
use crate::broker::{AccessCtx, Outcome};

use keys::PubInfo;
pub use login::LoginKind;
pub(crate) use oneshot::OpenArgs;
use wire::{DataKind, Message};

/// `Agent::agent_type` of the built-in pseudo identity for ssh clients that match no
/// registered agent.
pub const SSH_CLIENT_TYPE: &str = "ssh-client";
/// Display name of the pseudo identity.
const SSH_CLIENT_NAME: &str = "ssh client";
/// One unlock notice per account and this long.
const NOTICE_INTERVAL: Duration = Duration::from_secs(60);

/// Mapping of every ssh signature request / grant.
#[must_use]
pub fn sign_mapping() -> Mapping {
    "SSH_SIGN=ssh.sign".parse().unwrap_or_else(|_| unreachable!("constant mapping"))
}

/// Makes a value one word of a command string, so it cannot add words.
fn word_or_dash(s: Option<&str>) -> String {
    s.map(|s| {
        s.chars().filter(|c| !c.is_control() && !c.is_whitespace()).take(255).collect::<String>()
    })
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "-".to_owned())
}

/// Command string a remembered grant's `command_pattern` is matched against.
#[must_use]
pub fn sign_command(host: Option<&str>, host_key: Option<&str>) -> String {
    format!("ssh-sign {} {}", word_or_dash(host), word_or_dash(host_key))
}

/// Command string of a signature request on the forward socket of an `ssh_exec` with
/// `forward_agent` (ADR 0038, F1): `ssh-sign-fwd <via> <host> <hostkey>`, `via` being the
/// destination the agent was forwarded to. No pattern or grant for the local `ssh-sign` string
/// covers it, and no `ssh_exec` grant either.
#[must_use]
pub fn forwarded_sign_command(via: &str, host: Option<&str>, host_key: Option<&str>) -> String {
    format!(
        "{} {} {} {}",
        sesa_core::model::FORWARDED_SIGN_VERB,
        word_or_dash(Some(via)),
        word_or_dash(host),
        word_or_dash(host_key)
    )
}

/// The running listener.
struct Listening {
    /// Socket path.
    socket: PathBuf,
    /// Accept loop.
    task: JoinHandle<()>,
}

/// Public key cached per item.
struct CachedKey {
    /// Item revision the key was read at.
    revision: chrono::DateTime<chrono::Utc>,
    /// Public key metadata.
    info: PubInfo,
}

/// ssh-agent state of the daemon.
#[derive(Default)]
pub struct SshState {
    /// Listener, if enabled.
    listening: Mutex<Option<Listening>>,
    /// Public keys by (account, item).
    cache: Mutex<HashMap<(AccountId, Uuid), CachedKey>>,
    /// Last unlock notice per account.
    notices: Mutex<HashMap<AccountId, Instant>>,
    /// Serializes creation of the pseudo agents.
    pub(crate) pseudo: tokio::sync::Mutex<()>,
    /// Announced `ssh_exec` executions and their one-shot sockets (ADR 0038).
    exec: Mutex<oneshot::ExecState>,
    /// The executable that may take the su password of an `ssh-su` execution (default: `sesa`
    /// next to the running daemon; set by [`crate::DaemonOptions::su_client_exe`]).
    pub(crate) su_client: std::sync::OnceLock<PathBuf>,
}

impl std::fmt::Debug for SshState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshState").finish_non_exhaustive()
    }
}

impl SshState {
    /// Path of the listening socket, if any.
    pub fn socket(&self) -> Option<PathBuf> {
        self.listening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|l| l.socket.clone())
    }

    /// Stops the listener and removes the socket.
    pub fn stop(&self) {
        if let Some(l) =
            self.listening.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            l.task.abort();
            let _ = std::fs::remove_file(&l.socket);
        }
    }
}

/// One identity the agent can list and sign with.
struct Identity {
    /// Account holding the key.
    account: AccountId,
    /// Backend to read the private key from.
    backend: Arc<dyn VaultBackend>,
    /// The SSH-key item.
    summary: ItemSummary,
    /// Item reference for grants.
    resolved: ItemRef,
    /// Public key.
    info: PubInfo,
}

/// A verified `session-bind` of this connection.
struct Bind {
    /// SSH session the binding is for.
    session_id: Vec<u8>,
    /// Host key blob.
    host_key: Vec<u8>,
    /// Its fingerprint.
    host_key_fp: String,
    /// The binding was made through agent forwarding.
    forwarded: bool,
}

/// What a connection to the forward socket of an `ssh_exec` execution knows (ADR 0038, F1).
#[derive(Clone)]
struct FwdCtx {
    /// The execution (its entry says whether it is still approved and open).
    exec: Uuid,
    /// The agent the execution belongs to: its scope decides the listed keys and it is the
    /// requesting identity of every signature.
    agent: AgentId,
    /// The destination host the agent was forwarded to.
    via: String,
    /// `via` is verified: the destination's host key was checked by the one-shot session-bind.
    /// Otherwise it is the name the client reported.
    via_verified: bool,
    /// The route to it as text (`bastion -> web1`), when there is one.
    route: Option<String>,
}

/// State of one client connection.
struct Conn {
    /// Who is connected.
    caller: CallerContext,
    /// Process chain of the peer.
    chain: Vec<ProcessInfo>,
    /// Verified session bindings.
    binds: Vec<Bind>,
    /// `Some`: a connection to a forward socket, not to the user's ssh-agent socket.
    fwd: Option<FwdCtx>,
}

impl Conn {
    /// Host name of the relay when this client sits behind one (ADR 0022).
    fn remote_host(&self) -> Option<String> {
        self.caller.relay.as_ref().filter(|_| self.caller.remote).map(|r| r.relay_host.clone())
    }
}

impl Inner {
    /// Starts, restarts or stops the listener according to the configuration.
    pub(crate) async fn ssh_reconcile(self: &Arc<Self>, daemon_socket: &Path) {
        let cfg = self.cfg();
        let want = cfg.ssh_agent.enabled.then(|| cfg.ssh_socket(daemon_socket));
        let have = self.ssh.socket();
        if want == have {
            return;
        }
        self.ssh.stop();
        let Some(path) = want else {
            tracing::info!("ssh-agent disabled");
            return;
        };
        let listener = match crate::transport::bind(&path).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("cannot start the ssh-agent socket {}: {e}", path.display());
                return;
            }
        };
        let me = self.clone();
        let task = tokio::spawn(serve(me, listener));
        *self.ssh.listening.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(Listening { socket: path.clone(), task });
        tracing::info!(socket = %path.display(), "ssh-agent listening");
    }

    // ---------------------------------------------------------------- identities

    /// Public key of an SSH item, cached per item revision.
    async fn ssh_pub(
        &self,
        account: &AccountId,
        backend: &Arc<dyn VaultBackend>,
        it: &ItemSummary,
    ) -> Option<PubInfo> {
        {
            let c = self.ssh.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(k) = c.get(&(account.clone(), it.id))
                && k.revision == it.revision
            {
                return Some(k.info.clone());
            }
        }
        let vals = backend.read_fields(it.id, &[FieldSelector::SshPublicKey]).await.ok()?;
        let text = secrecy::ExposeSecret::expose_secret(&vals.first()?.1);
        let info = keys::parse_public(text).ok()?;
        self.ssh.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(
            (account.clone(), it.id),
            CachedKey { revision: it.revision, info: info.clone() },
        );
        Some(info)
    }

    /// Items with a live ssh signing grant (any agent).
    fn ssh_granted_items(&self) -> std::collections::HashSet<(AccountId, Uuid)> {
        let now = self.clock.now();
        let want = sign_mapping();
        self.store
            .active_grants()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| {
                g.kind == sesa_core::model::GrantKind::Secret
                    && crate::store::is_live(g, now)
                    && g.mapping.covers(&want)
            })
            .filter_map(|g| match g.item.item_ref.item {
                ItemKey::Id(id) => Some((g.item.item_ref.account, id)),
                ItemKey::Name(_) => None,
            })
            .collect()
    }

    /// Identities of the unlocked accounts. `all` ignores the `expose` filter (status view);
    /// the second value tells which exposed identities are currently exposed.
    async fn ssh_identities(
        &self,
        attributed: Option<&Agent>,
        all: bool,
    ) -> (Vec<(Identity, bool)>, Vec<AccountId>) {
        self.ssh_identities_in(attributed, all, None).await
    }

    /// [`Self::ssh_identities`] with an `expose` mode that replaces the configured one. The
    /// forward socket (F1) lists the keys of the agent's search scope whatever `[ssh_agent]
    /// expose` says: that setting is about the user's own ssh clients, and every signature on
    /// the forward socket is approved separately anyway.
    async fn ssh_identities_in(
        &self,
        attributed: Option<&Agent>,
        all: bool,
        mode_override: Option<SshExpose>,
    ) -> (Vec<(Identity, bool)>, Vec<AccountId>) {
        let cfg = self.cfg();
        let mode = mode_override.unwrap_or(cfg.ssh_agent.expose);
        let granted = self.ssh_granted_items();
        let listed: Vec<ItemRefInput> =
            cfg.ssh_agent.keys.iter().filter_map(|k| k.parse().ok()).collect();
        let mut out = Vec::new();
        let mut locked = Vec::new();
        for (id, entry) in self.accounts.all() {
            if entry.backend.status().await != BackendStatus::Unlocked {
                locked.push(id);
                continue;
            }
            let Ok(items) = entry.backend.list_items().await else {
                continue;
            };
            let in_scope = match (mode, attributed) {
                // A registered agent without a search scope sees no keys ("no scope = nothing");
                // only unattributed clients (the user's own ssh) see every key in this mode.
                (SshExpose::AllInScope, Some(a)) if a.scope.is_empty() => {
                    Some(std::collections::HashSet::default())
                }
                (SshExpose::AllInScope, Some(a)) => Some(self.scope_allowed_ids(a, &id).await),
                _ => None,
            };
            for it in items.into_iter().filter(|i| i.kind == ItemKind::SshKey) {
                let exposed = match mode {
                    SshExpose::Granted => granted.contains(&(id.clone(), it.id)),
                    SshExpose::AllInScope => in_scope.as_ref().is_none_or(|s| s.contains(&it.id)),
                    SshExpose::List => listed.iter().any(|r| {
                        r.account.as_ref().is_none_or(|a| *a == id)
                            && match &r.item {
                                ItemKey::Id(u) => *u == it.id,
                                ItemKey::Name(n) => *n == it.name,
                            }
                    }),
                };
                if !exposed && !all {
                    continue;
                }
                let Some(info) = self.ssh_pub(&id, &entry.backend, &it).await else {
                    continue;
                };
                let resolved = ItemRef {
                    instance: entry.instance.id.clone(),
                    account: id.clone(),
                    scope: it.scope.clone(),
                    item: ItemKey::Id(it.id),
                };
                out.push((
                    Identity {
                        account: id.clone(),
                        backend: entry.backend.clone(),
                        summary: it,
                        resolved,
                        info,
                    },
                    exposed,
                ));
            }
        }
        (out, locked)
    }

    /// Emits "unlock needed" at most once per minute and account when a locked account would
    /// have contributed identities.
    pub(crate) fn ssh_unlock_notice(&self, account: &AccountId, why: &str) {
        let mut n = self.ssh.notices.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if n.get(account).is_some_and(|t| now.saturating_duration_since(*t) < NOTICE_INTERVAL) {
            return;
        }
        n.insert(account.clone(), now);
        drop(n);
        let _ = self
            .events
            .send(Event::UnlockNeeded { account: account.clone(), reason: why.to_owned() });
    }

    /// Accounts that are locked and would contribute identities (cached keys or `list` mode).
    fn ssh_notice_locked(&self, locked: &[AccountId], why: &str) {
        let list_mode = self.cfg().ssh_agent.expose == SshExpose::List;
        let cache = self.ssh.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let relevant: Vec<AccountId> = locked
            .iter()
            .filter(|a| list_mode || cache.keys().any(|(acc, _)| acc == *a))
            .cloned()
            .collect();
        drop(cache);
        for a in relevant {
            self.ssh_unlock_notice(&a, why);
        }
    }

    // ---------------------------------------------------------------- attribution

    /// A registered agent whose binding or project matches the caller (the most specific wins).
    fn ssh_registered_agent(&self, caller: &CallerContext) -> Option<Agent> {
        self.registered_agent_for(caller)
    }

    /// The built-in "ssh client" pseudo agent (created on first use; it cannot authenticate
    /// over IPC: no token, no key).
    /// Behind a relay each relay host has its own, host-bound one (`ssh client@<host>`).
    async fn ssh_client_agent(&self, relay_host: Option<&str>) -> Option<Agent> {
        self.pseudo_agent(SSH_CLIENT_TYPE, SSH_CLIENT_NAME, relay_host).await
    }

    // ---------------------------------------------------------------- info

    /// Number of identities the ssh-agent can expose or has (status report).
    pub(crate) async fn ssh_identity_count(self: &Arc<Self>) -> usize {
        self.ssh_identities(None, true).await.0.len()
    }

    /// Answers the ssh-agent status request.
    pub(crate) async fn ssh_agent_info(self: &Arc<Self>) -> Response {
        let cfg = self.cfg();
        let (ids, _) = self.ssh_identities(None, true).await;
        let granted = self.ssh_granted_items();
        let socket = self.ssh.socket().unwrap_or_else(|| cfg.ssh_socket(&self.daemon_socket));
        Response::SshAgentInfo {
            enabled: cfg.ssh_agent.enabled,
            running: self.ssh.socket().is_some(),
            socket: crate::os::endpoint_name(&socket).display().to_string(),
            expose: cfg.ssh_agent.expose.as_str().to_owned(),
            identities: ids
                .into_iter()
                .map(|(i, exposed)| SshIdentityInfo {
                    granted: granted.contains(&(i.account.clone(), i.summary.id)),
                    account: i.account,
                    item_id: i.summary.id,
                    item_name: i.summary.name,
                    key_type: i.info.key_type,
                    fingerprint: i.info.fingerprint,
                    public_key: i.info.openssh,
                    exposed,
                })
                .collect(),
        }
    }

    // ---------------------------------------------------------------- sign

    /// Writes the audit record of a signature request.
    fn ssh_audit(
        &self,
        agent: Option<AgentId>,
        grant: Option<GrantId>,
        item: Option<&str>,
        caller: &CallerContext,
        info: Option<&SshSignInfo>,
        outcome: &str,
    ) {
        let mut ev = self.ev(AuditKind::SshSign);
        ev.agent_id = agent;
        ev.grant_id = grant;
        ev.item = item.map(str::to_owned);
        ev.caller = Some(caller.summary());
        ev.detail = Some(match info {
            Some(i) => format!(
                "outcome={outcome} fingerprint={} host={} hostkey={} kind={}{}{}{}",
                i.fingerprint,
                i.host.as_deref().unwrap_or("-"),
                i.host_key.as_deref().unwrap_or("-"),
                i.data_kind,
                i.namespace.as_deref().map_or_default(|n| format!(" namespace={n}")),
                i.forwarded_via
                    .as_deref()
                    .map_or_default(|v| format!(" forwarded=true via={}", word_or_dash(Some(v)))),
                i.remote.as_deref().map_or_default(|r| format!(
                    " remote={r}{}",
                    if i.host_reported { " host_reported=true" } else { "" }
                ))
            ),
            None => format!("outcome={outcome}"),
        });
        self.audit.record(ev);
    }

    /// Handles one sign request: checks the key, the grant or approval and the binding, then signs.
    #[expect(clippy::too_many_lines, reason = "every check before a signature stays in one place")]
    async fn ssh_sign(
        self: &Arc<Self>,
        conn: &Conn,
        blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, String> {
        let caller = &conn.caller;
        let registered = match &conn.fwd {
            // the forward socket serves the agent of its execution, whoever the local ssh
            // process is attributed to
            Some(f) => {
                self.ssh.forward_gate(&f.exec)?;
                Some(
                    self.store
                        .agent(f.agent)
                        .ok()
                        .flatten()
                        .ok_or_else(|| "agent no longer registered".to_owned())?,
                )
            }
            None => self.ssh_registered_agent(caller),
        };
        let (ids, locked) = self
            .ssh_identities_in(
                registered.as_ref(),
                false,
                conn.fwd.as_ref().map(|_| SshExpose::AllInScope),
            )
            .await;
        let Some((ident, _)) = ids.into_iter().find(|(i, _)| i.info.blob == blob) else {
            self.ssh_notice_locked(&locked, "an ssh client asked for a key");
            self.ssh_audit(None, None, None, caller, None, "unknown_key");
            return Err("unknown or unavailable key".into());
        };
        let kind = wire::classify(data);
        let (host_key, host_key_fp, forwarded) = match &kind {
            DataKind::UserAuth { session_id, .. } => conn
                .binds
                .iter()
                .find(|b| b.session_id == *session_id)
                .map_or((None, None, None), |b| {
                    (Some(b.host_key.clone()), Some(b.host_key_fp.clone()), Some(b.forwarded))
                }),
            _ => (None, None, None),
        };
        let cfg = self.cfg();
        // On the forward socket the local ssh process is the one that carries the forwarded
        // channel: its command line names the forwarding destination, not the host that is
        // logged into from there.
        let cmd_candidates = if conn.fwd.is_some() {
            Vec::new()
        } else {
            conn.chain.first().map_or_default(|p| known_hosts::candidates(&p.cmdline))
        };
        let mut host = host_key.as_ref().and_then(|hk| {
            let files = if cfg.ssh_agent.known_hosts.is_empty() {
                known_hosts::default_files()
            } else {
                cfg.ssh_agent.known_hosts.clone()
            };
            known_hosts::resolve(&files, hk, &cmd_candidates)
        });
        // Behind a relay the desktop's known_hosts rarely knows the destination: the name the
        // remote ssh command line shows (reported by the relay, unverified) is used, labelled.
        let remote = conn.remote_host();
        let mut host_reported = false;
        if remote.is_some()
            && host.is_none()
            && host_key.is_some()
            && let Some(h) = cmd_candidates.iter().find(|c| !c.starts_with('['))
        {
            host = Some(h.clone());
            host_reported = true;
        }
        let command = match &conn.fwd {
            Some(f) => forwarded_sign_command(&f.via, host.as_deref(), host_key_fp.as_deref()),
            None => sign_command(host.as_deref(), host_key_fp.as_deref()),
        };
        let forwarded = if conn.fwd.is_some() { Some(true) } else { forwarded };
        let info = SshSignInfo {
            forwarded_via: conn.fwd.as_ref().map(|f| f.via.clone()),
            forwarded_via_verified: conn.fwd.as_ref().is_some_and(|f| f.via_verified),
            forwarded_route: conn.fwd.as_ref().and_then(|f| f.route.clone()),
            key_name: ident.summary.name.clone(),
            fingerprint: ident.info.fingerprint.clone(),
            key_type: ident.info.key_type.clone(),
            host,
            host_key: host_key_fp,
            forwarded,
            remote: remote.clone(),
            host_reported,
            data_kind: kind.label().to_owned(),
            user: match &kind {
                DataKind::UserAuth { user, .. } => Some(user.clone()),
                _ => None,
            },
            namespace: match &kind {
                DataKind::SshSig { namespace } => Some(namespace.clone()),
                _ => None,
            },
            process_chain: conn
                .chain
                .iter()
                .take(6)
                .map(|p| {
                    p.exe
                        .as_ref()
                        .map_or_else(|| format!("pid {}", p.pid), |e| e.display().to_string())
                })
                .collect(),
            command: command.clone(),
        };

        // Attribution: a registered agent whose binding matches, else the pseudo identity.
        let agent = match registered {
            Some(a) => a,
            None => self
                .ssh_client_agent(remote.as_deref())
                .await
                .ok_or_else(|| "cannot create the ssh client identity".to_owned())?,
        };
        let req = AccessRequest {
            id: RequestId::new(),
            agent_id: agent.id,
            item: ident.resolved.clone().into(),
            mapping: sign_mapping(),
            reason: match &conn.fwd {
                Some(f) => format!("ssh signature ({}) forwarded via {}", kind.label(), f.via),
                None => format!("ssh signature ({})", kind.label()),
            },
            mode: AccessMode::Exec,
            caller: caller.clone(),
            created_at: self.clock.now(),
            command: Some(command),
        };
        let name = ident.summary.name.clone();
        let op = self.op_lock.lock().await;
        let mut agent = self
            .store
            .agent(agent.id)
            .ok()
            .flatten()
            .ok_or_else(|| "agent no longer registered".to_owned())?;
        let now = self.clock.now();
        if crate::attribution::is_pseudo(&agent) {
            // The pseudo identity has no lease of its own.
            sesa_core::policy::renew(&mut agent, now);
            let _ = self.store.put_agent(&agent);
        }
        let grants = self.store.grants_for_agent(agent.id).map_err(|e| e.to_string())?;
        let policy = cfg.policy.clone();
        let mut decision = policy.evaluate(now, true, &agent, &grants, &req, &ident.resolved);
        if let Decision::NeedApproval { why: sesa_core::policy::ApprovalReason::LeaseExpired } =
            decision
        {
            let mut probe = agent.clone();
            sesa_core::policy::renew(&mut probe, now);
            if let d @ Decision::NeedApproval { .. } =
                policy.evaluate(now, true, &probe, &grants, &req, &ident.resolved)
            {
                decision = d;
            }
        }
        // A live grant covers the signature; the item policy or the grant may still ask for a
        // fresh confirmation of this use (I1).
        let mut confirm = None;
        if let Decision::Allow { grant_id } = decision
            && let Some(ci) = self.confirm_needed(&ident.backend, ident.summary.id, grant_id).await
        {
            confirm = Some(ci);
            decision =
                Decision::NeedApproval { why: sesa_core::policy::ApprovalReason::ConfirmUse };
        }
        match decision {
            Decision::Allow { grant_id } => {
                let r = self.ssh_finish(&ident, agent, grant_id, data, flags, &req, &info).await;
                drop(op);
                r
            }
            Decision::Deny { why } => {
                drop(op);
                let text = crate::access::deny_text(why);
                self.ssh_audit(
                    Some(agent.id),
                    None,
                    Some(&name),
                    caller,
                    Some(&info),
                    "denied_by_policy",
                );
                Err(text.to_owned())
            }
            Decision::NeedApproval { why } => {
                drop(op);
                let ctx = AccessCtx {
                    account: ident.account.clone(),
                    item_id: ident.summary.id,
                    resolved: ident.resolved.clone(),
                    display: name.clone(),
                    reprompt: ident.summary.reprompt,
                    dry_run: false,
                    grant: None,
                    req: req.clone(),
                    renders: Vec::new(),
                    ssh: Some(Box::new(info.clone())),
                    helper: None,
                    outside_scope: false,
                    verify: None,
                    confirm,
                    item_hosts: Vec::new(),
                    passkey: None,
                };
                let id = self.submit_access(ctx, why, &agent.display_name);
                self.ssh_after_approval(id, &ident, agent.id, data, flags, &req, &info).await
            }
        }
    }

    /// Signs once the approval is granted.
    #[expect(
        clippy::too_many_arguments,
        reason = "the approved signature request and who asked; one caller"
    )]
    async fn ssh_after_approval(
        self: &Arc<Self>,
        id: RequestId,
        ident: &Identity,
        agent_id: AgentId,
        data: &[u8],
        flags: u32,
        req: &AccessRequest,
        info: &SshSignInfo,
    ) -> Result<Vec<u8>, String> {
        let name = &ident.summary.name;
        let Some(rx) = self.broker.subscribe(id, Some(agent_id)) else {
            return Err("unknown request".into());
        };
        let outcome = crate::broker::wait_outcome(rx).await;
        let grant_id = match outcome {
            Outcome::Denied => {
                self.ssh_audit(Some(agent_id), None, Some(name), &req.caller, Some(info), "denied");
                return Err("denied by approver".into());
            }
            Outcome::TimedOut => {
                self.ssh_audit(
                    Some(agent_id),
                    None,
                    Some(name),
                    &req.caller,
                    Some(info),
                    "timed_out",
                );
                return Err("approval timed out".into());
            }
            Outcome::Approved { grant_id, .. } => grant_id,
        };
        if self.broker.claim(id).is_none() {
            return Err("decision was already delivered".into());
        }
        let _op = self.op_lock.lock().await;
        let agent = self
            .store
            .agent(agent_id)
            .ok()
            .flatten()
            .ok_or_else(|| "agent no longer registered".to_owned())?;
        let now = self.clock.now();
        let gid = if let Some(g) = grant_id {
            match self.store.grant(g) {
                Ok(Some(gr)) if crate::store::is_live(&gr, now) => g,
                _ => return Err("grant is no longer valid".into()),
            }
        } else {
            let grants = self.store.grants_for_agent(agent.id).unwrap_or_default();
            match self.cfg().policy.evaluate(now, true, &agent, &grants, req, &ident.resolved) {
                Decision::Allow { grant_id } => grant_id,
                _ => return Err("not allowed after approval".into()),
            }
        };
        self.ssh_finish(ident, agent, gid, data, flags, req, info).await
    }

    /// Reads the private key, signs, records the use. Caller holds `op_lock`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the signature request, agent and grant of one signing"
    )]
    async fn ssh_finish(
        &self,
        ident: &Identity,
        mut agent: Agent,
        grant_id: GrantId,
        data: &[u8],
        flags: u32,
        req: &AccessRequest,
        info: &SshSignInfo,
    ) -> Result<Vec<u8>, String> {
        let name = &ident.summary.name;
        let agent_id = agent.id;
        let fail = |this: &Self, why: &str| {
            this.ssh_audit(
                Some(agent_id),
                Some(grant_id),
                Some(name),
                &req.caller,
                Some(info),
                why,
            );
            Err::<Vec<u8>, String>(why.to_owned())
        };
        if ident.backend.status().await != BackendStatus::Unlocked {
            self.ssh_unlock_notice(&ident.account, "an ssh client asked to sign");
            return fail(self, "account is locked");
        }
        #[expect(clippy::manual_let_else, reason = "the match stays readable with its error arm")]
        let vals = match ident
            .backend
            .read_fields(ident.summary.id, &[FieldSelector::SshPrivateKey])
            .await
        {
            Ok(v) => v,
            Err(_) => return fail(self, "cannot read the private key"),
        };
        let Some((_, secret)) = vals.first() else {
            return fail(self, "cannot read the private key");
        };
        // Parse, sign and drop in one scope: `PrivateKey` and the vault string zeroize on drop.
        let signature = {
            let key = match keys::parse_private(secrecy::ExposeSecret::expose_secret(secret)) {
                Ok(k) => k,
                Err(e) => return fail(self, &e.to_string()),
            };
            if key.public_key().to_bytes().ok().as_deref() != Some(ident.info.blob.as_slice()) {
                return fail(self, "the key changed in the vault");
            }
            match keys::sign(&key, data, flags) {
                Ok(s) => s,
                Err(e) => return fail(self, &e.to_string()),
            }
        };
        drop(vals);
        let Ok(Some(mut grant)) = self.store.grant(grant_id) else {
            return fail(self, "grant vanished");
        };
        let now = self.clock.now();
        sesa_core::policy::apply_access(&mut agent, &mut grant, now);
        if self.store.put_agent(&agent).and_then(|()| self.store.put_grant(&grant)).is_err() {
            return fail(self, "cannot record the use");
        }
        self.ssh_audit(
            Some(agent.id),
            Some(grant.id),
            Some(name),
            &req.caller,
            Some(info),
            "signed",
        );
        if grant.status == sesa_core::model::GrantStatus::Consumed {
            let _ =
                self.events.send(Event::GrantChanged { grant_id: grant.id, status: grant.status });
        }
        Ok(signature)
    }
}

// -------------------------------------------------------------------- server

/// Accepts ssh-agent connections and serves each in its own task.
async fn serve(inner: Arc<Inner>, listener: LocalListener) {
    loop {
        match listener.accept().await {
            Ok(stream) => match stream.peer_cred() {
                Ok(peer) => {
                    tokio::spawn(connection(inner.clone(), stream, peer));
                }
                Err(e) => tracing::warn!("ssh-agent: peer identification failed: {e}"),
            },
            Err(e) => {
                tracing::warn!("ssh-agent: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serves one connection; peers of another uid are refused.
async fn connection(inner: Arc<Inner>, mut stream: LocalStream, peer: PeerCred) {
    if !crate::hardening::peer_allowed(&peer, inner.own_uid) {
        inner.reject_other_uid(&peer, "ssh-agent");
        return;
    }
    let (caller, chain) = crate::transport::caller_with_chain(&inner, &peer).await;
    run_connection(&inner, &mut stream, caller, chain, None).await;
}

/// Serves one ssh-agent client that a relay forwarded (ADR 0022). `caller` and `chain` are what
/// the relay reported (remote, unverified); the trust level is refreshed for every message.
pub(crate) async fn serve_relayed(
    inner: Arc<Inner>,
    mut stream: LocalStream,
    caller: CallerContext,
    chain: Vec<ProcessInfo>,
) {
    run_connection(&inner, &mut stream, caller, chain, None).await;
}

/// Request loop shared by local and relayed clients.
async fn run_connection(
    inner: &Arc<Inner>,
    stream: &mut LocalStream,
    caller: CallerContext,
    chain: Vec<ProcessInfo>,
    fwd: Option<FwdCtx>,
) {
    let mut conn = Conn { caller, chain, binds: Vec::new(), fwd };
    loop {
        #[expect(clippy::manual_let_else, reason = "the match stays readable with its end arms")]
        let frame = match wire::read_frame(stream).await {
            Ok(Some(f)) => f,
            _ => return,
        };
        inner.touch_activity();
        if conn.caller.relay.is_some() {
            inner.refresh_relay_trust(&mut conn.caller, None);
        }
        let reply = handle(inner, &mut conn, &frame).await;
        if wire::write_frame(stream, &reply).await.is_err() {
            return;
        }
    }
}

/// Answers one agent message.
async fn handle(inner: &Arc<Inner>, conn: &mut Conn, frame: &[u8]) -> Vec<u8> {
    let failure = vec![wire::FAILURE];
    let Ok(msg) = wire::parse(frame) else {
        return failure;
    };
    match msg {
        Message::RequestIdentities => {
            let registered = match &conn.fwd {
                Some(f) => {
                    // only while the execution is approved and open
                    if inner.ssh.forward_armed(&f.exec).is_err() {
                        return failure;
                    }
                    inner.store.agent(f.agent).ok().flatten()
                }
                None => inner.ssh_registered_agent(&conn.caller),
            };
            if conn.fwd.is_some() && registered.is_none() {
                return failure;
            }
            let (ids, locked) = inner
                .ssh_identities_in(
                    registered.as_ref(),
                    false,
                    conn.fwd.as_ref().map(|_| SshExpose::AllInScope),
                )
                .await;
            inner.ssh_notice_locked(&locked, "an ssh client listed its keys");
            let list: Vec<(Vec<u8>, String)> = ids
                .iter()
                .map(|(i, _)| {
                    let comment: String =
                        i.summary.name.chars().filter(|c| !c.is_control()).collect();
                    (i.info.blob.clone(), comment)
                })
                .collect();
            wire::identities_answer(&list)
        }
        Message::SignRequest { key_blob, data, flags } => {
            match inner.ssh_sign(conn, &key_blob, &data, flags).await {
                Ok(sig) => wire::sign_response(&sig),
                Err(e) => {
                    tracing::debug!("ssh-agent: sign refused: {e}");
                    failure
                }
            }
        }
        Message::Extension { name, body } => match name.as_str() {
            wire::SESSION_BIND => {
                // Recorded when well-formed and verifiable; never an error for the client.
                if let Ok(sb) = wire::parse_session_bind(&body)
                    && let Some(fp) = keys::verify_bind(&sb.host_key, &sb.session_id, &sb.signature)
                {
                    conn.binds.push(Bind {
                        session_id: sb.session_id,
                        host_key: sb.host_key,
                        host_key_fp: fp,
                        forwarded: sb.is_forwarding,
                    });
                    conn.binds.truncate(16);
                }
                vec![wire::SUCCESS]
            }
            wire::QUERY => wire::query_answer(),
            _ => failure,
        },
        // Add/remove/lock/unlock: the agent is read only.
        Message::Other(_) => failure,
    }
}
