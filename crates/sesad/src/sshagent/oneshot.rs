//! One-shot ssh-agent for `ssh_exec` (ADR 0038).
//!
//! `ssh_exec` with a vault key announces its command and key BEFORE the approval of the command
//! (`SshExecAgentOpen`). The daemon then
//!
//! - shows the key to the approver (`PendingKind::*::context`, derived here, never agent text),
//! - serves a temporary ssh-agent socket (private directory, 0600) that lists only that key,
//! - signs only after the approval of exactly that command by exactly that agent was observed
//!   (`note_approval` / `note_decided` in the request handler), at most [`MAX_SIGNS`] times
//!   within [`SIGN_WINDOW`] of the approval, and only for clients whose process chain contains
//!   the requesting client process,
//! - removes the socket when the client closes it, disconnects, or after [`LIFETIME`].
//!
//! The private key never leaves the daemon. Signing needs no second prompt: the approval of the
//! command covers it. The session-bind host-key check of ADR 0012 applies: when ssh binds the
//! session to the destination host key, that key must be known for the resolved host name.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sesa_backend::{BackendStatus, VaultBackend};
use sesa_core::ids::{AccountId, AgentId, RequestId};
use sesa_core::item_ref::{ItemKey, ItemRefInput};
use sesa_core::model::AuditKind;
use sesa_core::selector::FieldSelector;
use sesa_ipc::peer::{PeerCred, ProcessInfo};
use sesa_ipc::proto::{ErrorCode, Response};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::{SshState, keys, known_hosts, wire};
use crate::Inner;
use crate::{bad, err, internal};

/// Hard lifetime of an announced execution.
const LIFETIME: Duration = Duration::from_secs(3600);
/// Signatures are served this long after the approval.
const SIGN_WINDOW: Duration = Duration::from_secs(900);
/// Signatures per execution (ssh signs once per authentication; ProxyJump hops add more).
const MAX_SIGNS: u32 = 16;
/// Announced executions per agent at a time.
const MAX_OPEN_PER_AGENT: usize = 8;
/// Pending approvals remembered for `wait_decision`.
const MAX_PENDING: usize = 256;
/// Longest accepted command string.
const MAX_COMMAND: usize = 8192;

struct VaultKey {
    backend: Arc<dyn VaultBackend>,
    account: AccountId,
    item_id: Uuid,
    name: String,
    fingerprint: String,
    blob: Vec<u8>,
    public_key: String,
}

struct Entry {
    agent_id: AgentId,
    command: String,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    key: Option<Arc<VaultKey>>,
    client_pid: u32,
    approved_at: Option<Instant>,
    signs: u32,
    socket: Option<PathBuf>,
    task: Option<JoinHandle<()>>,
}

/// State of the announced executions (part of [`SshState`]).
#[derive(Default)]
pub(super) struct ExecState {
    entries: HashMap<Uuid, Entry>,
    pending: HashMap<RequestId, (AgentId, String, Instant)>,
}

impl ExecState {
    fn close(&mut self, id: &Uuid) {
        if let Some(e) = self.entries.remove(id) {
            if let Some(t) = e.task {
                t.abort();
            }
            if let Some(s) = e.socket {
                let _ = std::fs::remove_file(s);
            }
        }
    }
}

fn is_ssh_exec_command(c: &str) -> bool {
    c.starts_with("ssh ") && !c.contains('\0')
}

impl SshState {
    fn exec(&self) -> std::sync::MutexGuard<'_, ExecState> {
        self.exec.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The line shown to the approver for an announced `ssh_exec` command.
    pub(crate) fn exec_context(&self, agent: AgentId, command: Option<&str>) -> Option<String> {
        let command = command?;
        if !is_ssh_exec_command(command) {
            return None;
        }
        let st = self.exec();
        let e = st
            .entries
            .values()
            .find(|e| e.agent_id == agent && e.command == command && e.approved_at.is_none())?;
        Some(match &e.key {
            Some(k) => format!(
                "key: {} ({}) from the vault; signs only for this command",
                clean(&k.name),
                k.fingerprint
            ),
            None => "key: local ssh-agent (not from the vault); sesa does not approve the key use"
                .to_owned(),
        })
    }

    fn mark_approved(&self, agent: AgentId, command: &str) {
        let mut st = self.exec();
        if let Some(e) = st
            .entries
            .values_mut()
            .find(|e| e.agent_id == agent && e.command == command && e.approved_at.is_none())
        {
            e.approved_at = Some(Instant::now());
        }
    }

    /// Called with the answer to an `access` / `capture_command` of `agent`: a grant or an
    /// approval of an `ssh <host> <command>` string arms the announced execution.
    pub(crate) fn note_approval(&self, agent: AgentId, command: Option<&str>, r: &Response) {
        let Some(command) = command.filter(|c| is_ssh_exec_command(c)) else {
            return;
        };
        match r {
            Response::AccessGranted { .. } | Response::Ok => self.mark_approved(agent, command),
            Response::AccessPending { request_id } => {
                let mut st = self.exec();
                let now = Instant::now();
                st.pending.retain(|_, (_, _, t)| now - *t < LIFETIME);
                if st.pending.len() < MAX_PENDING {
                    st.pending
                        .insert(*request_id, (agent, command.to_owned(), now));
                }
            }
            _ => {}
        }
    }

    /// Called with the answer to a `wait_decision`.
    pub(crate) fn note_decided(&self, agent: AgentId, request: RequestId, r: &Response) {
        let known = self.exec().pending.get(&request).cloned();
        let Some((a, command, _)) = known else {
            return;
        };
        if a != agent {
            return;
        }
        match r {
            Response::AccessGranted { .. } | Response::Ok => {
                self.exec().pending.remove(&request);
                self.mark_approved(agent, &command);
            }
            Response::AccessPending { .. } => {}
            _ => {
                self.exec().pending.remove(&request);
            }
        }
    }

    /// Stops every announced execution (daemon shutdown).
    pub fn stop_exec(&self) {
        let mut st = self.exec();
        let ids: Vec<Uuid> = st.entries.keys().copied().collect();
        for id in ids {
            st.close(&id);
        }
    }
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(120).collect()
}

impl Inner {
    /// `SshExecAgentOpen`: registers the announced execution and serves its socket.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ssh_exec_open(
        self: &Arc<Self>,
        conn: &Arc<crate::transport::Conn>,
        agent_id: AgentId,
        key: Option<String>,
        command: String,
        hostname: Option<String>,
        port: Option<u16>,
        user: Option<String>,
    ) -> Response {
        if conn.caller.remote || conn.caller.relay.is_some() {
            return err(
                ErrorCode::Unsupported,
                "vault keys for ssh_exec through a relay are not supported yet",
            );
        }
        if !is_ssh_exec_command(&command)
            || command.starts_with("ssh -i ")
            || command.len() > MAX_COMMAND
        {
            return bad("the command must be `ssh <host> <command>` (at most 8 KiB)");
        }
        let vault = match key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            None => None,
            Some(k) => match self.ssh_exec_find_key(k).await {
                Ok(v) => Some(Arc::new(v)),
                Err(r) => return r,
            },
        };
        // the key is part of what is approved and bound by grants
        let command = match &vault {
            Some(k) => format!("ssh -i {} {}", k.fingerprint, &command["ssh ".len()..]),
            None => command,
        };
        let id = Uuid::new_v4();
        let mut socket = None;
        let mut listener = None;
        if vault.is_some() {
            let dir = self
                .daemon_socket
                .parent()
                .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf);
            let path = dir.join(format!("x-{}.sock", &id.simple().to_string()[..12]));
            match crate::transport::bind(&path).await {
                Ok(l) => {
                    socket = Some(path);
                    listener = Some(l);
                }
                Err(e) => return internal(&e),
            }
        }
        {
            let mut st = self.ssh.exec();
            if st
                .entries
                .values()
                .filter(|e| e.agent_id == agent_id)
                .count()
                >= MAX_OPEN_PER_AGENT
            {
                if let Some(s) = &socket {
                    let _ = std::fs::remove_file(s);
                }
                return err(
                    ErrorCode::RateLimited,
                    "too many ssh_exec executions are open at the same time",
                );
            }
            st.entries.insert(
                id,
                Entry {
                    agent_id,
                    command: command.clone(),
                    hostname,
                    port,
                    user,
                    key: vault.clone(),
                    client_pid: conn.caller.pid,
                    approved_at: None,
                    signs: 0,
                    socket: socket.clone(),
                    task: None,
                },
            );
        }
        if let Some(l) = listener {
            let task = tokio::spawn(serve(self.clone(), l, id));
            if let Some(e) = self.ssh.exec().entries.get_mut(&id) {
                e.task = Some(task);
            }
        }
        // The execution ends with the connection that announced it, or after its lifetime.
        let me = self.clone();
        let out = conn.out.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = out.closed() => {}
                () = tokio::time::sleep(LIFETIME) => {}
            }
            me.ssh.exec().close(&id);
        });
        Response::SshExecAgent {
            id: id.to_string(),
            socket,
            fingerprint: vault.as_ref().map(|k| k.fingerprint.clone()),
            key_name: vault.as_ref().map(|k| k.name.clone()),
            public_key: vault.as_ref().map(|k| k.public_key.clone()),
            command: Some(command),
        }
    }

    async fn ssh_exec_find_key(&self, reference: &str) -> Result<VaultKey, Response> {
        let want: ItemRefInput = reference
            .parse()
            .map_err(|_| bad("not a valid item reference"))?;
        let (ids, locked) = self.ssh_identities(None, true).await;
        let mut found: Vec<_> = ids
            .into_iter()
            .map(|(i, _)| i)
            .filter(|i| {
                want.account.as_ref().is_none_or(|a| *a == i.account)
                    && match &want.item {
                        ItemKey::Id(u) => *u == i.summary.id,
                        ItemKey::Name(n) => *n == i.summary.name,
                    }
            })
            .collect();
        match found.len() {
            0 => {
                for a in &locked {
                    self.ssh_unlock_notice(a, "ssh_exec asked for a vault key");
                }
                Err(err(
                    ErrorCode::NotFound,
                    if locked.is_empty() {
                        "no SSH key item matches the reference"
                    } else {
                        "no SSH key item matches (an account is locked: unlock it and retry)"
                    },
                ))
            }
            1 => {
                let i = found.remove(0);
                Ok(VaultKey {
                    backend: i.backend,
                    account: i.account,
                    item_id: i.summary.id,
                    name: i.summary.name,
                    fingerprint: i.info.fingerprint,
                    blob: i.info.blob,
                    public_key: i.info.openssh,
                })
            }
            _ => Err(err(
                ErrorCode::Ambiguous,
                "several SSH key items match; use the item id",
            )),
        }
    }

    pub(crate) fn ssh_exec_close(&self, agent_id: AgentId, id: &str) -> Response {
        let Ok(id) = id.parse::<Uuid>() else {
            return bad("invalid id");
        };
        let mut st = self.ssh.exec();
        if st.entries.get(&id).is_some_and(|e| e.agent_id == agent_id) {
            st.close(&id);
        }
        Response::Ok
    }

    /// Audit record of the end of an `ssh_exec` run.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ssh_exec_done(
        &self,
        agent_id: AgentId,
        caller: &sesa_core::model::CallerContext,
        command: &str,
        hostname: Option<&str>,
        port: Option<u16>,
        user: Option<&str>,
        key: &str,
        exit_code: i32,
        duration_ms: u64,
    ) -> Response {
        let one_line = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        };
        let mut ev = self.ev(AuditKind::SshExec);
        ev.agent_id = Some(agent_id);
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "event=done command={} hostname={} port={} user={} key={} exit={exit_code} duration_ms={duration_ms}",
            one_line(command),
            hostname.map_or("-".to_owned(), one_line),
            port.map_or("-".to_owned(), |p| p.to_string()),
            user.map_or("-".to_owned(), one_line),
            one_line(key),
        ));
        self.audit.record(ev);
        Response::Ok
    }

    fn ssh_exec_audit(&self, id: &Uuid, outcome: &str, host_key_fp: Option<&str>) {
        let st = self.ssh.exec();
        let Some(e) = st.entries.get(id) else {
            return;
        };
        let mut ev = self.ev(AuditKind::SshExec);
        ev.agent_id = Some(e.agent_id);
        ev.item = e.key.as_ref().map(|k| k.name.clone());
        ev.detail = Some(format!(
            "event=sign outcome={outcome} key={} hostname={} port={} user={} hostkey={} command={}",
            e.key.as_ref().map_or("-", |k| k.fingerprint.as_str()),
            e.hostname.as_deref().unwrap_or("-"),
            e.port.map_or("-".to_owned(), |p| p.to_string()),
            e.user.as_deref().unwrap_or("-"),
            host_key_fp.unwrap_or("-"),
            e.command
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>(),
        ));
        drop(st);
        self.audit.record(ev);
    }
}

async fn serve(inner: Arc<Inner>, listener: UnixListener, id: Uuid) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => match PeerCred::from_socket(&stream) {
                Ok(peer) => {
                    tokio::spawn(connection(inner.clone(), stream, peer, id));
                }
                Err(e) => tracing::warn!("ssh_exec agent: peer identification failed: {e}"),
            },
            Err(e) => {
                tracing::warn!("ssh_exec agent: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct Bind {
    session_id: Vec<u8>,
    host_key: Vec<u8>,
    host_key_fp: String,
}

async fn connection(inner: Arc<Inner>, mut stream: UnixStream, peer: PeerCred, id: Uuid) {
    if !crate::hardening::uid_allowed(peer.uid, inner.own_uid) {
        inner.reject_other_uid(&peer, "ssh_exec agent");
        return;
    }
    let (_, chain) = crate::transport::caller_with_chain(&inner, &peer).await;
    let client_pid = inner.ssh.exec().entries.get(&id).map(|e| e.client_pid);
    // Only the process tree of the sesa client that announced the execution may use the socket.
    if client_pid.is_none_or(|p| !chain.iter().any(|c| c.pid == p)) {
        tracing::warn!("ssh_exec agent: connection from outside the client's process tree");
        return;
    }
    let mut binds: Vec<Bind> = Vec::new();
    loop {
        let frame = match wire::read_frame(&mut stream).await {
            Ok(Some(f)) => f,
            _ => return,
        };
        inner.touch_activity();
        let reply = handle(&inner, id, &chain, &mut binds, &frame).await;
        if wire::write_frame(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

async fn handle(
    inner: &Arc<Inner>,
    id: Uuid,
    _chain: &[ProcessInfo],
    binds: &mut Vec<Bind>,
    frame: &[u8],
) -> Vec<u8> {
    let failure = vec![wire::FAILURE];
    let Ok(msg) = wire::parse(frame) else {
        return failure;
    };
    let key = inner
        .ssh
        .exec()
        .entries
        .get(&id)
        .and_then(|e| e.key.clone());
    let Some(key) = key else {
        return failure;
    };
    match msg {
        wire::Message::RequestIdentities => {
            let comment: String = key.name.chars().filter(|c| !c.is_control()).collect();
            wire::identities_answer(&[(key.blob.clone(), comment)])
        }
        wire::Message::SignRequest {
            key_blob,
            data,
            flags,
        } => {
            if key_blob != key.blob {
                inner.ssh_exec_audit(&id, "unknown_key", None);
                return failure;
            }
            match sign(inner, id, &key, binds, &data, flags).await {
                Ok(sig) => wire::sign_response(&sig),
                Err(why) => {
                    tracing::debug!("ssh_exec agent: sign refused: {why}");
                    failure
                }
            }
        }
        wire::Message::Extension { name, body } => match name.as_str() {
            wire::SESSION_BIND => {
                if let Ok(sb) = wire::parse_session_bind(&body)
                    && !sb.is_forwarding
                    && let Some(fp) = keys::verify_bind(&sb.host_key, &sb.session_id, &sb.signature)
                {
                    binds.push(Bind {
                        session_id: sb.session_id,
                        host_key: sb.host_key,
                        host_key_fp: fp,
                    });
                    binds.truncate(16);
                }
                vec![wire::SUCCESS]
            }
            wire::QUERY => wire::query_answer(),
            _ => failure,
        },
        wire::Message::Other(_) => failure,
    }
}

async fn sign(
    inner: &Arc<Inner>,
    id: Uuid,
    key: &VaultKey,
    binds: &[Bind],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, &'static str> {
    // Armed by the approval, within its window, and bounded.
    let hostname = {
        let mut st = inner.ssh.exec();
        let Some(e) = st.entries.get_mut(&id) else {
            return Err("closed");
        };
        let armed = e
            .approved_at
            .is_some_and(|t| Instant::now().saturating_duration_since(t) < SIGN_WINDOW);
        if !armed {
            drop(st);
            inner.ssh_exec_audit(&id, "not_approved", None);
            return Err("the command is not approved");
        }
        if e.signs >= MAX_SIGNS {
            drop(st);
            inner.ssh_exec_audit(&id, "too_many_signatures", None);
            return Err("too many signatures");
        }
        e.signs += 1;
        e.hostname.clone()
    };
    // Session-bind host-key check (ADR 0012): the destination's host key must be known for the
    // resolved name; without a bind (old ssh) StrictHostKeyChecking does the job.
    let mut host_key_fp = None;
    if let wire::DataKind::UserAuth { session_id, .. } = wire::classify(data)
        && let Some(b) = binds.iter().find(|b| b.session_id == session_id)
    {
        host_key_fp = Some(b.host_key_fp.clone());
        if let Some(h) = hostname.as_deref() {
            let cfg = inner.cfg();
            let files = if cfg.ssh_agent.known_hosts.is_empty() {
                known_hosts::default_files()
            } else {
                cfg.ssh_agent.known_hosts.clone()
            };
            if known_hosts::resolve(&files, &b.host_key, &[h.to_owned()]).is_none() {
                inner.ssh_exec_audit(&id, "host_key_unknown", host_key_fp.as_deref());
                return Err("the host key is not known for the destination");
            }
        }
    }
    if key.backend.status().await != BackendStatus::Unlocked {
        inner.ssh_unlock_notice(&key.account, "ssh_exec needs the key");
        inner.ssh_exec_audit(&id, "locked", host_key_fp.as_deref());
        return Err("account is locked");
    }
    let vals = key
        .backend
        .read_fields(key.item_id, &[FieldSelector::SshPrivateKey])
        .await
        .map_err(|_| "cannot read the private key")?;
    let Some((_, secret)) = vals.first() else {
        return Err("cannot read the private key");
    };
    let signature = {
        let pk = keys::parse_private(secrecy::ExposeSecret::expose_secret(secret))
            .map_err(|_| "cannot parse the private key")?;
        if pk.public_key().to_bytes().ok().as_deref() != Some(key.blob.as_slice()) {
            inner.ssh_exec_audit(&id, "key_changed", host_key_fp.as_deref());
            return Err("the key changed in the vault");
        }
        keys::sign(&pk, data, flags).map_err(|_| "signing failed")?
    };
    inner.ssh_exec_audit(&id, "signed", host_key_fp.as_deref());
    Ok(signature)
}
