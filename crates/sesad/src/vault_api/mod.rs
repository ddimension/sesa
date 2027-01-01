//! Vault-compatible read-only API (ADR 0026).
//!
//! Tools that speak `HashiCorp` Vault (Terraform's `vault` provider, the Vault CLI, GitLab
//! `secrets: vault:`, Ansible `community.hashi_vault`) read sesa items through a small subset
//! of the HTTP API: health and seal status, the KV v2 mount `sesa/`, and the token calls
//! (`lookup-self`, `renew-self`, `revoke-self`). The same code serves three transports: a Unix
//! socket (preferred), an opt-in loopback TCP listener, and connections a relay forwards
//! (raw HTTP bytes after the `ClientAuth::VaultApi` hello, see `transport` and `relay`).
//!
//! A Vault token is a short-lived bearer token bound to a paired agent
//! (`Request::VaultToken`); only its hash is kept, in memory. A read is an ordinary access
//! request of that agent: policy, grants, approval, always-confirm, search-scope warning and
//! relay trust limits all apply, with the delivery class `vault_api` (a `HelperInfo` of kind
//! `vault`, shown to the approver). Values go into the HTTP answer and nowhere else.

pub mod http;
pub mod kv;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use secrecy::SecretString;
use serde_json::{Value, json};
use sesa_backend::BackendStatus;
use sesa_core::ids::AgentId;
use sesa_core::item_ref::{ItemKey, ItemRefInput};
use sesa_core::model::{AccessMode, AuditKind, CallerContext};
use sesa_core::token::{AgentToken, TokenHash};
use sesa_ipc::peer::ProcessInfo;
use sesa_ipc::proto::{ErrorCode, HelperInfo, Response as IpcResponse, SecretValue};
use sesa_ipc::transport::LocalListener;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::Inner;
use crate::access::AccessArgs;

use http::{Next, Request, Response};
use kv::Target;

/// Most live tokens of one agent; the oldest is dropped beyond that.
const MAX_TOKENS_PER_AGENT: usize = 16;
/// Longest part of a request path shown to the approver and written to the audit log.
const MAX_SHOWN: usize = 200;

/// A live Vault token (the token itself is never stored).
#[derive(Debug, Clone)]
struct TokenRec {
    /// Agent the token acts for.
    agent_id: AgentId,
    /// Issue time; renewal is capped from here.
    created_at: DateTime<Utc>,
    /// Expiry.
    expires_at: DateTime<Utc>,
    /// Lifetime asked for at creation (also the renewal increment).
    ttl_secs: u64,
    /// Relay host of a token issued behind a relay (`None` = local): it is only accepted on
    /// connections of the same origin.
    origin: Option<String>,
    /// Claims of the OIDC token this token was issued for (workload agents, ADR 0029): every
    /// read through it carries them, and the token never outlives the JWT.
    oidc: Option<sesa_core::oidc::OidcCaller>,
}

/// Running listeners.
struct Listening {
    /// Unix socket path.
    socket: PathBuf,
    /// TCP address, if enabled.
    tcp: Option<SocketAddr>,
    /// Accept loops.
    tasks: Vec<JoinHandle<()>>,
}

/// State of the Vault API in the daemon.
#[derive(Default)]
pub struct VaultState {
    /// Live tokens by hash.
    tokens: Mutex<HashMap<String, TokenRec>>,
    /// Listeners, if enabled.
    listening: Mutex<Option<Listening>>,
}

impl std::fmt::Debug for VaultState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultState").finish_non_exhaustive()
    }
}

impl VaultState {
    /// Path of the Unix socket, if listening.
    pub fn socket(&self) -> Option<PathBuf> {
        self.listening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|l| l.socket.clone())
    }

    /// TCP address, if listening.
    pub fn tcp(&self) -> Option<SocketAddr> {
        self.listening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|l| l.tcp)
    }

    /// Stops the listeners and removes the socket.
    pub fn stop(&self) {
        if let Some(l) =
            self.listening.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            for t in l.tasks {
                t.abort();
            }
            let _ = std::fs::remove_file(&l.socket);
        }
    }

    /// The token map; a poisoned lock is still used.
    fn lock_tokens(&self) -> std::sync::MutexGuard<'_, HashMap<String, TokenRec>> {
        self.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops expired tokens; returns how many are left.
    pub fn prune(&self, now: DateTime<Utc>) -> usize {
        let mut t = self.lock_tokens();
        t.retain(|_, r| r.expires_at > now);
        t.len()
    }

    /// Drops every token of `agent` (the agent was removed).
    pub fn forget_agent(&self, agent: AgentId) {
        self.lock_tokens().retain(|_, r| r.agent_id != agent);
    }
}

/// Per-connection facts.
pub(crate) struct VConn {
    /// Who is calling.
    caller: CallerContext,
    /// Executables of the process chain, innermost first (shown to the approver).
    chain: Vec<String>,
    /// Relay host for a forwarded connection.
    origin: Option<String>,
}

/// Removes control characters and caps the length for display.
fn shown(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_SHOWN).collect()
}

/// Executable names of the process chain.
fn chain_names(chain: &[ProcessInfo]) -> Vec<String> {
    chain
        .iter()
        .take(6)
        .map(|p| {
            p.exe.as_ref().map_or_else(|| format!("pid {}", p.pid), |e| e.display().to_string())
        })
        .collect()
}

/// Executable names of a relay-reported chain.
fn reported_names(caller: &CallerContext) -> Vec<String> {
    caller.relay.as_ref().map_or_default(|r| {
        r.chain
            .iter()
            .take(6)
            .map(|p| p.exe.clone().unwrap_or_else(|| format!("pid {}", p.pid)))
            .collect()
    })
}

// ---------------------------------------------------------------------------------------------
// Tokens

impl Inner {
    /// `Request::VaultToken`: a new token for `agent_id`.
    pub(crate) fn vault_issue_token(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        ttl: Option<u64>,
    ) -> IpcResponse {
        let cfg = self.cfg();
        let Some((token, expires_at, ttl)) = self.vault_mint(agent_id, caller, ttl) else {
            return crate::err(
                ErrorCode::Unavailable,
                "the Vault API is not enabled on the desktop daemon ([vault_api] enabled = true)",
            );
        };
        IpcResponse::VaultToken {
            token: SecretValue::from(SecretString::from(token)),
            expires_at,
            ttl_secs: ttl,
            socket: (!caller.remote).then(|| {
                crate::os::endpoint_name(&cfg.vault_socket(&self.daemon_socket))
                    .display()
                    .to_string()
            }),
        }
    }

    /// Creates a token for `agent_id`: `(token, expires_at, ttl)`, `None` if the API is off.
    /// The lifetime is at most `[vault_api] token_ttl` and, for a workload, at most the
    /// remaining validity of its OIDC token.
    pub(crate) fn vault_mint(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        ttl: Option<u64>,
    ) -> Option<(String, DateTime<Utc>, u64)> {
        let cfg = self.cfg();
        if !cfg.vault_api.enabled {
            return None;
        }
        let max = cfg.vault_api.token_ttl_secs;
        let mut ttl = ttl.unwrap_or(max).clamp(1, max);
        let now = self.clock.now();
        if let Some(o) = &caller.oidc {
            let left = u64::try_from((o.exp - now).num_seconds()).unwrap_or(0);
            ttl = ttl.min(left.max(1));
        }
        let origin = caller.relay.as_ref().filter(|_| caller.remote).map(|r| r.relay_host.clone());
        let token = AgentToken::generate();
        let expires_at = now + Duration::seconds(i64::try_from(ttl).unwrap_or(3600));
        {
            let mut t = self.vault.lock_tokens();
            t.retain(|_, r| r.expires_at > now);
            let mut mine: Vec<(String, DateTime<Utc>)> = t
                .iter()
                .filter(|(_, r)| r.agent_id == agent_id)
                .map(|(k, r)| (k.clone(), r.created_at))
                .collect();
            if mine.len() >= MAX_TOKENS_PER_AGENT {
                mine.sort_by_key(|(_, c)| *c);
                for (k, _) in mine.iter().take(mine.len() + 1 - MAX_TOKENS_PER_AGENT) {
                    t.remove(k);
                }
            }
            t.insert(
                token.hash().as_hex().to_owned(),
                TokenRec {
                    agent_id,
                    created_at: now,
                    expires_at,
                    ttl_secs: ttl,
                    origin,
                    oidc: caller.oidc.clone(),
                },
            );
        }
        let mut ev = self.ev(AuditKind::VaultApiRead);
        ev.agent_id = Some(agent_id);
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!("outcome=token_issued ttl={ttl}"));
        self.audit.record(ev);
        Some((token.expose().to_owned(), expires_at, ttl))
    }

    /// `Request::VaultTokenRevoke`: only the token's own agent can revoke it.
    pub(crate) fn vault_revoke_token(&self, agent_id: AgentId, token: &str) -> IpcResponse {
        let key = TokenHash::of(token).as_hex().to_owned();
        let mut t = self.vault.lock_tokens();
        if t.get(&key).is_some_and(|r| r.agent_id == agent_id) {
            t.remove(&key);
        }
        IpcResponse::Ok
    }

    /// Number of tokens that are valid now (status report).
    pub(crate) fn vault_active_tokens(&self) -> usize {
        self.vault.prune(self.clock.now())
    }

    /// The live token record for the presented token on a connection of `origin`.
    fn vault_lookup(&self, token: &str, origin: Option<&str>) -> Option<(String, TokenRec)> {
        let key = TokenHash::of(token).as_hex().to_owned();
        let rec = self.vault.lock_tokens().get(&key).cloned()?;
        if rec.expires_at <= self.clock.now() || rec.origin.as_deref() != origin {
            return None;
        }
        // The agent must still exist (and be an agent, not a relay record).
        let agent = self.store.agent(rec.agent_id).ok().flatten()?;
        agent.relay.is_none().then_some((key, rec))
    }

    // -----------------------------------------------------------------------------------------
    // Listeners

    /// Starts, restarts or stops the listeners according to the configuration.
    pub(crate) async fn vault_reconcile(self: &Arc<Self>, daemon_socket: &Path) {
        let cfg = self.cfg();
        let want = cfg
            .vault_api
            .enabled
            .then(|| (cfg.vault_socket(daemon_socket), cfg.vault_api.tcp_addr().ok().flatten()));
        let have = {
            let l = self.vault.listening.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            l.as_ref().map(|l| (l.socket.clone(), l.tcp))
        };
        if want == have {
            return;
        }
        self.vault.stop();
        let Some((path, tcp)) = want else {
            tracing::info!("Vault API disabled");
            return;
        };
        let unix = match crate::transport::bind(&path).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("cannot start the Vault API socket {}: {e}", path.display());
                return;
            }
        };
        let mut tasks = vec![tokio::spawn(serve_unix(self.clone(), unix))];
        let mut bound = None;
        if let Some(addr) = tcp {
            match TcpListener::bind(addr).await {
                Ok(l) => {
                    tracing::warn!(%addr, "Vault API TCP listener enabled: any local process can connect, the token is the only protection; prefer the Unix socket");
                    bound = Some(addr);
                    tasks.push(tokio::spawn(serve_tcp(self.clone(), l)));
                }
                Err(e) => tracing::error!("cannot listen on {addr} for the Vault API: {e}"),
            }
        }
        *self.vault.listening.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(Listening { socket: path.clone(), tcp: bound, tasks });
        tracing::info!(socket = %path.display(), "Vault API listening");
    }
}

/// Accepts Vault API connections on the Unix socket; other uids are refused.
async fn serve_unix(inner: Arc<Inner>, listener: LocalListener) {
    loop {
        match listener.accept().await {
            Ok(stream) => match stream.peer_cred() {
                Ok(peer) if crate::hardening::peer_allowed(&peer, inner.own_uid) => {
                    let me = inner.clone();
                    tokio::spawn(async move {
                        let (caller, chain) = crate::transport::caller_with_chain(&me, &peer).await;
                        let conn = VConn { chain: chain_names(&chain), caller, origin: None };
                        serve_stream(me, stream, conn).await;
                    });
                }
                Ok(peer) => inner.reject_other_uid(&peer, "Vault API"),
                Err(e) => tracing::warn!("Vault API: peer identification failed: {e}"),
            },
            Err(e) => {
                tracing::warn!("Vault API: accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Caller of a TCP connection: the process is unknown (no system tells it without scanning all
/// connections, e.g. `/proc/net` on Linux), the approver is told.
pub(crate) fn tcp_conn(inner: &Inner, peer: SocketAddr) -> (CallerContext, Vec<String>) {
    let caller = CallerContext {
        pid: 0,
        uid: inner.own_uid,
        exe: None,
        cwd: None,
        anchor_exe: None,
        anchor_label: Some(format!("tcp {peer} (process unknown)")),
        host: inner.hostname.clone(),
        remote: false,
        relay: None,
        oidc: None,
        container: None,
    };
    (caller, vec![format!("tcp {peer} (process unknown)")])
}

/// Accept loop of the TCP listener; loopback only.
async fn serve_tcp(inner: Arc<Inner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                let (caller, chain) = tcp_conn(&inner, peer);
                let conn = VConn { caller, chain, origin: None };
                tokio::spawn(serve_stream(inner.clone(), stream, conn));
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("Vault API: tcp accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serves one client that a relay forwarded (the hello is done, raw HTTP follows). `caller` is
/// what the relay reported (remote, unverified); the trust level is refreshed per request.
pub(crate) async fn serve_relayed<S>(inner: Arc<Inner>, stream: S, caller: CallerContext)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let origin = caller.relay.as_ref().map(|r| r.relay_host.clone());
    let chain = reported_names(&caller);
    serve_stream(inner, stream, VConn { caller, chain, origin }).await;
}

/// Serves requests of one connection.
async fn serve_stream<S>(inner: Arc<Inner>, stream: S, mut conn: VConn)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);
    loop {
        match http::read_request(&mut rd).await {
            Next::Closed => return,
            Next::Bad(e) => {
                let _ = http::write_response(
                    &mut wr,
                    &Response::error(e.status, e.message),
                    false,
                    true,
                )
                .await;
                return;
            }
            Next::Request(req) => {
                inner.touch_activity();
                if conn.caller.relay.is_some() {
                    inner.refresh_relay_trust(&mut conn.caller, None);
                }
                let head = req.method == "HEAD";
                let mut resp = inner.vault_handle(&conn, &req).await;
                let r = http::write_response(&mut wr, &resp, head, req.close).await;
                zeroize::Zeroize::zeroize(&mut resp.body);
                if r.is_err() || req.close {
                    return;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Routing

/// The 403 for a missing or refused token; gives no reason.
fn denied() -> Response {
    Response::error(403, "permission denied")
}

/// Token from `X-Vault-Token` or the bearer header.
fn auth_token(req: &Request) -> Option<String> {
    if let Some(t) = req.header("x-vault-token").filter(|t| !t.is_empty()) {
        return Some(t.to_owned());
    }
    req.header("authorization")
        .and_then(|a| a.strip_prefix("Bearer ").or_else(|| a.strip_prefix("bearer ")))
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

/// RFC 3339 with nanoseconds.
fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// 200 with a JSON body.
fn json_ok(v: &Value) -> Response {
    Response::json(200, v)
}

impl Inner {
    /// True if any account is unlocked.
    async fn vault_unsealed(&self) -> bool {
        for (_, e) in self.accounts.all() {
            if e.backend.status().await == BackendStatus::Unlocked {
                return true;
            }
        }
        false
    }

    /// Routes one request.
    pub(crate) async fn vault_handle(self: &Arc<Self>, conn: &VConn, req: &Request) -> Response {
        let Some(path) = req.path.strip_prefix("/v1/") else {
            return Response::error(404, "unsupported path (the API lives below /v1/)");
        };
        let path = path.trim_end_matches('/');
        if req.header("x-vault-namespace").is_some_and(|n| !n.is_empty()) {
            return Response::error(400, "namespaces are not supported");
        }
        if req.header("x-vault-wrap-ttl").is_some() {
            return Response::error(400, "response wrapping is not supported");
        }
        let method = req.method.as_str();
        // Unauthenticated, like in Vault.
        match (method, path) {
            ("GET" | "HEAD", "sys/health") => return self.vault_health().await,
            ("GET", "sys/seal-status") => return self.vault_seal_status().await,
            // Logging in is how a client gets a token: unauthenticated like in Vault.
            ("POST" | "PUT", p) if p.starts_with("auth/") && p.ends_with("/login") => {
                return self.vault_jwt_login(conn, p, req).await;
            }
            _ => {}
        }
        let Some(token) = auth_token(req) else {
            return denied();
        };
        let Some((key, rec)) = self.vault_lookup(&token, conn.origin.as_deref()) else {
            return denied();
        };
        // The jobs socket of a CI runner host (ADR 0030) serves tokens of an OIDC login only.
        if rec.oidc.is_none()
            && conn
                .caller
                .relay
                .as_ref()
                .is_some_and(sesa_core::model::RemoteCaller::is_jobs_listener)
        {
            return denied();
        }
        if let Some(rest) = path.strip_prefix("auth/") {
            return self.vault_auth_route(method, rest, &token, &key, &rec, req);
        }
        if let Some(rest) = path.strip_prefix("sys/") {
            return self.vault_sys_route(method, rest);
        }
        let Some((kind, rest)) = kv::split_mount(path) else {
            return Response::error(404, "unsupported path");
        };
        match (method, kind) {
            #[expect(clippy::match_same_arms, reason = "the arms name separate routes")]
            ("GET", "data") => self.vault_read(conn, &rec, rest, &req.query).await,
            ("HEAD", "data") => self.vault_read(conn, &rec, rest, &req.query).await,
            ("GET", "metadata")
                if kv::query_param(&req.query, "list").is_some_and(|l| l == "true") =>
            {
                Response::error(405, "listing is not supported by the sesa Vault API")
            }
            ("GET" | "HEAD", "metadata") => self.vault_metadata(&rec, rest).await,
            ("LIST", _) => Response::error(405, "listing is not supported by the sesa Vault API"),
            (_, "data" | "metadata" | "delete" | "undelete" | "destroy" | "config" | "subkeys") => {
                Response::error(405, "the sesa Vault API is read only")
            }
            _ => Response::error(404, "unsupported path"),
        }
    }

    /// `sys/health`.
    async fn vault_health(&self) -> Response {
        let unsealed = self.vault_unsealed().await;
        let body = json!({
            "initialized": true,
            "sealed": !unsealed,
            "standby": false,
            "performance_standby": false,
            "replication_performance_mode": "disabled",
            "replication_dr_mode": "disabled",
            "server_time_utc": self.clock.now().timestamp(),
            "version": kv::VAULT_VERSION,
            "cluster_name": "sesa",
            "cluster_id": self.desktop_id,
            "sesa_version": self.version,
        });
        Response::json(if unsealed { 200 } else { 503 }, &body)
    }

    /// `sys/seal-status`.
    async fn vault_seal_status(&self) -> Response {
        let unsealed = self.vault_unsealed().await;
        json_ok(&json!({
            "type": "shamir",
            "initialized": true,
            "sealed": !unsealed,
            "t": 1,
            "n": 1,
            "progress": 0,
            "nonce": "",
            "version": kv::VAULT_VERSION,
            "build_date": "",
            "migration": false,
            "cluster_name": "sesa",
            "cluster_id": self.desktop_id,
            "recovery_seal": false,
            "storage_type": "sesa",
        }))
    }

    /// Answers the `sys/` routes that Vault clients probe.
    #[expect(clippy::unused_self, reason = "kept as a method beside the other routes")]
    fn vault_sys_route(&self, method: &str, rest: &str) -> Response {
        match (method, rest) {
            ("GET", "mounts") => {
                let m = json!({ kv::MOUNT: kv::mount_entry() });
                let mut doc = kv::envelope_json(m.clone());
                // Vault answers with the mounts both at the top level and in `data`.
                if let (Some(d), Some(o)) = (m.as_object(), doc.as_object_mut()) {
                    for (k, v) in d {
                        o.insert(k.clone(), v.clone());
                    }
                }
                json_ok(&doc)
            }
            ("GET", r) if r.starts_with("internal/ui/mounts/") || r == "internal/ui/mounts" => {
                let p = r.strip_prefix("internal/ui/mounts").unwrap_or("").trim_start_matches('/');
                if p == "sesa" || p.starts_with("sesa/") {
                    let mut e = kv::mount_entry();
                    e["path"] = json!(kv::MOUNT);
                    json_ok(&kv::envelope_json(e))
                } else {
                    Response::error(404, "no mount for this path")
                }
            }
            ("GET", "internal/ui/mounts/") => Response::error(404, "no mount for this path"),
            _ => Response::error(404, "unsupported path"),
        }
    }

    /// `auth/token/` routes.
    fn vault_auth_route(
        &self,
        method: &str,
        rest: &str,
        token: &str,
        key: &str,
        rec: &TokenRec,
        req: &Request,
    ) -> Response {
        let now = self.clock.now();
        let agent_name = self
            .store
            .agent(rec.agent_id)
            .ok()
            .flatten()
            .map_or_default(|a| shown(&a.display_name));
        let accessor = format!("sesa-{}", &key[..24.min(key.len())]);
        match (method, rest) {
            ("GET", "token/lookup-self") => {
                let ttl = (rec.expires_at - now).num_seconds().max(0);
                json_ok(&kv::envelope_json(json!({
                    "accessor": accessor,
                    "creation_time": rec.created_at.timestamp(),
                    "creation_ttl": rec.ttl_secs,
                    "display_name": format!("sesa-{agent_name}"),
                    "entity_id": "",
                    "expire_time": ts(rec.expires_at),
                    "explicit_max_ttl": 0,
                    "id": "",
                    "issue_time": ts(rec.created_at),
                    "meta": {"agent": agent_name, "agent_id": rec.agent_id.to_string()},
                    "num_uses": 0,
                    "orphan": true,
                    "path": "auth/sesa/token",
                    "policies": ["default"],
                    "renewable": true,
                    "ttl": ttl,
                    "type": "service",
                })))
            }
            ("POST" | "PUT", "token/renew-self") => {
                // Within the agent's lease rules: a lapsed lease needs an approval first.
                let agent = self.store.agent(rec.agent_id).ok().flatten();
                if agent.is_none_or(|a| a.lease_expires_at <= now) {
                    return Response::error(
                        403,
                        "the agent lease expired; renew it (`sesa renew`) or approve a new access",
                    );
                }
                let max = self.cfg().vault_api.token_ttl_secs;
                let want = serde_json::from_slice::<Value>(&req.body)
                    .ok()
                    .and_then(|v| v.get("increment").cloned())
                    .and_then(|i| match i {
                        Value::Number(n) => n.as_u64(),
                        Value::String(s) => sesa_core::duration::parse_secs(&s).ok(),
                        _ => None,
                    })
                    .filter(|n| *n > 0)
                    .unwrap_or(rec.ttl_secs);
                let inc = i64::try_from(want.min(max)).unwrap_or(3600);
                // Never beyond the longest lifetime a token can be created with.
                let cap = rec.created_at
                    + Duration::seconds(
                        i64::try_from(sesa_core::config::MAX_VAULT_TOKEN_TTL_SECS)
                            .unwrap_or(86_400),
                    );
                let mut new_exp =
                    (now + Duration::seconds(inc)).min(cap).max(rec.expires_at.min(cap));
                // A workload's token never outlives its JWT.
                if let Some(o) = &rec.oidc {
                    new_exp = new_exp.min(o.exp.max(rec.expires_at));
                }
                if let Some(r) = self.vault.lock_tokens().get_mut(key) {
                    r.expires_at = new_exp;
                }
                let ttl = (new_exp - now).num_seconds().max(0);
                json_ok(&json!({
                    "request_id": uuid::Uuid::new_v4().to_string(),
                    "lease_id": "",
                    "renewable": false,
                    "lease_duration": 0,
                    "data": null,
                    "wrap_info": null,
                    "warnings": null,
                    "auth": {
                        "client_token": token,
                        "accessor": accessor,
                        "policies": ["default"],
                        "token_policies": ["default"],
                        "metadata": {"agent": agent_name},
                        "lease_duration": ttl,
                        "renewable": true,
                        "entity_id": "",
                        "token_type": "service",
                        "orphan": true,
                        "num_uses": 0,
                    },
                }))
            }
            ("POST" | "PUT", "token/revoke-self") => {
                self.vault.lock_tokens().remove(key);
                Response::empty(204)
            }
            ("POST" | "PUT", "token/create" | "token/create-orphan" | "token/create/") => {
                Response::error(
                    403,
                    "sesa does not create child tokens; set skip_child_token = true in the Terraform vault provider",
                )
            }
            _ => Response::error(404, "unsupported path"),
        }
    }

    // -----------------------------------------------------------------------------------------
    // JWT / OIDC login (ADR 0029)

    /// `POST /v1/auth/jwt/login` and `auth/<issuer>/login` with `{role, jwt}`: `role` names the
    /// configured issuer (on `auth/<issuer>/login` the mount names it). The token is validated,
    /// the workload agent found or created (the first request waits for an approval) and a
    /// Vault token bound to it returned. Never logs the JWT.
    async fn vault_jwt_login(
        self: &Arc<Self>,
        conn: &VConn,
        path: &str,
        req: &Request,
    ) -> Response {
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let Some(jwt) = body.get("jwt").and_then(Value::as_str).filter(|j| !j.is_empty()) else {
            return Response::error(
                400,
                "the login body needs a `jwt` (and a `role` naming the issuer)",
            );
        };
        let role = body.get("role").and_then(Value::as_str).filter(|r| !r.is_empty());
        let mount = path.strip_prefix("auth/").and_then(|p| p.strip_suffix("/login")).unwrap_or("");
        let cfg = self.cfg();
        let name = match (mount, role) {
            ("jwt" | "oidc", Some(r)) => r.to_owned(),
            ("jwt" | "oidc", None) => match cfg.oidc.issuers.as_slice() {
                [only] => only.name.clone(),
                _ => {
                    return Response::error(
                        400,
                        "`role` must name the issuer (several issuers are configured)",
                    );
                }
            },
            (m, Some(r)) if r != m => {
                return Response::error(400, "`role` does not match the issuer of the login path");
            }
            (m, _) => m.to_owned(),
        };
        if cfg.oidc.issuer(&name).is_none() {
            return Response::error(400, "unknown issuer (`role`): see `sesa oidc issuers`");
        }
        if !cfg.vault_api.enabled {
            return Response::error(503, "the Vault API is not enabled");
        }
        let who = match self.oidc_validate(jwt, Some(&name), true).await {
            Ok(w) => w,
            Err(e) => {
                self.oidc_audit("rejected", None, Some(&e), &conn.caller);
                return Response::error(403, &format!("login refused: {e}"));
            }
        };
        let mut caller = conn.caller.clone();
        caller.oidc = Some(who.clone());
        let agent_id = match self.oidc_agent(&who, &caller).await {
            Ok(a) => a,
            Err((code, m)) => {
                self.oidc_audit("denied", Some(&who), None, &caller);
                return Response::error(status_of(code), &m);
            }
        };
        let Some((token, expires_at, ttl)) = self.vault_mint(agent_id, &caller, None) else {
            return Response::error(503, "the Vault API is not enabled");
        };
        self.oidc_audit("ok", Some(&who), None, &caller);
        let accessor = format!("sesa-{}", &TokenHash::of(&token).as_hex()[..24]);
        let _ = expires_at;
        json_ok(&json!({
            "request_id": uuid::Uuid::new_v4().to_string(),
            "lease_id": "",
            "renewable": false,
            "lease_duration": 0,
            "data": null,
            "wrap_info": null,
            "warnings": null,
            "auth": {
                "client_token": token,
                "accessor": accessor,
                "policies": ["default"],
                "token_policies": ["default"],
                "metadata": {"role": who.issuer, "identity": who.identity},
                "lease_duration": ttl,
                "renewable": true,
                "entity_id": "",
                "token_type": "service",
                "orphan": true,
                "num_uses": 0,
            },
        }))
    }

    // -----------------------------------------------------------------------------------------
    // KV

    /// Resolves the target of a path to an item.
    async fn vault_resolve(
        &self,
        target: Target,
    ) -> Result<
        (
            sesa_core::ids::AccountId,
            Arc<dyn sesa_backend::VaultBackend>,
            sesa_backend::ItemSummary,
            sesa_core::item_ref::ItemRef,
        ),
        Response,
    > {
        let input = match target {
            Target::Item(i) => i,
            Target::Secret(sid) => match self.resolve_secret_ref(sid, "").await {
                Ok((input, _)) => input,
                // Not an agent-created secret: a bare item id of the default account.
                Err(IpcResponse::Error { code: ErrorCode::NotFound, .. }) => ItemRefInput {
                    instance: None,
                    account: None,
                    scope: None,
                    item: ItemKey::Id(sid.as_uuid()),
                },
                Err(r) => return Err(map_ipc(&r)),
            },
        };
        self.resolve_item(input).await.map_err(|r| map_ipc(&r))
    }

    /// Reads a secret for a token: resolves the item, checks the access and audits the outcome.
    #[expect(clippy::similar_names, reason = "`resp` and `rest` are the usual names")]
    #[expect(
        clippy::too_many_lines,
        reason = "every check before a value is served stays in one place"
    )]
    async fn vault_read(
        self: &Arc<Self>,
        conn: &VConn,
        rec: &TokenRec,
        rest: &str,
        query: &str,
    ) -> Response {
        let shown_path = shown(&format!("{}data/{}", kv::MOUNT, rest.trim_end_matches('/')));
        let audit = |this: &Self,
                     outcome: &str,
                     item: Option<&str>,
                     grant: Option<sesa_core::ids::GrantId>,
                     fields: &str| {
            let mut ev = this.ev(AuditKind::VaultApiRead);
            ev.agent_id = Some(rec.agent_id);
            ev.grant_id = grant;
            ev.item = item.map(str::to_owned);
            ev.caller = Some(conn.caller.summary());
            ev.detail = Some(format!("outcome={outcome} path={shown_path} fields={fields}"));
            this.audit.record(ev);
        };
        let target = match kv::parse_data_path(rest) {
            Ok(t) => t,
            Err(m) => return Response::error(400, &m),
        };
        // Only version 1 exists.
        if let Some(v) = kv::query_param(query, "version")
            && !matches!(v.as_str(), "" | "0" | "1")
        {
            return Response::error(404, "version not found");
        }
        let only: Option<Vec<String>> = kv::query_param(query, "fields")
            .map(|f| f.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect());
        if only.as_ref().is_some_and(Vec::is_empty) {
            return Response::error(400, "`fields` names no field");
        }
        let (account, _backend, summary, resolved) = match self.vault_resolve(target).await {
            Ok(r) => r,
            Err(resp) => {
                audit(
                    self,
                    if resp.status == 404 { "not_found" } else { "error" },
                    None,
                    None,
                    "-",
                );
                return resp;
            }
        };
        let _ = account;
        let fields = match kv::plan_fields(&summary, only.as_deref()) {
            Ok(f) => f,
            Err(m) => {
                audit(self, "not_found", Some(&summary.name), None, "-");
                return Response::error(404, &m);
            }
        };
        let stable = resolved.stable().unwrap_or_else(|| resolved.to_string());
        let command = format!("vault-api read {stable}");
        let info = HelperInfo {
            helper: sesa_core::credential::HelperKind::Vault,
            op: sesa_core::credential::HelperOp::Get,
            target: shown_path.clone(),
            protocol: None,
            path: None,
            command: command.clone(),
            process_chain: conn.chain.clone(),
        };
        let names = fields.iter().map(|f| f.key.as_str()).collect::<Vec<_>>().join(",");
        let args = AccessArgs {
            item: Some(resolved.to_string()),
            mapping: kv::mapping_string(&fields),
            reason: format!("Vault API read {shown_path}"),
            mode: AccessMode::Exec,
            wait: true,
            command: Some(command),
            dry_run: false,
            grant: None,
            hint: None,
            parts: Vec::new(),
            renders: Vec::new(),
            helper: Some(Box::new(info)),
        };
        // A workload's token carries the claims of the JWT it was issued for (ADR 0029).
        let mut caller = conn.caller.clone();
        caller.oidc = rec.oidc.clone();
        match self.access(rec.agent_id, &caller, args).await {
            IpcResponse::AccessGranted { values, grant_id, .. } => {
                let pairs: Vec<(String, String)> =
                    values.iter().map(|(t, v)| (t.clone(), v.expose().to_owned())).collect();
                let data = kv::build_data(&fields, &pairs, only.as_deref());
                let mut pairs = pairs;
                for (_, v) in &mut pairs {
                    zeroize::Zeroize::zeroize(v);
                }
                audit(self, "read", Some(&summary.name), Some(grant_id), &names);
                Response::json(200, &kv::read_document(data, summary.revision))
            }
            IpcResponse::AccessDenied { reason } => {
                audit(self, "denied", Some(&summary.name), None, &names);
                Response::error(403, &reason)
            }
            IpcResponse::Error { code, message } => {
                audit(self, "error", Some(&summary.name), None, &names);
                Response::error(status_of(code), &message)
            }
            other => {
                tracing::error!(
                    response = other.type_name(),
                    "Vault API: unexpected access answer"
                );
                audit(self, "error", Some(&summary.name), None, &names);
                Response::error(500, "internal error")
            }
        }
    }

    /// Answers a metadata read of a secret.
    #[expect(clippy::similar_names, reason = "`resp` and `rest` are the usual names")]
    async fn vault_metadata(&self, rec: &TokenRec, rest: &str) -> Response {
        let target = match kv::parse_data_path(rest) {
            Ok(t) => t,
            Err(m) => return Response::error(400, &m),
        };
        let (account, _b, summary, _r) = match self.vault_resolve(target).await {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        // Existence is only reported inside the agent's search scope (like `list_items`).
        let allowed = match self.store.agent(rec.agent_id).ok().flatten() {
            Some(a) => self.scope_allowed_ids(&a, &account).await.contains(&summary.id),
            None => false,
        };
        if !allowed {
            return Response::error(404, "");
        }
        json_ok(&kv::metadata_document(summary.revision))
    }
}

/// HTTP status for an error code.
const fn status_of(code: ErrorCode) -> u16 {
    match code {
        ErrorCode::NotFound => 404,
        ErrorCode::BadRequest => 400,
        ErrorCode::Unauthorized | ErrorCode::Forbidden => 403,
        ErrorCode::Locked | ErrorCode::Unavailable => 503,
        _ => 500,
    }
}

/// HTTP answer for a failed daemon-internal response.
fn map_ipc(r: &IpcResponse) -> Response {
    match r {
        IpcResponse::Error { code, message } => {
            let m = if *code == ErrorCode::NotFound { "" } else { message.as_str() };
            Response::error(status_of(*code), m)
        }
        IpcResponse::AccessDenied { reason } => Response::error(403, reason),
        _ => Response::error(500, "internal error"),
    }
}
