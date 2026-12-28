//! Docker / git credential helpers (ADR 0017).
//!
//! The helper binaries are short-lived clients on the daemon socket. The daemon resolves the
//! item (configured entry, else URI matching), runs the normal access flow (policy, grants,
//! approval) and answers with the value only to the helper, which writes it to the pipe of the
//! docker / git process. Values are never logged or audited.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sesa_core::credential::{CredField, HelperKind, HelperOp, docker_uri, normalize_server};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::ItemKey;
use sesa_core::model::{AccessMode, Agent, AuditKind, CallerContext};
use sesa_core::secret::{NewItemKind, NewItemSpec, SecretOrigin, SecretTarget, UriMatch, UriSpec};
use sesa_core::selector::FieldSelector;
use sesa_core::uri_match::{UriQuery, parse_uri_ref};
use sesa_ipc::proto::{
    ErrorCode, HelperInfo, HelperListEntry, HelperOutcome, Response, Role, SecretValue,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::access::{AccessArgs, UriResolution};
use crate::{Inner, bad, err};

/// How long a served credential is remembered (in memory, as a hash) so that the `store` call
/// that docker / git send after a successful authentication is recognised.
const SERVED_TTL: Duration = Duration::from_mins(30);
/// Remembered credentials per target.
const SERVED_PER_TARGET: usize = 16;

/// Served hashes by helper and server, with their time.
type ServedMap = HashMap<(HelperKind, String), Vec<(Instant, [u8; 32])>>;

/// In-memory state of the credential helpers: hashes of recently served credentials.
#[derive(Default)]
pub struct HelperState {
    /// Hashes by target.
    served: Mutex<ServedMap>,
}

impl std::fmt::Debug for HelperState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperState").finish_non_exhaustive()
    }
}

/// SHA-256 of user and secret, NUL-separated.
fn cred_hash(username: &str, secret: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update([0]);
    h.update(secret.as_bytes());
    h.finalize().into()
}

impl HelperState {
    /// Records a served credential.
    fn remember(&self, kind: HelperKind, server: &str, username: &str, secret: &str) {
        let mut m = self.served.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let v = m.entry((kind, server.to_owned())).or_default();
        let now = Instant::now();
        v.retain(|(t, _)| now.saturating_duration_since(*t) < SERVED_TTL);
        let h = cred_hash(username, secret);
        v.retain(|(_, x)| *x != h);
        v.push((now, h));
        if v.len() > SERVED_PER_TARGET {
            v.remove(0);
        }
    }

    /// Whether this credential was served within [`SERVED_TTL`].
    fn was_served(&self, kind: HelperKind, server: &str, username: &str, secret: &str) -> bool {
        let m = self.served.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let h = cred_hash(username, secret);
        m.get(&(kind, server.to_owned())).is_some_and(|v| {
            v.iter().any(|(t, x)| now.saturating_duration_since(*t) < SERVED_TTL && *x == h)
        })
    }
}

/// Parameters of a `helper_credential` request.
pub struct HelperRequest {
    /// Calling helper: Docker, git or the Vault API.
    pub helper: HelperKind,
    /// `get`, `store`, `erase` or `list`.
    pub op: HelperOp,
    /// Registry or host.
    pub target: String,
    /// URL scheme given by git.
    pub protocol: Option<String>,
    /// URL path given by git.
    pub path: Option<String>,
    /// User name given by the caller.
    pub username: Option<String>,
    /// Credential to store.
    pub secret: Option<SecretValue>,
    /// Explicit import: always stored.
    pub import: bool,
}

impl std::fmt::Debug for HelperRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperRequest")
            .field("helper", &self.helper)
            .field("op", &self.op)
            .field("import", &self.import)
            .finish_non_exhaustive()
    }
}

/// Removes control characters and whitespace and limits the length (command strings).
fn clean_token(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control() && !c.is_whitespace()).take(max).collect()
}

/// `docker-credential get <registry>` / `git-credential get <protocol>://<host>[/<path>]`.
#[must_use]
pub fn helper_command(
    kind: HelperKind,
    op: HelperOp,
    server: &str,
    protocol: Option<&str>,
    path: Option<&str>,
) -> String {
    let target = match kind {
        HelperKind::Docker => server.to_owned(),
        HelperKind::Git | HelperKind::Vault => {
            let mut t = format!("{}://{server}", protocol.unwrap_or("https"));
            if let Some(p) = path.filter(|p| !p.is_empty()) {
                t.push('/');
                t.push_str(clean_token(p.trim_start_matches('/'), 200).as_str());
            }
            t
        }
    };
    format!("{}-credential {} {}", kind.as_str(), op, clean_token(&target, 300))
}

/// How the item of a request is found and which fields are used.
struct Plan {
    /// Item reference passed to the access flow (`uri:...` or a configured reference).
    item: String,
    /// `USERNAME=<sel>,SECRET=<sel>` or just `SECRET=<sel>` for a literal username.
    mapping: String,
    /// Literal username of the configured entry.
    literal_username: Option<String>,
    /// The item comes from a configured entry (errors are reported, not hidden as "not found").
    explicit: bool,
}

/// Mapping text and literal user name of the configured fields.
fn plan_fields(
    username: Option<&str>,
    secret: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let user = CredField::parse(username.unwrap_or("username")).map_err(|e| e.0)?;
    let sec = match CredField::parse(secret.unwrap_or("password")).map_err(|e| e.0)? {
        CredField::Selector(s) => s,
        CredField::Literal(_) => return Err("`secret` must be a field selector".into()),
    };
    Ok(match user {
        CredField::Selector(s) => (format!("USERNAME={s},SECRET={sec}"), None),
        CredField::Literal(l) => (format!("SECRET={sec}"), Some(l)),
    })
}

/// Effective plan for a get request.
fn make_plan(
    inner: &Inner,
    kind: HelperKind,
    server: &str,
    protocol: &str,
    path: Option<&str>,
) -> Result<Plan, String> {
    let cfg = inner.cfg();
    let entry = match kind {
        HelperKind::Docker => cfg
            .credential_helpers
            .docker_entry(server)
            .map(|e| (e.item.clone(), e.username.clone(), e.secret.clone())),
        HelperKind::Git | HelperKind::Vault => cfg
            .credential_helpers
            .git_entry(server, path)
            .map(|e| (e.item.clone(), e.username.clone(), e.secret.clone())),
    };
    if let Some((item, u, s)) = entry {
        let (mapping, literal_username) = plan_fields(u.as_deref(), s.as_deref())?;
        return Ok(Plan { item, mapping, literal_username, explicit: true });
    }
    let (mapping, _) = plan_fields(None, None)?;
    let url = match kind {
        HelperKind::Docker => docker_uri(server).map_err(|e| e.0)?,
        HelperKind::Git | HelperKind::Vault => {
            let mut u = format!("{protocol}://{server}");
            if let Some(p) = path.filter(|p| !p.is_empty()) {
                u.push('/');
                u.push_str(p.trim_start_matches('/'));
            }
            u
        }
    };
    Ok(Plan { item: format!("uri:{url}"), mapping, literal_username: None, explicit: false })
}

impl Inner {
    /// Entry point of `Request::HelperCredential`.
    pub(crate) async fn helper_credential(
        self: &Arc<Self>,
        role: &Role,
        caller: &CallerContext,
        r: HelperRequest,
    ) -> Response {
        if r.helper == HelperKind::Vault {
            return bad("the Vault API is not a credential helper");
        }
        self.helper_dispatch(role, caller, &r).await
    }

    /// Attributes the caller to an agent.
    async fn helper_agent(
        &self,
        role: &Role,
        caller: &CallerContext,
        kind: HelperKind,
    ) -> Option<Agent> {
        let mut agent = match role {
            Role::Agent { agent_id } => self.store.agent(*agent_id).ok().flatten()?,
            _ => match self.registered_agent_for(caller) {
                Some(a) => a,
                None => self.pseudo_agent(kind.pseudo_type(), kind.pseudo_name(), None).await?,
            },
        };
        if crate::attribution::is_pseudo(&agent) {
            // Pseudo agents have no lease of their own: refresh it on every request.
            sesa_core::policy::renew(&mut agent, self.clock.now());
            let _ = self.store.put_agent(&agent);
        }
        Some(agent)
    }

    /// Audits a helper operation without values.
    #[allow(clippy::too_many_arguments)]
    fn helper_audit(
        &self,
        r: &HelperRequest,
        server: &str,
        agent: Option<&Agent>,
        caller: &CallerContext,
        item: Option<&str>,
        outcome: &str,
    ) {
        let mut ev = self.ev(AuditKind::CredentialHelper);
        ev.agent_id = agent.map(|a| a.id);
        ev.item = item.map(str::to_owned);
        ev.caller = Some(caller.summary());
        // Never values; the target is the host only (no path, no user info).
        ev.detail = Some(format!(
            "helper={} op={} target={} outcome={outcome}",
            r.helper,
            r.op,
            clean_token(server, 255)
        ));
        self.audit.record(ev);
    }

    /// Error response when no account is unlocked (and the unlock notice), else `None`.
    async fn helper_locked(&self) -> Option<Response> {
        let mut locked: Vec<AccountId> = Vec::new();
        for (id, e) in self.accounts.all() {
            if e.backend.status().await == sesa_backend::BackendStatus::Unlocked {
                return None;
            }
            locked.push(id);
        }
        for a in &locked {
            self.ssh_unlock_notice(a, "a credential helper asked for a credential");
        }
        Some(err(ErrorCode::Locked, "account locked \u{2013} run \"sesa unlock\""))
    }

    /// Runs the operation of a request.
    async fn helper_dispatch(
        self: &Arc<Self>,
        role: &Role,
        caller: &CallerContext,
        r: &HelperRequest,
    ) -> Response {
        let cfg = self.cfg();
        let kind = r.helper;
        // --- target ---
        let (server, protocol) = if r.op == HelperOp::List {
            (String::new(), "https".to_owned())
        } else {
            let server = match normalize_server(&r.target) {
                Ok(s) => s,
                Err(e) => return bad(format!("invalid {kind} target: {e}")),
            };
            let protocol = r.protocol.clone().unwrap_or_else(|| "https".to_owned());
            (server, protocol)
        };
        let not_served = kind == HelperKind::Git
            && protocol != "https"
            && !(protocol == "http" && cfg.credential_helpers.allow_http);
        let Some(agent) = self.helper_agent(role, caller, kind).await else {
            return err(ErrorCode::Internal, "cannot attribute the request");
        };
        let mk = |outcome| Response::Helper {
            outcome,
            server: server.clone(),
            username: None,
            secret: None,
            item_name: None,
            list: Vec::new(),
        };
        match r.op {
            HelperOp::Erase => {
                // Never deletes anything in the vault.
                self.helper_audit(r, &server, Some(&agent), caller, None, "erased");
                mk(HelperOutcome::Erased)
            }
            HelperOp::List => {
                let list = self.helper_list(&agent, kind).await;
                self.helper_audit(
                    r,
                    "",
                    Some(&agent),
                    caller,
                    None,
                    &format!("listed:{}", list.len()),
                );
                Response::Helper {
                    outcome: HelperOutcome::Listed,
                    server,
                    username: None,
                    secret: None,
                    item_name: None,
                    list,
                }
            }
            HelperOp::Get => {
                if not_served {
                    self.helper_audit(
                        r,
                        &server,
                        Some(&agent),
                        caller,
                        None,
                        "protocol_not_served",
                    );
                    return mk(HelperOutcome::NotFound);
                }
                if let Some(l) = self.helper_locked().await {
                    self.helper_audit(r, &server, Some(&agent), caller, None, "locked");
                    return l;
                }
                self.touch_activity();
                self.helper_get(&agent, caller, r, &server, &protocol).await
            }
            HelperOp::Store => {
                if not_served {
                    self.helper_audit(
                        r,
                        &server,
                        Some(&agent),
                        caller,
                        None,
                        "protocol_not_served",
                    );
                    return mk(HelperOutcome::Unchanged);
                }
                self.helper_store(&agent, caller, r, &server, &protocol).await
            }
        }
    }

    // ------------------------------------------------------------------ get

    /// Serves `get` through the access flow.
    #[expect(clippy::too_many_lines, reason = "linear get flow")]
    async fn helper_get(
        self: &Arc<Self>,
        agent: &Agent,
        caller: &CallerContext,
        r: &HelperRequest,
        server: &str,
        protocol: &str,
    ) -> Response {
        let kind = r.helper;
        let path = r.path.as_deref().map(|p| p.trim_start_matches('/'));
        let plan = match make_plan(self, kind, server, protocol, path) {
            Ok(p) => p,
            Err(e) => {
                self.helper_audit(r, server, Some(agent), caller, None, "config_error");
                return bad(format!("credential helper configuration: {e}"));
            }
        };
        let mut item = plan.item.clone();
        // A user name given by git restricts the URI candidates to items with that user.
        if !plan.explicit
            && let Some(want) = r.username.as_deref().filter(|u| !u.is_empty())
            && let Some(Ok(q)) = parse_uri_ref(&item)
        {
            match self.helper_filter_user(agent, caller, &q, want).await {
                Ok(Some(i)) => item = i,
                Ok(None) => {}
                Err(resp) => return self.helper_finish_error(r, server, agent, caller, resp),
            }
        }
        let info = HelperInfo {
            helper: kind,
            op: HelperOp::Get,
            target: server.to_owned(),
            protocol: (kind == HelperKind::Git).then(|| protocol.to_owned()),
            path: path.map(|p| clean_token(p, 200)).filter(|p| !p.is_empty()),
            command: helper_command(kind, HelperOp::Get, server, Some(protocol), path),
            process_chain: process_chain_of(caller).await,
        };
        let args = AccessArgs {
            item: Some(item),
            mapping: plan.mapping.clone(),
            reason: match kind {
                HelperKind::Docker => format!("docker credential ({server})"),
                HelperKind::Git | HelperKind::Vault => format!("git credential ({server})"),
            },
            mode: AccessMode::Exec,
            wait: true,
            command: Some(info.command.clone()),
            dry_run: false,
            grant: None,
            hint: None,
            parts: Vec::new(),
            renders: Vec::new(),
            helper: Some(Box::new(info)),
        };
        let resp = self.access(agent.id, caller, args).await;
        match resp {
            Response::AccessGranted { values, item_name, .. } => {
                let mut user = plan.literal_username.clone();
                let mut secret = None;
                for (t, v) in &values {
                    match t.as_str() {
                        "USERNAME" => user = Some(v.expose().to_owned()),
                        "SECRET" => secret = Some(v.expose().to_owned()),
                        _ => {}
                    }
                }
                let (Some(user), Some(secret)) = (user, secret) else {
                    self.helper_audit(
                        r,
                        server,
                        Some(agent),
                        caller,
                        item_name.as_deref(),
                        "incomplete",
                    );
                    return err(ErrorCode::Internal, "the item did not yield a credential");
                };
                // A user name given by git must match (the approval was already given).
                if r.username.as_deref().is_some_and(|w| !w.is_empty() && w != user) {
                    self.helper_audit(
                        r,
                        server,
                        Some(agent),
                        caller,
                        item_name.as_deref(),
                        "username_mismatch",
                    );
                    return Response::Helper {
                        outcome: HelperOutcome::NotFound,
                        server: server.to_owned(),
                        username: None,
                        secret: None,
                        item_name: None,
                        list: Vec::new(),
                    };
                }
                self.helper.remember(kind, server, &user, &secret);
                self.helper_audit(r, server, Some(agent), caller, item_name.as_deref(), "found");
                Response::Helper {
                    outcome: HelperOutcome::Found,
                    server: server.to_owned(),
                    username: Some(user),
                    secret: Some(SecretValue::new(secret)),
                    item_name,
                    list: Vec::new(),
                }
            }
            other => self.helper_finish_error(r, server, agent, caller, other),
        }
    }

    /// Audits and maps a non-granted answer of the access flow.
    fn helper_finish_error(
        &self,
        r: &HelperRequest,
        server: &str,
        agent: &Agent,
        caller: &CallerContext,
        resp: Response,
    ) -> Response {
        match resp {
            Response::Error { code: ErrorCode::NotFound, .. }
                if self.helper_not_found_is_quiet(r, server) =>
            {
                self.helper_audit(r, server, Some(agent), caller, None, "not_found");
                Response::Helper {
                    outcome: HelperOutcome::NotFound,
                    server: server.to_owned(),
                    username: None,
                    secret: None,
                    item_name: None,
                    list: Vec::new(),
                }
            }
            Response::Error { code, message } => {
                let o = match code {
                    ErrorCode::Locked => "locked",
                    ErrorCode::NotFound => "item_not_found",
                    _ => "error",
                };
                self.helper_audit(r, server, Some(agent), caller, None, o);
                Response::Error { code, message }
            }
            Response::AccessDenied { reason } => {
                self.helper_audit(r, server, Some(agent), caller, None, "denied");
                Response::AccessDenied { reason }
            }
            other => {
                self.helper_audit(r, server, Some(agent), caller, None, "error");
                err(ErrorCode::Internal, format!("unexpected answer ({})", other.type_name()))
            }
        }
    }

    /// "No item matches" is a normal "not found" unless the item comes from a configured entry.
    fn helper_not_found_is_quiet(&self, r: &HelperRequest, server: &str) -> bool {
        let cfg = self.cfg();
        match r.helper {
            HelperKind::Docker => cfg.credential_helpers.docker_entry(server).is_none(),
            HelperKind::Git | HelperKind::Vault => {
                cfg.credential_helpers.git_entry(server, r.path.as_deref()).is_none()
            }
        }
    }

    /// URI candidates restricted to items with the user name `want`. `Ok(Some(item))`: exactly
    /// one item remains; `Ok(None)`: leave the decision to the normal flow; `Err`: no match.
    async fn helper_filter_user(
        &self,
        agent: &Agent,
        caller: &CallerContext,
        q: &UriQuery,
        want: &str,
    ) -> Result<Option<String>, Response> {
        let cands: Vec<(AccountId, Uuid)> = match self.resolve_uri(agent.id, caller, q).await? {
            UriResolution::One(i) => match (&i.account, &i.item) {
                (Some(a), ItemKey::Id(id)) => vec![(a.clone(), *id)],
                _ => return Ok(None),
            },
            UriResolution::Many(c) => c,
        };
        let mut keep = Vec::new();
        for (account, id) in &cands {
            let Some(entry) = self.accounts.get(account) else {
                continue;
            };
            let Ok(v) = entry.backend.read_fields(*id, &[FieldSelector::Username]).await else {
                continue;
            };
            if v.first().is_some_and(|(_, u)| secrecy::ExposeSecret::expose_secret(u) == want) {
                keep.push((account.clone(), *id, entry.instance.id.clone()));
            }
        }
        match keep.len() {
            0 => Err(err(ErrorCode::NotFound, "no item with this user name matches the URI")),
            1 => {
                let (a, id, inst) = keep.remove(0);
                Ok(Some(
                    sesa_core::item_ref::ItemRefInput {
                        instance: Some(inst),
                        account: Some(a),
                        scope: None,
                        item: ItemKey::Id(id),
                    }
                    .to_string(),
                ))
            }
            _ => Ok(None),
        }
    }

    // ------------------------------------------------------------------ store

    /// Handles `store`: a new inbox entry, unless just served or already in the inbox.
    #[expect(clippy::too_many_lines, reason = "linear store flow")]
    async fn helper_store(
        self: &Arc<Self>,
        agent: &Agent,
        caller: &CallerContext,
        r: &HelperRequest,
        server: &str,
        protocol: &str,
    ) -> Response {
        let kind = r.helper;
        let cfg = self.cfg();
        let done = |outcome| Response::Helper {
            outcome,
            server: server.to_owned(),
            username: None,
            secret: None,
            item_name: None,
            list: Vec::new(),
        };
        if cfg.credential_helpers.store == sesa_core::config::HelperStore::Refuse {
            self.helper_audit(r, server, Some(agent), caller, None, "store_refused");
            return err(
                ErrorCode::Forbidden,
                "storing credentials is disabled ([credential_helpers] store = \"refuse\")",
            );
        }
        let (Some(username), Some(secret)) = (
            r.username.as_deref().filter(|u| !u.is_empty()),
            r.secret.as_ref().filter(|s| !s.expose().is_empty()),
        ) else {
            self.helper_audit(r, server, Some(agent), caller, None, "store_incomplete");
            return bad("a credential to store needs a user name and a secret");
        };
        if r.import && kind != HelperKind::Docker {
            return bad("import is a docker operation");
        }
        // Credentials sesa itself served a moment ago (docker/git store them after a
        // successful authentication) need no inbox entry. Imports always store.
        if !r.import && self.helper.was_served(kind, server, username, secret.expose()) {
            self.helper_audit(r, server, Some(agent), caller, None, "unchanged_served");
            return done(HelperOutcome::Unchanged);
        }
        if let Some(l) = self.helper_locked().await {
            self.helper_audit(r, server, Some(agent), caller, None, "locked");
            return l;
        }
        let name = format!(
            "{}: {server} ({})",
            kind,
            username.chars().filter(|c| !c.is_control()).take(100).collect::<String>()
        );
        // One inbox entry per registry/host and user.
        self.refresh_all_secrets().await;
        if self.secrets.all().iter().any(|e| e.inbox.is_some() && e.item_name == name) {
            self.helper_audit(r, server, Some(agent), caller, Some(&name), "unchanged_in_inbox");
            return done(HelperOutcome::Unchanged);
        }
        let uri = match kind {
            HelperKind::Docker => format!("https://{server}"),
            HelperKind::Git | HelperKind::Vault => {
                let mut u = format!("{protocol}://{server}");
                if let Some(p) = r.path.as_deref().filter(|p| !p.is_empty()) {
                    u.push('/');
                    u.push_str(clean_token(p.trim_start_matches('/'), 200).as_str());
                }
                u
            }
        };
        let origin = match (kind, r.import) {
            (HelperKind::Docker, true) => SecretOrigin::DockerConfigImport,
            (HelperKind::Docker, false) => SecretOrigin::DockerLogin,
            (HelperKind::Git | HelperKind::Vault, _) => SecretOrigin::GitCredential,
        };
        let target = SecretTarget::New {
            item: NewItemSpec {
                name: name.clone(),
                kind: NewItemKind::Login,
                username: Some(username.to_owned()),
                uris: vec![UriSpec { uri, match_type: Some(UriMatch::Host) }],
                notes: None,
                fields: Vec::new(),
                hints: sesa_core::secret::PlacementHints::default(),
            },
            field: "password".into(),
        };
        let purpose = match kind {
            HelperKind::Docker => format!("credential for the registry {server}"),
            HelperKind::Git | HelperKind::Vault => format!("credential for the git host {server}"),
        };
        let resp = self
            .create_secret(
                agent.id,
                caller,
                target,
                None,
                Some(SecretValue::new(secret.expose())),
                false,
                None,
                purpose,
                false,
                Some(origin),
            )
            .await;
        match resp {
            Response::SecretCreated { item_name, .. } => {
                self.helper.remember(kind, server, username, secret.expose());
                self.helper_audit(r, server, Some(agent), caller, Some(&item_name), "stored");
                Response::Helper {
                    outcome: HelperOutcome::Stored,
                    server: server.to_owned(),
                    username: None,
                    secret: None,
                    item_name: Some(item_name),
                    list: Vec::new(),
                }
            }
            Response::Error { code, message } => {
                self.helper_audit(r, server, Some(agent), caller, Some(&name), "store_failed");
                Response::Error { code, message }
            }
            other => {
                self.helper_audit(r, server, Some(agent), caller, Some(&name), "store_failed");
                err(ErrorCode::Internal, format!("unexpected answer ({})", other.type_name()))
            }
        }
    }

    // ------------------------------------------------------------------ list

    /// Registries for which the attributed agent has a live grant of a docker credential
    /// (`granted` mode), as `server -> username`. Empty in `empty` mode and for git.
    async fn helper_list(&self, agent: &Agent, kind: HelperKind) -> Vec<HelperListEntry> {
        let cfg = self.cfg();
        if cfg.credential_helpers.list != sesa_core::config::HelperList::Granted
            || kind != HelperKind::Docker
        {
            return Vec::new();
        }
        let now = self.clock.now();
        let Ok(grants) = self.store.grants_for_agent(agent.id) else {
            return Vec::new();
        };
        let prefix = "docker-credential get ";
        let mut out: Vec<HelperListEntry> = Vec::new();
        for g in grants {
            if g.kind != sesa_core::model::GrantKind::Secret || !crate::store::is_live(&g, now) {
                continue;
            }
            let Some(server) = g
                .command_pattern
                .as_deref()
                .and_then(|p| p.strip_prefix(prefix))
                .filter(|s| !s.is_empty() && !s.contains(['*', '?']))
                .and_then(|s| normalize_server(s).ok())
            else {
                continue;
            };
            // The user name is part of what the grant covers (mapping target USERNAME) or a
            // literal of the configured entry.
            let mut username = cfg
                .credential_helpers
                .docker_entry(&server)
                .and_then(|e| e.username.as_deref())
                .and_then(|u| match CredField::parse(u) {
                    Ok(CredField::Literal(l)) => Some(l),
                    _ => None,
                });
            if username.is_none()
                && let Some(e) =
                    g.mapping.entries().iter().find(|e| e.target.as_str() == "USERNAME")
                && let ItemKey::Id(id) = &g.item.item_ref.item
                && let Some(acc) = self.accounts.get(&g.item.item_ref.account)
                && let Ok(v) = acc.backend.read_fields(*id, std::slice::from_ref(&e.selector)).await
            {
                username =
                    v.first().map(|(_, u)| secrecy::ExposeSecret::expose_secret(u).to_owned());
            }
            if !out.iter().any(|x| x.server == server) {
                out.push(HelperListEntry { server, username: username.unwrap_or_default() });
            }
        }
        out.sort_by(|a, b| a.server.cmp(&b.server));
        out
    }
}

/// Executables of the caller's process chain, innermost first (at most six).
async fn process_chain_of(caller: &CallerContext) -> Vec<String> {
    let pid = caller.pid;
    let chain = tokio::task::spawn_blocking(move || sesa_ipc::peer::process_chain(pid))
        .await
        .unwrap_or_default();
    chain
        .iter()
        .take(6)
        .map(|p| {
            p.exe.as_ref().map_or_else(|| format!("pid {}", p.pid), |e| e.display().to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        assert_eq!(
            helper_command(
                HelperKind::Docker,
                HelperOp::Get,
                "registry.example.org:5000",
                None,
                None
            ),
            "docker-credential get registry.example.org:5000"
        );
        assert_eq!(
            helper_command(
                HelperKind::Git,
                HelperOp::Get,
                "gitlab.example",
                Some("https"),
                Some("/group/repo.git")
            ),
            "git-credential get https://gitlab.example/group/repo.git"
        );
        assert_eq!(
            helper_command(HelperKind::Git, HelperOp::Get, "github.com", Some("https"), None),
            "git-credential get https://github.com"
        );
    }

    #[test]
    fn served_cache() {
        let s = HelperState::default();
        assert!(!s.was_served(HelperKind::Docker, "r", "u", "p"));
        s.remember(HelperKind::Docker, "r", "u", "p");
        assert!(s.was_served(HelperKind::Docker, "r", "u", "p"));
        assert!(!s.was_served(HelperKind::Docker, "r", "u", "q"));
        assert!(!s.was_served(HelperKind::Git, "r", "u", "p"));
        assert!(!s.was_served(HelperKind::Docker, "other", "u", "p"));
    }

    #[test]
    fn plans_fields() {
        let (m, l) = plan_fields(None, None).unwrap();
        assert_eq!(m, "USERNAME=username,SECRET=password");
        assert!(l.is_none());
        let (m, l) = plan_fields(Some("<token>"), Some("field:deploy_token")).unwrap();
        assert_eq!(m, "SECRET=field:deploy_token");
        assert_eq!(l.as_deref(), Some("<token>"));
        assert!(plan_fields(Some("bogus"), None).is_err());
    }
}
