//! Tool definitions and implementations. Nothing in here ever holds a secret value; results
//! are built from handles, statuses and the already masked output of `sesa_client::exec`.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sesa_client::exec::{
    DEFAULT_MAX_OUTPUT, ExecCommand, ExecError, ExecResult, ExecSpec, run_with_secrets,
};
use sesa_client::project::{
    self, AnchorInfo, Pairing, ProjectFile, RootInputs, agent_type_for_label, ensure_gitignore,
};
use sesa_client::proto::{ClientKind, ErrorCode, GrantHandle};
use sesa_client::{
    AccessOutcome, AccessParams, AgentKey, Client, Error as ClientError, PairOutcome,
};
use sesa_core::ids::GrantId;
use sesa_core::model::{AccessMode, GrantStatus, OutputMode};
use sesa_core::policy::GrantRejection;
use tokio::sync::{Mutex, watch};

use crate::McpOptions;

const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 900;
const NO_TOKEN: &str = "No sesa agent token is configured for this MCP server. Tell the USER to run \
`sesa pair --name <agent>` (and approve the pairing), then start the MCP server again with \
`--agent <agent>` (or `--key-file <file>`, `--token-file <file>`, SESA_AGENT, SESA_TOKEN_FILE). Do not look for credentials yourself.";
const UNPAIRED: &str =
    "This project is not paired with sesa. Call pair_project (the user must approve it in sesa).";
const DOC_HINT: &str = "After the user approved: add or update a short section \"Credentials via sesa\" in this project's CLAUDE.md (Claude Code) or AGENTS.md (other agents; create it only if no instruction file exists), listing item names, environment variable names and their purpose. Never write values, ids or keys there. Do not commit the .sesa/ directory.";
const HANDLE_HINT: &str = "Remember only the grant_id: reuse it with run_with_secrets { grant, command } while it is valid. Values were not stored.";
const REJECT_HINT: &str = "The grant cannot be used (any more): call request_access again, with the item or with targets and a hint. Do not look for other sources of the secret.";
const WAIT_HINT: &str = "Tell the user that approval is needed (they can run `sesa approve`) and wait. \
Do not look for other sources of the secret and do not ask the user to paste it into the chat.";
const DENIED_HINT: &str = "Tell the user the access was denied or has expired. Do not work around it: \
do not look for other sources of the secret and do not ask for it in the chat.";

/// A tool result: text for the model plus structured content, never any secret value.
pub struct ToolOut {
    text: String,
    data: Value,
    is_error: bool,
}

impl ToolOut {
    fn ok(text: impl Into<String>, data: Value) -> Self {
        Self {
            text: text.into(),
            data,
            is_error: false,
        }
    }
    fn err(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            data: json!({"status": "error", "message": text}),
            text,
            is_error: true,
        }
    }
    fn into_json(self) -> Value {
        json!({
            "content": [{"type": "text", "text": self.text}],
            "structuredContent": self.data,
            "isError": self.is_error,
        })
    }
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "pair_project",
            "title": "Pair this project with sesa",
            "description": "Pair the current project with sesa so that it can request credentials. Only needed when list_access/request_access/run_with_secrets say that the project is not paired. The user must approve the pairing in sesa (GUI or `sesa approve`); this call waits for the decision. If the project is already paired it returns the current pairing. You never receive keys or secret values. After pairing, document the usage in the project's CLAUDE.md/AGENTS.md (item names and environment variable names only, never values).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string", "description": "Optional: why this project needs credentials (mention it to the user)."}
                },
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "list_access",
            "title": "List your sesa access",
            "description": "List the access grants you currently hold (handles only, never values): grant_id, item, target environment variable names, status, expiry, lease expiry, output mode and command pattern. In a paired project it also lists the grants recorded for this project (`project`), with their current status. Remember only the grant_id, never values; reuse it with run_with_secrets { grant, command } while it is valid.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "request_access",
            "title": "Request access to secrets",
            "description": "Ask the user to approve access to fields of a Vaultwarden item and wait for the decision (up to the daemon's approval timeout). Returns the status (granted/pending/denied) and a grant_id, never values. Remember only the grant_id and reuse it with run_with_secrets { grant, command } while it is valid. You never receive secret values. This is a dry run: it does not read values, count a use or consume 'once' approvals. Always give a concrete reason. If you do not know the item, omit `item` and give `targets` (environment variable names, optionally NAME=field) and a `hint` (what the item is about, e.g. \"netbox\"): the user picks the item and the fields, and the result names the item. With `grant` it re-checks an existing grant (and may ask the user to extend it). If denied or expired, tell the user; do not look for other sources.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": {"type": "string", "description": "Item name, UUID or vw:// reference. Not needed with `profile`, `grant` or `targets`."},
                    "mapping": {"type": "string", "description": "Environment mapping, e.g. DB_USER=username,DB_PASS=password (selectors: username, password, totp, uri, notes, field:<name>). Not needed with `profile`, `grant` or `targets`."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
                    "grant": {"type": "string", "description": "A grant_id you got earlier: use exactly that grant."},
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "Item-less request: the environment variable names you need (`DB_USER`, or `DB_PASS=password` with a field hint). The user picks the item and maps the fields."},
                    "hint": {"type": "string", "description": "Item-less request: what the item is about (shown to the user), e.g. \"netbox admin\"."},
                    "reason": {"type": "string", "description": "Why the access is needed; shown to the approver."},
                    "command": {"type": "string", "description": "The exact command you intend to run (shown to the approver; grants may be bound to it)."},
                    "wait": {"type": "boolean", "description": "Wait for the approval decision (default true)."}
                },
                "required": ["reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "run_with_secrets",
            "title": "Run a command with secrets",
            "description": "Run `sh -c <command>` with the secrets injected as environment variables and return the exit code and the masked output (secret values appear as <concealed by sesa>; each stream is cut at 32 KiB). The approval may restrict the output (exit code only, or success/failure only). You never receive secret values: never print, echo or log them (no echo, printenv, env, set -x), never write them to files, commits or replies, and do not try to reconstruct masked output. Pass the exact command you intend to run; the approval may be bound to it. Specify the access with `grant` (the grant_id of an earlier result: remember only that id and reuse it while it is valid), or `profile`, or `item` + `mapping`, or, if you do not know the item, `targets` + `hint` (the user picks the item). The result contains the grant_id. If sesa rejects the grant (unknown_grant, revoked, expired, consumed), call request_access again. If access is pending, denied or expired, tell the user and wait; do not look for other sources. Values are not stored. Several secrets for one command (e.g. a token from one item and a password from another): pass them in THIS one call with `grants` and/or `items`; never nest run_with_secrets or `sesa run` inside another one (refused). For config files that need secrets use `files` (templates rendered into a private temporary file; `{{file:NAME}}` in the command is replaced by its path). For sshpass use `sshpass -e` (password from the SSHPASS environment variable); `sshpass -p` is refused.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant": {"type": "string", "description": "grant_id from an earlier request_access / run_with_secrets / list_access result: uses exactly that grant (item, fields, command pattern, output mode). `item` and `mapping` are then not needed."},
                    "grants": {"type": "array", "items": {"type": "string"}, "description": "Several grant_ids for ONE command: all their values are injected. Combine with `items`/`grant` as needed; environment variable names must be unique across all of them."},
                    "items": {"type": "array", "items": {"type": "object", "properties": {"item": {"type": "string", "description": "Item name, UUID or vw:// reference."}, "mapping": {"type": "string", "description": "Environment mapping, e.g. NETBOX_TOKEN=password."}}, "required": ["item", "mapping"], "additionalProperties": false}, "description": "Several items for ONE command, each with its own mapping (one combined approval)."},
                    "files": {"type": "array", "items": {"type": "object", "properties": {"template": {"type": "string", "description": "Path of a template file; `{{ NAME }}` (NAME = a mapped environment variable) is replaced by the value, optional filter `{{ NAME | json }}` (json, yaml, shell, url); `{{{{` and `}}}}` are literal braces."}, "target": {"type": "string", "description": "Optional path where a symlink to the rendered file is created for the command (an existing regular file is never overwritten)."}}, "required": ["template"], "additionalProperties": false}, "description": "Config files to render from templates; the command refers to them as `{{file:NAME}}` (NAME = template file name, or the target's file name). Removed after the command ended."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
                    "item": {"type": "string", "description": "Item name, UUID or vw:// reference."},
                    "mapping": {"type": "string", "description": "Environment mapping, e.g. DB_PASS=password."},
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "Item-less request: the environment variable names you need (`DB_USER`, or `DB_PASS=password` with a field hint). The user picks the item and maps the fields."},
                    "hint": {"type": "string", "description": "Item-less request: what the item is about (shown to the user)."},
                    "command": {"type": "string", "description": "Shell command line; the secrets are available as the mapped environment variables."},
                    "cwd": {"type": "string", "description": "Working directory (default: the MCP server's)."},
                    "reason": {"type": "string", "description": "Why the command needs the secrets; shown to the approver."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_SECS, "description": "Kill the command after this many seconds (default 120, max 900)."}
                },
                "required": ["command", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        }
    ])
}

#[derive(Deserialize)]
struct RequestArgs {
    item: Option<String>,
    mapping: Option<String>,
    profile: Option<String>,
    grant: Option<String>,
    targets: Option<Vec<String>>,
    hint: Option<String>,
    reason: String,
    command: Option<String>,
    wait: Option<bool>,
}

#[derive(Deserialize)]
struct RunArgs {
    #[serde(alias = "grant_id")]
    grant: Option<String>,
    #[serde(default)]
    grants: Vec<String>,
    #[serde(default)]
    items: Vec<ItemArg>,
    #[serde(default)]
    files: Vec<FileArg>,
    profile: Option<String>,
    item: Option<String>,
    mapping: Option<String>,
    targets: Option<Vec<String>>,
    hint: Option<String>,
    command: String,
    cwd: Option<String>,
    reason: String,
    timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemArg {
    item: String,
    mapping: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileArg {
    template: String,
    target: Option<String>,
}

#[derive(Deserialize, Default)]
struct PairArgs {
    #[allow(dead_code)]
    reason: Option<String>,
}

/// Project identity of an `--agent auto` session.
#[derive(Debug, Clone)]
enum Identity {
    /// No usable project directory (`/`, `$HOME`, unknown).
    NoProject(String),
    Unpaired {
        root: PathBuf,
        agent_type: &'static str,
        name: String,
        note: Option<String>,
    },
    Paired {
        root: PathBuf,
        agent_type: &'static str,
        name: String,
        key_file: PathBuf,
    },
}

#[derive(Default)]
struct Auto {
    /// First `file://` root of the MCP client.
    mcp_root: Option<PathBuf>,
    /// Names whose daemon-side agent record is gone or rejected us.
    stale: Vec<String>,
    /// `(project root, key file)` the connection belongs to.
    connected_as: Option<(PathBuf, Option<PathBuf>)>,
}

/// Session state: the lazily opened daemon connection.
pub struct State {
    opts: McpOptions,
    client: Mutex<Option<Client>>,
    auto: bool,
    ident: std::sync::Mutex<Auto>,
    roots_ready: watch::Sender<bool>,
    anchor: OnceLock<AnchorInfo>,
    own_cwd: Option<PathBuf>,
    pair_lock: Mutex<()>,
}

impl State {
    pub fn new(opts: McpOptions) -> Self {
        let env_agent = std::env::var(sesa_client::ENV_AGENT).ok();
        let explicit_creds =
            opts.key_file.is_some() || opts.token_file.is_some() || opts.agent.is_some();
        let auto = match &opts.agent {
            Some(a) => a == project::AUTO,
            None => !explicit_creds && env_agent.as_deref() == Some(project::AUTO),
        };
        Self {
            opts,
            client: Mutex::new(None),
            auto,
            ident: std::sync::Mutex::new(Auto::default()),
            roots_ready: watch::channel(true).0,
            anchor: OnceLock::new(),
            own_cwd: std::env::current_dir().ok(),
            pair_lock: Mutex::new(()),
        }
    }

    /// True for `--agent auto`.
    pub fn is_auto(&self) -> bool {
        self.auto
    }

    /// The client announced the `roots` capability: tool calls wait for the first
    /// `roots/list` answer (bounded) before the project is detected.
    pub fn expect_roots(&self) {
        if self.auto {
            self.roots_ready.send_replace(false);
        }
    }

    /// Result of `roots/list` (or its timeout/failure): re-detects the project on the next call.
    pub fn set_roots(&self, root: Option<PathBuf>) {
        self.auto().mcp_root = root;
        self.roots_ready.send_replace(true);
    }

    pub fn roots_timeout(&self) -> Duration {
        self.opts.roots_timeout.unwrap_or(Duration::from_secs(2))
    }

    fn auto(&self) -> std::sync::MutexGuard<'_, Auto> {
        self.ident.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn wait_roots(&self) {
        let mut rx = self.roots_ready.subscribe();
        let _ = tokio::time::timeout(
            self.roots_timeout() + Duration::from_millis(500),
            rx.wait_for(|v| *v),
        )
        .await;
    }

    fn config_dir(&self) -> Result<PathBuf, ToolOut> {
        let p = self.paths()?;
        Ok(p.config_file
            .parent()
            .map_or_else(|| PathBuf::from("."), PathBuf::from))
    }

    /// Detects project, type and pairing; switches the working directory and drops the daemon
    /// connection when the project or the key changed.
    async fn identity(&self) -> Result<Identity, ToolOut> {
        self.wait_roots().await;
        let anchor = self
            .anchor
            .get_or_init(|| project::anchor_of(std::process::id()));
        let inputs = RootInputs {
            explicit: self
                .opts
                .project
                .clone()
                .or_else(|| std::env::var(project::ENV_PROJECT).ok().map(PathBuf::from)),
            mcp_root: self.auto().mcp_root.clone(),
            anchor_cwd: anchor.cwd.clone(),
            own_cwd: self.own_cwd.clone(),
            home: std::env::var("HOME").ok().map(PathBuf::from),
        };
        let det = match project::detect_root(&inputs) {
            Ok(d) => d,
            Err(e) => return Ok(Identity::NoProject(e.to_string())),
        };
        let agent_type = std::env::var("SESA_AGENT_TYPE")
            .ok()
            .and_then(|t| match t.as_str() {
                "claude-code" => Some("claude-code"),
                "codex" => Some("codex"),
                "opencode" => Some("opencode"),
                "gemini" => Some("gemini"),
                "agent" => Some("agent"),
                _ => None,
            })
            .unwrap_or_else(|| agent_type_for_label(anchor.label.as_deref()));
        let cfg = self.config_dir()?;
        let ident = match project::lookup(&cfg, &det.root, agent_type) {
            Pairing::Paired {
                name,
                key_file,
                ..
            } if !self.auto().stale.contains(&name) => Identity::Paired {
                root: det.root.clone(),
                agent_type,
                name,
                key_file,
            },
            Pairing::Paired { name, .. } => Identity::Unpaired {
                root: det.root.clone(),
                agent_type,
                name,
                note: Some(
                    "The daemon does not accept the stored key of this project any more (agent removed?); pair it again."
                        .into(),
                ),
            },
            Pairing::Unpaired { name, note } => Identity::Unpaired {
                root: det.root.clone(),
                agent_type,
                name,
                note,
            },
        };
        let (root, key) = match &ident {
            Identity::Paired { root, key_file, .. } => (root.clone(), Some(key_file.clone())),
            Identity::Unpaired { root, .. } => (root.clone(), None),
            Identity::NoProject(_) => unreachable!(),
        };
        let changed = {
            let mut a = self.auto();
            let new = Some((root.clone(), key));
            let changed = a.connected_as != new;
            a.connected_as = new;
            changed
        };
        if changed {
            // The daemon sees the project as the caller's cwd.
            if let Err(e) = std::env::set_current_dir(&root) {
                tracing::warn!("cannot enter project directory {}: {e}", root.display());
            }
            *self.client.lock().await = None;
        }
        Ok(ident)
    }

    fn guidance(&self, ident: &Identity) -> ToolOut {
        match ident {
            Identity::NoProject(why) => ToolOut::ok(
                format!("No project directory found: {why}"),
                json!({"status": "no_project", "message": why}),
            ),
            Identity::Unpaired { root, note, .. } => {
                let text = match note {
                    Some(n) => format!("{UNPAIRED} {n}"),
                    None => UNPAIRED.to_owned(),
                };
                ToolOut::ok(
                    text,
                    json!({"status": "unpaired", "project": root, "hint": UNPAIRED}),
                )
            }
            Identity::Paired { .. } => unreachable!(),
        }
    }

    async fn pair_project(&self, _a: PairArgs) -> ToolOut {
        if !self.auto {
            return ToolOut::ok(
                "pair_project is only available when the MCP server runs with `--agent auto`. This server uses a fixed identity; the user can pair agents with `sesa pair --name <agent>`.",
                json!({"status": "unavailable"}),
            );
        }
        let _g = self.pair_lock.lock().await;
        let ident = match self.identity().await {
            Ok(i) => i,
            Err(e) => return e,
        };
        let (root, agent_type, name, note) = match ident {
            Identity::Paired {
                root,
                agent_type,
                name,
                ..
            } => {
                return ToolOut::ok(
                    format!(
                        "This project is already paired with sesa as {name} (project {}). {DOC_HINT}",
                        root.display()
                    ),
                    json!({"status": "paired", "name": name, "project": root, "agent_type": agent_type, "hint": DOC_HINT}),
                );
            }
            i @ Identity::NoProject(_) => return self.guidance(&i),
            Identity::Unpaired {
                root,
                agent_type,
                name,
                note,
            } => (root, agent_type, name, note),
        };
        let paths = match self.paths() {
            Ok(p) => p,
            Err(e) => return e,
        };
        let cfg = match self.config_dir() {
            Ok(c) => c,
            Err(e) => return e,
        };
        let key_file = match sesa_client::agent_key::key_path(&cfg, &name) {
            Ok(k) => k,
            Err(e) => return ToolOut::err(e.to_string()),
        };
        let key = AgentKey::generate();
        let c = match Client::connect_pairing(&paths.socket, &name, ClientKind::Mcp).await {
            Ok(c) => c,
            Err(e) => return client_err(e),
        };
        let (rid, _code) = match c
            .pair_start_project(
                &name,
                Some(key.public_key_b64()),
                Some(root.clone()),
                Some(agent_type.to_owned()),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => return client_err(e),
        };
        let agent_id = match c.pair_wait(rid).await {
            Ok(PairOutcome::Paired { agent_id, .. }) => agent_id,
            Ok(PairOutcome::Denied { reason }) => {
                return ToolOut {
                    text: format!(
                        "Pairing was not approved: {reason}. Tell the user; do not look for other sources of credentials."
                    ),
                    data: json!({"status": "denied", "reason": reason}),
                    is_error: true,
                };
            }
            Err(e) => return client_err(e),
        };
        let saved = key
            .with_agent_id(agent_id)
            .with_project(root.clone())
            .save(&key_file);
        if let Err(e) = saved {
            return ToolOut::err(format!(
                "paired, but the key file could not be written: {e}"
            ));
        }
        let pf = ProjectFile {
            name: name.clone(),
            agent_id,
            agent_type: agent_type.to_owned(),
            project_root: root.clone(),
            paired_at: chrono::Utc::now(),
            sesa_version: env!("CARGO_PKG_VERSION").to_owned(),
            access: vec![],
        };
        let mut warn = String::new();
        if let Err(e) = pf.save(&root) {
            warn.push_str(&format!(" (could not write .sesa/agent.toml: {e})"));
        }
        if let Err(e) = ensure_gitignore(&root) {
            warn.push_str(&format!(" (could not update .gitignore: {e})"));
        }
        self.auto().stale.retain(|n| *n != name);
        // Next identity() sees the key and switches to authenticated mode.
        let _ = note;
        ToolOut::ok(
            format!(
                "Paired project {} with sesa as {name} ({agent_type}).{warn} {DOC_HINT}",
                root.display()
            ),
            json!({"status": "paired", "name": name, "project": root, "agent_type": agent_type, "hint": DOC_HINT}),
        )
    }

    /// Records a successful use in `.sesa/agent.toml` (grant id, names and selectors only).
    async fn record_use(&self, c: &Client, grant_id: GrantId) {
        if !self.auto {
            return;
        }
        let root = match self.auto().connected_as.clone() {
            Some((r, _)) => r,
            None => return,
        };
        let Ok(grants) = c.list_grants().await else {
            return;
        };
        let Some(h) = grants.iter().find(|h| h.grant_id == grant_id) else {
            return;
        };
        let Some(mut pf) = ProjectFile::load(&root) else {
            return;
        };
        let item = if h.item_name.is_empty() {
            &h.item
        } else {
            &h.item_name
        };
        pf.record_grant(
            grant_id,
            item,
            &project::split_mapping(&h.mapping),
            h.command_pattern.as_deref(),
            chrono::Utc::now(),
        );
        if let Err(e) = pf.save(&root) {
            tracing::warn!(
                "cannot update {}: {e}",
                ProjectFile::path(Path::new(&root)).display()
            );
        }
    }

    /// Grants recorded in the project file, with their current status from the daemon.
    fn project_entries(&self, live: &[GrantHandle]) -> Vec<Value> {
        let Some((root, _)) = self.auto().connected_as.clone() else {
            return vec![];
        };
        let Some(pf) = ProjectFile::load(&root) else {
            return vec![];
        };
        pf.access
            .iter()
            .filter_map(|e| {
                let id = e.grant_id?;
                let status = live
                    .iter()
                    .find(|h| h.grant_id == id)
                    .map_or_else(|| "unknown".to_owned(), |h| h.status.to_string());
                Some(json!({
                    "grant_id": id,
                    "item": e.item,
                    "targets": e.targets,
                    "command_pattern": e.command_pattern,
                    "status": status,
                }))
            })
            .collect()
    }

    /// Like [`client_err`], but a rejected key of an auto-paired project means "pair again".
    fn cerr(&self, e: ClientError) -> ToolOut {
        let rejected = matches!(
            &e,
            ClientError::Rejected { .. }
                | ClientError::Server {
                    code: ErrorCode::Unauthorized,
                    ..
                }
        );
        if self.auto && rejected {
            let name = match self.auto().connected_as.clone() {
                Some((_, Some(k))) => k.file_stem().map(|s| s.to_string_lossy().into_owned()),
                _ => None,
            };
            if let Some(n) = name {
                self.auto().stale.push(n);
            }
            return ToolOut::ok(
                format!(
                    "{UNPAIRED} The daemon rejected the stored key of this project (agent removed?)."
                ),
                json!({"status": "unpaired", "hint": UNPAIRED}),
            );
        }
        client_err(e)
    }

    pub async fn call(&self, name: &str, args: Value) -> Option<Value> {
        if self.auto && matches!(name, "list_access" | "request_access" | "run_with_secrets") {
            // Unpaired projects get guidance instead of an error flood.
            if let Err(e) = self.client().await {
                return Some(e.into_json());
            }
        }
        let out = match name {
            "pair_project" => {
                self.pair_project(serde_json::from_value(args).unwrap_or_default())
                    .await
            }
            "list_access" => self.list_access().await,
            "request_access" => match serde_json::from_value::<RequestArgs>(args) {
                Ok(a) => self.request_access(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "run_with_secrets" => match serde_json::from_value::<RunArgs>(args) {
                Ok(a) => self.run(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            _ => return None,
        };
        Some(out.into_json())
    }

    fn paths(&self) -> Result<sesa_client::Resolved, ToolOut> {
        sesa_client::resolve(self.opts.socket.clone(), self.opts.config.clone(), |k| {
            std::env::var(k).ok()
        })
        .map_err(|e| ToolOut::err(format!("cannot locate the sesa configuration: {e}")))
    }

    /// Connected client; reconnects if the connection dropped.
    async fn client(&self) -> Result<Client, ToolOut> {
        let auto_key = if self.auto {
            match self.identity().await? {
                Identity::Paired { key_file, .. } => Some(key_file),
                other => return Err(self.guidance(&other)),
            }
        } else {
            None
        };
        let mut g = self.client.lock().await;
        if let Some(c) = g.as_ref().filter(|c| !c.is_closed()) {
            return Ok(c.clone());
        }
        let paths = self.paths()?;
        let src = if auto_key.is_some() {
            sesa_client::CredSources {
                key_file: auto_key,
                ..Default::default()
            }
        } else {
            sesa_client::CredSources {
                agent: self.opts.agent.clone(),
                key_file: self.opts.key_file.clone(),
                token_file: self.opts.token_file.clone(),
            }
        };
        let creds = sesa_client::load_creds(&src, &paths.config_file, |k| std::env::var(k).ok())
            .map_err(|e| {
                tracing::warn!("no usable agent credentials: {e}");
                ToolOut::err(NO_TOKEN)
            })?;
        let c = Client::connect_creds(&paths.socket, &creds, ClientKind::Mcp)
            .await
            .map_err(|e| self.cerr(e))?;
        *g = Some(c.clone());
        Ok(c)
    }

    fn resolve_profile(&self, name: &str) -> Result<sesa_client::profile::Profile, ToolOut> {
        let paths = self.paths()?;
        let dir: PathBuf = paths
            .config_file
            .parent()
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        sesa_client::profile::load(&dir, name).map_err(|e| ToolOut::err(e.to_string()))
    }

    async fn list_access(&self) -> ToolOut {
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let grants = match c.list_grants().await {
            Ok(g) => g,
            Err(e) => return self.cerr(e),
        };
        let items: Vec<Value> = grants.iter().map(handle_json).collect();
        let project = self.project_entries(&grants);
        let active = grants
            .iter()
            .filter(|g| g.status == GrantStatus::Active)
            .count();
        ToolOut::ok(
            format!(
                "{} grant(s), {active} active, {} recorded for this project. Use grant_id with run_with_secrets {{ grant, command }}. No values are shown.",
                grants.len(),
                project.len()
            ),
            json!({"grants": items, "project": project, "hint": HANDLE_HINT}),
        )
    }

    /// What an access request names: a grant handle, an item with a mapping, or (item-less)
    /// only the wanted targets.
    #[allow(clippy::too_many_arguments)]
    fn target(
        &self,
        grant: Option<&str>,
        profile: Option<&str>,
        item: Option<String>,
        mapping: Option<String>,
        targets: Option<Vec<String>>,
        hint: Option<String>,
    ) -> Result<Target, ToolOut> {
        if let Some(g) = grant {
            let g: GrantId = g.trim().parse().map_err(|_| {
                ToolOut::err(format!(
                    "`grant` must be a grant_id as returned by sesa. {REJECT_HINT}"
                ))
            })?;
            return Ok(Target::Grant(g));
        }
        if profile.is_some() || item.is_some() {
            let prof = profile.map(|p| self.resolve_profile(p)).transpose()?;
            let item = item
                .or_else(|| prof.as_ref().map(|p| p.item.clone()))
                .ok_or_else(|| ToolOut::err("`item` (or `profile`) is required"))?;
            let mapping = mapping
                .or_else(|| prof.map(|p| p.map))
                .ok_or_else(|| ToolOut::err("`mapping` (or `profile`) is required"))?;
            return Ok(Target::Item { item, mapping });
        }
        // Item-less: the user picks the item.
        let wanted = match targets {
            Some(t) if !t.is_empty() => t.join(","),
            _ => mapping.unwrap_or_default(),
        };
        if wanted.trim().is_empty() {
            return Err(ToolOut::err(
                "give `grant`, `profile`, `item` + `mapping`, or `targets` (environment variable names) and a `hint` so that the user can pick the item",
            ));
        }
        Ok(Target::Pick {
            targets: wanted,
            hint,
        })
    }

    async fn request_access(&self, a: RequestArgs) -> ToolOut {
        let target = match self.target(
            a.grant.as_deref(),
            a.profile.as_deref(),
            a.item,
            a.mapping,
            a.targets,
            a.hint,
        ) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let wait = a.wait.unwrap_or(true);
        let (item, mapping, grant, hint) = match target {
            Target::Grant(g) => (None, String::new(), Some(g), None),
            Target::Item { item, mapping } => (Some(item), mapping, None, None),
            Target::Pick { targets, hint } => (None, targets, None, hint),
        };
        let params = AccessParams {
            item,
            mapping,
            grant,
            hint,
            reason: a.reason,
            mode: AccessMode::Exec,
            wait,
            command: a.command,
            dry_run: true,
            parts: Vec::new(),
            renders: Vec::new(),
        };
        let r = if wait {
            c.access_blocking(params).await
        } else {
            c.access(params).await
        };
        match r {
            // The values in `Granted` are dropped here without ever being looked at.
            Ok(AccessOutcome::Granted {
                grant_id,
                lease_expires_at,
                output_mode,
                item_name,
                ..
            }) => {
                self.record_use(&c, grant_id).await;
                ToolOut::ok(
                    format!(
                        "Access granted (grant_id {grant_id}{}, output mode {output_mode}). Use run_with_secrets {{ grant: \"{grant_id}\", command }} to use it. {HANDLE_HINT}",
                        item_name
                            .as_deref()
                            .map(|n| format!(", item \"{n}\""))
                            .unwrap_or_default()
                    ),
                    json!({
                        "status": "granted",
                        "grant_id": grant_id,
                        "item": item_name,
                        "output_mode": output_mode.as_str(),
                        "lease_expires_at": lease_expires_at,
                        "hint": HANDLE_HINT,
                    }),
                )
            }
            Ok(AccessOutcome::Pending { request_id }) => pending(request_id),
            Ok(AccessOutcome::Denied { reason }) => denied(&reason),
            Ok(AccessOutcome::GrantRejected { code, reason }) => grant_rejected(code, &reason),
            Err(e) => self.cerr(e),
        }
    }

    async fn run(&self, a: RunArgs) -> ToolOut {
        if a.command.trim().is_empty() {
            return ToolOut::err("`command` must not be empty");
        }
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        // Parts: the single-part fields plus `grants` and `items`.
        let mut targets: Vec<Target> = Vec::new();
        let single = a.grant.is_some()
            || a.profile.is_some()
            || a.item.is_some()
            || a.targets.is_some()
            || a.mapping.is_some();
        if single || (a.grants.is_empty() && a.items.is_empty()) {
            match self.target(
                a.grant.as_deref(),
                a.profile.as_deref(),
                a.item,
                a.mapping,
                a.targets,
                a.hint,
            ) {
                Ok(t) => targets.push(t),
                Err(e) => return e,
            }
        }
        for g in &a.grants {
            match g.trim().parse::<GrantId>() {
                Ok(g) => targets.push(Target::Grant(g)),
                Err(_) => {
                    return ToolOut::err(format!(
                        "`grants` must hold grant_ids as returned by sesa. {REJECT_HINT}"
                    ));
                }
            }
        }
        for i in a.items {
            targets.push(Target::Item {
                item: i.item,
                mapping: i.mapping,
            });
        }
        let command = ExecCommand::Shell(a.command);
        let mut spec = if targets.len() == 1 {
            match targets.remove(0) {
                Target::Grant(g) => ExecSpec::for_grant(g, a.reason, command),
                Target::Item { item, mapping } => ExecSpec::new(item, mapping, a.reason, command),
                Target::Pick { targets, hint } => {
                    ExecSpec::itemless(targets, hint, a.reason, command)
                }
            }
        } else {
            let parts = targets
                .into_iter()
                .map(|t| match t {
                    Target::Grant(g) => sesa_client::AccessPart {
                        grant: Some(g),
                        ..Default::default()
                    },
                    Target::Item { item, mapping } => sesa_client::AccessPart {
                        item: Some(item),
                        mapping,
                        ..Default::default()
                    },
                    Target::Pick { targets, hint } => sesa_client::AccessPart {
                        mapping: targets,
                        hint,
                        ..Default::default()
                    },
                })
                .collect();
            ExecSpec::multi(parts, a.reason, command)
        };
        let cwd = a.cwd.map(PathBuf::from);
        spec.render = a
            .files
            .iter()
            .map(|f| {
                let t = PathBuf::from(&f.template);
                let t = match &cwd {
                    Some(c) if t.is_relative() => c.join(t),
                    _ => t,
                };
                sesa_render::RenderSpec {
                    template: t,
                    target: f.target.as_ref().map(PathBuf::from),
                }
            })
            .collect();
        spec.cwd = cwd;
        spec.capture = true;
        spec.timeout = Some(Duration::from_secs(
            a.timeout_secs
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS),
        ));
        spec.max_output = DEFAULT_MAX_OUTPUT;
        match run_with_secrets(&c, spec).await {
            Ok(ExecResult::Ran(o)) => {
                for g in &o.grants {
                    self.record_use(&c, g.grant_id).await;
                }
                ran_result(&o)
            }
            Ok(ExecResult::Pending { request_id }) => pending(request_id),
            Ok(ExecResult::Denied { reason }) => denied(&reason),
            Ok(ExecResult::GrantRejected { code, reason }) => grant_rejected(code, &reason),
            Err(ExecError::Client(e)) => self.cerr(e),
            Err(e @ ExecError::Spawn { .. }) => ToolOut::err(e.to_string()),
            Err(ExecError::Io(e)) => ToolOut::err(format!("I/O error: {e}")),
            Err(ExecError::Usage(m)) => ToolOut::err(m),
        }
    }
}

/// What a tool call names as the source of the secrets.
enum Target {
    Grant(GrantId),
    Item {
        item: String,
        mapping: String,
    },
    Pick {
        targets: String,
        hint: Option<String>,
    },
}

fn grant_rejected(code: GrantRejection, reason: &str) -> ToolOut {
    ToolOut {
        text: format!(
            "Grant rejected ({}): {reason}. {REJECT_HINT}",
            code.as_str()
        ),
        data: json!({
            "status": "grant_rejected",
            "code": code.as_str(),
            "reason": reason,
            "hint": REJECT_HINT,
        }),
        is_error: true,
    }
}

fn handle_json(h: &GrantHandle) -> Value {
    json!({
        "grant_id": h.grant_id,
        "item": if h.item_name.is_empty() { &h.item } else { &h.item_name },
        "targets": h.targets,
        "status": h.status,
        "expires_at": h.expires_at,
        "once": h.once,
        "lease_expires_at": h.lease_expires_at,
        "output_mode": h.output_mode.as_str(),
        "command_pattern": h.command_pattern,
    })
}

fn pending(request_id: impl std::fmt::Display) -> ToolOut {
    let mut o = ToolOut::ok(
        format!("Approval pending (request {request_id}). {WAIT_HINT}"),
        json!({"status": "pending", "request_id": request_id.to_string(), "hint": WAIT_HINT}),
    );
    o.is_error = false;
    o
}

fn denied(reason: &str) -> ToolOut {
    ToolOut {
        text: format!("Access denied: {reason}. {DENIED_HINT}"),
        data: json!({"status": "denied", "reason": reason, "hint": DENIED_HINT}),
        is_error: true,
    }
}

fn ran_result(o: &sesa_client::exec::ExecOutcome) -> ToolOut {
    let mut data = json!({
        "status": "completed",
        "grant_id": o.grant_id,
        "grant_ids": o.grants.iter().map(|g| g.grant_id).collect::<Vec<_>>(),
        "item": o.item_name,
        "output_mode": o.output_mode.as_str(),
        "timed_out": o.timed_out,
        "hint": HANDLE_HINT,
    });
    if !o.warnings.is_empty() {
        data["warnings"] = json!(o.warnings);
    }
    let mut text = String::new();
    match o.output_mode {
        OutputMode::Masked => {
            data["exit_code"] = json!(o.exit_code);
            data["stdout"] = json!(o.stdout);
            data["stderr"] = json!(o.stderr);
            data["truncated"] = json!(o.truncated);
            text.push_str(&format!("exit code: {}\n", o.exit_code));
            if o.timed_out {
                text.push_str("the command timed out and was killed\n");
            }
            if !o.stdout.is_empty() {
                text.push_str(&format!("--- stdout ---\n{}\n", o.stdout.trim_end()));
            }
            if !o.stderr.is_empty() {
                text.push_str(&format!("--- stderr ---\n{}\n", o.stderr.trim_end()));
            }
            if o.truncated {
                text.push_str("output truncated to 32 KiB per stream\n");
            }
            if o.unmasked_short > 0 {
                text.push_str(
                    "note: some values are too short to be masked reliably; avoid printing anything\n",
                );
            }
        }
        OutputMode::ExitCodeOnly => {
            data["exit_code"] = json!(o.exit_code);
            text.push_str(&format!(
                "exit code: {} (output is suppressed by the grant)\n",
                o.exit_code
            ));
        }
        OutputMode::None => {
            let ok = o.exit_code == 0;
            data["success"] = json!(ok);
            text.push_str(&format!(
                "the command {} (output and exit code are suppressed by the grant)\n",
                if ok { "succeeded" } else { "failed" }
            ));
            if o.timed_out {
                text.push_str("it timed out and was killed\n");
            }
        }
    }
    if o.grants.len() > 1 {
        text.push_str(&format!(
            "grant_ids: {}. {HANDLE_HINT}",
            o.grants
                .iter()
                .map(|g| g.grant_id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else {
        text.push_str(&format!("grant_id: {}. {HANDLE_HINT}", o.grant_id));
    }
    ToolOut {
        text,
        data,
        is_error: o.timed_out,
    }
}

fn client_err(e: ClientError) -> ToolOut {
    match &e {
        ClientError::Connect { .. } => ToolOut::err(
            "Cannot reach the sesa daemon (sesad). Tell the user to start it; do not look for other sources of the secret.",
        ),
        ClientError::Rejected { .. }
        | ClientError::Server {
            code: ErrorCode::Unauthorized,
            ..
        } => ToolOut::err(format!(
            "sesa rejected the token ({e}). Tell the USER to run `sesa pair --name <agent>`."
        )),
        ClientError::Server {
            code: ErrorCode::Locked,
            ..
        } => ToolOut::err(
            "The vault is locked. Tell the user to unlock it (`sesa login <account>`) and wait.",
        ),
        _ => ToolOut::err(e.to_string()),
    }
}
