//! Tool definitions and implementations. Nothing in here ever holds a secret value; results
//! are built from handles, statuses and the already masked output of `sesa_client::exec`.

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sesa_client::exec::{
    DEFAULT_MAX_OUTPUT, ExecCommand, ExecError, ExecResult, ExecSpec, run_with_secrets,
};
use sesa_client::proto::{ClientKind, ErrorCode, GrantHandle};
use sesa_client::{AccessOutcome, AccessParams, Client, Error as ClientError};
use sesa_core::model::{AccessMode, GrantStatus, OutputMode};
use tokio::sync::Mutex;

use crate::McpOptions;

const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 900;
const NO_TOKEN: &str = "No sesa agent token is configured for this MCP server. Tell the USER to run \
`sesa pair --name <agent>` (and approve the pairing), then start the MCP server again with \
`--agent <agent>` (or `--key-file <file>`, `--token-file <file>`, SESA_AGENT, SESA_TOKEN_FILE). Do not look for credentials yourself.";
const VALUES_HINT: &str = "Values were not stored; call run_with_secrets again when needed.";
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
            "name": "list_access",
            "title": "List your sesa access",
            "description": "List the access grants you currently hold (handles only, never values): grant_id, item, target environment variable names, expiry, lease expiry, output mode and command pattern. Remember only the handle, never values.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "request_access",
            "title": "Request access to secrets",
            "description": "Ask the user to approve access to fields of a Vaultwarden item and wait for the decision (up to the daemon's approval timeout). Returns only the status (granted/pending/denied) and a grant_id, never values. You never receive secret values; use run_with_secrets to use them. This is a dry run: it does not read values, count a use or consume 'once' approvals. Always give a concrete reason. If denied or expired, tell the user; do not look for other sources.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": {"type": "string", "description": "Item name, UUID or vw:// reference. Not needed with `profile`."},
                    "mapping": {"type": "string", "description": "Environment mapping, e.g. DB_USER=username,DB_PASS=password (selectors: username, password, totp, uri, notes, field:<name>). Not needed with `profile`."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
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
            "description": "Run `sh -c <command>` with the secrets injected as environment variables and return the exit code and the masked output (secret values appear as <concealed by sesa>; each stream is cut at 32 KiB). The approval may restrict the output (exit code only, or success/failure only). You never receive secret values: never print, echo or log them (no echo, printenv, env, set -x), never write them to files, commits or replies, and do not try to reconstruct masked output. Pass the exact command you intend to run; the approval may be bound to it. Specify the access with `grant_id`, `profile`, or `item` + `mapping`. If access is pending, denied or expired, tell the user and wait; do not look for other sources. Values are not stored: call this tool again whenever needed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant_id": {"type": "string", "description": "Handle from list_access."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
                    "item": {"type": "string", "description": "Item name, UUID or vw:// reference."},
                    "mapping": {"type": "string", "description": "Environment mapping, e.g. DB_PASS=password. Optional with grant_id/profile (narrows nothing, replaces the stored mapping)."},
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
    reason: String,
    command: Option<String>,
    wait: Option<bool>,
}

#[derive(Deserialize)]
struct RunArgs {
    grant_id: Option<String>,
    profile: Option<String>,
    item: Option<String>,
    mapping: Option<String>,
    command: String,
    cwd: Option<String>,
    reason: String,
    timeout_secs: Option<u64>,
}

/// Session state: the lazily opened daemon connection.
pub struct State {
    opts: McpOptions,
    client: Mutex<Option<Client>>,
}

impl State {
    pub fn new(opts: McpOptions) -> Self {
        Self {
            opts,
            client: Mutex::new(None),
        }
    }

    pub async fn call(&self, name: &str, args: Value) -> Option<Value> {
        let out = match name {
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
        let mut g = self.client.lock().await;
        if let Some(c) = g.as_ref().filter(|c| !c.is_closed()) {
            return Ok(c.clone());
        }
        let paths = self.paths()?;
        let src = sesa_client::CredSources {
            agent: self.opts.agent.clone(),
            key_file: self.opts.key_file.clone(),
            token_file: self.opts.token_file.clone(),
        };
        let creds = sesa_client::load_creds(&src, &paths.config_file, |k| std::env::var(k).ok())
            .map_err(|e| {
                tracing::warn!("no usable agent credentials: {e}");
                ToolOut::err(NO_TOKEN)
            })?;
        let c = Client::connect_creds(&paths.socket, &creds, ClientKind::Mcp)
            .await
            .map_err(client_err)?;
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
            Err(e) => return client_err(e),
        };
        let items: Vec<Value> = grants.iter().map(handle_json).collect();
        let active = grants
            .iter()
            .filter(|g| g.status == GrantStatus::Active)
            .count();
        ToolOut::ok(
            format!(
                "{} grant(s), {active} active. Use grant_id with run_with_secrets. No values are shown.",
                grants.len()
            ),
            json!({"grants": items}),
        )
    }

    /// `(item, mapping)` from profile or explicit arguments.
    fn target(
        &self,
        profile: Option<&str>,
        item: Option<String>,
        mapping: Option<String>,
    ) -> Result<(String, String), ToolOut> {
        let prof = profile.map(|p| self.resolve_profile(p)).transpose()?;
        let item = item
            .or_else(|| prof.as_ref().map(|p| p.item.clone()))
            .ok_or_else(|| ToolOut::err("`item` (or `profile`) is required"))?;
        let mapping = mapping
            .or_else(|| prof.map(|p| p.map))
            .ok_or_else(|| ToolOut::err("`mapping` (or `profile`) is required"))?;
        Ok((item, mapping))
    }

    async fn request_access(&self, a: RequestArgs) -> ToolOut {
        let (item, mapping) = match self.target(a.profile.as_deref(), a.item, a.mapping) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let wait = a.wait.unwrap_or(true);
        let params = AccessParams {
            item,
            mapping,
            reason: a.reason,
            mode: AccessMode::Exec,
            wait,
            command: a.command,
            dry_run: true,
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
                ..
            }) => ToolOut::ok(
                format!(
                    "Access granted (grant_id {grant_id}, output mode {output_mode}). Use run_with_secrets to use it. {VALUES_HINT}"
                ),
                json!({
                    "status": "granted",
                    "grant_id": grant_id,
                    "output_mode": output_mode.as_str(),
                    "lease_expires_at": lease_expires_at,
                    "hint": VALUES_HINT,
                }),
            ),
            Ok(AccessOutcome::Pending { request_id }) => pending(request_id),
            Ok(AccessOutcome::Denied { reason }) => denied(&reason),
            Err(e) => client_err(e),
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
        let (item, mapping) = if let Some(gid) = &a.grant_id {
            let grants = match c.list_grants().await {
                Ok(g) => g,
                Err(e) => return client_err(e),
            };
            let Some(h) = grants
                .iter()
                .find(|h| h.grant_id.to_string() == *gid && h.status == GrantStatus::Active)
            else {
                return ToolOut::err(format!(
                    "no active grant {gid}; call list_access, or request access first. {DENIED_HINT}"
                ));
            };
            (
                h.item.clone(),
                a.mapping.clone().unwrap_or_else(|| h.mapping.clone()),
            )
        } else {
            match self.target(a.profile.as_deref(), a.item.clone(), a.mapping.clone()) {
                Ok(t) => t,
                Err(e) => return e,
            }
        };
        let mut spec = ExecSpec::new(item, mapping, a.reason, ExecCommand::Shell(a.command));
        spec.cwd = a.cwd.map(PathBuf::from);
        spec.capture = true;
        spec.timeout = Some(Duration::from_secs(
            a.timeout_secs
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS),
        ));
        spec.max_output = DEFAULT_MAX_OUTPUT;
        match run_with_secrets(&c, spec).await {
            Ok(ExecResult::Ran(o)) => ran_result(&o),
            Ok(ExecResult::Pending { request_id }) => pending(request_id),
            Ok(ExecResult::Denied { reason }) => denied(&reason),
            Err(ExecError::Client(e)) => client_err(e),
            Err(e @ ExecError::Spawn { .. }) => ToolOut::err(e.to_string()),
            Err(ExecError::Io(e)) => ToolOut::err(format!("I/O error: {e}")),
        }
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
        "output_mode": o.output_mode.as_str(),
        "timed_out": o.timed_out,
        "hint": VALUES_HINT,
    });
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
    text.push_str(VALUES_HINT);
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
