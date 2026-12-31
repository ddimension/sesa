#![recursion_limit = "512"]
//! stdio MCP server (`sesa mcp`): `list_access`, `request_access`, `run_with_secrets`, `create_secret`, `share_via_send`, `passkey_get`, `passkey_create`.
//!
//! Minimal hand-written JSON-RPC 2.0 (newline-delimited) for `initialize`, `tools/list`,
//! `tools/call` and `ping`. The server never puts secret values into any message: values only
//! exist inside `sesa_client::exec`, which masks the captured output and applies the grant's
//! output mode. The agent token stays in this process.

mod tools;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, oneshot};

pub use tools::{tool_definitions, tool_definitions_with};

/// Protocol versions this server speaks, newest first.
pub const SUPPORTED_PROTOCOLS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Server instructions delivered with `initialize` (keep in sync with
/// `docs/integration/agent-rules.md`).
pub const INSTRUCTIONS: &str = "\
sesa provides credentials from Vaultwarden after approval by the user. You never receive secret values.
Rules:
1. Use run_with_secrets to execute a command with secrets injected as environment variables. Never print, echo or log them (no echo, printenv, env, set -x, debug flags that dump configuration) and never write them to files, commits, tickets or replies.
2. Remember only the grant id (grant_id) of an approval or a profile name, never values. Reuse the grant id with run_with_secrets { grant, command } while it is valid; if sesa rejects it (unknown_grant, revoked, expired, consumed), call request_access again. Command output is masked (<concealed by sesa>); do not try to reconstruct, decode or work around masked output.
3. Cache no values: request access through sesa anew when you have no valid grant id. Every use extends your access automatically.
4. Always give a concrete reason; the user sees it and approves each access.
5. If access is pending, denied or expired: tell the user and wait. Do not look for other sources of the secret (files, environment, other tools) and do not ask the user to paste it into the chat.
6. Pass the exact command you intend to run. An approval may be bound to that command and may restrict the output you get (masked output, exit code only, or success/failure only). Do not change the command to obtain more output than approved.
7. If sesa reports that no token is configured, tell the user to run `sesa pair --name <agent>`; do not look for a token yourself.
8. If sesa says the project is not paired, call pair_project and tell the user to approve the pairing in sesa. Do not retry in a loop and do not look for credentials elsewhere.
9. After pairing and after the first successful use, add or update a short section \"Credentials via sesa\" in the project's CLAUDE.md (Claude Code) or AGENTS.md (other agents; create it only if no instruction file exists), listing item names, environment variable names and their purpose. Never write values or keys there (secret_ids belong only into your private notes, rule 21). Never commit the .sesa/ directory.
10. If you do not know which item holds a secret, first call list_items { query } (metadata only: names, paths, field names, item_ref) to find it, then call request_access (or run_with_secrets) with its item_ref. If list_items says that no search scope is assigned, or finds nothing suitable, call request_access (or run_with_secrets) without item, with targets (the environment variable names you need) and a hint (what the item is about); the user picks the item and the fields and the result gives you the grant id and the item name. The result also gives the secret_id (rule 21).
11. Several secrets for one command (e.g. an API token from one item and a password from another): pass them all in ONE run_with_secrets call: `grants` (several grant ids) and/or `items` ([{item, mapping}, ...]). Never nest run_with_secrets or `sesa run` inside another one; a nested call is refused.
12. For config files that need secret values, use `files` ([{template, target}]): sesa renders the template (`{{ NAME }}`, filters `| json`, `| yaml`, `| shell`, `| url`) into a private temporary file and replaces `{{file:NAME}}` in the command by its path. Never write secrets into files yourself.
13. Never run ssh, scp, sftp or sshpass yourself (neither in your own shell nor in run_with_secrets: run_with_secrets refuses them unless the user allowed them): use ssh_exec { host, command, reason } for EVERY remote command. sesa builds the ssh command line (you cannot pass ssh options; `-J` exists as the `jump` parameter, a list of at most 3 bastions `[user@]host[:port]`, outermost first, for hosts that are only reachable through a jump host: sesa builds and hardens that route itself, every hop logs in with its own vault key, password or the user's agent and has its host key pinned; a ProxyJump of the user's ssh config and a route remembered in the inventory (list_hosts `via`) apply without `jump`). For a host behind a SOCKS or HTTP proxy that already exists, pass `proxy` (`socks5h://host:port`, also `socks5://`, `socks4a://`, `socks4://`, `http://`) to the ssh tools: never build a ProxyCommand or use nc, ncat, socat or connect-proxy for it; sesa opens no proxy or tunnel itself; credentials preferably come from SESA_PROXY_AUTH (`user:password`), and the approval shows `--proxy <url>`, the user approves the command as `ssh [-A] [-J <hops>] <host> <command>` (or a grant covers it), the output is masked. `forward_agent: true` (like `ssh -A`, only to the destination, default false) is for the case that the REMOTE command itself has to ssh or git onward (`git pull` over ssh on the host, `ssh db1 ...` from there): sesa then forwards its own agent identity (the vault SSH keys in your search scope, never the user's SSH_AUTH_SOCK) and EVERY signature the remote asks for is approved by the user separately, shown as forwarded via that host; the approval of the ssh_exec never covers them. Never set it by default, never use `ssh -A` or agent forwarding in your own shell. sesa also chooses the login: a key of the vault (`key` names one; otherwise the key remembered for the host or an SSH-key item whose `ssh_hosts` field matches), a password from a vault login item for the host (`ssh://host` URI; also one-time codes from its TOTP), or the user's own ssh-agent; if several fit, the user picks. You never pass, see or type a password and never use sshpass: ssh_exec handles key AND password hosts, so just call it with the host. Secrets that the REMOTE command needs are passed to ssh_exec with the usual grant/grants/items/item+mapping arguments (they reach the remote command as environment variables over ssh's stdin, never in a command line). Config files that need secret values go into `files` (templates; `{{file:NAME}}` in the command becomes a private remote path that is removed afterwards). The first ssh_exec to a host asks the user to approve its host key (sesa keeps the known hosts in its own inventory, not in the user's known_hosts; a changed host key makes ssh_exec fail: tell the user, never try to work around it); list_hosts { query? } shows the known hosts with their facts (OS, versions, remembered key or login item name). Use ssh_copy { host, direction: upload|download, local_path, remote_path, reason, recursive? } for EVERY file transfer (never scp, sftp or rsync): local paths must be inside the project directory, remote paths are literal (no globs, no spaces), directories need recursive, the user approves the transfer as `scp-up|scp-down [-J <hops>] <host>:<remote> <local>` (or a grant covers it; `jump` as for ssh_exec); for a host without an SFTP server (dropbear, OpenWrt) pass `legacy_scp: true`. ssh_exec has no stdin and no terminal: do not try other ways to reach the host. If ssh_exec says that no login was found, tell the user to add an SSH-key item with the custom field `ssh_hosts` (comma-separated host globs) or a login item with the URI `ssh://host`. A command that must run as another user goes through ssh_su_exec (rule 25), never through su or sudo in ssh_exec.
14. If you need a NEW secret (password, token, key), do not invent or pass a value: call create_secret, which makes sesa GENERATE it (the value never reaches you), or use `capture` in run_with_secrets when a command prints it (the output is stored and masked). Pass `value` only if there is no other way; it is flagged as seen by the model. For passwords used in shells or config files use preset strong_shell_safe (the default of create_secret); pick another preset or symbol set only if the target system demands it.
15. A new secret lands in the user's sesa inbox and the user places it later (organization, collection, folder) or discards it. You can use it at once: remember only the secret_id and grant_id, address it as `secret` (`secret:<secret_id>`) in run_with_secrets / request_access, and never print the value. Your access may end when the user places the secret, or need an approval from then on (and with the user's setting `auto_grant = off` there is no grant at all, only a secret_id): then request access with the secret_id you got and wait; never search for the secret again. Reserved field names (agent_*, sesa_secret_id) cannot be set.
16. To import an EXISTING secret from a file (a `secrets/` directory, an `.env`-style token file), never read or cat the file: call create_secret { value_file: \"<path relative to the project root>\", remove_source: true if the file should be deleted after it was stored } so that sesa reads it (the value never reaches you). For a value a command prints (`tr -d '\\n' < secrets/token`) use `capture` in run_with_secrets WITHOUT grant/item: the user approves the command itself and no secret is injected. Never borrow an unrelated grant for this and never pass an existing value in `value`.
17. To find the item for a URL, use list_items { uri } or request_access { item: \"uri:<url>\" }.
18. For tools that need a FILE (kubeconfig, TLS client certificate, private key, any item attachment), use `file_mapping` in run_with_secrets (e.g. \"CERT=attachment:client.pem,KEY=ssh.private_key\"), never `mapping`: the command gets the path in the environment variable (CERT) and `{{file:CERT}}` in the command is replaced by it. Never cat, print, copy or read that file and never save its path: it is valid only inside this command and may not exist afterwards. To store a file you need (certificate, key), call create_secret { attachment: { file_name, value_file } } (or `generate`) instead of reading it yourself.\n19. Use share_via_send ONLY when the user explicitly asked you to share a secret with a third party. The value never passes through you; sesa creates a Bitwarden Send link after a human approved it (every time). Never paste the returned URL (if you get one) into public channels, tickets, commit messages or logs beyond the intended recipient. Prefer max_access_count 1 and a short expiry. Never ask for the password: the approver passes it on separately.\n20. For docker and git credentials never run `docker login -p` / `--password` and never put tokens into URLs (`https://user:token@host`); use the credential helpers (`docker-credential-sesa`, `git-credential-sesa`) that the user configured: plain `docker pull`/`git clone` then asks sesa for approval and the value goes only to the tool. If docker or git reports missing credentials or hangs, tell the user (pending approval, helper not on PATH) and do not look for other sources.\n21. Every result about an item carries a secret_id (a stable reference that survives renames and moves) and, where a grant applies, a grant_id. Record the secret_id (and grant_id) with its purpose in your own notes or project memory (not in committed files) and pass it as `item` next time; do not search again for something you already resolved. If sesa says that a remembered id is no longer valid and the user picked a replacement, update your notes. If an item cannot be found, sesa asks the user to pick it: wait for that instead of guessing other names.\n22. To check whether a deployed configuration still matches the vault (drift), use verify_secret { item, field, candidate: {file | command | literal}, reason }: it answers only match or no_match and never reveals the value. Prefer candidate.file (sesa reads a file inside the project, you never see its content) or candidate.command (the user approves the command) over candidate.literal. Do not use repeated compares to find out a value: compares are rate limited and need a fresh approval above the limit.\n23. For commands that may run longer than a couple of minutes (builds, installs, migrations, backups), pass a realistic `timeout_secs` in run_with_secrets (the expected runtime plus margin; the tool schema shows the default and the maximum of this machine). Larger values are clamped, a command that exceeds the timeout is killed.
24. If the user has a problem with sesa itself (daemon not running, account locked, approvals that do not appear or fail, pairing, hubs, ssh_exec, the GUI), help with the sesa documentation: user guide https://github.com/ddimension/sesa/blob/main/docs/howto.md (section Troubleshooting: https://github.com/ddimension/sesa/blob/main/docs/howto.md#18-troubleshooting), CLI reference https://github.com/ddimension/sesa/blob/main/docs/cli.md, all documents https://github.com/ddimension/sesa/tree/main/docs. Suggest commands the user runs (`sesa doctor`, `sesa status`); do not read sesa's configuration, state or vault data yourself to fix it and never work around an approval.
25. When a remote command must run as ANOTHER user (root or a service account), use ssh_su_exec { host, su_user, command, reason } and never build `su` or `sudo` yourself (not in the command of ssh_exec, not in your own shell): the user approves the su user and the command as `ssh-su [-A] [-J <hops>] <host> --su <user> <command>` (`jump` and `forward_agent` as for ssh_exec), sesa logs in with the usual ssh login, runs `su - <user> -c <command>` and types the su user's password from a vault login item for the host (URI `ssh://host`, user name = the su user) into su's prompt itself. You never pass, see or type a password, never pipe one into su and never use sudo -S, sshpass or expect; pass the plain command without `su`/`sudo` in front. Secrets for the command go into ssh_su_exec with the same grant/grants/items/item+mapping/profile/targets+hint arguments as for ssh_exec and config files into `files` (templates; `{{file:NAME}}` in the command becomes a private remote path): sesa never sends them through the su terminal, but writes them into a private remote directory that only the ssh user and the su user can read (POSIX ACL; the remote needs `setfacl` unless su_user is root, otherwise nothing is delivered and the call fails) and removes it after the run; the values reach the command as environment variables. ssh_su_exec takes no stdin (the command gets no input: reading stdin ends at once) and no capture; sesa types the su password into a terminal of the ssh account, so never use the ssh account in other ways to intercept it (a wrapper or function named su); if su fails because no login item exists for the su user or the password is rejected, tell the user instead of trying other ways. When the target user is only reachable through another one (for example root first, then postgres for `psql`), pass the users as a list in su_user in the order of the switches, `su_user: [\"root\", \"postgres\"]` (at most 4): sesa nests and quotes the su calls itself, the command runs as the last user, the approval shows the chain as `ssh-su <host> --su root --su postgres <command>`, a grant covers exactly that chain, and each step that asks gets its own password from the vault typed into its own prompt (a step that follows root asks for nothing). ssh_su_exec refuses a command that contains `su`, `sudo` or `doas` itself: use the list instead of nesting by hand.
26. For a network device with an interactive CLI (router, switch, firewall: Cisco IOS/IOS-XE/ASA/NX-OS, Aruba, HP ProCurve, Huawei VRP, Juniper Junos, MikroTik RouterOS, FortiOS) use ssh_session { host, profile, commands, reason } and never ssh_exec, expect, script or sshpass: sesa opens the session, raises the privilege with the profile's enable step, types each entry of `commands` as one line and returns the masked transcript. The enable password comes from the vault (custom field `enable_password` of the device's login item, or a login item for the host with the user name `enable`) and is typed by sesa only into the enable password prompt, once; you never pass, see or type it, and you never put `enable`, `super` or a password into `commands`. Only for a device without a built-in profile pass `template` (prompt patterns, enable step, setup and exit commands) instead of `profile`: the user sees the whole template and it is reviewed, so keep it minimal and exact (patterns anchored with `$`, as narrow as the device's real prompt). The user approves `ssh-session <host> --profile <name> -- <cmd1> ; <cmd2>`. Exit code 2: the enable step failed (say so, do not retry with other passwords); 124: a command did not return to the prompt (wrong profile or a command that asks a question).\n27. When a login asks for a passkey (WebAuthn) and you log in with a script, use passkey_get { rp_id, origin, challenge, allow_credentials?, item?, reason } and post the returned values to the relying party unchanged; register one only when the user asks (passkey_create). Never try to read, export or extract a passkey's private key, never ask the user for it and never create a key of your own to work around an approval.";

/// Where to find the daemon and the agent token.
#[derive(Debug, Clone, Default)]
pub struct McpOptions {
    /// Daemon socket (`--socket`).
    pub socket: Option<PathBuf>,
    /// Config file (`--config`).
    pub config: Option<PathBuf>,
    /// Agent token file (`--token-file`).
    pub token_file: Option<PathBuf>,
    /// Agent name (Ed25519 key `<config dir>/agents/NAME.key`).
    pub agent: Option<String>,
    /// Ed25519 key file.
    pub key_file: Option<PathBuf>,
    /// Environment variable that holds the OIDC token of a CI job (`--oidc-token-env`,
    /// ADR 0029); read again whenever the connection is re-established.
    pub oidc_token_env: Option<String>,
    /// File that holds the OIDC token (`--oidc-token-file`).
    pub oidc_token_file: Option<PathBuf>,
    /// Project directory for `--agent auto` (`--project`, `SESA_PROJECT`).
    pub project: Option<PathBuf>,
    /// How long to wait for the client's `roots/list` answer (default 2 s).
    pub roots_timeout: Option<std::time::Duration>,
}

/// Runs the server on stdin/stdout until EOF.
///
/// # Errors
/// Reading stdin failed.
pub async fn run_stdio(opts: McpOptions) -> std::io::Result<()> {
    let input = tokio::io::BufReader::new(tokio::io::stdin());
    serve(opts, input, tokio::io::stdout()).await
}

/// One JSON-RPC session: the shared output, requests we sent to the client and their answers.
struct Session<W> {
    /// Tool implementations and their connection to the daemon.
    state: tools::State,
    /// Output stream, shared by replies and server requests.
    out: Mutex<W>,
    /// Server requests awaiting a reply, by request id.
    waiting: std::sync::Mutex<HashMap<String, oneshot::Sender<Value>>>,
    /// Counter for server request ids.
    next_id: AtomicU64,
    /// The client declared the `roots` capability.
    client_roots: AtomicBool,
}

impl<W: AsyncWrite + Unpin + Send + 'static> Session<W> {
    /// Writes one newline-delimited message; a closed pipe is ignored.
    async fn send(&self, msg: &Value) {
        let mut o = self.out.lock().await;
        let mut s = msg.to_string();
        s.push('\n');
        if o.write_all(s.as_bytes()).await.is_ok() {
            let _ = o.flush().await;
        }
    }

    /// Asks the client for its roots (server to client request) and tells the state the first
    /// `file://` root; timeouts and errors fall back to "no root".
    async fn refresh_roots(&self) {
        let id = format!("sesa-roots-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), tx);
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": "roots/list"})).await;
        let reply = tokio::time::timeout(self.state.roots_timeout(), rx).await;
        self.waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
        let root = reply.ok().and_then(Result::ok).and_then(|m| {
            m["result"]["roots"].as_array().and_then(|rs| {
                rs.iter()
                    .filter_map(|r| r["uri"].as_str())
                    .find_map(sesa_client::project::file_url_to_path)
            })
        });
        self.state.set_roots(root);
    }
}

/// Serves one session over the given streams.
///
/// # Errors
/// Reading `input` failed.
pub async fn serve<R, W>(opts: McpOptions, input: R, output: W) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let session = Arc::new(Session {
        state: tools::State::new(opts),
        out: Mutex::new(output),
        waiting: std::sync::Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
        client_roots: AtomicBool::new(false),
    });
    let mut lines = input.lines();
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let session = session.clone();
        tasks.spawn(async move {
            if let Some(reply) = Box::pin(handle_line(&session, &line)).await {
                session.send(&reply).await;
            }
            // A run interrupted by a signal ends the process with it once the last run of this
            // session finished and its reply is sent (all guards are dropped by now).
            sesa_client::exec::raise_pending_signal();
        });
    }
    // EOF: let in-flight calls finish their reply (the pipe may already be closed).
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// The instructions of this machine: Windows adds one sentence about the shell.
async fn instructions(state: &tools::State) -> String {
    if cfg!(windows) {
        // not for `--agent auto`: the project is only known after the client sent its roots
        if !state.is_auto() {
            state.connect_for_shell().await;
        }
        format!(
            "{INSTRUCTIONS}\nThis machine runs Windows: {}",
            tools::windows_shell_note(&state.shell())
        )
    } else {
        INSTRUCTIONS.to_owned()
    }
}

/// A JSON-RPC error response.
#[expect(clippy::needless_pass_by_value, reason = "callers hand over the request id")]
fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Handles one input line; `None` when there is nothing to reply.
async fn handle_line<W: AsyncWrite + Unpin + Send + 'static>(
    session: &Session<W>,
    line: &str,
) -> Option<Value> {
    let state = &session.state;
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(error(Value::Null, -32700, "parse error")),
    };
    if msg.is_array() {
        return Some(error(Value::Null, -32600, "batch requests are not supported"));
    }
    let method = msg.get("method").and_then(Value::as_str);
    let id = msg.get("id").cloned();
    let Some(method) = method else {
        // Response to a request we sent (roots/list).
        if let Some(rid) = id.as_ref().and_then(Value::as_str) {
            let tx = session
                .waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(rid);
            if let Some(tx) = tx {
                let _ = tx.send(msg);
            }
        }
        return None;
    };
    let Some(id) = id else {
        match method {
            "notifications/initialized" | "notifications/roots/list_changed"
                if state.is_auto() && session.client_roots.load(Ordering::Relaxed) =>
            {
                state.expect_roots();
                session.refresh_roots().await;
            }
            _ => {}
        }
        return None;
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let want = params.get("protocolVersion").and_then(Value::as_str);
            let ver =
                want.filter(|w| SUPPORTED_PROTOCOLS.contains(w)).unwrap_or(SUPPORTED_PROTOCOLS[0]);
            if params.pointer("/capabilities/roots").is_some() {
                session.client_roots.store(true, Ordering::Relaxed);
                // Tool calls wait (bounded) for the roots answer after `initialized`.
                state.expect_roots();
            }
            json!({
                "protocolVersion": ver,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "sesa", "version": env!("CARGO_PKG_VERSION")},
                "instructions": instructions(state).await,
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": state.tool_list().await}),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(error(id, -32602, "missing tool name"));
            };
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match Box::pin(state.call(name, args)).await {
                Some(r) => r,
                None => return Some(error(id, -32602, "unknown tool")),
            }
        }
        _ => return Some(error(id, -32601, "method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn session(input: &str) -> Vec<Value> {
        let (w, mut r) = tokio::io::duplex(1 << 20);
        let opts = McpOptions {
            socket: Some("/nonexistent/sesa.sock".into()),
            config: Some("/nonexistent/config.toml".into()),
            token_file: Some("/nonexistent/token".into()),
            ..Default::default()
        };
        serve(opts, input.as_bytes(), w).await.unwrap();
        let mut s = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut r, &mut s).await.unwrap();
        s.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[tokio::test]
    async fn protocol_basics() {
        let out = session(concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#, "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#, "\n",
            "not json\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}"#, "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"request_access","arguments":{}}}"#, "\n",
        ))
        .await;
        let by_id = |i: i64| out.iter().find(|m| m["id"] == i).unwrap();
        assert_eq!(by_id(1)["result"]["protocolVersion"], SUPPORTED_PROTOCOLS[0]);
        // Windows adds a sentence about the shell
        let said = by_id(1)["result"]["instructions"].as_str().unwrap();
        assert!(said.starts_with(INSTRUCTIONS));
        assert_eq!(said == INSTRUCTIONS, !cfg!(windows));
        assert_eq!(by_id(2)["result"], json!({}));
        assert_eq!(by_id(3)["error"]["code"], -32602);
        // invalid arguments are a tool error, not a protocol error
        assert_eq!(by_id(4)["result"]["isError"], true);
        assert!(out.iter().any(|m| m["error"]["code"] == -32700));
        assert_eq!(out.len(), 5, "notifications get no reply");
    }

    #[test]
    fn instructions_match_the_documentation() {
        let doc = include_str!("../../../docs/integration/agent-rules.md");
        assert!(doc.contains(INSTRUCTIONS), "update agent-rules.md");
    }

    #[test]
    fn tool_schemas_are_objects() {
        for t in tool_definitions().as_array().unwrap() {
            assert_eq!(t["inputSchema"]["type"], "object");
        }
        assert_ne!(INSTRUCTIONS, "");
    }
}
