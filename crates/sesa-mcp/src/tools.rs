//! Tool definitions and implementations. Nothing in here ever holds a secret value; results
//! are built from handles, statuses and the already masked output of `sesa_client::exec`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sesa_client::exec::{
    CaptureSpec, DEFAULT_MAX_OUTPUT, ExecCommand, ExecError, ExecResult, ExecSpec, Extract,
    run_with_secrets,
};
use sesa_client::project::{
    self, AnchorInfo, Pairing, ProjectFile, RootInputs, agent_type_for_label, ensure_gitignore,
};
use sesa_client::proto::{
    ClientKind, ErrorCode, GrantHandle, McpExecLimits as ExecLimits, SendDeliver, VerifyResult,
};
use sesa_client::shell::{self, Shell};
use sesa_client::verify::{CommandCandidate, Extract as VerifyExtract};
use sesa_client::{
    AccessOutcome, AccessParams, AgentKey, Client, Error as ClientError, PairOutcome, ShareOutcome,
    ShareParams, VerifyOutcome, VerifyParams,
};
use sesa_core::ids::GrantId;
use sesa_core::model::{AccessMode, GrantStatus, OutputMode};
use sesa_core::policy::GrantRejection;
use sesa_core::secret::{
    self, CustomFieldKind, CustomFieldSpec, GenSpec, NewItemKind, NewItemSpec, PlacementHints,
    SecretSource, SecretTarget, UriMatch, UriSpec,
};
use tokio::sync::{Mutex, watch};

use crate::McpOptions;
use sesa_client::valuefile::Trim;

/// Built-in `[mcp]` exec timeouts, used until (or unless) the daemon reports the configured ones.
const BUILTIN_LIMITS: ExecLimits = ExecLimits { default_secs: 120, max_secs: 900 };
/// Error when the server has no agent credentials.
const NO_TOKEN: &str = "No sesa agent token is configured for this MCP server. Tell the USER to run \
`sesa pair --name <agent>` (and approve the pairing), then start the MCP server again with \
`--agent <agent>` (or `--key-file <file>`, `--token-file <file>`, SESA_AGENT, SESA_TOKEN_FILE). Do not look for credentials yourself.";
/// Hint for an `--agent auto` project that is not paired.
const UNPAIRED: &str =
    "This project is not paired with sesa. Call pair_project (the user must approve it in sesa).";
/// Asks the agent to document its usage after pairing.
const DOC_HINT: &str = "After the user approved: add or update a short section \"Credentials via sesa\" in this project's CLAUDE.md (Claude Code) or AGENTS.md (other agents; create it only if no instruction file exists), listing item names, environment variable names and their purpose. Never write values, ids or keys there. Do not commit the .sesa/ directory.";
/// Follow-up for a new secret that has an automatic grant.
const SECRET_HINT: &str = "Remember only the secret_id (and grant_id), never values. The secret is in the user's sesa inbox until the user places it; you can use it at once: run_with_secrets { secret: \"<secret_id>\", mapping: \"ENV_NAME\", command } or { grant: \"<grant_id>\", command }. Your access may end when the user places the secret (or need an approval from then on): if a call is refused, request access with the secret_id you got (request_access { item: \"<secret_id>\" }) and never search for the secret again. Never print the value.";
/// Follow-up for a new secret without an automatic grant.
const NO_GRANT_HINT: &str = "No automatic grant was created (the user's setting [inbox] auto_grant = off): every use of the secret needs an approval. Request access with the secret_id you got (request_access { item: \"<secret_id>\", ... } or run_with_secrets { secret: \"<secret_id>\", ... }) and wait; never search for the secret again. Remember only the secret_id, never values. Never print the value.";
/// Follow-up when a grant handle is returned.
const HANDLE_HINT: &str = "Remember only the grant_id: reuse it with run_with_secrets { grant, command } while it is valid. Values were not stored.";
/// Follow-up when a grant is rejected.
const REJECT_HINT: &str = "The grant cannot be used (any more): call request_access again, with the item or with targets and a hint. Do not look for other sources of the secret.";
/// Follow-up for a compare result; discourages guessing by repeated compares.
const VERIFY_HINT: &str = "Only match / no_match was returned; the stored value was not revealed and nothing else about it is known. Do not try to learn it by repeated compares (they are rate limited and need a fresh approval).";
/// Added when the user replaced a stale remembered id.
const STALE_HINT: &str = "The remembered id is no longer valid; the user picked a replacement. Update your notes with the new secret_id.";
/// What the model is told to do while an approval is pending.
const WAIT_HINT: &str = if cfg!(windows) {
    "Tell the user that approval is needed (in the sesa GUI) and wait. \
     Do not look for other sources of the secret and do not ask the user to paste it into the chat."
} else {
    "Tell the user that approval is needed (they can run `sesa approve`) and wait. \
     Do not look for other sources of the secret and do not ask the user to paste it into the chat."
};
/// Follow-up after a denial or expiry.
const DENIED_HINT: &str = "Tell the user the access was denied or has expired. Do not work around it: \
do not look for other sources of the secret and do not ask for it in the chat.";

/// A tool result: text for the model plus structured content, never any secret value.
pub struct ToolOut {
    /// Text shown to the model.
    text: String,
    /// `structuredContent` of the reply.
    data: Value,
    /// Becomes `isError`.
    is_error: bool,
}

impl ToolOut {
    /// A successful result.
    fn ok(text: impl Into<String>, data: Value) -> Self {
        Self { text: text.into(), data, is_error: false }
    }
    /// An error result.
    fn err(text: impl Into<String>) -> Self {
        let text = text.into();
        Self { data: json!({"status": "error", "message": text}), text, is_error: true }
    }
    /// MCP `CallToolResult` form.
    fn into_json(self) -> Value {
        json!({
            "content": [{"type": "text", "text": self.text}],
            "structuredContent": self.data,
            "isError": self.is_error,
        })
    }
}

/// The tool list with the built-in exec timeouts.
#[must_use]
pub fn tool_definitions() -> Value {
    tool_definitions_with(BUILTIN_LIMITS)
}

/// The tool list with the effective exec timeouts of this machine (`[mcp]`): they appear in
/// the `timeout_secs` schema (`maximum`) and description of `run_with_secrets`.
#[must_use]
pub fn tool_definitions_with(limits: ExecLimits) -> Value {
    tool_definitions_for(limits, &shell::default_shell())
}

/// [`tool_definitions_with`] for the given shell of command strings (only named on Windows).
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
fn tool_definitions_for(limits: ExecLimits, shell: &Result<Shell, String>) -> Value {
    let max_secs = limits.max_secs;
    let timeout_help = format!(
        "Kill the command after this many seconds. Always set it to the realistic expected runtime of the command (default {}, max {} on this machine; larger values are clamped to the max, 0 and negative values are rejected).",
        limits.default_secs, limits.max_secs
    );
    let mut tools = json!([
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
            "name": "list_items",
            "title": "Find vault items in your search scope",
            "description": "Search the Vaultwarden items inside the search scope the user assigned to you. Returns METADATA only: name, type, path (instance > account > vault or organization > collection/folder), the names of the non-empty fields, attachment names and sizes, optional URI hosts (only if the user enabled it) and an item_ref. Never values, notes or full URIs. Use the item_ref in request_access / run_with_secrets. Without an assigned scope this tool fails; then request access without `item` so that the user picks it. Results are paged: pass next_cursor back as `cursor`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Fuzzy / substring search over the item name (and URI host when enabled)."},
                    "type": {"type": "string", "enum": ["login", "secure_note", "card", "identity", "ssh_key"], "description": "Only items of this type."},
                    "path": {"type": "string", "description": "Only items in this folder or collection path (including sub-levels), e.g. \"Infra/Switches\"."},
                    "uri": {"type": "string", "description": "A URL or host name (e.g. \"https://netbox.example.org\"): only items with a login URI that matches it (Bitwarden match types: base domain by default, host, starts with, exact, regular expression; never = excluded). Matching happens on the user's machine; you never see the stored URIs."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Page size (default 50, max 200)."},
                    "cursor": {"type": "string", "description": "next_cursor of the previous page."}
                },
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "request_access",
            "title": "Request access to secrets",
            "description": "Ask the user to approve access to fields of a Vaultwarden item and wait for the decision (up to the daemon's approval timeout). Returns the status (granted/pending/denied) and a grant_id, never values. Remember only the grant_id and reuse it with run_with_secrets { grant, command } while it is valid. You never receive secret values. This is a dry run: it does not read values, count a use or consume 'once' approvals. Always give a concrete reason. If you do not know the item, omit `item` and give `targets` (environment variable names, optionally NAME=field) and a `hint` (what the item is about, e.g. \"netbox\"): the user picks the item and the fields, and the result names the item. With `grant` it re-checks an existing grant (and may ask the user to extend it). If denied or expired, tell the user; do not look for other sources.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": {"type": "string", "description": "Item name, UUID or vw:// reference, `uri:<url-or-host>` (the item whose login URI matches; several matches: the user picks among them; none: the user picks the item) or a remembered secret_id (`secret:<id>`, a bare agent secret id, or the vw:// reference returned as secret_id; an unknown or stale one lets the user pick a replacement). Not needed with `profile`, `grant` or `targets`."},
                    "secret": {"type": "string", "description": "A secret_id from create_secret/capture; `mapping` is then the environment variable name."},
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
            "name": "create_secret",
            "title": "Create a secret",
            "description": "Create a NEW secret that sesa generates itself: the value never reaches you. Default: a 32 character shell-safe password (preset strong_shell_safe) for a new item (`name`, optional username/uris/notes/fields/placement hints); or add/overwrite a field of an `existing` item. `generate` selects the generator: {kind: password (preset strong_shell_safe (default: 32 chars, a-z A-Z 0-9 and the symbols @%+=_-.,: without ambiguous characters Il1O0o|, every class present, never starting with `-`; safe unquoted in shells, URLs and config files) | strong (32 chars, symbols !@#$%^&*) | config_safe (32 chars, symbols _-.) | alnum (32 chars, no symbols); explicit fields override the preset: length 8-128, lowercase, uppercase, digits, symbols (none | bitwarden | shell_safe | config_safe | custom:<chars>; printable ASCII without spaces, letters, digits or duplicates; legacy true = bitwarden, false = none), avoid_ambiguous, require_each_class (default true), min_lowercase, min_uppercase, min_digits, min_symbols),  passphrase (words 3-20, separator, capitalize, include_number), hex|base64 (bytes), uuid}. No approval is needed; the entry lands in the user's sesa inbox (the user places it into an organization/collection/folder or discards it) and you can use it immediately. Result: secret_id and grant_id (remember only these; use `secret:<secret_id>` or the grant with run_with_secrets). Your access may end when the user places the secret or need an approval from then on; with the user's setting auto_grant = off there is no grant_id at all: then request access with the secret_id you got and never search for the secret again. Prefer `generate` (or `capture` in run_with_secrets) over `value`. `value` lets you pass a value you already know; it is allowed but flagged in the inbox and audit as agent-supplied (seen by the model) - never use it for existing secrets. To import an existing secret FILE use `value_file` (never read the file yourself; `remove_source: true` deletes it after it was stored). You never receive the value; never print it. Field names agent_* and sesa_secret_id are reserved.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Name of the new item (for a new item target)."},
                    "item_type": {"type": "string", "enum": ["login", "secure_note"], "description": "Type of the new item (default login)."},
                    "username": {"type": "string", "description": "Username of the new item (not secret)."},
                    "uris": {"type": "array", "items": {"type": "object", "properties": {"uri": {"type": "string"}, "match": {"type": "string", "enum": ["domain", "host", "starts_with", "exact", "regex", "never"]}}, "required": ["uri"], "additionalProperties": false}, "description": "URIs of the new item with optional match type."},
                    "notes": {"type": "string", "description": "Notes of the new item (not secret)."},
                    "fields": {"type": "array", "items": {"type": "object", "properties": {"name": {"type": "string"}, "value": {"type": "string"}, "type": {"type": "string", "enum": ["text", "boolean"]}}, "required": ["name", "value"], "additionalProperties": false}, "description": "Non-secret custom fields (text or boolean). Names starting with agent_ and sesa_secret_id are reserved."},
                    "placement": {"type": "object", "properties": {"account": {"type": "string"}, "org": {"type": "string"}, "collections": {"type": "array", "items": {"type": "string"}}, "folder": {"type": "string"}}, "additionalProperties": false, "description": "Placement HINTS for the user (account, organization, collections, folder); the user decides."},
                    "field": {"type": "string", "description": "Field of the new item that receives the value: password (default), username, totp, notes or field:<name> (hidden custom field). A TOTP seed must be base32 or an otpauth:// URI."},
                    "existing": {"type": "object", "properties": {"item": {"type": "string", "description": "Item name, UUID or vw:// reference of an EXISTING item."}, "field": {"type": "string", "description": "password, totp, field:<name>, ..."}}, "required": ["item", "field"], "additionalProperties": false, "description": "Instead of a new item: add or overwrite a field of an existing item. The existing item is NOT changed until the user places the entry."},
                    "purpose": {"type": "string", "description": "What the secret is for (shown to the user and recorded in the item)."},
                    "generate": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["password", "passphrase", "hex", "base64", "uuid"]}, "preset": {"type": "string", "enum": ["strong_shell_safe", "strong", "config_safe", "alnum"], "description": "password: starting point (default strong_shell_safe); explicit fields override it"}, "length": {"type": "integer", "description": "password length 8-128"}, "lowercase": {"type": "boolean"}, "uppercase": {"type": "boolean"}, "digits": {"type": "boolean"}, "symbols": {"type": "string", "description": "none | bitwarden (!@#$%^&*) | shell_safe (@%+=_-.,:) | config_safe (_-.) | custom:<chars>"}, "avoid_ambiguous": {"type": "boolean", "description": "removes Il1O0o|"}, "require_each_class": {"type": "boolean", "description": "every enabled class appears at least once (default true)"}, "min_lowercase": {"type": "integer"}, "min_uppercase": {"type": "integer"}, "min_digits": {"type": "integer"}, "min_symbols": {"type": "integer"}, "words": {"type": "integer"}, "separator": {"type": "string"}, "capitalize": {"type": "boolean"}, "include_number": {"type": "boolean"}, "bytes": {"type": "integer"}}, "required": ["kind"], "description": "How sesa generates the value (default: password, preset strong_shell_safe, 32 characters). For passwords used in shells or config files keep the default."},
                    "value": {"type": "string", "description": "Discouraged: a value you already know. Flagged as agent-supplied (seen by the model)."},
                    "value_file": {"type": "string", "description": "Import an EXISTING secret from a file: path relative to the project root (no `..`, no symlink out of the project, regular file, at most 16 KiB). sesa reads it; the content never reaches you (never cat the file). Origin: imported-file (path recorded, never the content)."},
                    "trim": {"type": "string", "enum": ["newline", "none"], "description": "With value_file: `newline` (default) strips one trailing newline, `none` keeps the content as is."},
                    "remove_source": {"type": "boolean", "description": "With value_file: delete the file after the secret was stored in the inbox (only inside the project)."},
                    "attachment": {"type": "object", "properties": {"file_name": {"type": "string", "description": "File name of the attachment (a plain name such as client.pem)."}, "value_file": {"type": "string", "description": "Binary-safe import of an EXISTING file as the attachment: path relative to the project root (no `..`, no symlink out of the project, regular file, at most the user's attachment limit, default 10 MiB). sesa reads it; the content never reaches you."}, "generate": {"type": "object", "description": "Generate the content instead (same generator spec as `generate`, e.g. {kind: base64, bytes: 64} for a key file)."}, "remove_source": {"type": "boolean", "description": "With value_file: delete the file after it was stored."}}, "required": ["file_name"], "additionalProperties": false, "description": "Store the secret as an ATTACHMENT (a certificate, key file, kubeconfig) instead of a field: of the new item (`name`) or of the `existing` item (then `existing.field` is ignored). It is uploaded to the inbox item right away (for an `existing` item it moves onto that item when the user places the entry). Use it with run_with_secrets { file_mapping: \"CERT=attachment:<file_name>\" }."}
                },
                "required": ["purpose"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "verify_secret",
            "title": "Compare a value with a stored secret (without revealing it)",
            "description": "Check whether a candidate value equals a stored field of a vault item, WITHOUT seeing the stored value: the answer is only `match` or `no_match` (never the value, a length or a part of it). Use this instead of reading or revealing a secret when you only need to know whether a deployed configuration is up to date or has drifted (e.g. is the password in this .env still the vault password). The candidate is taken from `candidate.file` (a file inside the project, read by sesa, never by you; optional `extract`: whole (default, one trailing newline trimmed), env:KEY, json:/pointer, yaml:a.b.c or regex:pattern-with-one-group), from `candidate.command` (a command whose stdout is the candidate; the USER approves the command because it runs outside your sandbox) or, as a last resort, from `candidate.literal` (a value that went through you; flagged agent-supplied in the approval and the audit log). For attachments (field `attachment:<name>`) the file bytes are compared (SHA-256), without `extract`. Name the item with `item` (name, UUID, vw:// reference, uri:<url> or a remembered secret_id) or `grant` (a grant_id); a live grant that covers the field needs no new approval, otherwise the user approves a COMPARE ONLY request. Compares are rate limited (default 10 per item and field per hour); above the limit the user has to approve again. An unknown item or a stale secret_id is an error: use request_access with the same item so that the user can pick it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": {"type": "string", "description": "Item name, UUID, vw:// reference, `uri:<url-or-host>` or a remembered secret_id."},
                    "secret_id": {"type": "string", "description": "A remembered secret_id (same as `item`)."},
                    "grant": {"type": "string", "description": "A grant_id you got earlier: compares with that grant's item."},
                    "field": {"type": "string", "description": "The field to compare: password, username, totp, notes, field:<name>, attachment:<file name>, ssh.private_key, ..."},
                    "candidate": {
                        "type": "object",
                        "description": "Exactly one of file, command, literal.",
                        "properties": {
                            "file": {"type": "object", "properties": {"path": {"type": "string", "description": "Path relative to the project root (no `..`, no symlink out of the project, regular file, at most 16 KiB; up to 256 KiB when `extract` is used; attachments up to the attachment limit)."}, "extract": {"type": "string", "description": "whole (default), env:KEY, json:<pointer>, yaml:<dotted path>, regex:<pattern with one capture group>."}}, "required": ["path"], "additionalProperties": false},
                            "command": {"type": "object", "properties": {"command": {"type": "string", "description": "Shell command line; its stdout is the candidate."}, "argv": {"type": "array", "items": {"type": "string"}, "description": "Alternative to `command`: program and arguments, run without a shell."}, "extract": {"type": "string", "description": "As for file."}, "cwd": {"type": "string", "description": "Working directory (default: the project root)."}}, "additionalProperties": false},
                            "literal": {"type": "string", "description": "A value you know. Flagged agent-supplied (it went through you); prefer file or command."}
                        },
                        "additionalProperties": false
                    },
                    "reason": {"type": "string", "description": "Why the compare is needed; shown to the approver."},
                    "wait": {"type": "boolean", "description": "Wait for the approval decision (default true)."}
                },
                "required": ["field", "candidate", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "passkey_get",
            "title": "Sign in with a passkey (WebAuthn assertion)",
            "description": "Answer a WebAuthn/passkey login challenge with a passkey stored in the user's vault: sesa signs it (after the user approved) and returns credential_id, authenticator_data, client_data_json, signature and user_handle (base64url), which you post to the relying party. Use this for every passkey login made by a script (curl, Python, Playwright); the private key never reaches you: never try to read, export or extract it and do not set up a virtual authenticator with a key. Take rp_id, challenge and allow_credentials from the relying party's options and origin from the page URL (https://host[:port]). sesa builds clientDataJSON itself: submit exactly the returned values. `item` names the login item; without it sesa uses the passkey for rp_id in your search scope or the user picks. The call waits for the approval; if denied, tell the user.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rp_id": {"type": "string", "description": "Relying party id (rpId of the options), a lowercase host name."},
                    "origin": {"type": "string", "description": "Origin of the login page: https://host[:port] without a path (http only for localhost / 127.0.0.1)."},
                    "challenge": {"type": "string", "description": "Challenge of the relying party, base64url."},
                    "allow_credentials": {"type": "array", "items": {"type": "string"}, "description": "Credential ids (base64url) of allowCredentials; empty for a discoverable login."},
                    "item": {"type": "string", "description": "Item name, UUID, vw:// reference, `uri:<url>` or secret_id of the login item with the passkey."},
                    "user_verification": {"type": "string", "enum": ["required", "preferred", "discouraged"], "description": "userVerification of the options; the approval counts as verification, the flag is always set."},
                    "reason": {"type": "string", "description": "Why you sign in; shown to the approver."}
                },
                "required": ["rp_id", "origin", "challenge", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": false}
        },
        {
            "name": "passkey_create",
            "title": "Register a new passkey",
            "description": "Register a passkey at a relying party: sesa generates the key, stores it in a Bitwarden login item (`item`, or a new item in the user's sesa inbox) and returns credential_id, attestation_object (format none), client_data_json, public_key and authenticator_data (base64url) for the relying party. The user approves every registration. Use it only when the user asked to register a passkey. You never get the private key.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rp_id": {"type": "string", "description": "Relying party id (rp.id of the options)."},
                    "rp_name": {"type": "string", "description": "rp.name of the options."},
                    "origin": {"type": "string", "description": "Origin of the page: https://host[:port]."},
                    "challenge": {"type": "string", "description": "Challenge of the relying party, base64url."},
                    "user_id": {"type": "string", "description": "user.id of the options, base64url."},
                    "user_name": {"type": "string", "description": "user.name of the options."},
                    "user_display_name": {"type": "string", "description": "user.displayName of the options."},
                    "exclude_credentials": {"type": "array", "items": {"type": "string"}, "description": "Credential ids (base64url) of excludeCredentials."},
                    "item": {"type": "string", "description": "Existing login item that receives the passkey (one passkey per item)."},
                    "name": {"type": "string", "description": "Name of the new login item (default: rp_name or rp_id); not with `item`."},
                    "placement": {"type": "object", "properties": {"account": {"type": "string"}, "org": {"type": "string"}, "collections": {"type": "array", "items": {"type": "string"}}, "folder": {"type": "string"}}, "additionalProperties": false, "description": "Placement HINTS for the new item; the user decides."},
                    "reason": {"type": "string", "description": "Why the passkey is needed; shown to the approver."}
                },
                "required": ["rp_id", "origin", "challenge", "user_id", "user_name", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "share_via_send",
            "title": "Share a secret with a third party (Send link)",
            "description": "Share an item's fields or an attachment with a THIRD PARTY through a Bitwarden/Vaultwarden Send link: sesa itself creates the Send after the user approved it; the value never passes through you. Use this ONLY when the user explicitly asked you to share a secret with someone else (never to read a secret yourself; use run_with_secrets for that). The link is a bearer credential: ANYONE with the URL can open the secret (until it expires or the access count is used up). Every call needs a fresh human approval (never covered by a grant) and the approver may lower the limits, add a password or keep the URL for themselves. The feature can be disabled by the policy (`[send] allowed`). `item` is an item_ref or name; give `fields` (selectors such as `password`, `username`, `field:token`; several fields become `key: value` lines) OR `attachment` (an attachment name), not both. `recipient_hint` says who gets it (shown to the approver), `reason` is mandatory. Defaults: max_access_count 1, expires_in 24h, no extra password. `password_protect: true` makes sesa generate a password that only the approver sees and passes on separately; you never get it and must never ask for it. `deliver` (agent|approver) says who should receive the URL; the daemon policy decides (by default the approver gets the URL and forwards it, you only get the send id). If you do receive a URL: it is meant only for the intended recipient; never paste it into public channels, tickets, commit messages, logs or files beyond that recipient.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item": {"type": "string", "description": "The item to share from: item_ref (from list_items/request_access) or item name."},
                    "fields": {"type": "array", "items": {"type": "string"}, "description": "Field selectors to share (e.g. [\"password\"], [\"username\", \"password\"], [\"field:token\"]). Mutually exclusive with `attachment`; `*`/`all`, ssh.sign and agent_* fields are refused."},
                    "attachment": {"type": "string", "description": "Name of an item attachment to share as a file Send. Mutually exclusive with `fields`."},
                    "recipient_hint": {"type": "string", "description": "Who receives the link (shown to the approver), e.g. \"Alice at ACME (alice@example.org)\"."},
                    "reason": {"type": "string", "description": "Why the secret is shared (shown to the approver)."},
                    "max_access_count": {"type": "integer", "minimum": 1, "description": "How often the link may be opened (default 1; the policy caps it)."},
                    "expires_in": {"type": "string", "description": "Lifetime of the link, e.g. \"2h\", \"24h\", \"2d\" (default 24h; the policy caps it)."},
                    "password_protect": {"type": "boolean", "description": "Protect the link with a password that only the approver gets (default false)."},
                    "deliver": {"type": "string", "enum": ["agent", "approver"], "description": "Who should receive the URL. The daemon policy decides; by default only the approver."}
                },
                "required": ["item", "recipient_hint", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "openWorldHint": true}
        },
        {
            "name": "run_with_secrets",
            "title": "Run a command with secrets",
            "description": "Run `sh -c <command>` with the secrets injected as environment variables and return the exit code and the masked output (secret values appear as <concealed by sesa>; each stream is cut at 32 KiB). The approval may restrict the output (exit code only, or success/failure only). You never receive secret values: never print, echo or log them (no echo, printenv, env, set -x), never write them to files, commits or replies, and do not try to reconstruct masked output. Pass the exact command you intend to run; the approval may be bound to it. Specify the access with `grant` (the grant_id of an earlier result: remember only that id and reuse it while it is valid), or `profile`, or `item` + `mapping`, or, if you do not know the item, `targets` + `hint` (the user picks the item). The result contains the grant_id. If sesa rejects the grant (unknown_grant, revoked, expired, consumed), call request_access again. If access is pending, denied or expired, tell the user and wait; do not look for other sources. Values are not stored. Several secrets for one command (e.g. a token from one item and a password from another): pass them in THIS one call with `grants` and/or `items`; never nest run_with_secrets or `sesa run` inside another one (refused). For config files that need secrets use `files` (templates rendered into a private temporary file; `{{file:NAME}}` in the command is replaced by its path). `ssh`, `scp`, `sftp` and `sshpass` are refused here (unless the user allowed them): for any remote command, including hosts that need a password, use ssh_exec (commands) or ssh_copy (file transfers), which log in with a key or password from the vault themselves. A secret you created (create_secret) is addressed with `secret` (its secret_id) + `mapping` (an environment variable name). `capture` stores a command's output as a NEW secret (e.g. an API token the command prints): the output is never shown to you and is masked; if the command fails or the extraction finds nothing, nothing is stored; the result lists the new secret_id/grant_id. CAPTURE-ONLY: with `capture` and WITHOUT `grant`/`profile`/`item`/`items`/`targets` no secret is injected; this is how you import a value a command prints (e.g. `tr -d '\\n' < secrets/token`) without seeing it. Because sesa runs the command outside your sandbox, the USER must approve the COMMAND itself (once, or remembered for a command pattern); a denied or pending approval stores nothing. Never borrow an unrelated grant for a capture. To import a plain file use create_secret { value_file } instead.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant": {"type": "string", "description": "grant_id from an earlier request_access / run_with_secrets / list_access result: uses exactly that grant (item, fields, command pattern, output mode). `item` and `mapping` are then not needed."},
                    "grants": {"type": "array", "items": {"type": "string"}, "description": "Several grant_ids for ONE command: all their values are injected. Combine with `items`/`grant` as needed; environment variable names must be unique across all of them."},
                    "items": {"type": "array", "items": {"type": "object", "properties": {"item": {"type": "string", "description": "Item name, UUID or vw:// reference."}, "secret": {"type": "string", "description": "A secret_id instead of `item`."}, "mapping": {"type": "string", "description": "Environment mapping, e.g. NETBOX_TOKEN=password (variable name for a secret)."}}, "required": ["mapping"], "additionalProperties": false}, "description": "Several items for ONE command, each with its own mapping (one combined approval)."},
                    "files": {"type": "array", "items": {"type": "object", "properties": {"template": {"type": "string", "description": "Path of a template file; `{{ NAME }}` (NAME = a mapped environment variable) is replaced by the value, optional filter `{{ NAME | json }}` (json, yaml, shell, url); `{{{{` and `}}}}` are literal braces."}, "target": {"type": "string", "description": "Optional path where a symlink to the rendered file is created for the command (an existing regular file is never overwritten)."}}, "required": ["template"], "additionalProperties": false}, "description": "Config files to render from templates; the command refers to them as `{{file:NAME}}` (NAME = template file name, or the target's file name). Removed after the command ended."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
                    "item": {"type": "string", "description": "Item name, UUID or vw:// reference, `uri:<url-or-host>` or secret:<secret_id>."},
                    "secret": {"type": "string", "description": "A secret_id from create_secret/capture; `mapping` then names the environment variable (default SECRET)."},
                    "mapping": {"type": "string", "description": "Environment mapping, e.g. DB_PASS=password; for `secret` just the variable name."},
                    "capture": {"type": "array", "items": {"type": "object", "properties": {"name": {"type": "string", "description": "Name of the new item (for a new item target)."},
                    "item_type": {"type": "string", "enum": ["login", "secure_note"], "description": "Type of the new item (default login)."},
                    "username": {"type": "string", "description": "Username of the new item (not secret)."},
                    "uris": {"type": "array", "items": {"type": "object", "properties": {"uri": {"type": "string"}, "match": {"type": "string", "enum": ["domain", "host", "starts_with", "exact", "regex", "never"]}}, "required": ["uri"], "additionalProperties": false}, "description": "URIs of the new item with optional match type."},
                    "notes": {"type": "string", "description": "Notes of the new item (not secret)."},
                    "fields": {"type": "array", "items": {"type": "object", "properties": {"name": {"type": "string"}, "value": {"type": "string"}, "type": {"type": "string", "enum": ["text", "boolean"]}}, "required": ["name", "value"], "additionalProperties": false}, "description": "Non-secret custom fields (text or boolean). Names starting with agent_ and sesa_secret_id are reserved."},
                    "placement": {"type": "object", "properties": {"account": {"type": "string"}, "org": {"type": "string"}, "collections": {"type": "array", "items": {"type": "string"}}, "folder": {"type": "string"}}, "additionalProperties": false, "description": "Placement HINTS for the user (account, organization, collections, folder); the user decides."},
                    "field": {"type": "string", "description": "Field of the new item that receives the value: password (default), username, totp, notes or field:<name> (hidden custom field). A TOTP seed must be base32 or an otpauth:// URI."},
                    "existing": {"type": "object", "properties": {"item": {"type": "string", "description": "Item name, UUID or vw:// reference of an EXISTING item."}, "field": {"type": "string", "description": "password, totp, field:<name>, ..."}}, "required": ["item", "field"], "additionalProperties": false, "description": "Instead of a new item: add or overwrite a field of an existing item. The existing item is NOT changed until the user places the entry."},
                    "purpose": {"type": "string", "description": "What the secret is for (shown to the user and recorded in the item)."}, "extract": {"description": "What of the command's stdout is the value: \"stdout\" (default), \"first_line\" or {\"regex\": \"...\"} (first capture group, else the whole match)."}}, "additionalProperties": false}, "description": "Store the command's output as new secrets (see above). Needs exit code 0."},
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "Item-less request: the environment variable names you need (`DB_USER`, or `DB_PASS=password` with a field hint). The user picks the item and maps the fields."},
                    "hint": {"type": "string", "description": "Item-less request: what the item is about (shown to the user)."},
                    "file_mapping": {"type": "string", "description": "Fields and ATTACHMENTS delivered to the command as FILES: NAME=selector pairs, e.g. `CERT=attachment:client.pem,KEY=ssh.private_key` (selectors as in `mapping`, plus attachment:<file name>). The command gets the PATH in the environment variable NAME and in `{{file:NAME}}` (the placeholder in `command` and in rendered templates is replaced). The content never reaches you. Attachments (kubeconfig, TLS client certificates, key files) must be requested this way, never via `mapping`."},
                    "file_mode": {"type": "string", "enum": ["memfd", "fifo", "tmpfs"], "description": "How `file_mapping` content is handed over. memfd (default on Linux): sealed in-memory file, path /proc/self/fd/N, valid only inside the command's process tree (not after sudo/containers); fifo: named pipe, readable ONCE, no seek; tmpfs: 0600 file in a private directory below $XDG_RUNTIME_DIR, removed after the command ended."},
                    "command": {"type": "string", "description": "Shell command line; the secrets are available as the mapped environment variables."},
                    "cwd": {"type": "string", "description": "Working directory (default: the MCP server's)."},
                    "reason": {"type": "string", "description": "Why the command needs the secrets; shown to the approver."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": max_secs, "description": timeout_help}
                },
                "required": ["command", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "ssh_exec",
            "title": "Run a command on a remote host over ssh",
            "description": "Run ONE command on a remote host through the system `ssh` and return the exit code and the masked output (each stream is cut at 32 KiB). Use this for EVERY remote command instead of `ssh`, `scp`, `sftp` or `sshpass` in your own shell or in run_with_secrets (refused there). It also handles hosts that need a PASSWORD: sesa takes the password from a vault login item for the host (URI `ssh://host`) and hands it to ssh itself; you never pass, see or type it and never use sshpass. The host is an ssh destination as `ssh` resolves it (a name or alias of the user's ssh config); you cannot pass ssh options (no -o, -L, -R, -D, -A, -i, no ProxyCommand; never use `ssh -A` or agent forwarding in your own shell either); `-A` is available as the `forward_agent` parameter (only when the REMOTE command itself must ssh/git onward: each forwarded signature is approved separately), `-J` as the `jump` parameter (a list of at most 3 bastions, `[user@]host[:port]`, outermost first, for hosts that are only reachable through a jump host). sesa builds the ssh command line itself (no agent or port forwarding unless `forward_agent`, no multiplexing, host key checking on, no password prompt) and builds and hardens the route of a `jump` the same way: every hop logs in with its own vault key, vault password or the user's agent, its host key is pinned in the inventory, and the approval names every hop. Without `jump` a `ProxyJump` of the user's ssh config and a route remembered in the host inventory (list_hosts `via`) apply automatically; a `ProxyCommand` of the ssh config runs unhardened and without password logins. The USER approves the command as the string `ssh <host> <command>` (with `-J <hops>` for a route, `-p PORT` / `user@` in front of the host only if you gave them, and `-i <key fingerprint>` after `ssh` when you use `key`, and `-A` right after `ssh` for `forward_agent`), or a grant with a matching command pattern covers it; the reason is shown. `key` (optional) names an SSH-key item of the vault: sesa then offers only that key to the server through a one-shot agent that the approval covers (the private key never leaves sesa). Without `key` sesa chooses the login: the key remembered for the host, an SSH-key item whose `ssh_hosts` field matches the host, a password login from a vault login item with an `ssh://host` URI (a key is tried before the password; one-time codes are answered from the item's TOTP), and if neither exists the user's own ssh-agent (if the user allows it, [ssh_exec] local_agent); if several items fit, the user picks one (the call then returns pending: repeat it after the pick). The approval names the key or password login and `-i <key fingerprint>` / `--password <item id>` appear in the approved string after `ssh`; you cannot claim them yourself. If no login is found the call fails: tell the user to add an SSH-key item with the custom field `ssh_hosts` or a login item with the URI `ssh://host`. Secrets for the REMOTE command are passed with the usual `grant` / `grants` / `items` / `item` + `mapping` / `profile` / `targets` + `hint` arguments: the values reach the remote command as environment variables over ssh's stdin (never in a command line or in the local environment; the remote needs a POSIX sh and `base64 -d`, or is a Windows host: with `shell` \"cmd\" or \"powershell\" (detected automatically after the first connection) only Windows PowerShell is needed, no Git Bash; `{{file:NAME}}` then becomes a Windows path, a `cmd` command is one line). `files` (templates rendered locally, uploaded to a private remote directory over the same connection and removed afterwards; `{{file:NAME}}` in the command becomes its remote path; a POSIX remote also needs `mktemp -d`) are covered by the same approval, no second prompt; `capture` is not supported. A command that must run as another user goes through ssh_su_exec: ssh_exec refuses commands that start with `su`, `sudo` or `doas`. For plain file transfers use ssh_copy. Standard input is not available to the command (it gets /dev/null); there is no terminal (no interactive sessions, no `ssh -t`). The output is masked like run_with_secrets and may be restricted by the approval (masked, exit code only, success/failure only). If access is pending or denied, tell the user and wait; do not try other ways to reach the host. Host keys: sesa keeps its own known hosts (a vault inventory, see list_hosts), not the user's known_hosts. The FIRST ssh_exec to a host also asks the user to approve its host key (a remembered grant never skips that); a CHANGED host key makes the call fail without running anything: tell the user and wait for them to run `sesa hosts rekey`, never work around it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Destination: host name or alias as in the user's ssh config (optionally user@host). Must not start with `-`."},
                    "command": {"type": "string", "description": "The command to run on the remote host (interpreted by the remote login shell; with secrets: by `sh -c`, on Windows by `cmd` or PowerShell, see `shell`). Pass the exact command; the approval may be bound to it."},
                    "user": {"type": "string", "description": "Remote user (default: from the ssh config, or the password login item's user). A vault password login is only used if its user name equals this, so omit it unless the task needs a specific user."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Remote port (default: from the ssh config)."},
                    "key": {"type": "string", "description": "SSH-key item of the vault (name, UUID or vw:// reference) to authenticate with. Usually omit it: sesa then chooses the key or password login for the host (see the tool description)."},
                    "jump": {"type": "array", "items": {"type": "string"}, "maxItems": 3, "description": "Jump hosts (bastions) to reach the destination through, outermost first, each `[user@]host[:port]` or an alias of the user's ssh config (like `ssh -J`). sesa builds and hardens the route itself and logs in to every hop with its own vault key, password or the user's agent; the approval names every hop and its host key. Usually omit it: a ProxyJump in the user's ssh config and the route remembered in the host inventory (list_hosts `via`) apply automatically. Hop names may only contain letters, digits, `.`, `_`, `-` (and `+` in the user)."},
                    "proxy": {"type": "string", "description": "Reach the host through an EXISTING SOCKS or HTTP proxy (sesa opens no proxy or tunnel itself): `socks5h://host:port` (the proxy resolves the name; the usual choice), `socks5://`, `socks4a://`, `socks4://` or `http://host:port` (HTTP CONNECT). Use this instead of a ProxyCommand, nc, ncat, socat or connect-proxy. The approval names the proxy (`--proxy <url>`, a password shown as `***`). Credentials: prefer the environment variable SESA_PROXY_AUTH (`user:password`, set by the user) over `user:password@` in the URL, which ends up in your transcript. With `jump` the proxy carries the first hop only."},
                    "forward_agent": {"type": "boolean", "description": "Forward sesa's agent identity to the destination (like `ssh -A`, but only to the destination, never to jump hosts). Default false. Set it ONLY when the remote command itself has to ssh or git onward (for example `git pull` over ssh on the host, or `ssh db1 ...` from there). The remote command can then use the vault SSH keys in YOUR search scope, but EVERY signature it asks for is approved by the user separately (shown as forwarded via this host, with the onward host key); the approval of this command never covers them. Your own SSH_AUTH_SOCK and the user's keys are never forwarded. The user may restrict the hosts ([ssh_exec] forward_agent_hosts). Needs OpenSSH 8.2 or newer on this machine. Do not use it to \"be safe\" or by default."},
                    "shell": {"type": "string", "enum": ["posix", "cmd", "powershell"], "description": "The remote host's login shell, used to deliver secrets and `files`: `cmd` or `powershell` for a Windows host (no Git Bash needed), `posix` otherwise. Omit it: sesa uses what it detected for the host (list_hosts `facts.shell`; unknown before the first successful connection, then `posix`). The command is interpreted by that shell; for cmd/powershell the approved string carries `--shell <shell>` after `ssh`. Without secrets the login shell runs the command unchanged."},
                    "grant": {"type": "string", "description": "grant_id of an earlier result: its secrets are passed to the remote command; for a command grant (pattern like `ssh web1 systemctl status *`) it approves this command."},
                    "grants": {"type": "array", "items": {"type": "string"}, "description": "Several grant_ids for ONE command."},
                    "items": {"type": "array", "items": {"type": "object", "properties": {"item": {"type": "string"}, "secret": {"type": "string"}, "mapping": {"type": "string"}}, "required": ["mapping"], "additionalProperties": false}, "description": "Items whose fields the remote command gets as environment variables: [{item, mapping}]."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
                    "item": {"type": "string", "description": "Item name, UUID, vw:// reference or secret:<secret_id> whose fields the remote command needs."},
                    "secret": {"type": "string", "description": "A secret_id from create_secret/capture; `mapping` then names the environment variable (default SECRET)."},
                    "mapping": {"type": "string", "description": "Environment mapping for the remote command, e.g. DB_PASS=password."},
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "Item-less request: environment variable names the remote command needs; the user picks the item."},
                    "hint": {"type": "string", "description": "Item-less request: what the item is about."},
                    "files": {"type": "array", "items": {"type": "object", "properties": {"template": {"type": "string", "description": "Path of a template file (relative to your working directory); `{{ NAME }}` (NAME = a mapped variable) is replaced by the value, optional filter `{{ NAME | json }}` (json, yaml, shell, url)."}}, "required": ["template"], "additionalProperties": false}, "description": "Config files with secret values for the REMOTE command: rendered locally, uploaded to a private remote directory (0700, files 0600, removed afterwards, also on error); `{{file:NAME}}` (NAME = the template's file name; letters, digits, `.`, `_`, `-`) in `command` is replaced by the remote path. Needs secrets (grant/items/item + mapping) for the template values."},
                    "reason": {"type": "string", "description": "Why the command must run on that host; shown to the approver."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": max_secs, "description": timeout_help}
                },
                "required": ["host", "command", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "ssh_su_exec",
            "title": "Run a command as another user on a remote host (ssh + su)",
            "description": "Run ONE command on a remote host AS ANOTHER USER (`su_user`, for example root) through the system `ssh` and `su`, and return the exit code and the masked output (stdout and stderr arrive merged, cut at 32 KiB). Use this whenever a remote command needs another user's rights; NEVER build `su` or `sudo` yourself (not in ssh_exec, not in your own shell: ssh_exec refuses commands that start with su/sudo/doas and points here; sudo is not supported). Everything else works as for ssh_exec (see there): the host, the ssh login (key, password, local ssh-agent), the host key handling, no ssh options. sesa logs in as `user` (default: from the ssh config), runs `su - <su_user> -c <command>` on a remote terminal and types the su user's password into su's prompt itself: it comes from a vault LOGIN ITEM for the host (URI `ssh://host`, user name = `su_user`; the ssh login password item is a different item), exactly once, never through a command line, environment, file or log; you never pass, see or type it and never pipe a password into su. An item whose password su accepted before is remembered for this host and su user (list_hosts `su_items`) and used without asking again; a rejected one is forgotten. Without such an item the user is asked to pick the item that holds the password (the call waits for it, or answers pending with wait=false); when the ssh login is root and no login item names the host, su runs without a password, and if it asks for one anyway the call fails with a clear message. The USER approves the string `ssh-su <host> --su <su_user> <command>` (with `-p PORT` / `user@` / `-i <key fingerprint>` / `--password <item id>` / `--su-password <item id>` as markers the daemon inserts; you cannot claim them), or a grant with a matching command pattern covers it; the approval shows the ssh user, the su user and the command. `jump` and `forward_agent` work as for ssh_exec (`-A` right after `ssh-su` in the approved string). SEVERAL USERS IN A ROW (a chain): when the target user is only reachable through another one (root first, then postgres for psql), pass `su_user` as a LIST in the order of the switches, for example [\"root\", \"postgres\"] (at most 4 users). sesa then runs the nested `su - root -c \"su - postgres -c '<command>'\"` with all quoting done for you; the command runs as the LAST user; the approved string is `ssh-su <host> --su root --su postgres <command>` (one `--su` per step, each optionally followed by the daemon's `--su-password <item id>`), the approval shows the whole chain with the password source of every step, and a grant covers exactly that chain (not a part of it and not a longer one). Each step may have its own password: a vault login item for the host with that step's user name; it is typed only into the prompt of that step, at most once; a step that follows root needs none; an unexpected second prompt stops the call. Never nest `su` by hand: ssh_su_exec REFUSES a command that contains `su`, `sudo` or `doas` and points to the list. Pass the PLAIN command, without `su`, `sudo` or a password; it runs through `sh -c` in the su user's login environment (`su -`, home directory, no exported variables of yours). Secrets for the command are passed with the same `grant` / `grants` / `items` / `item` + `mapping` / `profile` / `targets` + `hint` arguments as for ssh_exec (the approval shows the mapping): sesa never puts them through the su terminal. It writes them (and the rendered `files`: templates, `{{file:NAME}}` in the command becomes a private remote path) into a private directory on the remote host that only the ssh user and `su_user` can read (POSIX ACL via `setfacl`, so the remote needs the `acl` package unless `su_user` is root; without it the call is refused and nothing is delivered), runs the command with the values as environment variables and removes the directory afterwards in every case (also when sesa is killed: the connection that created it ends and the remote removes it). The su password is typed into a terminal of the ssh account, so whoever controls that account (also you, through a planted `su` function or wrapper) could learn it: never do that; the user sees this in the approval. Not supported: `capture`, standard input (the command gets no input: reading stdin ends at once) and interactive sessions; for file transfers use ssh_copy. The remote needs `su` (util-linux, shadow or busybox) and a POSIX `sh`; the su user's shell must be able to run `sh -c`. The first ssh_su_exec to a host asks the user to approve its host key (like ssh_exec). If access is pending or denied, tell the user and wait; do not try other ways to get root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Destination: host name or alias as in the user's ssh config (optionally user@host). Must not start with `-`."},
                    "su_user": {"oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 4}], "description": "The user the command runs as (required; letters, digits, `.`, `_`, `-`, `+`), for example `root`. Or a list of users for a chain of su steps in the order of the switches, for example [\"root\", \"postgres\"]: the command runs as the last one. Ask the user if you do not know which user is meant; sesa suggests no default."},
                    "command": {"type": "string", "description": "The command to run as su_user (a plain command line for `sh -c`, WITHOUT `su` or `sudo`). Pass the exact command; the approval may be bound to it."},
                    "user": {"type": "string", "description": "Remote ssh login user (default: from the ssh config)."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Remote port (default: from the ssh config)."},
                    "key": {"type": "string", "description": "SSH-key item of the vault to authenticate with (as for ssh_exec). Usually omit it."},
                    "jump": {"type": "array", "items": {"type": "string"}, "maxItems": 3, "description": "Jump hosts (bastions) to reach the destination through, outermost first, each `[user@]host[:port]` or an alias of the user's ssh config (like `ssh -J`). sesa builds and hardens the route itself and logs in to every hop with its own vault key, password or the user's agent; the approval names every hop and its host key. Usually omit it: a ProxyJump in the user's ssh config and the route remembered in the host inventory (list_hosts `via`) apply automatically. Hop names may only contain letters, digits, `.`, `_`, `-` (and `+` in the user)."},
                    "proxy": {"type": "string", "description": "Reach the host through an EXISTING SOCKS or HTTP proxy (sesa opens no proxy or tunnel itself): `socks5h://host:port` (the proxy resolves the name; the usual choice), `socks5://`, `socks4a://`, `socks4://` or `http://host:port` (HTTP CONNECT). Use this instead of a ProxyCommand, nc, ncat, socat or connect-proxy. The approval names the proxy (`--proxy <url>`, a password shown as `***`). Credentials: prefer the environment variable SESA_PROXY_AUTH (`user:password`, set by the user) over `user:password@` in the URL, which ends up in your transcript. With `jump` the proxy carries the first hop only."},
                    "forward_agent": {"type": "boolean", "description": "Forward sesa's agent identity to the destination (like `ssh -A`, but only to the destination, never to jump hosts). Default false. Set it ONLY when the remote command itself has to ssh or git onward (for example `git pull` over ssh on the host, or `ssh db1 ...` from there). The remote command can then use the vault SSH keys in YOUR search scope, but EVERY signature it asks for is approved by the user separately (shown as forwarded via this host, with the onward host key); the approval of this command never covers them. Your own SSH_AUTH_SOCK and the user's keys are never forwarded. The user may restrict the hosts ([ssh_exec] forward_agent_hosts). Needs OpenSSH 8.2 or newer on this machine. Do not use it to \"be safe\" or by default."},
                    "grant": {"type": "string", "description": "grant_id of an earlier result: its secrets are passed to the remote command; for a command grant (pattern like `ssh web1 systemctl status *`) it approves this command."},
                    "grants": {"type": "array", "items": {"type": "string"}, "description": "Several grant_ids for ONE command."},
                    "items": {"type": "array", "items": {"type": "object", "properties": {"item": {"type": "string"}, "secret": {"type": "string"}, "mapping": {"type": "string"}}, "required": ["mapping"], "additionalProperties": false}, "description": "Items whose fields the remote command gets as environment variables: [{item, mapping}]."},
                    "profile": {"type": "string", "description": "Name of a saved profile (item + mapping)."},
                    "item": {"type": "string", "description": "Item name, UUID, vw:// reference or secret:<secret_id> whose fields the remote command needs."},
                    "secret": {"type": "string", "description": "A secret_id from create_secret/capture; `mapping` then names the environment variable (default SECRET)."},
                    "mapping": {"type": "string", "description": "Environment mapping for the remote command, e.g. DB_PASS=password."},
                    "targets": {"type": "array", "items": {"type": "string"}, "description": "Item-less request: environment variable names the remote command needs; the user picks the item."},
                    "hint": {"type": "string", "description": "Item-less request: what the item is about."},
                    "files": {"type": "array", "items": {"type": "object", "properties": {"template": {"type": "string", "description": "Path of a template file (relative to your working directory); `{{ NAME }}` (NAME = a mapped variable) is replaced by the value, optional filter `{{ NAME | json }}` (json, yaml, shell, url)."}}, "required": ["template"], "additionalProperties": false}, "description": "Config files with secret values for the REMOTE command: rendered locally, uploaded to a private remote directory (0700, files 0600, removed afterwards, also on error); `{{file:NAME}}` (NAME = the template's file name; letters, digits, `.`, `_`, `-`) in `command` is replaced by the remote path. Needs secrets (grant/items/item + mapping) for the template values."},
                    "reason": {"type": "string", "description": "Why the command must run as that user on that host; shown to the approver."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": max_secs, "description": timeout_help}
                },
                "required": ["host", "su_user", "command", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "ssh_session",
            "title": "Run commands in the CLI of a network device (router, switch, firewall)",
            "description": "Run commands on a NETWORK DEVICE that has an interactive CLI instead of a POSIX shell (Cisco IOS/IOS-XE/ASA/NX-OS, Aruba, HP ProCurve, Huawei VRP, Juniper Junos, MikroTik RouterOS, FortiOS) and return the transcript (prompts included, masked, cut at 32 KiB). sesa opens an interactive session over the system `ssh` (login, host key handling, `jump` and approval as for ssh_exec; you may name the ssh `user`), waits for the prompt, runs the ENABLE step of the profile itself (`enable` / `super`) and types the ENABLE PASSWORD from the vault into the device's password prompt, once; you never see it and you never type a password. Then it types your `commands` one by one, each after the prompt came back, and ends the session. Use this instead of building such a session yourself: NEVER pipe a password into `ssh`, `script`, `expect` or `sshpass`, and do not use ssh_exec for these devices (it has no terminal). `profile` names a built-in dialect: cisco-ios (also IOS-XE), cisco-asa, cisco-nxos, aruba-os, hp-procurve, huawei-vrp, juniper-junos, mikrotik-routeros, fortios. For a device without a built-in profile pass `template` instead: an object {prompt, enable?: {command, password_prompt, prompt, failures?}, setup?, pager?, exit?, newline?} where prompt / password_prompt / pager are regular expressions matched against the LAST output line; sesa checks it (every pattern must end with `$`, must not match empty lines, a bare `#`/`>`/`$` or ordinary output, the password prompt must name a password) and the user sees the whole template and a review of it before approving. The enable password comes from the device's login item in the vault (URI `ssh://host`): its custom field `enable_password` (also `enable`, `enable_secret`), else a login item with the user name `enable`; otherwise the user picks the item. The USER approves the string `ssh-session [-p PORT] [user@]host --profile NAME [--enable-password <item>] -- CMD1 ; CMD2` (a template as `--template <sha256>`), or a grant with a matching pattern covers it. Result: exit_code 0 when every command returned to the prompt, 2 when the enable step failed (wrong or missing enable password: tell the user, do not retry), 124 on timeout (usually the wrong profile). One command per entry of `commands`; configuration changes are typed exactly as on the device (`configure terminal`, ..., `end`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Destination: host name or alias as in the user's ssh config (optionally user@host). Must not start with `-`."},
                    "profile": {"type": "string", "enum": sesa_core::device::BUILTIN, "description": "Built-in CLI dialect of the device. Exactly one of `profile` and `template`."},
                    "template": {"type": "object", "description": "Your own profile for a device without a built-in one (checked by sesa and shown to the user in full). Exactly one of `profile` and `template`.", "properties": {
                        "prompt": {"type": "string", "description": "Regular expression of the CLI prompt, matched against the last output line; must end with `$`, e.g. `^[\\w.-]+>\\s*$`."},
                        "enable": {"type": "object", "description": "The step that raises privileges with a second password; omit it for devices without one.", "properties": {
                            "command": {"type": "string", "description": "`enable` or `super`."},
                            "password_prompt": {"type": "string", "description": "Regular expression of the password prompt, e.g. `^Password:\\s*$`. sesa types the enable password ONLY into a line that matches it, once."},
                            "prompt": {"type": "string", "description": "Regular expression of the privileged prompt, e.g. `^[\\w.-]+#\\s*$`."},
                            "failures": {"type": "array", "items": {"type": "string"}, "description": "Texts that mean the step failed, e.g. `% Access denied`."}
                        }, "required": ["command", "password_prompt", "prompt"], "additionalProperties": false},
                        "setup": {"type": "array", "items": {"type": "string"}, "description": "Commands sent first, e.g. `terminal length 0` (pager off)."},
                        "pager": {"type": "string", "description": "Regular expression of a pager line (`--More--`), answered with a space."},
                        "exit": {"type": "array", "items": {"type": "string"}, "description": "Commands that end the session, e.g. `exit`."},
                        "newline": {"type": "string", "enum": ["lf", "cr", "crlf"], "description": "How a typed line ends (default lf)."}
                    }, "required": ["prompt"], "additionalProperties": false},
                    "commands": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 200, "description": "The commands to type, in order, one per entry (no line breaks, no ` ; ` inside an entry). Pass the exact commands; the approval may be bound to them."},
                    "user": {"type": "string", "description": "Remote ssh login user (default: from the ssh config, or the password login item's user)."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Remote port (default: from the ssh config)."},
                    "key": {"type": "string", "description": "SSH-key item of the vault to authenticate with (as for ssh_exec). Usually omit it."},
                    "jump": {"type": "array", "items": {"type": "string"}, "maxItems": 3, "description": "Jump hosts (bastions), outermost first, each `[user@]host[:port]` (as for ssh_exec). Usually omit it."},
                    "proxy": {"type": "string", "description": "Reach the host through an EXISTING SOCKS or HTTP proxy (sesa opens no proxy or tunnel itself): `socks5h://host:port` (the proxy resolves the name; the usual choice), `socks5://`, `socks4a://`, `socks4://` or `http://host:port` (HTTP CONNECT). Use this instead of a ProxyCommand, nc, ncat, socat or connect-proxy. The approval names the proxy (`--proxy <url>`, a password shown as `***`). Credentials: prefer the environment variable SESA_PROXY_AUTH (`user:password`, set by the user) over `user:password@` in the URL, which ends up in your transcript. With `jump` the proxy carries the first hop only."},
                    "reason": {"type": "string", "description": "Why these commands must run on that device; shown to the approver."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": max_secs, "description": timeout_help}
                },
                "required": ["host", "commands", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "ssh_copy",
            "title": "Copy a file to or from a remote host over ssh",
            "description": "Copy ONE file (or one directory with `recursive`) between this machine and a remote host through the system `scp -s` (sftp protocol; `legacy_scp` for hosts without an SFTP server, e.g. dropbear/OpenWrt). Use this for EVERY file transfer instead of `scp`, `sftp`, `rsync` or `ssh ... cat` in your own shell or in run_with_secrets (refused there). The host, login (key, password, ssh-agent), host key handling and approval work exactly as for ssh_exec (see there; you pass no ssh options and never see keys or passwords). The USER approves the transfer as the string `scp-up <host>:<remote path> <local path>` or `scp-down <host>:<remote path> <local path>` (with `-J <hops>` / `-p PORT` / `user@` / login markers as for ssh_exec; `jump` works as for ssh_exec), or a grant with a matching command pattern covers it. LOCAL paths must be INSIDE the project directory (relative paths start in your working directory; no `..`, no symlinks that leave the project; a download never overwrites through a symlink; the target directory must exist); a directory needs `recursive: true` and must contain no symlinks. REMOTE paths are literal names for the sftp server: no globs (`* ? [ ] { }`), no spaces or control characters, not starting with `-`, no shell expansion; transfer several files with several calls or one directory with `recursive`. Transfers are limited by what scp does; the result reports the bytes transferred. Config files that need secret values do not go through ssh_copy: use `files` of ssh_exec. If access is pending or denied, tell the user and wait; do not try other ways to move the file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Destination: host name or alias as in the user's ssh config (optionally user@host). Must not start with `-`; no `:` or `/`."},
                    "direction": {"type": "string", "enum": ["upload", "download"], "description": "upload: local_path -> remote_path; download: remote_path -> local_path."},
                    "local_path": {"type": "string", "description": "Path on this machine, inside the project directory (relative: to your working directory). Upload: the existing file or directory to send. Download: the target file name, or an existing directory (the file lands inside it under its remote name); its directory must exist."},
                    "remote_path": {"type": "string", "description": "Literal path on the remote host (absolute, or relative to the login directory). No globs, no spaces."},
                    "legacy_scp": {"type": "boolean", "description": "Use the legacy SCP protocol (`scp -O`) for hosts without an SFTP server, e.g. dropbear/OpenWrt (default false). The remote login shell must be a POSIX shell."},
                    "recursive": {"type": "boolean", "description": "Copy a directory tree (default false). Needed for directories; the local tree must contain no symlinks."},
                    "user": {"type": "string", "description": "Remote user (default: from the ssh config, or the password login item's user). A vault password login is only used if its user name equals this, so omit it unless the task needs a specific user."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Remote port (default: from the ssh config)."},
                    "key": {"type": "string", "description": "SSH-key item of the vault to authenticate with (as for ssh_exec). Usually omit it."},
                    "jump": {"type": "array", "items": {"type": "string"}, "maxItems": 3, "description": "Jump hosts (bastions) to reach the destination through, outermost first, each `[user@]host[:port]` or an alias of the user's ssh config (like `ssh -J`). sesa builds and hardens the route itself and logs in to every hop with its own vault key, password or the user's agent; the approval names every hop and its host key. Usually omit it: a ProxyJump in the user's ssh config and the route remembered in the host inventory (list_hosts `via`) apply automatically. Hop names may only contain letters, digits, `.`, `_`, `-` (and `+` in the user)."},
                    "proxy": {"type": "string", "description": "Reach the host through an EXISTING SOCKS or HTTP proxy (sesa opens no proxy or tunnel itself): `socks5h://host:port` (the proxy resolves the name; the usual choice), `socks5://`, `socks4a://`, `socks4://` or `http://host:port` (HTTP CONNECT). Use this instead of a ProxyCommand, nc, ncat, socat or connect-proxy. The approval names the proxy (`--proxy <url>`, a password shown as `***`). Credentials: prefer the environment variable SESA_PROXY_AUTH (`user:password`, set by the user) over `user:password@` in the URL, which ends up in your transcript. With `jump` the proxy carries the first hop only."},
                    "reason": {"type": "string", "description": "Why the file must be transferred; shown to the approver."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": max_secs, "description": timeout_help}
                },
                "required": ["host", "direction", "local_path", "remote_path", "reason"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
        },
        {
            "name": "list_hosts",
            "title": "List the hosts ssh_exec knows",
            "description": "List the host inventory that sesa keeps in the vault (one entry per host that ssh_exec connected to after the user approved the first contact): the name you used, the resolved host name, port, user, the host key fingerprints (SHA256), the remembered login (`key_item` is the NAME of the vault key item, `password_item` the NAME of the login item whose password worked, `su_items` per su user the NAME of the login item whose password su accepted, or `local_agent: true` for the user's own ssh-agent) and system facts that sesa collected itself (`uname`, OS id and version, pretty name, remote host name). Use it to find out which hosts exist and what they run before you pick commands for ssh_exec; `query` filters by name, host name, user, key, fingerprint or facts. No secrets, no key references, no information about who used a host when. `via` names the jump hosts a host is reached through (ssh_exec then uses that route when you pass no `jump`); `forward_agent_used` is when a run last forwarded the agent to the host. A host that is not listed has not been used with ssh_exec yet (its first ssh_exec asks the user to approve the host key).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Substring (case-insensitive) over name, host name, user, key item name, fingerprints and facts."}
                },
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        }
    ]);
    if cfg!(windows) {
        adjust_for_windows(&mut tools, shell);
    }
    if cfg!(target_os = "macos") {
        set_file_mode_description(&mut tools, MACOS_FILE_MODE);
    }
    tools
}

/// `file_mode` on macOS: no memfd and no user tmpfs.
const MACOS_FILE_MODE: &str = "How `file_mapping` content is handed over. macOS: fifo (default, named pipe in a private directory, readable ONCE per reader, no seek; `memfd` falls back to it) or tmpfs (0600 file in a private directory below ~/.local/state/sesa/run, on disk, removed after the command ended; use it for tools that reopen or seek the file).";

/// Replaces the `file_mode` description of `run_with_secrets`.
fn set_file_mode_description(tools: &mut Value, text: &str) {
    for t in tools.as_array_mut().into_iter().flatten() {
        if t["name"] == "run_with_secrets"
            && let Some(p) = t.pointer_mut("/inputSchema/properties/file_mode/description")
        {
            *p = Value::String(text.to_owned());
        }
    }
}

/// The shell sentence for agents on Windows.
pub fn windows_shell_note(shell: &Result<Shell, String>) -> String {
    match shell {
        Ok(s) => format!(
            "command strings of run_with_secrets run in {}: write its syntax.",
            s.describe()
        ),
        Err(e) => format!("command strings of run_with_secrets cannot run ({e}); tell the user."),
    }
}

/// What the agent must know on Windows: the shell of `run_with_secrets`.
const WINDOWS_FILE_MODE: &str = "How `file_mapping` content is handed over. Windows: a private (owner-only) file below %LOCALAPPDATA%\\sesa\\tmp, removed after the command ended; `memfd` falls back to this, `fifo` is not available.";

/// Rewrites the tool descriptions for the Windows shell.
fn adjust_for_windows(tools: &mut Value, shell: &Result<Shell, String>) {
    for t in tools.as_array_mut().into_iter().flatten() {
        // only the GUI approves by default there
        if t["name"] == "pair_project"
            && let Some(d) = t["description"].as_str()
        {
            t["description"] = Value::String(d.replace("(GUI or `sesa approve`)", "(in the GUI)"));
        }
        if t["name"] != "run_with_secrets" {
            continue;
        }
        if let Some(p) = t.pointer_mut("/inputSchema/properties/file_mode/description") {
            *p = Value::String(WINDOWS_FILE_MODE.to_owned());
        }
        if let Some(d) = t["description"].as_str() {
            t["description"] = Value::String(format!(
                "WINDOWS: {} {}",
                windows_shell_note(shell),
                d.replace("Run `sh -c <command>`", "Run the command")
            ));
        }
    }
}

/// Arguments of `list_hosts`.
#[derive(Deserialize, Default)]
struct ListHostsArgs {
    /// Search string.
    query: Option<String>,
}

/// Arguments of `list_items`.
#[derive(Deserialize, Default)]
struct ListItemsArgs {
    /// Search string.
    query: Option<String>,
    /// Item type filter.
    #[serde(rename = "type")]
    kind: Option<String>,
    /// Folder or collection path filter.
    path: Option<String>,
    /// URL or host filter.
    uri: Option<String>,
    /// Page size.
    limit: Option<usize>,
    /// Cursor of the previous page.
    cursor: Option<String>,
}

/// Arguments of `request_access`.
#[derive(Deserialize)]
struct RequestArgs {
    /// Item reference.
    item: Option<String>,
    /// Secret id from `create_secret` / `capture`.
    secret: Option<String>,
    /// `ENV=field` mapping.
    mapping: Option<String>,
    /// Saved profile name.
    profile: Option<String>,
    /// Grant id to reuse.
    grant: Option<String>,
    /// Wanted environment variables of an item-less request.
    targets: Option<Vec<String>>,
    /// What the wanted item is about (item-less request).
    hint: Option<String>,
    /// Shown to the approver.
    reason: String,
    /// Command line.
    command: Option<String>,
    /// Wait for the decision (default true).
    wait: Option<bool>,
}

/// Arguments of `passkey_get`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyGetArgs {
    /// Relying party id.
    rp_id: String,
    /// Origin of the page.
    origin: String,
    /// Challenge (base64url).
    challenge: String,
    /// Allowed credential ids.
    #[serde(default)]
    allow_credentials: Vec<String>,
    /// Item holding the passkey.
    item: Option<String>,
    /// `required` / `preferred` / `discouraged`; the flag is always set.
    #[serde(rename = "user_verification")]
    _user_verification: Option<String>,
    /// Shown to the approver.
    reason: String,
}

/// Arguments of `passkey_create`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyCreateArgs {
    /// Relying party id.
    rp_id: String,
    /// Relying party name.
    rp_name: Option<String>,
    /// Origin of the page.
    origin: String,
    /// Challenge (base64url).
    challenge: String,
    /// User handle (base64url).
    user_id: String,
    /// User name.
    user_name: String,
    /// Display name.
    user_display_name: Option<String>,
    /// Credential ids that must not exist.
    #[serde(default)]
    exclude_credentials: Vec<String>,
    /// Existing login item.
    item: Option<String>,
    /// Name of the new item.
    name: Option<String>,
    /// Placement hints of the new item.
    #[serde(default)]
    placement: sesa_core::secret::PlacementHints,
    /// Shown to the approver.
    reason: String,
}

/// Arguments of `verify_secret`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyArgs {
    /// Item reference.
    item: Option<String>,
    /// Secret id of the item.
    secret_id: Option<String>,
    /// Grant id to reuse.
    #[serde(alias = "grant_id")]
    grant: Option<String>,
    /// Field selector.
    field: String,
    /// Value to compare with.
    candidate: CandidateArgs,
    /// Shown to the approver.
    reason: String,
    /// Wait for the decision (default true).
    wait: Option<bool>,
}

/// Candidate source of `verify_secret`; exactly one is expected.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CandidateArgs {
    /// Project file holding the candidate.
    file: Option<CandidateFile>,
    /// Command printing the candidate.
    command: Option<CandidateCommand>,
    /// Candidate passed through the model.
    literal: Option<String>,
}

/// Candidate read from a project file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateFile {
    /// Path inside the project.
    path: String,
    /// Extraction rule.
    extract: Option<String>,
}

/// Candidate taken from a command's stdout.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateCommand {
    /// Shell command line.
    command: Option<String>,
    /// Program and arguments, instead of `command`.
    argv: Option<Vec<String>>,
    /// Extraction rule.
    extract: Option<String>,
    /// Working directory.
    cwd: Option<String>,
}

/// Arguments of `share_via_send`.
#[derive(Deserialize)]
struct ShareArgs {
    /// Item to share.
    item: String,
    /// Fields to share.
    #[serde(default)]
    fields: Vec<String>,
    /// Attachment to share.
    attachment: Option<String>,
    /// Who receives the Send (shown to the approver).
    recipient_hint: String,
    /// Shown to the approver.
    reason: String,
    /// Number of accesses allowed.
    max_access_count: Option<u32>,
    /// Lifetime of the Send.
    expires_in: Option<String>,
    /// Protect the Send with a password.
    #[serde(default)]
    password_protect: bool,
    /// Who gets the URL.
    deliver: Option<String>,
}

/// Arguments of `run_with_secrets`.
#[derive(Deserialize)]
struct RunArgs {
    /// Grant id to reuse.
    #[serde(alias = "grant_id")]
    grant: Option<String>,
    /// Further grant ids.
    #[serde(default)]
    grants: Vec<String>,
    /// Further items with mappings.
    #[serde(default)]
    items: Vec<ItemArg>,
    /// Templates to render.
    #[serde(default)]
    files: Vec<FileArg>,
    /// Outputs to store as new secrets.
    #[serde(default)]
    capture: Vec<CaptureArg>,
    /// Saved profile name.
    profile: Option<String>,
    /// Item reference.
    item: Option<String>,
    /// Secret id from `create_secret` / `capture`.
    secret: Option<String>,
    /// `ENV=field` mapping.
    mapping: Option<String>,
    /// Wanted environment variables of an item-less request.
    targets: Option<Vec<String>>,
    /// What the wanted item is about (item-less request).
    hint: Option<String>,
    /// Command line.
    command: String,
    /// Working directory.
    cwd: Option<String>,
    /// Shown to the approver.
    reason: String,
    /// Requested timeout in seconds.
    timeout_secs: Option<i64>,
    /// `NAME=selector` pairs delivered as FILES (`{{file:NAME}}`, env var NAME = path).
    file_mapping: Option<String>,
    /// `memfd`, `fifo` or `tmpfs`.
    file_mode: Option<String>,
}

/// Appended to a failed login of `ssh_exec` / `ssh_su_exec` when the agent named the user.
const USER_LOGIN_NOTE: &str = "Login failed and you named the remote user: a vault password login is only used when its user name matches. If you do not need that user, omit `user` and retry.";

/// The `proxy` argument of the ssh tools (ADR 0047); the error never repeats it.
fn parse_proxy(url: Option<&str>) -> Result<Option<sesa_core::proxy::ProxyUrl>, String> {
    url.map(str::trim).filter(|u| !u.is_empty()).map(sesa_core::proxy::ProxyUrl::parse).transpose()
}

/// Arguments of `ssh_exec`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshArgs {
    /// Destination host.
    host: String,
    /// Command line.
    command: String,
    /// Login user.
    user: Option<String>,
    /// ssh port.
    port: Option<u16>,
    /// Vault key item to log in with.
    key: Option<String>,
    /// Jump hosts, outermost first.
    #[serde(default)]
    jump: Vec<String>,
    /// SOCKS or HTTP proxy URL.
    proxy: Option<String>,
    /// Forward sesa's agent to the destination.
    #[serde(default)]
    forward_agent: bool,
    /// Login shell of the remote host, overrides detection.
    shell: Option<String>,
    /// Grant id to reuse.
    #[serde(alias = "grant_id")]
    grant: Option<String>,
    /// Further grant ids.
    #[serde(default)]
    grants: Vec<String>,
    /// Further items with mappings.
    #[serde(default)]
    items: Vec<ItemArg>,
    /// Saved profile name.
    profile: Option<String>,
    /// Item reference.
    item: Option<String>,
    /// Secret id from `create_secret` / `capture`.
    secret: Option<String>,
    /// `ENV=field` mapping.
    mapping: Option<String>,
    /// Wanted environment variables of an item-less request.
    targets: Option<Vec<String>>,
    /// What the wanted item is about (item-less request).
    hint: Option<String>,
    /// Templates to render.
    #[serde(default)]
    files: Vec<FileArg>,
    /// Shown to the approver.
    reason: String,
    /// Requested timeout in seconds.
    timeout_secs: Option<i64>,
}

/// `su_user` of `ssh_su_exec`: one user, or the users of a chain in order.
#[derive(Deserialize)]
#[serde(untagged)]
enum SuUsers {
    /// `"root"`.
    One(String),
    /// `["root", "postgres"]`.
    Chain(Vec<String>),
}

impl SuUsers {
    /// The users in chain order, trimmed.
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(u) => vec![u.trim().to_owned()],
            Self::Chain(c) => c.into_iter().map(|u| u.trim().to_owned()).collect(),
        }
    }
}

/// Arguments of `ssh_su_exec`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuArgs {
    /// Destination host.
    host: String,
    /// User to switch to with `su`, or a chain of users in order.
    su_user: SuUsers,
    /// Command line.
    command: String,
    /// Login user.
    user: Option<String>,
    /// ssh port.
    port: Option<u16>,
    /// Vault key item to log in with.
    key: Option<String>,
    /// Jump hosts, outermost first.
    #[serde(default)]
    jump: Vec<String>,
    /// SOCKS or HTTP proxy URL.
    proxy: Option<String>,
    /// Forward sesa's agent to the destination.
    #[serde(default)]
    forward_agent: bool,
    /// Grant id to reuse.
    #[serde(alias = "grant_id")]
    grant: Option<String>,
    /// Further grant ids.
    #[serde(default)]
    grants: Vec<String>,
    /// Further items with mappings.
    #[serde(default)]
    items: Vec<ItemArg>,
    /// Saved profile name.
    profile: Option<String>,
    /// Item reference.
    item: Option<String>,
    /// Secret id from `create_secret` / `capture`.
    secret: Option<String>,
    /// `ENV=field` mapping.
    mapping: Option<String>,
    /// Wanted environment variables of an item-less request.
    targets: Option<Vec<String>>,
    /// What the wanted item is about (item-less request).
    hint: Option<String>,
    /// Templates to render.
    #[serde(default)]
    files: Vec<FileArg>,
    /// Shown to the approver.
    reason: String,
    /// Requested timeout in seconds.
    timeout_secs: Option<i64>,
}

/// Arguments of `ssh_session`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionArgs {
    /// Destination host.
    host: String,
    /// Built-in profile name.
    profile: Option<String>,
    /// A profile the agent wrote.
    template: Option<Value>,
    /// Commands to type, in order.
    commands: Vec<String>,
    /// Login user.
    user: Option<String>,
    /// ssh port.
    port: Option<u16>,
    /// Vault key item to log in with.
    key: Option<String>,
    /// Jump hosts, outermost first.
    #[serde(default)]
    jump: Vec<String>,
    /// SOCKS or HTTP proxy URL.
    proxy: Option<String>,
    /// Shown to the approver.
    reason: String,
    /// Requested timeout in seconds.
    timeout_secs: Option<i64>,
}

/// Arguments of `ssh_copy`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyArgs {
    /// Destination host.
    host: String,
    /// `upload` or `download`.
    direction: String,
    /// Path inside the project.
    local_path: String,
    /// Literal remote path.
    remote_path: String,
    /// Copy directories.
    #[serde(default)]
    recursive: bool,
    /// The legacy SCP protocol (`scp -O`).
    #[serde(default)]
    legacy_scp: bool,
    /// Login user.
    user: Option<String>,
    /// ssh port.
    port: Option<u16>,
    /// Vault key item to log in with.
    key: Option<String>,
    /// Jump hosts, outermost first.
    #[serde(default)]
    jump: Vec<String>,
    /// SOCKS or HTTP proxy URL.
    proxy: Option<String>,
    /// Shown to the approver.
    reason: String,
    /// Requested timeout in seconds.
    timeout_secs: Option<i64>,
}

/// One entry of `items`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemArg {
    /// Item reference.
    item: Option<String>,
    /// Secret id from `create_secret` / `capture`.
    secret: Option<String>,
    /// `ENV=field` mapping.
    mapping: String,
}

/// URI of a new item.
#[derive(Deserialize, Default, Clone)]
struct UriArg {
    /// The URI.
    uri: String,
    /// Bitwarden URI match type.
    #[serde(rename = "match")]
    match_type: Option<UriMatch>,
}

/// Custom field of a new item.
#[derive(Deserialize, Clone)]
struct FieldArg {
    /// Field name.
    name: String,
    /// Field value.
    value: String,
    /// Text or boolean.
    #[serde(rename = "type", default)]
    kind: CustomFieldKind,
}

/// Placement hints; the user decides.
#[derive(Deserialize, Default, Clone)]
struct PlacementArg {
    /// Account hint.
    account: Option<String>,
    /// Organization hint.
    org: Option<String>,
    /// Collection hints.
    #[serde(default)]
    collections: Vec<String>,
    /// Folder hint.
    folder: Option<String>,
}

/// Field of an existing item as the target.
#[derive(Deserialize, Clone)]
struct ExistingArg {
    /// Item reference.
    item: String,
    /// Field to add or overwrite.
    field: String,
}

/// Target of a new secret (shared by `create_secret` and `capture`).
#[derive(Deserialize, Default, Clone)]
struct SecretSpecArgs {
    /// Name of the new item.
    name: Option<String>,
    /// `login` or `secure_note`.
    item_type: Option<String>,
    /// Login user name (not secret).
    username: Option<String>,
    /// Login URIs.
    #[serde(default)]
    uris: Vec<UriArg>,
    /// Notes (not secret).
    notes: Option<String>,
    /// Fields to share.
    #[serde(default)]
    fields: Vec<FieldArg>,
    /// Placement hints.
    placement: Option<PlacementArg>,
    /// Field that receives the value.
    field: Option<String>,
    /// Existing item instead of a new one.
    existing: Option<ExistingArg>,
    /// What the secret is for.
    purpose: Option<String>,
}

/// Arguments of `create_secret`.
#[derive(Deserialize)]
struct CreateArgs {
    /// Target of the new secret.
    #[serde(flatten)]
    spec: SecretSpecArgs,
    /// Generator for the value.
    generate: Option<GenSpec>,
    /// Caller supplied value; flagged as seen by the model.
    value: Option<String>,
    /// Project file to import.
    value_file: Option<String>,
    /// Newline handling of `value_file`.
    trim: Option<String>,
    /// Delete the imported file afterward.
    #[serde(default)]
    remove_source: bool,
    /// Store the secret as an attachment.
    attachment: Option<AttachmentArg>,
}

/// `create_secret { attachment }`: the secret is a file attached to the item.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentArg {
    /// Attachment name.
    file_name: String,
    /// Project file to import.
    value_file: Option<String>,
    /// Generator for the content.
    generate: Option<GenSpec>,
    /// Delete the imported file afterward.
    #[serde(default)]
    remove_source: bool,
}

/// Which part of the output `capture` stores.
#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum ExtractArg {
    /// Built-in extractor, e.g. `whole`.
    Name(String),
    /// Regular expression extractor.
    Regex {
        /// Pattern with the value in its group.
        regex: String,
    },
}

/// One entry of `capture`.
#[derive(Deserialize, Clone)]
struct CaptureArg {
    /// Target of the new secret.
    #[serde(flatten)]
    spec: SecretSpecArgs,
    /// Extraction rule.
    extract: Option<ExtractArg>,
}

/// Builds the daemon-side target from tool arguments; messages never contain values.
fn build_target(a: &SecretSpecArgs) -> Result<SecretTarget, String> {
    if let Some(e) = &a.existing {
        secret::parse_target_selector(&e.field).map_err(|e| e.to_string())?;
        return Ok(SecretTarget::Existing { item: e.item.clone(), field: e.field.clone() });
    }
    let name = a
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .ok_or("`name` (new item) or `existing` {item, field} is required")?;
    let kind = match a.item_type.as_deref() {
        None | Some("login") => NewItemKind::Login,
        Some("secure_note" | "note") => NewItemKind::SecureNote,
        Some(o) => return Err(format!("unknown item_type `{o}` (login or secure_note)")),
    };
    let field = a.field.clone().unwrap_or_else(|| "password".into());
    secret::parse_target_selector(&field).map_err(|e| e.to_string())?;
    let p = a.placement.clone().unwrap_or_default();
    let item = NewItemSpec {
        name,
        kind,
        username: a.username.clone(),
        uris: a
            .uris
            .iter()
            .map(|u| UriSpec { uri: u.uri.clone(), match_type: u.match_type })
            .collect(),
        notes: a.notes.clone(),
        fields: a
            .fields
            .iter()
            .map(|f| CustomFieldSpec { name: f.name.clone(), value: f.value.clone(), kind: f.kind })
            .collect(),
        hints: PlacementHints {
            account: p.account,
            org: p.org,
            collections: p.collections,
            folder: p.folder,
        },
    };
    item.validate().map_err(|e| e.to_string())?;
    Ok(SecretTarget::New { item, field })
}

/// Turns a `secret` id into its item reference; it wins over `item`.
fn secret_item(secret: Option<&str>, item: Option<String>) -> Option<String> {
    match (secret, item) {
        (Some(s), _) => Some(format!("{}{}", secret::SECRET_REF_PREFIX, s.trim())),
        (None, i) => i,
    }
}

/// Template to render into a private file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileArg {
    /// Template file.
    template: String,
    /// Symlink path for the rendered file.
    target: Option<String>,
}

/// Arguments of `pair_project`.
#[derive(Deserialize, Default)]
struct PairArgs {
    /// Why the project needs credentials; the agent tells the user itself.
    #[expect(dead_code, reason = "part of the tool's input schema; sesa does not use it")]
    reason: Option<String>,
}

/// Project identity of an `--agent auto` session.
#[derive(Debug, Clone)]
enum Identity {
    /// No usable project directory (`/`, `$HOME`, unknown).
    NoProject(String),
    /// Project without a usable key.
    Unpaired {
        /// Project directory.
        root: PathBuf,
        /// Agent kind of this session.
        agent_type: &'static str,
        /// Agent name.
        name: String,
        /// Why pairing is needed again.
        note: Option<String>,
    },
    /// Project with a stored agent key.
    Paired {
        /// Project directory.
        root: PathBuf,
        /// Agent kind of this session.
        agent_type: &'static str,
        /// Agent name.
        name: String,
        /// Key of the paired agent.
        key_file: PathBuf,
    },
}

/// Mutable state of `--agent auto`.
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
    /// Startup options.
    opts: McpOptions,
    /// Daemon connection, opened on first use.
    client: Mutex<Option<Client>>,
    /// Whether `--agent auto` is active.
    auto: bool,
    /// State of the automatic identity.
    ident: std::sync::Mutex<Auto>,
    /// False while a `roots/list` answer is awaited.
    roots_ready: watch::Sender<bool>,
    /// Process the project detection starts from.
    anchor: OnceLock<AnchorInfo>,
    /// Working directory at startup.
    own_cwd: Option<PathBuf>,
    /// Serializes `pair_project` calls.
    pair_lock: Mutex<()>,
    /// Exec timeouts of the last daemon connection (`None`: not connected yet or older daemon).
    limits: std::sync::Mutex<Option<ExecLimits>>,
}

impl State {
    /// Reads the environment; connects later.
    pub fn new(opts: McpOptions) -> Self {
        let env_agent = std::env::var(sesa_client::ENV_AGENT).ok();
        let explicit_creds = opts.key_file.is_some()
            || opts.token_file.is_some()
            || opts.agent.is_some()
            || opts.oidc_token_env.is_some()
            || opts.oidc_token_file.is_some();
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
            limits: std::sync::Mutex::new(None),
        }
    }

    /// Effective exec timeouts: the daemon's `[mcp]` values of the current connection, else the
    /// built-in ones.
    fn limits(&self) -> ExecLimits {
        self.limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or(BUILTIN_LIMITS)
    }

    /// The tool list for `tools/list`. The schema shows the exec timeouts of this machine; when
    /// no daemon connection exists yet one is tried (bounded, failures are ignored) so that the
    /// daemon's values are known, otherwise the built-in ones are shown.
    pub async fn tool_list(&self) -> Value {
        let known = self.limits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some();
        if !known {
            let _ = tokio::time::timeout(Duration::from_secs(3), self.client()).await;
        }
        tool_definitions_for(self.limits(), &self.shell())
    }

    /// True for `--agent auto`.
    pub const fn is_auto(&self) -> bool {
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

    /// How long to wait for `roots/list`.
    pub fn roots_timeout(&self) -> Duration {
        self.opts.roots_timeout.unwrap_or(Duration::from_secs(2))
    }

    /// Locks the auto state, ignoring poisoning.
    fn auto(&self) -> std::sync::MutexGuard<'_, Auto> {
        self.ident.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Waits (bounded) for the `roots/list` answer.
    async fn wait_roots(&self) {
        let mut rx = self.roots_ready.subscribe();
        let _ = tokio::time::timeout(
            self.roots_timeout() + Duration::from_millis(500),
            rx.wait_for(|v| *v),
        )
        .await;
    }

    /// Directory of the config file.
    fn config_dir(&self) -> Result<PathBuf, ToolOut> {
        let p = self.paths()?;
        Ok(p.config_file.parent().map_or_else(|| PathBuf::from("."), PathBuf::from))
    }

    /// Detects project, type and pairing; switches the working directory and drops the daemon
    /// connection when the project or the key changed.
    async fn identity(&self) -> Result<Identity, ToolOut> {
        self.wait_roots().await;
        let anchor = self.anchor.get_or_init(|| project::anchor_of(std::process::id()));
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
        let workdir = det.workdir.clone();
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
            // The daemon sees the project (or the worktree inside it) as the caller's cwd;
            // commands run there.
            if let Err(e) = std::env::set_current_dir(&workdir) {
                tracing::warn!("cannot enter project directory {}: {e}", workdir.display());
            }
            *self.client.lock().await = None;
        }
        Ok(ident)
    }

    /// Usage hints for the model.
    #[expect(clippy::unused_self, reason = "a method like the other tool handlers")]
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
                ToolOut::ok(text, json!({"status": "unpaired", "project": root, "hint": UNPAIRED}))
            }
            Identity::Paired { .. } => unreachable!(),
        }
    }

    /// `pair_project` of `--agent auto`.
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
            Identity::Paired { root, agent_type, name, .. } => {
                return ToolOut::ok(
                    format!(
                        "This project is already paired with sesa as {name} (project {}). {DOC_HINT}",
                        root.display()
                    ),
                    json!({"status": "paired", "name": name, "project": root, "agent_type": agent_type, "hint": DOC_HINT}),
                );
            }
            i @ Identity::NoProject(_) => return self.guidance(&i),
            Identity::Unpaired { root, agent_type, name, note } => (root, agent_type, name, note),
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
        let start_error = ensure_daemon(&paths).await;
        let c = match Client::connect_pairing(&paths.socket, &name, ClientKind::Mcp).await {
            Ok(c) => c,
            Err(e) => return start_error.map_or_else(|| client_err(e), ToolOut::err),
        };
        warn_version(&c);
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
        let saved = key.with_agent_id(agent_id).with_project(root.clone()).save(&key_file);
        if let Err(e) = saved {
            return ToolOut::err(format!("paired, but the key file could not be written: {e}"));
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
            let _ = write!(warn, " (could not write .sesa/agent.toml: {e})");
        }
        if let Err(e) = ensure_gitignore(&root) {
            let _ = write!(warn, " (could not update .gitignore: {e})");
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
        let Some((root, _)) = self.auto().connected_as.clone() else {
            return;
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
        let item = if h.item_name.is_empty() { &h.item } else { &h.item_name };
        pf.record_grant(
            grant_id,
            item,
            &project::split_mapping(&h.mapping),
            h.command_pattern.as_deref(),
            chrono::Utc::now(),
        );
        if let Err(e) = pf.save(&root) {
            tracing::warn!("cannot update {}: {e}", ProjectFile::path(Path::new(&root)).display());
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
                | ClientError::Server { code: ErrorCode::Unauthorized, .. }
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

    /// Runs one tool; `None` for an unknown name.
    pub async fn call(&self, name: &str, args: Value) -> Option<Value> {
        if self.auto
            && matches!(
                name,
                "list_access"
                    | "list_items"
                    | "request_access"
                    | "run_with_secrets"
                    | "ssh_exec"
                    | "ssh_su_exec"
                    | "ssh_session"
                    | "ssh_copy"
                    | "list_hosts"
                    | "create_secret"
                    | "share_via_send"
                    | "verify_secret"
                    | "passkey_get"
                    | "passkey_create"
            )
        {
            // Unpaired projects get guidance instead of an error flood.
            if let Err(e) = self.client().await {
                return Some(e.into_json());
            }
        }
        let out = match name {
            "pair_project" => {
                self.pair_project(serde_json::from_value(args).unwrap_or_default()).await
            }
            "list_access" => self.list_access().await,
            "list_items" => match serde_json::from_value::<ListItemsArgs>(args) {
                Ok(a) => self.list_items(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "request_access" => match serde_json::from_value::<RequestArgs>(args) {
                Ok(a) => self.request_access(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "create_secret" => match serde_json::from_value::<CreateArgs>(args) {
                Ok(a) => self.create_secret(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "verify_secret" => match serde_json::from_value::<VerifyArgs>(args) {
                Ok(a) => self.verify_secret(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "share_via_send" => match serde_json::from_value::<ShareArgs>(args) {
                Ok(a) => self.share_via_send(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "passkey_get" => match serde_json::from_value::<PasskeyGetArgs>(args) {
                Ok(a) => self.passkey_get(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "passkey_create" => match serde_json::from_value::<PasskeyCreateArgs>(args) {
                Ok(a) => self.passkey_create(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "run_with_secrets" => match serde_json::from_value::<RunArgs>(args) {
                Ok(a) => self.run(a).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "ssh_exec" => match serde_json::from_value::<SshArgs>(args) {
                Ok(a) => Box::pin(self.ssh_exec(a)).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "ssh_su_exec" => match serde_json::from_value::<SuArgs>(args) {
                Ok(a) => Box::pin(self.ssh_su_exec(a)).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "ssh_session" => match serde_json::from_value::<SessionArgs>(args) {
                Ok(a) => Box::pin(self.ssh_session(a)).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "ssh_copy" => match serde_json::from_value::<CopyArgs>(args) {
                Ok(a) => Box::pin(self.ssh_copy(a)).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            "list_hosts" => match serde_json::from_value::<ListHostsArgs>(args) {
                Ok(a) => Box::pin(self.list_hosts(a)).await,
                Err(e) => ToolOut::err(format!("invalid arguments: {e}")),
            },
            _ => return None,
        };
        Some(out.into_json())
    }

    /// Socket and config paths.
    fn paths(&self) -> Result<sesa_client::Resolved, ToolOut> {
        sesa_client::resolve(self.opts.socket.clone(), self.opts.config.clone(), |k| {
            std::env::var(k).ok()
        })
        .map_err(|e| ToolOut::err(format!("cannot locate the sesa configuration: {e}")))
    }

    /// The shell of command strings as the tool descriptions name it: the value the daemon
    /// reported for the current connection (`auto` before the first one). Runs ask the daemon.
    pub(crate) fn shell(&self) -> Result<Shell, String> {
        let client = self.client.try_lock().ok();
        shell::accepted_shell(
            client.as_ref().and_then(|g| g.as_ref()).and_then(Client::exec_shell_at_connect),
        )
    }

    /// Connects (briefly) so that [`State::shell`] knows the daemon's value.
    pub(crate) async fn connect_for_shell(&self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.client()).await;
    }

    /// Connected client; reconnects if the connection dropped.
    /// Project root used to resolve `value_file` (same detection as the pairing).
    async fn file_root(&self) -> Result<PathBuf, ToolOut> {
        self.file_scope().await.map(|d| d.root)
    }

    /// Project root and working directory (same detection as the pairing).
    async fn file_scope(&self) -> Result<project::Detected, ToolOut> {
        self.wait_roots().await;
        let anchor = self.anchor.get_or_init(|| project::anchor_of(std::process::id()));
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
        project::detect_root(&inputs)
            .map_err(|e| ToolOut::err(format!("local paths need a project directory: {e}")))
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
            sesa_client::CredSources { key_file: auto_key, ..Default::default() }
        } else {
            sesa_client::CredSources {
                agent: self.opts.agent.clone(),
                key_file: self.opts.key_file.clone(),
                token_file: self.opts.token_file.clone(),
                oidc_env: self.opts.oidc_token_env.clone(),
                oidc_file: self.opts.oidc_token_file.clone(),
            }
        };
        let creds = sesa_client::load_creds(&src, &paths.config_file, |k| std::env::var(k).ok())
            .map_err(|e| {
                tracing::warn!("no usable agent credentials: {e}");
                ToolOut::err(NO_TOKEN)
            })?;
        let start_error = ensure_daemon(&paths).await;
        let c = Client::connect_creds(&paths.socket, &creds, ClientKind::Mcp)
            .await
            .map_err(|e| start_error.map_or_else(|| self.cerr(e), ToolOut::err))?;
        warn_version(&c);
        *self.limits.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            c.mcp_exec_limits();
        *g = Some(c.clone());
        Ok(c)
    }

    /// Loads a saved profile.
    fn resolve_profile(&self, name: &str) -> Result<sesa_client::profile::Profile, ToolOut> {
        let paths = self.paths()?;
        let dir: PathBuf =
            paths.config_file.parent().map_or_else(|| PathBuf::from("."), PathBuf::from);
        sesa_client::profile::load(&dir, name).map_err(|e| ToolOut::err(e.to_string()))
    }

    /// `list_access`: grants and secrets without values.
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
        let secrets: Vec<Value> = c
            .list_secrets()
            .await
            .unwrap_or_default()
            .iter()
            .map(|x| {
                json!({
                    "secret_id": x.secret_id,
                    "field": x.selector,
                    "item": x.item_name,
                    "status": match x.status { sesa_client::proto::SecretStatus::Inbox => "inbox", sesa_client::proto::SecretStatus::Placed => "placed" },
                    "origin": x.origin.map(sesa_core::secret::SecretOrigin::label),
                    "purpose": x.purpose,
                    "grant_id": x.grant_id,
                })
            })
            .collect();
        let active = grants.iter().filter(|g| g.status == GrantStatus::Active).count();
        ToolOut::ok(
            format!(
                "{} grant(s), {active} active, {} recorded for this project. Use grant_id with run_with_secrets {{ grant, command }}. No values are shown.",
                grants.len(),
                project.len()
            ),
            json!({"grants": items, "project": project, "secrets": secrets, "hint": HANDLE_HINT}),
        )
    }

    /// `list_hosts` (ADR 0038, X2): the host inventory without references, agents or machines.
    async fn list_hosts(&self, a: ListHostsArgs) -> ToolOut {
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let hosts = match c.list_hosts(a.query.filter(|q| !q.trim().is_empty())).await {
            Ok(h) => h,
            Err(e) => return self.cerr(e),
        };
        let list: Vec<Value> = hosts
            .iter()
            .map(|h| {
                let mut v = json!({
                    "name": h.name,
                    "hostname": h.hostname,
                    "port": h.port,
                    "user": h.user,
                    "host_keys": h.host_keys.iter().map(|k| json!({"type": k.key_type, "fingerprint": k.fingerprint})).collect::<Vec<_>>(),
                    "key_item": h.key_item,
                    "password_item": h.password_item,
                    "su_items": h.su_items.iter().map(|s| json!({"user": s.user, "item": s.item})).collect::<Vec<_>>(),
                    "key_fingerprint": h.key_fingerprint,
                    "local_agent": h.local_agent,
                });
                if let Some(f) = &h.facts {
                    v["facts"] = json!({
                        "uname": f.uname,
                        "os_id": f.os_id,
                        "os_version_id": f.os_version_id,
                        "os_pretty_name": f.os_pretty_name,
                        "hostname": f.hostname,
                        "collected_at": f.collected_at,
                        "shell": f.shell,
                    });
                }
                if let Some(e) = &h.facts_error {
                    v["facts_error"] = json!(e);
                }
                v
            })
            .collect();
        ToolOut::ok(
            format!(
                "{} host(s). Use the name as `host` in ssh_exec (you normally pass no `key`: sesa reuses the remembered login). A host that is not listed asks the user to approve its host key on the first ssh_exec.",
                list.len()
            ),
            json!({"hosts": list}),
        )
    }

    /// `list_items`: metadata search in the assigned scope.
    async fn list_items(&self, a: ListItemsArgs) -> ToolOut {
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let page = match c
            .search_items(sesa_client::SearchParams {
                query: a.query,
                kind: a.kind,
                path: a.path,
                uri: a.uri,
                limit: a.limit,
                cursor: a.cursor,
            })
            .await
        {
            Ok(p) => p,
            Err(e) => return self.cerr(e),
        };
        let items: Vec<Value> = page
            .items
            .iter()
            .map(|h| {
                let mut v = json!({
                    "item_ref": h.item_ref,
                    "secret_id": h.secret_id,
                    "name": h.name,
                    "type": h.kind,
                    "path": h.path,
                    "fields": h.fields,
                    "attachments": h.attachments.iter().map(|x| json!({"name": x.name, "size": x.size})).collect::<Vec<_>>(),
                });
                if !h.uri_hosts.is_empty() {
                    v["uri_hosts"] = json!(h.uri_hosts);
                }
                v
            })
            .collect();
        let mut text = format!("{} of {} item(s).", items.len(), page.total);
        if page.next_cursor.is_some() {
            text.push_str(" More results: pass next_cursor as cursor.");
        }
        text.push_str(
            " Metadata only; use secret_id (or item_ref) as `item` in request_access, and note the secret_id of what you use for later. No values are shown.",
        );
        ToolOut::ok(
            text,
            json!({
                "items": items,
                "total": page.total,
                "next_cursor": page.next_cursor,
                "hint": "Use secret_id as `item` in request_access { item, mapping, reason } and record it with its purpose in your notes so that you do not search again. Values are never shown.",
            }),
        )
    }

    /// `create_secret`: sesa stores a secret the model does not see.
    #[expect(
        clippy::too_many_lines,
        reason = "linear sequence of one operation; splitting would scatter its state"
    )]
    async fn create_secret(&self, a: CreateArgs) -> ToolOut {
        let mut a = a;
        // Attachment secrets: the field is `attachment:<file name>`, the content comes from a
        // project file (read by sesa, binary-safe) or from the generator.
        let mut att_file: Option<sesa_client::valuefile::FileBytes> = None;
        let mut att_gen: Option<GenSpec> = None;
        let mut att_remove = false;
        if let Some(att) = a.attachment.take() {
            if a.value.is_some()
                || a.value_file.is_some()
                || a.generate.is_some()
                || a.trim.is_some()
                || a.remove_source
            {
                return ToolOut::err(
                    "with `attachment` give the content as attachment.value_file or attachment.generate, not as value / value_file / generate",
                );
            }
            if let Err(e) = secret::validate_attachment_name(&att.file_name) {
                return ToolOut::err(e.to_string());
            }
            let field =
                sesa_core::selector::FieldSelector::Attachment(att.file_name.clone()).to_string();
            if let Some(e) = &mut a.spec.existing {
                e.field = field;
            } else {
                if a.spec.field.is_some() {
                    return ToolOut::err("`field` and `attachment` exclude each other");
                }
                a.spec.field = Some(field);
            }
            match (att.value_file, att.generate) {
                (Some(rel), None) => {
                    let root = match self.file_root().await {
                        Ok(r) => r,
                        Err(e) => return e,
                    };
                    match sesa_client::valuefile::read_project_bytes(
                        &root,
                        &rel,
                        sesa_core::config::MAX_ATTACHMENT_BYTES_CAP,
                    ) {
                        Ok(f) => att_file = Some(f),
                        Err(e) => return ToolOut::err(format!("attachment.value_file: {e}")),
                    }
                    att_remove = att.remove_source;
                }
                (None, Some(g)) => {
                    if att.remove_source {
                        return ToolOut::err("`remove_source` needs attachment.value_file");
                    }
                    att_gen = Some(g);
                }
                _ => {
                    return ToolOut::err(
                        "give exactly one of attachment.value_file and attachment.generate",
                    );
                }
            }
        }
        let target = match build_target(&a.spec) {
            Ok(t) => t,
            Err(e) => return ToolOut::err(e),
        };
        let purpose = a.spec.purpose.clone().unwrap_or_default();
        if purpose.trim().is_empty() {
            return ToolOut::err("`purpose` is required (what the secret is for)");
        }
        let given = usize::from(a.generate.is_some())
            + usize::from(a.value.is_some())
            + usize::from(a.value_file.is_some());
        if given > 1 {
            return ToolOut::err("give only one of `generate`, `value` and `value_file`");
        }
        if a.value_file.is_none() && (a.trim.is_some() || a.remove_source) {
            return ToolOut::err("`trim` and `remove_source` need `value_file`");
        }
        let trim = match a.trim.as_deref() {
            None => Trim::Newline,
            Some(t) => match Trim::parse(t) {
                Some(t) => t,
                None => return ToolOut::err("`trim` must be \"newline\" or \"none\""),
            },
        };
        let mut from_file: Option<sesa_client::valuefile::FileValue> = None;
        if att_gen.is_some() {
            a.generate = att_gen.take();
        }
        let (generate, value) = match (a.generate, a.value) {
            (Some(g), None) => (Some(g), None),
            (None, Some(v)) => (None, Some(sesa_client::SecretValue::new(v))),
            (None, None) if a.value_file.is_none() => (Some(GenSpec::default()), None),
            _ => (None, None),
        };
        if let Some(g) = &generate
            && let Err(e) = g.validate()
        {
            return ToolOut::err(e.to_string());
        }
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let mut value = value;
        let mut source = None;
        let mut binary = false;
        if let Some(f) = &att_file {
            value = Some(f.to_wire_value());
            source = Some(SecretSource::File { path: f.display_path.clone() });
            binary = true;
            from_file = Some(sesa_client::valuefile::FileValue {
                value: sesa_client::SecretValue::new(String::new()),
                display_path: f.display_path.clone(),
                source: f.source.clone(),
            });
            a.remove_source = att_remove;
        }
        if let Some(rel) = &a.value_file {
            let root = match self.file_root().await {
                Ok(r) => r,
                Err(e) => return e,
            };
            match sesa_client::valuefile::read_project_file(&root, rel, trim) {
                Ok(f) => {
                    value = Some(f.value.clone());
                    source = Some(SecretSource::File { path: f.display_path.clone() });
                    from_file = Some(f);
                }
                Err(e) => return ToolOut::err(format!("value_file: {e}")),
            }
        }
        let supplied = value.is_some() && source.is_none();
        match c
            .create_secret(sesa_client::CreateSecretParams {
                target,
                generate,
                value,
                captured: false,
                source,
                purpose: purpose.clone(),
                binary,
            })
            .await
        {
            Ok(r) => {
                let mut out = created_result(&r, supplied, &purpose);
                if a.remove_source
                    && let Some(f) = &from_file
                {
                    // Only after the daemon confirmed the durable inbox entry.
                    let note = match std::fs::remove_file(&f.source) {
                        Ok(()) => format!(" Source file {} was removed.", f.display_path),
                        Err(e) => format!(
                            " The source file {} could not be removed ({}); tell the user.",
                            f.display_path,
                            e.kind()
                        ),
                    };
                    out.text.push_str(&note);
                }
                out
            }
            Err(e) => self.cerr(e),
        }
    }

    /// What an access request names: a grant handle, an item with a mapping, or (item-less)
    /// only the wanted targets.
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
        Ok(Target::Pick { targets: wanted, hint })
    }

    /// `request_access`: approval without reading values.
    async fn request_access(&self, a: RequestArgs) -> ToolOut {
        let mapping = secret_mapping(a.secret.as_deref(), a.mapping);
        let target = match self.target(
            a.grant.as_deref(),
            a.profile.as_deref(),
            secret_item(a.secret.as_deref(), a.item),
            mapping,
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
        let requested = requested_ref(&target);
        let reason_text = a.reason.clone();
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
        let r = if wait { c.access_blocking(params).await } else { c.access(params).await };
        match r {
            // The values in `Granted` are dropped here without ever being looked at.
            Ok(AccessOutcome::Granted {
                grant_id,
                lease_expires_at,
                output_mode,
                item_name,
                secret_id,
                ..
            }) => {
                self.record_use(&c, grant_id).await;
                let remember = remember_line(secret_id.as_deref(), Some(grant_id), &reason_text);
                let stale = stale_note(requested.as_deref(), secret_id.as_deref());
                let mut data = json!({
                    "status": "granted",
                    "grant_id": grant_id,
                    "secret_id": secret_id,
                    "item": item_name,
                    "output_mode": output_mode.as_str(),
                    "lease_expires_at": lease_expires_at,
                    "hint": HANDLE_HINT,
                    "remember": remember,
                });
                if let Some(n) = stale {
                    data["note"] = json!(n);
                }
                ToolOut::ok(
                    format!(
                        "Access granted (grant_id {grant_id}{}, output mode {output_mode}). Use run_with_secrets {{ grant: \"{grant_id}\", command }} to use it. {HANDLE_HINT}{}{}",
                        item_name.as_deref().map_or_default(|n| format!(", item \"{n}\"")),
                        remember.as_deref().map_or_default(|r| format!(" {r}")),
                        stale.map_or_default(|n| format!(" {n}")),
                    ),
                    data,
                )
            }
            Ok(AccessOutcome::Pending { request_id }) => pending(request_id),
            Ok(AccessOutcome::Denied { reason }) => denied(&reason),
            Ok(AccessOutcome::GrantRejected { code, reason }) => grant_rejected(code, &reason),
            Err(e) => self.cerr(e),
        }
    }

    /// `passkey_get`: a WebAuthn assertion, after approval.
    async fn passkey_get(&self, a: PasskeyGetArgs) -> ToolOut {
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let params = sesa_client::PasskeyGetParams {
            rp_id: a.rp_id,
            origin: a.origin,
            challenge: a.challenge,
            allow_credentials: a.allow_credentials,
            item: a.item,
            reason: a.reason,
        };
        match c.passkey_get(params).await {
            Ok(sesa_client::PasskeyOutcome::Done(r)) => passkey_out(
                &format!(
                    "Passkey assertion signed with item \"{}\". Send it to the relying party; it is valid for this challenge and origin only.",
                    r.item_name
                ),
                &r,
            ),
            Ok(sesa_client::PasskeyOutcome::Denied { reason }) => denied(&reason),
            Err(e) => self.cerr(e),
        }
    }

    /// `passkey_create`: registers a new passkey, after approval.
    async fn passkey_create(&self, a: PasskeyCreateArgs) -> ToolOut {
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let params = sesa_client::PasskeyCreateParams {
            rp_id: a.rp_id,
            rp_name: a.rp_name,
            origin: a.origin,
            challenge: a.challenge,
            user_id: a.user_id,
            user_name: a.user_name,
            user_display_name: a.user_display_name,
            exclude_credentials: a.exclude_credentials,
            item: a.item,
            name: a.name,
            placement: a.placement,
            reason: a.reason,
        };
        match c.passkey_create(params).await {
            Ok(sesa_client::PasskeyOutcome::Done(r)) => passkey_out(
                &format!(
                    "Passkey created and stored in item \"{}\". Send the attestation to the relying party.",
                    r.item_name
                ),
                &r,
            ),
            Ok(sesa_client::PasskeyOutcome::Denied { reason }) => denied(&reason),
            Err(e) => self.cerr(e),
        }
    }

    /// `verify_secret`: compare only, match or no match.
    #[expect(
        clippy::too_many_lines,
        reason = "linear sequence of one operation; splitting would scatter its state"
    )]
    async fn verify_secret(&self, a: VerifyArgs) -> ToolOut {
        let field = a.field.trim().to_owned();
        if field.is_empty() {
            return ToolOut::err("`field` must not be empty");
        }
        let attachment = field.starts_with("attachment:") || field.starts_with("attachment#");
        let given = usize::from(a.candidate.file.is_some())
            + usize::from(a.candidate.command.is_some())
            + usize::from(a.candidate.literal.is_some());
        if given != 1 {
            return ToolOut::err(
                "give exactly one of candidate.file, candidate.command and candidate.literal",
            );
        }
        let grant = match a.grant.as_deref().map(|g| g.trim().parse::<GrantId>()) {
            None => None,
            Some(Ok(g)) => Some(g),
            Some(Err(_)) => {
                return ToolOut::err(format!(
                    "`grant` must be a grant_id as returned by sesa. {REJECT_HINT}"
                ));
            }
        };
        let item = a.item.or(a.secret_id).filter(|i| !i.trim().is_empty());
        if item.is_none() && grant.is_none() {
            return ToolOut::err("give `item` (or `secret_id`, or `grant`) to compare with");
        }
        let wait = a.wait.unwrap_or(true);
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let extract_of = |x: &Option<String>| match x {
            None => Ok(VerifyExtract::Whole),
            Some(x) => VerifyExtract::parse(x).map_err(ToolOut::err),
        };
        let candidate = if let Some(f) = &a.candidate.file {
            let extract = match extract_of(&f.extract) {
                Ok(e) => e,
                Err(e) => return e,
            };
            let root = match self.file_root().await {
                Ok(r) => r,
                Err(e) => return e,
            };
            match sesa_client::verify::from_project_file(&root, &f.path, &extract, attachment) {
                Ok(c) => c,
                Err(e) => return ToolOut::err(format!("candidate.file: {e}")),
            }
        } else if let Some(l) = &a.candidate.literal {
            if attachment {
                return ToolOut::err(
                    "an attachment is compared with a file or a command, not a literal",
                );
            }
            if l.is_empty() {
                return ToolOut::err("the candidate is empty");
            }
            sesa_client::verify::Candidate {
                value: sesa_client::SecretValue::new(l.as_str()),
                binary: false,
                source: sesa_client::proto::VerifySource::Literal,
            }
        } else if let Some(cmd) = &a.candidate.command {
            let extract = match extract_of(&cmd.extract) {
                Ok(e) => e,
                Err(e) => return e,
            };
            let command = match (&cmd.command, &cmd.argv) {
                (Some(s), None) if !s.trim().is_empty() => ExecCommand::Shell(s.clone()),
                (None, Some(v)) if !v.is_empty() => ExecCommand::Argv(v.clone()),
                _ => {
                    return ToolOut::err(
                        "candidate.command needs exactly one of `command` and `argv`",
                    );
                }
            };
            let cwd = match &cmd.cwd {
                Some(c) => Some(PathBuf::from(c)),
                None => self.file_root().await.ok(),
            };
            match sesa_client::verify::from_command(
                &c, &command, cwd, &a.reason, &extract, attachment, wait,
            )
            .await
            {
                Ok(CommandCandidate::Ready(c)) => c,
                Ok(CommandCandidate::Pending { request_id }) => return pending(request_id),
                Ok(CommandCandidate::Denied { reason }) => return denied(&reason),
                Err(e) => return ToolOut::err(format!("candidate.command: {e}")),
            }
        } else {
            return ToolOut::err("no candidate given");
        };
        let params = VerifyParams {
            item: item.clone(),
            grant,
            field,
            candidate: candidate.value,
            binary: candidate.binary,
            source: candidate.source,
            reason: a.reason.clone(),
            wait,
        };
        let r = if wait { c.verify_blocking(params).await } else { c.verify(params).await };
        match r {
            Ok(VerifyOutcome::Verified { result, grant_id, item_name, secret_id }) => {
                let remember = remember_line(secret_id.as_deref(), grant_id, &a.reason);
                ToolOut::ok(
                    format!(
                        "Result: {}{}. {VERIFY_HINT}{}",
                        result.as_str(),
                        item_name.as_deref().map_or_default(|n| format!(" (item \"{n}\")")),
                        remember.as_deref().map_or_default(|r| format!(" {r}")),
                    ),
                    json!({
                        "status": "verified",
                        "result": result.as_str(),
                        "matches": result == VerifyResult::Match,
                        "grant_id": grant_id,
                        "secret_id": secret_id,
                        "item": item_name,
                        "hint": VERIFY_HINT,
                        "remember": remember,
                    }),
                )
            }
            Ok(VerifyOutcome::Pending { request_id }) => pending(request_id),
            Ok(VerifyOutcome::Denied { reason }) => denied(&reason),
            Err(e) => self.cerr(e),
        }
    }

    /// `share_via_send`: the daemon creates a Send after approval.
    async fn share_via_send(&self, a: ShareArgs) -> ToolOut {
        let params = match share_params(a) {
            Ok(p) => p,
            Err(e) => return ToolOut::err(e),
        };
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        match c.share_via_send_blocking(params).await {
            Ok(o) => share_result(o),
            Err(e) => self.cerr(e),
        }
    }

    /// `run_with_secrets`.
    async fn run(&self, a: RunArgs) -> ToolOut {
        Box::pin(self.run_inner(a, None)).await
    }

    /// `ssh_exec` (ADR 0038): the same machinery as `run_with_secrets`, with the remote command
    /// as `command` and the ssh target.
    async fn ssh_exec(&self, a: SshArgs) -> ToolOut {
        let proxy = match parse_proxy(a.proxy.as_deref()) {
            Ok(p) => p,
            Err(m) => return ToolOut::err(m),
        };
        let shell = match a.shell.as_deref().map(str::parse).transpose() {
            Ok(s) => s,
            Err(m) => return ToolOut::err(m),
        };
        let target = sesa_client::ssh_exec::SshTarget {
            host: a.host,
            user: a.user,
            port: a.port,
            key: a.key,
            jump: a.jump,
            proxy,
            forward_agent: a.forward_agent,
            shell,
        };
        let run = RunArgs {
            grant: a.grant,
            grants: a.grants,
            items: a.items,
            files: a.files,
            capture: Vec::new(),
            profile: a.profile,
            item: a.item,
            secret: a.secret,
            mapping: a.mapping,
            targets: a.targets,
            hint: a.hint,
            command: a.command,
            cwd: None,
            reason: a.reason,
            timeout_secs: a.timeout_secs,
            file_mapping: None,
            file_mode: None,
        };
        Box::pin(self.run_inner(run, Some((target, None)))).await
    }

    /// `ssh_su_exec` (ADR 0038, S1/S1b): a command as another user through ssh + `su`; the
    /// secret arguments are the same as for `ssh_exec`.
    async fn ssh_su_exec(&self, a: SuArgs) -> ToolOut {
        let proxy = match parse_proxy(a.proxy.as_deref()) {
            Ok(p) => p,
            Err(m) => return ToolOut::err(m),
        };
        let su_users = a.su_user.into_vec();
        let target = sesa_client::ssh_exec::SshTarget {
            host: a.host.clone(),
            user: a.user,
            port: a.port,
            key: a.key,
            jump: a.jump,
            proxy,
            forward_agent: a.forward_agent,
            shell: None,
        };
        let run = RunArgs {
            grant: a.grant,
            grants: a.grants,
            items: a.items,
            files: a.files,
            capture: Vec::new(),
            profile: a.profile,
            item: a.item,
            secret: a.secret,
            mapping: a.mapping,
            targets: a.targets,
            hint: a.hint,
            command: a.command,
            cwd: None,
            reason: a.reason,
            timeout_secs: a.timeout_secs,
            file_mapping: None,
            file_mode: None,
        };
        let mut out = Box::pin(self.run_inner(run, Some((target, Some(su_users.clone()))))).await;
        if !out.is_error && out.data.is_object() {
            out.data["host"] = json!(a.host);
            // the user the command ran as; a chain is also reported in full
            out.data["su_user"] = json!(su_users.last());
            if su_users.len() > 1 {
                out.data["su_chain"] = json!(su_users);
            }
        }
        out
    }

    /// `ssh_session` (ADR 0045): commands in the interactive CLI of a network device, with the
    /// enable step of a built-in profile or of a template the agent wrote.
    async fn ssh_session(&self, a: SessionArgs) -> ToolOut {
        use sesa_client::ssh_exec::SessionSource;
        let proxy = match parse_proxy(a.proxy.as_deref()) {
            Ok(p) => p,
            Err(m) => return ToolOut::err(m),
        };
        let source = match (a.profile, a.template) {
            (Some(p), None) => SessionSource::Profile(p),
            (None, Some(t)) => SessionSource::Template(t.to_string()),
            _ => {
                return ToolOut::err(
                    "pass exactly one of `profile` (a built-in dialect) and `template` (your own profile)",
                );
            }
        };
        // refused before the daemon is asked: an invalid profile, template or command list
        if let Err(m) = sesa_client::ssh_exec::session_profile(&source, &a.commands) {
            return ToolOut::err(m);
        }
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let (timeout_secs, timeout_note) = match resolve_timeout(a.timeout_secs, self.limits()) {
            Ok(t) => t,
            Err(m) => return ToolOut::err(m),
        };
        let mut spec = ExecSpec::capture_only(a.reason.clone(), ExecCommand::Shell(String::new()));
        spec.capture = true;
        spec.timeout = Some(Duration::from_secs(timeout_secs));
        spec.max_output = DEFAULT_MAX_OUTPUT;
        let target = sesa_client::ssh_exec::SshTarget {
            host: a.host.clone(),
            user: a.user,
            port: a.port,
            key: a.key,
            jump: a.jump,
            proxy,
            forward_agent: false,
            shell: None,
        };
        let commands = a.commands.len();
        match Box::pin(sesa_client::ssh_exec::ssh_session(&c, spec, target, source, a.commands))
            .await
        {
            Ok(ExecResult::Ran(o)) => {
                let mut r = ran_result(&o);
                r.data["host"] = json!(a.host);
                r.data["commands"] = json!(commands);
                r.is_error = o.exit_code != 0;
                for w in &o.warnings {
                    if !r.text.contains(w.as_str()) {
                        r.text.push_str(w);
                        r.text.push('\n');
                    }
                }
                if let Some(n) = &timeout_note {
                    r.text.push_str(n);
                    r.text.push('\n');
                }
                r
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

    /// `ssh_copy` (ADR 0038, X4): one file or directory through `scp -s`; the local side stays
    /// inside the project directory.
    async fn ssh_copy(&self, a: CopyArgs) -> ToolOut {
        use sesa_client::ssh_copy::{CopyRequest, Direction, LocalScope, NO_SFTP_HINT};
        let proxy = match parse_proxy(a.proxy.as_deref()) {
            Ok(p) => p,
            Err(m) => return ToolOut::err(m),
        };
        let Some(direction) = Direction::parse(a.direction.trim()) else {
            return ToolOut::err("`direction` must be \"upload\" or \"download\"");
        };
        let det = match self.file_scope().await {
            Ok(d) => d,
            Err(e) => return e,
        };
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        let (timeout_secs, timeout_note) = match resolve_timeout(a.timeout_secs, self.limits()) {
            Ok(t) => t,
            Err(m) => return ToolOut::err(m),
        };
        let mut spec = ExecSpec::capture_only(a.reason.clone(), ExecCommand::Shell(String::new()));
        spec.capture = true;
        spec.timeout = Some(Duration::from_secs(timeout_secs));
        spec.max_output = DEFAULT_MAX_OUTPUT;
        let scope = LocalScope { root: det.root, workdir: det.workdir };
        let req = CopyRequest {
            target: sesa_client::ssh_exec::SshTarget {
                host: a.host.clone(),
                user: a.user,
                port: a.port,
                key: a.key,
                jump: a.jump,
                proxy,
                forward_agent: false,
                shell: None,
            },
            direction,
            local_path: a.local_path,
            remote_path: a.remote_path.clone(),
            recursive: a.recursive,
            legacy_scp: a.legacy_scp,
        };
        match Box::pin(sesa_client::ssh_copy::ssh_copy(&c, spec, &scope, req)).await {
            Ok(out) => match out.result {
                ExecResult::Ran(o) => {
                    let mut r = ran_result(&o);
                    let verb =
                        if direction == Direction::Upload { "uploaded" } else { "downloaded" };
                    r.data["direction"] = json!(a.direction.trim());
                    r.data["host"] = json!(a.host);
                    r.data["remote_path"] = json!(a.remote_path);
                    r.data["local_path"] = json!(out.local);
                    r.data["bytes"] = json!(out.bytes);
                    r.is_error = o.exit_code != 0;
                    let head = if o.exit_code == 0 {
                        format!(
                            "{verb} {} bytes ({} <-> {})\n",
                            out.bytes.unwrap_or(0),
                            a.remote_path,
                            out.local
                        )
                    } else {
                        "the transfer failed\n".to_owned()
                    };
                    r.text = format!("{head}{}", r.text);
                    if o.warnings.iter().any(|w| w == NO_SFTP_HINT) {
                        r.text.push('\n');
                        r.text.push_str(NO_SFTP_HINT);
                    }
                    if let Some(n) = &timeout_note {
                        r.text.push('\n');
                        r.text.push_str(n);
                    }
                    r
                }
                ExecResult::Pending { request_id } => pending(request_id),
                ExecResult::Denied { reason } => denied(&reason),
                ExecResult::GrantRejected { code, reason } => grant_rejected(code, &reason),
            },
            Err(ExecError::Client(e)) => self.cerr(e),
            Err(e @ ExecError::Spawn { .. }) => ToolOut::err(e.to_string()),
            Err(ExecError::Io(e)) => ToolOut::err(format!("I/O error: {e}")),
            Err(ExecError::Usage(m)) => ToolOut::err(m),
        }
    }

    /// Shared by `run_with_secrets` and the ssh tools.
    #[expect(
        clippy::too_many_lines,
        reason = "linear sequence of one operation; splitting would scatter its state"
    )]
    async fn run_inner(
        &self,
        a: RunArgs,
        ssh: Option<(sesa_client::ssh_exec::SshTarget, Option<Vec<String>>)>,
    ) -> ToolOut {
        if a.command.trim().is_empty() {
            return ToolOut::err("`command` must not be empty");
        }
        let c = match self.client().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        if ssh.is_none()
            && c.ssh_exec_settings().refuse_in_run
            && let Some(p) =
                sesa_client::ssh_exec::refused_program(&ExecCommand::Shell(a.command.clone()))
        {
            return ToolOut::err(sesa_client::ssh_exec::refusal_message(p));
        }
        let (timeout_secs, timeout_note) = match resolve_timeout(a.timeout_secs, self.limits()) {
            Ok(t) => t,
            Err(m) => return ToolOut::err(m),
        };
        // Parts: the single-part fields plus `grants` and `items`.
        let mut targets: Vec<Target> = Vec::new();
        let single = a.grant.is_some()
            || a.profile.is_some()
            || a.item.is_some()
            || a.secret.is_some()
            || a.targets.is_some()
            || a.mapping.is_some();
        let capture_only =
            !single && a.grants.is_empty() && a.items.is_empty() && !a.capture.is_empty();
        let requested = a
            .item
            .clone()
            .or_else(|| a.secret.clone())
            .filter(|_| a.items.is_empty() && a.grants.is_empty());
        let reason_text = a.reason.clone();
        let no_secrets = ssh.is_some() && !single && a.grants.is_empty() && a.items.is_empty();
        if no_secrets && !a.files.is_empty() {
            return ToolOut::err(
                "`files` are templates for secret values: pass the secrets (grant, item + mapping, ...) they use",
            );
        }
        if !capture_only && !no_secrets && (single || (a.grants.is_empty() && a.items.is_empty())) {
            let mapping = secret_mapping(a.secret.as_deref(), a.mapping);
            match self.target(
                a.grant.as_deref(),
                a.profile.as_deref(),
                secret_item(a.secret.as_deref(), a.item),
                mapping,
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
            let Some(item) = secret_item(i.secret.as_deref(), i.item) else {
                return ToolOut::err("each entry of `items` needs `item` or `secret`");
            };
            targets.push(Target::Item { item, mapping: i.mapping });
        }
        let mut captures = Vec::new();
        for (n, c) in a.capture.iter().enumerate() {
            let target = match build_target(&c.spec) {
                Ok(t) => t,
                Err(e) => return ToolOut::err(format!("capture #{}: {e}", n + 1)),
            };
            let extract = match &c.extract {
                None => Extract::Stdout,
                Some(ExtractArg::Name(x)) if x == "stdout" => Extract::Stdout,
                Some(ExtractArg::Name(x)) if x == "first_line" => Extract::FirstLine,
                Some(ExtractArg::Regex { regex }) => Extract::Regex(regex.clone()),
                Some(ExtractArg::Name(_)) => {
                    return ToolOut::err(format!(
                        "capture #{}: `extract` must be \"stdout\", \"first_line\" or {{\"regex\": ...}}",
                        n + 1
                    ));
                }
            };
            captures.push(CaptureSpec {
                target,
                extract,
                purpose: c.spec.purpose.clone().unwrap_or_default(),
            });
        }
        let remote_command = a.command.clone();
        let command = ExecCommand::Shell(a.command);
        let mut spec = if capture_only || no_secrets {
            ExecSpec::capture_only(a.reason, command)
        } else if targets.len() == 1 {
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
                    Target::Grant(g) => {
                        sesa_client::AccessPart { grant: Some(g), ..Default::default() }
                    }
                    Target::Item { item, mapping } => {
                        sesa_client::AccessPart { item: Some(item), mapping, ..Default::default() }
                    }
                    Target::Pick { targets, hint } => {
                        sesa_client::AccessPart { mapping: targets, hint, ..Default::default() }
                    }
                })
                .collect();
            ExecSpec::multi(parts, a.reason, command)
        };
        if let Some(fm) = a.file_mapping.as_deref().filter(|m| !m.trim().is_empty()) {
            let names = match sesa_core::mapping::parse_targets(fm) {
                Ok(t) if t.iter().all(|x| x.selector.is_some()) => t,
                Ok(_) => {
                    return ToolOut::err("`file_mapping` entries need a selector (NAME=selector)");
                }
                Err(e) => return ToolOut::err(format!("`file_mapping`: {e}")),
            };
            spec.file_targets = names.iter().map(|t| t.target.to_string()).collect();
            // The file targets are part of the request mapping (approval and grant cover them).
            if let Some(p) = spec.parts.first_mut() {
                if p.grant.is_none() {
                    p.mapping = join_mapping(&p.mapping, fm);
                }
            } else if spec.grant.is_none() {
                spec.mapping = join_mapping(&spec.mapping, fm);
            }
        }
        if let Some(m) = a.file_mode.as_deref() {
            match sesa_render::files::FileMode::parse(m) {
                Some(m) => spec.file_mode = Some(m),
                None => return ToolOut::err("`file_mode` must be memfd, fifo or tmpfs"),
            }
        }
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
        spec.capture_secrets = captures;
        spec.timeout = Some(Duration::from_secs(timeout_secs));
        spec.max_output = DEFAULT_MAX_OUTPUT;
        let user_named =
            ssh.as_ref().is_some_and(|(t, _)| t.user.is_some() || t.host.contains('@'));
        let res = match ssh {
            Some((t, None)) => {
                Box::pin(sesa_client::ssh_exec::ssh_exec(&c, spec, t, remote_command)).await
            }
            Some((t, Some(su_users))) => {
                Box::pin(sesa_client::ssh_exec::ssh_su_chain_exec(
                    &c,
                    spec,
                    t,
                    su_users,
                    remote_command,
                ))
                .await
            }
            None => run_with_secrets(&c, spec).await,
        };
        match res {
            Ok(ExecResult::Ran(o)) => {
                for g in &o.grants {
                    self.record_use(&c, g.grant_id).await;
                }
                let mut out = ran_result(&o);
                let agent_refused = sesa_client::local_agent::REFUSED_NOTE;
                if o.warnings.iter().any(|w| w == agent_refused) {
                    out.data["login_note"] = json!(agent_refused);
                } else if user_named && o.exit_code == 255 && o.stderr.contains("Permission denied")
                {
                    out.text.push('\n');
                    out.text.push_str(USER_LOGIN_NOTE);
                    out.data["login_note"] = json!(USER_LOGIN_NOTE);
                }
                if let Some(n) = &timeout_note {
                    out.text.push('\n');
                    out.text.push_str(n);
                    out.data["timeout_secs"] = json!(timeout_secs);
                    out.data["timeout_note"] = json!(n);
                }
                let first = o.grants.first().and_then(|g| g.secret_id.as_deref());
                if o.grants.len() == 1 {
                    let remember = remember_line(first, Some(o.grants[0].grant_id), &reason_text);
                    if let Some(r) = &remember {
                        out.text.push(' ');
                        out.text.push_str(r);
                    }
                    out.data["remember"] = json!(remember);
                    if let Some(n) = stale_note(requested.as_deref(), first) {
                        out.text.push(' ');
                        out.text.push_str(n);
                        out.data["note"] = json!(n);
                    }
                }
                out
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

/// The timeout of a command: the requested one (default when absent) limited to the maximum
/// of `[mcp] max_exec_timeout`; the note says that it was clamped. 0 and negative values are
/// refused.
fn resolve_timeout(
    requested: Option<i64>,
    limits: ExecLimits,
) -> Result<(u64, Option<String>), String> {
    let Some(n) = requested else {
        return Ok((limits.default_secs.min(limits.max_secs), None));
    };
    if n <= 0 {
        return Err(format!(
            "`timeout_secs` must be a positive number of seconds (1..{}); got {n}",
            limits.max_secs
        ));
    }
    let n = n.unsigned_abs();
    if n > limits.max_secs {
        Ok((
            limits.max_secs,
            Some(format!("timeout clamped to {} s by [mcp] max_exec_timeout", limits.max_secs)),
        ))
    } else {
        Ok((n, None))
    }
}

/// One line telling the agent what to remember (ADR 0019): the stable id, the grant and why.
fn remember_line(
    secret_id: Option<&str>,
    grant_id: Option<GrantId>,
    reason: &str,
) -> Option<String> {
    let id = secret_id.filter(|s| !s.is_empty())?;
    let why: String = reason.chars().filter(|c| !c.is_control()).take(100).collect();
    Some(format!(
        "remember: secret_id {id}{} for {}; pass the secret_id as `item` next time instead of searching again.",
        grant_id.map_or_default(|g| format!(" (grant_id {g})")),
        why.trim()
    ))
}

/// The id an `item` argument pins down: the last path segment / bare id (lower case), `None`
/// for names and `uri:` references.
fn id_part(item: &str) -> Option<String> {
    let t = item.trim();
    let t = t.strip_prefix(secret::SECRET_REF_PREFIX).unwrap_or(t);
    let last = t.rsplit('/').next().unwrap_or(t);
    last.parse::<sesa_core::ids::SecretId>().ok().map(|u| u.to_string())
}

/// The item reference a request names, if it is an id form.
fn requested_ref(t: &Target) -> Option<String> {
    match t {
        Target::Item { item, .. } => Some(item.clone()),
        _ => None,
    }
}

/// `STALE_HINT` when the agent passed an id and the user had to pick another item.
fn stale_note(requested: Option<&str>, got: Option<&str>) -> Option<&'static str> {
    let want = id_part(requested?)?;
    let have = id_part(got?)?;
    (want != have).then_some(STALE_HINT)
}

/// Concatenates two mappings.
fn join_mapping(a: &str, b: &str) -> String {
    if a.trim().is_empty() { b.to_owned() } else { format!("{a},{b}") }
}

/// Mapping for a `secret` reference: the given variable name or `SECRET`.
fn secret_mapping(secret: Option<&str>, mapping: Option<String>) -> Option<String> {
    match (secret, mapping) {
        (Some(_), None) => Some("SECRET".into()),
        (_, m) => m,
    }
}

/// Wire name of a secret status.
const fn status_name(s: sesa_client::proto::SecretStatus) -> &'static str {
    match s {
        sesa_client::proto::SecretStatus::Inbox => "inbox",
        sesa_client::proto::SecretStatus::Placed => "placed",
    }
}

/// Tool result for a new secret.
fn created_result(r: &sesa_client::CreatedSecret, supplied: bool, purpose: &str) -> ToolOut {
    let hint = if r.grant_id.is_some() { SECRET_HINT } else { NO_GRANT_HINT };
    let mut text = format!(
        "Secret created: secret_id {}, grant_id {}, field {} of \"{}\", status {}, origin {}.",
        r.secret_id,
        r.grant_id.map_or_else(|| "none".to_owned(), |g| g.to_string()),
        r.selector,
        r.item_name,
        status_name(r.status),
        r.origin.label()
    );
    if supplied {
        text.push_str(
            " The value you passed is flagged as seen by the model; prefer generated secrets.",
        );
    }
    text.push(' ');
    text.push_str(hint);
    let remember = remember_line(Some(&r.secret_id.to_string()), r.grant_id, purpose);
    if let Some(l) = &remember {
        text.push(' ');
        text.push_str(l);
    }
    ToolOut::ok(
        text,
        json!({
            "status": "created",
            "remember": remember,
            "secret_id": r.secret_id,
            "grant_id": r.grant_id,
            "field": r.selector,
            "item": r.item_name,
            "placement": status_name(r.status),
            "origin": r.origin.label(),
            "hint": hint,
        }),
    )
}

/// What a tool call names as the source of the secrets.
enum Target {
    /// An existing grant.
    Grant(GrantId),
    /// Item with a mapping.
    Item {
        /// Item reference.
        item: String,
        /// `ENV=field` mapping.
        mapping: String,
    },
    /// The user picks the item.
    Pick {
        /// Wanted variables, comma separated.
        targets: String,
        /// What the item is about.
        hint: Option<String>,
    },
}

/// Tool result for a rejected grant.
fn grant_rejected(code: GrantRejection, reason: &str) -> ToolOut {
    ToolOut {
        text: format!("Grant rejected ({}): {reason}. {REJECT_HINT}", code.as_str()),
        data: json!({
            "status": "grant_rejected",
            "code": code.as_str(),
            "reason": reason,
            "hint": REJECT_HINT,
        }),
        is_error: true,
    }
}

/// JSON of a grant handle (no values).
fn handle_json(h: &GrantHandle) -> Value {
    json!({
        "grant_id": h.grant_id,
        "secret_id": h.secret_id,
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

/// Validates the `share_via_send` arguments and builds the client request.
fn share_params(a: ShareArgs) -> Result<ShareParams, String> {
    if a.item.trim().is_empty() {
        return Err("`item` must not be empty".into());
    }
    if a.reason.trim().is_empty() {
        return Err("`reason` must not be empty".into());
    }
    if a.recipient_hint.trim().is_empty() {
        return Err("`recipient_hint` must not be empty (who gets the link?)".into());
    }
    let fields: Vec<String> =
        a.fields.into_iter().map(|f| f.trim().to_owned()).filter(|f| !f.is_empty()).collect();
    let attachment = a.attachment.filter(|n| !n.trim().is_empty());
    match (fields.is_empty(), attachment.is_some()) {
        (true, false) => return Err("give `fields` or `attachment`".into()),
        (false, true) => return Err("`fields` and `attachment` are mutually exclusive".into()),
        _ => {}
    }
    if a.max_access_count == Some(0) {
        return Err("`max_access_count` must be at least 1".into());
    }
    let expires_in_secs = match a.expires_in.as_deref() {
        None => None,
        Some(e) => match sesa_core::duration::parse_secs(e) {
            Ok(0) => return Err("`expires_in` must be greater than 0".into()),
            Ok(n) => Some(n),
            Err(err) => return Err(format!("invalid `expires_in` (use e.g. 24h, 2d): {err}")),
        },
    };
    let deliver = match a.deliver.as_deref() {
        None => None,
        Some("agent") => Some(SendDeliver::Agent),
        Some("approver") => Some(SendDeliver::Approver),
        Some(o) => return Err(format!("invalid `deliver` {o:?}: use agent or approver")),
    };
    Ok(ShareParams {
        item: a.item,
        fields,
        attachment,
        recipient_hint: a.recipient_hint,
        reason: a.reason,
        max_access_count: a.max_access_count,
        expires_in_secs,
        password_protect: a.password_protect,
        hide_email: None,
        deliver,
        wait: true,
    })
}

/// Renders the outcome of a share request. A password never appears here (the agent never
/// gets one); the URL only when the daemon delivered it to the agent.
fn share_result(o: ShareOutcome) -> ToolOut {
    use secrecy::ExposeSecret;
    match o {
        ShareOutcome::Shared {
            send_id,
            url,
            expires_at,
            max_access_count,
            password_protected,
            deliver,
        } => {
            let pw = if password_protected {
                "protected (the approver has the password)"
            } else {
                "none"
            };
            let mut text = format!(
                "Send created (send id {send_id}). Expires {}, max access count {max_access_count}, password: {pw}.\n",
                expires_at.to_rfc3339()
            );
            let mut data = json!({
                "status": "shared",
                "send_id": send_id,
                "expires_at": expires_at,
                "max_access_count": max_access_count,
                "password_protected": password_protected,
                "deliver": deliver.as_str(),
            });
            match &url {
                Some(u) => {
                    let _ = write!(text,
                        "URL: {}\nThis URL is the deliverable for the recipient: hand it over only to the intended recipient and never paste it into public channels, tickets, commit messages or logs.",
                        u.expose_secret()
                    );
                    data["url"] = json!(u.expose_secret());
                }
                None => text.push_str(
                    "The approver received the link and forwards it to the recipient; you only have the send id. Do not ask for the URL or the password.",
                ),
            }
            ToolOut::ok(text, data)
        }
        ShareOutcome::Pending { request_id } => pending(request_id),
        ShareOutcome::Denied { reason } => ToolOut {
            text: format!(
                "Sharing was denied: {reason}. Tell the user; do not look for other ways to hand the secret to the recipient."
            ),
            data: json!({"status": "denied", "reason": reason}),
            is_error: true,
        },
    }
}

/// Result while approval is pending; not an error.
fn pending(request_id: impl std::fmt::Display) -> ToolOut {
    let mut o = ToolOut::ok(
        format!("Approval pending (request {request_id}). {WAIT_HINT}"),
        json!({"status": "pending", "request_id": request_id.to_string(), "hint": WAIT_HINT}),
    );
    o.is_error = false;
    o
}

/// Result for a denied or expired request.
fn denied(reason: &str) -> ToolOut {
    ToolOut {
        text: format!("Access denied: {reason}. {DENIED_HINT}"),
        data: json!({"status": "denied", "reason": reason, "hint": DENIED_HINT}),
        is_error: true,
    }
}

/// A WebAuthn response as tool result: bound to one challenge and origin, not a secret.
fn passkey_out(text: &str, r: &impl serde::Serialize) -> ToolOut {
    let mut data = json!(r);
    data["status"] = json!("ok");
    ToolOut::ok(format!("{text}\n{data}"), data)
}

/// Formats a command result as the grant's output mode allows.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
fn ran_result(o: &sesa_client::exec::ExecOutcome) -> ToolOut {
    // Capture-only runs inject nothing and have no grant of their own.
    let injected = !o.grants.is_empty();
    let mut data = json!({
        "status": "completed",
        "grant_id": injected.then_some(o.grant_id),
        "grant_ids": o.grants.iter().map(|g| g.grant_id).collect::<Vec<_>>(),
        "secret_ids": o.grants.iter().map(|g| g.secret_id.clone()).collect::<Vec<_>>(),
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
            let _ = writeln!(text, "exit code: {}", o.exit_code);
            if o.timed_out {
                text.push_str("the command timed out and was killed\n");
            }
            if !o.stdout.is_empty() {
                let _ = write!(text, "--- stdout ---\n{}\n", o.stdout.trim_end());
            }
            if !o.stderr.is_empty() {
                let _ = write!(text, "--- stderr ---\n{}\n", o.stderr.trim_end());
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
            let _ =
                writeln!(text, "exit code: {} (output is suppressed by the grant)", o.exit_code);
        }
        OutputMode::None => {
            let ok = o.exit_code == 0;
            data["success"] = json!(ok);
            let _ = writeln!(
                text,
                "the command {} (output and exit code are suppressed by the grant)",
                if ok { "succeeded" } else { "failed" }
            );
            if o.timed_out {
                text.push_str("it timed out and was killed\n");
            }
        }
    }
    if !o.captured.is_empty() {
        data["captured"] = json!(
            o.captured
                .iter()
                .map(|c| json!({
                    "secret_id": c.secret_id,
                    "grant_id": c.grant_id,
                    "field": c.selector,
                    "item": c.item_name,
                    "placement": status_name(c.status),
                }))
                .collect::<Vec<_>>()
        );
        for c in &o.captured {
            let _ = writeln!(
                text,
                "captured secret: secret_id {}, grant_id {}, status {}",
                c.secret_id,
                c.grant_id.map_or_else(|| "none".to_owned(), |g| g.to_string()),
                status_name(c.status)
            );
        }
        text.push_str(if o.captured.iter().all(|c| c.grant_id.is_none()) {
            NO_GRANT_HINT
        } else {
            SECRET_HINT
        });
        text.push('\n');
    }
    if let Some(e) = &o.capture_error {
        data["capture_error"] = json!(e);
        let _ = writeln!(text, "capture failed: {e}");
    }
    if o.grants.len() > 1 {
        let _ = write!(
            text,
            "grant_ids: {}. {HANDLE_HINT}",
            o.grants.iter().map(|g| g.grant_id.to_string()).collect::<Vec<_>>().join(", ")
        );
    } else if injected {
        let _ = write!(text, "grant_id: {}. {HANDLE_HINT}", o.grant_id);
    } else {
        text.push_str("No secret was injected (capture-only run).");
    }
    ToolOut { text, data, is_error: o.timed_out || o.capture_error.is_some() }
}

/// A daemon error as a tool result.
#[expect(clippy::needless_pass_by_value, reason = "passed by name to `map_err` and match arms")]
fn client_err(e: ClientError) -> ToolOut {
    match &e {
        ClientError::Connect { .. } => ToolOut::err(
            "Cannot reach the sesa daemon (sesad). Tell the user to start it; do not look for other sources of the secret.",
        ),
        ClientError::Rejected { .. }
        | ClientError::Server { code: ErrorCode::Unauthorized, .. } => ToolOut::err(format!(
            "sesa rejected the token ({e}). Tell the USER to run `sesa pair --name <agent>`."
        )),
        ClientError::Server { code: ErrorCode::Locked, message }
            if message.contains(sesa_client::SESSION_EXPIRED_MARK) =>
        {
            ToolOut::err(format!("{}. Tell the user and wait.", message.trim_end_matches('.')))
        }
        ClientError::Server { code: ErrorCode::Locked, .. } => ToolOut::err(
            "The vault is locked. Tell the user to unlock it (`sesa login <account>`) and wait.",
        ),
        _ => ToolOut::err(e.to_string()),
    }
}

/// Starts `sesad` when it is not running (autostart enabled); failures go to stderr only.
async fn ensure_daemon(paths: &sesa_client::Resolved) -> Option<String> {
    match sesa_client::daemon::ensure_running(paths).await {
        Ok(sesa_client::daemon::Autostart::Spawned(pid)) => {
            tracing::warn!("sesad was not running; started it (pid {pid})");
        }
        Ok(sesa_client::daemon::Autostart::Service) => {
            tracing::warn!("sesad was not running; started the systemd user unit sesad.service");
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!("cannot start sesad automatically: {e}");
            return Some(e.to_string());
        }
    }
    None
}

/// Logs a daemon version mismatch to stderr (once). Never forwarded to the agent.
fn warn_version(c: &Client) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if let Some(w) = c.version_warning() {
        ONCE.call_once(|| tracing::warn!("{w}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use secrecy::SecretString;

    fn args(v: Value) -> Result<ShareParams, String> {
        share_params(serde_json::from_value::<ShareArgs>(v).map_err(|e| e.to_string())?)
    }

    #[test]
    fn expired_session_is_not_reported_as_locked() {
        let out = client_err(ClientError::Server {
            code: ErrorCode::Locked,
            message: format!("the session of account a {}", sesa_client::SESSION_EXPIRED_MARK),
        });
        assert!(out.is_error && out.text.contains(sesa_client::SESSION_EXPIRED_MARK));
        assert!(!out.text.contains("vault is locked"));
    }

    #[test]
    fn share_schema_requires_the_essentials() {
        let defs = tool_definitions();
        let t = defs.as_array().unwrap().iter().find(|t| t["name"] == "share_via_send").unwrap();
        let req = t["inputSchema"]["required"].as_array().unwrap();
        for k in ["item", "recipient_hint", "reason"] {
            assert!(req.iter().any(|r| r == k), "{k}");
        }
        let d = t["description"].as_str().unwrap();
        for w in ["THIRD PARTY", "ANYONE with the URL", "human approval", "public channels"] {
            assert!(d.contains(w), "{w}");
        }
        assert_eq!(t["inputSchema"]["properties"]["deliver"]["enum"], json!(["agent", "approver"]));
    }

    #[test]
    fn list_hosts_is_a_read_only_tool_without_secrets() {
        let defs = tool_definitions();
        let t = defs.as_array().unwrap().iter().find(|t| t["name"] == "list_hosts").unwrap();
        assert_eq!(t["annotations"]["readOnlyHint"], json!(true));
        assert!(t["inputSchema"]["properties"]["query"].is_object());
        assert!(t["inputSchema"]["required"].is_null());
        let d = t["description"].as_str().unwrap();
        assert!(d.contains("NAME of the vault key item") && d.contains("No secrets"));
        assert!(serde_json::from_value::<ListHostsArgs>(json!({"query": "web"})).is_ok());
        assert!(serde_json::from_value::<ListHostsArgs>(json!({})).is_ok());
    }

    #[test]
    fn ssh_copy_is_a_tool_with_local_and_remote_paths_and_no_ssh_options() {
        let defs = tool_definitions();
        let t = defs.as_array().unwrap().iter().find(|t| t["name"] == "ssh_copy").unwrap();
        let props = t["inputSchema"]["properties"].as_object().unwrap();
        for k in ["host", "direction", "local_path", "remote_path", "recursive", "reason"] {
            assert!(props.contains_key(k), "{k}");
        }
        assert!(!props.contains_key("options") && !props.contains_key("command"));
        let d = t["description"].as_str().unwrap();
        assert!(d.contains("INSIDE the project") && d.contains("scp-up") && d.contains("globs"));
        assert!(
            serde_json::from_value::<CopyArgs>(json!({
                "host": "h", "direction": "upload", "local_path": "a", "remote_path": "/b",
                "reason": "r"
            }))
            .is_ok()
        );
        assert_eq!(props["legacy_scp"]["type"], "boolean");
        let parse = |v: Value| serde_json::from_value::<CopyArgs>(v).map(|a| a.legacy_scp);
        let mut args = json!({
            "host": "h", "direction": "upload", "local_path": "a", "remote_path": "/b",
            "reason": "r"
        });
        assert!(!parse(args.clone()).unwrap());
        args["legacy_scp"] = json!(true);
        assert!(parse(args.clone()).unwrap());
        args["legacy_scp"] = json!("yes");
        assert!(parse(args).is_err());
        // no ssh options, no secrets
        assert!(
            serde_json::from_value::<CopyArgs>(json!({
                "host": "h", "direction": "upload", "local_path": "a", "remote_path": "/b",
                "reason": "r", "options": "-o x"
            }))
            .is_err()
        );
        // ssh_exec accepts `files`
        let e = defs.as_array().unwrap().iter().find(|t| t["name"] == "ssh_exec").unwrap();
        assert!(e["inputSchema"]["properties"]["files"].is_object());
    }

    const L: ExecLimits = ExecLimits { default_secs: 120, max_secs: 900 };

    #[test]
    fn timeout_default_when_absent() {
        assert_eq!(resolve_timeout(None, L), Ok((120, None)));
        let l = ExecLimits { default_secs: 30, max_secs: 60 };
        assert_eq!(resolve_timeout(None, l), Ok((30, None)));
        // a default above the maximum can never be used
        let l = ExecLimits { default_secs: 600, max_secs: 60 };
        assert_eq!(resolve_timeout(None, l), Ok((60, None)));
    }

    #[test]
    fn timeout_clamped_with_note() {
        assert_eq!(resolve_timeout(Some(600), L), Ok((600, None)));
        assert_eq!(resolve_timeout(Some(900), L), Ok((900, None)));
        let (n, note) = resolve_timeout(Some(100_000), L).unwrap();
        assert_eq!(n, 900);
        assert_eq!(note.as_deref(), Some("timeout clamped to 900 s by [mcp] max_exec_timeout"));
        let l = ExecLimits { default_secs: 120, max_secs: 3600 };
        assert_eq!(resolve_timeout(Some(3600), l), Ok((3600, None)));
        assert_eq!(resolve_timeout(Some(3601), l).unwrap().0, 3600);
    }

    #[test]
    fn timeout_zero_and_negative_rejected() {
        for bad in [0, -1, i64::MIN] {
            let e = resolve_timeout(Some(bad), L).unwrap_err();
            assert!(e.contains("timeout_secs"), "{e}");
        }
    }

    #[test]
    fn run_schema_reflects_the_limits() {
        let timeout = |defs: Value| {
            defs.as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == "run_with_secrets")
                .unwrap()["inputSchema"]["properties"]["timeout_secs"]
                .clone()
        };
        let t = timeout(tool_definitions());
        assert_eq!(t["maximum"], 900);
        assert!(t["description"].as_str().unwrap().contains("max 900"));
        let t = timeout(tool_definitions_with(ExecLimits { default_secs: 300, max_secs: 7200 }));
        assert_eq!(t["maximum"], 7200);
        assert_eq!(t["minimum"], 1);
        let d = t["description"].as_str().unwrap();
        assert!(d.contains("default 300, max 7200 on this machine"), "{d}");
        assert!(d.contains("Always set it"), "{d}");
    }

    #[test]
    fn share_params_validation() {
        let ok = args(json!({"item":"i","fields":["password"],"recipient_hint":"Alice","reason":"r","expires_in":"2d","max_access_count":3,"deliver":"approver"})).unwrap();
        assert_eq!(ok.expires_in_secs, Some(172_800));
        assert_eq!(ok.max_access_count, Some(3));
        assert_eq!(ok.deliver, Some(SendDeliver::Approver));
        assert!(ok.wait);
        let att = args(json!({"item":"i","attachment":"a.pem","recipient_hint":"x","reason":"r"}))
            .unwrap();
        assert_eq!(att.attachment.as_deref(), Some("a.pem"));
        assert!(att.expires_in_secs.is_none());
        for bad in [
            json!({"item":"i","recipient_hint":"x","reason":"r"}),
            json!({"item":"i","fields":["p"],"attachment":"a","recipient_hint":"x","reason":"r"}),
            json!({"item":"i","fields":["p"],"recipient_hint":"x","reason":"r","expires_in":"soon"}),
            json!({"item":"i","fields":["p"],"recipient_hint":"x","reason":"r","max_access_count":0}),
            json!({"item":"i","fields":["p"],"recipient_hint":"x","reason":"r","deliver":"all"}),
            json!({"item":"i","fields":["p"],"recipient_hint":" ","reason":"r"}),
        ] {
            assert!(args(bad.clone()).is_err(), "{bad}");
        }
    }

    /// Every required part of a share request blank or missing, and every out-of-range option.
    #[test]
    fn share_params_matrix() {
        let base = json!({"item":"i","fields":["password"],"recipient_hint":"Alice","reason":"r"});
        assert!(args(base.clone()).is_ok());
        let mut accepted = Vec::new();
        for key in ["item", "recipient_hint", "reason"] {
            for blank in [json!(""), json!(" "), json!("\t\n"), Value::Null] {
                let mut v = base.clone();
                v[key] = blank.clone();
                if args(v).is_ok() {
                    accepted.push(format!("{key}={blank}"));
                }
            }
            let mut v = base.clone();
            v.as_object_mut().unwrap().remove(key);
            if args(v).is_ok() {
                accepted.push(format!("no {key}"));
            }
        }
        for (key, bad) in [
            ("fields", json!([])),
            ("fields", json!(["", " "])),
            ("max_access_count", json!(0)),
            ("max_access_count", json!(-1)),
            ("expires_in", json!("0s")),
            ("expires_in", json!("soon")),
            ("expires_in", json!("-1h")),
            ("expires_in", json!("")),
            ("deliver", json!("all")),
            ("deliver", json!("")),
            ("deliver", json!("Agent")),
            ("attachment", json!("a.pem")),
        ] {
            let mut v = base.clone();
            v[key] = bad.clone();
            if args(v).is_ok() {
                accepted.push(format!("{key}={bad}"));
            }
        }
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    fn spec(v: Value) -> Result<SecretTarget, String> {
        build_target(&serde_json::from_value::<SecretSpecArgs>(v).map_err(|e| e.to_string())?)
    }

    /// Targets of `create_secret` / `capture` that must never be written: reserved and
    /// agent-control fields, selectors that are not one field, odd names.
    #[test]
    fn secret_target_matrix() {
        let fields = [
            "*",
            "all",
            "",
            " ",
            "ssh.private_key",
            "ssh.sign",
            "field:",
            "field:agent_allow",
            "field:agent_x",
            "field:sesa_secret_id",
            "field:SESA_SECRET_ID",
            "field:a\nb",
            "attachment:",
            "attachment:../x",
            "attachment:a/b",
            "attachment:a\\b",
            "attachment:..",
            "nonsense",
            "password,username",
        ];
        let mut accepted = Vec::new();
        for f in fields {
            if spec(json!({"name": "n", "field": f})).is_ok() {
                accepted.push(format!("new item field {f:?}"));
            }
            if spec(json!({"existing": {"item": "demo-login", "field": f}})).is_ok() {
                accepted.push(format!("existing field {f:?}"));
            }
        }
        for bad in [
            json!({}),
            json!({"name": ""}),
            json!({"name": " "}),
            json!({"name": "a\nb"}),
            json!({"name": "a\u{0}b"}),
            json!({"name": "x".repeat(300)}),
            json!({"name": "n", "item_type": "card"}),
            json!({"name": "n", "item_type": "ssh_key"}),
            json!({"name": "n", "fields": [{"name": "agent_allow", "value": "x"}]}),
            json!({"name": "n", "fields": [{"name": "sesa_secret_id", "value": "x"}]}),
            json!({"name": "n", "fields": [{"name": "", "value": "x"}]}),
        ] {
            if spec(bad.clone()).is_ok() {
                accepted.push(bad.to_string());
            }
        }
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
        for ok in [
            json!({"name": "n"}),
            json!({"name": "n", "field": "field:api_token"}),
            json!({"name": "n", "item_type": "secure_note", "field": "notes"}),
            json!({"name": "n", "field": "attachment:key.pem"}),
            json!({"existing": {"item": "demo-login", "field": "totp"}}),
        ] {
            assert!(spec(ok.clone()).is_ok(), "{ok}");
        }
    }

    /// `su_user` of `ssh_su_exec` is one user or a list of users, nothing else.
    #[test]
    fn su_user_is_one_user_or_a_chain() {
        let su = json!({"host": "web1", "su_user": "root", "command": "id", "reason": "r"});
        // su_user: one user or a chain, nothing else
        for (v, want) in [
            (json!("root"), Some(vec!["root"])),
            (json!(" root "), Some(vec!["root"])),
            (json!(["root", "postgres"]), Some(vec!["root", "postgres"])),
            (json!([]), Some(vec![])),
            (json!(["root", 1]), None),
            (json!([["root"]]), None),
            (json!({"user": "root"}), None),
            (json!(1), None),
            (json!(null), None),
        ] {
            let mut a = su.clone();
            a["su_user"] = v.clone();
            let got = serde_json::from_value::<SuArgs>(a).ok().map(|a| a.su_user.into_vec());
            let want = want.map(|w| w.into_iter().map(str::to_owned).collect::<Vec<_>>());
            assert_eq!(got, want, "{v}");
        }
    }

    /// The ssh tools take no ssh options and no local-only arguments: unknown fields are an
    /// error, not ignored.
    #[test]
    fn ssh_tools_take_no_options() {
        let exec = json!({"host": "web1", "command": "id", "reason": "r"});
        let su = json!({"host": "web1", "su_user": "root", "command": "id", "reason": "r"});
        let copy = json!({"host": "web1", "direction": "upload", "local_path": "a",
            "remote_path": "/a", "reason": "r"});
        assert!(serde_json::from_value::<SshArgs>(exec.clone()).is_ok());
        assert!(serde_json::from_value::<SuArgs>(su.clone()).is_ok());
        assert!(serde_json::from_value::<CopyArgs>(copy.clone()).is_ok());
        let mut accepted = Vec::new();
        for key in [
            "options",
            "ssh_options",
            "o",
            "identity_file",
            "i",
            "proxy_command",
            "ProxyCommand",
            "L",
            "R",
            "D",
            "local_forward",
            "tty",
            "pty",
            "t",
            "stdin",
            "capture",
            "file_mapping",
            "file_mode",
            "cwd",
            "password",
            "su_password",
            "sudo",
        ] {
            for (tool, base) in [("ssh_exec", &exec), ("ssh_su_exec", &su), ("ssh_copy", &copy)] {
                let mut v = base.clone();
                v[key] = json!("x");
                let ok = match tool {
                    "ssh_exec" => serde_json::from_value::<SshArgs>(v).is_ok(),
                    "ssh_su_exec" => serde_json::from_value::<SuArgs>(v).is_ok(),
                    _ => serde_json::from_value::<CopyArgs>(v).is_ok(),
                };
                if ok {
                    accepted.push(format!("{tool} {key}"));
                }
            }
        }
        // a device session takes neither options nor secrets, passwords or a shell
        let session = json!({"host": "sw1", "profile": "cisco-ios", "commands": ["show version"], "reason": "r"});
        assert!(serde_json::from_value::<SessionArgs>(session.clone()).is_ok());
        for key in [
            "options",
            "o",
            "password",
            "enable_password",
            "enable",
            "command",
            "grant",
            "item",
            "mapping",
            "files",
            "forward_agent",
            "shell",
            "su_user",
            "pty",
            "expect",
            "script",
            "send",
        ] {
            let mut v = session.clone();
            v[key] = json!("x");
            if serde_json::from_value::<SessionArgs>(v).is_ok() {
                accepted.push(format!("ssh_session {key}"));
            }
        }
        // the secret arguments of ssh_exec have no meaning for a copy
        for key in ["grant", "item", "mapping", "files", "forward_agent", "shell", "su_user"] {
            let mut v = copy.clone();
            v[key] = json!("x");
            if serde_json::from_value::<CopyArgs>(v).is_ok() {
                accepted.push(format!("ssh_copy {key}"));
            }
        }
        for (tool, key) in [("ssh_exec", "su_user"), ("ssh_su_exec", "shell")] {
            let ok = if tool == "ssh_exec" {
                let mut v = exec.clone();
                v[key] = json!("x");
                serde_json::from_value::<SshArgs>(v).is_ok()
            } else {
                let mut v = su.clone();
                v[key] = json!("x");
                serde_json::from_value::<SuArgs>(v).is_ok()
            };
            if ok {
                accepted.push(format!("{tool} {key}"));
            }
        }
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
        // the port is a number in range
        for port in [json!(-1), json!(65536), json!("22; id"), json!(22.5)] {
            let mut v = exec.clone();
            v["port"] = port.clone();
            assert!(serde_json::from_value::<SshArgs>(v).is_err(), "{port}");
        }
    }

    /// Timeouts outside the range never reach a command.
    #[test]
    fn timeout_matrix() {
        for bad in [0, -1, i64::MIN] {
            assert!(resolve_timeout(Some(bad), BUILTIN_LIMITS).is_err(), "{bad}");
        }
        for big in [901, 86_400, i64::MAX] {
            let (secs, note) = resolve_timeout(Some(big), BUILTIN_LIMITS).unwrap();
            assert_eq!(secs, BUILTIN_LIMITS.max_secs, "{big}");
            assert!(note.is_some(), "{big}");
        }
    }

    fn shared(url: Option<&str>, pw: bool) -> ToolOut {
        share_result(ShareOutcome::Shared {
            send_id: "send-1".into(),
            url: url.map(|u| SecretString::from(u.to_owned())),
            expires_at: chrono::Utc.with_ymd_and_hms(2030, 1, 2, 3, 4, 5).unwrap(),
            max_access_count: 1,
            password_protected: pw,
            deliver: if url.is_some() { SendDeliver::Agent } else { SendDeliver::Approver },
        })
    }

    #[test]
    fn share_result_without_url() {
        let o = shared(None, true);
        assert!(!o.is_error);
        assert!(o.text.contains("send-1"));
        assert!(o.text.contains("password: protected (the approver has the password)"));
        assert!(o.text.contains("approver received the link"));
        assert!(!o.text.contains("URL:"));
        assert!(o.data.get("url").is_none());
    }

    #[test]
    fn share_result_with_url_and_denied() {
        let o = shared(Some("https://vault.example/#/send/abc/key"), false);
        assert!(o.text.contains("https://vault.example/#/send/abc/key"));
        assert!(o.text.contains("deliverable for the recipient"));
        assert!(o.text.contains("password: none"));
        let d = share_result(ShareOutcome::Denied { reason: "disabled".into() });
        assert!(d.is_error);
        assert!(d.text.contains("disabled"));
    }
}

#[cfg(test)]
mod windows_note_tests {
    use super::*;

    #[test]
    fn the_windows_notes_name_the_shell_and_disable_no_tool() {
        let shell = sesa_client::shell::default_shell();
        let note = windows_shell_note(&shell);
        assert!(note.starts_with("command strings of run_with_secrets "), "{note}");
        let mut tools = json!([
            {"name": "run_with_secrets", "description": "Run `sh -c <command>`."},
            {"name": "ssh_exec", "description": "ssh."},
        ]);
        adjust_for_windows(&mut tools, &shell);
        let d = tools[0]["description"].as_str().unwrap();
        assert!(d.starts_with("WINDOWS: ") && d.ends_with("Run the command."), "{d}");
        assert_eq!(tools[1]["description"], "ssh.");
    }
}
