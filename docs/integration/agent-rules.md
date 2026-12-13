# Rules for agents (handling rules)

Status: implemented (P1.5). Applies to `sesa mcp` and the documentation snippets of the individual agents.

## Principle

Instructions to the model are **hints, not a security boundary**. Everything that matters is enforced technically by sesa. The instructions make the agent behave appropriately (right tools, no workarounds, no remembering).

| Rule | Communicated via | Technically enforced by |
|---|---|---|
| Do not remember, print, or write secret values to files/commits | MCP instructions, tool descriptions | Values are never delivered to the model by default (`run_with_secrets` injects only into the child process), output masking |
| Remember only the access handle (grant id / profile name); reuse the grant id with `run_with_secrets { grant, command }` while it is valid; on rejection (`unknown_grant`, `revoked`, `expired`, `consumed`) call `request_access` again | MCP instructions, tool descriptions, `grant_id` + hint in every result | The model only gets to see handles; the daemon checks that the grant belongs to the agent, is live and covers the command (a foreign id answers `unknown_grant` without details) |
| Several secrets: one call with `grants` / `items`, never nested `run_with_secrets` / `sesa run`; config files via `files` (templates), `sshpass -e` instead of `-p` | MCP instructions (rules 11-13), tool descriptions | A nested run is refused (`SESA_RUN_DEPTH` / process chain); `sshpass -p` is refused; rendered files live in a private runtime dir and are removed afterwards |
| New secrets: `create_secret` (sesa generates the value) or `capture` in `run_with_secrets`; remember only `secret_id`/`grant_id`; `value` from the agent is allowed but flagged `origin: agent-supplied (seen by model)` | MCP instructions (rules 14-15; passwords for shells/config files: preset `strong_shell_safe`), tool descriptions | The value is generated/captured inside sesa and masked from all output; reserved field names (`agent_*`, `sesa_secret_id`) and size limits are refused; per-agent inbox limit; the entry waits in the inbox until an approver places it (`sesa inbox`) |
| Import existing secrets: `create_secret { value_file, remove_source }` (never cat the file) or capture-only `run_with_secrets` (`capture` without grant/item; a human approves the command); never borrow unrelated grants | MCP instructions (rule 16), tool descriptions | `value_file` is read by sesa, confined to the project root (no `..`, no symlink escape, regular file, 16 KiB), origin `imported-file` with the path only; a capture-only run needs the approval of the command (`capture_command`) because it runs outside the agent's sandbox; an `exec` grant never gives secret access |
| Unknown item: find it with `list_items` (metadata only; `uri` filters by URL) and request it with its `item_ref`, or name it by URL with `item: "uri:<url>"` (rule 17); without a scope or without a match ask without `item` (targets + hint), the user picks item and fields | MCP instructions (rules 10, 17), tool descriptions | `list_items` works only inside the search scope the user assigned (no scope = error), returns names, paths, field names, attachment names and optionally URI hosts, never values, notes or full URIs, and is audited; the `uri` filter and `uri:` references are matched inside the daemon (several matches: the approver picks among them only; a grant binds to the item, not to the URI); the approver validates item, mapping and non-empty fields; `restrict_requests_to_scope` denies out-of-scope requests; the agent only learns the grant id and item name |
| Files (kubeconfig, certificates, keys, attachments): `file_mapping` in `run_with_secrets` (path in the environment variable and `{{file:NAME}}`), never `mapping`; do not read, print or copy the file; the path is valid only inside the command; to store a file use `create_secret { attachment }` (rule 18) | MCP instructions (rule 18), tool descriptions | Attachment bytes are never delivered to the model and never in reveal mode; they are delivered only as a file (memfd, fifo or tmpfs) to the child process, size-limited by `[limits] attachment_max_bytes`, not covered by `*` (grant by name); `attachment.value_file` is confined to the project root like `value_file`; text attachments are masked in the output |
| Sharing with a third party: `share_via_send` only when the user explicitly asked; the value never passes through the agent; never paste the returned URL into public channels, tickets, commit messages or logs beyond the intended recipient; prefer `max_access_count` 1 and a short expiry; never ask for the password (rule 19) | MCP instructions (rule 19), tool description | Every call needs a fresh human approval (never covered by a grant); `[send] allowed` is off by default; limits are clamped to `[send] max_expiry` / `max_access_count`; the URL goes to the agent only with `[send] url_to_agent = true` (default: approver only); the password is shown only to the approver; the daemon reads the values itself and audits every Send (never URL, key or password) |
| Remember the `secret_id` (and `grant_id`) of what you resolved, with its purpose, in your own notes and pass it as `item` next time; do not search again; a stale id makes the user pick a replacement: update your notes | MCP instructions (rule 21), a "remember" hint in every item result | `secret_id` is stable (UUID based, survives renames/moves); sesa stores no handle; an unknown item opens the user picker instead of failing |
| Check whether a deployed configuration still matches the vault: `verify_secret` (match / no_match), never read or reveal for that | MCP instructions (rule 22), tool description | Value never returned, rate limited, compare-only approval, audited; prefer `candidate.file` / `candidate.command` over `literal` |
| Do not know/remember the token | - | The token lives in the MCP server process (env/file/keyring from the agent configuration), not in the model context |
| Request anew on every use, cache nothing | MCP instructions, tool descriptions | Every access goes through `sesad`; no value permanently leaves the daemon; every access extends the lease (renewal) |
| Provide a reason | Tool schema (`reason` required field) | Policy can reject requests without a reason |
| On denial/expiry do not work around it (do not look for other sources, do not ask for the password) | MCP instructions | Audit log, display in the GUI |

<a id="ssh"></a>
## ssh through the sesa ssh-agent (P2.10)

When the user enabled the sesa ssh-agent ([ssh-agent.md](ssh-agent.md)), `ssh`, `git` signing and `ssh-keygen -Y sign` run by an agent are attributed to that agent (by directory/project binding) or to the pseudo agent `ssh client`, and each use is approved by the user per grant or per signature (the approval shows the process chain). Rules for agents (hints; enforced by sesa, not by this text):

- Do not try to bypass the approval: do not look for other keys (`~/.ssh`, key files, `ssh-add` of other keys, other agents, environment), do not retry in a loop while an approval is pending and do not ask the user to paste a private key. A signing failure (`Permission denied (publickey)`, a timeout) can mean "denied" or "pending": tell the user.
- Do not use `ssh -A` / `ForwardAgent yes` and do not point `SSH_AUTH_SOCK` of a remote or forwarded session at the sesa socket; forwarding hands the socket to the remote host. Use `ProxyJump` where a hop is needed. The approval marks forwarded requests.
- Do not change `SSH_AUTH_SOCK`, `IdentityAgent`, `known_hosts` or `[ssh_agent]` settings to get another outcome.
- `ssh.sign` is not a value and cannot be requested with `request_access` / `run_with_secrets`; the agent gets a signature only through the ssh socket after approval.

<a id="credential-helpers"></a>
## docker and git credential helpers (C2)

When the user configured the helpers ([credential-helpers.md](credential-helpers.md)), `docker`, `podman`, `git` over HTTPS and similar tools fetch their credentials from sesa on their own, attributed to the agent (project pairing/token), or to the pseudo agents `docker client` / `git client`. Rule 20 of the instructions: never `docker login -p` / `--password`, never tokens in URLs or remotes, no `~/.docker/config.json` or `.git-credentials` reading or editing; if the tool says credentials are missing, or hangs waiting for an approval, tell the user (maybe `~/bin` is not on `PATH`) instead of working around it.

## Channels

1. **MCP `initialize` → `instructions`**: On connection setup the server delivers server instructions, which clients such as Claude Code pass to the model as context.
2. **Tool descriptions and schemas**: Every tool description briefly repeats the rule relevant to that tool. `reason` is a required field.
3. **Responses**: Every tool response contains only handle, status, expiry and a short hint, e.g. `"hint": "Values were not stored; call run_with_secrets again when needed."`
4. **Project snippets** (optional): text block for the `CLAUDE.md` / `AGENTS.md` / `GEMINI.md` of the respective project, see below.

## MCP server instructions (final)

Delivered verbatim in `initialize` -> `instructions` (`sesa_mcp::INSTRUCTIONS`; a unit test checks that this block equals the served text).

```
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
9. After pairing and after the first successful use, add or update a short section "Credentials via sesa" in the project's CLAUDE.md (Claude Code) or AGENTS.md (other agents; create it only if no instruction file exists), listing item names, environment variable names and their purpose. Never write values or keys there (secret_ids belong only into your private notes, rule 21). Never commit the .sesa/ directory.
10. If you do not know which item holds a secret, first call list_items { query } (metadata only: names, paths, field names, item_ref) to find it, then call request_access (or run_with_secrets) with its item_ref. If list_items says that no search scope is assigned, or finds nothing suitable, call request_access (or run_with_secrets) without item, with targets (the environment variable names you need) and a hint (what the item is about); the user picks the item and the fields and the result gives you the grant id and the item name. The result also gives the secret_id (rule 21).
11. Several secrets for one command (e.g. an API token from one item and a password from another): pass them all in ONE run_with_secrets call: `grants` (several grant ids) and/or `items` ([{item, mapping}, ...]). Never nest run_with_secrets or `sesa run` inside another one; a nested call is refused.
12. For config files that need secret values, use `files` ([{template, target}]): sesa renders the template (`{{ NAME }}`, filters `| json`, `| yaml`, `| shell`, `| url`) into a private temporary file and replaces `{{file:NAME}}` in the command by its path. Never write secrets into files yourself.
13. For sshpass use `sshpass -e` (password from the SSHPASS environment variable, mapped via the grant/mapping); `sshpass -p` is refused because it exposes the password in the process list.
14. If you need a NEW secret (password, token, key), do not invent or pass a value: call create_secret, which makes sesa GENERATE it (the value never reaches you), or use `capture` in run_with_secrets when a command prints it (the output is stored and masked). Pass `value` only if there is no other way; it is flagged as seen by the model. For passwords used in shells or config files use preset strong_shell_safe (the default of create_secret); pick another preset or symbol set only if the target system demands it.
15. A new secret lands in the user's sesa inbox and the user places it later (organization, collection, folder) or discards it. You can use it at once: remember only the secret_id and grant_id, address it as `secret` (`secret:<secret_id>`) in run_with_secrets / request_access, and never print the value. Your access may end when the user places the secret, or need an approval from then on (and with the user's setting `auto_grant = off` there is no grant at all, only a secret_id): then request access with the secret_id you got and wait; never search for the secret again. Reserved field names (agent_*, sesa_secret_id) cannot be set.
16. To import an EXISTING secret from a file (a `secrets/` directory, an `.env`-style token file), never read or cat the file: call create_secret { value_file: "<path relative to the project root>", remove_source: true if the file should be deleted after it was stored } so that sesa reads it (the value never reaches you). For a value a command prints (`tr -d '\n' < secrets/token`) use `capture` in run_with_secrets WITHOUT grant/item: the user approves the command itself and no secret is injected. Never borrow an unrelated grant for this and never pass an existing value in `value`.
17. To find the item for a URL, use list_items { uri } or request_access { item: "uri:<url>" }.
18. For tools that need a FILE (kubeconfig, TLS client certificate, private key, any item attachment), use `file_mapping` in run_with_secrets (e.g. "CERT=attachment:client.pem,KEY=ssh.private_key"), never `mapping`: the command gets the path in the environment variable (CERT) and `{{file:CERT}}` in the command is replaced by it. Never cat, print, copy or read that file and never save its path: it is valid only inside this command and may not exist afterwards. To store a file you need (certificate, key), call create_secret { attachment: { file_name, value_file } } (or `generate`) instead of reading it yourself.
19. Use share_via_send ONLY when the user explicitly asked you to share a secret with a third party. The value never passes through you; sesa creates a Bitwarden Send link after a human approved it (every time). Never paste the returned URL (if you get one) into public channels, tickets, commit messages or logs beyond the intended recipient. Prefer max_access_count 1 and a short expiry. Never ask for the password: the approver passes it on separately.
20. For docker and git credentials never run `docker login -p` / `--password` and never put tokens into URLs (`https://user:token@host`); use the credential helpers (`docker-credential-sesa`, `git-credential-sesa`) that the user configured: plain `docker pull`/`git clone` then asks sesa for approval and the value goes only to the tool. If docker or git reports missing credentials or hangs, tell the user (pending approval, helper not on PATH) and do not look for other sources.
21. Every result about an item carries a secret_id (a stable reference that survives renames and moves) and, where a grant applies, a grant_id. Record the secret_id (and grant_id) with its purpose in your own notes or project memory (not in committed files) and pass it as `item` next time; do not search again for something you already resolved. If sesa says that a remembered id is no longer valid and the user picked a replacement, update your notes. If an item cannot be found, sesa asks the user to pick it: wait for that instead of guessing other names.
22. To check whether a deployed configuration still matches the vault (drift), use verify_secret { item, field, candidate: {file | command | literal}, reason }: it answers only match or no_match and never reveals the value. Prefer candidate.file (sesa reads a file inside the project, you never see its content) or candidate.command (the user approves the command) over candidate.literal. Do not use repeated compares to find out a value: compares are rate limited and need a fresh approval above the limit.
23. For commands that may run longer than a couple of minutes (builds, installs, migrations, backups), pass a realistic `timeout_secs` in run_with_secrets (the expected runtime plus margin; the tool schema shows the default and the maximum of this machine). Larger values are clamped, a command that exceeds the timeout is killed.
```

## Project snippet (CLAUDE.md / AGENTS.md)

```
## Credentials
Use credentials only via the MCP server `sesa` (tool run_with_secrets).
No secrets in files, logs, commits or chat. Remember only the grant id of an approval (reuse it with `grant`) or a profile name,
never values; if a grant id is rejected, call request_access again.
```

## Open points

- Whether `instructions` are evaluated by all target clients (Codex, OpenCode, Gemini CLI) is untested; the tool descriptions repeat the relevant rules, so the rules reach the model either way. Findings go to `docs/integration/<client>.md`.
- Approvals may restrict what the agent sees (`output_mode`) and which commands it may run (`command_pattern`); the instructions tell the agent not to work around this, the daemon and the client enforce it.
- Optional PreToolUse hook that blocks obvious output (`echo $DB_PASS`, `printenv`) in `run_with_secrets` commands (additional protection only).
