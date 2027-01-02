# Generic integration (`sesa` CLI)

Works with any agent that can run shell commands. Full command reference: [../cli.md](../cli.md).

## One-time setup (human)

```bash
sesad &                                   # daemon (see operations.md; Windows: not needed, it starts automatically)
sesa server add --url https://vault.example.org
sesa account add --server example --email me@example.org
sesa login me                             # unlock (master password, TOTP, browser)
sesa approve                              # leave running in a terminal: approval prompts appear here
```

## Pairing the agent

```bash
sesa pair --name my-agent --token-file ~/.config/sesa/token   # approve in `sesa approve` (check the 6-char code)
```

The token file has mode 0600. Give the agent process `SESA_TOKEN_FILE=<path>` (preferred), or `--token-file`. `SESA_TOKEN` also works but is the least preferred source (environment variables leak into children and `/proc`). On Windows the default is `%APPDATA%\sesa\token`, readable by its owner only.

## Agents in containers (C1)

An agent in a local container (devcontainer, compose) mounts the socket and the static `sesa` binary and runs as your uid; the approval then shows the container and grants can be bound to its compose service or image. `sesa integrate devcontainer|compose` print the snippet. Details: [containers.md](containers.md).

## `sesa run` (recommended)

```bash
sesa run --item uri:https://netbox.example.org --map NETBOX_TOKEN=password -- ./sync.sh   # item found by URL; several matches: the user picks
sesa run --item "prod db" --map DB_USER=username,DB_PASS=password \
         --reason "run migrations" -- ./migrate.sh
```

- Waits for approval if there is no valid grant; `--no-wait` exits with code 6 and prints the request id.
- Injects the values as environment variables of that one command (not into the agent session; `SESA_TOKEN*` are not inherited by the child).
- Masks the values in stdout/stderr (`<concealed by sesa>`; `--no-mask` disables). Exit code and SIGINT/SIGTERM are forwarded. Details and limits: [cli.md](../cli.md#output-masking). On Windows Ctrl+C ends the whole job of the command.
- Prints `sesa: grant <id>` to stderr (`--quiet` suppresses). Reuse that approval later without naming item or mapping: `sesa run --grant <id> -- ./migrate.sh`. A rejected handle exits 3 with the code (`unknown_grant`, `revoked`, `expired`, `consumed`, `lease_expired`, `command_not_covered`, `binding_mismatch`); then request again.
- Item unknown? `sesa run --map DB_USER,DB_PASS --hint netbox --reason R -- ./migrate.sh` asks the approver to pick the item and the fields (`sesa approve`, or headless `sesa approve <request-id> --item REF --map DB_USER=username,DB_PASS=password`).
- `--profile NAME` replaces `--item/--map` (create with `sesa pick --save NAME` or `sesa profile save`).

### Several secrets for one command

A tool that needs secrets from two items (e.g. `netboxctl`: a NetBox token and a switch password) gets both in ONE call, with one combined approval; never nest `sesa run` (it is refused):

```bash
sesa run --item netbox --map NETBOX_TOKEN=password \
         --item "core switch" --map SWITCH_PASS=password \
         --reason "sync switch ports" -- netboxctl sync
sesa run --grant <id-of-netbox> --grant <id-of-switch> -- netboxctl sync   # later, no new approval
```

MCP: `run_with_secrets { items: [{item: "netbox", mapping: "NETBOX_TOKEN=password"}, {item: "core switch", mapping: "SWITCH_PASS=password"}], command: "netboxctl sync", reason }` or `{ grants: [id1, id2], ... }`.

### ssh (`sesa ssh`, MCP `ssh_exec`)

Agents run remote commands with `ssh_exec { host, command, reason, key?, ... }` (CLI `sesa ssh [--key ITEM] HOST -- CMD`), approved as `ssh <host> <command>` (with a vault key `ssh -i <fingerprint> <host> <command>`); see [cli.md](../cli.md#sesa-ssh-ssh_exec-adr-0038-x1). `run_with_secrets` and `sesa run` refuse `ssh`, `scp`, `sftp` and `sshpass` unless `[ssh_exec] refuse_in_run = false`.

**Key and password logins (X3).** The agent normally gives no `key`: sesa chooses the login. Order: the key remembered for the host, SSH-key items whose custom field `ssh_hosts` (comma-separated globs over the resolved host name, not an ssh-config alias; optional `ssh_user`) matches, the user's own ssh-agent. A login item with the URI `ssh://host[:port]` (or one remembered for the host) provides a password; its username is the remote user. Several candidates become an item picker in the approval. The approved string carries the source (`ssh -i SHA256:<fp> --password <item id> host cmd`). The agent never sees or passes a password and never uses `sshpass` itself; verification codes (TOTP) are answered from the same login item. If sesa finds no login, add the field `ssh_hosts` to an SSH-key item or an `ssh://host` URI to a login item (ask the user); name the real host as `ssh -G` resolves it, not an alias from ~/.ssh/config.

**Enforcement (X5).** `sesa integrate claude-code` installs a Claude Code PreToolUse hook that denies ssh, scp, sftp, sshpass and rsync over ssh in the Bash tool, plus a managed snippet in `CLAUDE.md`; `sesa integrate agents-md` writes the snippet into `AGENTS.md` for other agents (see [claude-code.md](claude-code.md)). On Windows the hook also watches the PowerShell tool.

**Host keys and `list_hosts` (X2).** sesa keeps its own known hosts in the vault inventory (folder `sesa hosts`); `ssh_exec` does not use the user's `known_hosts`. The first `ssh_exec` to a host shows the user its host key fingerprint and always needs a fresh approval, even if a grant pattern matches; afterwards the host is in the inventory together with facts sesa collected itself (OS, version). A changed host key makes `ssh_exec` fail without running anything: tell the user (they run `sesa hosts rekey`). `list_hosts { query? }` returns the known hosts: name, hostname, port, user, host key fingerprints, facts and the NAME of the remembered key item (`key_item`, or `local_agent`); never secrets or key references.

**Another login.** The approver can answer the approval of any ssh tool with "choose another login" (another SSH key, another password login, their own ssh-agent, the su or enable password item, also per jump host). The tool call keeps waiting: sesa withdraws the approval, the approver picks, and a new approval with the new login follows; nothing runs in between. A user you named in `user` stays the ssh user, the picked item only supplies the key or password. If a call returns the denial "the approver wants to choose another login for this ssh execution", repeat the same call once. An item name that fits several vault items opens a picker for the approver instead of the error `ambiguous`.

**su chains.** `ssh_su_exec` takes `su_user` as one user or as a list for a chain of switches, for example `["root", "postgres"]` when `psql` must run as postgres and postgres is only reachable from root (at most 4 users; CLI `--su root --su postgres`). sesa builds the nested `su` calls with all quoting; the command runs as the last user. The approved string is `ssh-su <host> --su root --su postgres <command>`; the approval shows every step with its password source and a grant covers exactly that chain. Every step may have its own vault password (a login item for the host with that step's user name); a step that follows root needs none. `ssh_su_exec` refuses a command that contains `su`, `sudo` or `doas` itself and points to the list form. The result reports `su_user` (the last user) and `su_chain`.

**Proxies.** `ssh_exec`, `ssh_su_exec`, `ssh_session` and `ssh_copy` take `proxy` (string): `socks4://`, `socks4a://`, `socks5://`, `socks5h://` or `http://` plus `[user:password@]host:port`, for a SOCKS or HTTP proxy that already exists. Do not build a `ProxyCommand` or use `nc`/`socat`. Credentials can come from `SESA_PROXY_AUTH` in the environment of `sesa mcp`; the approval shows them as `user:***@`. See [`--proxy` in the CLI reference](../cli.md) and [ADR 0047](../adr/0047-proxies-for-ssh-tools.md).

**Host names.** `host`, `user` and `jump` of `ssh_exec`, `ssh_su_exec`, `ssh_session` and `ssh_copy` must not be empty, start with `-`, or contain whitespace, control characters or one of `$`, `` ` ``, `;`, `%`, `'`, `"`, `\|`, `&`, `<`, `>`; the refusal names the character and comes before any approval request. Host names, IP addresses (IPv6 also in brackets), ssh aliases and `user@host` pass.

**ssh as another user (S1).** `ssh_su_exec { host, su_user, command, reason, user?, port?, key?, timeout_secs? }` (CLI `sesa ssh --su USER HOST -- CMD`) runs the command as `su_user` through ssh and `su`; `ssh_exec` refuses commands that start with `su`, `sudo` or `doas` (also behind wrappers such as `env`, `timeout`, `sh -c`, `script -c`, `flock`, `chroot`, `unbuffer`, `sshpass`, `eval`, `watch`, `find -exec`, expect's `spawn`, in a `{ ...; }` group or a command substitution, or as a quoted command argument of another program) and points to it. See [ADR 0038](../adr/0038-ssh-tools-for-agents.md) (section "ssh with su").

**Network devices (D1).** `ssh_session { host, profile | template, commands, reason, user?, port?, jump?, timeout_secs? }` (CLI `sesa ssh --session PROFILE HOST -- CMD...`) opens an interactive session on the CLI of a router, switch or firewall (`ssh -tt`, no remote command), raises the privilege with the profile's enable step and types every entry of `commands` as one line; the result is the masked transcript. Built-in profiles: `cisco-ios` (also IOS-XE), `cisco-asa`, `cisco-nxos`, `aruba-os`, `hp-procurve`, `huawei-vrp`, `juniper-junos`, `mikrotik-routeros`, `fortios`. The enable password comes from the vault (custom field `enable_password`, `enable` or `enable_secret` of the device's login item, else a login item for the host with the user name `enable`, else the approver picks the item) and is typed by sesa once and only into the enable password prompt of the profile; a second prompt ends the session with exit code 2. For a device without a built-in profile the agent passes `template` (the fields of a profile): it is checked by fixed rules before anything is asked, shown to the approver in full, bound to the approval by its SHA-256 and always a review finding; the language model review gets it too. `ssh_exec` refuses a command that is the enable step (`enable`, `super`) and points here. See [ADR 0045](../adr/0045-device-sessions-with-enable-passwords.md) and [cli.md](../cli.md#sesa-ssh---session-profile-ssh_session-adr-0045-d1).

**File transfers (X4).** `ssh_copy { host, direction: "upload"|"download", local_path, remote_path, reason, recursive?, legacy_scp?, user?, port?, key?, timeout_secs? }` (CLI `sesa scp [-r] [-O] SRC DST`) copies one file or directory through `scp -s` (sftp, no remote shell; `legacy_scp` / `-O` uses the legacy SCP protocol for hosts without an SFTP server, e.g. dropbear/OpenWrt). Same login, host key and approval machinery as `ssh_exec`; approved as `scp-up|scp-down [-p PORT] [user@]<host>:<remote> <local>` (a grant pattern such as `scp-down db1:/var/backups/* ./backups/*` covers matching downloads only). Local paths must be inside the project directory (relative: to the working directory; no `..`, no symlink out of the project; downloads never write through a symlink; directories need `recursive` and no symlinks inside); remote paths are literal (no globs, no whitespace). The result reports the bytes transferred. Config files that contain secret values go into `files: [{template}]` of `ssh_exec` (rendered locally, delivered over the same connection to a private remote directory, `{{file:NAME}}` in the command is the remote path, removed afterwards). `run_with_secrets` refuses `scp`, `sftp` and `rsync` over ssh.

### Legacy devices

Old devices (management controllers, switches) may only offer algorithms that current OpenSSH no longer uses by default. sesa uses the system `ssh` and your `~/.ssh/config`, so allow them there, for that host only, in a block that matches the resolved host name or address:

```text
Host ilo.example.org
    KexAlgorithms +diffie-hellman-group14-sha1
    HostKeyAlgorithms +ssh-rsa
```

- `ssh_exec` errors of such a host name the missing option and the server's offer.
- The daemon's host key scan takes `KexAlgorithms`, `Ciphers` and `MACs` from that block (matched by host name and port, not by an alias). Host key types need no setting: the scan offers all of them.
- For a host pinned with an RSA key sesa allows `ssh-rsa` itself (`HostKeyAlgorithms` with the pinned types, RSA as `rsa-sha2-512,rsa-sha2-256,ssh-rsa`).
- DSA host keys are never learned by sesa; a device with RSA and DSA is pinned with RSA.
- OpenSSH is removing `diffie-hellman-*` from the client. Once the option no longer helps, reach the device through a jump host with an OpenSSH that still supports it (`jump`).

### sshpass

Password logins are handled by `ssh_exec` (above). Only with `[ssh_exec] refuse_in_run = false` can `sesa run` run `sshpass` at all:

```bash
sesa run --item "ssh host" --map SSHPASS=password --reason "deploy" -- sshpass -e ssh deploy@host ./deploy.sh
```

`sshpass -p PASSWORD` is always refused (the password would be visible in the process list), in every spelling (`\sshpass`, `s''shpass`, `-vp`).

### Config files with secrets (`--render`)

```bash
cat app.conf.tpl      # db_user = {{ DB_USER | json }}
                      # db_pass = {{ DB_PASS | json }}
sesa run --item "prod db" --map DB_USER=username,DB_PASS=password --render app.conf.tpl \
         --reason "migrate" -- ./migrate --config '{{file:app.conf.tpl}}'
sesa run ... --render app.conf.tpl:config/app.conf -- ./migrate     # symlink at config/app.conf during the run
```

The rendered file lives in `$XDG_RUNTIME_DIR/sesa/render/...` (0600) and disappears when the command ends. MCP: `files: [{template: "app.conf.tpl", target: "config/app.conf"}]`. On Windows: below `%LOCALAPPDATA%\sesa\tmp`.

### Files and attachments (`--file`, P2.11)

```bash
sesa run --item "prod api" --file CERT=attachment:client.pem --file KEY=ssh.private_key \
         --reason "call the API" -- curl --cert '{{file:CERT}}' --key '{{file:KEY}}' https://api.example.org
sesa run --item cluster --file KUBECONFIG=attachment:kubeconfig.yaml --reason "list pods" -- kubectl get pods
```

`--file NAME=selector` delivers a field or an attachment (`attachment:<file name>`, `attachment#<id>`) as a file: the command gets NAME=path in its environment and `{{file:NAME}}` in the arguments is replaced by the path. Modes `--file-mode memfd|fifo|tmpfs` (default memfd on Linux), `--file-max-reads N` for fifo. Attachments never go through `--map` or reveal and are not covered by `*`. Full description, mode comparison and tool recipes (kubectl, curl, ssh -i, gpg, docker, sudo): [cli.md](../cli.md#--file-attachments-and-fields-as-files-p211-adr-0014). MCP: `file_mapping: "CERT=attachment:client.pem,KEY=ssh.private_key"`, optional `file_mode`. On Windows there is no `memfd` or `fifo`; files are private files below `%LOCALAPPDATA%\sesa\tmp`.

## `sesa get` (reveal)

Prints values (`--format env|dotenv|json`). Denied by default (`policy.allow_reveal = false`, exit code 3); prefer `run`.

## Field picker

```bash
sesa pick                                  # interactive: fuzzy item search, multi-select fields, target names
sesa pick --item "prod db" --auto --format run
```

## MCP server (`sesa mcp`)

For agents that speak the Model Context Protocol. `sesa mcp [--token-file F]` is a stdio server (hand-written JSON-RPC 2.0, protocol versions 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05). It runs as a child of the agent, holds the agent token (from `--token-file`, `SESA_TOKEN_FILE`, `SESA_TOKEN` or the default token file) and talks to `sesad`. **No secret value ever appears in an MCP message**: the values are injected into the child process of `run_with_secrets`, its output is masked and limited by the grant's output mode, and nothing is logged (logs go to stderr via `tracing`, no values).

Setup: `sesa pair --name my-agent --token-file ~/.config/sesa/token`, approve it, then register the server in the agent (snippets: [claude-code.md](claude-code.md), [codex.md](codex.md), [opencode.md](opencode.md), [gemini.md](gemini.md)). Without a token every tool returns an error asking the user to run `sesa pair --name <agent>`.

Tools (no reveal tool):

| Tool | Arguments | Result |
| --- | --- | --- |
| `list_access` | - | own grants as handles: `grant_id`, item name, target names, status, expiry, lease expiry, `output_mode`, `command_pattern`; with `--agent auto` also the grant ids remembered in `.sesa/agent.toml` (`project`, with status) |
| `list_items` | `query?`, `type?` (`login`, `secure_note`, `card`, `identity`, `ssh_key`), `path?` (folder/collection prefix), `uri?` (URL or host: only items with a matching login URI, per-URI match type, default Domain), `limit?` (default 50, max 200), `cursor?` | items inside the agent's search scope, **metadata only**: `item_ref`, `name`, `type`, `path`, `fields` (names of non-empty fields), `attachments` (name, size), `uri_hosts` (only if enabled by the user), `total`, `next_cursor`. Error "no search scope assigned; ask the user to assign one, or request access without an item so the user picks it" when the user has not assigned a scope. Use the `item_ref` with `request_access` / `run_with_secrets` |
| `request_access` | `grant` (alias `grant_id`) or `item` (name, `item_ref`, `secret:<id>` or `uri:<url>`)+`mapping` or `profile` or (no item) `targets`+`hint?`, `reason` (required), `command?`, `wait?` | `status` granted / pending / denied / grant_rejected, `grant_id`, `item`, `output_mode`, hint ("remember only the grant id"). A `once` approval is consumed by this call: for single-use access call `run_with_secrets` directly |
| `create_secret` | `name` (+ `item_type`, `username`, `uris: [{uri, match?}]`, `notes`, `fields: [{name, value, type: text\|boolean}]`, `placement: {account?, org?, collections?, folder?}` hints, `field` (default `password`; `username`, `totp`, `notes`, `field:<name>`)) or `existing: {item, field}`, `generate: {kind: password\|passphrase\|hex\|base64\|uuid, preset?, length?, lowercase?, uppercase?, digits?, symbols?, avoid_ambiguous?, require_each_class?, min_lowercase?, min_uppercase?, min_digits?, min_symbols?, words?, separator?, capitalize?, include_number?, bytes?}` (default: password with preset `strong_shell_safe`, see below), `value?` (agent-supplied: allowed, flagged, discouraged), `attachment?: {file_name, value_file? \| generate?, remove_source?}` (P2.11: store the secret as an attachment of the new or `existing` item instead of a field; `value_file` is confined to the project root like the field `value_file`, binary safe, at most `[limits] attachment_max_bytes`; `generate` uses the generator spec, e.g. `{kind: base64, bytes: 64}`; excludes `value`, `value_file`, `generate` and `field`), `value_file?` (path relative to the project root, confined; `trim: newline\|none`, `remove_source: true` deletes the file after it was stored; origin `imported-file`), `purpose` (required) | `secret_id`, `grant_id`, `field`, `item`, `placement` (`inbox`), `origin`; never a value. No approval; the entry waits in the user's inbox and is usable at once |
| `run_with_secrets` | `grant` (alias `grant_id`) or `profile` or `item`+`mapping` or `targets`+`hint?`, optionally `grants: [..]`, `items: [{item, mapping}, ..]` (several secrets, one call, one approval), `files: [{template, target?}]` (rendered config files, `{{file:NAME}}` in the command), `file_mapping` (P2.11: `NAME=selector` pairs delivered as FILES, e.g. `CERT=attachment:client.pem,KEY=ssh.private_key`; the command gets the path in NAME and in `{{file:NAME}}`; attachments must be requested this way, never via `mapping`), `file_mode` (`memfd` default on Linux, `fifo` = read once, `tmpfs`), `secret` (a `secret_id`; `mapping` is then the variable name, default `SECRET`; also in `items[]` and `request_access`), `capture: [{name.../existing, field?, purpose, extract: "stdout"\|"first_line"\|{regex}}]` (store the command's stdout as a new secret; see below), `command` (run as `sh -c`), `reason` (required), `cwd?`, `timeout_secs?` (always set it to the expected runtime; default 120 and max 900 unless `[mcp] default_exec_timeout` / `max_exec_timeout` say otherwise, the schema shows the values of the machine; larger values are clamped with a note in the result, 0 or negative is refused) | exit code and masked stdout/stderr (each cut at 32 KiB, `truncated` says so) as text and `structuredContent`; pending approval is not an error, denied/expired is (`isError`), both tell the model to inform the user and not to look for other sources |
| `ssh_exec` | `host`, `command`, `reason` (required), `files?` (`[{template}]`, X4), `user?`, `port?`, `proxy?`, `key?` (SSH-key item of the vault; default: sesa chooses the key or password login, see above), secret inputs for the remote command as in `run_with_secrets` (`grant`, `grants`, `items`, `item`+`mapping`, `secret`, `profile`, `targets`+`hint`), `timeout_secs?` | exit code and masked output like `run_with_secrets`. The user approves `ssh <host> <command>` (the approval shows the key); no ssh options from the agent; secrets reach the remote command as environment variables over ssh's stdin; no stdin, terminal, files or capture (X1, [ADR 0038](../adr/0038-ssh-tools-for-agents.md)). `run_with_secrets` refuses ssh, scp, sftp and sshpass (`[ssh_exec] refuse_in_run`) |
| `ssh_su_exec` | `host`, `su_user` (a user, or a list of users for a chain), `command`, `reason` (required), `user?`, `port?`, `proxy?`, `key?`, `timeout_secs?`, the secret arguments and `files` of `ssh_exec` | like `ssh_exec` (`status`, `exit_code`, merged masked output), plus `host` and `su_user`; the command runs as `su_user` through `su - <user> -c` on a remote terminal, approved as `ssh-su <host> --su <user> <command>`; the su password comes from a vault login item (`ssh://host`, user = su user); secrets and `files` are staged in a private remote directory readable by the ssh user and the su user only (ACL, `setfacl` needed unless root) and removed afterwards; no stdin, no `capture` |
| `ssh_session` | `host`, `commands` (list, one CLI line each), `reason` and exactly one of `profile` (built-in name) or `template` (`{prompt, enable?: {command, password_prompt, prompt, failures?}, setup?, pager?, exit?, newline?}`) (required), `user?`, `port?`, `proxy?`, `key?`, `jump?`, `timeout_secs?`; no secret arguments, no `files` | `status`, `exit_code` (0, 2 = enable step failed, 124 = timeout, else the status of ssh), masked output (the transcript after the setup commands, at most 32 KiB), `warnings`, `host`, `commands`; approved as `ssh-session <host> --profile <name>\|--template <sha256> [--enable-password <id>] -- <cmd1> ; <cmd2>` |
| `ssh_copy` | `host`, `direction` (`upload`\|`download`), `local_path`, `remote_path`, `reason` (required), `recursive?`, `legacy_scp?`, `user?`, `port?`, `proxy?`, `key?`, `timeout_secs?` | `status`, `exit_code`, `bytes`, `direction`, `host`, `remote_path`, `local_path` (canonical), masked `stderr`; approved as `scp-up\|scp-down <host>:<remote> <local>`; local paths inside the project, remote paths literal |
| `list_hosts` | `query?` (substring over name, host, user, key name, fingerprint, facts) | hosts of the inventory: `name`, `hostname`, `port`, `user`, `host_keys` (type + SHA256), `key_item` (name only), `local_agent`, `facts`, `facts_error`; no secrets |
| `share_via_send` | `item`, `fields: [selector, ..]` or `attachment` (file name; exactly one of them), `recipient_hint`, `reason` (required), `max_access_count?` (default 1), `expires_in?` (default 24h), `password_protect?`, `deliver?` (`agent`\|`approver`), `wait?` | `status` shared / pending / denied; when shared: `send_id`, `expires_at`, `max_access_count`, `password_protected`, `deliver` and the `url` only if the user allowed it (`[send] url_to_agent`). The value never passes the agent; always needs a fresh approval; disabled unless `[send] allowed = true` |
| `passkey_get` | `rp_id`, `origin`, `challenge` (base64url), `reason` (required), `allow_credentials?`, `item?`, `user_verification?` (accepted; the approval is the verification) | after the approval: `item_name`, `credential_id`, `authenticator_data`, `client_data_json`, `signature`, `user_handle` (base64url) to post to the relying party; `status: denied` otherwise. The private key never reaches the agent ([ADR 0046](../adr/0046-passkeys-for-agents.md), [cli.md](../cli.md#passkeys-sesa-passkey-adr-0046)) |
| `passkey_create` | `rp_id`, `origin`, `challenge`, `user_id`, `user_name`, `reason` (required), `rp_name?`, `user_display_name?`, `exclude_credentials?`, `item?` or `name?`+`placement?` | after a fresh approval: `item_name`, `credential_id`, `attestation_object`, `client_data_json`, `public_key`, `authenticator_data` |

Examples (MCP):

```jsonc
// Find an item inside the assigned scope, then request it (metadata only: no values, notes or URIs)
{"tool": "list_items", "arguments": {"query": "core switch", "path": "Infra/Switches"}}
// -> {"items": [{"item_ref": "vw://home/alice/org:Ops/<uuid>", "name": "core-sw1", "type": "login",
//     "path": "home › alice › Ops › Infra/Switches/Core", "fields": ["Username", "Password"], "attachments": []}], "total": 1}
{"tool": "request_access", "arguments": {"item": "vw://home/alice/org:Ops/<uuid>", "mapping": "SW_PASS=password", "reason": "change the NTP server"}}

// Find or request an item by URL (several matches: the user picks among exactly those)
{"tool": "list_items", "arguments": {"uri": "https://netbox.example.org"}}
{"tool": "request_access", "arguments": {"item": "uri:https://netbox.example.org", "mapping": "NETBOX_TOKEN=password", "reason": "sync the inventory"}}

// Generate a switch admin password: the agent never sees it
{"tool": "create_secret", "arguments": {"name": "sw1 admin", "username": "admin", "uris": [{"uri": "https://sw1.lab", "match": "host"}],
  "placement": {"org": "Ops", "collections": ["Network"]}, "purpose": "admin password for sw1", "generate": {"kind": "password", "preset": "strong_shell_safe", "length": 40}}}
// -> {"secret_id": "019e...", "grant_id": "019e...", "placement": "inbox", ...}
{"tool": "run_with_secrets", "arguments": {"secret": "019e...", "mapping": "SW_PASS", "reason": "set the admin password", "command": "set-switch-password sw1 \"$SW_PASS\""}}

// Capture a NetBox API token that a command prints: stored in the inbox, masked in the result
{"tool": "run_with_secrets", "arguments": {"item": "netbox admin", "mapping": "NB_PASS=password", "reason": "create an API token",
  "command": "netbox-cli token create --user automation --password-env NB_PASS --print-key",
  "capture": [{"name": "netbox api token", "field": "field:token", "purpose": "NetBox automation", "extract": "first_line"}]}}
```

`capture` keeps the command's stdout out of the stream: it is collected, the value is extracted (`stdout` = whole output without trailing newline, `first_line`, or the first group of `{regex}`), stored through `sesad` (origin `captured`) and added to the masker before any output is returned. If the command exits non-zero, the output is too large (64 KiB) or the extraction finds nothing (or less than 4 characters), nothing is stored and the result says so (`capture_error`, no values). Several `capture` entries may extract different values from the same output.

**Capture-only.** `capture` without `grant`/`profile`/`item`/`items`/`targets` injects no secret. Because `sesa mcp` runs the command outside the agent's sandbox, the user must approve the command itself (once, or remembered for a command pattern for some time as an `exec` grant); denied or pending approvals store nothing. Use it for values a command prints, e.g. `tr -d '\n' < secrets/ha_token`. Never borrow an unrelated grant for this.

**Example: store and use a file (P2.11).** `create_secret { name: "api client cert", purpose: "mTLS to the API", attachment: { file_name: "client.pem", value_file: "certs/client.pem", remove_source: true } }` uploads the file as an attachment of the inbox item (the agent never reads it); the automatic grant covers `attachment:client.pem`, so `run_with_secrets { secret: "<secret_id>", file_mapping: "CERT=attachment:client.pem", command: "curl --cert {{file:CERT}} https://api.example.org", reason }` works at once. The path is valid only inside that command.

**Example: migrate a `secrets/` directory into sesa.** For each file call `create_secret { name: "<file name>", purpose: "<what it is for>", value_file: "secrets/<file>", remove_source: true }`. The agent never reads the files; each value lands in the user's inbox (origin `imported-file`, path recorded), the source file is deleted only after the secret was stored, and the user places the entries later. Add the rewritten usage (`secret:<secret_id>` in `run_with_secrets`) to the project instructions without values.

The waiting time for an approval is bounded by the daemon (`policy.approval_timeout_secs`). `SESA_TOKEN*` are removed from the command's environment.

## Compare without reveal (`verify_secret`, `sesa verify`, A1)

MCP tool `verify_secret { item | secret_id | grant, field, candidate: { file: {path, extract?} | command: {command|argv, extract?} | literal }, reason }` and `sesa verify` ([cli.md](../cli.md#compare-without-reveal-sesa-verify-a1-adr-0019)) answer only `match` or `no_match`, for example to check whether a deployed `.env` still has the vault password. A live grant covering the field covers the compare; otherwise the user approves a "compare only" request. Prefer `candidate.file` (read by sesa inside the project) or `candidate.command` (the user approves the command) over `literal`. Rate limited (`[policy] verify_max_per_hour`, default 10).

Every result about an item includes `secret_id` (and `grant_id`) plus a "remember" hint: keep both with their purpose in your own notes and pass the `secret_id` as `item` next time. An unknown or stale `item` makes the user pick the item; the result then carries the new `secret_id`.

## Passkey logins (`passkey_get`, `passkey_create`)

A login script (curl, Python, Playwright request API) takes `rpId`, `challenge` and `allowCredentials` from the options of the relying party, calls `passkey_get` with the origin of the login page and posts the returned values in the form the relying party expects (`id` and `rawId` = `credential_id`, `response.authenticatorData`, `response.clientDataJSON`, `response.signature`, `response.userHandle`). No browser extension and no virtual authenticator is involved; a login that runs inside a real browser dialog cannot be answered this way.

## Sharing with a third party (`share_via_send`, `sesa share`, P2.12)

For the case "the user asked me to give this secret to someone else". `sesad` creates a Vaultwarden/Bitwarden Send after the user approved it; the value is read by the daemon and never passes the agent. Off unless the user set `[send] allowed = true` (otherwise the request is denied with a message naming that switch).

```bash
sesa share --item "wifi guest" --field password --recipient "Anna (contractor)" \
           --max-access 1 --expires 24h --password --reason "Anna needs the guest wifi on site"
sesa share --item cluster --attachment kubeconfig.yaml --recipient "ops team lead" --reason "handover"
sesa sends list                    # Sends created through sesa, with access count and state
sesa sends revoke <send-id>        # deletes the Send on the server (approver only)
```

MCP: `{"tool": "share_via_send", "arguments": {"item": "wifi guest", "fields": ["password"], "recipient_hint": "Anna (contractor)", "reason": "..."}}`.

- Every call needs a fresh approval (`sesa approve` or the GUI; never covered by a grant). The approver may reduce access count and expiry, switch the password on or off and choose who gets the URL.
- Several fields make a text Send with `key: value` lines, one field the raw value, an attachment a file Send (size limit `[limits] attachment_max_bytes`). `*`/`all`, `ssh.sign` and `agent_*` are refused.
- By default only the approver receives the URL (the agent gets the Send id and tells the user to ask the approver to forward the link); with `[send] url_to_agent = true` and `deliver = agent` the agent receives the URL. A password is shown to the approver only.
- Defaults: 1 access, 24 h, email hidden; larger values are clamped to `[send] max_expiry` / `max_access_count`.
- Agent rule: use it only when the user asked to share with a third party; never paste the URL anywhere beyond the intended recipient. Rules: [agent-rules.md](agent-rules.md). Decision: [ADR 0015](../adr/0015-share-via-send.md).

## Output mode and command binding

The approver (`sesa approve`: keys `o`, `c`; or `sesa decide --output-mode M --command-pattern GLOB`) can restrict a grant:

- Output mode `masked` (default: masked stdout/stderr and exit code), `exit-code-only` (no output) or `none` (only success/failure). The daemon returns the mode with the values and `sesa_client::exec` enforces it for `sesa run` and the MCP server; agents cannot widen it.
- Command pattern: glob over the whole command line (`*` any run of characters, `?` one character, everything else literal). `sesa run` sends its argv shell-quoted and joined; the MCP server sends the command string (Linux: run with `sh -c`; Windows: the `[exec] shell`). A request whose command does not match (or that gives none) needs a new approval, whose prompt shows the command. Reveal requests never match a command-bound grant.

## Later

Credential helpers for docker and git exist: [credential-helpers.md](credential-helpers.md). Further helper shims: AWS `credential_process`, Claude `headersHelper`, Codex `http_headers_helper`; optionally an egress proxy with placeholders.

Handling rules for agents (MCP instructions, snippets): see [agent-rules.md](agent-rules.md).

### Password generator (`create_secret.generate`)

Without `generate` (or with `{kind: "password"}`) sesa creates a 32 character password of the preset `strong_shell_safe`: lowercase, uppercase, digits and the symbols `@%+=_-.,:`, no ambiguous characters (`Il1O0o|`), every class at least once, never starting with `-`. It can be used unquoted in shells, URLs and most config files. Presets: `strong_shell_safe` (default), `strong` (symbols `!@#$%^&*`), `config_safe` (symbols `_-.`), `alnum` (no symbols). Explicit fields override the preset: `length` 8-128, `lowercase`/`uppercase`/`digits`, `symbols` (`none`, `bitwarden`, `shell_safe`, `config_safe`, `custom:<chars>`; legacy `true` = `bitwarden`, `false` = `none`), `avoid_ambiguous`, `require_each_class` (default `true`: every enabled class appears at least once), `min_lowercase`/`min_uppercase`/`min_digits`/`min_symbols`. Custom symbols: 1-32 printable ASCII characters without spaces, letters, digits or duplicates. Errors (`bad_request`): length outside 8-128, no class, minimums above the length, a minimum for a disabled class, empty class after `avoid_ambiguous`. Characters are drawn uniformly from the OS random source (rejection sampling, Fisher-Yates shuffle).
