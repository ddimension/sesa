# Concept

## Goals

- An ssh-agent-style tool: unlock once per start (log in to Vaultwarden with SSO plus master password, or without SSO with email, master password and, if enabled, 2FA).
- AI agents (Claude Code, Codex, open-source agents, scripts) request individual items or fields with their own token.
- Unknown requests trigger an approval prompt in the CLI, desktop GUI or web UI. There the user approves, chooses the duration (up to unlimited) and sees all read accesses.
- Tokens must be renewed regularly (default 1 h, maximum 30 days), otherwise the user is asked again.
- Grants are visible in the Vaultwarden item itself (see [Grant field format](grant-field-format.md)).
- Multiple accounts, organizations and Vaultwarden instances.
- Secrets do not enter the model context (injection per command, output masking).

## Terms

| Term | Meaning |
| --- | --- |
| Agent | Registered caller: `uuid`, `display_name`, optional bindings (executable/signature, cwd or Git root, host). Registered on first contact with an approval prompt, or by `sesa pair` (approved by the user). |
| Token | 256 random bits; only the hash is stored. Passed via environment variable, file or fd, never via argv. |
| Lease | Validity of the token with the agent's renewal interval (default 1 h, up to 30 days). |
| Grant | Approval (agent, ItemRef, FieldSelector/mapping, reason, duration, bindings). Duration: once / 15 min / 1 h / 8 h / 1 d / 7 d / 30 d / unlimited. |
| Binding | Restriction of a grant/agent to an anchor process, working directory/Git root or host. |
| Approver | Role that issues approvals (GUI, CLI/TTY, web UI). An agent cannot approve itself through it. |
| Profile | Stored, reusable mapping (`profiles/*.toml`). |

## Approval flow

Several grants of one agent on the same item coexist independently (e.g. different command patterns or output modes); a request is allowed only if ONE grant covers it, the most specific wins. Every approval creates a new grant unless the approver chooses to extend an existing one. The grant id is a reusable handle: the agent keeps only the id and passes it with later requests; an agent can also ask without naming an item and the approver picks the item and fields. An access is allowed if the grant is valid **and** the lease is active **and** the binding matches **and** the account is unlocked. If no grant exists, an approval prompt is raised.

The approval window shows:

- Agent (name, UUID) and anchor process with icon and signature
- direct caller, cwd and process chain
- Item and fields (never values) and the reason submitted by the agent
- Selection of the duration and the renewal interval

Security behavior: the default action is "Deny", buttons become active only after about 1 s, and without a response the request is denied after a timeout. "Unlimited" requires an additional confirmation. For items with `reprompt=1`, the master password or OS authentication is also required. (2026-12-29: not implemented this way and the typed item name was dropped; re-prompt items are tagged and approving is the confirmation.)

Approver channels: Tauri window, OS notification plus tray badge, `sesa approve` on the TTY, web UI. The approver role verifies the executable and signature of the GUI or CLI and requires its own approver secret.

## Search scope and `list_items` (P2.13, ADR 0011)

An agent normally names the item it needs or lets the user pick one (item-less request). To let it *find* items itself without seeing the whole vault, the user can assign it a **search scope**: a list of entries, freely mixed from instance (all its accounts), account, personal vault, organization, collection, folder and single item. The scope is stored locally in the daemon (not in Vaultwarden) with ids; names are resolved when shown.

- Folders and collections are flat in Vaultwarden, nesting is by name with `/`. A folder/collection entry is **recursive** by default: it covers itself and every folder/collection of the same account/organization whose current name starts with `<name>/` (evaluated on every query, so new sub-levels and renames are followed). Per entry option "this level only".
- MCP tool `list_items` returns **metadata only** (name, type, path, names of non-empty fields, attachment names and sizes, an `item_ref`; URI hosts only if the per-agent option "show URI hosts" is on; never notes, never values) and the agent then calls `request_access` with the `item_ref`. The approval flow is unchanged: the scope never grants access.
- **No scope, no search**: `list_items` returns a clear error and the agent falls back to the item-less request where the user picks the item.
- Per-agent switch "warn when outside scope" (config name `restrict_requests_to_scope`, default off; A1, [ADR 0019](adr/0019-verify-and-secret-ids.md)): a request for an item outside the scope is NOT rejected; the approval shows a prominent warning and can still be approved. The picker lists in-scope items first and hides the others behind "show items outside the search scope". `list_items` stays strictly scope-only.
- Set on pairing (the agent may propose a scope with `sesa pair --scope`, the approver accepts or edits it), later on the Agents page or with `sesa agents scope ...`. Every `list_items` call is audited (query and count).

## URI matching (P2.10b, ADR 0013)

Besides name and `item_ref`, an agent can name an item by URL: `request_access { item: "uri:https://netbox.example.org" }`, `sesa run --item uri:...`, or filter `list_items { uri }` inside its search scope. sesa uses the per-URI **match type** of the stored login URIs, as the Bitwarden clients do:

| Match type | Matches when |
| --- | --- |
| Domain (default) | same registrable domain (public suffix list incl. private section, so `a.github.io` and `b.github.io` differ); subdomains and ports ignored; IP addresses, `localhost` and other single-label hosts compare as whole hosts |
| Host | host and explicit non-default port are equal (scheme ignored) |
| Starts with | the query URL starts with the stored URI (path case-sensitive, host/scheme normalized) |
| Exact | normalized URLs are equal (a trailing slash on a bare host is irrelevant) |
| Regular expression | the stored string, as case-insensitive regex, matches the query (size-limited; invalid or oversized patterns never match) |
| Never | never |

- A URI without a match type uses **Domain**. The account's "default URI match detection" setting is not read: Bitwarden clients keep it client-side and it is not part of the sync data.
- `uri:` requests search the items of all unlocked accounts. The scope does not limit `uri:` requests; with the warning switch on, an outside item is flagged in the approval.
- One match: ordinary request for that item. Several: the approver picks one of the candidates only. None: the user is asked to pick the item (picker with the host prefilled; denied or timed out: `not_found`). A grant created this way binds to the **item id**, never to the URI; a later request with the same URI is resolved again.
- Matching happens inside the daemon; agents never receive stored URIs (hosts only with "show URI hosts").

 and the inbox

Agents can create credentials without seeing them (ADR [0009](adr/0009-agent-created-secrets-and-inbox.md)). The agent asks sesa to generate a value (password, passphrase, hex, base64, uuid; Bitwarden SDK generator) or to capture a command's output (masked from the agent), and names a NEW item (proposal incl. placement hints) or an EXISTING item and field. No approval is needed to create. The secret first lands in the **inbox**, the folder `sesa inbox` in the personal vault of the inbox account (`[inbox] account`): a real, durable Vaultwarden cipher; an existing target is not modified until an approver places it.

Every such secret field gets a `secret_id` (UUID v7, custom field `sesa_secret_id` on the item) and the creating agent an automatic unlimited masked grant that follows the secret. The agent can use it immediately (`secret:<secret_id>` anywhere an item and field can be given, or the `grant_id`) and remembers only the two ids. Status: `inbox` or `placed`.

An approver places an entry (`sesa inbox place`): account, vault (personal or organization), collections, folder and final name/fields for a new item (moving to an organization re-encrypts with the org key); for an existing target the value is written into the field (old password goes to the password history). Discarding deletes the inbox cipher permanently and revokes its grants. A value passed by the agent itself is allowed but flagged `agent-supplied (seen by model)`. Format: [grant-field-format.md](grant-field-format.md#secret-field-sesa_secret_id-p27a).

## ssh-agent (P2.10, ADR 0012)

`sesad` can serve the OpenSSH agent protocol on a second socket (`ssh-agent.sock` next to `sesad.sock`, off by default, `[ssh_agent]`). Identities are the SSH-key items of unlocked accounts; the private key never leaves the daemon. Every signature is an access request for the pseudo field `ssh.sign` and goes through the normal grant model (grants, durations, bindings, lease, approval, audit `ssh_sign`). The approval shows key, destination host key (and, best effort, host name), forwarding state, what is signed (ssh login, or SSHSIG with namespace such as `git`) and the process chain. A registered agent is recognised by its binding/project, every other ssh client appears as the built-in agent `ssh client`. Which keys are listed is set by `expose` (`granted`, `all_in_scope`, `list`). Grants can be limited to hosts with a command pattern such as `ssh-sign *.example.org *`. The agent is read only (no keys can be added). Guide: [integration/ssh-agent.md](integration/ssh-agent.md); decision: [ADR 0012](adr/0012-ssh-agent.md).

## Credential helpers: docker and git (C2, ADR 0017)

docker (and Podman, Buildah, Skopeo, Helm, oras, crane through the Docker config) and git over HTTPS can fetch registry/host credentials from sesa through their credential helper protocol (`docker-credential-sesa`, `git-credential-sesa`, symlinks to `sesa`). Each `get` is a normal access request without reveal to the agent: grants, approvals and audit apply, the value travels only on the pipe to the docker/git process. Guide: [integration/credential-helpers.md](integration/credential-helpers.md).

## Renewal semantics

- Every token has a lease with the agent's renewal interval.
- `sesa renew` or any successful request extends the lease.
- Expired lease: token blocked, the next request triggers the "Renew?" approval prompt.

## Field selection and field picker

Selectors: `attachment:<file name>` / `attachment#<id>` (files, delivered only with `--file`, P2.11), `password`, `username`, `totp` (current code), `notes`, `uri[0]`, `field:<name>`, `ssh.private_key`, `ssh.sign` (signing through the ssh-agent only, never a value), `card.number`, `card.cardholder`, `card.exp_month`, `identity.first_name`, `identity.ssn`, etc. (cards and identities, P2.10b); `field:<name>` also resolves Bitwarden linked fields; `*` returns all fields as a bundle. Mapping in one call: `DB_USER=username,DB_PASS=password`. Output formats: environment variables (`run`), `json`, `dotenv`, temporary file/FIFO (deletes itself). Fields `agent_*` are never delivered.

Field picker:

- **GUI/web UI:** tree of instance, account, vault/org/collection, item, field, with search. Values hidden, only name and type. Click or drag and drop onto target names, suggestions (`username` to `*_USER`, `password` to `*_PASS`), preview of the mapping or the `sesa run` command, save as profile.
- **Approval window:** the agent proposes a mapping, the user corrects and narrows it.
- **TUI:** `sesa pick` with fuzzy search, multi-select, target names; output as mapping string, profile or ready-made command.
- **Headless:** `--item/--map`, profile files or JSON via the API, e.g. `sesa pick --item ... --auto` (assignment by convention).

## Attachments and files (P2.11, ADR 0014)

Some secrets are files: kubeconfigs, TLS client certificates, key files. Vaultwarden stores them as item attachments, and many tools want a path, not an environment value.

- **Selectors.** `attachment:<file name>` (quoted when the name has special characters, `attachment:"my file.pem"`) and `attachment#<attachment id>`. Pickers, approval windows and `list_items` show attachments with name and size only, never content. `*` does not cover attachments: they must be granted by name; grants cover attachments like fields (the mirror line shows `attachment:<name>`).
- **Delivery only as a file.** `sesa run --file NAME=selector` (MCP `run_with_secrets { file_mapping }`) gives the child a path in the environment variable NAME and in `{{file:NAME}}`; any field can be delivered this way, not only attachments. The file is a sealed in-memory file (`memfd`, default on Linux), a named pipe (`fifo`) or a 0600 file on tmpfs (`tmpfs`), see [cli.md](cli.md#--file-attachments-and-fields-as-files-p211-adr-0014). Attachments never go through the environment, never into `sesa get`, and reveal mode is denied. The agent receives only the command output (masked) and never a byte of the attachment.
- **Limit.** `[limits] attachment_max_bytes` (default 10 MiB, at most 16 MiB).
- **Masking.** Text attachments (UTF-8, at most 64 KiB) are masked line by line; binary or larger attachments cannot be masked (see the [threat model](security/threat-model.md#attachments-and-file-delivery-p211-adr-0014)).
- **Agent-created attachments.** `create_secret { attachment }` / `sesa secret new --attach NAME=PATH` stores a file in the inbox item at once; the user places it later like any other inbox entry.

## Sharing with a third party: Bitwarden Send (P2.12, ADR 0015)

An agent can hand a granted secret to a **third party** (a colleague, a contractor) without seeing the value: MCP `share_via_send { item, fields | attachment, recipient_hint, reason, max_access_count?, expires_in?, password_protect?, deliver? }` / `sesa share`. `sesad` creates a Vaultwarden/Bitwarden Send after a human approved it and reads the value itself.

- **Always a fresh approval, never a grant.** The approval shows item, fields (or attachment), recipient hint, reason, limits and the warning that anyone with the link can open it. The approver may reduce access count and expiry, switch the password on or off and downgrade the delivery.
- **Defaults and policy.** One access, 24 h, deletion date = expiry + 1 day, email hidden. `[send] allowed = false` by default (feature off); requests above `[send] max_expiry` (7 d) / `max_access_count` (10) are clamped.
- **Who gets the URL.** By default only the approver (`deliver = approver`): the agent receives the Send id. With `[send] url_to_agent = true` the agent may choose `deliver = agent` and receives the URL; the approver can downgrade, never upgrade. A password (generated by `sesad`) is shown to the approver only.
- **Content.** Several fields become one text Send (`key: value` lines), one field the raw value, an attachment a file Send. The Send name carries no secret.
- **Management.** `sesa sends list|revoke <id>` and the GUI section "Sends" (revoke deletes the Send on the server). The audit log has `send_created` / `send_revoked` (URL without the key fragment); nothing is mirrored into the item. See the [threat model](security/threat-model.md#sharing-with-a-third-party-bitwarden-send-p212-adr-0015).

## Multiple instances and accounts

`config.toml`: `[[instance]] id, url, sso=true` and `[[account]] id, instance, email, auth=sso|password|api_key, default` (`alias` accepted for `id`). Full schema: [Interfaces](design/interfaces.md). `ItemRef`: `vw://<instance>/<account>/<scope>/<item>`; `scope` is `personal`, `org:<name|uuid>` or `org:<name>/col:<name>`; names are resolved to UUIDs. At startup all accounts are unlocked one after another (GUI: one dialog per account).

SSO is **optional per instance**. Mixed instances are supported:

| Instance type | Login | Unlock |
| --- | --- | --- |
| with SSO (`sso=true`) | OIDC in the browser (authorization code + PKCE, `client_id=cli`) | Master password |
| without SSO (`sso=false`) | Email + master password, then 2FA if enabled. **TOTP (authenticator) is the supported method with first priority in phase 1** (verified in Spike A, P0.6); email, YubiKey OTP, WebAuthn and Duo later on demand | Master password (from the same step) |
| any, headless | Personal API key (`client_credentials`); in the configuration schema, **not implemented** by the backend yet (see [Vaultwarden backends](vaultwarden-backends.md)) | Master password |

The login method is configurable per account (`auth=sso|password|api_key`); the default derives from the instance. The 2FA "remember device" token (`two_factor_remember`) is stored securely per account so that a 2FA code is not needed at every start (policy configurable). Verified with Vaultwarden 1.37.5 (P0.6): the first TOTP login with `two_factor_remember=1` returns `TwoFactorToken` in the token response; later logins use `two_factor_provider=5` + `two_factor_token=<TwoFactorToken>`. The token is bound to the device identifier (a different `device_identifier` is rejected) and is not renewed on use, so the daemon must keep a stable per-account device id. A TOTP code can be used only once per 30 s step (replay protection).

## Remote and headless

- **Remote via SSH (implemented, P3.1, [ADR 0016](adr/0016-ssh-relay.md)):** `sesad --relay` without a vault on the server, forwarded via socket forward (`ssh -R`) to the daemon on the laptop. Approval and secrets stay there. The approval window shows "remote: host" and marks the process data as reported by the relay (unverified). Grants and agents from a remote request are bound to the relay host. Guide: [integration/remote-ssh.md](integration/remote-ssh.md). The relay can also serve an ssh-agent socket (`[relay] ssh_agent = true`, [ssh-agent through the relay](integration/remote-ssh.md#ssh-agent-through-the-relay)).
- **Headless/CI:** `sesad --hub` on a server with a vault; unlocking and approval by remote approvers from desktops (GUI or `sesa --hub NAME ...`, [hub guide](integration/hub.md); a web UI is not built). SSO accounts unlock from the desktop too: it catches the browser redirect and relays it to the hub. Long-lived grants with renewal up to 30 days for CI.

## Non-goals

- Not a replacement for a full Bitwarden client.
- No plaintext returned to the model by default (no `reveal` without an explicit grant approval).
- Process identity alone is not a security boundary (see [threat model](security/threat-model.md)).
- No server-side service that could read secrets.

Decided: project name `sesa`; revocation happens in the GUI or CLI (the `[mirror]` revocation channel of the first versions was removed by [ADR 0039](adr/0039-signed-local-grant-store.md)).

## Quick unlock and login with device (P2.9, ADR 0010)

- **Quick unlock** (optional, off by default): after a full unlock the user can enable it per account or globally. On lock (screen lock, sleep, idle, manual) sesa drops everything as before except the account's decrypted user key, which stays in the daemon's memory only, sealed (XChaCha20-Poly1305) under a key from a PIN (Argon2id) or under a random in-memory key released after polkit or fprintd authentication. The sealed blob is never written to disk; a daemon restart needs the full login. Unlock re-initialises the SDK crypto from the user key and re-syncs; the tokens survive a lock, so no password login (no token request unless the access token expired) is needed. Limits: 5 wrong PINs wipe the key, 24 h maximum since the last full unlock (a quick unlock does not extend it), both configurable.
- **Login with device** (`unlock = ["password", "device"]` per account): sesa creates an auth request, shows a fingerprint phrase, and waits (default 5 min, cancellable) until another logged-in Bitwarden client approves it. See [spike C](spikes/spike-c-login-with-device.md).
- The 2FA remember token moved from the 0600 device file to the Secret Service keyring (file fallback, automatic migration).

## Compare without reveal, stable ids (A1, [ADR 0019](adr/0019-verify-and-secret-ids.md))

- **`verify_secret` / `sesa verify`:** an agent checks whether a candidate (a file inside its project read by sesa, the output of an approved command, or a literal flagged `agent-supplied`) equals a stored field or attachment. The answer is `match` or `no_match` only, compared in constant time; never the value or its length. A live grant that covers the field covers the compare; otherwise the user approves a request labelled "compare only - the value is not revealed" (a `verify` grant that never serves reads). Compares are rate limited (`[policy] verify_max_per_hour`, default 10 per item and field per hour); above it a fresh approval with a "many compares" warning is needed. Use it to check deployed configuration for drift instead of reading or revealing.
- **Stable `secret_id`:** every result about an item carries a `secret_id` (agent-created items: the existing secret id; others `vw://<instance>/<account>/<item-uuid>`, which survives renames and moves) and a `grant_id` where a grant applies, plus a one-line "remember" hint. sesa stores nothing: the agent records the id with its purpose in its own notes and passes it back as `item`.
- **Missing items go to the user:** a name, `uri:` term or stale id that resolves to nothing opens the picker (term prefilled); the agent then gets the access result and the new `secret_id`. Deny or timeout: `not_found`.

## Always confirm and placement targets (I1, [ADR 0020](adr/0020-always-confirm-and-placement-targets.md))

Some secrets deserve a question every time. An item can carry the policy "confirm every use" (`sesa_policy`, set while placing, later in the GUI or with `sesa items policy`), and a single grant can carry the flag `confirm_each_use`. A live grant still covers and maps the request, but each use (run, access, verify, ssh signature, credential helper) first shows a light confirmation "Use grant ... now?" with item, fields, command, agent and process chain; deny refuses that use only, a once-grant is consumed only when confirmed. While placing inbox entries the approver can create the needed folder or collection (nested names `Parent/Child`) instead of switching to Vaultwarden.
