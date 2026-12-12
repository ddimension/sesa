# Grant field format (GrantMirror)

For each agent and item there is a custom field in the Vaultwarden item. The local grant DB remains authoritative; Vaultwarden is a mirror and a revocation channel.

## Field name and type

- Name: `agent_<display_name>_<uuid>`.
- Type **text**, not hidden: a hidden field would write every change into the password history.
- `display_name` (decided): lowercased, every character outside `[a-z0-9-]` becomes `-`, runs of `-` collapse, leading/trailing `-` are trimmed, maximum length 32; an empty result becomes `agent`. The agent id (UUID) after the last `_` identifies the agent; the name part is cosmetic.
- Fields with the prefix `agent_` are never delivered to agents.

## Line format

One `key: value` per line; the first colon separates key and value. The field holds **one block per grant** of this agent on this item (P2.6b). Blocks are separated by a blank line and each starts with its `grant:` line. Content with a single block (older versions) is read as before.

```
grant: 7c1e…
reason: Migrate the prod DB to Postgres 17
fields: DB_USER=username, DB_PASS=password
granted: 2026-12-10 14:03 by andre@laptop-av
expires: unlimited
renew: 1h
auth: ed25519
output: masked
command: psql *
last_renew: 2026-12-10 15:02
last_access: 2026-12-10 15:01 (claude-code, ~/projects/x)
host: laptop-av
status: active
```

Two grants in one field:

```
grant: 7c1e…
fields: DB_PASS=password
command: psql *
status: active

grant: 91ab…
fields: DB_USER=username, DB_PASS=password
output: exit-code-only
status: active
```

| Key | Meaning | Required | Example |
|---|---|---|---|
| `grant` | Grant ID | yes | `7c1e…` |
| `reason` | Reason given by the agent | no (policy can enforce it) | `Migrate the prod DB to Postgres 17` |
| `fields` | Mapping target=selector | yes | `DB_USER=username, DB_PASS=password` |
| `granted` | Time and approver | yes | `2026-12-10 14:03 by andre@laptop-av` |
| `expires` | Expiry or `unlimited` | yes | `unlimited` |
| `renew` | Renewal interval | yes | `1h` |
| `auth` | How the agent authenticates: `ed25519` (proof of possession) or `bearer` (informational; written always) | yes | `ed25519` |
| `output` | What the agent may see of command output: `masked`, `exit-code-only` or `none` (written always) | yes | `masked` |
| `command` | Command glob the grant is bound to (`*`, `?`); only present when set | no | `psql *` |
| `last_renew` | Last renewal (throttled) | no | `2026-12-10 15:02` |
| `last_access` | Last access with agent and cwd (throttled) | no | `2026-12-10 15:01 (claude-code, ~/projects/x)` |
| `project` | Project root of a project-paired agent (`sesa mcp --agent auto`); only present when set | no | `/home/me/projects/web` |
| `updated` | Last approver edit (`sesa grants edit`, GUI), `<time> by <who>`; only present after an edit | no | `2026-12-10 16:20+01:00 by approver` |
| `host` | Caller's host | no | `laptop-av` |
| `status` | `active` or `revoked` | yes | `active` |

Time format (decided): `YYYY-MM-DD HH:MM±HH:MM` in the local UTC offset of the writing host (e.g. `2026-12-10 14:03+01:00`), minute precision.

Value details (decided):
- Values are single-line; newlines in `reason` are replaced by spaces. Unknown keys are preserved in order when the field is rewritten.
- `expires`: `unlimited`, `once` (single-use grant, not yet used) or a time.
- `status`: `active`, `revoked`, `expired` or `consumed` (written by the daemon; only `revoked` is also honored when set by a human).
- There is one field per agent and item with one block per grant. Grants are independent (several may be active at once, e.g. with different command patterns or output modes). Finished blocks (`revoked`, `expired`, `consumed`) are kept for history; only the 5 newest finished blocks are retained when the field is rewritten.

## Write behavior

- Written on creation, change, approver edit (sets the `updated` line) and revocation. Revocation sets `status: revoked` in that grant's block or removes that block (the field itself is removed when its last block goes) (`[mirror] on_revoke = "status"|"remove"`, default `status`).
- `last_access` and `last_renew` are written throttled: at most once per renewal interval, to avoid creating a revision per request.

## Reverse direction

Per block: if someone sets `status: revoked` in a block or deletes the block, the daemon revokes exactly that grant. Deleting the whole field revokes all grants of that agent on the item. Other blocks are unaffected. Detection via websocket or sync. A field without any readable block is not treated as a revocation (warning only). Implemented in `sesa_core::grant_field::check_mirror`.

## Conflicts

Before writing, `revisionDate` is checked; if the item has changed, re-read and retry.

## Secret field `sesa_secret_id` (P2.7a)

Items that hold agent-created secrets carry ONE text (not hidden) custom field named `sesa_secret_id` ([ADR 0009](adr/0009-agent-created-secrets-and-inbox.md)). It holds one block per secret, separated by a blank line; the first line of a block is `<secret_id>: <selector>`, followed by `key: value` lines. It never contains values and is never delivered to agents (`read_fields`, `*` and the selector `field:sesa_secret_id` skip/refuse it, like `agent_*`).

```
019b3c52-7a10-7c3e-9d4a-2f6e8b1c0a11: password
created: 2026-12-10 14:03+01:00 by claude-code
purpose: switch sw1 admin password
origin: generated

019b3c52-9e44-7a9b-8c21-5d0f3e77b2c0: field:api_token
created: 2026-12-10 14:07+01:00 by claude-code
purpose: NetBox API token
origin: captured
```

| Key | Meaning |
|---|---|
| `<secret_id>: <selector>` | UUID v7 and the selector of the field holding the value (`password`, `username`, `totp`, `notes`, `field:<name>`) |
| `created` | `<time> by <agent display name>` (time format as above) |
| `purpose` | purpose given by the agent, single line |
| `origin` | `generated`, `captured` or `agent-supplied (seen by model)` |

Parse rules: lenient. Blocks whose first line is not `<uuid>: <selector>` are ignored; unknown keys are preserved in order and rewritten; values are single-line (control characters become spaces); several occurrences of an id keep the first. Rendering then parsing is the identity (roundtrip tests in `sesa_core::secret`). The daemon builds its index from these lines; deleting a line (or the field) in Vaultwarden makes the secret `unknown_secret` and its grants unusable. Moving a block to another item (placing, or by hand) moves the secret. Reserved names that agents cannot set: `agent_*`, `sesa_secret_id`, `sesa_inbox`.

## Inbox field `sesa_inbox` (P2.7a)

Inbox ciphers (folder `sesa inbox` in the personal vault of the inbox account) carry the text field `sesa_inbox` with provenance and proposal; no values. Lines `key: value`:

```
kind: new
secret: 019b3c52-7a10-7c3e-9d4a-2f6e8b1c0a11
agent: 6f1d2c0e-0a7b-4c55-8d0e-1a2b3c4d5e6f
agent_name: claude-code
field: password
hint_org: Network
hint_collections: Switches | Lab
hint_folder: infra
```

For `kind: existing` the cipher is a secure note whose hidden field `value` holds the staged value, and the lines `target_account`, `target_item` (item reference) and `target_field` (selector) name the field that is overwritten when an approver places the entry; the `sesa_secret_id` selector of the staged secret is `field:value` until then. Keys: `kind` (`new`|`existing`), `secret`, `agent`, `agent_name`, `field`, `target_account`, `target_item`, `target_field`, `hint_account`, `hint_org`, `hint_collections` (names separated by ` | `), `hint_folder`. Parsing requires `kind` and `secret`; otherwise the cipher is not an inbox entry. Placing removes the field (new item) or deletes the cipher (existing target); the entry status is `inbox` while the field exists.

Limits (`sesa_core::secret`): value 16 KiB, name/username/URI/field name 256 bytes, custom field value 4 KiB, notes 8 KiB, 10 URIs, 20 custom fields, 50 secret blocks per field, 32 KiB of proposed data per item. TOTP seeds: base32 (A-Z, 2-7, spaces and padding ignored, at least 16 characters) or `otpauth://totp/...?secret=<base32>`.

## Missing write permissions

For read-only org items the grant keeps working locally; the GUI warns "not mirrored to Vaultwarden". Optionally an org event (variant 4, see [Backends](vaultwarden-backends.md)).
