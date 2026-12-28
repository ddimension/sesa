# Grant field format (GrantMirror)

> **Legacy.** Superseded by [ADR 0039](adr/0039-signed-local-grant-store.md): since the signed grant store sesa no longer writes or reads these fields (only the one-time migration reads them to apply a revocation and then removes the fields of this machine's grants). This page describes what versions up to 0.2.18 wrote.

For each grant there is a custom field in the Vaultwarden item. The local grant DB remains authoritative; Vaultwarden is a mirror and a revocation channel.

## Format version (`format: sesa/1`)

Every field written by sesa (grant fields, `sesa_secret_id`, `sesa_inbox`) starts with the line `format: sesa/1`. Parser rules:

- No format line: legacy v0 (written before P2.13), accepted.
- Known major version (`sesa/1`, `sesa/1.x`): read normally.
- Unknown major version (`sesa/2`, anything else): unreadable. It is never treated as a revocation, never rewritten and a warning is logged.
- Unknown keys (for example a human-added `note: ...`) are preserved verbatim when sesa rewrites the field: known keys come first in a fixed order, unknown keys follow in their original order.

## Field name and type

- Name: `agent_<display_name>_<grant id>` (full grant UUID): one field per grant. Deleting the field revokes exactly that grant.
- Type **text**, not hidden: a hidden field would write every change into the password history.
- `display_name` (decided): lowercased, every character outside `[a-z0-9-]` becomes `-`, runs of `-` collapse, leading/trailing `-` are trimmed, maximum length 32; an empty result becomes `agent`. The name part is cosmetic; the UUID after the last `_` and the content identify the grant.
- The agent is named in the value (`agent: <agent uuid>`, `agent_name: <display name>`).
- Fields with the prefix `agent_` are never delivered to agents.
- Legacy name `agent_<display_name>_<agent uuid>` (one field per agent and item, one block per grant, no format line): both names end in a UUID, so the CONTENT decides. A new-format field starts with `format: sesa/1` and contains exactly one `grant:` line equal to the name suffix. A field without a format line is legacy and its suffix is the agent UUID.

## Line format

One `key: value` per line; the first colon separates key and value. The first line is `format: sesa/1`, followed by the keys below (canonical order, as in the example).

```text
format: sesa/1
grant: 7c1e5b0a-4d0f-7c3e-9d4a-2f6e8b1c0a11
agent: 6f1d2c0e-0a7b-4c55-8d0e-1a2b3c4d5e6f
agent_name: Claude Code
reason: Migrate the prod DB to Postgres 17
fields: DB_USER=username, DB_PASS=password
granted: 2026-12-10 14:03 by andre@laptop-av
expires: unlimited
renew: 1h
auth: ed25519
output: masked
command: psql *
confirm: each_use
last_renew: 2026-12-10 15:02
last_access: 2026-12-10 15:01 (claude-code, ~/projects/x)
host: laptop-av
status: active
```

A legacy field holds one block per grant (blocks separated by a blank line, each starting with its `grant:` line):

```text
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
| --- | --- | --- | --- |
| `format` | Format version, always the first line | yes | `sesa/1` |
| `grant` | Grant ID (equals the field name suffix) | yes | `7c1e…` |
| `agent` | Agent UUID | written always (absent in legacy) | `6f1d2c0e-…` |
| `agent_name` | Display name of the agent | written always (absent in legacy) | `Claude Code` |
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

ssh-agent grants (P2.10, [ADR 0012](adr/0012-ssh-agent.md)) are ordinary grants on an SSH-key item: the `fields` line shows the pseudo selector (`fields: SSH_SIGN=ssh.sign`) and a host binding is the command pattern, shown as `command:` (for example `command: ssh-sign *.example.org *`; the signed command string is `ssh-sign <host|-> <hostkey-fingerprint|->`). A grant with `ssh.private_key` or `*` in `fields` also covers signing. The mirror never contains keys or the data to sign.

Time format (decided): `YYYY-MM-DD HH:MM±HH:MM` in the local UTC offset of the writing host (e.g. `2026-12-10 14:03+01:00`), minute precision.

Value details (decided):

- Values are single-line; newlines in `reason` are replaced by spaces. Unknown keys are preserved in order when the field is rewritten.
- `expires`: `unlimited`, `once` (single-use grant, not yet used) or a time.
- `status`: `active`, `revoked`, `expired` or `consumed` (written by the daemon; only `revoked` is also honored when set by a human).
- Grants are independent (several may be active at once, e.g. with different command patterns or output modes), each in its own field. Finished fields (`revoked`, `expired`, `consumed`) are kept for history; only the 5 newest finished fields (by `granted`) of an agent on an item are retained (older ones are removed in the same cipher update).
- Size cap: each field value stays below 4,500 characters (the writer caps at 4,400; Bitwarden limits custom field values to about 5,000 encrypted characters). A long `reason` is truncated with an ellipsis (`…`) in the mirror only; the local database keeps the full text. If it is still too long, `command`, `project` and `fields` are shortened the same way.

## Write behavior

- Written on creation, change, approver edit (sets the `updated` line) and revocation. Revocation sets `status: revoked` in that grant's field or removes the field (`[mirror] on_revoke = "status"|"remove"`, default `status`).
- `last_access` and `last_renew` are written throttled: at most once per renewal interval, to avoid creating a revision per request.
- Migration: when sesa writes for a grant of an agent that still has a legacy field on the item, it writes one new-format field per block of that legacy field (content and unknown keys preserved, `format`, `agent` and `agent_name` added) and removes the legacy field in the same cipher update. Blocks without a readable `grant:` id are dropped.
- A field with an unknown format version is left untouched.

## Reverse direction

Per grant field: if someone sets `status: revoked` or deletes the field, the daemon revokes exactly that grant. Other grants are unaffected. A legacy field is still honored: `status: revoked` in a block or deleting a block revokes that grant, deleting the whole legacy field revokes all grants of that agent on the item. A missing field or block revokes only after a fresh server read confirms it (stale-cache guard, per field). Detection via websocket or sync. A field that is unreadable (garbage or unknown format version) is not treated as a revocation (warning only). Implemented in `sesa_core::grant_field::check_mirror`.

## Conflicts

Before writing, `revisionDate` is checked; if the item has changed, re-read and retry.

## Container line `container:` (C1, [ADR 0031](adr/0031-local-container-callers.md))

`container: image=ghcr.io/acme/app image_id=sha256:... compose_project=shop compose_service=web devcontainer=/home/me/proj` (only the set keys; values percent-escaped: `%`, whitespace and control characters, e.g. a space is `%20`). The caller must run in a container whose attributes match every listed key. Absent = no container restriction. The format version stays `sesa/1`; readers that do not know the key keep it unchanged.

## Confirmation line `confirm:` (I1)

`confirm: each_use` (after `command:`) marks a grant whose every use needs a fresh confirmation by the user, even while the grant is live ([ADR 0020](adr/0020-always-confirm-and-placement-targets.md)). Absent = the normal behaviour. Written only when the flag is set; removed when it is cleared. Editing it in Vaultwarden is picked up on sync like the other lines.

## Item policy field `sesa_policy` (I1)

An item can carry ONE text (not hidden) custom field `sesa_policy`, written by the user through sesa (place dialog, `sesa items policy`, GUI toggle) or edited by hand in Vaultwarden:

```text
format: sesa/1
confirm: always
```

`confirm: always` makes every use of the item (access, run, verify, ssh signature, credential helper, send) need a fresh confirmation although a live grant covers it. `confirm: off` or a missing field is the default; when only the format line is left sesa removes the field. Unknown keys are preserved; an unknown format major version is never rewritten (setting the policy through sesa then fails with a conflict) and is treated as `always` where it has to be read; a garbled `confirm` value also fails closed to `always`. The field is excluded from everything agent-visible like `agent_*` (`read_fields`, `*`, `field:sesa_policy`, `list_items`) and agents cannot set or remove it. The daemon reads it from the synced item, so it follows every item revision without an extra cache.

## Secret field `sesa_secret_id` (P2.7a)

Items that hold agent-created secrets carry ONE text (not hidden) custom field named `sesa_secret_id` ([ADR 0009](adr/0009-agent-created-secrets-and-inbox.md)). It starts with the line `format: sesa/1` (see above; unknown `key: value` lines between it and the first block are preserved) and holds one block per secret, separated by a blank line; the first line of a block is `<secret_id>: <selector>`, followed by `key: value` lines. It never contains values and is never delivered to agents (`read_fields`, `*` and the selector `field:sesa_secret_id` skip/refuse it, like `agent_*`).

```text
format: sesa/1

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
| --- | --- |
| `<secret_id>: <selector>` | UUID v7 and the selector of the field holding the value (`password`, `username`, `totp`, `notes`, `field:<name>`) |
| `created` | `<time> by <agent display name>` (time format as above) |
| `purpose` | purpose given by the agent, single line |
| `origin` | `generated`, `captured` or `agent-supplied (seen by model)` |

Parse rules: lenient. Blocks whose first line is not `<uuid>: <selector>` are ignored; unknown keys are preserved in order and rewritten; values are single-line (control characters become spaces); several occurrences of an id keep the first. Rendering then parsing is the identity (roundtrip tests in `sesa_core::secret`). The daemon builds its index from these lines; deleting a line (or the field) in Vaultwarden makes the secret `unknown_secret` and its grants unusable. Moving a block to another item (placing, or by hand) moves the secret. Reserved names that agents cannot set: `agent_*`, `sesa_secret_id`, `sesa_inbox`.

## Inbox field `sesa_inbox` (P2.7a)

Inbox ciphers (folder `sesa inbox` in the personal vault of the inbox account) carry the text field `sesa_inbox` with provenance and proposal; no values. Lines `key: value`:

```text
format: sesa/1
kind: new
secret: 019b3c52-7a10-7c3e-9d4a-2f6e8b1c0a11
agent: 6f1d2c0e-0a7b-4c55-8d0e-1a2b3c4d5e6f
agent_name: claude-code
field: password
hint_org: Network
hint_collections: Switches | Lab
hint_folder: infra
```

For `kind: existing` the cipher is a secure note whose hidden field `value` holds the staged value, and the lines `target_account`, `target_item` (item reference) and `target_field` (selector) name the field that is overwritten when an approver places the entry; the `sesa_secret_id` selector of the staged secret is `field:value` until then. Keys: `kind` (`new`|`existing`), `secret`, `agent`, `agent_name`, `field`, `target_account`, `target_item`, `target_field`, `hint_account`, `hint_org`, `hint_collections` (names separated by ` | `), `hint_folder`. Unknown keys are preserved when the field is rewritten; an unknown format major version makes the field unreadable (not an inbox entry). Parsing requires `kind` and `secret`; otherwise the cipher is not an inbox entry. Placing removes the field (new item) or deletes the cipher (existing target); the entry status is `inbox` while the field exists.

Limits (`sesa_core::secret`): value 16 KiB, name/username/URI/field name 256 bytes, custom field value 4 KiB, notes 8 KiB, 10 URIs, 20 custom fields, 50 secret blocks per field, 32 KiB of proposed data per item. TOTP seeds: base32 (A-Z, 2-7, spaces and padding ignored, at least 16 characters) or `otpauth://totp/...?secret=<base32>`.

## Missing write permissions

For read-only org items the grant keeps working locally; the GUI warns "not mirrored to Vaultwarden". Optionally an org event (variant 4, see [Backends](vaultwarden-backends.md)).

Compare-only grants (kind `verify`, A1, [ADR 0019](adr/0019-verify-and-secret-ids.md)) are never mirrored: no grant field is written for them.
