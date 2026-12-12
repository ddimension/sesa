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

## Missing write permissions

For read-only org items the grant keeps working locally; the GUI warns "not mirrored to Vaultwarden". Optionally an org event (variant 4, see [Backends](vaultwarden-backends.md)).
