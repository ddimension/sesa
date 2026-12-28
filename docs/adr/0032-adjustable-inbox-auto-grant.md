# ADR 0032: Adjustable automatic grant of agent-created secrets (I2)

Status: accepted (I2); amends [ADR 0009](0009-agent-created-secrets-and-inbox.md); builds on [ADR 0024](0024-guarded-configuration-changes.md), [ADR 0025](0025-settings-editor-schema.md) and [ADR 0031](0031-local-container-callers.md)

## Context

[ADR 0009](0009-agent-created-secrets-and-inbox.md) gives the creating agent an automatic grant: unlimited, masked, without bindings, following the secret. Placing never touched it and only discard revoked it. For a proposal against an EXISTING item the grant targets the real field of the real item, so after the approver placed the value the agent kept unlimited access to a production field. The place dialog did not show the grant at all, and the grant carried none of the bindings (project, remote host, container) that the approval dialog would have offered for the same caller.

## Decision

- **Setting `[inbox] auto_grant`** (`unlimited` default, `until_placed`, `off`):
  - `unlimited`: as before (grant stays after placement), now with bindings.
  - `until_placed`: the grant is created; placing revokes it unless the approver explicitly keeps it in the place dialog. Discard revokes as before.
  - `off`: no automatic grant. `create_secret` (IPC `secret_created`, CLI, MCP) returns the `secret_id`, no `grant_id` and a `hint` ("request access with the secret id"); every use goes through the normal approval. MCP texts and [agent-rules](../integration/agent-rules.md) tell agents to request access with the `secret_id` they got and never to search again, also in the other modes (access may end at placement).
- **Setting `[inbox] existing_item_grant_expiry`** (`1m`..`30d`, default `1d`): the expiry preselected in the place dialog (and used by `sesa inbox place` without flags) for proposals against existing items.
- **Both are guarded** ([ADR 0024](0024-guarded-configuration-changes.md)): loosening `off` -> `until_placed` -> `unlimited`, or a longer expiry, is held until an approver confirms; tightening applies at once. Both appear in the G1 schema, so the GUI settings page and `sesa config` edit them.
- **Bindings are inherited.** The automatic grant gets the bindings the approval dialog suggests for the caller: the container (local, inspected caller: compose service, else devcontainer folder, else image without tag; `ContainerInfo::suggested_binding`), the relay host of a remote caller (`new_bindings`, same code as `decide`) and the project root of the agent (`Agent.project`, else its `cwd_prefix`). The helper is `broker::suggested_bindings`; no second implementation. Nothing derivable = no bindings (as before). Bindings the agent itself has from pairing apply anyway.
- **The approver adjusts the grant while placing.** `Placement.auto_grant` (`AutoGrantAdjust { keep, expires_in, confirm_each_use }`, additive, absent = behaviour per `auto_grant`: `unlimited` leaves the grant, `until_placed` revokes it). `keep = false` revokes; `keep = true` sets the expiry (`expires_in` counted from now, `unlimited` = never, absent = unchanged; `once` is refused) and `confirm_each_use`. It is validated before anything is written (`[policy]` duration limits apply to finite expiries) and applied only AFTER a successful placement, so a failed placement leaves the grant untouched. Only grants made by sesa for that secret (`granted_by` = the automatic grant) are changed; a grant an approver created later is not touched. Effects: store, event `grant_changed`, mirror job (cause `updated` or `changed`), audit `grant_updated` / `grant_revoked` with detail `adjusted at placement` (no values).
- **`InboxList` shows the grant.** `InboxEntry.auto_grant` (`AutoGrantInfo`: grant id, status, `expires_at`, `confirm_each_use`, output mode, bindings and a one-line summary) and `auto_grant_setting` (mode and the configured expiry in seconds) are additive optional fields (serde default / skip); older clients ignore them. `Response::SecretCreated.grant_id` becomes optional and gains `hint` (additive; protocol stays v2).
- **Place dialogs.** Section "Agent access" in the single and the bulk place dialog: Keep / Revoke; with Keep an expiry (never, 1h, 8h, 1d, 7d, 30d and the configured value) and "Confirm each use"; the bindings are shown read-only. Preselection: new item per setting (`unlimited`: keep, never; `until_placed`: revoke); existing item: keep with `existing_item_grant_expiry`. The bulk dialog applies one choice to all selected entries and shows the per-entry preselection as a hint when it is mixed; entries without a grant are not affected. With `off` the section says "No automatic grant (setting auto_grant = off)".
- **CLI.** `sesa inbox place --grant keep|revoke --grant-expires DUR|never --grant-confirm` (also with `--all/--filter`); without these flags an existing-item proposal keeps its grant with `existing_item_grant_expiry` (the CLI mirrors the dialog preselection), a new item is left to the setting. `sesa inbox list|show` show the grant (expiry, confirm each use, bindings).

## Alternatives rejected

- **Always revoke at placement:** breaks the common flow (agent creates a password, the user places it, the agent keeps deploying with it) and the stable `secret_id` handle of [ADR 0009](0009-agent-created-secrets-and-inbox.md).
- **A grant adjustment as a separate request after placing:** two steps for the approver, a window with the unlimited grant, and a failed second step leaves the old state unnoticed.
- **Applying the adjustment before placing:** a failed placement (conflict, locked account) would already have changed the agent's access.
- **Revoking every grant with the `secret_id` at placement:** would also remove grants an approver created deliberately in the meantime.
- **A second bindings helper in the daemon:** the suggestions of the approval dialog and the grant would drift apart.

## Consequences

The default (`unlimited`) keeps today's behaviour except that the grant is now bound to the creating caller, and the approver can always see and limit it. Users who want agents to lose access at placement set `until_placed`; users who want every use approved set `off`. The residual risk in the [threat model](../security/threat-model.md) (unlimited masked grant on a real production field after placing) is reduced to what the approver chose or the setting allows. Costs: one more section in the place dialogs, two more guarded keys, a changed meaning of an absent `grant_id` in `secret_created`.
