# ADR 0011: Per-agent search scope and `list_items`

Status: accepted (P2.13)

## Context

Agents could only name an item they already knew, or ask without an item and let the user pick. Agents that work on a task (for example "configure the core switches") need to find the right item themselves, but must not see the whole vault. At the same time the user wants to keep approving every access.

## Decision

- **Scope per agent.** A scope is a list of entries, freely mixed: instance (all accounts on it), account, personal vault of an account, organization, collection, folder, single item. It is stored locally in the `sesad` database as part of the agent record (`Agent.scope`, `#[serde(default)]`; the record is JSON, so no SQL schema change was necessary), never in Vaultwarden. Entries store ids (instance/account ids, org/collection/folder/item UUIDs); names are resolved when displayed, so renames follow.
- **Recursive by name.** Folders and collections are flat in Vaultwarden; nesting is a naming convention with `/`. A folder/collection entry covers the entry itself and every folder/collection of the same account/organization whose *current* name starts with `<current name of the entry>/` (so `Infra` does not cover `Infrastructure`). The option `this_level_only` per entry limits it to the entry itself. The rule is evaluated at every query (`sesa_core::scope`), so new sub-levels are included without any edit. Items in several matching collections appear once. Only what the user's own account can see is ever covered (admin-merged collections included).
- **No scope = no search.** `list_items` fails with "no search scope assigned; ask the user to assign one, or request access without an item so the user picks it". The item-less request flow is unchanged.
- **`list_items` returns metadata only:** item name, type, path (instance > account > vault or organization > collection(s) or folder), names of non-empty fields (never `agent_*` / `sesa_*`), attachment names and sizes, an `item_ref` for `request_access`. URIs only as host and only with the per-agent option `show_uri_hosts` (default off). Never notes, never values, never full URIs. Query is fuzzy/substring over the name (and the host when enabled); filters `type` and `path`; paging with `limit` (default 50, max 200) and `cursor`. Every call is audited (`items_listed`: query, filters, count; no item names).
- **`restrict_requests_to_scope` (per agent, default off).** When on, access requests for items outside the scope (by item, by `secret:` id, by grant handle, and item-less picks by the approver) are denied immediately with a clear reason; item-less requests of an agent with the switch on and an empty scope are denied at once; the approval pickers (GUI, CLI) offer only in-scope items for that agent. Without the switch the scope only limits what the agent can *see*; the approval remains the control for access.
- **Setting the scope.** Approver-only protocol requests (`scope_catalog`, `scope_preview`, `scope_resolve`, `set_agent_scope`); `sesa agents scope list|add|remove|clear`, `sesa agents set`; the Agents page "Search scope" editor. Pairing: the agent may propose a scope (`sesa pair --scope ENTRY`, additive field `PairStart.scope`); the approver accepts or edits it in the pairing view (`Decide.scope`; `sesa decide/approve --scope/--no-scope`).
- **Protocol (additive, version stays 2):** `SearchItems` (agent role), `ScopeCatalog`, `ScopePreview`, `ScopeResolve`, `SetAgentScope`, `ListItems.scope_of`, `PairStart.scope`, `Decide.scope`, `AgentInfo.scope/show_uri_hosts/restrict_requests`, `PendingKind::Pairing.proposed_scope/proposed_unresolved`; audit kinds `items_listed`, `scope_changed`; `VaultBackend::list_item_meta`.

## Consequences

- The agent learns names, paths and field names of in-scope items (threat model: metadata exposure). The scope is the user's explicit decision and defaults to none.
- Resolution of names needs an unlocked account; entries of locked accounts show ids and are not evaluated until unlock (they cover nothing while locked; `list_items` only lists unlocked accounts).
- Evaluating a scope reads the decrypted item cache of the account (no network). The cost is linear in the number of items per query.

## Alternatives rejected

- Storing the scope in Vaultwarden fields: leaks the scope to the server and other clients and would reuse the `agent_*` mirror for something it is not meant for.
- Names instead of ids in entries: a rename would silently change what an agent sees.
- Scope enforcement by default (`restrict_requests_to_scope` on): breaks the existing item-less flow; it is an opt-in tightening.

## Amendment (A1, [ADR 0019](0019-verify-and-secret-ids.md)): the restrict switch is a warning

`restrict_requests_to_scope` keeps its name in the configuration and the protocol, but its meaning changed from "deny" to "warn when outside scope" (still default off). Requests for items outside the scope are no longer rejected (not by name, id, grant handle, `uri:` or the approver's pick). The approval carries `outside_scope = true` and shows a prominent warning; the approver may approve anyway. Grants are unaffected. The picker lists in-scope items first and hides the others behind "show items outside the search scope" (warning badge). `list_items` stays strictly scope-only. The first bullet of "Alternatives rejected" still holds for the default. Reason: a hard denial blocked legitimate requests the user was happy to approve and gave no way to continue.
