# ADR 0007: Multiple independent grants and grant handles

Status: accepted (P2.6b)

## Context

One active grant per agent and item (merged on every approval) made it impossible to hold e.g. a broad masked grant and a narrow command-bound grant side by side, and agents had to repeat item and mapping on every call. Agents also often do not know which vault item holds a secret.

## Decision

- Approval creates a new grant. The approver may instead extend an existing grant of the same agent and item (`extend_grant`).
- A request is allowed iff one grant covers everything. Several matches: most specific wins (command pattern over none, more literal pattern characters, fewer mapped fields, more restrictive output mode, newest). Not-covered reasons follow the best partial match.
- The grant id is a handle. `access{grant}` uses exactly that grant after checking ownership (foreign = `unknown_grant`), status, expiry, lease, bindings and command; failures are machine-readable (`grant_rejected`). Agents remember only the id.
- Item-less requests carry targets and a hint; the approver picks item and mapping; the daemon validates both.
- The mirror keeps one field per agent and item with one block per grant; revoking or deleting a block revokes that grant, deleting the field revokes all.

## Consequences

Finer, safer grants and fewer prompts; more grants to review (hence `grants duplicate`, `extend`). Handle reuse adds no authority beyond the agent's own authenticated session (see threat model). Protocol stays v2 (additive fields). The merge behaviour of earlier versions is gone except via `extend_grant`.

## Addendum (P2.13): one mirror field per grant, format version

The one-field-per-agent layout with blocks proved awkward: a single edit window per agent, a growing value (Bitwarden limits custom field values to about 5,000 encrypted characters) and a deletion that could not be told apart from a rewrite. Now:

- ONE text field per grant, named `agent_<display_name>_<grant uuid>`. The agent is named in the value (`agent: <agent uuid>`, `agent_name`). Deleting the field revokes exactly that grant; `status: revoked` still works; the "missing field, confirm by a fresh server read" guard applies per field.
- The legacy name `agent_<display_name>_<agent uuid>` also ends in a UUID, so the content decides: new fields start with `format: sesa/1` and hold exactly one `grant:` line equal to the name suffix; without a format line the field is legacy v0 (possibly multi-block, suffix = agent id). Legacy fields are still read (deleting one revokes all its grants) and migrated on the next write for that agent: one field per grant, the legacy field removed in the same cipher update (`VaultBackend::write_agent_fields`).
- Every sesa-written field (also `sesa_secret_id`, `sesa_inbox`) starts with `format: sesa/1`. Missing = v0 (accepted); unknown major version = unreadable (never a revocation, never rewritten, warning); unknown keys are preserved verbatim after the known keys.
- Fields stay below 4,500 characters (writer cap 4,400): a long `reason` is truncated with an ellipsis in the mirror only. At most 5 finished grant fields per agent and item are kept.

Format details: [grant-field-format.md](../grant-field-format.md).
