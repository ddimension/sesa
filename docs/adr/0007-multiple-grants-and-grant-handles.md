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
