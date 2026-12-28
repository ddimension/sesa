# ADR 0019: Compare without reveal, stable secret ids, picker for missing items, scope as warning

Status: accepted (A1)

## Context

Agents often only need to know whether a deployed configuration still carries the vault value (drift), which today requires a read grant and puts the value into a process the agent controls. Agents also search again and again for items they resolved before, a vanished or renamed item ends in an opaque `not_found`, and the per-agent switch `restrict_requests_to_scope` (ADR 0011) rejects requests the user might gladly approve.

## Decision

### verify_secret (compare without reveal)

- MCP tool `verify_secret { item | secret_id | grant, field, candidate, reason }` and `sesa verify`. The answer is `match` or `no_match` only (errors carry reason codes); never the value, a length, a prefix or a position.
- **Candidate sources** (exactly one): `file` (a path inside the agent's project, same confinement as `create_secret value_file`, read by the sesa client, never by the model; at most 16 KiB, with `extract` up to 256 KiB; attachments up to the attachment limit), `command` (stdout of a command; the approver approves the COMMAND like a capture-only run, P2.7c), `literal` (allowed, flagged `agent-supplied` in the approval and the audit log because it went through the model). `sesa verify` additionally reads stdin; its `--candidate-file` is confined to the project root exactly like the MCP one (`SESA_PROJECT`, else the git root of the working directory), because verify is an agent-role request and agents call the CLI from their shell.
- **Extract** modes: `whole` (default; one trailing newline is trimmed), `env:KEY` (dotenv / `KEY=value` lines, quotes handled), `json:<pointer>`, `yaml:<dotted path>`, `regex:<pattern with exactly one capture group>`. Extraction runs in the client; errors never contain the input.
- **Authorisation.** A live secret grant that covers the field also covers verify (no new approval). Otherwise the approver sees a request with the label "compare only - the value is not revealed" (`AccessMode::Verify`). Approving it creates a grant of the new kind `GrantKind::Verify`: bound to the item, never serving reads or exec runs (`kind_serves` in `Policy::evaluate`), never usable as a handle for `run_with_secrets`, not mirrored to the vault. A `once` grant is consumed by one compare.
- **Rate limit.** `[policy] verify_max_per_hour` (1..100, default 10) per agent, item and field in a one hour window (in memory; a daemon restart resets it). Above the limit a covered request becomes a fresh approval with the reason `many_compares` and a warning, because repeated compares are an oracle. Approving it clears the counter.
- **Constant time.** Both sides are hashed with HMAC-SHA256 under a random per-process key and the 32 byte tags are compared with `subtle::ConstantTimeEq`. Length and the position of the first difference do not influence the time and the tags are useless outside the process. Attachments use the same path over their bytes (equivalent to comparing SHA-256 digests). An empty candidate is an error.
- **Audit.** `secret_verified` with outcome `match`/`no_match`/`error`, field selector, source kind, item and agent; never a value. The mirror's `last_access` is updated for secret grants as for reads (throttled as today).

### Stable secret ids

- Every response about an item carries `secret_id`: agent-created items return their existing `sesa_secret_id` (bare UUID); other items return `vw://<instance>/<account>/<item-uuid>`. **Deviation from the brief:** the reference has no scope segment, because the scope (vault, organization, collection) changes when an item is moved, whereas the item UUID does not. The resolver already accepts this form in every `item` parameter; a bare agent secret UUID and `secret:<uuid>` are accepted too.
- MCP results and the CLI (`sesa: remember secret_id ...` on stderr) add a one-line hint "remember: secret_id ... (grant_id ...) for \<reason>". The daemon stores nothing for this: the agent keeps the id in its own notes (rule 21 of the MCP instructions).
- A stale or unknown id is not an opaque error: it opens the picker (below) with `stale_id` set, and the result tells the agent that the remembered id is no longer valid, the user picked a replacement, and it should update its notes.

### Picker when an item is not found

An unresolvable `item` (name, `uri:` term, stale id) creates a `PickItem` approval with `not_found = <term>` instead of returning `not_found`. The search is prefilled with the term (host for `uri:`), the full picker is offered (tree, filters, field names and types only), and the approver picks the item and adjusts the mapping as in the existing pick flow. The agent gets the access result plus the chosen `secret_id`. Deny or timeout gives `not_found` with the message "item X was not found and ...". `uri:` terms are echoed as the host only. Not-found items in non-interactive paths (credential helpers, `--no-wait` callers see `access_pending`) keep their previous behaviour: the credential helpers still answer "not found" at once.

Limitations: a multi-part request does not get the picker (the call fails with `not_found` naming the part); `verify_secret` with an unknown item returns `not_found` with the hint to use `request_access` with the same item (the picker then runs and returns the secret_id).

### Search scope becomes a warning

`restrict_requests_to_scope` (name kept for compatibility, meaning "warn when outside scope", default off) no longer rejects anything. A request for an item outside the scope (by name, id, `uri:`, send, ...) becomes an approval with `outside_scope = true`; the approver sees a prominent warning and may approve anyway. Grants are unaffected. In the picker, items inside the scope come first; the others are behind the toggle "show items outside the search scope" with a warning badge (`ListedItem.outside_scope`, only set when the switch is on). `list_items` stays strictly scope-only (no scope = no search). With the switch off nothing is flagged.

## Protocol (additive, version stays 2)

`VerifySecret` (agent role) and `Verified { result, grant_id, item_name, secret_id }`; `AccessGranted.secret_id`, `GrantedPart.secret_id`, `GrantHandle.secret_id`, `SearchHit.secret_id`; `AccessMode::Verify`, `GrantKind::Verify`, `ApprovalReason::ManyCompares`, `AuditKind::SecretVerified`; `PendingKind::Access { outside_scope, verify }`, `PendingKind::PickItem { not_found, stale_id }`, `PendingKind::Send { outside_scope }`, `PendingPart.outside_scope`, `ListedItem.outside_scope`; `[policy] verify_max_per_hour`. All new fields are optional and skipped when empty.

## Consequences

- The verify oracle is bounded by approval and rate limit but not removed: an agent that may compare a field many times (with approvals) can guess low-entropy values. See the threat model.
- A compare-only grant is visible in the grant list as kind `verify`.
- New dependencies: `subtle` (sesad) and `serde_yaml` 0.9 (sesa-client; deprecated upstream but maintained enough for read-only parsing of a bounded input; replace when a maintained successor is chosen; since 2026-12-28 its fork `serde_yaml_ng` 0.10).
- The scope switch no longer protects against an approver approving too fast; the warning is the control.

## Alternatives rejected

- Server-side handle store for secret ids: state to keep in sync and lose; the vault UUID is already stable.
- Reusing secret grants for compare-only approvals: an approval labelled "not revealed" could then serve reads.
- A plain `==` or a length-first compare: leaks length and prefix through timing.
- A scope segment in `secret_id`: breaks when an item moves between vaults/collections.
