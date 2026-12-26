# ADR 0004: Grant mirror in the Vaultwarden item

Status: superseded by [ADR 0039](0039-signed-local-grant-store.md) (the mirror was removed; grants are stored locally and signed)

## Context

Approvals must be visible in the vault and revocable there.

## Decision

One custom field of type text `agent_<display_name>_<uuid>` per agent and item (since P2.13 one field per grant, see the addendum in [ADR 0007](0007-multiple-grants-and-grant-handles.md)) (one `key: value` per line). The local grant DB remains authoritative; the field is a mirror and a revocation channel. Type text instead of hidden, to avoid filling the password history.

## Consequences

- Write access to items is required; with missing permissions only a local grant with a warning.
- Throttled writing of `last_access`/`last_renew`; conflict handling via `revisionDate`.
- Details: [grant-field-format.md](../grant-field-format.md).
