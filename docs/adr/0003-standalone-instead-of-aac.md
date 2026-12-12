# ADR 0003: Standalone instead of Bitwarden Agent Access (aac)

Status: accepted

## Context

aac is "early preview", protocol without a version field, one account, login fields only, approval only in the terminal, no field selector, CLA with copyright assignment for contributions.

## Decision

sesa is built standalone. Optionally in phase 4: crate `sesa-aac` with `ap-client`, a pinned revision and its own relay.

## Consequences

- Approval model, field selection, multiple accounts and visibility in the vault can be implemented.
- More effort compared to a plugin/fork.
- Ideas are adopted (`run --env`, PSK pairing with Noise NNpsk2, audit events).
