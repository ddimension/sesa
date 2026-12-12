# ADR 0002: GPLv3 and the Bitwarden SDK

Status: accepted

## Context

The Bitwarden SDK brings the complete crypto (incl. account encryption v2) but is licensed under GPLv3.

## Decision

sesa is licensed under GPL-3.0-or-later (decided by the user; `LICENSE` holds the GPLv3 text, which also covers "or later"); the SDK is the main backend (`backend-sdk`).

## Consequences

- No own crypto code needed that would break with v2.
- The SDK API is internal and unstable: pin the version, encapsulate access.
- Check license compatibility of dependencies with `cargo-deny`/`cargo-about` (open).
- Note: "GPLv3-only" in connection with Vaultwarden/SDK still needs legal review (open).
