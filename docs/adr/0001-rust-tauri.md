# ADR 0001: Rust and Tauri v2

Status: accepted

## Context

Daemon, CLI and GUI must be cross-platform, memory-safe and usable with the Bitwarden SDK (Rust).

## Decision

Rust for all components; Tauri v2 for the GUI, web UI from the same frontend.

## Consequences

- Direct use of the Rust SDK, zeroize/secrecy available.
- Frontend toolchain (Node/pnpm) only needed for GUI/web.
