# ADR 0005: Build output under /vol/release/sesa

Status: accepted

## Context

The project folder must stay free of build artifacts; the cache must be preserved between builds.

## Decision

Target, sccache and pnpm store under `/vol/release/sesa/cache`, release artifacts under `/vol/release/sesa/<version>/<platform>/` with a `latest` symlink. Installation to `~/bin` only via `scripts/install.sh`. The last 5 versions are kept.

## Consequences

- No `target/` in the project (`.gitignore`).
- Scripts control paths via `SESA_RELEASE_ROOT`.
- Details: [operations.md](../operations.md).
