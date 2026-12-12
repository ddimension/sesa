# secret-service (project name `sesa`)

Approval-based access for AI agents to individual Vaultwarden items/fields (ssh-agent style, Rust + Tauri v2, GPLv3).
Concept: `docs/concept.md`, architecture: `docs/architecture.md`, decisions: `docs/adr/`.

## Storage rules

- Code, docs, configuration, notes and test data live only in this folder (`this repository`).
- Exceptions:
  - Builds, build cache and release artifacts: `/vol/release/sesa` (`cache/target`, `cache/sccache`, `cache/pnpm-store`, `<version>/<platform>/`, symlink `latest`).
  - Installed binaries: `~/bin` (only via `scripts/install.sh`).
- No `target/` inside the project folder. Clean up after every build (incremental dirs, stale artifacts, keep the last 5 versions) while reusing the cache.

## Language

- **Everything in English:** code, identifiers, comments, log/CLI messages, scripts, docs, ADRs, changelog.
- Conversation with the user may be German; repository content is English.

## Way of working

- Implement only after explicit approval by the user (per phase/package). Confirming a plan dialog alone is not approval.
- Implementation via sub-agents on a cheaper model (`model: sonnet`), small packages with detailed briefs; the main session reviews results (diff, `cargo test`, `cargo clippy`).
- **Docs are mandatory:** every change updates the affected docs in the same package (`README.md`, `docs/**`, `CHANGELOG.md`). New architecture decisions as ADR (`docs/adr/NNNN-title.md`).
- No commits/pushes unless asked. No deployments.
- Never put secrets in logs, tests, docs or agent context; the test environment uses dummy data only.
- Sandboxed shells cannot reach host `localhost`; use `scripts/hostnet-run.sh` / `testenv/lib.sh` (`hcurl`) for the test environment.
