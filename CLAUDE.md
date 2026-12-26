# secret-service (project name `sesa`)

Approval-based access for AI agents to individual Vaultwarden items/fields (ssh-agent style, Rust + Tauri v2, GPLv3).
Concept: `docs/concept.md`, architecture: `docs/architecture.md`, decisions: `docs/adr/`.
Current status, open decisions and next candidates: `docs/roadmap.md` (section "Resume here"); keep it updated after every package.

## Storage rules

- Code, docs, configuration, notes and test data live only in this folder (this repository).
- Exceptions:
  - Builds, build cache and release artifacts: `/vol/release/sesa` (`cache/target`, `cache/sccache`, `cache/pnpm-store`, `<version>/<platform>/`, symlink `latest`).
  - Installed binaries: `~/bin` (only via `scripts/install.sh`).
- No `target/` inside the project folder. Run `scripts/clean.sh` after every build: it bounds `cache/target` (30 GB) and `cache/target-gui` (15 GB) by age and size, keeps `incremental/` for cache hits (entries older than 7 days are removed, and each `incremental/` directory is bounded to 10 GB, oldest session dirs first, never entries younger than 60 minutes) and keeps the last 5 versions.
- Build tools (sccache, mold, cargo-sweep, cargo-nextest) live in `/vol/release/sesa/cache/tools` (`scripts/tools.sh`); `scripts/env.sh` enables them when present. Tests: `scripts/test.sh` (nextest + doctests, falls back to `cargo test`).

## Language

- **Everything in English:** code, identifiers, comments, log/CLI messages, scripts, docs, ADRs, changelog.
- Conversation with the user may be German; repository content is English.

## Way of working

- Implement only after explicit approval by the user (per phase/package). Confirming a plan dialog alone is not approval.
- Implementation via sub-agents on a cheaper model (`model: sonnet`), small packages with detailed briefs; the main session reviews results (diff, `cargo test`, `cargo clippy`).
- **Docs are mandatory:** every change updates the affected docs in the same package (`README.md`, `docs/**`, `CHANGELOG.md`). New architecture decisions as ADR (`docs/adr/NNNN-title.md`).
- No commits/pushes unless asked. No deployments.
- **Review before every commit:** before each commit (also release bumps and one-line fixes) review the complete staged diff (`git diff --cached`): correctness, docs and `CHANGELOG.md` in step, no secrets, version files consistent, lockfiles change only what they should. Tell the user what the review checked and found; commit only after that.
- Never put secrets in logs, tests, docs or agent context; the test environment uses dummy data only.
- Sandboxed shells cannot reach host `localhost`; use `scripts/hostnet-run.sh` / `testenv/lib.sh` (`hcurl`) for the test environment.

## Credentials via sesa

- `GitHub token sesa APT dispatch` (sesa item): token that lets the sesa release workflow trigger the APT import in `ddimension/debian_repository`. The same value is the GitHub Actions secret `APT_REPO_DISPATCH_TOKEN` in `ddimension/sesa`; rotate both together. Not needed locally.
