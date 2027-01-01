# secret-service (project name `sesa`)

Approval-based access for AI agents to individual Vaultwarden items/fields (ssh-agent style, Rust + Tauri v2, GPLv3).
Concept: `docs/concept.md`, architecture: `docs/architecture.md`, decisions: `docs/adr/`.
Current status, open decisions and next candidates: `docs/roadmap.md` (section "Resume here"); keep it updated after every package.

## Storage rules

- Code, docs, configuration, notes and test data live only in this folder (this repository). No files are used outside this folder and the build environment below.
- **No memories outside the project:** persistent notes, decisions and working rules go into this file, `docs/roadmap.md` (state, decisions) or, for private data that must not reach the public repository (host names, addresses, personal setup), `CLAUDE.local.md` in the main checkout (git-ignored). Never into an agent's own memory store.
- Exceptions:
  - Builds, build cache and release artifacts: `/vol/release/sesa` (`cache/target`, `cache/sccache`, `cache/pnpm-store`, `<version>/<platform>/`, symlink `latest`).
  - Installed binaries: `~/bin` (only via `scripts/install.sh`).
- No `target/` inside the project folder. Run `scripts/clean.sh` after every build: it bounds `cache/target` (30 GB) and `cache/target-gui` (15 GB) by age and size, keeps `incremental/` for cache hits (entries older than 7 days are removed, and each `incremental/` directory is bounded to 10 GB, oldest session dirs first, never entries younger than 60 minutes) and keeps the last 5 versions.
- Build tools (sccache, mold, cargo-nextest) live in `/vol/release/sesa/cache/tools` (`scripts/tools.sh`); `scripts/env.sh` enables them when present. Tests: `scripts/test.sh` (nextest + doctests, falls back to `cargo test`).

## Language

- **Everything in American English** (behavior, canceled, labeled, normalize): code, identifiers, comments, log/CLI messages, scripts, docs, ADRs, changelog. Names that are already stored or sent over a protocol keep their spelling. Applies to new and changed text; existing text is not rewritten just for spelling.
- Conversation with the user may be German; repository content is English.
- **Comments: compact, WHY only.** State the reason, constraint, invariant or security consequence that the code cannot show, normally in one line; no narration of the code, no history, no section banners.

## Rust code style

- **Suppressions** always carry a `reason` and sit on the smallest item; prefer `#[expect(...)]` over `#[allow(...)]`, so that a suppression that is no longer needed shows up.
- **`unsafe`** only where std offers no safe way (mlock, pty, prctl, peer credentials, Win32), each with a `reason` on the smallest item.
- **`Debug` on types that can hold secrets** is written by hand, omits those fields and ends with `finish_non_exhaustive()`.
- No `unwrap`/`expect`/`panic!`/`todo!`/`dbg!` in non-test code where an error can be returned; no wildcard or enum glob imports.
- **Dependencies:** the latest version; an older one only with a comment that names the reason. A new crate needs a clear advantage over std or a crate already in the tree. Dependency tables stay sorted. The same goes for npm packages, container images and GitHub Actions.
- **Formatting** follows `.rustfmt.toml` (`cargo fmt`; the GUI crate and the spike are their own workspaces, run it there too). Tests that read source text must not depend on line breaks.
- **Markdown** follows `.markdownlint-cli2.jsonc` (`npx markdownlint-cli2`): write `\<host>` or a code span for placeholders, otherwise GitHub hides them, and `\|` for a pipe inside a table cell.
- **Lints:** `[workspace.lints]` and `.clippy.toml` (clippy `pedantic` + `cargo` + stricter picks, [ADR 0044](docs/adr/0044-lint-rules.md)); `crates/sesa-gui/Cargo.toml` carries a copy of the tables, change both together. Check lint fixes for Linux and Windows (`scripts/check-windows.sh --clippy`, also with `--gui`). markdownlint is introduced as its own package.

## Way of working

- Implement only after explicit approval by the user (per phase/package). Confirming a plan dialog alone is not approval.
- Implementation via sub-agents on a cheaper model (`model: sonnet`), small packages with detailed briefs; the main session reviews results (diff, `cargo test`, `cargo clippy`).
- **Docs are mandatory on every commit:** each commit updates the docs it affects (`README.md`, `docs/**`, `CHANGELOG.md`, `docs/roadmap.md` "Resume here"); a commit without the matching doc update is not made. New architecture decisions as ADR (`docs/adr/NNNN-title.md`).
- No commits/pushes unless asked. No deployments.
- Once the user has agreed a queue of packages, run them back to back without asking per package; report briefly per finished package. New features or decisions outside the queue still need approval.
- **Releases are built by CI only:** bump the version (all version files, `scripts/check-version.sh`), changelog and roadmap, commit, push to `main`, then watch CI, the GitHub release and the APT index. No local release builds; local checks for code packages stay.
- **Review before every commit:** before each commit (also release bumps and one-line fixes) review the complete staged diff (`git diff --cached`): correctness, docs and `CHANGELOG.md` in step (rule above), no secrets, version files consistent, lockfiles change only what they should. Tell the user what the review checked and found; commit only after that.
- Never put secrets in logs, tests, docs or agent context; the test environment uses dummy data only.
- Sandboxed shells cannot reach host `localhost`; use `scripts/hostnet-run.sh` / `testenv/lib.sh` (`hcurl`) for the test environment.

## Credentials via sesa

- `GitHub token sesa APT dispatch` (sesa item): token that lets the sesa release workflow trigger the APT import in `ddimension/debian_repository`. The same value is the GitHub Actions secret `APT_REPO_DISPATCH_TOKEN` in `ddimension/sesa`; rotate both together. Not needed locally.
- `sesa macOS code signing certificate` (password of the PKCS#12) and `sesa macOS code signing P12` (hidden field `p12_base64`: PKCS#12 with key and certificate, base64): the self-signed macOS code-signing certificate (ADR 0048, M2; public certificate `contrib/macos/sesa-codesign.pem`, valid until 2036-12-29). The same values are the GitHub Actions secrets `MACOS_SIGNING_P12` and `MACOS_SIGNING_P12_PASSWORD` in `ddimension/sesa`; rotate all together. Not needed locally (CI signs).
- `sesa macOS TEST code signing certificate` and `sesa macOS TEST code signing P12` (same layout): the separate test certificate that signs only CI test builds (sesad does not trust it by default; a test Mac sets `[approver] macos_gui_requirement`). Public certificate `contrib/macos/sesa-codesign-test.pem`, valid until 2029-12-31; GitHub Actions secrets `MACOS_TEST_SIGNING_P12` and `MACOS_TEST_SIGNING_P12_PASSWORD`; rotate all together.
- `sesa updater signing key` (password) and `sesa updater signing private key 2026-12-28` (private key, key id `07113D08607C2622`; the older `sesa updater signing private key` does not match the password and is obsolete): Tauri updater minisign key; same values as the GitHub Actions secrets `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` / `TAURI_SIGNING_PRIVATE_KEY` in `ddimension/sesa`; rotate together. A new key pair needs the new `pubkey` in `crates/sesa-gui/tauri.conf.json`, and installed clients then reject updates signed with it (ADR 0041).
- `GitHub token winget`: the user's GitHub classic PAT with `public_repo` (expires 2027-12-27) for winget-pkgs submissions; same value as the GitHub Actions secret `WINGET_TOKEN` of `ddimension/sesa`.
