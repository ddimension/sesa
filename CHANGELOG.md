# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- P1.6: real backend wired into `sesad` (`SdkFactory`, feature `sdk`, default; `--mock` still selects the mock), dry-run access (`dry_run` in `access`; MCP `request_access` no longer consumes `once` grants), debounce of duplicate `ItemChanged` events (2 s window) for the mirror reverse check, `sesa login --password-stdin` reads a TOTP code from the second stdin line (automation), end-to-end script `scripts/e2e-testenv.sh` + backend test `probe_grant_mirror`, release build of `sesa`/`sesad`, quickstart docs.
- P1.5: stdio MCP server `sesa mcp` (crate `sesa-mcp`, hand-written JSON-RPC 2.0; tools `list_access`, `request_access`, `run_with_secrets`; server instructions; values never in MCP messages), grant extensions output mode (`masked`/`exit-code-only`/`none`) and command binding (`command_pattern` glob; `CommandNotCovered` approval reason), mirror lines `output:`/`command:`, `sesa decide --output-mode/--command-pattern`, approver keys `o`/`c`, shared `sesa_client::exec` module (used by `sesa run` and the MCP server) and `sesa_client::profile`; docs for generic/Claude Code/Codex/OpenCode/Gemini integration, threat model, interfaces, CLI.
- P1.4: `sesa-client` (async client: handshake, request/response correlation incl. multi-response login streams, event broadcast, typed methods, path and token resolution, daemon reload via peer pid + SIGHUP, shared output masker with base64/hex/percent/JSON forms) and the `sesa` CLI (status, login/lock, interactive `approve`, `pending`/`decide`, grants/revoke/agents/log/items, field picker `pick`, profiles, `server`/`account` management with comment-preserving config editing and Vaultwarden connection/SSO test, `pair`, `run` with masking, `get`, `renew`, `my-grants`), integration tests against an in-process daemon, docs `docs/cli.md`.
- P1.2: `sesa-backend-sdk` (`SdkBackend`, Bitwarden SDK rev `e78c632`): password/TOTP (remember token)/SSO login, token refresh, rate-limit handling, sync + decrypted cache, selectors incl. TOTP, `agent_*` field writes, websocket watcher, per-account device file; integration tests `crates/sesa-backend-sdk/tests/testenv.rs`, `scripts/hostnet-test.sh`, `hostnet-run.sh` runs arbitrary binaries below the target dir; root lockfile carries the yanked `p521 =0.14.0` entry (docs `vaultwarden-backends.md`).
- P1.3: `sesad` daemon against the mock backend: UDS transport with peer identification, roles (agent token / approver secret / pairing), SQLite store, audit JSONL, account manager + `BackendFactory` + `MockFactory`, approval broker, access flow, login flow, grant mirror (forward and reverse), sweeper, config reload on SIGHUP, hardening, `contrib/systemd/sesad.service`, end-to-end tests (`crates/sesad/tests`), docs (architecture, operations, interfaces, threat model).
- P1.1: `sesa-core` (ids, `ItemRef`/`ItemRefInput`, selectors, mappings, model, policy decision function, tokens, durations, grant mirror field format, config + XDG paths), `sesa-backend` (`VaultBackend` trait, `LoginInteractor`, mock backend), `sesa-ipc::proto` (framing, handshake, request/response/event types), `docs/design/interfaces.md`, `docs/examples/config.toml`.
- P0.6: second Vaultwarden instance without SSO (`vaultwarden-nosso`, port 18082) in `testenv/`; Spike A extended (`seed --instance nosso`, `probe --instance nosso|--multi`): user bob, TOTP 2FA, remember token, multi-instance, password-history finding; concept: TOTP is the first-priority 2FA method.
- P0.4 (Spike A): `spikes/spike-a-sdk/` (Bitwarden SDK rev `e78c632` against Vaultwarden 1.37.5: seeding `seed`, login paths/read/write/websocket `probe`), `scripts/hostnet-run.sh` (dev helper for isolated sandbox shells), docs `docs/spikes/spike-a-sdk-vaultwarden.md`, `VW_ALICE_MASTER_PASSWORD` in `testenv/.env.example`.
- P0.2: Local test environment `testenv/` (Vaultwarden 1.37.5 + Keycloak 26.4, SSO, realm `sesa`, scripts `up/down/status.sh`), docs `docs/test-environment.md`.
- P0.1: Repository skeleton (license GPL-3.0-or-later, `.gitignore`, `.editorconfig`, `rust-toolchain.toml`).
- Cargo workspace skeleton: `sesa-core`, `sesa-backend`, `sesa-ipc`, `sesad`, `sesa-cli`, `sesa-mcp` (no business logic).
- Build/install scripts `scripts/{env,build,install,clean}.sh` with output under `/vol/release/sesa`.
- P0.3 (Spike B): `sesa-ipc::peer` with SO_PEERCRED/SO_PEERPIDFD, `/proc` process info, process chain, anchor detection, PID-reuse protection; example `peer_demo`; docs `docs/spikes/spike-b-peer-identification.md`.
- Documentation (concept, architecture, grant field format, agent auth, backends, integrations, operations, threat model, ADR 0001-0005).

### Changed
- Decided: project name `sesa`, license GPL-3.0-or-later (README license section, ADR 0002).
- P1.1: grant field name/time format decided (`docs/grant-field-format.md`); IPC format decided (length-prefixed JSON); config key `auth=api_key` (was `apikey`).
- Repository content translated to English; docs renamed.
- Keycloak realm `sesa`: test users receive `default-roles-sesa` (required for `offline_access` during SSO login via Vaultwarden). Root workspace: `exclude = ["spikes/*"]`.
