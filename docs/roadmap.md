# Roadmap

Status and agreed order of the remaining work. Every package starts only after explicit approval by the user.

## Resume here (state 2026-12-15)

- **Released:** v0.1.0, v0.2.0, v0.2.1 (relay stale-forward pruning, remote list daemon states), v0.2.2 (V1 robust vault sync: revision-date check, polling fallback without websocket, single-flight/coalesced full syncs, no full-sync fallback on 5xx, GET retries on 502/503/504, sync stats; P1 fast item picker: debounce, 2-char minimum, 200-match cap, lazy fields), v0.2.3 (E1 settings export/import, T1 per-agent remote trust), v0.2.4 (D1 Debian package `sesa`, A1 remote approvers on a desktop with the GUI unified view), v0.2.5 (R1 rule-based and R2 local-LLM request review), v0.2.6 (P3 polkit subject fix). All prereleases, Linux only, built by CI from `main` when the version changes ([release.md](release.md)); public repository `ddimension/sesa`.
- **Not verified for v0.2.2:** V1 against a real Vaultwarden / websocket-blocking proxy (fake and mock-HTTP tests only); the picker by clicking (pure functions tested, 20k-item perf test). `[sync] poll_interval` needs a daemon restart.
- **v0.2.3 (released):** E1 settings export/import (`sesa export`, `sesa import`, GUI Export.../Import..., schema flag `host_specific`, [ADR 0034](adr/0034-settings-export-import.md)) and T1 per-agent remote trust override (`Agent.remote_trust`, `--remote-trust`, approval checkbox, Agents page, [ADR 0033](adr/0033-per-agent-remote-trust.md)). Not verified: the GUI dialogs by clicking (layout harness mock presets `?mock&import` / `?mock&export`; no native save dialog, the export file name is typed), a real remote relay with an override.
- **D1 Debian package `sesa` (released in 0.2.4):** `scripts/build-deb.sh`, hook in `scripts/build.sh`, release job `build-musl` uploads the `.deb`, `sesa remote` candidate `/usr/lib/sesa/remote/linux-x86_64-musl`, GUI deb `recommends: ["sesa"]`, [ADR 0035](adr/0035-debian-package.md). Built and linted locally (lintian clean after overrides). Not verified: installing on a real Debian/Ubuntu desktop (GUI trusts `/usr/bin/sesad`, polkit unlock, `systemctl --user` unit), the release workflow run, the new CI job `deb` in `ci.yml` (added, actionlint clean, not run on a hosted runner yet; `auto-tag` needs it), the GUI deb `Recommends` line in a Tauri-built package.
- **A1 remote approvers on a desktop (released in 0.2.4):** `[hub] desktop = true` (`Config::hub_desktop()`, `Config::headless(cli_hub)`), guard `hub.desktop` true -> false held and local-only, `HubReport.desktop`, `sesa hub status` mode line, hub.md how-to, remote inbox for approvers with `can_unlock` (`needs_unlock_right`), settings stay local (no remote write; the read-only `SettingsGet` came with A1b), [ADR 0036](adr/0036-remote-approvers-on-a-desktop.md). A1c: e2e section "hub desktop mode (A1)" in `scripts/e2e-testenv.sh` passes (real sshd + `ssh -L`, laptop decides an office agent request with 15m/masked, can_unlock right via lock/unlock, `hub.desktop` off is held; remote inbox and `SettingsGet` only in `hub_approver.rs`, the CLI has no remote command for them; the GUI mock shows `office-hub` as desktop). Not verified: a real two-machine setup with the real GUI, `hub.desktop` is not in the settings schema (the whole `hub` section is outside it), no GUI status indicator.
- **A1b GUI unified view (released in 0.2.4):** the laptop GUI shows this computer and every attached hub in parallel on Approvals, Status, Grants, Agents, Activity, Inbox, Items and Settings (read-only for a hub). `source` argument on every targetable Tauri command (`Core::client_for`), command classification list `crates/sesa-gui/src/source.rs`, `Api.forSource`, `lib/sources.ts` (`gather`), additive request `SettingsGet`, popup approval window for hub requests, [ADR 0036](adr/0036-remote-approvers-on-a-desktop.md) section A1b, mock preset `?mock&unified`. Not verified: real two-machine GUI use (ssh forward, a hub with a real vault), the popup window and tray behaviour on a real desktop session, hub events other than approvals/state in a live session, the approval dialog's `fitWindow` for a hub request; bulk placement across sources is refused by design.
- **R1 advisory request review (released in 0.2.5):** `ReviewFinding` / `PendingApproval.findings` (additive), `crates/sesad/src/review/` (`assess`, rules `network_exfil`, `env_dump`, `host_mismatch`, `encoding`, `writes_file`, `shell_eval`, `unused_fields`, `reason_missing`; shell tokenizer), `[review] rules` with guard key `review.rules`, audit `review=<codes>`, GUI list above the decision buttons and badge on the Approvals page, `sesa approve` / `sesa pending` output, [ADR 0037](adr/0037-request-review.md). Not verified: real agents' commands (heuristic noise level), the GUI by clicking (mock preset kind `findings` only). R2 (optional local LLM reviewer) is implemented below.
- **R2 optional review by a local LLM (released in 0.2.5):** `[review.llm]` (`enabled`, `endpoint`, `model`, `timeout`, `api_key_file`, `auto_deny`), `crates/sesad/src/review/llm.rs` (prompt, strict parser, semaphore of 2, async task after the request is shown), `PendingApproval.review_state` and event `approval_updated` (additive), audit kind `review_llm`, auto-deny with approver `request-review`, guard keys `review.llm.enabled|auto_deny|endpoint|api_key_file`, GUI "Local model is reviewing..." with live update (mock kinds `findingsrunning`, `findingsfailed`), CLI state in `sesa approve` / `sesa pending`, `sesa-client` config editor handles nested keys, ADR 0037 section R2. Not verified: real models (Ollama etc.; mock HTTP server tests only), a real 0.2.4 client against the new daemon (only a hello without features is tested), the GUI by clicking, the CLI prompt does not redraw when findings arrive.
- **P3 polkit subject fix: released in 0.2.6.** `pkcheck --process pid,start,uid` for the requesting client (`quick::PeerRef`, `Conn::local_peer`), `pkttyagent` in the CLI (`cmd/ttyagent.rs`), pkcheck result mapping (`quick::map_pkcheck`). Not verified: a real password prompt over ssh (needs the policy installed under `/usr/share/polkit-1/actions`).
- **No further package is approved or running.** Next candidates (each needs an explicit go): P-0, W1, W-lite, M1, W2 (see Platforms), the small-gaps bundle (see Backlog), open decisions below.
- Before trying a new installed state: `sesa daemon restart`, unlock, restart `sesa-gui`; weakened settings need one confirmation (S1b); remote hosts: GUI Status page "Upgrade".
- Way of working per package: brief for a sub-agent (`model: sonnet`) → review (diff, `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `scripts/test.sh`, `scripts/build-gui.sh --debug --ci`, `scripts/e2e-testenv.sh`) → `scripts/build.sh --release --with-gui --ci` → `scripts/clean.sh` → check `SHA256SUMS` in `latest/linux-x86_64` and `latest/linux-x86_64-musl` → `scripts/install.sh --ci` → one commit per package, push to `main` (CI releases on a version change).
- Test environment: Vaultwarden login rate limits are raised in `testenv/compose.yaml` (test only), so e2e runs need no pause between them.
- Known flaky test: `sesa-cli` `cli::render_target_symlink_and_signal_cleanup` fails occasionally under heavy machine load (signal timing); passes alone and in normal runs.
- Not verified anywhere (no infrastructure here): real GitLab / gitlab-runner / docker executor, real Terraform (only OpenTofu 1.13.11 with vault provider 5.14.0), HTTPS JWKS of a real issuer, polkit/fingerprint presence dialogs, GUI flows on a real desktop session, systemd units, group-shared hub approver socket, Vault API bridge on a relay host, podman/containerd/CRI-O callers (unit tests only), pairing from inside a container.

## Done

Phase 0 (spikes, test environment), Phase 1 (daemon, CLI, MCP), Phase 2 (GUI, multiple instances/accounts/orgs, grant mirror, inbox, search scope, password generator, ssh-agent, URI matching, attachments, Send, credential helpers for docker and git (C2)) and Phase 3.1 (remote agents through `sesad --relay`) I1 (new folders/collections while placing, always confirm for items and grants, [ADR 0020](adr/0020-always-confirm-and-placement-targets.md)) G2 (status page in the GUI and `sesa status --verbose/--json`) and A1 (compare without reveal `verify_secret`, stable `secret_id`s, picker for items that are not found, search scope as warning, [ADR 0019](adr/0019-verify-and-secret-ids.md)). and H4a (Vault-compatible read-only API on the laptop daemon and through the relay, `sesa integrate terraform`, [ADR 0026](adr/0026-vault-api-subset.md)) and H1a (hub mode with outbound tunnels and no inbound port, [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md)) and H1b (remote approvers, remote unlock and notifications for the hub, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md)) and H2 (OIDC workload identity, [ADR 0029](adr/0029-oidc-workload-identity.md)) and H4b (GitLab runner hosts as gateways, [ADR 0030](adr/0030-gitlab-runner-gateways.md)) and I2 (adjustable automatic inbox grant, [ADR 0032](adr/0032-adjustable-inbox-auto-grant.md)). Details: [CHANGELOG](../CHANGELOG.md).

## Security hardening of the approver role

- **S1a (done):** approver presence ([ADR 0023](adr/0023-approver-presence.md)): the daemon classifies approver connections (installed `sesa-gui` = trusted, everything else = CLI approver), CLI approvers need a terminal-bound presence session (PIN, master password, polkit, fingerprint), `[approver] cli = false` disables the CLI approver, `cli_presence = "off"` is the visible test mode, `sesa items`/`sesa pick` do not list the vault for humans.
- **S1b (done):** guarded configuration ([ADR 0024](adr/0024-guarded-configuration-changes.md)): changes of `config.toml` that make a security setting weaker (`cli_presence = "off"`, `allow_reveal`, longer grants, instance URLs, ssh-agent, sends, ...) are held by the daemon until an approver confirms them (GUI banner and status card, `sesa config pending|accept|reject`); stricter changes apply at once; snapshot `config-accepted.toml`, `sesad --accept-config`, request `config_decide` (basis of the G1 settings editor).
- **G1 (done):** every setting of `config.toml` editable in the GUI Settings page and with `sesa config get|set|unset` ([ADR 0025](adr/0025-settings-editor-schema.md)): schema in `sesa-core` (types, bounds, defaults, help, guarded flag from the guard), comment-preserving `toml_edit` backend with field-level validation, save flow with the S1b confirm dialog (weakening changes), reset to default, search, dirty tracking.

## Platforms (agreed 2026-12-11, not started)

Goal: one code base for Linux, macOS, Windows and WSL. Everything operating-system specific moves behind traits in a new crate `sesa-platform`; daemon, CLI, MCP server and the Tauri GUI only use these traits.

| Trait | Linux (today) | macOS | Windows |
|---|---|---|---|
| Local transport | Unix socket | Unix socket | Named pipe, ACL for the user only |
| Peer identity | `SO_PEERCRED`/pidfd, `/proc` | `LOCAL_PEERPID`, libproc, code signature | pipe client PID, process APIs, Authenticode |
| File delivery (`--file`) | memfd, FIFO, tmpfs | FIFO, 0600 temp file | pipe, temp file with ACL, delete on close |
| PTY (`--pty`) | PTY | PTY | ConPTY |
| Lock events | D-Bus (logind, screensaver) | distributed notifications | session notifications |
| Keystore | Secret Service | Keychain | Credential Manager |
| Quick unlock | polkit, fprintd | Touch ID | Windows Hello |
| Daemon autostart | systemd user unit or fork | launchd agent | logon autostart |
| ssh-agent endpoint | Unix socket | Unix socket | named pipe (`SSH_AUTH_SOCK`) |
| Packaging | `~/bin` | signed and notarized `.app`/`.pkg` | signed MSI/NSIS |

Candidate crates: `interprocess` (Unix socket and named pipe), `portable-pty` (PTY and ConPTY), `keyring` (already used), `sysinfo` (process chain, executable, working directory). Signature checks and transport hardening stay own code.

Order (W-lite added 2026-12-12: native Windows GUI talking to the daemon inside WSL through `wsl.exe -e sesa bridge`, between W1 and W2):

1. **P-0 platform layer:** move the Linux code behind the traits without behaviour changes; the end-to-end tests stay green.
2. **W1 WSL with WSLg:** verify and document the Linux build inside WSL2 (GUI through WSLg; no tray, no lock events, not reachable from Windows programs).
3. **M1 macOS** and **W2 Windows:** native implementations of the traits; independent, can run in parallel.
4. **W3 WSL bridge:** `sesad --relay` inside WSL connects to the Windows daemon through WSL interop (`sesa.exe bridge`, stdio to the named pipe); host shown as `wsl:<distro>`. Reuses the signed relay handshake ([ADR 0016](adr/0016-ssh-relay.md)).
5. **M2/W4:** Touch ID / Windows Hello, signing and notarization, packages for central distribution.

Windows findings (research 2026-12-12, to be verified on a Windows host):

- There is no POSIX API on Windows any more: SUA was deprecated in Windows 8 / Server 2012 and removed in 8.1 / 2012 R2. Cygwin/MSYS2 emulate POSIX, but their process and socket data is emulated and native Windows agents do not run inside them; not a platform for sesa.
- AF_UNIX exists since Windows 10 1803 (build 17063, `afunix.sys`): stream sockets only, no handle passing (`SCM_RIGHTS`). The peer PID is available through `SIO_AF_UNIX_GETPEERPID`, but GLib's Windows code notes it as returning 0; it must be tested before sesa relies on it.
- Rust: `std::os::windows::net::UnixStream` is nightly-only (unstable feature); tokio supports only named pipes on Windows; `uds_windows`/`uds-fork` exist without async integration.
- WSL2 has no direct AF_UNIX interop with Windows (adapters exist to bridge it to named pipes); the W-lite bridge through `wsl.exe -e sesa bridge` stays the plan.
- Decision draft for W2: named pipe as the primary local transport (tokio support, reliable `GetNamedPipeClientProcessId`, Windows OpenSSH agent also uses a pipe); an additional AF_UNIX endpoint only after a test proves reliable peer PIDs. TCP stays opt-in.
- Lowest-effort order: P-0 → W1 (WSL, document only) → W-lite (native Windows GUI talking to the daemon inside WSL) → W2 (fully native) only if agents run natively on Windows (Claude Code runs natively with PowerShell since 2.1.120).
- macOS: cheapest port (Unix sockets, `getpeereid`/`LOCAL_PEERPID`, libproc instead of `/proc`, `fifo` instead of memfd, Keychain through `keyring`); needs a Mac build host; ad-hoc signing is enough to start internally.

Open before M1/W2: build and test machines (macOS and Windows hosts or CI runners; this Linux host can only cross-compile), Windows versions in use, software distribution (e.g. Intune/MSI), Apple Developer ID and a Windows code-signing certificate (an internal PKI certificate is enough when trusted by policy).

## Relay follow-ups

- **R1a (done):** several admins on one remote account, relay trust levels, UID-independent forward path ([ADR 0018](adr/0018-multi-desktop-relay-and-trust.md)).
- **R1b (done):** remote comfort: static musl server build (`scripts/build-static.sh`), `sesa remote add|list|status|upgrade|remove` (probe, install with sha256 check, remote relay config, managed `~/.ssh/config.d/sesa` + `Include`, pairing, `remotes.json`), remotes section with add/upgrade/remove on the Status page ([ADR 0021](adr/0021-static-server-build-and-remote-comfort.md)).
- **R1c (done):** ssh-agent through the relay ([ADR 0022](adr/0022-ssh-agent-through-the-relay.md)): `[relay] ssh_agent = true` / `sesa remote add --ssh-agent`, raw agent protocol over the relay connection (second hello `ClientAuth::SshAgent`), desktop-side attribution `ssh client@<relay host>`, `SshSignInfo.remote` / `host_reported`, audit `remote=`.

## Hub and CI integration plan (agreed, H1..H4)

Unix sockets are preferred everywhere; TCP only on loopback and as an explicit opt-in.

- **H4a (done):** Vault-compatible read-only API on the laptop `sesad` and on `sesad --relay` (variant 3: the component near the consumer holds no vault), `sesa vault token`, `sesa run --vault`, `sesa integrate terraform|docker|git` ([ADR 0026](adr/0026-vault-api-subset.md)). Not verified: the Terraform `vault` provider with a `unix://` address and ephemeral resources against a real Terraform.
- **H1a (done):** hub mode without inbound ports: `sesad --hub` / `[hub]`, supervised outbound `ssh -N -R` tunnels to gateways (`[[hub.gateway]]`, back-off, strict host keys, guarded config), `sesa hub status|key|gateway add|list|remove|test|tunnel restart`, `StatusReport.hub`, audit `hub_tunnel_*`, systemd units ([ADR 0027](adr/0027-hub-mode-outbound-tunnels.md), [guide](integration/hub.md)). Gateways are unchanged relays.
- **H1b (done):** remote approvers for the hub: `approver.sock` (0600 or group 0660), Ed25519 approver identity with challenge-response, `[[hub.approver]]` enrollment (guarded), several approvers (first decision wins, audit names the approver), remote unlock (`can_unlock`) and config accept, desktop proxy with managed `ssh -L` block (`sesa hub attach|detach|targets`, `sesa --hub NAME ...`), GUI page Hubs (target switcher, status, unlock, attach dialog, tagged approvals), `[hub.notify]` (ntfy/webhook, debounced, minimal by default) ([ADR 0028](adr/0028-remote-approvers-for-the-hub.md), [guide](integration/hub.md#remote-approvers-h1b)). Backlog: systemd-creds/TPM quick unlock for a headless unlock, a GUI editor for gateways/approvers/notify.
- **H2 (done):** OIDC workload identity for GitLab `id_tokens`: `[[oidc.issuer]]` (JWKS validation, guarded), workload agents per issuer and identity (pairing approval, no stored secret), claim constraints on grants (proposed from the token, editable, `sesa grants --claim`), Vault API `auth/jwt/login`, `ClientAuth::Oidc` with `sesa run --oidc-token-env`, `[oidc] max_grant` on shared relays, `sesa oidc issuers|test`, GUI claims table and constraint editor ([ADR 0029](adr/0029-oidc-workload-identity.md), [guide](integration/gitlab-ci.md)). Not verified against a real GitLab.
- **H4b (done):** GitLab runner hosts (docker executor) as gateways: `[relay] jobs_socket`/`jobs_vault_socket`/`jobs_socket_group`/`jobs_socket_mode` (own directory, OIDC identities only, enforced by relay and hub), pattern A (`sesa run --oidc-token-env` in the job, static binary and socket mounted read-only) and pattern B (GitLab `secrets: vault:` read by the runner process over `unix://`, Premium/Ultimate), `sesa integrate gitlab-runner` (diff, comment-preserving edit of the runner `config.toml`, backup, `--yes`, no restart), container id of the job in the approval, `SESA_VAULT_SOCKET` ([ADR 0030](adr/0030-gitlab-runner-gateways.md), [guide](integration/gitlab-runner.md)). Not verified against a real gitlab-runner.
- **H3 (done):** GitLab CI template and CI/CD component in `contrib/gitlab/` (`.sesa`, `.sesa-run`, `.sesa-tofu`, component with `spec: inputs`, examples incl. pattern B, `scripts/check-gitlab-templates.sh`, e2e of the extracted job script; [guide](integration/gitlab-ci.md#ci-template-and-component-h3)). Not verified against a real GitLab (lint, catalog publishing, `aud` variable expansion).

- **I2 (done, working tree, not committed):** automatic grant of agent-created secrets: `[inbox] auto_grant` (`unlimited` | `until_placed` | `off`) and `existing_item_grant_expiry` (guarded), bindings inherited from the caller (`broker::suggested_bindings`), `Placement.auto_grant` applied after a successful placement, place dialogs (single, bulk) with "Agent access", `sesa inbox place --grant ...`, agent texts ([ADR 0032](adr/0032-adjustable-inbox-auto-grant.md)).
- **C1 (done):** local container callers: container id from `/proc/<pid>/cgroup`, enrichment through the user's `docker`/`podman inspect` (`[containers] inspect|runtime_cli`), cwd translation through bind mounts (fail closed), `Bindings.container` (image glob, image id, compose project/service, devcontainer folder) with approval check boxes, `sesa ... --container-image ...`, mirror line `container:`, audit `container_uid_rejected`, no approver role from a container, `sesa log --container`, `sesa integrate devcontainer|compose` ([ADR 0031](adr/0031-local-container-callers.md), [guide](integration/containers.md)). Open option: a second socket for other uids.

Remaining (all awaiting approval, see the plan above and the backlog): P-0, W1, W-lite, M1, W2 and the backlog items below; H-series packages are complete.

## Backlog (not approved)

- Small gaps: `uri:` in `sesa pick`/`sesa grants create`; `--pty` consumes a once-grant before the output mode check; use counting for multi-part runs; `--map` must precede `--file`; attachment placement into organizations untested; test seeding not idempotent; Send access id in the audit.
- ssh-agent destination constraints (`ssh-add -h`) (ssh-agent through the relay is done, R1c).
- `sesa remote add --install` does not restart an already running remote relay.
- Agent authentication: mTLS/SPIFFE, MCP OAuth, delegation to sub-agents ([agent-auth.md](agent-auth.md)).
- Phase 4: hub mode with web UI, `bw` CLI backend, helper shims (git and docker are done, C2; AWS `credential_process`, HTTP header helpers remain), `aac` adapter, optional freedesktop Secret Service.

## Open decisions

- Revocation in the vault mirror: `status: revoked` (default) or delete the field; configurable today.
- C1: build a second agent-only socket that accepts other uids (e.g. root containers under rootful docker)? Proposal: not now.
- C1: a grant without container binding also serves container callers (current default, container shown in the approval). Alternative: such grants serve host callers only.
- I2: the default of `[inbox] auto_grant` stays `unlimited` (previous behaviour, now bound to the caller and adjustable when placing). Switch the default to `until_placed`? Proposal: decide after some weeks of use.
- Platforms: Mac build host available? Windows VM on Proxmox as build/test runner? Do Windows admins run agents inside WSL or natively? Unsigned/ad-hoc signed builds acceptable internally at first?

## Dropped

Browser extension, PWA, WASM mode with the key held by the approver, organization collection policies, org events, rotation rollback, trash handling.
