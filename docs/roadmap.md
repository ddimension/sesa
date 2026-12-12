# Roadmap

Status and agreed order of the remaining work. Every package starts only after explicit approval by the user.

## Done

Phase 0 (spikes, test environment), Phase 1 (daemon, CLI, MCP), Phase 2 (GUI, multiple instances/accounts/orgs, grant mirror, inbox, search scope, password generator, ssh-agent, URI matching, attachments, Send, credential helpers for docker and git (C2)) and Phase 3.1 (remote agents through `sesad --relay`) I1 (new folders/collections while placing, always confirm for items and grants, [ADR 0020](adr/0020-always-confirm-and-placement-targets.md)) G2 (status page in the GUI and `sesa status --verbose/--json`) and A1 (compare without reveal `verify_secret`, stable `secret_id`s, picker for items that are not found, search scope as warning, [ADR 0019](adr/0019-verify-and-secret-ids.md)). and H4a (Vault-compatible read-only API on the laptop daemon and through the relay, `sesa integrate terraform`, [ADR 0026](adr/0026-vault-api-subset.md)) and H1a (hub mode with outbound tunnels and no inbound port, [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md)) and H1b (remote approvers, remote unlock and notifications for the hub, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md)) and H2 (OIDC workload identity, [ADR 0029](adr/0029-oidc-workload-identity.md)) and H4b (GitLab runner hosts as gateways, [ADR 0030](adr/0030-gitlab-runner-gateways.md)). Details: [CHANGELOG](../CHANGELOG.md).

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

Order:

1. **P-0 platform layer:** move the Linux code behind the traits without behaviour changes; the end-to-end tests stay green.
2. **W1 WSL with WSLg:** verify and document the Linux build inside WSL2 (GUI through WSLg; no tray, no lock events, not reachable from Windows programs).
3. **M1 macOS** and **W2 Windows:** native implementations of the traits; independent, can run in parallel.
4. **W3 WSL bridge:** `sesad --relay` inside WSL connects to the Windows daemon through WSL interop (`sesa.exe bridge`, stdio to the named pipe); host shown as `wsl:<distro>`. Reuses the signed relay handshake ([ADR 0016](adr/0016-ssh-relay.md)).
5. **M2/W4:** Touch ID / Windows Hello, signing and notarization, packages for central distribution.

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

Remaining (all awaiting approval, see the plan above and the backlog): P-0, W1, C1, M1, W2 and the backlog items below; H-series packages are complete.

## Backlog (not approved)

- Small gaps: `uri:` in `sesa pick`/`sesa grants create`; `--pty` consumes a once-grant before the output mode check; use counting for multi-part runs; `--map` must precede `--file`; attachment placement into organizations untested; test seeding not idempotent; Send access id in the audit.
- ssh-agent through the relay; destination constraints (`ssh-add -h`).
- Agent authentication: mTLS/SPIFFE, MCP OAuth, delegation to sub-agents ([agent-auth.md](agent-auth.md)).
- Phase 4: hub mode with web UI, `bw` CLI backend, helper shims (git and docker are done, C2; AWS `credential_process`, HTTP header helpers remain), `aac` adapter, optional freedesktop Secret Service.

## Open decisions

- Revocation in the vault mirror: `status: revoked` (default) or delete the field; configurable today.

## Dropped

Browser extension, PWA, WASM mode with the key held by the approver, organization collection policies, org events, rotation rollback, trash handling.
