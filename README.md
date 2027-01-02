# sesa (secret-service)

Approval-based access for AI agents to individual Vaultwarden items and fields, similar to an ssh-agent. Rust + Tauri v2, licensed GPL-3.0-or-later. Project name: `sesa`.

**New here? Read the [user guide](docs/howto.md)**: install, connect Vaultwarden, pair an agent and use every function step by step.

**Install from zero, step by step (including Claude Code):** [Linux (Debian, Ubuntu, EL10)](docs/install-linux.md) · [Windows 11](docs/install-windows.md) · [macOS](docs/install-macos.md) (not released yet)

## Status

Daemon with real Vaultwarden backend (SDK, SSO and password login), CLI, MCP server and the desktop GUI (`docs/gui.md`: tray, approvals, grants, agents, item picker, servers/accounts with login dialog, settings, hubs). Grants are stored signed in the daemon's local database ([ADR 0039](docs/adr/0039-signed-local-grant-store.md)); agents can run commands, ssh commands (`ssh_exec`, `ssh_su_exec`, key or password logins), sessions on the CLI of routers, switches and firewalls with an enable password from the vault (`ssh_session`), file transfers (`ssh_copy`). Current state and open work: [docs/roadmap.md](docs/roadmap.md); concept and architecture: `docs/concept.md`, `docs/architecture.md`.

Agents can create secrets without seeing them (generated or captured values, `sesa secret new`, MCP `create_secret`); entries wait in an inbox folder of Vaultwarden until an approver places them (`sesa inbox`), see [ADR 0009](docs/adr/0009-agent-created-secrets-and-inbox.md). The creating agent's automatic grant is bound to its caller and can be kept, limited or revoked when placing (`[inbox] auto_grant`, [ADR 0032](docs/adr/0032-adjustable-inbox-auto-grant.md)).

Files stored as Vaultwarden attachments (kubeconfigs, TLS client certificates, key files) and any secret field can be handed to a command as a file with `sesa run --file NAME=attachment:client.pem` (memfd, fifo or tmpfs, the path in `NAME` and `{{file:NAME}}`); the agent never receives the bytes, see [ADR 0014](docs/adr/0014-attachments-and-file-delivery.md).

Tools that speak the HashiCorp Vault API (Terraform `vault` provider, later GitLab and Ansible) can read items through a read-only Vault-compatible API on a Unix socket (Windows: a named pipe with a loopback bridge), also on remote hosts through the relay, without sesa code in the tool: `sesa run --vault -- some-tool`, `sesa run --vault-tcp -- tofu plan` (ephemeral loopback bridge for tools without Unix socket support), `sesa integrate terraform`, see [Vault API](docs/integration/vault-api.md), [Terraform](docs/integration/terraform.md) and [ADR 0026](docs/adr/0026-vault-api-subset.md).

Agents in local containers (Linux; devcontainer, compose, podman) are recognised from the kernel and the user's own `docker`/`podman inspect`: the approval shows container, image and compose service, the container directory is translated to the host path, grants can be bound to an image, compose service or devcontainer, and `sesa integrate devcontainer|compose` print the mounts; see [containers](docs/integration/containers.md) and [ADR 0031](docs/adr/0031-local-container-callers.md). CI jobs authenticate without a stored secret using their OIDC token (GitLab CI `id_tokens`): sesa validates the token, pairs a workload agent after an approval that shows the claims, and binds grants to claims such as `project_path` and `ref_protected`; entry points are `sesa run --oidc-token-env VAR` and the Vault API `auth/jwt/login`, see [GitLab CI](docs/integration/gitlab-ci.md) and [ADR 0029](docs/adr/0029-oidc-workload-identity.md). GitLab runner hosts (docker executor) are gateways: their job containers get a dedicated socket that accepts only job tokens, `sesa integrate gitlab-runner` prepares the runner configuration, and GitLab's own `secrets: vault:` works over a Unix socket (Premium/Ultimate), see [runner hosts](docs/integration/gitlab-runner.md) and [ADR 0030](docs/adr/0030-gitlab-runner-gateways.md). A ready-made GitLab CI template and CI/CD component (`contrib/gitlab/`, `include:` and `extends: .sesa-run`) saves copy-pasting the job snippets, see [GitLab CI](docs/integration/gitlab-ci.md#ci-template-and-component-h3).

SSH keys stored in Vaultwarden can be used through an optional ssh-agent served by `sesad` (`sesa ssh-agent enable`): the private key never leaves the daemon and every signature needs a grant or an approval that shows the key, host and requesting process, see [ssh-agent guide](docs/integration/ssh-agent.md) and [ADR 0012](docs/adr/0012-ssh-agent.md).

An agent can check whether a deployed value still matches the vault without seeing it (`sesa verify`, MCP `verify_secret`: only match / no match, [ADR 0019](docs/adr/0019-verify-and-secret-ids.md)); items carry a stable `secret_id` the agent can remember, and an item that is not found makes the user pick it.

The approval also shows advisory findings from deterministic local rules (a command that uploads data, dumps the environment, contacts a host that is not one of the item's hosts, re-encodes or writes output, missing reason); they never decide anything and can be switched off with `[review] rules = false` (guarded); an optional language model behind an OpenAI-compatible endpoint (`[review.llm]`, default endpoint local Ollama, any proxy works, off by default, metadata only, advisory, optional auto-deny of `high` findings and an on-demand deep review) can add its own findings, see [ADR 0037](docs/adr/0037-request-review.md).

An agent can share a granted secret with a third party through a Bitwarden Send (`sesa share`, MCP `share_via_send`): off by default (`[send] allowed`), always a fresh approval, the value never passes the agent, see [ADR 0015](docs/adr/0015-share-via-send.md).

Passkeys stored in Bitwarden login items can be used by agents without a browser extension (`sesa passkey`, MCP `passkey_get` / `passkey_create`): `sesad` is the WebAuthn authenticator, every sign-in is approved and the private key never leaves the daemon ([ADR 0046](docs/adr/0046-passkeys-for-agents.md)).

## Quick start

```bash
scripts/build.sh            # release build to /vol/release/sesa/<version>/<platform>/
scripts/build.sh --ci       # no colors, last line is JSON
scripts/install.sh          # copies sesa and sesad to ~/bin
scripts/clean.sh            # cleanup (incremental, old versions)
```

**Debian / Ubuntu (amd64 and arm64), APT repository:** every release is published in the signed APT repository [ddimension/debian_repository](https://github.com/ddimension/debian_repository) (suite `trixie`), so `apt upgrade` updates sesa:

```bash
sudo curl -fsSLo /usr/share/keyrings/ddimension-archive-keyring.gpg \
    https://ddimension.github.io/debian_repository/ddimension-archive-keyring.gpg
sudo tee /etc/apt/sources.list.d/ddimension.sources <<EOF
Types: deb
URIs: https://ddimension.github.io/debian_repository
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/ddimension-archive-keyring.gpg
EOF
sudo apt update && sudo apt install sesa sesa-gui
```

**Debian / Ubuntu (amd64 and arm64), single files:** the release page and `scripts/build-deb.sh` provide `sesa_X.Y.Z_amd64.deb` and `sesa_X.Y.Z_arm64.deb` with the static `sesa` and `sesad` in `/usr/bin`, the credential helper links, the polkit policy for quick unlock, a systemd user unit (`sesad.service`, not enabled: `systemctl --user enable --now sesad`) and the static binaries for `sesa remote add`. Install it together with `sesa-gui_X.Y.Z_amd64.deb` (on arm64 use the `_arm64` files) (`sudo apt install ./sesa_X.Y.Z_amd64.deb ./sesa-gui_X.Y.Z_amd64.deb`): the daemon trusts the GUI because `sesa-gui` lies next to `sesad` in `/usr/bin` ([ADR 0035](docs/adr/0035-debian-package.md)).

**Linux arm64:** `sesa remote add` from an arm64 machine installs on arm64 hosts only, and from an x86_64 machine on x86_64 hosts only; each package ships the static binaries of its own architecture.

**AlmaLinux 10 / EL10 (x86_64 and aarch64), RPM from the release page:** `sesa-X.Y.Z-1.el10.x86_64.rpm` has the same content as the Debian package (static `sesa` and `sesad`, credential helper links, polkit policy, `sesad.service` user unit, remote bundle); `sesa-gui-X.Y.Z-1.el10.x86_64.rpm` is the desktop front end (needs EPEL for the tray library). On arm64 use the `aarch64` files. There is no dnf repository; update by installing the newer files.

```sh
sudo dnf install epel-release            # only needed for sesa-gui
sudo dnf install ./sesa-X.Y.Z-1.el10.x86_64.rpm ./sesa-gui-X.Y.Z-1.el10.x86_64.rpm
systemctl --user enable --now sesad
```

**Windows 11 (x64 and arm64), MSI from the [releases page](https://github.com/ddimension/sesa/releases):** download `sesa_X.Y.Z_x64.msi` (arm64: `sesa_X.Y.Z_arm64.msi`) and run it (administrator rights needed). The MSI is **not signed** yet: SmartScreen shows "Windows protected your PC" (More info, Run anyway) and UAC names an unknown publisher; compare the file with `SHA256SUMS` of the release first (`Get-FileHash .\sesa_X.Y.Z_x64.msi`). It installs into `C:\Program Files\sesa`:

- `sesa-gui.exe` (with a Start menu shortcut), `sesad.exe`, `sesa.exe`, and `sesa-askpass.exe`, `git-credential-sesa.exe`, `docker-credential-sesa.exe` (`sesa.exe` under other names),
- the static x86_64 Linux `sesa`/`sesad` that `sesa remote add` copies to hosts (also in the arm64 MSI),
- the folder on the system `PATH`, the WebView2 runtime if it is missing (downloaded by Microsoft's bootstrapper), and a scheduled task that starts `sesad` when you log on.

First steps: open a new terminal (for the new `PATH`), start **sesa** from the Start menu (it starts `sesad` if needed), add your server and account there, then connect your agent with `sesa integrate claude-code`. Install [Git for Windows](https://git-scm.com/download/win) as well: agents write POSIX shell syntax, and `run_with_secrets` uses Git Bash when it is present (`[exec] shell`, [ADR 0040](docs/adr/0040-windows-11-support.md)). The ssh tools need the Windows feature "OpenSSH Client". Details: [docs/operations.md](docs/operations.md#install-upgrade-and-remove-on-windows). Step-by-step guide: [docs/install-windows.md](docs/install-windows.md); further checks: [manual test plan](docs/windows-testing.md).

For manual cargo calls: `source scripts/env.sh` (sets `CARGO_TARGET_DIR`, enables sccache/mold if installed). `scripts/tools.sh` installs these optional build tools into the cache folder, `scripts/test.sh` runs the tests (nextest if available). There is no `target/` in the project folder.

## CLI quick start

```bash
sesad &                                   # Linux shell; real Vaultwarden backend (`--mock` for demo data)
sesa server add --url https://vault.example.org && sesa account add --server example --email me@example.org
sesa login <account>                      # unlock
sesa approve                              # approver terminal
sesa pair --name my-agent                 # agent side; approve the request
sesa run --item "prod db" --map DB_PASS=password --reason "migrate" -- ./migrate.sh
# several items in one call (one combined approval), interactive terminal, rendered config file:
sesa run --item netbox --map NETBOX_TOKEN=password --item switch --map SWITCH_PASS=password -- netboxctl sync
sesa ssh --key "deploy key" --reason "check the service" web1 -- systemctl status nginx   # remote command, approved as `ssh web1 systemctl status nginx`
sesa scp --reason R db1:/var/backups/db.sql ./backups/    # file transfer through scp -s (ADR 0038, X4)
sesa integrate claude-code --dry-run                                     # PreToolUse hook + CLAUDE.md snippet: agents use ssh_exec/ssh_copy instead of ssh/scp/rsync in their shell
sesa hosts list                                                             # hosts that ssh_exec knows (vault inventory, facts, host keys)
sesa ssh admin@host -- uptime                                              # key or password login chosen by sesa (login item with URI ssh://host, field ssh_hosts on SSH-key items)
sesa run --item "prod db" --map DB_PASS=password --render app.conf.tpl -- ./migrate --config '{{file:app.conf.tpl}}'
claude mcp add sesa -- sesa mcp --token-file ~/.config/sesa/my-agent.token   # MCP, see docs/integration/claude-code.md
```

Full walkthrough: [docs/operations.md](docs/operations.md#quickstart-from-zero-real-vaultwarden); end-to-end test against the local test environment: `scripts/e2e-testenv.sh`.

All commands: [docs/cli.md](docs/cli.md).

## Directory layout

| Path | Contents |
| --- | --- |
| `crates/sesa-platform` | OS primitives (private files, user identity, directories, memory locking), Unix and Windows |
| `crates/sesa-core` | Domain types, constants |
| `crates/sesa-backend` | Trait `VaultBackend`, `BackendError` |
| `crates/sesa-backend-sdk` | `VaultBackend` on `bitwarden/sdk-internal` (login incl. SSO, sync, crypto) |
| `crates/sesa-ipc` | IPC protocol, peer identification, forwarding, secure memory |
| `crates/sesa-pty`, `crates/sesa-render` | pseudo terminal for `--pty`, template rendering for `--render`/`files` |
| `crates/sesa-gui` | Tauri v2 desktop GUI (`sesa-gui`, Svelte UI in `ui/`) |
| `crates/sesad` | Daemon (binary `sesad`) |
| `crates/sesa-client` | Async client library (connection, typed requests, event stream, output masker) |
| `crates/sesa-cli` | CLI (binary `sesa`) |
| `crates/sesa-mcp` | stdio MCP server (`sesa mcp`): pair_project, list_access, list_items, request_access, run_with_secrets, create_secret, verify_secret, share_via_send, passkey_get, passkey_create, ssh_exec, ssh_su_exec, ssh_session, ssh_copy, list_hosts |
| `scripts/` | `env.sh`, `build.sh`, `install.sh`, `clean.sh`, `tools.sh`, `test.sh`, `check-windows.sh`, `build-msi.ps1`, `smoke-msi.ps1` |
| `testenv/` | Test environment Vaultwarden + Keycloak (Compose, scripts) |
| `docs/` | Documentation |

A **hub** (`sesad --hub`) is a headless daemon on a server with an unlocked vault (best a dedicated Vaultwarden service account) that serves CI runner hosts ("gateways") **without any inbound port**: it opens outbound `ssh -R` tunnels to the gateways, whose unchanged `sesad --relay` pairs with it; jobs there use `sesa run` or the Vault API, approval and audit stay on the hub. Admins approve and unlock from their desktops (GUI "Hubs" page, `sesa --hub <name> ...`) through `ssh -L` to the hub's approver socket (unlocking an SSO account works from the desktop too: the browser redirect is relayed over the approver connection, no extra tunnel), with several approvers and ntfy/webhook notifications (`sesa hub attach`, `sesa hub approver add`, [ADR 0028](docs/adr/0028-remote-approvers-for-the-hub.md)). An office PC can stay a full desktop and be approved from a laptop with `[hub] desktop = true` ([ADR 0036](docs/adr/0036-remote-approvers-on-a-desktop.md)). See [hub guide](docs/integration/hub.md) and [ADR 0027](docs/adr/0027-hub-mode-outbound-tunnels.md) (`sesa hub status|key|gateway ...`).

Agents on a remote host (build server, dev VM over SSH) can use the vault on your laptop through `sesad --relay` and an SSH-forwarded socket: approval and secrets stay on the laptop, the approval shows `remote: <host>`, see [remote guide](docs/integration/remote-ssh.md) and [ADR 0016](docs/adr/0016-ssh-relay.md). Set up a remote host with one command: `sesa remote add <ssh-host>` (static server binaries, relay config, managed ssh config, pairing; also in the GUI Status page, [ADR 0021](docs/adr/0021-static-server-build-and-remote-comfort.md)). Several admins can share one remote account (one forward and key per desktop, trust levels `shared`/`personal`, [ADR 0018](docs/adr/0018-multi-desktop-relay-and-trust.md); a single remote agent can be trusted on its own with `sesa agents set <agent> --remote-trust personal`, [ADR 0033](docs/adr/0033-per-agent-remote-trust.md)). The relay can also serve an ssh-agent socket (`[relay] ssh_agent = true`, `sesa remote add --ssh-agent`) so that `ssh` and `git` signing on the remote host use vault keys with per-use approval on the desktop, without `ssh -A`.

docker (and Podman, Buildah, Skopeo, Helm, oras, crane) and git over HTTPS get registry/host credentials from sesa through credential helpers (`docker-credential-sesa`, `git-credential-sesa`, symlinks to `sesa`; `sesa docker setup`, `sesa git setup`): every use needs a grant or an approval and the value goes only to the docker/git process, never to the agent, see [credential helper guide](docs/integration/credential-helpers.md) and [ADR 0017](docs/adr/0017-credential-helpers.md).

Changes of `config.toml` that make a security setting weaker (`allow_reveal`, `cli_presence = "off"`, longer grants, another server URL, ...) are held by the daemon until you confirm them in the GUI or with `sesa config accept` (S1b, [ADR 0024](docs/adr/0024-guarded-configuration-changes.md)). All settings of `config.toml` can be viewed and changed in the GUI Settings page (forms generated from a schema, comments in the file kept, weakening changes confirmed in a dialog) and with `sesa config get|set|unset` (G1, [ADR 0025](docs/adr/0025-settings-editor-schema.md)). `sesa export` / `sesa import` (and the Settings page) move servers, accounts without login data and settings to another host, with a preview and a backup, never agents or secrets ([ADR 0034](docs/adr/0034-settings-export-import.md)).

The approver role is enforced by the daemon (S1a, [ADR 0023](docs/adr/0023-approver-presence.md)): the sesa GUI is recognized by its executable; the CLI approver (`sesa decide`, `approve`, `grants`, ...) needs a presence check on a terminal (`sesa approver unlock`: PIN, master password, polkit, fingerprint), and `[approver] cli = false` disables it (the default on Windows, where only the GUI approves and unlocks). An agent that reads `approver.key` or runs `sesa` without a terminal cannot approve; item browsing is GUI only (`sesa items`/`sesa pick` need an agent identity and show its search scope). Test setups use `[approver] cli_presence = "off"` (reported loudly).

## Releases and CI

GitHub Actions ([github.com/ddimension/sesa](https://github.com/ddimension/sesa)): `.github/workflows/ci.yml` checks formatting, clippy, tests and the GUI on every push to `main` and pull request; a push to `main` with a new version (or a pushed tag `vX.Y.Z`) runs `.github/workflows/release.yml`, which publishes a release with `sesa` and `sesad` (glibc and static musl tarballs), the GUI as `.deb`, `.AppImage` and `.rpm`, the Debian and AlmaLinux 10 (RPM) packages of `sesa`, the Windows 11 MSI and a zip of the Windows programs, `SHA256SUMS` and CycloneDX SBOMs. The GUI announces new releases; on Windows it can install them after checking their signature ([ADR 0041](docs/adr/0041-update-notifications-and-signed-updates.md); `[update] check = false` switches it off). Procedure and details: [docs/release.md](docs/release.md). Downloads on the [releases page](https://github.com/ddimension/sesa/releases).

## Documentation

- [User guide (how-to)](docs/howto.md)
- [Concept](docs/concept.md)
- [Architecture](docs/architecture.md)
- [Interfaces](docs/design/interfaces.md) (backend trait, IPC protocol, decision rules, grammars, config)
- [Grant field format](docs/grant-field-format.md)
- [Agent authentication](docs/agent-auth.md)
- [Vaultwarden backends](docs/vaultwarden-backends.md)
- [Local test environment](docs/test-environment.md) (Vaultwarden + Keycloak, `testenv/up.sh`)
- [Spike C: login with device](docs/spikes/spike-c-login-with-device.md), [ADR 0010](docs/adr/0010-quick-unlock-and-device-login.md) (quick unlock, device login, keyring)
- [Integrations](docs/integration/generic.md) (Claude Code, Codex, [opencode v2](docs/integration/opencode.md), Gemini), [ssh-agent](docs/integration/ssh-agent.md), [docker/git credential helpers](docs/integration/credential-helpers.md), [Vault API](docs/integration/vault-api.md), [Terraform](docs/integration/terraform.md), [remote hosts over SSH](docs/integration/remote-ssh.md)
- [CLI reference](docs/cli.md)
- Platforms in progress: macOS (implemented, not released yet, manual tests pending: [installation](docs/install-macos.md), [ADR 0048](docs/adr/0048-macos-support.md), [plan](docs/design/macos.md), [manual test plan](docs/macos-testing.md)); evaluation of an [Android approver app](docs/design/android.md)
- [Roadmap](docs/roadmap.md) (current status and how to resume, open decisions, platforms: macOS, Windows, WSL; backlog)
- [Operations](docs/operations.md)
- [Windows 11 support](docs/adr/0040-windows-11-support.md) and its [manual test plan](docs/windows-testing.md)
- [Releases and CI](docs/release.md)
- [Threat model](docs/security/threat-model.md)
Items and grants can ask for a fresh confirmation on every use (`sesa items policy <item> --confirm always`, `--confirm-each-use`), and the inbox review can create new folders/collections while placing ([ADR 0020](docs/adr/0020-always-confirm-and-placement-targets.md)).

- [ADRs](docs/adr/) (approver presence: [ADR 0023](docs/adr/0023-approver-presence.md))
- [Changelog](CHANGELOG.md), project rules: [CLAUDE.md](CLAUDE.md)

## Privacy

sesa has no telemetry and the project collects no data; what sesa stores locally and which connections it makes: [PRIVACY.md](PRIVACY.md).

## License

Copyright (C) 2026 the sesa authors.

sesa is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (SPDX: `GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full text.
