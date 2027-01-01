# Privacy policy

sesa is self-hosted software that runs on your own computer. It has no accounts of its own, no telemetry, no analytics and no crash reporting. The sesa project operates no server that receives data from sesa, and it collects nothing about you.

This policy covers the sesa programs (`sesa`, `sesad`, `sesa-mcp`, `sesa-gui`) from the official releases at <https://github.com/ddimension/sesa/releases>, the APT repository, winget and the macOS, Windows and Linux packages built from them.

## Data sesa stores on your computer

All of it stays in your user profile (Linux: `~/.config/sesa`, `~/.local/state/sesa`, `$XDG_RUNTIME_DIR/sesa`; macOS: `~/.config/sesa`, `~/Library/Application Support/sesa`; Windows: `%APPDATA%\sesa`, `%LOCALAPPDATA%\sesa`) and is never sent to the sesa project:

- configuration: your Vaultwarden/Bitwarden server URLs and account names, rules, paired agents and settings;
- session data for your vault accounts (encrypted vault data and tokens, protected as described in [docs/architecture.md](docs/architecture.md)); the master password is not stored;
- grants, pending approvals and the audit log (who asked for which item and field, when, with which reason and command; secret values are never logged);
- the ssh host-key inventory (host names, addresses and public host keys).

You can delete this data at any time by removing these directories; uninstalling the package leaves them in place.

## Connections sesa makes

sesa only connects where you configure it to:

- **Your vault server.** sesa signs in to the Vaultwarden or Bitwarden server you add, fetches your vault and keeps a live-update connection to it, as the official Bitwarden clients do. What that server stores is governed by its operator.
- **Hosts you or your agents use.** `ssh_exec`, `ssh_copy` and related tools connect to the ssh hosts named in an approved request, optionally through a jump host or proxy you name.
- **Hubs and relays you attach.** When you pair sesa instances with each other, approval requests (agent, reason, command, item names, no secret values) travel between them over the connection you set up.
- **Request review (off by default).** With `[review.llm] enabled = true`, the daemon sends request metadata (agent, reason, command, item names, hosts, field and variable names, never secret values) to the model endpoint you configure, by default a local one on `127.0.0.1`. See [ADR 0037](docs/adr/0037-request-review.md).
- **Update check (GUI, on by default).** While `sesa-gui` runs, it downloads `latest.json` of the latest release from GitHub Releases 30 seconds after start and then daily, to announce a newer version; nothing about you or your vault is sent. On Windows, an update you confirm downloads the signed MSI from the same release. GitHub receives the usual request data (IP address, user agent); see the [GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement). Turn it off with `[update] check = false` in the configuration. See [ADR 0041](docs/adr/0041-update-notifications-and-signed-updates.md).

Downloading sesa from GitHub, the APT repository (GitHub Pages) or winget is subject to the privacy policies of those services.

## Secret values

sesa hands secret values only to the command or program you approved, and never to the AI agent that asked for them. Values are masked in command output and never written to logs, the audit log or the review model.

## Changes and contact

Changes to this policy are recorded in the repository history of [PRIVACY.md](https://github.com/ddimension/sesa/blob/main/PRIVACY.md). Questions: open an issue at <https://github.com/ddimension/sesa/issues>.
