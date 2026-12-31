# Install sesa on Linux (from zero)

This guide takes a Debian or Ubuntu desktop (amd64 or arm64; on arm64 the file names end in `arm64` / `aarch64`) from nothing to Claude Code using secrets through sesa. AlmaLinux / EL10 differs only in step 1. Background and all options: [howto](howto.md). Windows: [install-windows.md](install-windows.md).

What you need: a Linux desktop with a graphical session (GNOME, KDE, ...), `sudo`, and a Vaultwarden or Bitwarden account.

## 1. Install sesa

**Debian / Ubuntu, APT repository (recommended; `apt upgrade` updates sesa):**

```bash
sudo apt install curl openssh-client git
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

**AlmaLinux 10 / EL10:** download the RPMs from the [releases page](https://github.com/ddimension/sesa/releases), then:

```bash
sudo dnf install epel-release            # for the tray library of sesa-gui
sudo dnf install ./sesa-X.Y.Z-1.el10.x86_64.rpm ./sesa-gui-X.Y.Z-1.el10.x86_64.rpm # arm64: the .aarch64.rpm files
```

The packages install `sesa`, `sesad` and `sesa-gui` into `/usr/bin`, the polkit policy for quick unlock and the systemd user unit `sesad.service`. Remove an older copy in `~/bin` or `~/.local/bin` (`sesa doctor` warns when one shadows `/usr/bin`).

## 2. Start the daemon

```bash
systemctl --user enable --now sesad
sesa daemon status
```

Optional, so that `sesad` keeps running after you log out (for remote access, a hub or agents in `tmux`): `sudo loginctl enable-linger $USER`.

Without the unit, every `sesa` command, `sesa mcp` and the GUI start `sesad` on demand.

## 3. First start and vault login

1. Start **sesa** from the application menu (or `sesa-gui`). A tray icon appears; stock GNOME needs the AppIndicator extension (`sudo apt install gnome-shell-extension-appindicator`, log in again).
2. **Servers & Accounts**: add your server (Vaultwarden URL) and your account, then **Log in** (master password, 2FA if enabled). The terminal works too: `sesa login <account>`.
3. Check the setup:

   ```bash
   sesa doctor
   ```

Optional: **quick unlock** with your login password or fingerprint through polkit (Settings, Quick unlock), and **GUI autostart** at login (Settings, autostart).

## 4. Claude Code

```bash
curl -fsSL https://claude.ai/install.sh | bash     # installs to ~/.local/bin (add it to PATH if the installer says so)
claude mcp add --scope user sesa -- sesa mcp --agent auto
claude mcp list                                   # sesa: ... ✔ Connected
sesa integrate claude-code --user                 # optional: hook and instruction snippet in ~/.claude
```

Start Claude Code in a project (`cd ~/myproject && claude`) and ask for something that needs a secret, for example:

> Use sesa to run a command that prints only the length of the password of my item "test login", and tell me the exit code.

What happens:

1. Claude calls `pair_project`; the sesa GUI (or `sesa approve` in a terminal) shows a pairing request for the project. Approve it. sesa writes `<project>/.sesa/agent.toml` (no secrets) and adds `.sesa/` to `.gitignore`.
2. Claude calls `run_with_secrets`; approve the request (pick the item if Claude did not name one). The command gets the value in an environment variable; its output is masked.
3. Claude notes the item names (never values) in the project's `CLAUDE.md`. Later calls reuse the grant without a new prompt while it is valid.

## 5. Optional

- **ssh tools** (`ssh_exec`, `ssh_copy`): a vault item for the host: an SSH key item with the custom field `ssh_hosts`, or a login item with the URI `ssh://host`. Details: [ssh-agent.md](integration/ssh-agent.md).
- **sesa ssh-agent** for your own `ssh` and `git`: `sesa ssh-agent enable`, `sesa daemon reload`, `export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/sesa/ssh-agent.sock`. Details: [ssh-agent.md](integration/ssh-agent.md).
- **Remote hosts and hubs**: `sesa remote add <host>` gives agents on a server access through your desktop; a hub serves CI runners and other desktops. Details: [remote-ssh.md](integration/remote-ssh.md), [hub.md](integration/hub.md).

## 6. Upgrade and remove

- **Upgrade:** `sudo apt update && sudo apt install --only-upgrade sesa sesa-gui`, then `systemctl --user restart sesad` (locks all accounts) and quit and restart the GUI (closing the window keeps it running). A running Claude Code keeps the old `sesa mcp`: reconnect it (`/mcp`, sesa, Reconnect) or restart Claude Code.
- **Remove:** `systemctl --user disable --now sesad; sudo apt remove sesa sesa-gui`. Configuration (`~/.config/sesa`) and state (`~/.local/state/sesa`) stay; delete them by hand for a clean slate.

## 7. Updates

The sesa GUI checks `github.com` for a new release after start and once a day, notifies you and shows it on the **Status** page with the way to update:

- APT: `sudo apt update && sudo apt install --only-upgrade sesa sesa-gui` (the repository can be a few hours behind the release).
- AlmaLinux / EL: download both RPMs from the release page, `sudo dnf install ./sesa-*.rpm`.
- AppImage: download the new file and replace the old one.

Then restart the daemon and the GUI (see above). To switch the check off: `sesa config set update.check false` (or Settings, Updates). `sesa doctor` shows `update.available` when the GUI has seen a newer release.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| no tray icon on GNOME | install and enable the AppIndicator extension, log in again |
| `sesa doctor` warns about a binary in `~/bin` | remove the old copy; the package lives in `/usr/bin` |
| `the CLI approver needs a terminal` | approve in the GUI, or run `sesa approver unlock` in a terminal |
| Claude Code's `claude mcp list` shows sesa failed | `sesa` must be on `PATH` of the shell that starts Claude Code |
| `ssh_exec` with a password: `ssh_askpass: exec(...)` | sesa was updated while Claude Code ran: reconnect the MCP server |

More: [howto](howto.md), [operations](operations.md).
