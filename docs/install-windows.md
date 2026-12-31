# Install sesa on Windows 11 (from zero)

This guide takes a Windows 11 machine from nothing to Claude Code using secrets through sesa. It follows the steps of the first real installation (sesa 0.4.0). Background and all options: [howto](howto.md), [ADR 0040](adr/0040-windows-11-support.md). Linux: [install-linux.md](install-linux.md).

What you need: Windows 11 (x64 or arm64; on arm64 take the `_arm64` files where this guide says `_x64`), an administrator account for the installation, the account you work with (a standard user is fine and recommended), and a Vaultwarden or Bitwarden account.

## 1. Prerequisites

Open **PowerShell** (as the user you work with; `winget` asks for elevation itself where needed):

```powershell
winget install --id Git.Git -e --scope machine              # Git for Windows: Git Bash is the shell of agent commands
winget install --id Microsoft.PowerShell -e --scope machine # PowerShell 7 (optional)
ssh -V                                                      # OpenSSH Client of Windows, 8.6 or newer
```

If `ssh -V` fails, add the Windows feature in an **administrator** PowerShell:

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

Why: agents (Claude Code) write POSIX shell syntax; sesa runs their command strings in Git Bash when it is installed (`[exec] shell = "auto"`: Git Bash, then PowerShell 7, then `cmd.exe`). The ssh tools use only the OpenSSH Client in `C:\Windows\System32\OpenSSH`. The WebView2 runtime of the GUI is part of Windows 11; the MSI installs it if it is missing.

## 2. Install sesa

1. Download `sesa_X.Y.Z_x64.msi` (arm64: `sesa_X.Y.Z_arm64.msi`; if the x64 version is installed on an arm64 machine, uninstall it first) and `SHA256SUMS` from the [releases page](https://github.com/ddimension/sesa/releases).
2. Compare the checksum:

   ```powershell
   Get-FileHash .\sesa_X.Y.Z_x64.msi    # must match the line in SHA256SUMS
   ```

3. Run the MSI. It is **not signed** yet: SmartScreen shows "Windows protected your PC" (More info, Run anyway) and UAC names an unknown publisher. Silent install from an administrator shell: `msiexec /i sesa_X.Y.Z_x64.msi /qn /l*v install.log`.

The MSI installs into `C:\Program Files\sesa` (`sesa-gui.exe`, `sesad.exe`, `sesa.exe` and helpers), puts that folder on the system `PATH`, adds a Start menu entry and a logon task for the installing user. Every other user starts the sesa GUI once (Start menu): it starts `sesad` and sets up that user's own logon task (no administrator rights needed), so from the next logon on `sesad` runs without the GUI, as for the installing user. Until then the CLI and the MCP server start `sesad` when they need it. The GUI does this only once per user and only while `autostart_daemon` is on (default): after `sesa daemon uninstall` the task stays removed (`sesa daemon install` brings it back).

Open a **new** terminal afterwards so that `PATH` includes sesa:

```powershell
sesa --version
```

## 3. First start and vault login

1. Start **sesa** from the Start menu (as the user you work with). It starts `sesad` if needed; a tray icon appears.
2. **Servers & Accounts**: add your server (Vaultwarden URL) and your account, then **Log in** (master password, 2FA if enabled). The login and all approvals happen in the GUI: on Windows the terminal approver is off by default (`[approver] cli = false`).
3. Check the setup:

   ```powershell
   sesa doctor
   ```

   Expected: all `ok`; `approver.hello` warns until Windows Hello is set up (next step).

**Windows Hello (recommended).** Set up a PIN in Settings, Accounts, Sign-in options (needs a TPM). sesa then confirms approvals with Windows Hello (`[approver] hello_confirm = "auto"`), so that other programs running as your user cannot approve in your name. Without Hello, approvals work but are not protected against such programs.

## 4. Claude Code

Install Claude Code for your user and add its folder to your `PATH`:

```powershell
irm https://claude.ai/install.ps1 | iex
$p = [Environment]::GetEnvironmentVariable('Path','User')
if ($p -notlike '*\.local\bin*') { [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ";$env:USERPROFILE\.local\bin"), 'User') }
```

Connect sesa (once per user), in a **new** terminal:

```powershell
claude mcp add --scope user sesa -- sesa mcp --agent auto
claude mcp list            # sesa: ... ✔ Connected
sesa integrate claude-code --user   # optional: hook and instruction snippet below %USERPROFILE%\.claude
```

Start Claude Code in a project folder (`cd C:\Users\me\myproject; claude`), log in to Claude, and ask for something that needs a secret, for example:

> Use sesa to run a command that prints only the length of the password of my item "test login", and tell me the exit code.

What happens:

1. Claude calls `pair_project`; the sesa GUI shows a pairing request for the project. Approve it. sesa writes `<project>\.sesa\agent.toml` (no secrets) and adds `.sesa/` to `.gitignore`.
2. Claude calls `run_with_secrets`; the GUI shows the approval (pick the item if Claude did not name one). The command runs in Git Bash with the value in an environment variable; its output is masked.
3. Claude notes the item names (never values) in the project's `CLAUDE.md`. Later calls reuse the grant without a new prompt while it is valid.

## 5. Optional

- **ssh tools** (`ssh_exec`, `ssh_copy`): need the OpenSSH Client (step 1) and a vault item for the host: an SSH key item with the custom field `ssh_hosts`, or a login item with the URI `ssh://host`. Details: [ssh-agent.md](integration/ssh-agent.md#the-ssh-tools-on-windows).
- **sesa ssh-agent** for your own `ssh` and `git`: `sesa ssh-agent enable`, `sesa daemon reload`, then `sesa ssh-agent env | Invoke-Expression`. Details: [ssh-agent.md](integration/ssh-agent.md#windows).
- **Windows hosts as ssh targets**: secrets for remote commands need a POSIX login shell on the host (Git Bash as `DefaultShell` of its OpenSSH server); see [Windows as the remote host](integration/ssh-agent.md#windows-as-the-remote-host).
- **Attach a Linux hub** (for example the office PC): the link runs `ssh <hub> sesa link-stdio` non-interactively, so you need an ssh key without a passphrase or loaded into the Windows ssh-agent service, its public key in the hub user's `authorized_keys`, and sesa 0.4.0 or newer on the hub. Then **Hubs**, **Attach hub** in the GUI. Details: [hub.md](integration/hub.md#windows-desktops-and-ssh_forward-link--stdio).

## 6. Upgrade and remove

- **Upgrade:** install the newer MSI over the old one. It ends all running sesa programs of all users (accounts lock; the MCP servers of running agents stop too), replaces the files and keeps your configuration, pairings and grants. Then start sesa again and unlock, and reconnect the MCP server in Claude Code (`/mcp`, sesa, Reconnect) or restart Claude Code. Downgrades are refused.
- **Remove:** other users first run `sesa daemon uninstall` (removes their logon task; their GUI does not set it up again), then Settings, Apps, sesa, Uninstall. Your configuration (`%APPDATA%\sesa`) and state (`%LOCALAPPDATA%\sesa`) stay; delete them by hand for a clean slate.

Details: [operations](operations.md#install-upgrade-and-remove-on-windows).

## 7. Updates

The sesa GUI checks `github.com` for a new release after start and once a day, notifies you and shows it on the **Status** page. **Install update** there downloads the MSI, checks its signature and runs it: confirm the administrator prompt; `sesad` and all sesa programs are stopped (accounts lock, reconnect the MCP server afterwards) and the GUI starts again. A copy run from the zip is only notified. To switch the check off: `sesa config set update.check false` (or Settings, Updates).

**winget** (once the package is accepted):

```powershell
winget install ddimension.sesa
winget upgrade ddimension.sesa
```

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `sesa` not found | open a new terminal; check that `C:\Program Files\sesa` is on the system `PATH` |
| `the CLI approver is disabled; use the sesa GUI` | expected on Windows: approve and log in in the GUI, or enable the terminal approver with `sesa config set approver.cli true` and confirm in the GUI |
| GUI shows "sesad is not running" | **Start sesad** in the banner; log: `%LOCALAPPDATA%\sesa\sesad.log` |
| Claude Code's `claude mcp list` shows sesa failed | `sesa` must be on `PATH` for Claude Code: restart the terminal after the MSI install |
| `ssh_exec` with a password: `ssh_askpass: exec(...)` | sesa was updated while Claude Code ran: reconnect the MCP server |
| hub stays down: `its version has no sesa link-stdio` | upgrade sesa on the hub to 0.4.0 or newer |

More checks: [windows-testing.md](windows-testing.md).
