# sesa user guide (how-to)

A task-oriented walkthrough from a fresh install to daily use. It shows every function once with a working example and links to the detailed reference instead of repeating it. All names (`vault.example.com`, `alice@example.com`, item `db-prod`) are dummies.

Reference documents: [CLI](cli.md), [GUI](gui.md), [operations](operations.md), [releases](release.md), [config example](examples/config.toml), [integrations](integration/generic.md), [ADRs](adr/).

## Quick start (GUI only)

The shortest path from download to a first approved request, everything in the desktop GUI.

1. **Install.** On Windows 11: run the MSI from the release page ([Windows 11](#windows-11)). On Debian/Ubuntu: add the APT repository and `sudo apt install sesa sesa-gui` ([Install](#2-install)). Otherwise download the release assets from the GitHub release page: the GUI (`sesa-gui_X.Y.Z_amd64.deb` or the `.AppImage`) and `sesa-X.Y.Z-x86_64-unknown-linux-gnu.tar.gz` (contains `sesa` and `sesad`). Install the `.deb` (or make the `.AppImage` executable) and copy `sesa` and `sesad` to `~/bin` (must be on `PATH`). Details: [Install](#2-install).
2. **Start the GUI** (`sesa-gui`, or from the application menu). It starts `sesad` itself and opens on the **Status** page. If a banner says "sesad is not running", press **Start sesad**.
3. **Add your Vaultwarden server.** Sidebar **Servers & Accounts** → **Add server** → enter the URL (e.g. `https://vault.example.com`) → **Test connection** (detects SSO) → **Save**.
4. **Add your account.** **Add account** → choose the server, enter the email (e.g. `alice@example.com`), choose *master password* or *SSO* → **Save**.
5. **Log in.** On the **Status** page (or Servers & Accounts) press **Log in** next to the account: SSO opens the browser, then enter the master password (and the TOTP code if asked) → **Unlock**. The account shows `unlocked`.
6. **Connect an agent** (one command in the agent's own setup, e.g. Claude Code: `claude mcp add --scope user sesa -- sesa mcp --agent auto`; others in [Connect an agent](#5-connect-an-agent)). The first time the agent uses sesa in a project, a **pairing** window appears: compare the code, optionally assign a search scope, press **Approve**.
7. **Approve access.** When the agent asks for a secret, the approval window shows agent, project, item, fields and reason. Choose the duration (once ... unlimited) and press **Approve**, or **Deny** (the default). If the agent did not name an item, pick it in the window.
8. **Watch and manage.** **Status** shows accounts, agents and counters; **Activity** every access; **Grants** lets you edit or revoke grants; **Inbox** holds secrets the agent created, to be reviewed and placed in your vault.
9. **Locking.** Lock with **Lock** on Servers & Accounts or **Lock all** in the tray. sesa locks automatically when the screen locks, before suspend and after idle time; each is configurable on **Settings** (`lock.on_screen_lock`, `lock.on_sleep`, `lock.idle_lock_secs`). Unlocking again is the **Unlock** button on the Status page.

Everything else (CLI, `sesa run`, inbox, ssh-agent, remote hosts, CI) follows in the sections below.

## Contents

0. [Quick start (GUI only)](#quick-start-gui-only)
1. [What sesa is](#1-what-sesa-is)
2. [Install](#2-install)
3. [First start](#3-first-start)
4. [Connect Vaultwarden](#4-connect-vaultwarden)
5. [Connect an agent](#5-connect-an-agent)
6. [Approvals and grants](#6-approvals-and-grants)
7. [Using secrets](#7-using-secrets)
8. [MCP tools for agents](#8-mcp-tools-for-agents)
9. [Agent-created secrets and the inbox](#9-agent-created-secrets-and-the-inbox)
10. [Search scope for agents](#10-search-scope-for-agents)
11. [SSH agent, credential helpers, Sends](#11-ssh-agent-credential-helpers-sends)
12. [Vault-compatible API and `sesa integrate`](#12-vault-compatible-api-and-sesa-integrate)
13. [Remote servers](#13-remote-servers)
14. [Containers and devcontainers](#14-containers-and-devcontainers)
15. [Hub, OIDC workload identity, GitLab CI](#15-hub-oidc-workload-identity-gitlab-ci)
16. [Status, activity and audit log](#16-status-activity-and-audit-log)
17. [Settings](#17-settings)
18. [Troubleshooting](#18-troubleshooting)

## 1. What sesa is

sesa gives AI agents (Claude Code, Codex, scripts, CI jobs) access to individual Vaultwarden items and fields, the way an ssh-agent gives access to keys: the daemon `sesad` holds the unlocked vault, an agent asks for access, and you approve it in the GUI or on a terminal. The approval creates a **grant** (which fields, for how long, for which commands, from where). Values never reach the model: `sesa run` and the MCP tool `run_with_secrets` inject them only into the environment of the command the agent wants to run, and the output is masked before the agent sees it. Everything the agent does is audited, and grants can be revoked in the GUI, the CLI or by deleting a field in Vaultwarden. Masking is a guard against accidents, not a boundary against a malicious command; read the [threat model](security/threat-model.md) for the limits. Concept: [concept.md](concept.md), architecture: [architecture.md](architecture.md).

Roles: the **approver** is you (GUI, or `sesa approve` and friends after a presence check on a terminal); the **agent** is any program that authenticates with a key from `sesa pair`; the **daemon** enforces the difference.

## 2. Install

Step-by-step guides from zero, including Claude Code: [Linux](install-linux.md), [Windows 11](install-windows.md).

### From a GitHub release

A tag `vX.Y.Z` publishes a release with these assets (details: [release.md](release.md)):

**Debian / Ubuntu (amd64 and arm64), recommended:** the APT repository [ddimension/debian_repository](https://github.com/ddimension/debian_repository) carries every release (`sesa`: `sesad` + `sesa` in `/usr/bin`, polkit policy, systemd user unit; `sesa-gui`); updates come with `apt upgrade`:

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

Remove an older copy in `~/bin` or `~/.local/bin` afterwards (`sesa doctor` warns when one shadows `/usr/bin`). After an upgrade restart the daemon (`systemctl --user restart sesad`, this locks all accounts) and quit and restart the GUI (closing the window keeps it running).

Without the repository, from the release page:

| Asset | Contents |
| --- | --- |
| `sesa-X.Y.Z-x86_64-unknown-linux-gnu.tar.gz` (also `aarch64`) | `sesa`, `sesad` (glibc 2.39 or newer) |
| `sesa-X.Y.Z-x86_64-unknown-linux-musl.tar.gz` | fully static `sesa`, `sesad` (any Linux x86_64; also built for `aarch64`; also what `sesa remote add` copies to servers) |
| `sesa-gui_X.Y.Z_amd64.deb`, `sesa-gui_X.Y.Z_amd64.AppImage` (arm64: `_arm64.deb`, `_aarch64.AppImage`) | the desktop GUI |
| `sesa_X.Y.Z_x64.msi` and `_arm64.msi`, Windows `.zip` | Windows 11: CLI, daemon, GUI and helpers ([below](#windows-11)) |
| `SHA256SUMS`, `*.cdx.json` | checksums and SBOMs |

```bash
gh release download vX.Y.Z --repo ddimension/sesa --dir sesa-release   # or download in the browser
cd sesa-release && sha256sum -c SHA256SUMS --ignore-missing
tar xzf sesa-X.Y.Z-x86_64-unknown-linux-gnu.tar.gz
install -m 755 sesa sesad ~/bin/          # or any directory on PATH
sudo apt install ./sesa-gui_X.Y.Z_amd64.deb   # GUI (or: chmod +x the .AppImage and run it)
```

The tarball contains only the CLI and the daemon; the GUI is a separate package. The two binaries find each other (`sesad` is looked up next to `sesa`, then in `PATH`).

### Windows 11

Run `sesa_X.Y.Z_x64.msi` from the release page (unsigned: SmartScreen asks for confirmation), then open a new terminal (for `PATH`). [Git for Windows](https://git-scm.com/download/win) is recommended (shell of the commands); the ssh tools need the Windows feature **OpenSSH Client**. Upgrade by installing the newer MSI; uninstall in Settings, Apps. Details: [operations](operations.md#install-upgrade-and-remove-on-windows).

### From source

```bash
scripts/build.sh              # release build into $SESA_RELEASE_ROOT/<version>/<platform>/ (also the static musl build; --no-static skips it)
scripts/build.sh --with-gui   # also the GUI (docker or podman build container)
scripts/install.sh            # copies sesa, sesad (and sesa-gui, if built) to ~/bin
scripts/install.sh --desktop  # also the application menu entry and icon of the GUI
```

`scripts/install.sh` also creates the helper symlinks `~/bin/docker-credential-sesa` and `~/bin/git-credential-sesa` (both point to `sesa`, see [section 11](#11-ssh-agent-credential-helpers-sends)) and copies the static binaries to `~/.local/share/sesa/remote/linux-x86_64-musl` for `sesa remote`. Make sure `~/bin` is on the `PATH` of your shells **and** of the shells your agents use. Build details: [operations.md](operations.md).

## 3. First start

- **Daemon.** Nothing has to be started by hand: every `sesa` command that needs the daemon, `sesa mcp` and the GUI start `sesad` themselves when nothing answers on the socket (log: `<state dir>/sesad.log`). Disable with `autostart_daemon = false` in `config.toml` or `SESA_NO_AUTOSTART=1`. Control it explicitly:

  ```bash
  sesa daemon status      # running? pid, version (warns when it differs from the installed sesa)
  sesa daemon start       # also works when autostart is disabled
  sesa daemon restart     # needed after an update; locks all accounts
  ```

- **systemd (optional).** `contrib/systemd/sesad.service` is a user unit; install it manually: `install -Dm644 contrib/systemd/sesad.service ~/.config/systemd/user/sesad.service && systemctl --user enable --now sesad`. A daemon started by systemd has no display, so it never launches the GUI on demand. See [operations](operations.md#systemd-user-unit).
- **Windows.** The daemon log is `%LOCALAPPDATA%\sesa\sesad.log`. Instead of the systemd unit there is a logon task (`sesa daemon install`); the GUI autostart is an entry under `HKCU\...\Run`.
- **GUI.** Start `sesa-gui` (application menu, or from a shell). It opens the dashboard on the **Status** page (accounts that are locked show **Unlock** / **Log in** there); `sesa-gui --background` starts only the tray icon and opens windows when an approval arrives. The sidebar shows Status, Approvals, Inbox, Grants, Agents, Activity, Items, Servers & Accounts, Hubs and Settings. A second `sesa-gui` only opens the dashboard of the running one. If `sesad` is not running a banner offers **Start sesad**.
- **Tray.** Menu entries: *Pending approvals (n)*, *Reopen approval window*, *Open dashboard*, *Lock all*, *Quit*. The icon gets a red dot while requests wait. Stock GNOME needs the AppIndicator extension (`gnome-shell-extension-appindicator`, log in again after enabling it); without a tray the notifications and the approval window still work.
- **GUI autostart at login:** Settings page, switch *autostart* (writes `~/.config/autostart/sesa-gui.desktop`). The reverse also works: when an approval is pending and no approver is connected, `sesad` starts `sesa-gui` itself if it has a display (`[gui] autostart_on_approval`).

More: [gui.md](gui.md#application-windows), [operations](operations.md#autostart-p28).

## 4. Connect Vaultwarden

### Add a server and an account

GUI: **Servers & Accounts**, *Add server* (enter the URL and press *Test connection*; the id and the SSO flag are suggested), then *Add account* (server, email, master password or SSO, default).

CLI:

```bash
sesa server add --id home --url https://vault.example.com --sso auto    # connection test + SSO detection
sesa server list
sesa server test home
sesa account add --server home --email alice@example.com --auth password --default
sesa account list
```

Without arguments `sesa server add` and `sesa account add` run a wizard. `--skip-test` (with an explicit `--sso true|false`) does not contact the server. Both commands write `config.toml` with comments kept and reload the daemon. `sesa server edit|remove` and `sesa account remove` change or delete entries.

Authentication methods:

| `--auth` | Login |
| --- | --- |
| `password` | email + master password, then a TOTP prompt if two-step login is on |
| `sso` | browser login (sesa opens the URL and prints it), then the master password to unlock; only for instances with `sso = true` |

An API-key login (`auth = api_key`) exists in the configuration schema but the backend does not support it yet ([vaultwarden-backends.md](vaultwarden-backends.md)); use password or SSO.

**Several servers, accounts and organisations.** Add as many `server`/`account` pairs as you like (`--default` marks the account used when none is named). Items of the organisations an account belongs to appear under that account (item references look like `vw://home/alice/org:Ops/<uuid>`, see section 7); there is nothing extra to configure.

### Login, unlock, lock

```bash
sesa login alice                  # master password (no echo), TOTP or SSO browser as needed; also opens a CLI approver session
sesa login alice --device         # "login with device": approve on another logged-in device, compare the fingerprint phrase
sesa lock alice                   # lock one account (no argument: all)
sesa unlock alice                 # quick unlock if available, else the full login
```

In the GUI use *Log in* / *Lock* on the account row; the login dialog asks for what the daemon needs (quick unlock PIN, master password, TOTP, SSO browser).

`--device` only works when the account allows it: `unlock = ["password", "device"]` in the `[[account]]` entry (see [examples/config.toml](examples/config.toml)).

### Quick unlock (PIN, polkit, fingerprint)

After a lock the vault key stays in memory wrapped by a PIN or released by polkit or a fingerprint reader:

```bash
sesa quick-unlock enable alice --method pin --lifetime 24h    # while unlocked; asks for the PIN
sesa quick-unlock status
sesa quick-unlock disable alice                               # wipes the key
```

On Windows the methods are PIN and Windows Hello (`--method hello`); polkit and fingerprint are not available. The GUI Settings page has the same table per account. The remember token for two-step login goes to the desktop keyring when there is one (Windows: the Windows Credential Manager; file fallback on headless hosts). Details: [operations](operations.md#quick-unlock-device-login-keyring-p29), [ADR 0010](adr/0010-quick-unlock-and-device-login.md).

### Auto-lock

The `[lock]` section locks all accounts on screen lock (`on_screen_lock`), suspend (`on_sleep`) and, optionally, after idle time: `sesa config set lock.idle_lock_secs 15m` (`off` disables it). On Windows screen lock, logoff and suspend lock too. Grants stay valid while locked; accesses simply fail until you unlock again. The GUI tray has **Lock all**.

## 5. Connect an agent

An agent must be **paired** once; you approve the pairing. The agent then authenticates with an Ed25519 key (`~/.config/sesa/agents/<name>.key`, mode 0600) that never leaves its machine (Windows: `%APPDATA%\sesa\agents`, owner-only access).

### Recommended: per-project self-pairing over MCP

```bash
claude mcp add --scope user sesa -- sesa mcp --agent auto
```

Start the agent in a project. On the first call it is told to call `pair_project`; you see "Pairing request: claude-code@myproj (claude-code) for project /path/to/myproj" in the GUI or in `sesa approve` and approve it. sesa writes `<project>/.sesa/agent.toml` (no secrets), adds `.sesa/` to the project's `.gitignore` when the project is a git repository (never commit it), and the agent documents its usage in the project's `CLAUDE.md` or `AGENTS.md`. Details: [agent-auth.md](agent-auth.md#per-project-self-pairing-p24).

### Fixed identity with `sesa pair`

```bash
sesa pair --name my-agent                      # creates agents/my-agent.key, waits for your approval
sesa pair --name my-agent --scope 'collection:alice/Ops/Infra'   # also propose a search scope (section 10)
# approve on the other side:
sesa approve                                   # interactive terminal approver
sesa pending                                   # or list and decide headlessly
sesa decide <request-id> --approve --renew 1h
SESA_AGENT=my-agent sesa run --item db-prod --map DB_PASS=password --reason "migrate" -- ./migrate.sh
```

PowerShell sets the variable with `$env:SESA_AGENT = 'my-agent'`.

`--bearer` pairs with a token file instead (older mode). Agent commands pick their identity from `--agent`/`--key-file`/`--token-file`, `SESA_AGENT`/`SESA_TOKEN_FILE`, or the `.sesa/agent.toml` of the current project.

### Claude Code, Codex and others

Windows: see [Claude Code on Windows](integration/claude-code.md#windows-claude-code-native); the ssh tools use the OpenSSH Client of Windows ([requirements](integration/ssh-agent.md#the-ssh-tools-on-windows)).

| Agent | Guide | Registration |
| --- | --- | --- |
| Claude Code | [claude-code.md](integration/claude-code.md) | `claude mcp add --scope user sesa -- sesa mcp --agent auto` |
| Codex | [codex.md](integration/codex.md) | `[mcp_servers.sesa]` with `args = ["mcp", "--agent", "auto"]` in `~/.codex/config.toml` |
| opencode (v2) | [opencode.md](integration/opencode.md) | `sesa integrate opencode` |
| Gemini CLI | [gemini.md](integration/gemini.md) | same idea, see the guide |
| Anything with a shell | [generic.md](integration/generic.md) | `sesa run ...` |

Most client configurations are documented but were not run against every real client; each guide says which ones were.

### Agent rules

The MCP server hands the agent a fixed set of rules (never print or store values, remember only grant ids, no workarounds on denial, ...) and the tool descriptions repeat them. They are hints; everything that matters is enforced by the daemon. Text and background: [agent-rules.md](integration/agent-rules.md). Optional project snippet for `CLAUDE.md`/`AGENTS.md` is at the end of that file.

## 6. Approvals and grants

### The approval window

Every request opens the approval window (GUI) or shows up in `sesa approve`: agent, caller process chain, directory, host (`remote:` marker for relays), item, requested fields (names only), command, reason and why the prompt appears. **Nothing is denied by accident** (GUI: only Esc or a click on Deny denies, the window never takes the keyboard focus and ignores keys for 1.5 s after it appears; CLI: Enter/Esc deny); Approve and Deny are dimmed with a thin progress bar for the first second (Deny: half a second) and a blocked click says so; the Approve button names what it grants (`Approve for 1 hour · this command`), and a request with a command is limited to exactly that command unless you choose another pattern. An unanswered request is denied after `[policy] approval_timeout_secs`.

On Windows an allowing decision is additionally confirmed with Windows Hello when it is set up (`[approver] hello_confirm`, [gui.md](gui.md#windows-11)).

Decisions you can make while approving:

- **Duration:** `once`, `15m`, `1h` (default), `8h`, `1d`, `7d`, `30d`, `unlimited` (needs an extra confirmation).
- **Renew interval:** how often the agent's lease must be renewed (`1m` to `30d`).
- **Output mode:** `masked` (default), `exit-code-only` or `none`, which limits what the agent sees of command output.
- **Command pattern:** bind the grant to one command, the first word plus ` *`, or a glob (`*`, `?`).
- **Mapping:** untick fields or rename target variables.
- **Bindings:** project directory, relay host, container (service, image, devcontainer); *Confirm every use* makes each use ask again.

Headless equivalent:

```bash
sesa pending
sesa decide <request-id> --approve --duration 8h --output-mode masked --command-pattern 'psql *' --confirm-each-use
sesa decide <request-id> --deny
sesa approve <request-id> --item db-prod --map DB_USER=username,DB_PASS=password   # request without an item: you choose it
```

Requests without an item (`--hint netbox`), several parts in one call and `uri:` requests are handled by the same dialog (item picker, "extend an existing grant"); see [gui.md](gui.md#item-less-multi-part-and-extend-requests-p26d) and [cli.md](cli.md#interactive-approver-sesa-approve).

### Grants

```bash
sesa grants [--agent my-agent]       # list
sesa grants add --agent my-agent --item db-prod --map DB_PASS=password --expires 8h --command-pattern 'psql *'
sesa grants edit <grant-id> --expires 1d --output exit-code-only --confirm-each-use
sesa grants duplicate <grant-id> --agent other-agent
sesa revoke <grant-id>
sesa my-grants                       # agent side: own grants
sesa renew                           # agent side: extend the lease
```

GUI: **Grants** page (table with Edit, Duplicate, Revoke, *New grant*; search; grouped by agent and item). Once-grants are consumed by their first use. Items can require a fresh confirmation for every use even with a live grant: `sesa items policy db-prod --confirm always`.

### Approving on a terminal

The CLI approver (`approve`, `decide`, `grants`, `login`, ...) needs a **presence check** on a terminal: the first command asks for your quick-unlock PIN or master password and the session then covers that terminal for `[approver] cli_session` (default 10 minutes). Control it with `sesa approver unlock|lock|status`. Scripts and agents without a terminal cannot approve (by design); `[approver] cli = false` makes the GUI the only approver. **On Windows that is the default:** log in and approve in the GUI, or enable the terminal with `sesa config set approver.cli true` and confirm the change in the GUI. [ADR 0023](adr/0023-approver-presence.md).

### Where grants are stored, and revoking

Grants live in sesa's own database (`sesa.db` in the state directory), every entry signed with a key that sesa keeps in your personal vault (secure note `sesa grant signing key`, folder `sesa`; leave it alone). Nothing about grants is written into your items any more. Revoke in the GUI (Grants page) or with `sesa revoke <grant id>`; deleting the item in Vaultwarden also revokes its grants. After the upgrade from 0.2.18 or older the first unlock moves the old `agent_*` fields out of your items once (backup file `grants-backup-*.json` in the state directory). `sesa grants rekey` rotates the key. **Second computer of the same vault:** when you upgrade it after another computer created the key, its old grants are not signed automatically; they are listed as unsigned in `sesa status` and the GUI status page: run **`sesa grants adopt`** once (or use the button on the status page), check the list and confirm. `sesa grants purge-invalid` deletes rows that do not verify. Details: [ADR 0039](adr/0039-signed-local-grant-store.md), [operations](operations.md#signed-grant-store-g1-adr-0039).

## 7. Using secrets

### `sesa run`

The examples use POSIX shell syntax. On Windows, command strings of the MCP server run in the `[exec] shell` ([cli.md](cli.md#shell-of-command-strings-exec-shell)); there is no `memfd` or `fifo` file delivery.

```bash
# one item, mapped to environment variables of the command only
sesa run --item db-prod --map DB_USER=username,DB_PASS=password --reason "run migrations" -- ./migrate.sh

# reuse the approval later by its grant id (printed as "sesa: grant <id>" on stderr)
sesa run --grant <grant-id> -- ./migrate.sh

# several items in ONE call (one combined approval); never nest sesa run
sesa run --item netbox --map NETBOX_TOKEN=password --item "core switch" --map SWITCH_PASS=password -- netboxctl sync

# the approver picks the item
sesa run --map DB_USER,DB_PASS --hint "production database" --reason "migrate" -- ./migrate.sh

# find the item by URL
sesa run --item uri:https://netbox.example.com --map NETBOX_TOKEN=password -- ./sync.sh

# remote hosts with a password: give the login item the URI ssh://host.example.com, then
sesa ssh admin@host.example.com -- uptime            # sesa logs in with the vault password (no sshpass needed)
sesa ssh --forward-agent build1 -- git -C /srv/app pull   # the remote git needs ssh onward: each signature is approved separately
# forwarding is allowed for every host; to restrict it set [ssh_exec] forward_agent_hosts = ["build*.example.org"] in config.toml
sesa ssh --jump bastion --jump ops@hop2 web1 -- uptime   # through jump hosts (up to 3); a ProxyJump of ~/.ssh/config works the same
# (sesa run refuses ssh/scp/sftp/sshpass by default; [ssh_exec] refuse_in_run = false re-allows them,
#  e.g. `sesa run --pty --item ssh-host --map SSHPASS=password -- sshpass -e ssh admin@host`)

# config file with secrets, rendered to a private temporary file
sesa run --item db-prod --map DB_USER=username,DB_PASS=password --render app.conf.tpl -- ./migrate --config '{{file:app.conf.tpl}}'

# a field or an attachment as a FILE (kubeconfig, client certificates, keys)
sesa run --item cluster --file KUBECONFIG=attachment:kubeconfig.yaml -- kubectl get pods
sesa run --item api --file CERT=attachment:client.pem --file KEY=ssh.private_key -- curl --cert '{{file:CERT}}' --key '{{file:KEY}}' https://api.example.com

# store what a command prints as a new secret (capture-only: you approve the command itself)
sesa run --capture "ha token" --reason "import" -- sh -c "tr -d '\n' < secrets/ha_token"
```

Templates use `{{ NAME }}` with the filters `| json|yaml|shell|url`. `--file-mode memfd|fifo|tmpfs` chooses how files are handed over. Output is masked (`<concealed by sesa>`; `--no-mask` disables it); `sesa run` returns the exit code of the command; `--no-wait` exits with code 6 instead of waiting. `sesa get` prints values and is denied unless `[policy] allow_reveal = true`. Full description, exit codes and masking limits: [cli.md](cli.md#agent-commands).

Selectors for `--map`: `username`, `password`, `totp`, `notes`, `uri[n]`, `field:<name>`; cards: `card.number`, `card.code`, ...; identities: `identity.first_name`, ...; SSH keys: `ssh.private_key`, `ssh.public_key`. Table: [cli.md](cli.md#items-by-uri-cards-and-identities-p210b-adr-0013).

### Item references, secret ids, grant ids

An item is named by its name, its UUID, a `uri:<url>` or a full reference `vw://<server>/<account>/<scope>/<item>` (scope `personal`, `org:<org>` or `org:<org>/col:<collection>`). Every result also carries a stable `secret_id` (survives renames and moves) that you can use as `--item secret:<id>` or `--secret <id> --map NAME`, and a `grant_id` for `--grant`. Agents remember these ids instead of searching again.

### Field picker and profiles

Humans browse items in the GUI **Items** page: pick an item and fields, name the targets, copy the ready `sesa run` command or save a *profile*. On the CLI, item browsing needs an agent identity and shows only that agent's search scope:

```bash
sesa pick --agent my-agent --item db-prod --auto --prefix DB --format run   # prints a ready sesa run command
sesa pick --agent my-agent --item db-prod --auto --save db                  # also stores profile "db"
sesa profile save db --item db-prod --map DB_USER=username,DB_PASS=password
sesa profile list
sesa run --profile db --reason "migrate" -- ./migrate.sh
```

### Compare without revealing

```bash
sesa verify --item db-prod --field password --candidate-file config/db.env --extract env:DB_PASS --reason "drift check"
```

Prints `match` (exit 0) or `no_match` (exit 7); the value is never shown. See [ADR 0019](adr/0019-verify-and-secret-ids.md).

## 8. MCP tools for agents

`sesa mcp` is a stdio MCP server. No tool returns a secret value.

| Tool | What it does |
| --- | --- |
| `pair_project` | pairs the current project (only with `--agent auto`); you approve the pairing |
| `list_access` | lists the agent's own grants as handles (grant id, item, target names, status, expiry) |
| `list_items` | searches item metadata (names, paths, field names, attachment names) **inside the agent's search scope**; optional `query`, `type`, `path`, `uri` |
| `request_access` | asks for access to an item and fields (or without an item: `targets` + `hint`, you pick); returns a grant id. A dry run, no values are read |
| `run_with_secrets` | runs a command with secrets injected and masked output; takes `grant`, `item` + `mapping`, several `grants`/`items`, `files` (rendered templates), `file_mapping` (files and attachments) and `capture` (store output as a new secret); pass `timeout_secs` (the agent should always set the expected runtime); default 2 m, at most 15 m unless you change `[mcp] max_exec_timeout` / `default_exec_timeout` (see [operations.md](operations.md#mcp-exec-timeouts-t1)) |
| `create_secret` | asks sesa to GENERATE a new secret (password, passphrase, hex, base64, uuid, with presets such as `strong_shell_safe`), or to import a file with `value_file`, or to store an attachment; the entry lands in your inbox |
| `verify_secret` | answers `match` or `no_match` for a candidate file, command or literal against a stored field |
| `share_via_send` | shares a granted secret with a third party through a Bitwarden Send link; off by default, every call needs a fresh approval |
| `ssh_exec` | runs one command on a remote host through ssh with a vault key or password login; you approve `ssh <host> <command>`; `jump` routes it through up to 3 jump hosts (`ssh -J bastion <host> <command>`, every hop has its own login and pinned host key); `forward_agent` forwards sesa's agent to the destination for onward ssh/git (each signature is approved separately) |
| `ssh_su_exec` | like `ssh_exec`, but the command runs as another user through `su` (the su password comes from the vault); `su_user` may be a list for a chain such as `["root", "postgres"]` |
| `ssh_session` | commands on the CLI of a router, switch or firewall (Cisco, Aruba, HP, Huawei, Juniper, MikroTik, FortiGate): sesa opens the session, runs the enable step with the enable password from the vault and types the commands; you approve the profile and every command |
| `ssh_copy` | uploads or downloads a file or directory through scp; local paths stay inside the project |
| `list_hosts` | the hosts `ssh_exec` knows (facts, remembered key); no secrets |

Arguments and examples: [generic.md](integration/generic.md#mcp-server-sesa-mcp).

## 9. Agent-created secrets and the inbox

Agents never choose where a new secret lives. They create it and you place it:

```bash
sesa secret new --name "switch admin" --username admin --uri https://sw1.example.com --purpose "switch admin password"   # sesa generates the value
sesa secret new --name "ha token" --purpose import --value-file secrets/ha_token --remove-source                          # import a file (origin imported-file)
sesa secret new --existing "core switch" --target-field password --purpose rotate                                         # change a field of an existing item (after placing)
sesa secret list
```

The new entry goes to the inbox folder `sesa inbox` in the personal vault of `[inbox] account`, and the agent can use it at once through an automatic grant. Review and place it:

```bash
sesa inbox list
sesa inbox show <secret-id>
sesa inbox place <secret-id> --org Ops --collection Network --name "switch admin"        # new item into an organisation collection
sesa inbox place <secret-id> --new-folder "Infra/Switches"                               # personal vault, new folder
sesa inbox place <secret-id> --grant revoke                                              # end the agent's automatic grant
sesa inbox place --filter agent=claude-code,kind=new --org Ops --collection Network --dry-run   # bulk review table, changes nothing
sesa inbox place --filter origin=generated --use-hints --personal --yes                  # bulk place
sesa inbox discard <secret-id> --yes                                                     # delete permanently, revoke its grants
```

GUI: **Inbox** page (review dialog, bulk place and discard with filters, *New folder...* / *New collection...* in the placement picker, a *Keep / Revoke* choice for the agent's grant). New collections need a role that may create them. `--confirm always` stores the policy "confirm every use" with the item.

What happens to the creating agent's automatic grant is decided by `[inbox] auto_grant`: `unlimited` (default, stays), `until_placed` (revoked when you place it), `off` (no grant, every use needs an approval); loosening it is a guarded setting. `existing_item_grant_expiry` (default `1d`) applies to proposals against existing items. [ADR 0009](adr/0009-agent-created-secrets-and-inbox.md), [ADR 0032](adr/0032-adjustable-inbox-auto-grant.md), [operations](operations.md#inbox-for-agent-created-secrets-p27a).

## 10. Search scope for agents

An agent can only search what you assigned to it. Without scope entries `list_items` answers that nothing is assigned.

```bash
sesa agents scope add my-agent 'collection:alice/Ops/Infra'     # also: instance:, account:, vault:alice/personal, org:, folder:, item:
sesa agents scope list my-agent
sesa agents scope remove my-agent 'collection:alice/Ops/Infra'
sesa agents scope clear my-agent
sesa agents set my-agent --show-uri-hosts on --restrict-requests on
```

- **At pairing time:** the agent may propose entries with `sesa pair --scope ENTRY`; the approval shows them and you accept, edit (`--scope` / `--no-scope` when approving headlessly) or drop them.
- **Editing in the GUI:** Agents page, **Search scope** button (tree with checkboxes and a live preview of the visible items).
- **Override hint:** `--restrict-requests on` ("Warn when a request is outside this scope") does not forbid anything; requests outside the scope (including `uri:` requests) get a warning row in the approval, and you decide.

Entry syntax and examples: [cli.md](cli.md#search-scope-of-agents), [ADR 0011](adr/0011-agent-search-scope.md).

## 11. SSH agent, credential helpers, Sends

### SSH agent

`sesad` can serve SSH-key items of your vault through the OpenSSH agent protocol; the private key never leaves the daemon and every signature needs a grant or an approval that shows key, host and the requesting process.

```bash
sesa ssh-agent enable                  # guarded setting: confirm it in the GUI or with `sesa config accept`
eval "$(sesa ssh-agent env)"           # exports SSH_AUTH_SOCK (PowerShell: sesa ssh-agent env | Invoke-Expression)
sesa ssh-agent keys                    # SSH-key items, listed/granted state, public keys
ssh user@host.example.com              # approval window appears
sesa grants add --agent "ssh client" --item "deploy key" --map SSH_SIGN=ssh.sign --expires 8h --command-pattern 'ssh-sign *.example.com *'
```

Which keys ssh clients see is controlled by `[ssh_agent] expose`. Details, git commit signing, forwarding warnings: [ssh-agent.md](integration/ssh-agent.md).

### docker and git credentials

```bash
sesa docker setup --registry registry.example.com       # credHelpers entry; --all = credsStore; --podman for podman
sesa docker status
sesa docker import --dry-run                            # move plaintext auths from config.json into the inbox
sesa git setup --host gitlab.example.com --global       # credential.helper sesa
sesa git status
```

`docker-credential-sesa` and `git-credential-sesa` are symlinks to `sesa` created by `scripts/install.sh` (Windows: the MSI installs both as `.exe`); they must be on the `PATH` of docker and git. Every use needs a grant or an approval; the value goes only to the docker or git process. [credential-helpers.md](integration/credential-helpers.md).

### Sends and attachments

Attachments of an item are delivered only as files (`sesa run --file NAME=attachment:file.pem`, section 7) and stored with `sesa secret new --attach NAME=PATH`. Sharing with a third party through a Bitwarden Send is off by default:

```bash
sesa config set send.allowed true                       # guarded: confirm it
sesa share --item "customer portal" --field password --recipient "Alice at ACME" --reason "handover" --max-access 1 --expires 24h
sesa sends list
sesa sends revoke <send-id>                             # the link stops working at once
```

Every share needs a fresh approval that creates the Send; URL and password are shown to you only (unless `[send] url_to_agent`). [ADR 0015](adr/0015-share-via-send.md).

## 12. Vault-compatible API and `sesa integrate`

Tools that speak the HashiCorp Vault API (Terraform/OpenTofu `vault` provider, Vault CLI, GitLab runner `secrets: vault:`) read your items through a read-only API on a Unix socket (Windows: a named pipe, reached through the loopback bridge of `sesa run --vault`), without sesa code in the tool.

```bash
sesa config set vault_api.enabled true          # guarded: confirm it
sesa vault status
sesa integrate terraform --dir infra/           # writes the managed sesa_vault.tf (shows a diff and asks; --print only prints, --yes for scripts)
sesa run --vault-tcp -- tofu plan               # loopback bridge for providers that cannot use unix:// ; VAULT_TOKEN only in this command
sesa run --vault -- some-vault-client           # VAULT_ADDR=unix://... (Windows: http://127.0.0.1:<port>)
```

Other targets of `sesa integrate`: `docker`, `git` (aliases of the `setup` commands), `gitlab-runner`, `devcontainer`, `compose`; `sesa integrate --list` shows them. [vault-api.md](integration/vault-api.md), [terraform.md](integration/terraform.md), [ADR 0026](adr/0026-vault-api-subset.md).

## 13. Remote servers

Run agents on a build server or dev VM while vault, approval and secrets stay on your desktop. A relay (`sesad --relay`) on the remote host forwards agent connections through an SSH-forwarded socket.

```bash
sesa remote add build --dry-run        # show every planned change (ssh config diff, remote commands)
sesa remote add build                  # install static binaries, remote config, managed ssh block, pair (approve on this desktop)
ssh build                              # opens the forward; run sesa run / sesa mcp there as usual
sesa remote list
sesa remote status build
sesa remote upgrade --all              # after updating the desktop
sesa remote remove build --uninstall
```

`<ssh-host>` is an alias or host name exactly as for `ssh`; it must work without a prompt. The approval shows `remote: <host>`; the process data is reported by the relay and unverified. **Trust levels:** `shared` (default; other users of the remote account can use the connection, so only short grants of up to `[relay] shared_max_grant`, 15 minutes by default) and `personal`. Change it with `sesa agents set <relay> --relay-trust personal` or when approving the pairing (`--relay-trust`). `sesa remote add build --ssh-agent` also serves an ssh-agent socket there. The GUI Status page has the same flow (*Add remote...*). [remote-ssh.md](integration/remote-ssh.md), [ADR 0016](adr/0016-ssh-relay.md), [ADR 0018](adr/0018-multi-desktop-relay-and-trust.md), [ADR 0021](adr/0021-static-server-build-and-remote-comfort.md).

## 14. Containers and devcontainers

Not available on Windows.

Agents in local containers (devcontainer, compose, podman) mount the daemon socket and a static `sesa`, and must run under your uid. The approval then shows container, image and compose service and you can bind a grant to them.

```bash
sesa integrate devcontainer            # prints a devcontainer.json fragment (mounts, SESA_SOCKET, updateRemoteUserUID)
sesa integrate compose --service app   # prints a compose service fragment
sesa grants edit <grant-id> --compose-service app      # or --container-image ghcr.io/acme/app, --devcontainer-folder DIR
sesa grants edit <grant-id> --clear-container
sesa log --container app               # audit entries of that container
```

A connection from a container never gets the approver role; approve on the host. [containers.md](integration/containers.md), [ADR 0031](adr/0031-local-container-callers.md).

## 15. Hub, OIDC workload identity, GitLab CI

- **Hub.** A headless `sesad --hub` on a server holds an unlocked vault (best a dedicated Vaultwarden service account) and serves CI runner hosts without any inbound port: it opens outbound `ssh -R` tunnels to the gateways. Admins approve and unlock from their desktops.

  ```bash
  sesa hub key                                                   # on the hub: key and authorized_keys line for the gateways
  sesa hub gateway add runner-1 --ssh sesa@runner-1.example.com  # confirms host keys; then: sesa config accept
  sesa hub status
  sesa hub attach office-hub --ssh admin@hub.example.com         # on your desktop: approve for the hub
  sesa --hub office-hub pending
  ```

  The GUI **Hubs** page shows attached hubs. [hub.md](integration/hub.md), [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md), [ADR 0028](adr/0028-remote-approvers-for-the-hub.md).

- **OIDC workload identity.** CI jobs authenticate with their job token instead of a stored secret. Configure `[[oidc.issuer]]` on the hub or daemon, then check a token without creating anything:

  ```bash
  sesa oidc issuers
  sesa oidc test --issuer gitlab --token-file token.txt
  ```

  In a job: `sesa run --oidc-token-env SESA_ID_TOKEN --item switch-admin --map SW_PASS=password -- ./deploy.sh`. The first token of an unknown project waits for your approval; grants can be bound to claims (`--claim project_path=group/app`). [gitlab-ci.md](integration/gitlab-ci.md), [ADR 0029](adr/0029-oidc-workload-identity.md).

- **GitLab runner hosts and templates.** `sesa integrate gitlab-runner` prepares a runner host with the docker executor; a ready-made CI template and component live in `contrib/gitlab/`. [gitlab-runner.md](integration/gitlab-runner.md), [ADR 0030](adr/0030-gitlab-runner-gateways.md).

## 16. Status, activity and audit log

```bash
sesa status                       # accounts, lock state, pending requests
sesa status --verbose --window 24h   # daemon, accounts, relays, active agents, counters, endpoints
sesa status --json | jq .         # stable fields for monitoring
sesa log -n 50                    # audit log (never values)
sesa log --follow                 # keep printing
sesa log --container app          # filter by container id, name, image or service
```

GUI: **Status** page (same report, refreshed every 5 seconds; a problem counter above 0 links to **Activity** with a filter) and **Activity** page (audit events). The audit log is `<state dir>/audit.jsonl`. Monitoring recipes: [operations](operations.md#status-and-monitoring-g2).

## 17. Settings

- **GUI:** Settings page. Every setting of `config.toml` is a form generated from a schema (search box, *Reset* returns to the default, comments in the file are kept). A shield marks guarded settings.
- **CLI:**

  ```bash
  sesa config get                          # all settings with value, source (file/default) and guarded flag
  sesa config get policy.allow_reveal
  sesa config set lock.idle_lock_secs 15m
  sesa config unset lock.idle_lock_secs    # default applies again
  sesa daemon reload                       # after editing config.toml by hand
  ```

- **File:** `$XDG_CONFIG_HOME/sesa/config.toml`; a commented reference is [examples/config.toml](examples/config.toml). The daemon re-reads it on `sesa daemon reload` (on Linux `SIGHUP` works too). Windows: `%APPDATA%\sesa\config.toml`.
- **Guarded settings.** A change that makes a security setting weaker (`policy.allow_reveal`, `approver.cli_presence = "off"`, longer grants, enabling the ssh-agent or Vault API, another server URL, ...) is held by the daemon until you confirm it. Stricter changes apply at once. The GUI shows a banner "Configuration change waiting for confirmation" (and a confirm dialog when you save in Settings); on the CLI:

  ```bash
  sesa config pending                      # setting, value in effect, requested value
  sesa config accept                       # asks (--yes to skip the question; required without a terminal)
  sesa config reject
  ```

  [ADR 0024](adr/0024-guarded-configuration-changes.md), [ADR 0025](adr/0025-settings-editor-schema.md).

- **Move to another host.** `sesa export -o f.toml` on the old host, copy, `sesa import f.toml --dry-run` and `sesa import f.toml` on the new one (GUI: Settings, **Export...** / **Import...**). It carries servers, accounts without login data and settings, never agents, grants or secrets; then `sesa login <account>` and pair your agents again. Existing servers and accounts are kept unless `--overwrite`; weaker guarded settings are held for your confirmation as always. Details: [operations](operations.md#moving-to-another-host-e1), [ADR 0034](adr/0034-settings-export-import.md).

## 18. Troubleshooting

| Symptom | Check |
| --- | --- |
| `sesa: warning: sesad X is running, installed is Y` / GUI banner "sesad is outdated" | The old daemon still runs after an update: `sesa daemon restart` (or *Restart daemon* in the GUI). All accounts are locked afterwards, unlock them again. |
| Exit code 4, "daemon not reachable" | `sesa daemon status`, `sesa daemon start`; log in `<state dir>/sesad.log`. Autostart disabled? (`SESA_NO_AUTOSTART`, `autostart_daemon`). |
| Exit code 5, "account locked" | `sesa unlock <account>` or *Log in* in the GUI. After a restart or a screen lock accounts are locked; grants stay valid. |
| Exit code 5, "presence required" | A CLI approver command without a terminal or without a session: run it on a terminal and answer the PIN/password prompt (`sesa approver unlock`), or use the GUI. |
| "the CLI approver is disabled; use the sesa GUI" | `[approver] cli = false` (the default on Windows); approve and log in in the GUI, or `sesa config set approver.cli true` and confirm in the GUI. |
| Exit code 3 | Denied or timed out. `sesa run` also prints the reason code for a grant (`expired`, `revoked`, `command_not_covered`, `binding_mismatch`, `lease_expired`): approve again or `sesa renew`. A mapped field that is empty or missing is rejected before any prompt. |
| "This project is not paired" | The agent calls `pair_project` (or `sesa pair --name ...`); approve the pairing. |
| Agent finds no items | The agent has no search scope: `sesa agents scope add ...` (section 10). |
| A config change seems ignored | It may be held: `sesa config pending`, then `sesa config accept`. |
| Tool cannot find `docker-credential-sesa` | `~/bin` is not on the `PATH` of that shell. |
| ssh or git signing hangs | An approval is pending (GUI or `sesa pending`); or the account is locked (`sesa unlock`). |
| Windows: `sesa` not found after the installation | Open a new terminal (the MSI adds `%ProgramFiles%\sesa` to `PATH`, including the docker and git helpers). |
| Windows: the daemon does not start | `%LOCALAPPDATA%\sesa\sesad.log`; "Last Run Result" of the task `sesad-<SID>` in Task Scheduler (folder `sesa`). |
| Windows: the ssh tools fail | Install the Windows feature **OpenSSH Client** (8.6 or newer). |
| Windows: an approval seems to hang | Look for the Windows Hello dialog behind other windows. |
| Windows: `sesa doctor` reports little | It does not check the logon task, the GUI or the tray there yet. |
| Nested `sesa run` exits 2 | Pass several `--item`/`--grant` to one `sesa run` instead. |
| Remote host: "connection closed" or no forward | Open the forward with `ssh <host>`; `sesa remote status`. [remote-ssh.md](integration/remote-ssh.md#troubleshooting) |
| "grant signature invalid" (audit `grant_signature_invalid`, `sesa status`, `sesa doctor`: *grants with an invalid signature are not served*) | The stored grant was changed outside sesa, or it was signed with a key that is gone (the key item `sesa grant signing key` was deleted or replaced, a different vault). The grant is ignored; approve the access again. If you did not change anything, treat it as a possible tampering with `sesa.db` and check `sesa log`. The key item itself must stay in the vault. If the reason is *not signed* on a second computer after an upgrade, review and adopt the rows with `sesa grants adopt`; `sesa grants purge-invalid` deletes rows you do not want. |
| "key item cannot be created" / *signing key unavailable* (status, doctor) | The account cannot create personal items (read-only account, offline, folder `sesa` blocked): its grants are not served. Fix the permission or the connection, then unlock again (retried automatically after 5 minutes). Details in the status line. |
| Container caller: "connection closed" | The container's uid differs from yours (audit event `container_uid_rejected`); see [containers.md](integration/containers.md). |

Exit codes of all commands: [cli.md](cli.md#exit-codes). Open issues and status: [roadmap.md](roadmap.md).
