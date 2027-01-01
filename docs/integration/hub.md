# Hub: secrets for CI runners without inbound ports (H1a)

Hub and gateways run on Linux; approver desktops may run Linux or Windows ([Windows desktops](#windows-desktops-and-ssh_forward-link--stdio)).

A **hub** is a headless `sesad` on a server that holds an unlocked vault, ideally a dedicated Vaultwarden service account. It serves **gateways**: hosts near the consumers (GitLab runner hosts with the docker executor, build servers) that run `sesad --relay`. The hub has **no inbound port**: it opens an outbound `ssh -R` to every gateway and forwards its own socket there, the same forward a desktop opens in [remote-ssh.md](remote-ssh.md). Jobs on the gateway use `sesa run`, `sesa mcp` or the Vault-compatible API of [vault-api.md](vault-api.md) unchanged; approval, grants and audit happen on the hub. Rationale: [ADR 0027](../adr/0027-hub-mode-outbound-tunnels.md); risks: [threat model](../security/threat-model.md#hub-mode-h1a-adr-0027).

```text
 HUB (server, no inbound port)                       GATEWAY (runner host)
 ┌─────────────────────────────┐   ssh -N -R           ┌──────────────────────────────────────┐
 │ sesad --hub  (vault, grants,│  (hub connects out)   │ sshd (AllowStreamLocalForwarding)    │
 │   approvals, audit)         │══════════════════════►│ /tmp/sesa-<user>/upstream-<id>.sock  │
 │ supervised ssh per gateway  │                       │ sesad --relay (+ Vault API socket)   │
 │ sesad.sock ◄── forward      │                       │ job: sesa run / curl --unix-socket   │
 └─────────────────────────────┘                       └──────────────────────────────────────┘
```

Status: H1a tunnels, pairing, status, audit; H1b ([below](#remote-approvers-h1b)) remote approvers from desktops, remote unlock and notifications.

## Setup

### 1. Vaultwarden service account

Create a separate Vaultwarden user for the hub (not your own account). Make it a member of **only** the organization collections the jobs need. Everything this account can read is exposed if the hub is compromised. Either a master password (typed at the hub terminal or later by a remote approver) or SSO: an SSO account is unlocked from a desktop approver, which catches the browser redirect and relays it to the hub (see "SSO accounts" below). Only adding the account and `sesa config accept` need the hub terminal (guarded configuration, [ADR 0024](../adr/0024-guarded-configuration-changes.md)).

### 2. System user and state

```bash
sudo useradd --system --create-home --home-dir /var/lib/sesa-hub --shell /usr/sbin/nologin sesa-hub
sudo -u sesa-hub install -d -m 700 /var/lib/sesa-hub/.config/sesa
```

Install `sesa` and `sesad` (for example `/usr/local/bin`; the static musl build of [ADR 0021](../adr/0021-static-server-build-and-remote-comfort.md) works). `/var/lib/sesa-hub/.config/sesa/config.toml`:

```toml
[[instance]]
id = "home"
url = "https://vault.example.org"

[[account]]
id = "ci"
instance = "home"
email = "sesa-hub@example.org"
auth = "password"
default = true

[hub]                      # presence of the section = hub mode, like `sesad --hub`

[vault_api]
enabled = true             # the gateways' relays forward the Vault API to the hub

[relay]
shared_max_grant = "15m"   # longest grant through a shared gateway (once..1h)

[approver]
cli = true                 # approve at the hub terminal (default)
```

### 3. systemd

`contrib/systemd/sesad-hub.service` (system unit, user `sesa-hub`) and `contrib/systemd/sesad-hub.user.service` (user unit) are hardened examples (`NoNewPrivileges`, `LimitCORE=0`; the system unit also `ProtectSystem=strict`, `PrivateTmp`, `ProtectHome=read-only` (mount namespace only, `/proc` stays visible); the user unit has none of these four, see [operations](../operations.md#systemd-user-unit), `RestrictAddressFamilies` limited to Unix and IP for the outbound ssh; `MemoryDenyWriteExecute` is **not** set: the Bitwarden SDK and the ssh client must be able to map memory as they need). The unit sets `HOME=/var/lib/sesa-hub` and `XDG_RUNTIME_DIR=/run/sesa-hub` so that the config, the state and the socket (`/run/sesa-hub/sesa/sesad.sock`) are where the `sesa` CLI of that user expects them.

```bash
sudo install -m 644 contrib/systemd/sesad-hub.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sesad-hub
```

Use the CLI as that user: `sudo -u sesa-hub -H env XDG_RUNTIME_DIR=/run/sesa-hub sesa status`, or open a shell with `sudo -u sesa-hub -H bash` and `export XDG_RUNTIME_DIR=/run/sesa-hub`. The user unit (`systemctl --user enable --now sesad-hub`, `loginctl enable-linger`) needs none of this.

The hub **starts locked**. Unlock it in that shell: `sesa login ci` (master password, 2FA if any; for an `auth = "sso"` account unlock from a desktop approver instead, see [SSO accounts](#unified-gui-view-a1b): a browser login in the hub shell would need an `ssh -L` for its redirect). It locks again at shutdown, on `sesa lock` and by the idle lock settings. After a reboot someone must unlock it (remote unlock: H1b).

### 4. The hub's ssh key and the gateways

```bash
sesa hub key        # creates <state dir>/hub/id_ed25519 (0600) and prints the authorized_keys line
```

On every gateway: a dedicated account (for example `sesa`), the relay installed and configured (`[relay] host = "runner-1"`, `vault_api = true`; `sesa remote add` from a desktop does this, or the manual steps of [remote-ssh.md](remote-ssh.md#3-remote-host-configure-the-relay)), `StreamLocalBindUnlink yes` in sshd, and the key of the hub restricted as below. The relay runs as a service there (`contrib/systemd` has the relay unit pattern in [remote-ssh.md](remote-ssh.md#systemd-user-unit-for-the-relay-remote-host)); it creates `/tmp/sesa-<user>` itself.

Register the gateway on the hub:

```bash
sesa hub gateway add runner-1 --ssh sesa@runner-1.example.org
#   host keys offered by runner-1.example.org:
#     SHA256:...  ED25519
#   Do these fingerprints belong to the gateway? [y/N]
# headless (compare with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the gateway):
sesa hub gateway add runner-1 --ssh sesa@runner-1.example.org --known-host-fingerprint SHA256:...
sesa config accept        # a new gateway is a guarded change: confirm it (see below)
sesa hub status
```

Options: `--ssh-option Port=2222` (repeatable; allow-list: `Port`, `User`, `IdentityFile`, `IdentitiesOnly`, `ProxyJump`, `ConnectTimeout`, `ConnectionAttempts`, `HostName`, `HostKeyAlias`, `AddressFamily`, `BindAddress`, `Compression`, `IPQoS`, `PreferredAuthentications`, `PubkeyAuthentication`, `CertificateFile`, `IdentityAgent`, `TCPKeepAlive`), `--trust shared|personal` (default `shared`), `--forward-dir DIR` (matches `[relay] forward_dir` on the gateway; default `/tmp/sesa-%r`). Behind a `ProxyJump` the host key cannot be scanned directly (the command fails with a hint): append the host's `known_hosts` line to `<state dir>/hub/known_hosts` yourself (mode 0600) and write the `[[hub.gateway]]` entry by hand. `sesa hub gateway test runner-1` checks the ssh login with the strict settings (no command, no forward) and prints the tunnel state; `sesa hub gateway list` shows the configuration, `sesa hub gateway remove runner-1 [--forget-host-key]` removes it (the tunnel stops at the reload).

The configuration entry is plain TOML you may also write yourself (then confirm with `sesa config accept`):

```toml
[[hub.gateway]]
name = "runner-1"
ssh = "sesa@runner-1.example.org"
# ssh_options = ["Port=2222"]
# trust = "shared"            # shared (default) | personal: default trust of a relay pairing through this tunnel
# forward_dir = "/tmp/sesa-%r" # on the gateway; must match [relay] forward_dir there
```

### 5. Pair the gateway's relay with the hub

With the tunnel `up` (`sesa hub status`), on the **gateway**:

```bash
sesa relay pair             # prints a code and the key fingerprint, waits
```

and on the **hub**: `sesa approve` (interactive) or `sesa pending` + `sesa decide <id> --approve`. The approval shows the host, user and machine id as reported by the relay, and the fingerprint (compare it with `sesa relay status` on the gateway). The trust level is the gateway's configured one (default `shared`) unless you choose another in the approval; raise or lower it later with `sesa agents set relay:<host> --relay-trust personal`. `sesa hub status` then shows the gateway as paired with its relay host and trust. Pairing happens once per gateway; the key lives in `~/.config/sesa/relays/<hub desktop id>.key` on the gateway. If the gateway has forwards from other desktops too, name this one: `sesa relay pair --forward /tmp/sesa-<user>/upstream-<id>.sock` (`sesa relay status` lists them).

Which hub or desktop serves an agent on the gateway: the relay maps a process to the forward of its ssh session (a desktop), then to the single `personal` desktop; a process that is **not** under any desktop's ssh session (a CI runner, cron, a service) uses the hub forward when exactly one live forward belongs to a hub (mapping `hub`). A desktop forward on the same gateway is never picked implicitly for such processes, and a `shared` desktop is not either; `SESA_UPSTREAM=/tmp/sesa-<user>/upstream-<id>.sock` overrides the choice. With two hubs on one gateway set `SESA_UPSTREAM` for the jobs ([ADR 0027](../adr/0027-hub-mode-outbound-tunnels.md)).

Agents on the gateway pair and run as in [remote-ssh.md](remote-ssh.md#5-remote-host-pair-agents-and-run): `sesa pair --name ci-runner`, `sesa run --item ... -- ./deploy.sh`, `sesa run --vault -- terraform apply`. The approval appears **on the hub** as `remote: runner-1`.

## Restricting the hub key on the gateway

The hub's key must only be able to open the forward. What OpenSSH supports (OpenSSH 10.0, tested against an Alpine `sshd` with the hub's real `ssh` client):

- `permitlisten="..."` in `authorized_keys` takes `[host:]port` and limits **TCP** remote forwards. With a Unix socket path the option is **not usable**: sshd does not accept the key line at all (login fails). Therefore the forward path cannot be pinned in `authorized_keys`.
- `restrict,port-forwarding` allows forwarding and disables everything else (pty, agent and X11 forwarding, `~/.ssh/rc`); `command="/bin/false"` makes sure no command or shell runs for this key (`ssh -N` needs none). The line that `sesa hub key` prints:

```text
restrict,port-forwarding,command="/bin/false" ssh-ed25519 AAAA... sesa-hub@hub
```

- Without a `Match` block `port-forwarding` still allows **any** remote forward (also TCP) and local forwards of that account. Limit them in `sshd_config` for the gateway account (tested: the Unix `-R` works, a TCP `-R` fails with "remote port forwarding failed", commands fail):

```text
Match User sesa
    AllowTcpForwarding remote
    AllowStreamLocalForwarding remote
    PermitListen none          # no TCP remote forward at all
    PermitTTY no
    StreamLocalBindUnlink yes
```

`AllowTcpForwarding remote` is needed because `AllowTcpForwarding no` also blocks the Unix forward in the tested version. If the same account is also used by humans (`sesa remote add` from desktops), put the hub key on a separate account or accept that the `Match` limits apply to everyone using it.

Consequence: a stolen hub key can still create sockets as the gateway user in places that user can write. It cannot run commands. The relay's forward-directory checks and the `shared` trust bound the damage; use a dedicated gateway account.

## Operations

- `sesa hub status` (`--json`): per gateway the tunnel (`connecting`, `up`, `backoff (failures N, retry in ...)`), last connect, whether a relay is paired (host, trust) and when it was last seen, the last ssh error. `sesa status --verbose` shows the same under "Hub".
- `sesa hub tunnel restart runner-1`: ends the ssh process, the tunnel reconnects at once (no back-off).
- Back-off: 1 s doubling to 5 min with +-20 % jitter; reset after a tunnel was up for a minute. Typical errors in `last error`: `Permission denied (publickey)` (key not installed), `Host key verification failed` (the gateway's key changed: verify, then `sesa hub gateway remove runner-1 --forget-host-key` and add it again), `remote port forwarding failed for listen path ...` (the forward directory does not exist yet because the relay is not running, or sshd forbids the Unix forward), `Could not resolve hostname`, `Connection timed out`.
- Audit (`sesa log`): `hub_tunnel_up`, `hub_tunnel_down` (up time, error), `hub_tunnel_failed`; pairings carry `hub_gateway=<name>`.
- Reload: edit the config (or `sesa hub gateway ...`), SIGHUP (`systemctl reload sesad-hub`); added or changed gateways wait for `sesa config accept`, removed ones stop at once.
- Environment: `SESA_HUB_SSH` names another ssh program (tests).
- macOS hub host: `sesa daemon install` with `[hub]` in the config installs the launchd agent `org.sesa.sesad`; a headless hub (no `desktop = true`) also runs in a `Background` session and is loaded into `user/<uid>` when installed over ssh without a graphical login (it does not survive logout or a reboot until the user has a session again). Reload with `launchctl kill HUP gui/<uid>/org.sesa.sesad` (or `user/<uid>/...`); `sesa daemon restart` restarts it through `launchctl kickstart -k` ([ADR 0048](../adr/0048-macos-support.md)).
- Files in `<state dir>/hub/`: `ssh_config` (managed), `known_hosts`, `id_ed25519(.pub)`, `gateways.json` (gateway -> relay id).

Note: after a tunnel ends (removal, kill) sshd on the gateway may leave the stale socket file `upstream-*.sock`; the relay ignores forwards that do not answer, and the next tunnel replaces it (`StreamLocalBindUnlink=yes`).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Tunnel stays `backoff` | `sesa hub status` last error; run `sesa hub gateway test <name>`; check the gateway's sshd log |
| `up`, but the relay says "no upstream" | the forward directory differs (`[relay] forward_dir` vs `--forward-dir`), or the relay has several forwards: `sesa relay status` on the gateway |
| Requests fail with "locked" | the hub is locked (after a restart): `sesa unlock` on the hub, or from a desktop approver (`sesa --hub NAME unlock ACCOUNT`, GUI Unlock; also for SSO accounts) |
| Pairing request never appears | the tunnel is not up, or the relay pairs with another desktop's forward (`--forward`) |
| `sesa hub targets` shows `ssh_down` (desktop link) | the ERROR column and the GUI target page (Last error) show the ssh exit status and its last stderr lines (`sesa hub targets --json` has the full text, `sesa log` the `hub_link_failed` entries). Typical: `Permission denied (publickey)` (key/`--ssh-option IdentityFile=`), `Connection refused` (host/port), `Warning: remote port forwarding failed` / `channel open failed` (wrong `--socket-path`, or the ssh user is not in `approver_group`; the hub's sshd must permit local forwarding: `AllowTcpForwarding local` (or `yes`) AND `AllowStreamLocalForwarding local`/`yes`; `AllowTcpForwarding no` also denies Unix-socket forwards, the sshd log says "Received request to connect to path ..., but the request was denied" and the desktop shows `Connection reset by peer`). Test by hand: `ssh -v sesa-hub-<name>` (the block has `ControlMaster auto` for this; the daemon's own ssh runs with `ControlMaster=no` and reuses such a master only through `ControlPath`) |
| Link flaps (`remote_approver_connected` in the hub audit every second or so), GUI says "ssh down" | the hub runs an older sesad than the desktop: see [Mixed versions](#mixed-versions) |
| `sesa hub gateway add` says the change is held | expected: `sesa config accept` (or the GUI) confirms it; `sesa config pending` shows what |

### Mixed versions

Run the same sesad version on the hub and on every approver desktop. The protocol is additive, but a request an older hub does not know used to end the whole connection (the hub's frame reader failed, up to 0.2.14), so the desktop's link flapped and everything on it showed "ssh down".

- Newer desktop, older hub: the desktop's hub proxy knows from which sesad version the hub understands each request (host inventory: list, forget, rekey, and host probes 0.2.14; the deep model review `review_deep` 0.2.15; agent requests such as `ssh_exec` never go through the proxy). It does not send such a request to an older hub but answers `unsupported`: "the hub `office` runs sesad 0.2.12; `hosts_list` needs 0.2.14 or newer: update the hub". The GUI shows that text for the hub on the affected page (for example Hosts); the other pages keep working. `sesa doctor` shows the hub's version.
- Newer hub, older desktop: fine; the desktop does not send what it does not know.
- Any sesad newer than 0.2.14 answers an unknown or malformed request with `unsupported` and keeps the connection; against such a hub even a missing table entry does not drop the link.
- A link that keeps ending shortly after it attached backs off (the failure counter resets only after a session of at least 5 s), and the GUI reloads a page on a hub's state change only when the hub becomes attached again (at most once per 5 s).

Backlog: systemd-creds/TPM quick unlock for a headless unlock, a GUI editor for gateways, approvers and notifications.

## Remote approvers (H1b)

Approve, unlock and get notified from admins' desktops without opening a port on the hub ([ADR 0028](../adr/0028-remote-approvers-for-the-hub.md)). Several admins can be enrolled; the first decision wins and the others see "decided by \<name>".

```text
 desktop GUI / sesa --hub NAME ...  ->  local sesad (key, presence)  ->  ssh -L <runtime>/sesa/hubs/NAME.sock : approver.sock  ->  hub sesad
```

### 1. The approver socket on the hub

The hub opens `approver.sock` next to its agent socket (default `<runtime dir>/approver.sock` of a headless hub, `<runtime dir>/sesa/approver.sock` of a desktop hub, mode 0600, only remote-approver connections). To let admins reach it over ssh as a normal user, give them a group and a traversable directory:

```toml
[hub]
approver_group  = "sesa-approvers"                       # an existing group; unknown group = the socket stays 0600
approver_socket = "/run/sesa-approvers/approver.sock"    # 0750 directory, e.g. systemd RuntimeDirectory=sesa-approvers
```

(create the directory with a tmpfiles.d line, see the comment in `contrib/systemd/sesad-hub.service`.) Both keys are guarded: the change is held until `sesa config accept` on the hub terminal. Make the admins members of the group; they ssh to the hub as their own user. Without a group, ssh as the hub's user (`ssh -L` to the 0600 socket).

### 2. Attach on the desktop

```bash
sesa hub attach office --ssh admin@hub.example.org [--ssh-option Port=2222] [--socket-path /run/sesa-approvers/approver.sock] [--approver-name laptop-anna]
```

This adds a managed block `Host sesa-hub-office` to `~/.ssh/config.d/sesa` with the `LocalForward` of the hub's approver socket to `<runtime dir>/sesa/hubs/office.sock` (the first time it asks before it adds one `Include` line to `~/.ssh/config`; `--dry-run` shows everything, `--yes` skips the question), registers the hub with the local daemon and prints the **public key** of this desktop's approver key and the enrollment command. The private key is stored in your vault as an SSH key item `sesa hub approver (<desktop id>)` (default account) and is never written to disk: **the vault must be unlocked** for `hub attach` (otherwise it asks you to unlock first), and the link shows `vault_locked` while the vault is locked. The item is hidden from agents and not offered by the ssh-agent; do not delete it (a new key would have to be enrolled again). An older `hub-approver.key` file is imported into the vault and deleted automatically. The destination may be an alias of your ssh config (`--ssh varus` with `Host varus` / `Hostname 192.168.3.44`): `hub attach` resolves it with `ssh -G` (no connection) and writes the real `HostName`, `Port` (if not 22), `User` (unless given as `user@`) and `ProxyJump` into the block; `--ssh-option` overrides. The daemon's link process runs its own `ssh -N` with `ControlPath=none` (it never uses or waits for a shared master, so an interactive `ssh sesa-hub-office` does not disturb it) and `BatchMode=yes`: it needs non-interactive authentication (a key in an ssh-agent or `sesa ssh-agent`, no passphrase prompt, no 2FA). Run `ssh sesa-hub-office` once only to confirm the host key. The link reconnects with back-off. If the approver socket on the hub is wrong or missing, ssh only reports it per connection; the link error then names `--socket-path`. `sesa hub targets` lists the states: `attached`, `ssh_down`, `vault_locked`, `not_enrolled`, `refused`, `connecting`; `sesa hub detach office` removes record and block. On Windows the block has no `LocalForward`; the connection runs over `sesa link-stdio`.

### 3. Enroll on the hub

On the hub's terminal (approver presence applies):

```bash
sesa hub approver add laptop-anna --pubkey 'ssh-ed25519 AAAA... sesa-approver@laptop' [--can-unlock]
sesa config accept          # a new approver is a guarded change
sesa hub approver list      # name, fingerprint, may unlock, live connections
sesa hub approver remove laptop-anna   # applies at once; its connections end within seconds
```

Unknown or revoked keys are refused and audited (`remote_approver_refused`). Remote approvers cannot enroll or change `hub.approver*` / `hub.notify` (hub terminal only).

### 4. Use it

- `sesa --hub office pending | approve | decide <id> --approve | unlock alice | lock | status | grants | agents | log | config pending|accept`.
- GUI: **the laptop's GUI shows the hub next to this computer** on every page (Approvals, Status, Grants, Agents, Activity, Inbox, Items, Settings read-only), see [Unified GUI view](#unified-gui-view-a1b); the page "Hubs" manages the attachment (Attach hub, state, Detach). Hub approvals appear in the Approvals list with the pill `office`, open the full approval dialog, raise a notification and count in the tray.
- The presence rules of your desktop apply (GUI trusted, CLI needs `sesa approver unlock`); the hub trusts the desktop that holds the key.
- Remote unlock (`can_unlock` only): the master password and TOTP travel over the ssh-protected connection and are never logged; the audit names the approver (`approver=<name>` on the unlock event). SSO accounts work too: the browser opens on the desktop and the redirect is relayed to the hub, no `ssh -L` needed (see *SSO accounts* below). Quick unlock is not offered for a hub.

### 5. Notifications

```toml
[hub.notify]
ntfy_url    = "https://ntfy.example.org/sesa-hub"   # and/or webhook_url
detail      = "minimal"                             # "names" adds agent and item names
token_file  = "/etc/sesa/ntfy.token"                # bearer token, read per send; never inline
```

https only (http is accepted for localhost). One message per burst of approval requests (5 s window, at least 30 s apart, only while something is still pending); ntfy gets text with `Title`/`Tags`, the webhook gets JSON (`event`, `hub`, `pending`, `message`, with `names` also `items`). Never a secret value. Audit: `hub_notify_sent` / `hub_notify_failed` (channel, count; no URL, no token). The setting is guarded: a new or changed destination is held until accepted. Note the metadata leak to the notification service (see the [threat model](../security/threat-model.md)).

## Office PC with remote approval from the laptop ([ADR 0036](../adr/0036-remote-approvers-on-a-desktop.md))

The office PC stays a full desktop (own `sesad`, vault, `sesa-gui`, screen-lock locking) and the laptop approves and unlocks it remotely; agents on the office PC keep using the local daemon, grants, pairings and audit live only there.

1. **Office PC:** run `sesa hub setup --desktop` (add `--dry-run` to see the steps first). It sets `[hub] desktop = true` in `config.toml`, enables and restarts the systemd user unit `sesad.service` (a running daemon is restarted only after you confirm; restarting locks all accounts; a daemon started by hand is replaced by the unit), checks lingering and prints the exact `sudo loginctl enable-linger $USER` line (it never runs sudo), the approver socket path and the attach command for the laptop (`sesa hub attach <name> --ssh <this host> --enroll`; `--enroll` needs 0.2.8 on the laptop). The same by hand: `[hub]` with `desktop = true` in `config.toml` (the hub features run, the daemon stays a desktop; `sesad --hub` is always headless, do not use it here; turning `desktop` off again is a guarded change). Keep the daemon running while you are away: run it as the systemd user unit with lingering, so it survives logout and reboot:

   ```bash
   sudo loginctl enable-linger $USER
   systemctl --user enable --now sesad.service     # Debian package: /usr/lib/systemd/user/sesad.service
   ```

   (the mode is read at start: `systemctl --user restart sesad` after changing `[hub]`; `sesa hub status` shows "mode: desktop with remote approvers" and the approver socket). The unit has no `PrivateTmp`/`ProtectHome` on purpose (0.2.7): with them the presence check and the GUI check fail ("sesad cannot inspect the calling process"). A daemon started by hand (`sesa daemon start`, `screen`) also works but does not come back after a reboot.
2. **Laptop:** unlock the vault first (`sesa login <account>` or the GUI: the approver key lives in the vault), then `sesa hub attach office --ssh <office host> --enroll` (without `--enroll` it only prints the public key and the enrollment command of step 3). The office PC needs an ssh server reachable from the laptop with **non-interactive** authentication (a key in an ssh-agent; no passphrase prompt, no 2FA): the daemon runs the link as `ssh -N` with `BatchMode=yes` and `ControlPath=none` (it never reuses an interactive shared connection). `<office host>` may be an ssh `Host` alias: `hub attach` resolves it with `ssh -G` and writes the real `HostName`, `Port`, `User` and `ProxyJump` into the managed block `Host sesa-hub-office`. The approver socket is `<runtime dir>/sesa/approver.sock` of the office user (e.g. `/run/user/1000/sesa/approver.sock`, 0600, ssh as that user; `sesa hub status` on the office PC prints the path). Without `--socket-path`, `sesa hub attach` probes over ssh (non-interactive) for `/run/sesa-approvers/approver.sock`, then `${XDG_RUNTIME_DIR:-/run/user/<uid>}/sesa/approver.sock` and uses the first that exists (it prints which); if the probe fails it warns and falls back to the headless default, then pass `--socket-path`. `hub attach` again for the same name updates the stored socket and the ssh block (`--dry-run` shows both).
3. **Enroll the laptop (done by `--enroll`):** `sesa hub attach office --ssh <office host> --enroll` (step 2 with one more flag) runs, in the same terminal, `ssh -t <office host> "sesa hub approver add '<approver>' --pubkey '<key>' --can-unlock && sesa config accept"`, so the key is never copied by hand. A new approver is guarded: it is accepted by an approver of the office PC itself, not by a remote approver; the `-t` terminal gives `sesa config accept` a presence check (polkit asks for the office login password through `pkttyagent` in that terminal, 0.2.6+; or `sesa login <account>` there first). Then the laptop waits up to 20 s for the link to become `attached` and prints the result. `--can-unlock` is the default with `--enroll` (the laptop may unlock and lock the office vault; `--no-unlock` omits it). The key is checked (`ssh-ed25519 ...`, a single line without quotes or shell characters) before the command is built; `--dry-run --enroll` prints the command; `--enroll` needs a terminal and a `sesa` in the PATH of a non-interactive ssh login on the office PC ("install sesa on the hub" otherwise). If an old `sesa remote add` entry resolves to the same host, the command points at it and asks (default no; `--yes` never removes) whether to run `sesa remote remove <name>` (step 5). **By hand** (fallback, e.g. without a terminal): on the office PC `sesa hub approver add laptop --pubkey 'ssh-ed25519 AAAA...' --can-unlock`, then `sesa config accept` there (the office GUI or `ssh -t <office host> sesa config accept` from home). **GUI:** Hubs, *Attach hub...* is a four-step wizard ending in the same command with a Copy button, see [gui.md](../gui.md#hubs-and-the-unified-view-h1b-adr-0028-a1b-adr-0036).
4. **Laptop:** `sesa hub targets` shows `attached`; use `sesa --hub office status|pending|approve|unlock <account>|lock|...` or the laptop's GUI (all pages show the office PC next to the laptop, [Unified GUI view](#unified-gui-view-a1b)). The first decision wins, the local GUI and the laptop can both decide. Unlock the office accounts from the laptop after every office restart or screen-lock lock (GUI: Status, section "Hub office", **Unlock**).
5. **Old relay setup, no longer needed:** if the office PC was a relay host of the laptop (`sesa remote add office ...`, run on the laptop), remove that entry on the **laptop**: `sesa remote list`, then `sesa remote remove office` (revokes the relay pairing and removes the managed ssh block with the `RemoteForward`; `--uninstall` also deletes the relay binaries in the remote bin directory, the relay key and the `[relay]` section on the office PC, after asking; `--keep-pairing` keeps the pairing). Without `--uninstall`, delete the `[relay]` section from the office PC's `config.toml` by hand, otherwise the CLI there keeps autostarting `sesad --relay`.

What a remote approver may do (ADR 0028, ADR 0036): decide and read what an approver decides or reads (pending requests, grants, agents, items, audit, scope catalog, status). With `can_unlock` it may also unlock and lock the vault and **use the inbox** (`InboxList`, `InboxPlace`, `InboxDiscard`, `PlacementOptions`: place or discard new secrets). `can_unlock` keeps its name and now covers both; without it these requests are refused with "this remote approver may not unlock or write to the vault (can_unlock)". `SetItemPolicy`, presence and quick-unlock requests stay closed. Changes are audited (`remote_approver_action`). **Settings:** a remote approver can *read* the office PC's effective settings (`SettingsGet`, no secrets; the GUI Settings page shows them read-only with a source selector) but there is no request to write them: the office configuration is edited on the office PC (a held change is accepted remotely with `ConfigDecide`, except `hub.*` keys).

### Unified GUI view (A1b)

With the office PC attached (`sesa hub attach`, steps above) the laptop's `sesa-gui` shows both computers in one window, in parallel:

| Page | What you see for the office PC |
| --- | --- |
| Approvals | requests of both computers in one list, pill `local` / `office`; **Review** opens the full approval dialog for the office request (grant duration, mapping, pairing scope, Send ...); a new office request pops up the approval window |
| Status | a section "Hub office": state, accounts with **Unlock** / **Lock** (needs `can_unlock`), held configuration change, active agents |
| Grants, Agents, Activity, Inbox | rows of both computers with a Source column and the filter All / This computer / office; edit, revoke, place, discard act on the row's source. The inbox is a vault folder: with the same inbox account on both computers an entry is the same entry and is shown once (source: this computer, note "+office") |
| Items | source selector (default this computer) |
| Settings | source selector; the office settings are read-only ("edit it on office itself") |

Servers & accounts, quick unlock, remote hosts, the ssh-agent, Sends, item policy and export/import always act on the laptop only. If the office PC is unreachable (ssh down, vault locked, key not enrolled) its pages show a small banner and the laptop's own data stays usable; the inbox of the office PC needs `can_unlock` and shows the refusal otherwise. With the same Vaultwarden account for the inbox on both computers it is the same inbox (same entries, shown once); with different accounts they are two separate inboxes. Tried on two real machines (Debian 13, GNOME, office PC with the Debian packages, laptop with `~/bin`): link, enrolment, remote unlock of a password account, shared inbox. Not yet tried there: the SSO relay with a real identity provider.

**SSO accounts.** To unlock a hub account with `auth = "sso"` from the desktop (GUI Unlock button or `sesa --hub NAME unlock ACCOUNT`) the browser opens on the desktop; the desktop itself listens on `127.0.0.1:8065-8070` for the redirect and relays it to the hub through the approver connection, so no port forward is needed (the PKCE verifier and the tokens stay on the hub). Free the port if a previous attempt still holds it; the address is shown in the dialog (Copy address) if no browser opened. Needs `can_unlock` and version 0.2.7 on both sides. Do not start the SSO login in an ssh terminal on the office PC (`ssh office sesa login ACCOUNT`): that is a local login on the office PC, its redirect goes to the office PC's localhost and would need `ssh -L 8065:localhost:8065 ... -L 8070:localhost:8070`; use the hub way instead.

**Troubleshooting the office/laptop setup** (`sesa hub targets` ERROR column, GUI page Hubs "Last error", audit `hub_link_failed`):

Run `sesa doctor --all-hubs` first on the laptop and `sesa doctor` on the office PC: it checks most rows of this table (shadowing old binaries in `~/bin`/`~/.local/bin`, a deleted daemon binary, a sandboxed unit, linger, polkit, the link state with its error mapped to the fix, the ssh block, the versions of laptop and hub) and prints the command that fixes each finding ([cli.md](../cli.md#diagnosis-sesa-doctor-u1)). The GUI has the same as **Check setup** on the Status page.

| Symptom | Cause and fix |
| --- | --- |
| `ssh: Could not resolve hostname <name>` | the managed block has the literal name of an ssh alias (before 0.2.7): `sesa hub attach` again (resolves with `ssh -G`) |
| `ssh exited (exit status: 0) without output` | before 0.2.7 a shared ssh master (`ControlMaster`) for the same host made the link exit at once; 0.2.7 uses `ControlPath=none`. Still seen: ssh needs interaction (passphrase, 2FA, unknown host key): `ssh sesa-hub-office` once by hand, put the key into an ssh-agent |
| `open failed` / `connect failed` on the forward | wrong approver socket path on the office PC: `sesa hub attach` again (probes) or `--socket-path /run/user/<uid>/sesa/approver.sock` |
| `vault_locked` | the laptop's vault is locked (the approver key is a vault item): unlock the laptop |
| `not_enrolled` / `refused` | the key is not (yet) accepted on the office PC: step 3, `sesa hub approver list` there |
| `a presence check needs stdin and stdout on the terminal` on the office PC | the daemon runs in a sandboxed systemd unit (before 0.2.7): update the package, or start it without the unit |
| GUI Inbox page does not open, badge shows twice the entries | GUI before 0.2.8 with the same inbox account on both computers: update the laptop's GUI |
| new GUI version not used after an update | closing the window keeps the GUI in the background: **Quit** in the tray menu or `pkill -x sesa-gui`, then start it again |
| `sesa doctor`: `daemon.exe` fails | the update replaced the daemon's binary while it ran: `sesa daemon restart` (locks all accounts) or `systemctl --user restart sesad` |
| `sesa doctor`: `daemon.proc` fails | the unit is sandboxed (`PrivateTmp`, `ProtectHome`, ...): use the unit of 0.2.7+ and restart the unit |
| `sesa doctor`: `bin.sesa` / `bin.sesad` warns "shadows" | an old copy in `~/bin` or `~/.local/bin` comes before `/usr/bin` in `PATH`: remove or update it |
| `sesa doctor`: `hub.<name>.version` warns | laptop and office PC run different releases (the SSO relay needs 0.2.7+ on both): update and restart the older side |
| `sesa doctor`: `gui.tray` warns | GNOME has no tray host: `gnome-shell-extension-appindicator` (the GUI shows a dismissible notice with the commands) |
| the GUI shows "A new version of sesa-gui is installed" | the installed GUI was replaced while the window kept running: **Restart** in that banner (a new process starts once the old one has exited) |
| the GUI shows "\<hub> is locked" | the office PC was locked or restarted: Status, section "Hub \<name>", **Unlock all** (one account after the other, same dialog as **Unlock**; nothing is unlocked automatically) |

### Windows desktops and `[ssh_forward] link = "stdio"`

The OpenSSH of Windows cannot forward Unix sockets ([ADR 0040](../adr/0040-windows-11-support.md), point 9). There `sesad` runs `ssh sesa-hub-NAME -- sesa link-stdio --mode connect <approver socket>` and carries the approver connection over its stdin and stdout. Setup is the same as above (`sesa hub attach`, then enroll on the hub). The hub needs a sesa version with `link-stdio`; with an older one the link status says `update sesa on <host>`. The hub side, its tunnels to gateways and relays do not change.

Linux desktops keep `ssh -L`; `[ssh_forward] link = "stdio"` selects the same way as on Windows (a guarded setting). A forward that you manage yourself is not available with `stdio`: give an ssh destination. On Windows the link runs only the OpenSSH of Windows (`System32\OpenSSH`), never an `ssh.exe` found in `PATH`.

## CI jobs with OIDC tokens (H2)

Jobs on a gateway can authenticate with their GitLab `id_tokens` instead of a stored credential: configure `[[oidc.issuer]]` on the **hub** (it validates the token and needs outbound HTTPS to the issuer for the JWKS; the gateway needs no configuration). Workload pairings and access requests arrive as ordinary approvals of the gateway's tunnel (remote approvers see the claims); workload agents are accepted on `shared` gateways, with grants limited by `[oidc] max_grant`. Runner hosts (docker executor) give their job containers dedicated jobs sockets that accept OIDC identities only; setup: [gitlab-runner.md](gitlab-runner.md) ([ADR 0030](../adr/0030-gitlab-runner-gateways.md)). See [gitlab-ci.md](gitlab-ci.md) and [ADR 0029](../adr/0029-oidc-workload-identity.md).
