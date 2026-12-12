# Hub: secrets for CI runners without inbound ports (H1a)

A **hub** is a headless `sesad` on a server that holds an unlocked vault, ideally a dedicated Vaultwarden service account. It serves **gateways**: hosts near the consumers (GitLab runner hosts with the docker executor, build servers) that run `sesad --relay`. The hub has **no inbound port**: it opens an outbound `ssh -R` to every gateway and forwards its own socket there, the same forward a desktop opens in [remote-ssh.md](remote-ssh.md). Jobs on the gateway use `sesa run`, `sesa mcp` or the Vault-compatible API of [vault-api.md](vault-api.md) unchanged; approval, grants and audit happen on the hub. Rationale: [ADR 0027](../adr/0027-hub-mode-outbound-tunnels.md); risks: [threat model](../security/threat-model.md#hub-mode-h1a-adr-0027).

```
 HUB (server, no inbound port)                       GATEWAY (runner host)
 ┌─────────────────────────────┐   ssh -N -R           ┌──────────────────────────────────────┐
 │ sesad --hub  (vault, grants,│  (hub connects out)   │ sshd (AllowStreamLocalForwarding)    │
 │   approvals, audit)         │══════════════════════►│ /tmp/sesa-<user>/upstream-<id>.sock  │
 │ supervised ssh per gateway  │                       │ sesad --relay (+ Vault API socket)   │
 │ sesad.sock ◄── forward      │                       │ job: sesa run / curl --unix-socket   │
 └─────────────────────────────┘                       └──────────────────────────────────────┘
```

Status H1a: tunnels, pairing, status, audit. **Not yet (H1b):** the GUI of a desktop attaching to a hub as remote approver, several approvers, remote unlock, notifications (ntfy/webhook). Until then the hub is unlocked and approved at its own terminal (`sesa login`, `sesa unlock`, `sesa approve`, `sesa decide`; presence rules of [ADR 0023](../adr/0023-approver-presence.md)), for example in an ssh session or tmux on the hub.

## Setup

### 1. Vaultwarden service account
Create a separate Vaultwarden user for the hub (not your own account). Make it a member of **only** the organization collections the jobs need. Everything this account can read is exposed if the hub is compromised. A master password you can type at the hub terminal (no SSO on a headless host unless the device flow of [ADR 0010](../adr/0010-quick-unlock-and-device-login.md) fits your setup).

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
`contrib/systemd/sesad-hub.service` (system unit, user `sesa-hub`) and `contrib/systemd/sesad-hub.user.service` (user unit) are hardened examples (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `ProtectHome=read-only`, `LimitCORE=0`, `RestrictAddressFamilies` limited to Unix and IP for the outbound ssh; `MemoryDenyWriteExecute` is **not** set: the Bitwarden SDK and the ssh client must be able to map memory as they need). The unit sets `HOME=/var/lib/sesa-hub` and `XDG_RUNTIME_DIR=/run/sesa-hub` so that the config, the state and the socket (`/run/sesa-hub/sesa/sesad.sock`) are where the `sesa` CLI of that user expects them.

```bash
sudo install -m 644 contrib/systemd/sesad-hub.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sesad-hub
```
Use the CLI as that user: `sudo -u sesa-hub -H env XDG_RUNTIME_DIR=/run/sesa-hub sesa status`, or open a shell with `sudo -u sesa-hub -H bash` and `export XDG_RUNTIME_DIR=/run/sesa-hub`. The user unit (`systemctl --user enable --now sesad-hub`, `loginctl enable-linger`) needs none of this.

The hub **starts locked**. Unlock it in that shell: `sesa login ci` (master password, 2FA if any). It locks again at shutdown, on `sesa lock` and by the idle lock settings. After a reboot someone must unlock it (remote unlock: H1b).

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

```
restrict,port-forwarding,command="/bin/false" ssh-ed25519 AAAA... sesa-hub@hub
```

- Without a `Match` block `port-forwarding` still allows **any** remote forward (also TCP) and local forwards of that account. Limit them in `sshd_config` for the gateway account (tested: the Unix `-R` works, a TCP `-R` fails with "remote port forwarding failed", commands fail):

```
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
- Files in `<state dir>/hub/`: `ssh_config` (managed), `known_hosts`, `id_ed25519(.pub)`, `gateways.json` (gateway -> relay id).

Note: after a tunnel ends (removal, kill) sshd on the gateway may leave the stale socket file `upstream-*.sock`; the relay ignores forwards that do not answer, and the next tunnel replaces it (`StreamLocalBindUnlink=yes`).

## Troubleshooting
| Symptom | Check |
|---|---|
| Tunnel stays `backoff` | `sesa hub status` last error; run `sesa hub gateway test <name>`; check the gateway's sshd log |
| `up`, but the relay says "no upstream" | the forward directory differs (`[relay] forward_dir` vs `--forward-dir`), or the relay has several forwards: `sesa relay status` on the gateway |
| Requests fail with "locked" | the hub is locked (after a restart): `sesa unlock` on the hub |
| Pairing request never appears | the tunnel is not up, or the relay pairs with another desktop's forward (`--forward`) |
| `sesa hub gateway add` says the change is held | expected: `sesa config accept` (or the GUI) confirms it; `sesa config pending` shows what |

Backlog: systemd-creds/TPM quick unlock for a headless unlock, remote unlock and remote approvers (H1b), a GUI page for gateways.
