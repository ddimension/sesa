# Remote hosts over SSH: relay mode (P3.1)

Run agents (`sesa run`, `sesa mcp`, Claude Code, Codex, ...) on a remote host or build server while vault, approval and secrets stay on your laptop. Rationale and alternatives: [ADR 0016](../adr/0016-ssh-relay.md); risks: [threat model](../security/threat-model.md#remote-via-ssh-relay-p31-adr-0016).

## Quick path: `sesa remote add`

The static binaries to copy are searched in `--source`, `$SESA_REMOTE_BIN_DIR`, `$SESA_RELEASE_ROOT/latest/linux-x86_64-musl`, `~/.local/share/sesa/remote/linux-x86_64-musl` and `/usr/lib/sesa/remote/linux-x86_64-musl` (shipped by the `sesa` Debian package as symlinks to `/usr/bin/sesa` and `/usr/bin/sesad`, with a `SHA256SUMS`). A directory that others can write is skipped (`--source` is taken as given). Windows searches `$SESA_REMOTE_BIN_DIR`, `remote\linux-x86_64-musl` next to `sesa.exe`, then the release root and the user's data directory, never `/vol` or `/usr/lib`.

For a host you can reach with `ssh <host>` without a prompt (key or agent, host key accepted), one command on the desktop does steps 1 to 4 of the [manual setup](#setup-manual-path) below:

```bash
sesa remote add build                 # asks before it installs and before it edits ~/.ssh/config
sesa remote add build --dry-run       # print every planned change (diffs, remote commands), change nothing
sesa remote add build --yes --json    # headless: no questions, JSON result (the GUI uses this)
sesa remote add build --ssh-agent     # also let the relay serve an ssh-agent socket (see "ssh-agent through the relay")
```

What it does, in order (every step is idempotent; run it again to repair a half-finished setup):

1. **Probe** (`ssh <host>`): remote user, `uname`, existing `sesa`/`sesad` versions and hashes, `sshd -T` values if readable (non-root: it shows a warning step, "sshd StreamLocalBindUnlink unknown: set it to yes", because without it stale forward sockets can block the forward; see [Stale forward sockets](#stale-forward-sockets)).
2. **Install** the static `sesa` and `sesad` (musl, from `<release>/latest/linux-x86_64-musl/`, built by `scripts/build.sh`; `--source DIR` for another folder) into `--bin-dir` (default `~/.local/bin`), unless the host has the same build (`--no-install` never installs). Upload to a temporary name, sha256 verified on the host, `chmod 755`, atomic rename. Never sudo.
3. **Remote setup:** forward directory `/tmp/sesa-%r` (mode 0700, `--forward-dir`) and `[relay] forward_dir = "..."` in the remote `~/.config/sesa/config.toml` (created or merged, other content and comments kept, a `.sesa-bak-<time>` copy is made).
4. **Local ssh config:** the managed file `~/.ssh/config.d/sesa` gets a `Host build` block with `RemoteForward /tmp/sesa-%r/upstream-%C.sock <local sesad.sock>`, `ExitOnForwardFailure no` (a failing forward must not stop your login) and connection multiplexing (`ControlMaster auto`, `ControlPath ~/.ssh/sesa-cm/%C`, `ControlPersist 10m`; the directory is created by `sesa remote add` with mode 0700 and must stay short because the socket path is limited to about 100 bytes, a long ssh dir falls back to `$XDG_RUNTIME_DIR/sesa-cm`). Multiplexing makes every terminal to the host a channel of one connection: the forward is opened once, a second terminal does not replace the socket of the first, and all terminals share the sshd session the relay maps agents to. The master stays up for 10 minutes after the last terminal; `sesa remote remove` closes it (`ssh -O exit`). If your own config already sets `ControlMaster`/`ControlPath`/`ControlPersist` for the host, sesa warns and does not override it (make sure your setting multiplexes, or the single-forward caveat below applies); `~/.ssh/config` gets `Include config.d/sesa` as its **first line** (shown as a diff, asked first, `.sesa-bak-<time>` backup, nothing else touched). If your own config already has a sesa `RemoteForward` for the host, it is reported and not duplicated. `ProxyJump` and your other options for the host keep working. With `--ssh-config PATH` the file `PATH` is used instead and the include is an absolute path (relative includes are resolved against `~/.ssh`).
5. **Pair:** runs `sesa relay pair` on the host through an ssh session that opens the new forward and waits; approve the pairing on this desktop (GUI Approvals page or `sesa approve`; compare the fingerprint; default trust `shared`, raise it there or later with `sesa agents set <relay> --relay-trust personal`).
6. **Prune:** after the pairing session ended, runs `sesa relay prune` on the host (non-forwarding ssh session) to remove the forward socket the session may have left behind; a failure is only a warning.
7. **Record** in `<state dir>/remotes.json`.

A host whose sesa comes from its package manager or runs as a systemd user unit (a "managed" host) keeps it: `add` copies no binaries (`--install` does so anyway), pairs the host's own sesa, and `upgrade` refuses it. Update it there. `status` reports a leftover copy in the bin dir (`stale_bin_copy`); remove it on the host.

Afterwards open the forward with a normal `ssh build` (the managed block adds the `RemoteForward`) and run agents there. Manage the remotes:

```bash
sesa remote list                     # records + pairing, trust, last seen, "upgrade available" (JSON: daemon_state running|not_running|presence_required)
sesa remote status [build]           # ssh check: reachable, remote version vs local, forward live, relay status
sesa remote upgrade build | --all    # copy newer static binaries, restart the relay of that bin dir (not for packaged hosts)
sesa remote remove build [--uninstall] [--keep-pairing]
```

`remove` deletes the managed block, revokes the relay on this desktop (unless `--keep-pairing`) and forgets the record; `--uninstall` additionally deletes the relay key, and, when no other desktop is paired on that account, the binaries, the `[relay]` section (backup kept) and the forward directory (after a confirmation). The GUI offers the same on the Status page ([gui.md](../gui.md#status-g2)). Design: [ADR 0021](../adr/0021-static-server-build-and-remote-comfort.md).

Notes: probe, upload and status sessions of sesa use `ControlPath=none`, `ControlMaster=no` and `ClearAllForwardings`, so they neither use nor block the master and never open a forward. Without multiplexing (own `ControlMaster no`, or a plain `ssh -R`), a second session with the same forward path replaces the first one's socket when the server has `StreamLocalBindUnlink yes`. Only Linux x86_64 hosts get binaries; for other hosts use the manual path with `--no-install`. Quote `--bin-dir '$HOME/.local/bin'` (or `'~/.local/bin'`) in single quotes so that your local shell does not expand it. `SESA_REMOTE_SSH` names another ssh program, `SESA_REMOTE_NO_BATCH=1` lets ssh ask for a password through `SSH_ASKPASS` (automation, tests); by default non-interactive runs use `BatchMode=yes`.

### Windows desktops (and `link = "stdio"`)

`sesa remote add/status/upgrade/remove` work on Windows. Its OpenSSH cannot forward Unix sockets, so no `RemoteForward` is written: `sesad` on the desktop runs `ssh <host> -- <bin_dir>/sesa link-stdio --mode listen <forward_dir>/upstream-<id>.sock` and keeps it running (also after a restart of the daemon). The socket, its directory (0700), mode (0600) and what gets through it (only a paired relay) are the same as with a forward. You do not need an open `ssh` session for the link, but `sesad` must run and its ssh must log in without a prompt (key or ssh-agent; `BatchMode=yes`).

- `sesa remote list` / `status` show the state of the link: `up`, `connecting`, `ssh_down` (with the message of ssh), `update_needed` (the host has a sesa without `link-stdio`; run `sesa remote upgrade`) or `disabled` (the setting or the record does not allow it). `sesa status` and `sesa doctor` list the links the daemon holds.
- **Presence.** Adding a link, or changing its host or directories, needs a presence check: on a terminal `sesa remote add` asks for it; on Windows without a session `sesad` asks for Windows Hello (so it also works from the GUI), on macOS for Touch ID. Where `[approver] hello_confirm` asks for no confirmation (`false`, or `"auto"` with Windows Hello / Touch ID not set up), a session is required instead. On a Linux desktop with `link = "stdio"` run `sesa remote add` on a terminal (the GUI cannot answer the check). Re-running an identical setup (also after an upgrade) asks nothing.
- The link uses your `~/.ssh/config`: `--ssh-config` with another file is not possible for it (put the host in your config, or `Include` the file there).
- `sesa remote add` installs Linux binaries on the host. The Windows MSI ships them in `%ProgramFiles%\sesa\remote\linux-x86_64-musl`, so nothing is needed; with the .zip or another build, pass `--source <directory>` with the static Linux `sesa`, `sesad` and `SHA256SUMS`.
- On Linux the same behaviour is selected with `[ssh_forward] link = "stdio"` (guarded); the default stays `RemoteForward`.

## What runs where

```text
 LAPTOP                                          REMOTE HOST (build.example.org)
 ┌────────────────────────────┐                  ┌───────────────────────────────────────┐
 │ sesad (vault, grants,      │   ssh -R         │ sesad --relay (no vault, no accounts) │
 │   approvals, audit)        │◄════════════════►│   listens on sesad.sock               │
 │ GUI / sesa approve         │   socket forward │   upstream.sock = forwarded laptop    │
 │ sesad.sock ◄───────────────┼──── upstream.sock│   daemon socket                       │
 └────────────────────────────┘                  │ sesa run / sesa mcp  ──► sesad.sock   │
                                                 └───────────────────────────────────────┘
```

- The agent on the remote host talks to the **local** socket of the relay exactly as it would to a daemon; nothing changes in `sesa run`, `sesa mcp` or the agent configuration.
- The relay opens a new connection to the forwarded laptop socket for every agent connection and vouches for it with a signed hello (its own Ed25519 key, paired once). After that it copies bytes unchanged; the agent's own authentication (key proof or token) runs end to end with the laptop daemon.
- The laptop daemon treats these connections as **remote**: the approval shows `remote: <host>` and labels the process data as "reported by relay (unverified)". Values are sent to the remote host only after you approved (or a grant covers the request).
- The approver role does not exist over a relay: an agent on the remote host cannot approve itself.
- The relay holds no state besides `<config dir>/relays/<desktop id>.key` (one per desktop, mode 0600; legacy `relay.key`) and `config.toml`.

## Setup (manual path)

Linux desktops only. On Windows use `sesa remote add`; `sesad` holds the link itself ([Windows desktops](#windows-desktops-and-link--stdio)).

The steps `sesa remote add` automates. Assumptions: laptop uid 1000, remote uid 1001, `sesad` and `sesa` installed on both machines (same version recommended), laptop daemon running.

### 1. Laptop: open the forward

`~/.ssh/config`:

```text
Host build
    HostName build.example.org
    User me
    RemoteForward /tmp/sesa-%r/upstream-%C.sock /run/user/1000/sesa/sesad.sock
```

or once on the command line (quote `%`): `ssh -R '/tmp/sesa-%r/upstream-%C.sock:/run/user/1000/sesa/sesad.sock' build.example.org`.

The first path is on the remote host, the second is the laptop daemon socket (default `$XDG_RUNTIME_DIR/sesa/sesad.sock`). It needs neither the remote UID nor a hand-picked name: the ssh client expands `%r` (remote user) and `%C` (hash of local host, remote host, port and user; unique per laptop and target) before it asks sshd. Other tokens the client expands in `RemoteForward` paths: `%%, %d, %h, %i, %j, %k, %L, %l, %n, %p, %u` and `${ENV}`. sshd itself expands nothing: relative paths and `~` do not work ("remote port forwarding failed"), and no token yields the remote UID or home directory. Instead of `%C` you can use a fixed name (`upstream-alice-laptop.sock`); the relay serves every `upstream-*.sock` in the directory. The forward lives as long as the SSH session. The old line with `/run/user/<uid>/sesa/upstream.sock` keeps working for a single desktop.

### 2. Remote host: sshd and forward directory

`/etc/ssh/sshd_config` (or a drop-in), then reload sshd:

```text
AllowStreamLocalForwarding yes   # default
StreamLocalBindUnlink yes        # replace a stale socket file, otherwise reconnecting fails
```

Without `StreamLocalBindUnlink yes` a socket file left behind by a dropped session makes the next `ssh -R` fail to bind (see [Stale forward sockets](#stale-forward-sockets); the relay cleans such leftovers up, but the sshd setting avoids the race altogether). The directory `/tmp/sesa-<user>` must exist before the first `ssh -R` (sshd does not create it): the relay creates it with mode 0700 when it starts; before that run once `mkdir -m 700 /tmp/sesa-$USER`. The relay uses the directory only if it is owned by the user, has no group/other access and is not a symlink (otherwise it refuses with the reason; /tmp is world-writable, so another user could squat on the name). Choose another directory with `[relay] forward_dir` (then change the `RemoteForward` path accordingly).

### 3. Remote host: configure the relay

`~/.config/sesa/config.toml`:

```toml
[relay]
# forward_dir = "/tmp/sesa-alice"   # default: /tmp/sesa-<user>; serves every upstream-*.sock in it
# upstream = "..."                  # legacy single forward / explicit choice (see "Several desktops")
# shared_max_grant = "15m"          # longest grant through a shared relay (once..1h)
# host = "build-1"                                  # name shown to the approver; default: system host name
# ssh_agent = true                  # also serve an ssh-agent socket (ADR 0022), default false
```

The presence of `[relay]` makes the `sesa` CLI start `sesad --relay` instead of a full daemon (autostart switches such as `autostart_daemon = false` still apply). You can also run it yourself, see the [systemd unit](#systemd-user-unit-for-the-relay-remote-host).

### 4. Remote host: pair the relay (once)

With the SSH session (forward) active:

```bash
sesa relay pair
# Relay pairing request <id>
# Code: ABCD-1234
# Key fingerprint: SHA256:...
# Waiting for approval on the laptop ...
```

On the laptop the approval (GUI window or `sesa approve`) shows "RELAY PAIRING" with host, user and machine id **as reported by the relay**, the key fingerprint and the **trust level** (default `shared`, see [Trust levels](#trust-levels)). Compare the fingerprint with `sesa relay status` on the remote host, then approve. The key is saved to `~/.config/sesa/relays/<desktop id>.key` on the remote host (one key per desktop). Pairing is needed once per desktop and remote account; it pairs the desktop whose forward belongs to the current SSH session (`--forward PATH` or `SESA_UPSTREAM` to choose); `--force` replaces only that desktop's key (see [operations](../operations.md#remote-relay-p31)).

`sesa relay status` lists every desktop with a forward or key: name, desktop id, forward (live or not), key fingerprint, paired, trust level (as answered by the laptop) and marks the one of this session. Exit code 0 only when this session's desktop is paired and its forward answers.

### 5. Remote host: pair agents and run

Agents pair like local ones, through the relay; the approval is on the laptop:

```bash
sesa pair --name build-agent                  # or: sesa mcp --agent auto (per project)
sesa run --item "ci deploy token" --map TOKEN=password -- ./deploy.sh
```

The approval shows `remote: build-1` (danger color in the GUI) and a block "reported by relay (unverified)" with the relay user, working directory, project and the reported process chain.

## ssh-agent through the relay

With `[relay] ssh_agent = true` (or `sesa remote add <host> --ssh-agent`) the relay also serves `ssh-agent.sock` (0600, in the relay's runtime directory). `eval "$(sesa ssh-agent env)"` on the remote host sets `SSH_AUTH_SOCK`; then `ssh`, `git` signing and `ssh-keygen -Y sign` there use the vault keys of the desktop that the session mapping chooses, approved per use on that desktop, without `ssh -A`. The relay copies the agent protocol bytes to the desktop unchanged (second hello after the relay hello, [ADR 0022](../adr/0022-ssh-agent-through-the-relay.md)); the desktop shows the remote host and the reported process chain, marks the host name "reported by relay, unverified" (the destination host KEY is verified), and applies the trust level of the relay. Details, grants and troubleshooting: [ssh-agent.md](ssh-agent.md#on-a-remote-host-through-the-relay). Without a desktop the agent answers `FAILURE` and ssh falls back to its other methods.

A server instead of a laptop can be the upstream: a **hub** (`sesad --hub`) opens the `ssh -R` itself from the server, so it needs no inbound port and serves unattended CI hosts: [hub.md](hub.md).

## Several desktops on one remote account

Every admin opens the forward in the SSH session in which they work; each forward is a socket `upstream-<id>.sock`. For every agent connection the relay decides which desktop to ask, in this order:

1. **Explicit:** the environment variable `SESA_UPSTREAM=<forward path>` of the client (sent as a hint in its hello; only paths inside the forward directory are accepted) or `[relay] upstream` / `sesad --relay --upstream`.
2. **Session:** the caller descends from an `sshd` session process (`sshd: user@pts/N`, `sshd-session`) that created one of the forwards. The relay finds it through `SO_PEERCRED` of the forward socket (the creator of the listening socket); `/proc/<pid>/fd` of the sshd child is not readable even for the same user, so inode matching is not possible. A forward that was opened by a separate connection (`ssh -N`, autossh) has no link to a login session.
3. **No session** (tmux that outlived the login, cron, systemd): if exactly one live forward exists and its desktop is `personal`, it is used; otherwise the connection is refused with `cannot tell which desktop this request belongs to; run inside the SSH session or set SESA_UPSTREAM=<path>` and the list of live forwards by desktop name.

The approval shows the result as "reported by relay (unverified)": desktop id, mapping (`explicit|session|single|hub|legacy`), sshd session pid and client address. A wrong mapping can only send a request to a different admin's laptop, who sees the host and decides.

## Trust levels

Set on the laptop for every relay pairing (authoritative; the relay cannot choose):

| Level | Meaning |
| --- | --- |
| `shared` (default for new pairings) | Other users of `<user>@<host>` can use this connection (same uid: they can read the key, reach the forward and start agents). |
| `personal` | The remote account is yours alone: behaviour as before ADR 0018. |

For requests through a `shared` relay:

- the approval offers `once` and durations up to `[relay] shared_max_grant` (default `15m`, allowed `once`..`1h`; set on the laptop); the daemon refuses longer ones, also in `sesa grants add --host <host>` and in grant edits;
- only grants bound exactly to that relay host (not `*`, not local-only) and `once` or within the limit are used; broader or longer grants are ignored and the request needs an approval;
- the approval (GUI and `sesa approve`) shows `shared remote account: other users of <user>@<host> can use this connection`;
- audit entries carry `relay_trust=shared`, desktop id, sshd pid and client address (reported).

Choose at pairing (GUI select, `sesa approve` key `t`, `sesa decide <id> --approve --relay-trust personal`). Change later: `sesa agents set <relay> --relay-trust shared|personal` (alias `edit`), or the Agents page, button "Trust level"; changes apply to open connections and are audited (`relay_trust_changed`). Pairings made before this version show `personal (legacy)` and behave as before; switch them with `sesa agents set <relay> --relay-trust shared`.

### Trusting one remote agent (single-user account)

The level belongs to the relay, but an approver can override it **per agent** (ADR 0033): an agent that is known to run in a single-user remote account can be marked `personal` although the relay is `shared`. Its requests then get normal grants (the host binding to the relay host stays unless you widen it) while every other agent through the same relay keeps the limit. The other direction is possible too: mark one agent `shared` on a `personal` relay.

- Set it with the approval (GUI checkbox "Trust this remote agent (single-user account)", `sesa approve` key `u`, `sesa decide <id> --approve --remote-trust personal`) or later: `sesa agents set <agent> --remote-trust inherit|personal|shared`, Agents page button "Remote trust". `inherit` removes the override.
- **Warning:** every user of the remote account who can read the agent's token (or key file) can use that agent's grants, without the shared limits. Only mark an agent whose account is yours alone, or whose token is stored where nobody else can read it.
- The approval window and the Agents page show the effective trust with "(agent override)"; the change is audited as `agent_remote_trust_changed` (`inherit -> personal`) and applies to open connections. Agents, helpers and relays cannot set it. The ssh-agent and Vault API forwarded through a relay have no agent identity and keep the level of the relay.

## Migrating from a single desktop

Upgrade the laptop first (a new relay against an old daemon fails the hello signature). An existing `~/.config/sesa/relay.key` keeps working and is moved to `relays/<desktop id>.key` after the first successful handshake; the old `upstream.sock` forward keeps working.

## Host binding of agents and grants

Every agent and grant has an optional **host binding** (`Bindings.host`):

| Binding | Matches |
| --- | --- |
| none (default for local agents and grants) | local callers only; a remote caller never matches |
| `build-1` | callers that come through the relay with host name `build-1` (a local caller also matches if the daemon host name is `build-1`) |
| `*` | any caller, local or remote |

- An agent paired through a relay, and every grant created from a remote request, is **bound to the relay host** by default. The grant is not usable from the laptop or from another remote host.
- To widen it, tick "allow from any host" in the approval (GUI) or edit later: `sesa grants edit <id> --host '*'`, `--host build-2`, or `--local-only` to remove the binding. `sesa grants add|duplicate --host H` set it on creation; `grants add` for a remote agent inherits the agent's binding. The grant editor in the GUI has the same options.
- A local agent whose key was copied to a remote host needs an approval for every request (the agent-level host binding does not match); it is not silently usable remotely.
- The grant mirror in the vault item shows `host: <relay host>` for bound grants.

## systemd user unit for the relay (remote host)

Optional; without it the CLI autostarts the relay on demand.

`~/.config/systemd/user/sesad-relay.service`:

```ini
[Unit]
Description=sesa relay (forwards agent connections to the laptop daemon)

[Service]
ExecStart=%h/bin/sesad --relay
Restart=on-failure
RestartSec=2
RuntimeDirectory=sesa
RuntimeDirectoryMode=0700
# the key file and config are read from the normal XDG locations

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload && systemctl --user enable --now sesad-relay
```

`RuntimeDirectory=sesa` creates `%t/sesa` (`/run/user/<uid>/sesa`) for the sockets. Use `loginctl enable-linger <user>` if the relay must outlive your login sessions. The relay needs no network and no credentials besides `relay.key`. Logs: `<state dir>/sesad.log` for the autostarted relay, the journal for the unit.

`sesa remote upgrade` restarts an active `sesad-relay` unit whose `ExecStart` is the `sesad` of the remote's bin dir (`remote remove --uninstall` stops and disables it). Keep that unit name, and point `ExecStart` to the bin dir of the remote record (the example uses `%h/bin`, `remote add` installs into `~/.local/bin` by default).

A running relay writes `relay.pid` (two lines, `pid=` and `exe=`) into `$XDG_RUNTIME_DIR/sesa`, without that variable into `~/.local/state/sesa/run`, and removes it when it stops. The upgrade and uninstall commands use it to find a relay that was started as a bare `sesad --relay`; relays of older versions are recognised by the path they were started with.

### macOS: launchd agent for the relay

On a Mac `sesad --relay --install-autostart` (or `sesa daemon install` with `[relay]` in the config) writes `~/Library/LaunchAgents/org.sesa.sesad-relay.plist` (`sesad --relay --foreground`, session types `Aqua` and `Background`) and loads it: into `gui/<uid>` if you are logged in graphically, else into `user/<uid>` (for example over ssh). `sesad --remove-autostart` removes it. A job in `user/<uid>` does not survive logout or a reboot until you have a session again; sesa installs no LaunchDaemon (that would need root). Installing the relay agent removes the desktop agent `org.sesa.sesad` and the other way round ([ADR 0048](../adr/0048-macos-support.md)).

## Keeping the forward up (laptop)

Linux desktops only. On Windows `sesad` keeps the link up.

A plain `ssh` session ends when you close it, and so does the forward. For a long-lived forward use a user service on the laptop, for example with autossh:

```ini
# ~/.config/systemd/user/sesa-forward-build.service
[Unit]
Description=SSH socket forward of the sesa daemon to build.example.org
After=network-online.target

[Service]
ExecStart=/usr/bin/autossh -M 0 -N \
  -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes \
  -R /run/user/1001/sesa/upstream.sock:%t/sesa/sesad.sock build.example.org
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

Without autossh: replace the `ExecStart` with `/usr/bin/ssh -N` and the same options; systemd restarts it. `ExitOnForwardFailure=yes` makes a failed bind end the session so that the restart retries (works only with `StreamLocalBindUnlink yes` on the remote). Agent connections that start while the forward is down fail immediately with the message `no upstream ...`; each new connection works again after the forward is back.

## Stale forward sockets

sshd creates the forward socket `upstream-<hash>.sock` on the remote host and, unless `StreamLocalBindUnlink yes` is set, does not always remove it when the ssh session ends. The next `ssh` with the same `RemoteForward` path then cannot bind ("remote port forwarding failed"); with `ExitOnForwardFailure no` (the managed block) the login works but sesa has no forward. A typical case is the socket of the pairing session of `sesa remote add`.

sesa handles this without sshd changes:

- The relay (`sesad --relay`) removes every `upstream-*.sock` in the forward directory whose connect is refused (nobody listens) at start and every 10 seconds. Only real socket files owned by the relay user directly inside the validated forward directory are touched (symlinks and regular files never); errors other than "connection refused" (permission, would block) never lead to a removal. Each removal is logged at info level (path only).
- `sesa relay prune [--json]` does the same once and works without the relay daemon; `sesa remote add` runs it on the host after the pairing session.
- `sesa relay status` shows such sockets under `stale forwards` (JSON `stale_forwards`), not as a desktop; `sesa remote status` reports them and never prunes.

A forward that was blocked by a stale socket stays closed until the ssh session reconnects: after the removal run `ssh -O exit <host>` (multiplexing master) or reconnect. If it repeats after every reconnect, set `StreamLocalBindUnlink yes` in `sshd_config` and reload sshd.

## Troubleshooting

| Message (agent or `sesa relay ...`) | Cause | Fix |
| --- | --- | --- |
| `no upstream (ssh session with RemoteForward not active)` (code `unavailable`) | The upstream socket does not exist or nobody answers within 5 s: no SSH session, forward not requested, laptop daemon not running | Start/restore the SSH session with the `-R` forward; check `sesa relay status`; check that `sesad` runs on the laptop |
| `this relay is not paired with the laptop daemon (run `sesa relay pair`)` | No `relay.key`, or it has no `agent_id` | `sesa relay pair` on the remote host |
| `the laptop daemon refused this relay (...)`; `it may have been revoked, run `sesa relay pair`` | The relay record was removed on the laptop (`sesa agents remove`), or the key does not match | `sesa relay pair --force` on the remote host (approve again) |
| `the upstream closed the connection (is sesad running on the laptop and the forward active?)`, `the upstream did not answer in time` | Forward points to a socket without a daemon (stale path), or the handshake took more than 10 s | Check the path after `-R` ... `:` (laptop side), restart the forward |
| `this relay is already paired (key ...); use --force to pair again` | `sesa relay pair` on an already paired host | Only `--force` if you want to replace the key |
| `relay key ... must not be accessible by group/others (chmod 600)` | Wrong permissions of `relay.key` | `chmod 600 ~/.config/sesa/relays/*.key` |
| `the approver role is not available over a relay` (`forbidden`) | `sesa approve`/GUI/`sesa grants ...` was run on the remote host against the relay | Run approver commands on the laptop |
| `authentication failed` (`unauthorized`) for an agent | Agent not paired/revoked, or its token/key is not valid for this laptop daemon | Pair the agent again through the relay |
| After `sesa remote add`, the second terminal loses the forward of the first, or `ssh` prints `ControlPath ... too long for Unix domain socket` | No multiplexing (own `ControlMaster no`/another `ControlPath`, or a very long ssh dir) | Let the managed block multiplex (remove your own Control* lines for the host), keep `~/.ssh/sesa-cm` short; `ssh -O check <host>` shows the master, `ssh -O exit <host>` restarts it (also needed after changing the forward) |
| The login works, but `sesa relay status` on the host shows `stale forwards` / no live forward; or `ssh` warns "remote port forwarding failed" after a dropped session or right after `sesa remote add` | A socket file of an ended session is still in the forward directory and sshd has `StreamLocalBindUnlink no` (default) | Wait up to 10 s (the relay removes it) or run `sesa relay prune` on the host, then reconnect (`ssh -O exit <host>`); permanently set `StreamLocalBindUnlink yes` in `sshd_config` ([Stale forward sockets](#stale-forward-sockets)) |
| `ssh -R` prints "remote port forwarding failed" | A stale socket exists and `StreamLocalBindUnlink` is off, the directory is missing, or the path is relative/`~` (sshd does not expand) | Set `StreamLocalBindUnlink yes`; `mkdir -m 700 /tmp/sesa-$USER`; use an absolute path |
| `cannot tell which desktop this request belongs to; run inside the SSH session or set SESA_UPSTREAM=<path>` | The caller is not inside an SSH session with a forward (tmux, cron, systemd) and several forwards (or a shared one) exist | Run inside the session, or `export SESA_UPSTREAM=/tmp/sesa-<user>/upstream-<id>.sock` |
| `SESA_UPSTREAM must name a forward socket inside ...` | The hint points outside the forward directory | Use a path from `sesa relay status` |
| `forward directory ... is owned by ...` / `must not be accessible by group/others` | Someone else created `/tmp/sesa-<user>` or it has wrong permissions | Remove it and let the relay create it, or set `[relay] forward_dir` |
| `shared remote account ... only once or up to 15m` | The relay is `shared` | Approve `once`/short, or `sesa agents set <relay> --relay-trust personal` if the account is yours alone |

The relay logs to `<state dir>/sesad.log` when started by the CLI (connection problems at info level, never values).

## Security notes

- **Values travel through the relay and the SSH connection** in the responses. The remote host is trusted with every value it receives: root there can read the agent's memory and every value delivered to a remote process anyway. Grant to remote agents only what you would put on that machine.
- **The process chain is reported, not verified.** A compromised remote host can forge cwd, exe, cmdline and chain. The approval labels them "reported by relay (unverified)". Decide on host, item and reason, never on the process chain. Per-project binding (`cwd_prefix`, anchor) on remote grants is only as strong as the remote host.
- **Shared accounts.** Other users of the account can read the relay keys (same uid) and reach the forward sockets; the trust level `shared` limits what they can obtain (no durable grants, no wide grants), it does not authenticate people and does not stop requests that you approve `once`. Use separate accounts where you can.
- **The relay key** (`relays/<desktop id>.key`, 0600) identifies the host. Whoever holds it on that host can open connections that are as powerful as a connection of an unapproved agent: every secret still needs a grant or an approval on the laptop. Revoke a lost key with `sesa agents remove <relay id>` on the laptop.
- **The SSH forward is a path to the laptop daemon socket for the remote user, but only relay connections are served.** The daemon on the laptop checks the direct peer of every connection: if it is an `ssh` client (`[ssh_forward] ssh_clients`, default `["ssh"]`; add the program name if you forward through something else), the first frame must be a valid signed hello of a paired relay. A process on the remote host that talks to the forwarded socket directly (plain agent hello, approver hello, forged relay hello) gets `connections forwarded by ssh must come through a paired sesa relay` and the daemon writes the audit event `relay_bypass_rejected` (peer exe and pid, no secrets), so it can no longer pass as a local caller. Only the one-time relay pairing (`pair_start` with relay info) is allowed without a relay hello; you approve it on the laptop after comparing the fingerprint. What remains: a process that can read `relay.key` is a relay (revoke with `sesa agents remove`); use a dedicated forward and check the "Host" line of every approval ([ADR 0016](../adr/0016-ssh-relay.md)).
- **`ssh -A` keeps its risks.** Prefer the relay's own ssh-agent socket (opt-in, per-use approval, attributed to the remote host) to forwarding the desktop's agent; see [ssh-agent.md](ssh-agent.md#on-a-remote-host-through-the-relay) and [ssh-agent.md](ssh-agent.md#limits-and-security-notes). Whoever can reach the relay's agent socket (same uid on the remote host, root) can request signatures; every one still needs a grant or an approval on the desktop.

## Limits

- The relay and the remote host are Linux only (Unix sockets, `/proc` for the process chain). The desktop may run Linux or Windows ([Windows desktops](#windows-desktops-and-link--stdio)). With a forward (Linux desktop) the SSH server must allow stream-local forwarding.
- Several laptops per remote account are supported (one forward and one key per desktop, see above); a forward created by a separate `ssh -N` connection cannot be linked to a login session (use `SESA_UPSTREAM`).
- The relay's ssh-agent socket is opt-in (`[relay] ssh_agent`); `SSH_AUTH_SOCK` is not set automatically; the remote user's `known_hosts` is not sent to the desktop.
- The relay keeps no state: nothing works while the forward is down, there is no queue or cache.
- No idle timeout on relayed connections (approval waits can be long); connect timeout 5 s, handshake timeout 10 s.

## Vault API on a remote host (H4a)

`[relay] vault_api = true` (plus `[vault_api] enabled = true` on the desktop) makes the relay serve a Vault-compatible API socket (`vault.sock` next to the agent socket) and forward the HTTP bytes over the existing upstream with a second hello (`ClientAuth::VaultApi`), exactly like the ssh-agent socket. On the remote host `sesa run --vault -- terraform plan` or `sesa integrate terraform` works as locally; the approval on the desktop shows the remote host and the reported process chain, grants are bound to the relay host and a `shared` relay gets only once/short grants. Tokens issued through a relay are valid only there. See [vault-api.md](vault-api.md).
