# Remote hosts over SSH: relay mode (P3.1)

Run agents (`sesa run`, `sesa mcp`, Claude Code, Codex, ...) on a remote host or build server while vault, approval and secrets stay on your laptop. Rationale and alternatives: [ADR 0016](../adr/0016-ssh-relay.md); risks: [threat model](../security/threat-model.md#remote-via-ssh-relay-p31-adr-0016).

## What runs where

```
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
- The relay holds no state besides `<config dir>/relay.key` (mode 0600) and `config.toml`.

## Setup

Assumptions: laptop uid 1000, remote uid 1001, `sesad` and `sesa` installed on both machines (same version recommended), laptop daemon running.

### 1. Laptop: open the forward

`~/.ssh/config`:

```
Host build
    HostName build.example.org
    User me
    RemoteForward /run/user/1001/sesa/upstream.sock /run/user/1000/sesa/sesad.sock
```

or once on the command line:

```bash
ssh -R /run/user/1001/sesa/upstream.sock:/run/user/1000/sesa/sesad.sock build.example.org
```

The first path is on the remote host (`$XDG_RUNTIME_DIR/sesa/upstream.sock`, the relay default; the directory must exist, see step 2), the second is the laptop daemon socket (default `$XDG_RUNTIME_DIR/sesa/sesad.sock`). The forward lives as long as the SSH session.

### 2. Remote host: sshd and runtime directory

`/etc/ssh/sshd_config` (or a drop-in), then reload sshd:

```
AllowStreamLocalForwarding yes   # default
StreamLocalBindUnlink yes        # replace a stale socket file, otherwise reconnecting fails
```

Without `StreamLocalBindUnlink yes` a socket file left behind by a dropped session makes the next `ssh -R` fail to bind ("remote port forwarding failed"). Create the directory once (the relay creates it with mode 0700 when it starts; do it by hand if you connect before the first start): `mkdir -p -m 0700 /run/user/1001/sesa`. The user runtime directory exists while the user has a session or `loginctl enable-linger` is set.

### 3. Remote host: configure the relay

`~/.config/sesa/config.toml`:

```toml
[relay]
# upstream = "/run/user/1001/sesa/upstream.sock"   # default: upstream.sock next to the local socket
# host = "build-1"                                  # name shown to the approver; default: system host name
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

On the laptop the approval (GUI window or `sesa approve`) shows "RELAY PAIRING" with host, user and machine id **as reported by the relay** and the key fingerprint. Compare the fingerprint with `sesa relay status` on the remote host, then approve. The key is saved to `~/.config/sesa/relay.key` on the remote host. Pairing is needed once per remote host; `--force` pairs again (key rotation, see [operations](../operations.md#remote-relay-p31)).

`sesa relay status` shows host, key fingerprint, paired yes/no, whether the upstream answers and whether the relay is running. Exit code 0 only when paired and the upstream is reachable.

### 5. Remote host: pair agents and run

Agents pair like local ones, through the relay; the approval is on the laptop:

```bash
sesa pair --name build-agent                  # or: sesa mcp --agent auto (per project)
sesa run --item "ci deploy token" --map TOKEN=password -- ./deploy.sh
```

The approval shows `remote: build-1` (danger color in the GUI) and a block "reported by relay (unverified)" with the relay user, working directory, project and the reported process chain.

## Host binding of agents and grants

Every agent and grant has an optional **host binding** (`Bindings.host`):

| Binding | Matches |
|---|---|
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

## Keeping the forward up (laptop)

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

## Troubleshooting

| Message (agent or `sesa relay ...`) | Cause | Fix |
|---|---|---|
| `no upstream (ssh session with RemoteForward not active)` (code `unavailable`) | The upstream socket does not exist or nobody answers within 5 s: no SSH session, forward not requested, laptop daemon not running | Start/restore the SSH session with the `-R` forward; check `sesa relay status`; check that `sesad` runs on the laptop |
| `this relay is not paired with the laptop daemon (run `sesa relay pair`)` | No `relay.key`, or it has no `agent_id` | `sesa relay pair` on the remote host |
| `the laptop daemon refused this relay (...)`; `it may have been revoked, run `sesa relay pair`` | The relay record was removed on the laptop (`sesa agents remove`), or the key does not match | `sesa relay pair --force` on the remote host (approve again) |
| `the upstream closed the connection (is sesad running on the laptop and the forward active?)`, `the upstream did not answer in time` | Forward points to a socket without a daemon (stale path), or the handshake took more than 10 s | Check the path after `-R` ... `:` (laptop side), restart the forward |
| `this relay is already paired (key ...); use --force to pair again` | `sesa relay pair` on an already paired host | Only `--force` if you want to replace the key |
| `relay key ... must not be accessible by group/others (chmod 600)` | Wrong permissions of `relay.key` | `chmod 600 ~/.config/sesa/relay.key` |
| `the approver role is not available over a relay` (`forbidden`) | `sesa approve`/GUI/`sesa grants ...` was run on the remote host against the relay | Run approver commands on the laptop |
| `authentication failed` (`unauthorized`) for an agent | Agent not paired/revoked, or its token/key is not valid for this laptop daemon | Pair the agent again through the relay |
| `ssh -R` prints "remote port forwarding failed" | A stale `upstream.sock` exists and `StreamLocalBindUnlink` is off, or the directory is missing | Set `StreamLocalBindUnlink yes` in sshd_config; create `/run/user/<uid>/sesa` |

The relay logs to `<state dir>/sesad.log` when started by the CLI (connection problems at info level, never values).

## Security notes

- **Values travel through the relay and the SSH connection** in the responses. The remote host is trusted with every value it receives: root there can read the agent's memory and every value delivered to a remote process anyway. Grant to remote agents only what you would put on that machine.
- **The process chain is reported, not verified.** A compromised remote host can forge cwd, exe, cmdline and chain. The approval labels them "reported by relay (unverified)". Decide on host, item and reason, never on the process chain. Per-project binding (`cwd_prefix`, anchor) on remote grants is only as strong as the remote host.
- **The relay key** (`relay.key`, 0600) identifies the host. Whoever holds it on that host can open connections that are as powerful as a connection of an unapproved agent: every secret still needs a grant or an approval on the laptop. Revoke a lost key with `sesa agents remove <relay id>` on the laptop.
- **The SSH forward is a path to the laptop daemon socket for the remote user, but only relay connections are served.** The daemon on the laptop checks the direct peer of every connection: if it is an `ssh` client (`[ssh_forward] ssh_clients`, default `["ssh"]`; add the program name if you forward through something else), the first frame must be a valid signed hello of a paired relay. A process on the remote host that talks to the forwarded socket directly (plain agent hello, approver hello, forged relay hello) gets `connections forwarded by ssh must come through a paired sesa relay` and the daemon writes the audit event `relay_bypass_rejected` (peer exe and pid, no secrets), so it can no longer pass as a local caller. Only the one-time relay pairing (`pair_start` with relay info) is allowed without a relay hello; you approve it on the laptop after comparing the fingerprint. What remains: a process that can read `relay.key` is a relay (revoke with `sesa agents remove`); use a dedicated forward and check the "Host" line of every approval ([ADR 0016](../adr/0016-ssh-relay.md)).
- **`ssh -A` keeps its risks.** Forwarding an ssh-agent is not part of the relay; see [ssh-agent.md](ssh-agent.md#limits-and-security-notes). Forwarding the sesa ssh-agent socket through the relay is a later package.

## Limits

- Linux only (Unix sockets, `/proc` for the process chain); the SSH server must allow stream-local forwarding.
- One laptop daemon per relay: the relay has one upstream and one key. Several remote hosts can each have their own relay; several laptops per remote host need separate users or config directories.
- No ssh-agent forwarding through the relay yet (P2.10 stays local).
- The relay keeps no state: nothing works while the forward is down, there is no queue or cache.
- No idle timeout on relayed connections (approval waits can be long); connect timeout 5 s, handshake timeout 10 s.
