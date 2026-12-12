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
- The relay holds no state besides `<config dir>/relays/<desktop id>.key` (one per desktop, mode 0600; legacy `relay.key`) and `config.toml`.

## Setup

Assumptions: laptop uid 1000, remote uid 1001, `sesad` and `sesa` installed on both machines (same version recommended), laptop daemon running.

### 1. Laptop: open the forward

`~/.ssh/config`:

```
Host build
    HostName build.example.org
    User me
    RemoteForward /tmp/sesa-%r/upstream-%C.sock /run/user/1000/sesa/sesad.sock
```

or once on the command line (quote `%`): `ssh -R '/tmp/sesa-%r/upstream-%C.sock:/run/user/1000/sesa/sesad.sock' build.example.org`.

The first path is on the remote host, the second is the laptop daemon socket (default `$XDG_RUNTIME_DIR/sesa/sesad.sock`). It needs neither the remote UID nor a hand-picked name: the ssh client expands `%r` (remote user) and `%C` (hash of local host, remote host, port and user; unique per laptop and target) before it asks sshd. Other tokens the client expands in `RemoteForward` paths: `%%, %d, %h, %i, %j, %k, %L, %l, %n, %p, %u` and `${ENV}`. sshd itself expands nothing: relative paths and `~` do not work ("remote port forwarding failed"), and no token yields the remote UID or home directory. Instead of `%C` you can use a fixed name (`upstream-alice-laptop.sock`); the relay serves every `upstream-*.sock` in the directory. The forward lives as long as the SSH session. The old line with `/run/user/<uid>/sesa/upstream.sock` keeps working for a single desktop.

### 2. Remote host: sshd and forward directory

`/etc/ssh/sshd_config` (or a drop-in), then reload sshd:

```
AllowStreamLocalForwarding yes   # default
StreamLocalBindUnlink yes        # replace a stale socket file, otherwise reconnecting fails
```

Without `StreamLocalBindUnlink yes` a socket file left behind by a dropped session makes the next `ssh -R` fail to bind. The directory `/tmp/sesa-<user>` must exist before the first `ssh -R` (sshd does not create it): the relay creates it with mode 0700 when it starts; before that run once `mkdir -m 700 /tmp/sesa-$USER`. The relay uses the directory only if it is owned by the user, has no group/other access and is not a symlink (otherwise it refuses with the reason; /tmp is world-writable, so another user could squat on the name). Choose another directory with `[relay] forward_dir` (then change the `RemoteForward` path accordingly).

### 3. Remote host: configure the relay

`~/.config/sesa/config.toml`:

```toml
[relay]
# forward_dir = "/tmp/sesa-alice"   # default: /tmp/sesa-<user>; serves every upstream-*.sock in it
# upstream = "..."                  # legacy single forward / explicit choice (see "Several desktops")
# shared_max_grant = "15m"          # longest grant through a shared relay (once..1h)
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

On the laptop the approval (GUI window or `sesa approve`) shows "RELAY PAIRING" with host, user and machine id **as reported by the relay**, the key fingerprint and the **trust level** (default `shared`, see [Trust levels](#trust-levels)). Compare the fingerprint with `sesa relay status` on the remote host, then approve. The key is saved to `~/.config/sesa/relays/<desktop id>.key` on the remote host (one key per desktop). Pairing is needed once per desktop and remote account; it pairs the desktop whose forward belongs to the current SSH session (`--forward PATH` or `SESA_UPSTREAM` to choose); `--force` replaces only that desktop's key (see [operations](../operations.md#remote-relay-p31)).

`sesa relay status` lists every desktop with a forward or key: name, desktop id, forward (live or not), key fingerprint, paired, trust level (as answered by the laptop) and marks the one of this session. Exit code 0 only when this session's desktop is paired and its forward answers.

### 5. Remote host: pair agents and run

Agents pair like local ones, through the relay; the approval is on the laptop:

```bash
sesa pair --name build-agent                  # or: sesa mcp --agent auto (per project)
sesa run --item "ci deploy token" --map TOKEN=password -- ./deploy.sh
```

The approval shows `remote: build-1` (danger color in the GUI) and a block "reported by relay (unverified)" with the relay user, working directory, project and the reported process chain.

## Several desktops on one remote account

Every admin opens the forward in the SSH session in which they work; each forward is a socket `upstream-<id>.sock`. For every agent connection the relay decides which desktop to ask, in this order:

1. **Explicit:** the environment variable `SESA_UPSTREAM=<forward path>` of the client (sent as a hint in its hello; only paths inside the forward directory are accepted) or `[relay] upstream` / `sesad --relay --upstream`.
2. **Session:** the caller descends from an `sshd` session process (`sshd: user@pts/N`, `sshd-session`) that created one of the forwards. The relay finds it through `SO_PEERCRED` of the forward socket (the creator of the listening socket); `/proc/<pid>/fd` of the sshd child is not readable even for the same user, so inode matching is not possible. A forward that was opened by a separate connection (`ssh -N`, autossh) has no link to a login session.
3. **No session** (tmux that outlived the login, cron, systemd): if exactly one live forward exists and its desktop is `personal`, it is used; otherwise the connection is refused with `cannot tell which desktop this request belongs to; run inside the SSH session or set SESA_UPSTREAM=<path>` and the list of live forwards by desktop name.

The approval shows the result as "reported by relay (unverified)": desktop id, mapping (`explicit|session|single|legacy`), sshd session pid and client address. A wrong mapping can only send a request to a different admin's laptop, who sees the host and decides.

## Trust levels

Set on the laptop for every relay pairing (authoritative; the relay cannot choose):

| Level | Meaning |
|---|---|
| `shared` (default for new pairings) | Other users of `<user>@<host>` can use this connection (same uid: they can read the key, reach the forward and start agents). |
| `personal` | The remote account is yours alone: behaviour as before ADR 0018. |

For requests through a `shared` relay:

- the approval offers `once` and durations up to `[relay] shared_max_grant` (default `15m`, allowed `once`..`1h`; set on the laptop); the daemon refuses longer ones, also in `sesa grants add --host <host>` and in grant edits;
- only grants bound exactly to that relay host (not `*`, not local-only) and `once` or within the limit are used; broader or longer grants are ignored and the request needs an approval;
- the approval (GUI and `sesa approve`) shows `shared remote account: other users of <user>@<host> can use this connection`;
- audit entries carry `relay_trust=shared`, desktop id, sshd pid and client address (reported).

Choose at pairing (GUI select, `sesa approve` key `t`, `sesa decide <id> --approve --relay-trust personal`). Change later: `sesa agents set <relay> --relay-trust shared|personal` (alias `edit`), or the Agents page, button "Trust level"; changes apply to open connections and are audited (`relay_trust_changed`). Pairings made before this version show `personal (legacy)` and behave as before; switch them with `sesa agents set <relay> --relay-trust shared`.

## Migrating from a single desktop

Upgrade the laptop first (a new relay against an old daemon fails the hello signature). An existing `~/.config/sesa/relay.key` keeps working and is moved to `relays/<desktop id>.key` after the first successful handshake; the old `upstream.sock` forward keeps working.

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
| `relay key ... must not be accessible by group/others (chmod 600)` | Wrong permissions of `relay.key` | `chmod 600 ~/.config/sesa/relays/*.key` |
| `the approver role is not available over a relay` (`forbidden`) | `sesa approve`/GUI/`sesa grants ...` was run on the remote host against the relay | Run approver commands on the laptop |
| `authentication failed` (`unauthorized`) for an agent | Agent not paired/revoked, or its token/key is not valid for this laptop daemon | Pair the agent again through the relay |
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
- **`ssh -A` keeps its risks.** Forwarding an ssh-agent is not part of the relay; see [ssh-agent.md](ssh-agent.md#limits-and-security-notes). Forwarding the sesa ssh-agent socket through the relay is a later package.

## Limits

- Linux only (Unix sockets, `/proc` for the process chain); the SSH server must allow stream-local forwarding.
- Several laptops per remote account are supported (one forward and one key per desktop, see above); a forward created by a separate `ssh -N` connection cannot be linked to a login session (use `SESA_UPSTREAM`).
- No ssh-agent forwarding through the relay yet (P2.10 stays local).
- The relay keeps no state: nothing works while the forward is down, there is no queue or cache.
- No idle timeout on relayed connections (approval waits can be long); connect timeout 5 s, handshake timeout 10 s.
