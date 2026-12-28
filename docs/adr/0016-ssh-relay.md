# ADR 0016: Remote agents through a relay on an SSH-forwarded socket

Status: accepted (P3.1)

## Context

Agents also run on remote hosts (build servers, dev machines reached over SSH). Vault, approval and secrets must stay on the user's machine. A plain SSH socket forward (`ssh -R remote.sock:local.sock`) already carries the protocol, but the daemon then sees the peer credentials of its own local `ssh` process: every remote caller looks like a local `ssh` and the approver cannot tell where a request comes from, the process chain is meaningless, and agent keys are bound to the daemon's socket inode that the remote client never sees.

## Decision

- **`sesad --relay` on the remote host.** `sesad --relay [--upstream PATH] [--relay-key PATH] [--socket PATH] [--config PATH]` runs without vault, accounts, approver or store. It listens on the normal agent socket (so `sesa run` / `sesa mcp` work unchanged) and forwards each connection to the upstream socket (default `upstream.sock` next to the local socket, `[relay] upstream`). State: `<config dir>/relay.key` and the config. The CLI autostarts it when `[relay]` exists in `config.toml`.
- **Relay handshake per connection.** The relay opens the upstream with `ClientHello{client: relay, auth: relay{relay_id, hello}}`; `RelayHello` carries `relay_host`, `relay_user`, `relay_machine_id`, `relay_socket_inode` and the peer as the relay saw it (`pid`, `uid`, `exe`, `cmdline`, `cwd`, `chain[]`, `project`). The daemon answers with a fresh challenge; the relay signs `"sesa-relay-v1" || challenge || len(hello) (u32 BE) || canonical JSON(hello)` with its Ed25519 key; the daemon replies `accepted{role: relay}`. The relay then pipes bytes unchanged and the agent's own `ClientHello` follows (token or Ed25519 proof, end to end).
- **Remote classification.** The daemon builds the `CallerContext` from the signed hello: `remote = true`, `host` = relay host, process facts as reported. Approval and audit mark it (`remote: <host>`, "reported by relay (unverified)", audit suffix `[remote: <host>]`).
- **No approver over a relay.** A second hello `approver` (or `relay`) is refused with `forbidden` ("the approver role is not available over a relay"). The `relay` role itself may send no requests.
- **Pairing a relay.** `sesa relay pair` runs `pair_start` with `relay{host, user, machine_id}` and the public key; the approval shows these (self-reported) and the key fingerprint `SHA256:...` to compare with `sesa relay status`. `sesa relay pair --force` pairs again. The result is an agent record with `relay` set and `auth = ed25519`.
- **Host binding.** `Bindings.host`: `None` = local callers only (a remote caller never matches), `"*"` = any caller, `"X"` = callers through relay host X. Agents paired through a relay and grants created from a remote request are bound to the relay host; the approver can widen (`*`) in the approval (`Decide.bindings.host`) or later (`GrantChanges.host`, `sesa grants edit --host/--local-only`); `CreateGrant.host` and `sesa grants add|duplicate --host` set it on creation and default to the agent's binding.
- **Errors.** `ErrorCode::Unavailable`: upstream missing (`no upstream (ssh session with RemoteForward not active)`), relay not paired, upstream not answering. A refused relay (revoked) gets a message with the hint to pair again. Per agent connection one upstream connection (reconnect for free), connect timeout 5 s, handshake 10 s, no idle timeout.
- **Out of scope:** forwarding of the sesa ssh-agent (P2.10) through the relay (later package); `ssh -A` keeps the risks documented in [ssh-agent.md](../integration/ssh-agent.md).

## Alternatives considered

- **Raw socket forward without a relay handshake.** Simplest, but the peer credentials are those of the local `ssh` process, so nothing identifies the remote caller or host, and the process chain shown in the approval would be the laptop's ssh client. Rejected as the only mechanism; it remains reachable as a side path (see risks).
- **Relay as an ordinary agent identity.** Would let the relay's key pass as an agent and mix two meanings (the relay vs the agent behind it). Chosen instead: a distinct kind of record (an agent record with `relay` set, shown as relay in `AgentInfo.relay`): a relay can never authenticate as an agent, agent keys can never authenticate as a relay, and it is revoked like any record (`sesa agents remove <id>`). A separate table was not needed.
- **Frame proxy (relay parses and re-signs requests).** Would let the relay enforce policy per request but needs the relay to know the whole protocol, version in lockstep, and would break end-to-end authentication of the agent. Chosen: **byte pipe** after the handshake; the relay stays small and the agent still authenticates to the daemon itself.
- **Host binding semantics.** Alternatives: a boolean `allow_remote`, or default-open. Chosen `None` = local only (existing grants and agents stay local after the upgrade), explicit host name for remote, `*` as a deliberate widening: remote grants cannot be used from the laptop or another remote host by accident, and widening is a visible decision.
- **Signature over the daemon's socket inode (like agents).** The relay reaches the daemon through a forwarded socket whose inode differs from the daemon's own, so it cannot know it. The relay proof therefore has its own domain separator and covers the challenge and the hello. The agent's Ed25519 proof, in turn, is bound to the inode of the **relay's** local socket (`relay_socket_inode`, taken from the signed hello), i.e. the socket the agent really connected to.

## Consequences

- Agents on remote hosts use the same CLI/MCP, pairing and grant model; approval and audit show the host. Existing grants stay local-only.
- Protocol additions (protocol stays v2): `ClientKind::relay`, `ClientAuth::relay`, `Role::relay`, `RelayHello`, `PairStart.relay`, pending pairing `relay`/`fingerprint`, `AgentInfo.relay`, `CreateGrant.host`, `GrantChanges.host`, `ErrorCode::unavailable`; `CallerContext.remote/relay`.
- The remote host is trusted with delivered values; the process data it reports is unverified (see the threat model).

## Follow-up

- Several desktops on one remote account, relay trust levels and the UID-independent forward path: [ADR 0018](0018-multi-desktop-relay-and-trust.md) (replaces the single `upstream.sock` and `relay.key` described above; the old layout keeps working).

## Residual risks

- Values pass through the relay and SSH; root on the remote host reads them anyway.
- A compromised remote host forges the process chain, cwd and exe; mitigated by labelling and by deciding on host and reason.
- The relay key lets an attacker on that host open connections as powerful as an unapproved agent connection; every secret still needs a grant or approval. Revocation: remove the relay record.
- **Direct use of the forwarded socket (mitigated, follow-up to P3.1).** If the direct peer of a connection (`SO_PEERCRED` pid, exe base name) is an ssh client (`[ssh_forward] ssh_clients`, default `["ssh"]`; a section of its own because `[relay]` switches a host into relay mode), the first frame must be a valid signed `RelayHello`; anything else is rejected with `forbidden` ("connections forwarded by ssh must come through a paired sesa relay") and audited as `relay_bypass_rejected`. The relay hello stays accepted from any peer; the approver stays forbidden after it. Exception: the one-time relay pairing (`pair_start` with relay info and `pair_wait`) from an ssh peer, which needs the laptop approval anyway. Remaining: the check is by exe name, so a forward through another program must be listed in `ssh_clients`.

## Amendment (R1c)

An opt-in second socket of the relay carries ssh-agent clients over the same relay hello (a second hello switches the connection to raw agent frames): [ADR 0022](0022-ssh-agent-through-the-relay.md).
