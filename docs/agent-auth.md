# Agent authentication

Modular via the trait `AgentAuthenticator`. Several methods can be combined (e.g. OIDC plus binding).

| Method | How it works | Use case |
| --- | --- | --- |
| Bearer token + lease | Random token, only hash stored; renewal 1 h to 30 days | Basic mode, local |
| Pairing (device code, RFC 8628) | Agent shows a code, user confirms in the GUI, credentials follow | First contact of unknown agents |
| Key pair per agent (Ed25519, proof-of-possession) | Signature per request or challenge; no shared secret; key possibly in TPM/Secure Enclave/OS keystore | Recommended default after pairing |
| SSH keys/certificates | Signature via forwarded ssh-agent or SSH CA | Remote via SSH |
| OIDC workload identity (implemented for GitLab CI `id_tokens`, H2) | JWT from the IdP (GitLab CI today; GitHub Actions, Kubernetes, cloud, Keycloak `private_key_jwt` use the same issuer config); verification of signature (JWKS), issuer, audience, times, claims; a workload agent per (issuer, identity) without a stored secret, grants bound to claims; see [ADR 0029](adr/0029-oidc-workload-identity.md) and [GitLab CI](integration/gitlab-ci.md) | Headless/CI without a stored secret |
| mTLS / SPIFFE SVID | Short-lived client certificates (corporate PKI, SPIRE) | Enterprise hub, data center |
| MCP OAuth 2.1 (PKCE, resource indicators) | sesa as authorization and resource server for MCP over HTTP | Remote MCP clients |
| Delegation to sub-agents | Token exchange (RFC 8693) or macaroons/Biscuit with restricted scope | Agent hierarchies |
| Process identity (additional) | Peer credentials, hash/signature of the executable, cwd; not sufficient on its own | Binding and display |

On Windows ([ADR 0040](adr/0040-windows-11-support.md)): `socket_inode` is a hash of the pipe name, file permissions are checked as ACLs (owner only), `<config dir>/sesa` is `%APPDATA%\sesa`, the working directory of a process is read from its PEB instead of `/proc`, and the relay runs on Linux only.

## Implementation order

1. Phase 1: bearer + lease, plus pairing.
2. Phase 2: Ed25519 proof-of-possession becomes the default (implemented in P2.3a, see below).
3. Phase 3: SSH signature.
4. Phase 4: OIDC workload identity (done for GitLab CI in H2), mTLS/SPIFFE, MCP OAuth, delegation.

## Search scope per agent (P2.13, ADR 0011)

Besides its identity (token or key) and bindings, an agent record carries a **search scope** (entries + options `show_uri_hosts`, `restrict_requests_to_scope`). It decides what `list_items` may show and, with `restrict_requests_to_scope`, which items can be requested at all. Agents may also name an item by URL (`uri:<url>`, [ADR 0013](adr/0013-uri-matching.md)); with `restrict_requests_to_scope` such requests consider only in-scope items, and grants resulting from them bind to the item id. The scope is stored in the daemon database only and can be changed by approvers only (`SetAgentScope`); an agent cannot widen its own scope. Pairing: `sesa pair --scope ENTRY` (repeatable) sends the proposal with `PairStart.scope`; the pairing approval shows it (resolved names, unresolvable entries listed separately) and the approver accepts it (default for `sesa decide`/`approve` of a pairing), replaces it (`--scope`, GUI picker) or drops it (`--no-scope`). Entry syntax and behavior: [cli.md](cli.md#search-scope-of-agents) and [ADR 0011](adr/0011-agent-search-scope.md).

## Ed25519 proof-of-possession (implemented, P2.3a)

`sesa pair --name N` creates a key pair by default (`--bearer` keeps the old bearer token). The daemon stores only the **public key** in the agent record (`auth = ed25519`); no bearer secret exists for such an agent (the hash column holds the hash of a random token that was never handed out).

### Pairing

`pair_start{display_name, public_key}` carries the base64 Ed25519 public key (32 bytes; invalid keys are rejected with `bad_request`). After approval `pair_wait` returns `paired{agent_id, token: null}`: the **agent id** is the handle, there is no bearer secret. The client writes the key file `<config dir>/sesa/agents/<name>.key` (mode 0600) containing the base64 seed and `agent_id: <uuid>`.

### Handshake (protocol v2)

```text
client                                          sesad
  | ClientHello{version:2, auth: ed25519{agent_id}} ->
  |                                  <- HelloReply::challenge{challenge: base64(32 random bytes)}
  | ClientProof{signature: base64(sign(msg))}  ->
  |                                  <- HelloReply::accepted{role: agent{agent_id}} | rejected{unauthorized}
msg = "sesa-auth-v1" || challenge || socket_inode (u64, big endian)
```

- The challenge is fresh per connection, so a captured signature is useless for another connection (replay). The inode of the daemon's socket binds the signature to this daemon instance; a rogue server on another socket cannot reuse it.
- Unknown agent ids, bearer agents and wrong keys all get a challenge and fail at the proof with the same `unauthorized`, so the answer does not reveal which agent ids exist.
- Version 1 clients (bearer, approver, pairing without key) keep working: the daemon accepts versions 1 and 2; `ed25519` needs version 2.

### Client side

Credential precedence (`sesa run/get/renew/my-grants/mcp`): `--key-file F`, `--agent NAME` (`agents/NAME.key`), `--token-file F`, then `SESA_AGENT`, `SESA_TOKEN_FILE`, `SESA_TOKEN`, `<config dir>/sesa/token`. Key files with group/other permissions are refused. `sesa run` removes `SESA_AGENT` and `SESA_TOKEN*` from the child environment. Hardware-backed keys (TPM, Secure Enclave, OS keystore) remain future work; the key file is the at-rest risk (see the threat model).

## Remote hosts: relay proof (P3.1, ADR 0016)

A relay (`sesad --relay` on a remote host) has its own Ed25519 key `<config dir>/relay.key` (same file format as agent keys: base64 seed, `agent_id: <uuid>`; mode 0600, a file with group/other access is refused), created by `sesa relay pair`. The daemon stores the public key in an agent record with `relay` set; such a record can only authenticate as a relay.

```text
relay ──► ClientHello{client: relay, auth: relay{relay_id, hello}} ──► daemon
      ◄── challenge ──
      ──► ClientProof{ sign("sesa-relay-v1" || challenge || len(hello) u32 BE || canonical JSON(hello)) }
      ◄── accepted{role: relay}   (then the agent's own ClientHello follows)
```

- The signature covers the whole hello (host, user, machine id, relay socket inode, reported peer), so the reported data cannot be changed in transit. It does not contain the daemon's socket inode (the forwarded socket has another inode).
- The agent behind the relay authenticates normally end to end. Its Ed25519 proof is bound to the inode of the **relay's** local socket (`relay_socket_inode` from the signed hello), the socket the agent really connected to.
- The `approver` role cannot be used over a relay. Outside the GUI the approver role additionally needs a terminal-bound presence session (S1a, [ADR 0023](adr/0023-approver-presence.md)): an agent that only knows `approver.key` (or that runs `sesa` without a controlling terminal) gets `presence_required`, and `sesa items`/`sesa pick` list only the agent's own search scope. Revoking a relay = removing its record (`sesa agents remove <id>`); new connections are refused at once.
- Process data in the hello is reported by the relay and unverified; see the [threat model](security/threat-model.md#remote-via-ssh-relay-p31-adr-0016).

## Per-project self-pairing (P2.4)

`sesa mcp --agent auto` (or `SESA_AGENT=auto`) gives every project its own agent identity without a manual `sesa pair`.

- **Project root**, first hit wins: `--project DIR`/`SESA_PROJECT`; the first `file://` root of the MCP client (`roots/list`, requested after `notifications/initialized` if the client declared the `roots` capability, 2 s timeout; `notifications/roots/list_changed` re-detects and switches identity); cwd of the anchor agent process (`/proc/<pid>/cwd` via the sesa-ipc anchor rules; not for an `opencode serve` anchor, whose directory is not the project, [ADR 0050](adr/0050-opencode-v2.md)); the server's own cwd. The result is canonicalized and lifted to the git root; a linked git worktree that lies inside its main working tree (Claude Code `.claude/worktrees/<name>`, detected from the `.git` file and the `commondir` file of its git dir, without running git) belongs to the main working tree's project, so every worktree shares the pairing, the agent name, the grants and `.sesa/`; worktrees outside the repository, submodules and worktrees of bare repositories stay projects of their own. `/` and `$HOME` are refused (the tools explain). The server then `chdir`s to the working directory (the worktree, else the root) so the daemon sees it as caller cwd and commands run there.
- **Type and name:** anchor `claude`/`codex`/`opencode`/`gemini` gives `claude-code`/`codex`/`opencode`/`gemini`, else `agent` (`SESA_AGENT_TYPE` overrides). Name `<type>@<slug>` (slug of the directory name, `[a-z0-9-]`, max 32); key `<config>/sesa/agents/<name>.key` carries a third line `project: <root>`; a name used by another project gets `-<4 hex of sha256(path)>`.
- **Project file** `<root>/.sesa/agent.toml` (0644, no secrets): name, agent id, type, root, paired_at, sesa version and `[[access]]` entries (item display name, mapping `TARGET=selector`, last_used; deduplicated). Items' account/instance are not recorded yet. `.sesa/` is appended to `.gitignore` of git repos if not ignored. A project file without its key means the project is treated as unpaired (re-pair). The private key never lives in the project.
- **Unpaired:** `list_access`/`request_access`/`run_with_secrets` answer "This project is not paired with sesa. Call pair_project (the user must approve it in sesa)." The tool `pair_project` generates the key, sends `pair_start{display_name, public_key, project, agent_type}` (additive fields, protocol stays v2), waits for the human approval (daemon approval timeout), writes key, project file and `.gitignore` entry and switches the running server to authenticated mode. Already paired: it returns the current pairing.
- **Daemon:** the agent stores `project` and `agent_type`; its agent-level binding `cwd_prefix` is the project root. A request whose caller cwd is outside the project needs approval (`binding_mismatch`). Audit, `sesa agents`, the GUI Agents page and the grant mirror (`project: <root>` line) show the project.
