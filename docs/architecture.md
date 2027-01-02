# Architecture

```text
 Agents (local)     Agents (remote/CI)
   │ sesa run / sesa mcp / helper
   ▼                       ▼ (SSH socket forward or relay)
 ┌──────────────── sesad (daemon, Rust) ─────────────────┐
 │ IPC server (UDS / named pipe) + peer identification    │
 │ Policy engine: grant ∩ token lease ∩ binding ∩ unlocked│
 │ Approval broker ──► approver role (GUI / CLI / web)    │
 │ Audit log │ grant store (local, authoritative)         │
 │ AccountManager: N instances × N accounts × vaults      │
 │   └─ trait VaultBackend ─┬─ backend-sdk (default)      │
 │                          ├─ backend-bwcli (fallback)   │
 │                          ├─ backend-native (optional)  │
 │                          └─ backend-mock (tests)       │
 │ GrantMirror: one field agent_<name>_<grant id> each    │
 └───────────────────────────────────────────────────────┘
```

Remote agents reach the daemon through a relay (`sesad --relay` on the remote host, SSH-forwarded socket, P3.1, see "Relay" below); the daemon sees such connections as remote callers.

See [Interfaces](design/interfaces.md) for the binding trait, protocol and grammar definitions.

## Crates

| Crate | Status | Purpose |
| --- | --- | --- |
| `sesa-platform` | implemented | Leaf crate with the OS primitives ([Platform layer](#platform-layer-adr-0040)): private files and directories, user identity, standard directories, memory locking, child pipes (`stdio`; overlapped for the OpenSSH of Windows) |
| `sesa-core` | implemented | Domain types (`Instance`, `Account`, `VaultScope`, `ItemRef`, `FieldSelector`, `Agent`, `Token`, `Grant`, `AccessRequest`, `AuditEvent`), policy, state machine, configuration (schema, guarded settings), hub and OIDC types |
| `sesa-backend` | implemented | Trait `VaultBackend`, mock (feature `mock`) |
| `sesa-backend-sdk` | implemented | `VaultBackend` on `bitwarden/sdk-internal` and own HTTP (password, TOTP, SSO login, sync, websocket) |
| `sesa-ipc` | implemented | Protocol (length-prefixed JSON), local transport (Unix sockets / Windows named pipes), peer credentials, process tree, socket forwarding, secure memory |
| `sesad` | implemented | Daemon: accounts, approval broker, signed grant store (`sesa.db`, ADR 0039), audit, GrantMirror, ssh-agent, relay, hub and remote approvers, Vault API, review |
| `sesa-client` | implemented | Async client library: connection, typed requests, events, output masker, ssh tools, SSO relay, hub attach, config editing |
| `sesa-cli` | implemented | Binary `sesa`: all commands in [cli.md](cli.md) |
| `sesa-mcp` | implemented | stdio MCP server (`sesa mcp`), no values in MCP messages |
| `sesa-pty`, `sesa-render` | implemented | pseudo terminal for `--pty` (Unix PTY; on Windows ConPTY with the command in a kill-on-close Job Object, where the re-rendered output makes literal masking weaker); template rendering for `--render` and `files` |
| `sesa-gui` | implemented | Tauri v2: tray, notifications, approval window, dashboard (own workspace, built in a container) |
| `sesa-web` | planned | Web UI served by the daemon on 127.0.0.1 with a one-time token and host/origin checks |

## GUI (`sesa-gui`, P2.1)

Desktop approver: Rust backend (`sesa-client` as approver, reconnect with backoff, pending queue, tray, notifications, window management) and a Svelte 5 frontend that only talks to an abstract `Api` interface (`ui/src/lib/api.ts`; Tauri implementation now, web implementation for the later web UI). Secret values never reach the frontend, there is no command that returns them; the Rust side re-validates decisions (unlimited/reveal confirmation, re-prompt item name). The crate is excluded from the root Cargo workspace and built in a Debian 13 container ([ADR 0006](adr/0006-gui-build-container.md)). Details: [gui.md](gui.md).

## Platform layer ([ADR 0040](adr/0040-windows-11-support.md))

Platform specifics sit behind `#[cfg(unix)]` / `#[cfg(windows)]`, mainly in the two modules below; Linux behaviour is unchanged.

| Module | Unix | Windows |
| --- | --- | --- |
| `sesa_platform::fs` | modes `0600`/`0700`, owner uid, `O_NOFOLLOW` | protected DACL (current user and SYSTEM), owner SID; reparse points count as links |
| `sesa_platform::user` | effective uid | token user SID (`numeric()` gives the `u32` used where structures carry a uid) |
| `sesa_platform::dirs` | XDG | `%APPDATA%\sesa`, `%LOCALAPPDATA%\sesa` (`run`, `tmp`) |
| `sesa_platform::mem` | `mlock` | `VirtualLock` |
| `sesa_ipc::transport` | Unix sockets | named pipes `\\.\pipe\sesa-<user>-<per-user secret>-<file name>-<directory hash>`, derived from the configured socket path; clients check that the server is a sesa program |
| `sesa_ipc::peer` | `SO_PEERCRED`, pidfd, `/proc` | pipe client pid, process handle, Toolhelp snapshot, PEB (command line and cwd of same-user processes); a parent created after its child ends the chain |

On Windows the anchor rules also know Windows Terminal, OpenConsole, conhost, mintty and `explorer` as terminals, and take the outermost `pwsh`/`powershell`/`cmd`/`bash` when there is neither agent nor terminal. Processes with a Windows path are matched without `.exe` and without regard to case. Rendered files and `--file` deliveries are ordinary private files that are deleted after the command (no memfd, no fifo).

In the client library (`sesa-client`) on Windows: `sesa run` starts its command in a kill-on-close Job Object (`sys::spawn`), which replaces process groups and signals (Ctrl+Break, console close and timeouts terminate the job; shell strings run in the shell of `[exec] shell`: Git Bash, PowerShell 7 or `cmd.exe`); daemon autostart spawns `sesad.exe` detached and takes a `LockFileEx` lock, and a missing pipe means "no daemon". The ssh tools use the OpenSSH Client of Windows, and hub links and `sesa remote` links run over `sesa link-stdio`. `sesa doctor` does not check the logon task, the GUI or the tray on Windows yet.

In `sesad` on Windows: all sockets are named pipes (the one-shot and ssh-agent sockets included); `hardening` sets the process, token, default and thread DACLs (child processes are started through `sesa_platform::process::spawning`), excludes crash dumps and enables mitigations; `presence` replaces the controlling terminal by the console of the peer; `session_watch` turns WTS session and power notifications into the same events as logind; `autostart` registers the logon task; `gui_launch` starts `sesa-gui.exe`. `reload_config` and `shutdown` (all platforms) replace signals. The relay, hub mode, hub tunnels and the approver socket are not available on Windows (`[hub]` is ignored with an error in the log). Hub links of a desktop and `sesa remote` links run over `sesa link-stdio` (ADR 0040 point 9).

In `sesad` on macOS ([ADR 0048](adr/0048-macos-support.md)): the Unix code paths with libproc and `sysctl` instead of `/proc` (`presence_macos.rs`), Directory Services for groups, `PT_DENY_ATTACH` and no core dumps, the Keychain, FIFO instead of memfd, a launchd agent instead of the systemd unit (`sesa_platform::launchd`), screen-lock polling and IOKit power events (`session_watch_macos.rs`). The GUI is not trusted as approver until its code signature is checked (M2). Relay and hub mode work as on Linux.

## Backends

`VaultBackend`: `login(SSO+PKCE | API key | password+2FA)`, `unlock`, `lock`, `sync`, `watch`, `list(scope)`, `get(item_ref, selectors)`, `upsert_custom_field`, `remove_custom_field`, `capabilities`. For variants see [Vaultwarden backends](vaultwarden-backends.md). Sync (V1): the SDK backend keeps the cache fresh with the notification hub (debounced single-item refreshes), falls back to polling `GET /api/accounts/revision-date` when the hub is down, and runs at most one full sync per account at a time with a 60 s minimum interval for automatic syncs (`crates/sesa-backend-sdk/src/sync.rs`, [operations.md](operations.md#vault-sync-v1)).

## Agent-created secrets (P2.7a)

`sesa_core::secret` holds specs, limits, reserved names, TOTP validation and the `sesa_secret_id`/`sesa_inbox` parsers; `sesa_backend_sdk` generates values (Bitwarden SDK generator) and implements create/share/folder/permanent-delete; `sesad` keeps the secret index, creates the automatic grant, places and discards inbox entries and emits `inbox_changed`. The inbox is a folder in Vaultwarden, not local state. See [ADR 0009](adr/0009-agent-created-secrets-and-inbox.md) and [interfaces](design/interfaces.md).

## Attachments and file delivery (P2.11)

`sesad` reads an attachment through `VaultBackend::read_attachment` (size-checked, `Zeroizing`), sends it base64 inside `AccessGranted.values` (`binary` names the targets; frame limit 32 MiB), and `sesa-client` decodes it into locked, zeroized buffers. `sesa_render::files::FileDelivery` creates the memfd/fifo/tmpfs files and `sesa_client::exec` passes NAME=path and replaces `{{file:NAME}}`; `masker::attachment_patterns` masks text attachments. Agent-created attachments go through `create_secret` (`binary`) and `add_attachment`. See [ADR 0014](adr/0014-attachments-and-file-delivery.md).

## Share via Send (P2.12)

`ShareViaSend` is an agent request that always becomes a `PendingKind::Send` approval (no grant, no `Policy::evaluate`). On `DecideSend` `sesad` clamps the limits to `[send]`, reads the values through `read_fields` / `read_attachment`, calls `VaultBackend::create_send` (the backend builds the Bitwarden Send encryption and uploads it), zeroizes the values, records the Send in its own table and answers the agent with `SendShared` (URL only for `deliver = agent`) and the approver with `SendCreated` (URL, password). `ListSends` refreshes state through `send_statuses`, `RevokeSend` calls `delete_send`. See [ADR 0015](adr/0015-share-via-send.md).

## ssh-agent (P2.10)

`sesad` serves the OpenSSH agent protocol on a second Unix socket (default `ssh-agent.sock` beside `sesad.sock`, mode 0600 in a 0700 directory) when `[ssh_agent] enabled = true`. Peer identification and process chain are the same as on the main socket, but the connection has no role and no token: the caller is attributed to a registered agent by binding/project or to the built-in pseudo agent `ssh client`. A sign request becomes an `AccessRequest` for the item with mapping `SSH_SIGN=ssh.sign` and goes through `Policy::evaluate` and, without a grant, the approval broker (`PendingKind::Access` with `ssh` info). Only after allow/approval is the private key read from the backend, parsed, used and dropped. See [integration/ssh-agent.md](integration/ssh-agent.md) and [ADR 0012](adr/0012-ssh-agent.md).

## ssh_exec (X1, [ADR 0038](adr/0038-ssh-tools-for-agents.md))

`sesa_client::ssh_exec` (shared by the MCP tool `ssh_exec` and `sesa ssh`) turns a remote command into an ordinary access request whose command is `ssh <host> <command>`: with secret inputs through `exec::run_with_secrets` (grants, output modes, masking), without them through a `capture_command` approval with no captures. The local process is the system `ssh` with an argv built by `build_prefix` (no agent-supplied option); granted values are not put into the local environment but written as `NAME=<base64>` lines to ssh's stdin, where a fixed remote `sh` bootstrap exports them (`remote_command`). A vault key is announced before the approval with `ssh_exec_agent_open`: `sesad` (`sshagent/oneshot.rs`) serves a one-shot agent socket (0600, private directory) for exactly that key and arms it when the handler observes the approval of that command by that agent (`note_approval` / `note_decided` on `access`, `capture_command`, `wait_decision`); the same module derives the context line shown to the approver (`PendingKind::{Access,Multi,CaptureCommand}.context`), so agent text can never claim a key; `CaptureCommand.vault_login` names the vault items of that login for the request summary of the GUI. The socket ends with the announcing connection, `ssh_exec_agent_close` or a one-hour lifetime. `SshExecDone` writes the audit record (`ssh_exec`). `forward_agent` (F1) adds a second per-execution socket, the forward socket (`forward_serve` in `oneshot.rs`), whose connections run through the normal ssh-agent protocol handler of `sshagent/mod.rs` with a `FwdCtx` (the execution's agent as identity, `ssh-sign-fwd` command strings); `[ssh_exec]` (`local_agent`, `refuse_in_run`, `forward_agent_hosts`) is sent to every client with the hello (`ServerHello.ssh_exec`) and guarded (ADR 0024); `run_with_secrets` and `sesa run` use `ssh_exec::refused_program` to refuse ssh, scp, sftp and sshpass. X3: `sshagent/choose.rs` (key and password choice: inventory link, `ssh_hosts`/`ssh_user` globs from `sshagent/login.rs`, login items with `ssh://` URIs, picker via `PendingKind::PickItem` with a `context` line and a remembered pick) and `sshagent/login.rs` (the daemon builds the approved string `ssh [-i fp] [--password id] ...`, prompt classification) feed `ssh_exec_agent_open`; password delivery is either the one-shot askpass socket (`askpass_serve` in `oneshot.rs`; client side `sesa_client::askpass`, started through the `sesa-askpass` argv[0] of the `sesa` binary) or, for OpenSSH < 8.4, `ssh_exec_password` + `sshpass -e`.

### Transfers and files (X4)

`sesa_client::ssh_exec::ssh_su_exec` (MCP `ssh_su_exec`, `sesa ssh --su`, ADR 0038 S1) shares the flow of `ssh_exec` (`Job::SuExec`, string `ssh-su ... --su USER ...`) and runs `su - USER -c ...` on a remote pty (`ssh -tt`); `sesa_client::su` answers su's password prompt once from the vault (`SshExecPassword { su: true }`) before a marker line, `exec::execute_su` moves the output through it. With secrets or files (S1b) `exec::execute_su_staged` keeps a non-PTY ssh connection of `sesa_client::su_secrets` open around the su run (stage: private `mktemp -d` directory of the ssh user with env file and files from stdin, `setfacl` for the su user unless root; the script then blocks on stdin and removes the directory on `done`, end of input or a signal, so there is no third login), the su command sources the env file; the daemon releases the su password only to the announcing `sesa` process (`Inner::su_client_gate`); `SshExecDone.note` reports the staging for the audit. `sesa_client::ssh_copy` (MCP `ssh_copy`, `sesa scp`) shares the whole flow of `ssh_exec` (`ssh_exec::run_remote`: `ssh_exec_agent_open` announcement before the approval, daemon-chosen login markers, approval, one-shot agent/askpass, `ssh_exec_done`) with a different `Job`: an scp argv (`build_scp_prefix`, `scp -s` or, with `legacy_scp`, `scp -O` and a shell-escaped remote path, `--`, local path, `[user@]host:remote`) instead of the ssh argv. The daemon generalizes `login::parse_announced`/`build_command` over a `Verb` (`ssh`, `scp-up`, `scp-down`), so the approved string is `scp-up|scp-down <markers> [user@]host:<remote> <local>`; everything keyed on the announced string (context line, first contact, arming on approval) works unchanged. `ssh_copy::confine_local` canonicalizes and confines the local side to the project root (symlinks, `..`, directories), `validate_remote_path` keeps remote paths literal. `SshExecDone.bytes` carries the measured bytes; the daemon writes the audit kind `ssh_copy`. `ssh_exec` `files`: `exec::run_with_secrets` renders the templates (`sesa_render`), `SshPlan::build_with_files` sends them as `@NAME=<base64>` lines to the files bootstrap (`mktemp -d`, 0700, `trap` cleanup, `SESA_FILES`) on the same ssh stdin as the env values.

`sesa_client::ssh_exec::ssh_session` (MCP `ssh_session`, `sesa ssh --session`, [ADR 0045](adr/0045-device-sessions-with-enable-passwords.md)) shares the flow too (`Job::Session`, string `ssh-session ... --profile NAME|--template SHA256 [--enable-password ID] -- CMD1 ; CMD2`). ssh runs with `-tt` and without a remote command; `sesa_client::session::Engine` types the commands with a profile from `sesa_core::device` (built-in or the agent's validated template). The enable password is released like the su password (one-time, bound to the approved execution) and typed only into the profile's enable password prompt. The daemon validates the template again, puts its lines into the approval text and hands it to the request review.

### Host inventory (X2)

`sesad::hosts` keeps the inventory: one secure note per host in the vault folder `sesa hosts` of `[ssh_exec] inventory_account`, read and written through the account's backend (cache in memory, dropped on every sync event; writes serialized, at most one `last seen` write per host and hour). `ssh_exec_agent_open` gets the host name; the daemon resolves the entry, scans the host key with one connection (`ssh-keyscan -t` for one key type, on Windows `ssh`; hosts behind a jump host or proxy are learned by the client, ADR 0038/0047) and returns a per-execution managed known_hosts file (0600, next to the socket, removed with the execution), `first_contact` and `facts_wanted`. The approval context carries the host line; the inventory entry is created only after the daemon observed the approval of exactly that command (`oneshot::mark_approved` returns the `Creation`). Facts are collected by the client with a fixed read-only command and parsed by the daemon (`hosts/facts.rs`). IPC: agent requests `list_hosts`, `host_facts`; approver requests `hosts_list`, `host_forget`, `host_rekey`, `host_probe_open|facts|close`; event `security_notice`.

## Passkeys (ADR 0046)

`crates/sesad/src/passkey/`: `mod.rs` chooses the item and asks for the approval, `webauthn.rs` holds the pure WebAuthn part (origin rules, `clientDataJSON`, authenticator data, COSE key and attestation object in CBOR, ECDSA P-256). `passkey_get` becomes an ordinary access request with the fixed mapping `PASSKEY=passkey` and the command `passkey-get <rp_id> <origin>`, so grants, leases, confirm-always, review and audit apply; `passkey_create` is a command approval that is given once. The vault side is `VaultBackend::passkeys` / `set_passkey` (Bitwarden `login.fido2Credentials`; the reserved items of the daemon are hidden). The selector `passkey` marks such items in listings; it is not readable, not part of `*`, and refused by Send, `verify` and the Vault API.

## Relay (P3.1, ADR 0016)

`sesad --relay` (module `sesad::relay`) runs on a remote host without vault, accounts, approver or store. It listens on the normal agent socket and, per accepted connection, captures the peer credentials and process chain, opens the upstream socket (the SSH-forwarded laptop daemon socket), performs the relay handshake (`ClientAuth::Relay`, signed `RelayHello`, key `<config dir>/relay.key`) and then copies bytes in both directions, so the agent's own handshake runs end to end. If the upstream cannot be opened, the relay answers the agent's first frame with `rejected{unavailable, ...}`. In `transport.rs` the daemon verifies the relay proof against the relay record (an agent record with `relay` set), builds a remote `CallerContext` (`remote = true`, `host` = relay host, `relay: RemoteCaller` with the reported chain), binds the agent's Ed25519 proof to the relay's socket inode and refuses the `approver` role on that connection. Policy matches `Bindings.host` against the caller host. While it runs it keeps a PID file `relay.pid` (`pid=`, `exe=`, mode 0600) in the runtime directory (`$XDG_RUNTIME_DIR/sesa`, else `<state>/run`), which `sesa remote upgrade`/`remove --uninstall` use to end it. Guide: [integration/remote-ssh.md](integration/remote-ssh.md); details: [interfaces](design/interfaces.md#relay-p31-additive-protocol-stays-v2).

```text
 remote host                                    laptop
 agent ─► sesad --relay ═══ ssh -R socket ═══► sesad (vault, policy, approvals)
          (key, no state)   (relay handshake,   remote caller: host + reported chain
                             then raw bytes)
```

## IPC and peer identification

- Unix domain socket (Linux/macOS), named pipe (Windows), behind `sesa_ipc::transport::{LocalListener, LocalStream}` used by the daemon and the client library. The agent-key challenge signature binds `transport::endpoint_id` (socket inode / hash of the pipe name).
- Peer credentials: SO_PEERCRED + SO_PEERPIDFD (Linux, implemented in `sesa_ipc::peer`, pidfd from kernel 6.5, otherwise fallback without pidfd), LOCAL_PEERCRED + LOCAL_PEERPID + LOCAL_PEERTOKEN with the start time from `kinfo_proc` as reuse protection (macOS, `peer_macos.rs`, [ADR 0048](adr/0048-macos-support.md)), named-pipe client pid with the token user, creation time and a process handle (Windows). Details and limits: [Spike B](spikes/spike-b-peer-identification.md).
- Process tree from `/proc/<pid>/{stat,exe,cmdline,cwd}` (never `environ`), start time against PID reuse, anchor detection by rules (`find_anchor`; versioned install paths `.../<name>/versions/<ver>` count as `<name>`, `tmux` is a terminal for the fallback anchor; an `anchor_exe` binding inside a `versions` directory matches that whole directory). On Windows: process snapshot and PEB.
- Process tree analysis for anchor process, caller, cwd; used as a binding and for display, not as sole authentication.
- Agent authentication: [agent-auth.md](agent-auth.md).

## Security measures in the daemon

- Memory protection: zeroize/secrecy, mlock, `PR_SET_DUMPABLE=0` (Windows: `VirtualLock` and a restrictive process DACL).
- The token and grant store holds only hashes and metadata, never secrets.
- Lock on screen lock and standby.
- Approver role with executable/signature verification and its own secret.
- Centrally distributable policy (max grant duration, allowed auth methods, mandatory reason), exportable audit log (JSON Lines, syslog/SIEM) - planned.

Decided (P1.1): IPC format is length-prefixed JSON (`u32` big-endian, max 1 MiB).

## sesad internals (P1.3)

Modules of `crates/sesad` (library + binary `sesad`; the daemon is testable in-process):

| Module | Role |
| --- | --- |
| `clock` | `Clock` trait, `SystemClock`, `TestClock`; all lease/expiry/throttle decisions use it (approval timeouts and the 30 s sweeper tick use real tokio time) |
| `transport` | `UnixListener` (socket dir 0700, socket 0600, stale socket removed only if nobody answers), `PeerCred` + process chain captured right after `accept`, different uid dropped, handshake, one reader task per connection and one task per request (so `wait` requests and login prompts do not block the connection) |
| `handler` | request dispatch per role (agent / approver / pairing), role enforcement via `Request::is_approver_only` |
| `presence` | approver classification (installed `sesa-gui` vs CLI) and terminal-bound CLI approver sessions, enforced in `transport` before `handler` (S1a, [ADR 0023](adr/0023-approver-presence.md)) |
| `config_guard` | accepted snapshot of the guarded settings, held (weakening) configuration changes and their confirmation by an approver (S1b, [ADR 0024](adr/0024-guarded-configuration-changes.md)); pure comparators in `sesa-core::config_guard` |
| `access` | resolve `ItemRefInput` (default account, personal scope first, then all scopes; a bare item id not found there, or whose default account is locked, is looked up in the other unlocked accounts, one hit is taken), `Policy::evaluate`, serve values (`read_fields`, `*` expanded through the item descriptors), `apply_access`, audit, mirror job |
| `broker` | pending requests (in memory), `Decide`, timeouts, pairing; waiters observe a `watch` channel per request |
| `login` | `LoginStart` runs `login_and_unlock` with a channel-backed `LoginInteractor`; prompts are responses with the `LoginStart` request id on the approver connection, answered by `LoginInput` |
| `grantsig`, `grantkeys`, `store` | signed local grant store ([ADR 0039](adr/0039-signed-local-grant-store.md)): `grantsig` (canonical form, HMAC-SHA256, key ring; pure), `store` (rows carry `mac` + `key_id`, every read verifies, every write signs, keys per account), `grantkeys` (key item `sesa grant signing key` in the personal vault, load on unlock / drop on lock, one-time migration of the old vault mirror, rotation `sesa grants rekey`, adoption of unsigned rows `sesa grants adopt`, purge of invalid rows, revocation list `grant_revoked`, best-effort background cleanup); rows also carry `mac_ver` and `sig_account`, the MAC binds the digest of the agent record (all but lease, scope, display name) and the record carries the generation counter `rev` |
| `watcher` | per-account backend event watcher: cache refresh, host inventory invalidation, revocation of the grants of a deleted item, key item changes (rotation by another machine) |
| `sshagent` | optional OpenSSH agent protocol on `ssh-agent.sock` (P2.10, [ADR 0012](adr/0012-ssh-agent.md)): `wire` (framing, message codec, `session-bind`, classification of the data to sign), `keys` (public key metadata, bind verification, signing with zeroizing key types; `ssh-key`, `rsa`), `known_hosts` (best-effort host name, hashed entries via `hmac`+`sha1`), `mod` (listener, identities per `expose`, attribution to a registered agent or the pseudo agent `ssh client`, sign = access request for `ssh.sign` through the policy and the broker, `UnlockNeeded`, audit `ssh_sign`). Started/stopped by `Inner::ssh_reconcile` on startup and reload |
| `relay` | relay mode (`sesad --relay`, P3.1, [ADR 0016](adr/0016-ssh-relay.md)): listener on the local socket, upstream handshake, byte pipe; `transport` holds the daemon side (relay handshake, remote caller) |
| `hub` | hub mode (`sesad --hub` or `[hub]`, H1a, [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md)): one supervised outbound `ssh -N -R` per `[[hub.gateway]]` (tunnel states, exponential back-off with jitter, restart on exit, stop on removal/reload/shutdown), gateway-by-process-id mapping for pairings (default trust, `hub/gateways.json`), the hub section of the status report; the argument vector, validation and back-off are pure code in `sesa_core::hub` |
| `remote_approver`, `hublink`, `notify` | remote approvers of a hub (H1b, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md)): `remote_approver` (second socket `approver.sock`, challenge-response handshake with the enrolled Ed25519 key, per-request rights against the live config, task-local approver name for the audit, watchdog on revocation), `hublink` (desktop side: attach records `hubs.json`, the approver key from a reserved vault item, loaded only while unlocked; `reserved.rs` hides that item from every agent path, one supervised link per attached hub with optional `ssh -N sesa-hub-<name>`, `Request::Hub` proxy behind the local approver gate, `Event::Hub`/`HubState`), `notify` (debounced ntfy/webhook messages) |
| `sweeper` | every 30 s: expire grants, report lapsed leases once, prune consumed grants (1 h after last use) and resolved approvals, load/drop the grant signing keys of unlocked/locked accounts, audit invalid grant signatures once |
| `accounts` | `AccountManager` (one `Arc<dyn VaultBackend>` per account) and `BackendFactory`; `MockFactory` (feature `mock`); the SDK factory (feature `sdk`, P1.2) is a marked TODO |
| `store` | SQLite `state_dir/sesa.db` (`schema_migrations`, `agents`, `grants`, `meta`); hashes and metadata only |
| `audit` | append-only `state_dir/audit.jsonl` (0600) and `Event::Audit` broadcast; never values |
| `approver` | `state_dir/approver.key` |
| `hardening` | `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, uid check |

Rules worth knowing:

- **Several independent grants per agent and item** (P2.6b, [ADR 0007](adr/0007-multiple-grants-and-grant-handles.md)); grants live only in the signed local store. Approving creates a new grant; only with the approver's `extend_grant` the mappings of an existing grant are merged (falls back to the new mapping on a target clash) and the new duration is taken.
- **Approval after `LeaseExpired`**: when the lease lapsed the daemon looks behind it. If an existing grant would allow the request, the prompt is "renew lease" (approving only renews, no new grant); otherwise the prompt carries the real reason (`NoGrant`, `FieldsNotCovered`, ...) and approving creates the grant and renews the lease.
- After approval the agent receives the values of the approved mapping (an approver may narrow the mapping, so the agent can receive fewer targets than requested). A decision is delivered once (first `Access{wait}`/`WaitDecision` wins).
- `Renew` with a lapsed lease answers `access_denied` (there is no item-less prompt in the protocol); the next `Access` asks for approval.
- **Reprompt items** (`reprompt = true`): `Decide` approve must carry `note = "reprompt-confirmed"` (the approver clients tag the item and add the note when the user approves; they do not ask for the master password again).
- **Grant store (ADR 0039)**: grants are stored only in `sesa.db`; every row is signed with HMAC-SHA256 with a per-account key that lives in the account's personal vault (`sesa grant signing key`, reserved item) and in memory while the account is unlocked. A row without a valid signature (and every row of a locked account) is not returned by any `Store` read: it is never served, evaluated or listed; invalid rows are audited once (`grant_signature_invalid`) and shown in status and doctor. The old vault mirror (`agent_*` fields) and its reverse revocation channel are gone; the first unlock after the upgrade signs the existing rows and removes this machine's mirror fields from the vault, once (ADR 0039). `[mirror]` is accepted and ignored.
- **Config reload** (SIGHUP, `Daemon::reload_config`): re-read and validate; invalid keeps the old configuration. New accounts get a backend (locked / logged out). Removed accounts, and accounts whose definition or instance (URL, `sso`) changed, are locked and dropped (remove + add); moving `default = true` alone keeps the accounts and their unlock (`same_backend`). Their grants stay in the store; access to a removed account answers `access_denied` "account is not configured" until it returns. Policy settings apply immediately; `[paths]` changes need a restart.
- **Locking**: `op_lock` serializes policy evaluation and state changes, it is not held while waiting for approvals. SQLite calls are short synchronous queries under a mutex (no `.await` while locked).

## Hub mode (H1a, [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md))

`sesad --hub` (or a `[hub]` section) is a headless daemon on a server with an unlocked vault that serves gateways (`sesad --relay` hosts near the consumers) **without any inbound port**: for every `[[hub.gateway]]` the daemon supervises an outbound `ssh -N -R <forward dir>/upstream-%C.sock:<hub socket> <destination>` (the same forward a desktop opens in R1), so a gateway's relay sees the hub as its upstream and pairs with it; relay, protocol (v2) and the Vault API on the relay socket are unchanged. The GUI launcher and the screen-lock/suspend watcher are off (unless `[hub] desktop = true`, [ADR 0036](adr/0036-remote-approvers-on-a-desktop.md): a desktop that also serves remote approvers; `Config::headless`); the hub starts locked and is unlocked at its terminal. Strict host key checking against a hub-managed known_hosts, a managed ssh config (`ControlMaster no`), allow-listed `ssh_options`, and the guard of ADR 0024 for `hub.gateway`. Guide: [integration/hub.md](integration/hub.md).

```text
 sesad --hub (vault, approvals, no inbound port) ══ outbound ssh -N -R ══► gateway: sesad --relay ◄── jobs (sesa run, Vault API)
```

## Remote approvers (H1b, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md))

Approving and unlocking a hub from admins' desktops without any inbound port: the hub opens a second Unix socket `approver.sock` (0600, or 0660 with `[hub] approver_group`) that accepts only `ClientAuth::RemoteApprover`; the desktop reaches it with a managed `ssh -L` (`LocalForward <runtime>/sesa/hubs/<name>.sock -> approver.sock`). Each connection proves an enrolled Ed25519 key over a hub nonce bound to hub id, desktop id and name. The local desktop `sesad` holds the key and proxies (`Request::Hub`) for its GUI and CLI after its own approver presence check (ADR 0023), so hub approvals appear next to local ones (`hub: <name>`). Events fan out to all approvers, the first decision wins (`ApprovalDecidedBy`), and every audit event of a remote request names the approver. Notifications (`[hub.notify]`) run as a task next to the tunnel supervisor.

```text
 GUI / sesa --hub ─► local sesad (key, presence) ═ ssh -L ═► approver.sock ─► hub sesad ══ ssh -R ══► gateways
                                                              (enrolled key, can_unlock)        └► ntfy / webhook
```

## Vault-compatible API (H4a, [ADR 0026](adr/0026-vault-api-subset.md))

`crates/sesad/src/vault_api/` serves a read-only subset of the HashiCorp Vault HTTP API (KV v2 mount `sesa/`) on a Unix socket (`http.rs`: minimal HTTP/1.1, `kv.rs`: path mapping, field plan and JSON documents, `mod.rs`: listeners, token store, routing). A read resolves the item and calls `Inner::access` (mode `exec`, helper block `HelperKind::Vault`, command `vault-api read <ref>`), so approvals, grants, always-confirm, search scope, relay trust and audit are the existing ones. Tokens (hash only, in memory, bound to agent and origin) are issued by the new agent requests `vault_token` / `vault_token_revoke`. A relay (`[relay] vault_api = true`) serves the same socket and forwards the raw HTTP bytes over its upstream with a second hello `ClientAuth::VaultApi` (`Role::VaultApi`), like the ssh-agent (ADR 0022); it holds no vault. TCP on 127.0.0.1 is an explicit opt-in.

## CI runner hosts (H4b, [ADR 0030](adr/0030-gitlab-runner-gateways.md))

`sesad::relay` can bind two more sockets (`[relay] jobs_socket`, `jobs_vault_socket`) in their own directory with a group and mode (`bind_jobs`); `serve_jobs` accepts every uid the file mode admits, `forward_conn(.., jobs = true)` reads the first frame and forwards it only if it is `ClientAuth::Oidc` (else `rejected{unauthorized}`), ignores hints, and `open_upstream` puts `ReportedRoute{listener: "jobs", container}` into the signed relay hello (`container_from_cgroup` reads `/proc/<pid>/cgroup`). The daemon repeats the check (`transport.rs`: jobs listener only `Oidc`/`VaultApi`; `vault_api::vault_handle`: only tokens with `oidc`). `sesa integrate gitlab-runner` (`sesa-cli/src/cmd/gitlab_runner.rs`) edits the runner's `config.toml` with `toml_edit` (pure function `edit_runner_config`, tested). Guide: [integration/gitlab-runner.md](integration/gitlab-runner.md).

## OIDC workload identity (H2, [ADR 0029](adr/0029-oidc-workload-identity.md))

**Container callers (C1, [ADR 0031](adr/0031-local-container-callers.md)).** `sesa_core::container` (pure: `ContainerInfo`, `ContainerBinding`, cgroup parsing, mount translation) and `sesad::container` (`Containers`: detection from `/proc/<pid>/cgroup`, inspect through the user's `docker`/`podman` with timeout and bounded cache, `apply` fills `CallerContext.container` and replaces `cwd` by the host path). Every listener builds its caller through `transport::caller_with_chain`, so main, ssh-agent and Vault API callers get the same treatment; `Bindings::matches` checks the container binding; uid mismatches of containers go through `Inner::reject_other_uid` (warning plus audit).

`sesa_core::oidc` (pure: issuer config, header and claim validation, identity template, claim constraints, `OidcCaller`) and `sesad::oidc` (JWKS and discovery fetch with cache, replay cache, `Inner::oidc_validate`, `oidc_agent` = find or create the workload agent through a pairing approval). Two entry points call the validation: the hello of `ClientAuth::Oidc { jwt }` (`transport::connection`; sets `CallerContext.oidc`, which is only ever set by the daemon, and ends the connection's rights at `exp + 60 s`) and the Vault API `auth/<mount>/login` (`vault_jwt_login`; the token record keeps the claims). `AgentAuthKind::Oidc { issuer, identity }` agents have no secret. Claim constraints are part of `Bindings` (`Bindings::matches` checks them), so every grant lookup applies them; a mismatch opens a new approval. `[oidc] max_grant` replaces `shared_max_grant` for callers with claims. The relay forwards the hello unchanged.
