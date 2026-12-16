# ADR 0023: Approver presence outside the GUI

Status: accepted (S1a). S1b (weakening configuration needs a confirmation) follows.

## Context

The approver role authenticates with `state_dir/approver.key`. Every process of the same user can read that file, including an AI agent that runs `sesa` in its shell or talks to the socket directly: it could approve its own requests, list the vault (`sesa items`) and create grants. The agent threat model needs a boundary that does not depend on a file the agent can read.

## Decision

1. **The daemon classifies every approver connection** (by the peer executable, not by what the client says):
   - **GUI approver:** the peer executable (`/proc/<pid>/exe`, compared by device and inode, so a replaced or copied file does not match) is the installed `sesa-gui` (`[approver] gui_path`, default `sesa-gui` next to the running `sesad`). The file and its directory must not be writable by others (world-writable, owned by another user, or group-writable by a group with other members). The environment of the process at start (`/proc/<pid>/environ`) must not contain `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` (`gui_allow_ld_env = true` accepts that); an unreadable environment (non-dumpable process) counts as untrusted. The GUI is the trusted approver UI and needs no presence check. The executable is re-checked for every request (an `exec` after connecting changes it).
   - **CLI approver:** everything else. It needs a **CLI approver session**; without one every approver request is answered with the new error code `presence_required` (exception: the presence requests themselves, and a login on a terminal, see below).
2. **Presence check** (`sesa approver unlock`, started automatically by every approver command on a terminal): the daemon verifies that the caller has a real terminal (a controlling terminal, stdin and stdout are that terminal; read from `/proc/<pid>/stat` and `/proc/<pid>/fd`) and then checks one method: the quick-unlock **PIN** (verified against the sealed key without unlocking anything), the **master password** of an unlocked account (unlock-equivalent check on a throw-away SDK instance, `VaultBackend::verify_master_password`), **polkit** or **fingerprint** (the quick-unlock authenticators). `sesa login` on a terminal that asked for and received the master password opens the first session when no method is available yet (locked vault, no PIN).
3. **Session binding.** A session belongs to (uid, session id, controlling tty). Later approver connections are accepted only from processes with the same triple (read from `/proc/<pid>/stat` for every request together with the process start time against pid reuse). Lifetime `[approver] cli_session` (default 10 m, 1 m..8 h, absolute), idle timeout `cli_session_idle` (default 5 m, 30 s..8 h), `sesa approver lock` ends it, locking the vault (manual, screen lock, suspend, shutdown) ends all sessions. At most 16 sessions. Five failed checks within 5 minutes lock further checks out for the rest of the window (not tied to the quick-unlock attempt counter, so a rogue process cannot wipe the PIN).
4. **`[approver] cli = false`** refuses every non-GUI approver connection ("the CLI approver is disabled; use the sesa GUI").
5. **Test/automation mode `[approver] cli_presence = "off"`** (default `required`): no presence check for CLI approvers. It is deliberately visible: warning in the daemon log at start and reload, audit event `approver_presence_off`, `sesa status` (stderr warning and `--verbose` section), the GUI status page. S1b will require a confirmation to weaken this setting.
6. **Item browsing is GUI only.** `sesa items` and `sesa pick` never list the vault over an approver connection (refused: "item browsing is only available in the sesa GUI; agents use `sesa items` with their identity"). With an agent identity they behave like the MCP tool `list_items`: only the search scope, metadata limits, no scope = error. `sesa items policy` remains an approver command (needs a session).
7. New protocol items (additive, protocol stays v2): `ErrorCode::presence_required`; requests `approver_presence`, `approver_unlock { method, secret?, account? }`, `approver_lock` (approver only, allowed without a session); response `approver_presence { info }`; `StatusReport.approver`; audit kinds `approver_session_opened|closed|denied`, `approver_presence_off`.

## Consequences

- Protected: an agent that runs commands without a controlling terminal, in its own pty/session (`script`, `setsid`, `ssh`, containers) or talks to the socket directly with `approver.key` can no longer approve, create grants or browse the vault. A process in another terminal cannot reuse a session.
- Amendment (0.2.6, polkit subject): the polkit check is made for the requesting client process (`--process pid,start-time,uid` from the connection's peer credentials), not for the daemon, which as a systemd user service is in no active logind session and was refused without a prompt. The CLI starts `pkttyagent --fallback` for the duration of a polkit presence check or quick unlock when stdin is a terminal, so a password prompt works over ssh too. "No agent" and "policy not installed" are reported as `Unavailable` (no retries) instead of `Unauthorized`.
- Not protected (residual risks, see the threat model): a process in the very same terminal session (same session id and tty, e.g. an agent that inherits the user's shell session) can use an open session until it expires or `sesa approver lock`; the PIN/password prompt itself cannot be answered by it. A same-uid process can start `sesa-gui` with other arguments or environment (partly mitigated by the `LD_*` check); with Yama `ptrace_scope >= 1` it cannot inject code into a running GUI, with `ptrace_scope = 0` it can. Root and a kernel-level attacker are out of scope. Polkit/fingerprint depend on the system's agents.
- All approver integrations of the project (e2e, tests) that drive the CLI approver without a terminal use `cli_presence = "off"`; dedicated tests cover `required` on real pseudo terminals.
- Headless servers keep `cli = true` and use the presence check (master password or PIN) on their terminal.

## Alternatives considered

- Verifying the CLI by exe name/hash only: not possible (the agent can copy or exec the same binary).
- A per-command confirmation: unusable for scripts and `sesa approve`.
- Dropping `approver.key`: it stays as the connection credential (keeps other users and sockets out); the new check is what the key alone no longer decides.
