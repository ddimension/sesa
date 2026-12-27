# Spike B: peer identification over Unix domain sockets (Linux)

Status: completed (P0.3). Code: `crates/sesa-ipc/src/peer.rs`, tests `crates/sesa-ipc/tests/peer_linux.rs`, demo `crates/sesa-ipc/examples/peer_demo.rs`.

## Approach

- `PeerCred::from_socket`: `getsockopt(SO_PEERCRED)` returns pid/uid/gid as of `connect()`; additionally `SO_PEERPIDFD` (value 77, Linux >= 6.5) for a pidfd. `EINVAL`/`ENOPROTOOPT` result in `pidfd = None`, other errors are reported.
- `ProcessInfo::read`: `/proc/<pid>/{stat,exe,cmdline,cwd}`, uid from the owner of `/proc/<pid>`. `environ` is deliberately never read. `stat` is split after the last `)` (comm may contain spaces/parentheses); field 22 = start time in ticks.
- `process_chain(pid)`: parents up to PID 1, max. 32 levels.
- `find_anchor(chain, rules)`: nearest agent from the peer upward (`claude`, `codex`, `opencode`, `gemini`, `aider`, `goose`, `cursor`, `code`; `node`/`bun`/`python*` with agent names in the script path argv[1]); a versioned install path `.../<name>/versions/<ver>` also counts as `<name>`; fallback: first terminal/multiplexer (`tmux` by exe name)/sshd in the chain, the anchor is the process directly below it.
- PID-reuse protection: `verify_same_process` compares the start time again; `PeerCred::verify` additionally checks with the pidfd (poll + `pidfd_send_signal(0)`) that the process is alive.
- Dependency: only `libc` (leaner than `rustix`, which does not know `SO_PEERPIDFD` and offers no generic getsockopt). Small, commented `unsafe` blocks.

## Results

- Kernel: `7.0.14-32-pve`; `SO_PEERPIDFD` worked (`pidfd=true`).
- Tests green (7 unit, 2 integration: self-connection, child process via `python3`).
- Demo from the Claude Code shell: chain `peer_demo -> bash -> claude -> bash -> python3 -> gnome-session-binary -> systemd`, anchor `claude`.
- Observation: if the client exits immediately, `/proc` data is no longer readable (exe/cwd empty, chain empty). The daemon must therefore collect peer info immediately after `accept()`; with the pidfd the exit is detectable (`is_alive`).

## Limits

- Process identity is **not a security boundary**: any process of the same user can use ptrace, forge argv/`comm` (`prctl(PR_SET_NAME)`, renaming/copying binaries, `exec -a`) or inject code into an agent. Anchor/binding serve display, binding and heuristics; authorization is done via token/grant/approval.
- `SO_PEERCRED` describes the process at `connect()` time; passed-on socket fds (fork/SCM_RIGHTS) yield the original connector. The pidfd prevents PID reuse, not misuse.
- A TOCTOU window remains between reading `/proc` and the decision; `verify` narrows it.
- Name-based rules are spoofable; agent detection is best effort.
- Containers/PID namespaces: pid is in the daemon's namespace; may differ.

## TODO (other platforms)

- macOS: `LOCAL_PEERTOKEN` (audit token, PID-reuse safe) instead of `LOCAL_PEERPID`; process info via `libproc`/`sysctl`; code signature verification possible.
- Windows: named pipe with `GetNamedPipeClientProcessId` and impersonation (`ImpersonateNamedPipeClient`) for the SID; process tree via Toolhelp snapshot, start time via `GetProcessTimes`.
- On other OSes the module currently returns `PeerError::Unsupported`.
