# ADR 0048: macOS support

Status: accepted (2027-01-01, full scope of [docs/design/macos.md](../design/macos.md): packages M0 to M2, hub host and relay included); M0 and the platform code of M1 implemented (unreleased), not yet run on a Mac. Complements [ADR 0040](0040-windows-11-support.md) (Windows 11).

## Context

sesa runs on Linux and Windows 11. macOS is the third desktop platform: the same Unix model as Linux (sockets, ssh, ptys), but no `/proc`, no memfd, no user tmpfs, no systemd, no Secret Service, and trust in programs is expressed by code signatures instead of file ownership. Only Apple silicon is targeted.

## Decision

- **Peer identity** (`sesa-ipc/src/peer_macos.rs`): `LOCAL_PEERCRED` (uid, gid), `LOCAL_PEERPID` and `LOCAL_PEERTOKEN` (audit token) on the accepted socket. The pid-reuse protection is the process start time (`kinfo_proc` via `sysctl KERN_PROC_PID`, microseconds since the epoch) recorded at accept time, compared with the token's pid; any error fails closed. Process facts come from `proc_pidinfo` (`PROC_PIDT_SHORTBSDINFO`, readable for other users' processes, so the chain reaches `login` and `launchd`), `proc_pidpath` and `KERN_PROCARGS2` for the arguments. The environment part of `KERN_PROCARGS2` is never kept except for the loader-variable check of the GUI (as `/proc/<pid>/environ` on Linux).
- **Presence** (`sesad/src/presence_macos.rs`): controlling terminal and session from `getsid` and `proc_bsdinfo.e_tdev`, stdio of the peer from `proc_pidfdinfo`; `ttys003`-style names. Private-group checks use Directory Services (`getpwuid_r`, `getgrgid_r`, `getgrnam_r`); a group must also carry the owner's name, because `staff` lists no members. Quick unlock: PIN only until Touch ID (M2); polkit and fprintd are refused.
- **GUI trust fails closed until M2.** The daemon identifies the GUI by path, device and inode, which a same-user process that can write the app directory could swap. Until the code-signature check of the audit token (`SecCodeCopyGuestWithAttributes`, M2) exists, macOS never classifies a peer as the GUI (`NotGui::SignatureUnchecked`, audited); approvals go through the CLI approver with PIN.
- **Hardening:** no core dumps (`RLIMIT_CORE=0`), `mlock` as on the other platforms, and in release builds `PT_DENY_ATTACH`, so no debugger can attach with `ptrace`. `PT_DENY_ATTACH` does not protect the task port: another program can still read the memory through `task_for_pid` unless the binary is signed with the hardened runtime and without the `get-task-allow` entitlement (release signing, M2); root can always read it.
- **Keychain** through `apple-native-keyring-store` (keyring-core 1); the Secret Service store is used on Linux only.
- **Files** (`sesa-render`): the default and any `memfd` request become `fifo`; `tmpfs` is a 0600 file in a private directory (on disk: macOS has no user tmpfs). With several reads each reader gets a new FIFO.
- **Directories and sockets:** without `XDG_RUNTIME_DIR` the sockets live in `~/.local/state/sesa/run` (`sun_path` holds 104 bytes; a too long path is refused with a clear error at start, in the client and in `sesa doctor`). The ssh-exec private directory stays out of `/var/folders`.
- **Lock events:** the screen lock is polled every 2 s (`CGSessionCopyCurrentDictionary`), because distributed notifications need the main run loop; sleep and wake come from `IORegisterForSystemPower` on a dedicated thread.
- **Autostart:** launchd agents in `~/Library/LaunchAgents` (`sesad --install-autostart`, `sesa daemon install`/`uninstall`/`status`, `sesa hub setup`), managed with `launchctl bootstrap`/`bootout`/`print`/`kickstart`. The kind follows the config and the flags: desktop daemon `org.sesa.sesad` (session type `Aqua`, loaded at the next graphical login), headless hub `org.sesa.sesad` (`Aqua` and `Background`), relay `org.sesa.sesad-relay` (`sesad --relay`, `Aqua` and `Background`). Without a graphical session a job is loaded into `user/<uid>`; it does not survive logout or a reboot until the user has a session again. No LaunchDaemon (it would need root). With the agent loaded, `sesa daemon start` and `restart` go through `launchctl kickstart`, so the daemon stays supervised.
- **`KERN_PROCARGS2` is read exactly sized:** a short buffer would return the tail of the area, which is the environment; a result that fills the buffer counts as truncated and yields no command line (and an unreadable environment for the GUI check).
- **Hub and relay** use the same sockets and ssh forwards as on Linux; relay peers have no container detection (no cgroups), terminal anchors know Terminal.app, iTerm2 and Ghostty.
- **CI:** a `macos` job on `macos-15` runs clippy and the tests; it is not a release gate until the port is released.

- **Sessions:** `launchd`'s own session (and any session id up to 1) never counts as "the same session" (launchd jobs share it); a stop request without the approver secret is therefore never accepted on its strength. Nested `sesa run` is detected through the process chain by executable name or argv[0].
- **Remote helpers from a Mac:** `sshpass` is accepted only from root-owned `/usr/bin`, `/bin` or `/usr/local/bin` (a Homebrew install in `/opt/homebrew` is refused for `ssh_su_exec` password logins). A macOS *remote* host with a non-root `su` user is refused for secret delivery (no `setfacl`), failing closed. Without `XDG_RUNTIME_DIR` the ssh `ControlPath` directory is limited to 45 bytes; very long user names lose connection multiplexing.

## Consequences

- One code base for the three desktops; Linux and Windows behaviour is unchanged.
- Until M2, macOS has no GUI approvals and no Touch ID; with `[approver] cli = false` a Mac has no approver at all (a held config change then needs `sesad --accept-config`). Hub hosts and relays installed without a graphical login run in `user/<uid>` and do not survive logout or a reboot until the user has a session again; an always-on Mac hub without any login would need a root LaunchDaemon (not provided).
- Tests under `#[cfg(target_os = "macos")]` run only on the macOS runner and the test VM (macOS 15); Touch ID can only be tested on real hardware.
