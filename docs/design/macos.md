# macOS port: plan

Status: **approved 2027-01-01 in full scope (M0 to M2, hub host and relay included); M0 and the platform code of M1 implemented, tests green on the macOS CI runner, not yet tried on the test machine ([ADR 0048](../adr/0048-macos-support.md)). Test machine: an Intel iMac with macOS 15 (`sesas-imac`); signing decided after M1.** Refines package M1 of the [roadmap](../roadmap.md#platforms-agreed-2026-12-11-not-started). Decisions become an ADR when it is approved.

## Scope

The full scope of Linux: daemon, CLI, MCP server, GUI, ssh tools, remote approver of hubs, and a Mac as **hub host** and as **relay** (decided 2027-01-01). Hub and relay use the same Unix sockets and ssh forwards as on Linux; the Linux-only parts are the container detection of relay peers (cgroups, none on macOS) and the systemd units, replaced by launchd agents.

## SSH: no new code path needed

macOS ships OpenSSH, and its Unix socket forwarding works as on Linux. `ssh_exec`, `ssh_copy`, `sesa remote` (`ssh -R`) and hub links (`ssh -L`) keep the system `ssh`; `russh` ([Android plan](android.md)) is not needed. To verify on a Mac:

- socket paths: `sun_path` holds 104 bytes (Linux 108) and there is no `XDG_RUNTIME_DIR`, so sockets fall back to `~/.local/state/sesa/run`; keep them out of the long `/var/folders/...` temp paths,
- `SSH_AUTH_SOCK` for programs started from the Dock (set by launchd, not by the shell),
- `sesa remote add` needs the static **Linux** binaries in the macOS package.

## What a cross-build shows (2026-12-31)

`cargo zigbuild --target aarch64-apple-darwin` on Linux, all crates except the GUI, in a throwaway copy:

- **10 compile errors in 4 files:** `sesa-ipc/src/forward.rs` (`SOCK_NONBLOCK`, `SOCK_CLOEXEC`), `sesa-pty/src/unix.rs` (`openpty` pointer types), `sesa-client/src/sys/unix.rs` (`close_range`), `sesad/src/presence.rs` (device number types).
- With these patched provisionally, `sesad`, `sesa` and the MCP server compile. Linking stops at the missing Apple frameworks (`Security`, `CoreFoundation`): a Mac or a macOS CI runner is needed.

Compiling is not working: the non-Linux peer identification is a stub that returns `Unsupported`, so the daemon cannot identify any client. The GUI was not built.

## Work per area

| Area | Linux today | macOS | Size |
| --- | --- | --- | --- |
| Peer identity (`sesa-ipc/peer.rs`) | `SO_PEERCRED`, pidfd | `LOCAL_PEERTOKEN` (audit token, safe against pid reuse) | medium |
| Process chain, terminal and stdio checks (`peer.rs`, `presence.rs`) | `/proc` | `libproc`, `sysctl` | medium |
| Trust in the GUI (`presence.rs`) | device and inode of the executable, loader variables | code signature of the audit token (`SecCodeCopyGuestWithAttributes`) | medium |
| Memory protection (`hardening.rs`) | `PR_SET_DUMPABLE`, no core dumps | hardened runtime without debugging entitlement (the only protection of the task port), `PT_DENY_ATTACH` (ptrace only), no core dumps | small |
| Keyring | Secret Service | Keychain (`keyring-core` store for Apple; today `cfg(unix)` pulls in the D-Bus store) | small |
| Quick unlock, presence | polkit, fprintd, PIN | Touch ID (`LAContext`), PIN | medium |
| Lock events (`session_watch.rs`) | logind, screensaver | distributed notifications, sleep events | small |
| File delivery (`sesa-render`) | memfd, tmpfs | FIFO; else 0600 temp file (no user tmpfs) | small |
| Private-group check | `/etc/passwd`, `/etc/group` | `getpwuid`/`getgrgid` (users are not in the files) | small |
| Autostart, `sesa doctor` | systemd user unit | launchd agent | medium |
| GUI | Tauri, WebKitGTK | Tauri, WKWebView, menu bar icon, Dock behaviour | medium |
| Packaging, CI, updates | deb, rpm | `.app` in a DMG, macOS runner, signing, notarization | medium |

## Signing decides the security level

- **Developer ID (paid Apple Developer Program):** stable identity. The daemon can require the team id for the GUI, Keychain items stay accessible across updates, notarized downloads open normally.
- **Ad-hoc signature:** enough for development and internal tests. The identity changes with every build: GUI trust would have to pin a hash per version, and Keychain prompts are likely after each update. Since macOS 15, Control-click no longer opens unsigned downloads ([Apple](https://developer.apple.com/news/?id=saqachfa)). Homebrew announced to disable casks in its official repository that fail Gatekeeper from September 2026 ([Homebrew 5.0](https://brew.sh/2025/11/12/homebrew-5.0.0)); an own tap remains possible.

**Proposal:** develop ad-hoc signed, publish only with a Developer ID.

## Risks and open points

- **Touch ID from a background process.** An Apple engineer states that Touch ID is supported only from a standard app context ([forum](https://developer.apple.com/forums/thread/672162), about the lock screen). As on Windows the daemon must verify by itself, not trust a result reported by the GUI. Proposal: `sesad` inside the `.app` bundle, registered as a launchd agent; test this first. Fallback: PIN.
- **Audit token with `SecCodeCopyGuestWithAttributes`:** recommended in Apple's forum, but one report of `Operation not permitted`; test early.
- **Same-user attackers:** accessibility and input automation permissions let other programs click in the GUI. Touch ID per approval (like `hello_confirm`) is the answer.
- **Architecture:** Apple silicon and Intel (decided 2027-01-01; the test machine is an Intel iMac with macOS 15); GitHub ends Intel macOS runners with the macOS 15 image in autumn 2027 ([announcement](https://github.com/actions/runner-images/issues/13008)).
- **Test machine:** CI runners cover build and unit tests, but not Touch ID, screen lock, Keychain prompts and the GUI. A real Mac is required.

## Packages

| Package | Content | Done when |
| --- | --- | --- |
| **M0 build** | fix the 10 errors, macOS CI job (build, unit tests), spike on a Mac: audit token, Touch ID from a launchd agent | CI is green, both questions answered |
| **M1 daemon, CLI, MCP, hub, relay** | peer identity, process chain, presence, hardening, Keychain, launchd, lock events, file delivery, `doctor`, hub host and relay, ADR, threat model | Claude Code on a Mac uses sesa with PIN approval; a Mac serves as hub and relay |
| **M2 GUI and release** | GUI, Touch ID, menu bar, DMG, signing and notarization, update check, install guide | signed release for Apple silicon and Intel |

## Path

Each package starts only after approval; Linux and Windows behaviour must not change.

### M0, build and open questions

1. Fix the 10 compile errors: `fcntl` instead of `SOCK_NONBLOCK`/`SOCK_CLOEXEC`, mutable pointers for `openpty`, close-on-exec per descriptor instead of `close_range`, matching device number types.
2. Move the Secret Service store in `sesa-backend-sdk` from `cfg(unix)` to Linux.
3. CI jobs on Apple silicon and Intel runners: build and unit tests of all crates, GUI included. Tests of Linux-only mechanisms are marked as such, not deleted.
4. Two throwaway programs on a real Mac, below `spikes/`: (a) audit token of a socket peer and its code signature, (b) Touch ID from a launchd agent inside an `.app` bundle.

*Decision after M0:* Touch ID in `sesad`, or PIN only. If (a) fails, the GUI trust needs another design before M1 starts.

### M1, daemon, CLI and MCP server

1. Peer identity and process chain, then the presence checks. Everything else depends on them: without them the daemon accepts no client.
2. Hardening, private-group check, file delivery.
3. Keychain, PIN quick unlock, lock and sleep events.
4. launchd agent (`sesa daemon ...`), `sesa doctor`, `sesa integrate claude-code`.
5. Hub host and relay: hub mode, relay sockets and `sesa hub setup` with launchd instead of systemd.
6. ssh tools and hub links against the test environment, with the points to verify listed under [SSH](#ssh-no-new-code-path-needed).
7. ADR, threat model, [operations](../operations.md) and [architecture](../architecture.md).

*Decision after M1:* Developer ID yes or no, before anything is published.

### M2, GUI and release

1. GUI: trust by code signature, menu bar icon, Dock behaviour, approval window in front without taking the keyboard focus.
2. Touch ID for quick unlock and per approval, if M0 allows it.
3. `.app` with `sesad`, `sesa` and the static Linux binaries for `sesa remote add`, in a DMG.
4. Release workflow: signing, notarization, checksums, update notification ([ADR 0041](../adr/0041-update-notifications-and-signed-updates.md)).
5. Install guide `docs/install-macos.md` and a manual test plan like [windows-testing.md](../windows-testing.md).

## Compared with Android

macOS is the easier and more predictable port: same architecture, existing ssh code, and the Windows port already moved the platform code behind modules. Android has the smaller scope but needs a new process model, a new key location and a new layout. The two are independent.
