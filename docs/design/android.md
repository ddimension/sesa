# Android approver app: plan

Status: **evaluated 2026-12-31, not approved, nothing built.** Decisions become an ADR when package A1 or A2 is approved.

## Scope

The phone is a **remote approver** ([ADR 0028](../adr/0028-remote-approvers-for-the-hub.md)): it shows, approves and denies the requests of attached hubs (including desktop hubs, [ADR 0036](../adr/0036-remote-approvers-on-a-desktop.md)) and, with `can_unlock`, unlocks them. Agents do not run on the phone, so `ssh_exec`, `ssh_copy`, `sesa remote`, gateways, host scans and the ssh-agent are out of scope.

Works today without new code: the arm64 Debian packages in the Debian VM of Android's Terminal app. `sesad` and `sesa-gui` 0.4.7 start there (Pixel, Android 17). Not tried: a hub link from the VM. It is a stopgap: desktop layout on a phone, no notifications in Android, an unrestricted ssh key in the VM.

## SSH transport

The app needs one thing from ssh: a byte stream to the `approver.sock` of the hub. Windows already uses such a stream ([ADR 0040](../adr/0040-windows-11-support.md), point 9): `supervise_stdio` (`sesad/src/hublink.rs`) and `sesa_ipc::mux` work on any `AsyncRead`/`AsyncWrite`; only `stdiolink::start` starts an `ssh` process.

| Option | Assessment |
| --- | --- |
| **`russh` in the app process** | **Proposed.** Pure Rust protocol code on tokio; uses `ring` and `ssh-key` 0.7 like sesa |
| `ssh2` (libssh2), `libssh-rs` | possible, but C code and a C crypto library in the Android build |
| OpenSSH inside the APK | only as `lib*.so` in the native library directory, because apps targeting API 29+ cannot execute files from their data directory ([Android 10 changes](https://developer.android.com/about/versions/10/behavior-changes-10)); awkward updates and key handling |
| No ssh (HTTPS or WebSocket) | the hub needs an inbound port or a relay service; contradicts ADR 0027 and ADR 0028 |

[ADR 0038](../adr/0038-ssh-tools-for-agents.md) rejected `russh` for `ssh_exec` because of ssh-config, ProxyJump and algorithm edge cases. A single link to a host that sesa configures itself needs none of these. Desktops keep the system `ssh`.

### Design

1. **Link:** `russh` opens a session channel and runs `sesa link-stdio --mode connect <approver socket>`; the mux and the approver handshake stay unchanged. A `direct-streamlocal` channel would avoid `link-stdio`, but `permitopen` in `authorized_keys` does not restrict Unix sockets.
2. **One ssh key per phone**, entered on the hub as `restrict,command="sesa link-stdio --mode connect <socket>" ssh-ed25519 ...`: a stolen phone gets no shell. This key only opens the transport; approvals still need the enrolled approver key.
3. **Host key pinning:** the fingerprint is stored at attach time, preferably from a QR code shown by the hub. A changed key ends the link; no trust on first use without display. The re-key check stays on.
4. **Jump host** (office PC behind the home PC): a second `russh` session through a `direct-tcpip` channel of the first (`connect_stream`). The key on the jump host gets `restrict,port-forwarding,permitopen="<office>:22"` and a `command` that does nothing.

### Checked (2026-12-31, throwaway program, not in the repository)

- `russh` 0.67.1 with `default-features = false, features = ["ring", "kex-mlkem"]` builds with toolchain 1.101.
- Against a local OpenSSH server: public key login and an echo through a Unix socket (`direct-streamlocal`) work; a wrong host key fingerprint is refused.
- The same program type-checks for `aarch64-linux-android` (C parts of `ring` compiled with a stand-in compiler; not linked, not run).

Not checked: a real NDK build, running on a device, `link-stdio` over `russh`, the jump host.

## Rest of the app

- **Daemon in the app process.** `sesad` is a separate process today and recognises the GUI through `/proc`. In the app both share one process: the hub link code (`hublink`, mux, approver handshake) runs as a library and the app sandbox replaces the peer check.
- **Presence:** `BiometricPrompt` for every decision that grants or widens access (counterpart of `hello_confirm` on Windows).
- **Approver key.** Today an item in the user's vault (ADR 0028), which would bring vault login and unlock into the app. Proposed instead: a key that never leaves the Android Keystore and needs biometrics for use. The app then holds no vault. Open: Ed25519 (the only approver key type) in the Keystore of the supported devices; otherwise the protocol needs P-256, or an Ed25519 key wrapped by a Keystore key.
- **Background:** no permanent connection. `[hub.notify]` (ntfy) wakes the user, the app connects when it is opened.
- **Network permission:** apps targeting SDK 37 need `ACCESS_LOCAL_NETWORK` for hosts in the LAN ([Android documentation](https://developer.android.com/privacy/local-network-permission)). Open: whether this covers addresses reached through a VPN app.
- **GUI:** Tauri v2 supports Android; the pages need a narrow layout (approvals, status with unlock, hubs). The compact layout is planned as its own item in the [roadmap backlog](../roadmap.md#backlog-not-approved) ("GUI compact layout for phones").

## Risks

- `russh` publishes security advisories often (at least 20 from November to December 2026, some for the client). The app must follow updates quickly.
- A phone that is lost while unlocked: biometrics per decision, the restricted ssh key, `--no-unlock` as an option, `sesa hub approver remove` on the hub.

## Packages

| Package | Content | Done when |
| --- | --- | --- |
| **A0 prototype** | Android target and NDK (below `/vol/release/sesa/cache/tools`), small app or binary in `spikes/` with `russh` and `link-stdio` | the phone reads the status of a test hub |
| **A1 ssh link in sesa** | transport trait next to `stdiolink::start`, pinning, restricted key, jump host, tests against `sshd` in the test environment, ADR | a Linux desktop can use it behind a setting |
| **A2 app** | link code as a library, Keystore key, biometrics, phone layout, QR attach, ntfy link, signed APK in CI | approve and unlock from the phone against a desktop hub |

A0 comes first: it decides whether the estimate for A2 holds.
