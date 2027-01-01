# Manual tests on macOS

What the automated tests cannot show (CI has no desktop session, no Touch ID and no downloaded, quarantined app) and therefore needs a real Mac before a release with macOS support is called usable ([ADR 0048](adr/0048-macos-support.md)). Nothing on this page has been run yet.

Run the priorities in order. **P1** is security: a failure blocks the release. **P2** is core function. **P3** is installation and the rest of the desktop integration (P3.1 comes first in time, since everything else needs it).

## Setup

- A Mac with macOS 13 or newer (the test machine is an Intel iMac with macOS 15), Claude Code, and the DMG of the build under test: a release asset, or the artifact `sesa-macos-<arch>` of the CI job `macos-sign` ([install](install-macos.md)). For Touch ID items a Mac with a sensor.
- **CI builds only:** they are signed with the test certificate (`contrib/macos/sesa-codesign-test.pem`), which `sesad` does not trust by default. Put this into `~/.config/sesa/config.toml` on the test machine (`sesa config path` shows the file), then `sesa daemon restart` if `sesad` already runs:

  ```toml
  [approver]
  macos_gui_requirement = 'identifier "org.sesa.gui" and certificate leaf = H"250c186522531922a49154aa0feda0669b64c4df"'
  ```

  It replaces the requirement: while it is set, a release build is not trusted. Remove it before testing a release. Never set it on a machine with real accounts. The Keychain may ask once when you switch between test and release builds.
- A test Vaultwarden account and a Linux test server, hub and relay host. **Dummy accounts, secrets and passwords only.** `sesad --mock` is enough for tests that need no server.
- Note the version (`sesa --version`), the macOS version (`sw_vers`), the processor (`uname -m`) and the result of every item.

## Where to look when something fails

| What | Where |
| --- | --- |
| Daemon log | `~/.local/state/sesa/sesad.log`; for debug output `sesa daemon uninstall`, then `RUST_LOG=debug /Applications/sesa.app/Contents/MacOS/sesad --foreground` |
| Overview | `sesa doctor`, `sesa status --verbose`, `sesa daemon status` |
| Audit | `sesa log -n 50` |
| launchd | `launchctl print gui/$(id -u)/org.sesa.sesad` |
| Signature | `codesign -dvvv <file>`, `codesign --verify --deep --strict /Applications/sesa.app`, `spctl -a -vv /Applications/sesa.app` (expected: rejected, not notarized) |
| GUI | `/Applications/sesa.app/Contents/MacOS/sesa-gui 2>gui.log` |
| Crashes | Console.app, Crash Reports |

## P1: security

### P1.1 The signed GUI is trusted, others are not

1. Start sesa from Applications, let `sesad` run from launchd, add and unlock an account.
2. Let an agent request access; approve in the app.
3. Quit the app, put a re-signed copy at the other trusted path (`mkdir -p ~/Applications; cp -R /Applications/sesa.app ~/Applications/; codesign --force -s - ~/Applications/sesa.app`) and start its `sesa-gui`. Remove the copy afterwards.
4. Start an ad-hoc signed or self-built `sesa-gui` from another folder.

Expected: step 2 works; in steps 3 and 4 the daemon does not accept the GUI as approver and no request can be approved there. `sesa log` shows `approver_session_denied` for step 3 (`SignatureInvalid`); a program outside the trusted paths (step 4) is not logged.

### P1.2 Another process of the user cannot get into `sesad`

With `sesad` running, as the same user: `lldb -p $(pgrep -x sesad)`, and `sample $(pgrep -x sesad)`. Same for `sesa-gui`.

Expected: attaching is refused (hardened runtime, no `get-task-allow`).

### P1.3 Approval window

While typing in an editor, let an agent request access; also with the editor full screen and on a second Space.

Expected: the window appears in front without taking the keyboard; a click focuses it. It names agent, item, command and duration.

### P1.4 Lock and sleep

Unlock, then: lock the screen, let the display sleep, close the lid / sleep the Mac, switch the user.

Expected: the accounts lock as configured in `[lock]`; `sesa status` shows it afterwards.

### P1.5 Touch ID

Only with a sensor (the Intel iMac has none and cannot use a Magic Keyboard with Touch ID). `sesa quick-unlock enable --method touch_id`, `sesa lock`, unlock from the app and with `sesa unlock`; approve a request with `hello_confirm = "auto"`; cancel one dialog; try the wrong finger.

Expected: every dialog names the request; no password fallback; after a cancel the request stays pending. Without a sensor: sesa says Touch ID cannot be used and the PIN works.

### P1.6 Closed lid (clamshell)

Only with a MacBook with Touch ID. Connect power, an external display, keyboard and mouse (no Touch ID keyboard), close the lid. Let an agent request access with `hello_confirm = "auto"` and approve it; try `sesa unlock` with quick unlock `touch_id`.

Expected: the approval is refused with "Touch ID is not available right now (lid closed?)" and the request stays pending; nothing passes without a finger. With the lid open again the Touch ID dialog appears.

## P2: core function

1. **Claude Code:** `claude mcp add --scope user sesa -- sesa mcp --agent auto`, pair, `run_with_secrets` with a dummy item, a file template, masked output.
2. **Daemon on demand:** `sesa daemon stop`, run a `sesa` command: `sesad` starts again. Quit the app, let an agent request access: the app opens in the menu bar with the approval window (no dashboard). Then run `sesa daemon restart` while the app runs and another program has the keyboard, and let an agent request access right away and again after 30 seconds: no dashboard appears and the keyboard stays where it was.
3. **CLI approver:** `sesa approve` in a terminal.
4. **SSH:** `sesa ssh` to the test server with a key and a password from the vault, ssh-agent.
5. **Hub and relay:** the Mac as desktop approver of a Linux hub; `sesa remote add` of an x86_64 Linux host from the app bundle (the binaries come from `sesa.app`); the Mac as headless hub and as relay from the tarball, installed over ssh.
6. **Keychain:** update to a newer build signed with the same certificate: no Keychain prompt, pairings and grants still work.

## P3: installer and desktop

### P3.1 DMG and first start

Download the DMG **in a browser** (quarantine flag), check `SHA256SUMS`, drag to Applications, start, "Open Anyway". Also try starting from the mounted DMG and run `sesa daemon install` from there.

Expected: the first start needs "Open Anyway" once and then works, including `sesad` and `sesa` inside the bundle (they may be blocked separately: note it); installing the agent from the DMG is refused with a hint.

### P3.2 CLI link and launchd

`ln -s` as in the install guide, `sesa daemon install`, log out and in, reboot. `launchctl print` shows the program inside `/Applications/sesa.app`. The same with the app in `~/Applications`.

### P3.3 Menu bar and Dock

Icon in light and dark menu bar, pending dot, menu entries, Dock icon only while the dashboard is open, Cmd-C/Cmd-V in text fields, login item toggle.

### P3.4 Update notification and uninstall

With an older build installed: the app announces the newer release and links to it, no self-update. Then uninstall as in the guide: no process, no launchd agent, no files left apart from those the guide lists.

## Recording results

Note for each item: passed, failed (with log lines), or not run and why. Security findings go to the [threat model](security/threat-model.md); fixed ones get a test where the platform allows it.
