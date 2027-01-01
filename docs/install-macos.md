# Install sesa on macOS

sesa runs on macOS 13 or newer, on Apple silicon and Intel ([ADR 0048](adr/0048-macos-support.md)). The app is signed with sesa's own certificate and **not notarized** by Apple, so macOS asks once before it opens a downloaded copy.

What you need: a Vaultwarden or Bitwarden account, and an administrator account if the app goes to `/Applications` (`~/Applications` works without one).

## 1. Download

From the [releases page](https://github.com/ddimension/sesa/releases) take the file of your processor (Apple menu, About This Mac: "Chip: Apple ..." is `arm64`, "Processor: ... Intel" is `x86_64`) and `SHA256SUMS`:

| File | Content |
| --- | --- |
| `sesa_X.Y.Z_arm64.dmg`, `sesa_X.Y.Z_x86_64.dmg` | `sesa.app`: menu bar app, daemon `sesad`, CLI `sesa` |
| `sesa_X.Y.Z_macos_arm64.tar.gz`, `sesa_X.Y.Z_macos_x86_64.tar.gz` | CLI and daemon without the app, for headless hosts ([section 7](#7-headless-hub-or-relay)) |

Compare the checksum with the line in `SHA256SUMS`:

```sh
shasum -a 256 ~/Downloads/sesa_X.Y.Z_arm64.dmg
```

## 2. Install the app

Open the DMG and drag **sesa** onto **Applications**. Eject the DMG. Start sesa from Applications, not from the DMG: the daemon refuses to register a login item for a copy that runs from a disk image.

## 3. First start

1. Double-click **sesa** in Applications. macOS refuses because it cannot check the developer. Choose **Done** (not "Move to Trash").
2. Open **System Settings, Privacy & Security**, scroll to the message about sesa and choose **Open Anyway**, then confirm. This is needed once per downloaded version.
3. sesa appears in the menu bar (no Dock icon while the dashboard is closed).

Check that the signature is the one of sesa if you want to be sure before step 2:

```sh
codesign --verify --strict -R='identifier "org.sesa.gui" and certificate leaf = H"cf4e5d26a794b0bb6a38b61679a9e2fb871c1aaf"' /Applications/sesa.app \
  && codesign --verify --deep --strict /Applications/sesa.app && echo ok
```

This is the certificate of the releases. Test builds of the CI are signed with a separate test certificate that `sesad` does not trust by default ([test machine setup](macos-testing.md#setup)).

## 4. CLI in PATH and the daemon at login

The CLI is inside the app. Link it into a folder of your `PATH` (`sesa` finds `sesad` through the link):

```sh
sudo mkdir -p /usr/local/bin
sudo ln -sf /Applications/sesa.app/Contents/MacOS/sesa /usr/local/bin/sesa
```

Without administrator rights use a folder of your own, for example `~/.local/bin`, and add it to `PATH` in `~/.zprofile`. sesa does not create this link itself.

Then register the daemon with launchd, so that it starts at every login:

```sh
sesa daemon install
sesa daemon status     # launchd agent: loaded, running
sesa doctor
```

The agent is `~/Library/LaunchAgents/org.sesa.sesad.plist`; it runs the `sesad` inside the app. The log is `~/.local/state/sesa/sesad.log`. After you replaced the app with a newer version run `sesa daemon restart` (this locks all accounts) and quit and start the app.

"Start sesa-gui in the menu bar when I log in" in the settings of the app is a separate, optional login item.

Then add your server and account in the app (**Servers & Accounts**) and log in.

## 5. Claude Code

```sh
claude mcp add --scope user sesa -- sesa mcp --agent auto
claude mcp list                     # sesa: ... Connected
sesa integrate claude-code --user   # optional: hook and instruction snippet below ~/.claude
```

Details: [integration/claude-code.md](integration/claude-code.md).

## 6. Touch ID

Touch ID works on Macs with a sensor: Apple silicon Macs with Touch ID (built in or Magic Keyboard with Touch ID) and Intel Macs with a built-in sensor. An Intel desktop Mac without a sensor uses the PIN.

- Quick unlock after a lock: `sesa quick-unlock enable --method touch_id` (or in the app). Only a finger counts, neither the login password nor an Apple Watch.
- `[approver] hello_confirm` (default `auto`) also asks for Touch ID before a decision that grants access.
- The unlock key stays in the memory of `sesad`, so after a restart of the daemon you log in with the master password once.
- A MacBook with a closed lid (external display) has no usable sensor for the moment: with `hello_confirm = "auto"` approvals are refused with "Touch ID is not available right now (lid closed?)" until the lid is open, and quick unlock with Touch ID does not work (a Magic Keyboard with Touch ID may still work).
- A finger enrolled later in System Settings is accepted too; sesa does not notice the change.

## 7. Headless hub or relay

A Mac without a desktop session (reached by ssh) needs only the tarball:

```sh
mkdir -p ~/sesa
tar -xzf sesa_X.Y.Z_macos_arm64.tar.gz -C ~/sesa --strip-components 1
xattr -dr com.apple.quarantine ~/sesa 2>/dev/null || true   # only needed after a browser download
```

Keep `sesa`, `sesad` and `remote/` together (`remote/` holds the static Linux binaries for `sesa remote add`), and link `~/sesa/sesa` into your `PATH` as above. Put `[hub]` or `[relay]` into `~/.config/sesa/config.toml` ([hub](integration/hub.md), [remote ssh](integration/remote-ssh.md)), then:

```sh
sesa daemon install
```

Without a graphical login the agent is loaded into the `user/<uid>` domain. It does not survive a logout or reboot until the user has a session again ([ADR 0048](adr/0048-macos-support.md)).

## Updates

The app tells you about a new release and links to it; it does not update itself. Download the new DMG, quit sesa, replace the app in Applications, then `sesa daemon restart`.

## Uninstall

```sh
sesa daemon uninstall                                   # stops sesad (bootout) and removes its launchd agent
pkill -x sesa-gui || true
launchctl bootout "gui/$(id -u)/org.sesa.gui" 2>/dev/null || true
rm -f ~/Library/LaunchAgents/org.sesa.gui.plist
sudo rm -f /usr/local/bin/sesa
rm -rf /Applications/sesa.app                           # or ~/Applications/sesa.app
```

Settings and state (accounts, pairings, grants, audit log) stay until you delete them:

```sh
rm -rf ~/.config/sesa ~/.local/state/sesa
while security delete-generic-password -s sesa >/dev/null 2>&1; do :; done   # Keychain entries of sesa
```
