# ADR 0041: Update notifications and signed updates

Status: accepted (2026-12-28).

## Context

Releases were GitHub prereleases, and a user only learned about a new version by looking. Debian users get it through APT; RPM, AppImage and Windows users have no channel at all. The Windows MSI is not Authenticode signed.

## Decision

1. **Releases are normal releases marked latest**, so that `releases/latest/download/…` points at the newest one.
2. **Manifest.** The release workflow publishes `latest.json` in the format of the Tauri updater (`version`, `notes`, `pub_date`, `platforms`). Only Windows has platform entries (`windows-x86_64-msi`, `windows-x86_64`: URL and signature of the MSI).
3. **Notification: our own request, all platforms.** `sesa-gui` reads `latest.json` 30 s after start and then daily (after a failure: hourly), announces each newer version once (desktop notification) and shows a banner on the Status page. `tauri-plugin-updater` is not used for this: its check fails for a platform without a manifest entry with a signed installer, and Linux has no installer we would let it run (packages belong to the package manager).
4. **Installation: Windows MSI installs only**, with `tauri-plugin-updater`: download, signature check against the public key in `crates/sesa-gui/tauri.conf.json`, `msiexec /passive` (UAC prompt). The MSI ends `sesad` and all sesa programs; the installer template starts the GUI again, which starts `sesad`. The button is offered only when `sesa-gui.exe` runs from `%ProgramFiles%\sesa`, only the dashboard window may invoke it, and the webview gets no permission of the plugin.
5. **Signature.** minisign through `tauri signer sign --app-version X.Y.Z`, with `requireSignedVersion`: a manifest cannot pair a new version number with an older signed MSI. The release job checks that the key of the signature is the embedded one.
6. **Opt-out.** `[update] check = false` (default `true`, not guarded): no request at all, no banner, no one-click update. The file is read before every check, so it applies without a restart.
7. **State.** The GUI writes the last seen release to `state_dir/update.json`; `sesa doctor` reads it (`update.available`) and makes no request of its own.
8. **winget.** After a release, `wingetcreate update ddimension.sesa` proposes the version to winget-pkgs when the secret `WINGET_TOKEN` is set and the package exists there; the first submission is manual.
9. **macOS** ([ADR 0048](0048-macos-support.md)): notify only. The banner asks to replace `sesa.app` with the one from the new DMG and to restart the daemon; there is no self-update and `latest.json` has no macOS entry.

## Privacy

The check is one `GET` of a public file on `github.com` (which redirects to GitHub's asset host) with the user agent `sesa`: no identifier, version or configuration is sent. GitHub sees the IP address and the time. The usual proxy environment variables apply.

## Key handling

- Private key and password are the GitHub Actions secrets `TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` of `ddimension/sesa`, with a copy in the maintainer's vault. Without them (forks) a release has no `.sig` and no `latest.json`.
- Public key id `07113D08607C2622`.
- **Rotation** needs a new key pair and the new `pubkey` in `tauri.conf.json`. Installed versions trust only the old key and reject updates signed with the new one: ship one release signed with the old key that carries the new public key, or ask users to install the next MSI by hand (the only way after a key loss or leak).

## Limits

- The minisign signature is not an Authenticode signature: UAC still shows an unknown publisher.
- The verified MSI is written to the user's temporary folder before `msiexec` runs it elevated. A program of the same user could replace it in between, as it could replace a manually downloaded MSI ([threat model](../security/threat-model.md)).
- Whoever controls the signing key, or the repository's secrets and workflows, can ship code to Windows users who click **Install update**.
- A release re-published for an older tag becomes "latest": no client offers a downgrade, but no update either until the newest release is marked latest again.
