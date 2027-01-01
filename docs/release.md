# Releases and CI

The repository is public (`github.com/ddimension/sesa`); CI and releases run on GitHub Actions with hosted `ubuntu-24.04`, `windows-latest` and `macos-15` runners. CI and the build (except the signing of the macOS programs) need no secrets beyond the automatic `GITHUB_TOKEN` (the `bitwarden/sdk-internal` git dependency is public); publishing uses the optional ones listed under [Secrets](#secrets).

## CI (`.github/workflows/ci.yml`)

Runs on pushes to `main` and on pull requests (a newer pull-request run cancels the older one; runs on `main` are never cancelled because they may be releasing).

| Job | What it runs |
| --- | --- |
| `lint` | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` |
| `test` | `scripts/test.sh` (cargo-nextest from `taiki-e/install-action` plus doctests; GitLab template check) |
| `gui` | `npm ci`, `svelte-check`, `vitest`, `vite build` in `crates/sesa-gui/ui`; then in `crates/sesa-gui` `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` (Tauri Linux libraries installed with apt) |
| `deb` | `scripts/build-static.sh --release --ci` (Docker, Alpine; `cache/target-musl` and `cache/cargo-home-musl` cached with `actions/cache`), `scripts/build-deb.sh`, `lintian --fail-on error` (warnings are shown; tag names differ between lintian versions), then installs the `.deb` with apt and checks `sesa`/`sesad --version`, the `git-credential-sesa` link, the polkit policy (`pkaction`), the remote bundle `SHA256SUMS` and the user unit, and removes it again. Uploads the package as artifact `sesa-deb` (14 days) and the static binaries as `musl-binaries` (1 day, for `windows-msi`) |
| `windows` | on `windows-latest`, `x86_64-pc-windows-msvc` with the static CRT: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` and doctests, frontend build, GUI `cargo clippy` (no GUI tests: a Tauri test binary has no application manifest on Windows) |
| `windows-msi` | after `deb`: `scripts/build-msi.ps1` with the static Linux binaries, then `scripts/smoke-msi.ps1` (silent install; files, `--version`, `PATH`, shortcut, logon task; uninstall with a running `sesad`, everything gone), then `scripts/e2e-windows.ps1` (end-to-end scenarios of the installed programs with the mock backend, hardening and pipe probes, `sesa ssh` to a local sshd if it can be set up; [test environment](test-environment.md#windows-end-to-end-tests-wine-and-ci)). MSI as artifact `sesa-msi` (14 days), installer logs as `msi-logs` on failure |
| `macos` | on `macos-15` (arm64) and `macos-15-intel` (x86_64): clippy and tests of the workspace, frontend build, GUI clippy. Not a release gate while the port is in progress |
| `macos-app` | both architectures, no secrets: builds `sesa.app`, `sesa` and `sesad` and uploads them unsigned (artifact `ci-unsigned-macos-<arch>`, 1 day). Not a release gate |
| `macos-sign` | after `macos-app`, `deb` and `version`, on a fresh runner where nothing was built: `scripts/macos-package.sh --identity test` (DMG, tarball, `SHA256SUMS`) as artifact `sesa-macos-<arch>` (14 days). Signed with the [test certificate](#macos-app-and-dmg) when its secrets are there, else ad-hoc (forks). Not a release gate |
| `version` | `scripts/check-version.sh` (all version declarations agree); reports a missing CHANGELOG section as a notice only |
| `auto-tag` | push to `main` in `ddimension/sesa` only (not in forks), after all jobs above (including `deb`, so a broken package blocks tagging) are green: if tag `vX.Y.Z` for the workspace version does not exist yet, checks versions and the CHANGELOG section and creates the tag at the pushed commit |
| `release` | only when `auto-tag` created a tag: calls the release workflow below (`workflow_call`) for that tag |

Design notes:

- The toolchain comes from `rust-toolchain.toml` (`rustup toolchain install`), so CI and local builds use the same compiler.
- The scripts keep all build output below `$SESA_RELEASE_ROOT` (default `/vol/release/sesa`). CI sets `SESA_RELEASE_ROOT=$RUNNER_TEMP/sesa` through `$GITHUB_ENV`, so `scripts/env.sh` and `scripts/test.sh` work unchanged; the target directories below it (`cache/target`, `cache/target-gui`) are cached with `Swatinem/rust-cache` (one shared key per job, saved only on `main`). The npm cache comes from `actions/setup-node`.
- The GUI uses npm (`ui/package-lock.json`), not pnpm. CI calls cargo and npm directly instead of `scripts/build-gui.sh`, which builds in a docker or podman container (`contrib/build/Dockerfile.gui`, Debian trixie) for local use; the GitHub runner has the Tauri libraries from apt.
- Tests that need the Vaultwarden/Keycloak test environment are `#[ignore = "needs the test environment ..."]` and therefore skipped by nextest and `cargo test` without any CI-specific switch (13 skipped, all in `crates/sesa-backend-sdk/tests/testenv.rs`, plus one benchmark). `scripts/e2e-testenv.sh` is not run in CI.
- There is no `cargo-deny` job because the repository has no `deny.toml` yet.

## Cutting a release

1. Pick the version `X.Y.Z` and change it in all four places (they must agree; `scripts/check-version.sh` checks this):
   - `Cargo.toml` (`[workspace.package] version`)
   - `crates/sesa-gui/Cargo.toml`
   - `crates/sesa-gui/tauri.conf.json`
   - `crates/sesa-gui/ui/package.json` (and the two `version` entries at the top of `ui/package-lock.json`)
2. Refresh the lock files: `source scripts/env.sh && cargo metadata --format-version 1 >/dev/null && (cd crates/sesa-gui && cargo metadata --format-version 1 >/dev/null)` (updates `Cargo.lock` and `crates/sesa-gui/Cargo.lock`).
3. In `CHANGELOG.md` rename `## [Unreleased]` content into `## [X.Y.Z] - YYYY-MM-DD` and keep an empty `## [Unreleased]` above it. The section text becomes the release notes (`scripts/changelog-notes.sh X.Y.Z`).
4. Run the local checks: `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `scripts/test.sh`, `scripts/build-gui.sh --debug --ci`, `scripts/e2e-testenv.sh`.
5. Commit and push to `main`. When CI is green, its `auto-tag` job creates tag `vX.Y.Z` and the `release` job builds and publishes the release. Nothing else to do.
6. Alternative (e.g. to re-release or for a tag CI did not create): tag and push yourself, `git tag vX.Y.Z && git push origin vX.Y.Z`; the pushed tag starts the release workflow directly.

A push to `main` whose version already has a tag releases nothing, so ordinary commits never produce a release; bump the version to release.

## Release workflow (`.github/workflows/release.yml`)

Triggered by a pushed tag `v*`, or called by CI (`workflow_call` with input `tag`) after `auto-tag`; tags created with the workflow token do not trigger workflows themselves, hence the call. It fails in the first job unless the tag (without `v`) equals the workspace version and all other version declarations, and unless `CHANGELOG.md` has a non-empty section for it. Tags such as `v0.2.0-rc1` therefore only work if the declared version is `0.2.0-rc1`.

Build-only run: started by hand (`workflow_dispatch`, e.g. `gh workflow run release.yml --ref main`), it builds and checks every artifact of the declared version on that branch without a tag and publishes nothing (the `release` and `winget` jobs are skipped); the artifacts stay attached to the run. Use it to try new platforms or packaging changes before a release. On a branch other than `main` the macOS signing job is skipped: the production certificate signs only `main` and release tags.

The Linux jobs (`build-gnu`, `build-musl`, `build-gui`, `smoke-rpm`) and `build-windows` are matrices over both architectures and build natively: `<arch>` is `x86_64` (`ubuntu-24.04`) or `aarch64` (`ubuntu-24.04-arm`). Both must succeed for a release. `build-macos` builds `arm64` (`macos-15`) and `x86_64` (`macos-15-intel`); `sign-macos` signs both on `macos-15`.

| Job | Output |
| --- | --- |
| `verify` | version check, release notes from the CHANGELOG section |
| `build-gnu` | `sesa-X.Y.Z-<arch>-unknown-linux-gnu.tar.gz` (`sesa`, `sesad`, `LICENSE`, `README.md`) built with `scripts/build.sh --release --no-static --ci`; needs the glibc of Ubuntu 24.04 (2.39) or newer |
| `build-musl` | `sesa-X.Y.Z-<arch>-unknown-linux-musl.tar.gz`, fully static, built with `scripts/build-static.sh --release --ci` in the Alpine container (the script fails if a binary is not static); runs on any Linux of its architecture and is what `sesa remote add` copies to remote hosts. Also `sesa_X.Y.Z_<amd64\|arm64>.deb` from `scripts/build-deb.sh --source "$DEST" --out dist --ci` (same static binaries, polkit policy, user unit; [ADR 0035](adr/0035-debian-package.md)); uploaded with the tarball as artifact `asset-musl-<arch>`, the `release` job copies every file of every `asset-*` artifact, so the `.deb` becomes a release asset and is listed in `SHA256SUMS`. Also `sesa-X.Y.Z-1.el10.<arch>.rpm` from `scripts/build-rpm.sh` (see "RPM packages" below) |
| `build-gui` | x86_64: `sesa-gui_X.Y.Z_amd64.deb`, `sesa-gui_X.Y.Z_amd64.AppImage`, `sesa-gui-X.Y.Z-1.el10.x86_64.rpm`; arm64: `sesa-gui_X.Y.Z_arm64.deb`, `sesa-gui_X.Y.Z_aarch64.AppImage`, `sesa-gui-X.Y.Z-1.el10.aarch64.rpm`; with `tauri build --config tauri.release.conf.json --bundles deb,appimage,rpm` (npm frontend build first). The deb's menu entry comes from `contrib/desktop/sesa-gui.deb.desktop` (`linux.deb.desktopTemplate`; the AppImage is built from the same tree). Its icon must be the bundle icon (`Icon={{icon}}`): files added only to the deb (`linux.deb.files`) are missing in the AppImage, and linuxdeploy then fails with "Could not find suitable icon". `tauri.release.conf.json` switches bundling on (it is off in `tauri.conf.json` for the plain `cargo build`) and names the binary and package `sesa-gui` so it cannot clash with the CLI `sesa` |
| `build-windows` | after `build-musl`: for x64 (`windows-latest`) and arm64 (`windows-11-arm`): `sesa_X.Y.Z_<x64\|arm64>.msi` and `sesa-X.Y.Z-<x86_64\|aarch64>-pc-windows-msvc.zip` ([Windows MSI](#windows-msi)), each installed and removed on its runner before upload |
| `build-macos` | per architecture, no secrets: builds `sesa.app`, `sesa` and `sesad`, unsigned (artifact `unsigned-macos-<arch>`, 1 day, not a release asset) |
| `sign-macos` | after `build-macos` and `build-musl` ([macOS](#macos-app-and-dmg)), per architecture on a fresh runner, environment `macos-signing`: `sesa_X.Y.Z_<arm64\|x86_64>.dmg` and `sesa_X.Y.Z_macos_<arm64\|x86_64>.tar.gz`, signed with the production certificate, not notarized. Needs the signing secrets. A failure of either macOS job does not block `release`, `winget` or the APT import; re-run the failed jobs to add the assets |
| `smoke-rpm` | installs both RPMs of each architecture in an `almalinux:10` container (`scripts/smoke-rpm.sh`); `release` needs it, so a broken RPM blocks the release |
| `sbom` | CycloneDX JSON bills of materials from `cargo-cyclonedx`, one per program and platform: `sesa-X.Y.Z.cdx.json` (CLI), `sesad-X.Y.Z.cdx.json`, `sesa-gui-X.Y.Z.cdx.json` for Linux (`--target x86_64-unknown-linux-gnu`, also describing the dependencies of the musl builds) and `sesa-X.Y.Z-x86_64-pc-windows-msvc.cdx.json`, `sesad-…`, `sesa-gui-…` for Windows (with the Windows-only crates); the same three with the suffix `-aarch64-unknown-linux-gnu` and `-aarch64-pc-windows-msvc` for arm64 (the Linux x86_64 files have no suffix); for macOS the same three with the suffix `-aarch64-apple-darwin` and `-x86_64-apple-darwin`. Rust dependencies only: neither the npm packages of the GUI frontend nor the WebView2 bootstrapper are listed |
| `release` | downloads only this workflow's artifacts (`asset-*`, `release-notes`; a run called by CI also holds CI's), `SHA256SUMS` over all assets; writes `latest.json` when the x64 MSI is signed (with a `windows-aarch64` entry when the arm64 MSI is signed too) (`scripts/latest-json.sh`, [ADR 0041](adr/0041-update-notifications-and-signed-updates.md); it fails on a signature of another key or version); creates the GitHub Release as a normal release marked **latest** with `gh release create` (or edits and re-uploads with `--clobber` if it exists, so a failed run can be re-run; re-running an older tag makes that one "latest"; a version with a suffix such as `0.5.0-rc1` is published as a prerelease, never "latest"); then triggers the APT repository import (below) |
| `winget` | after `release`: [winget](#winget) |

**RPM packages (AlmaLinux 10 / EL10, x86_64 and aarch64).** Release assets only, no dnf repository.

- `sesa`: `scripts/build-rpm.sh [--source DIR] [--out DIR] [--ci]` stages the same file set as `build-deb.sh` from the static musl binaries (no Rust build), writes a spec file and runs `rpmbuild` in an `almalinux:10` container (`SESA_RPM_IMAGE` overrides the image; needs docker or podman, the container installs `rpm-build` with dnf). Version from `Cargo.toml`, `Release` is `1.el10`, licence `GPL-3.0-or-later`, `Recommends: polkit`, `Suggests: sesa-gui`, no `Requires` (static binaries; `AutoReqProv: no`). A pre-release version `X.Y.Z-rc1` becomes RPM version `X.Y.Z~rc1` (`-` is not allowed; `~` sorts before the final release).
- `sesa-gui`: Tauri's own bundler (`--bundles deb,appimage,rpm` in the existing `build-gui` job). `tauri.release.conf.json` sets `bundle.linux.rpm`: `release` `1.el10`, `depends` `webkit2gtk4.1`, `gtk3`, `libayatana-appindicator-gtk3` (the last one is in EPEL), `recommends` `sesa`, and the same desktop template as the deb. It is built on `ubuntu-24.04` (glibc 2.39), the same glibc as EL10, so the binary runs there; the library sonames (webkit2gtk 4.1, libsoup 3, gtk3) exist in EL10/EPEL. If the runner image ever gets a newer glibc than EL10, build the GUI RPM in an `almalinux:10` container instead.
- Smoke test (`scripts/smoke-rpm.sh SESA_RPM [SESA_GUI_RPM]`, used by the `deb` job of `ci.yml` for `sesa` and by the `smoke-rpm` release job for both): in `almalinux:10` `dnf install epel-release`, `dnf install` the RPM(s) (dependencies are resolved from AlmaLinux and EPEL), `sesa --version`, `sesad --version`, links, polkit policy, unit, remote bundle checksums, `rpm -V`; for `sesa-gui` additionally `ldd /usr/bin/sesa-gui` must show no `not found`; then removal.
- The RPMs are release assets like the others and are listed in `SHA256SUMS`. The APT import is unaffected: `debian_repository` takes only the `.deb` assets and ignores `.rpm` files, and the `repository_dispatch` step is unchanged (its `import-release.sh` selects only `*.deb` assets).

### Windows MSI

`pwsh scripts/build-msi.ps1 [-Arch x64|arm64] [-OutDir dist] [-MuslDir DIR]` (arm64 also needs clang on `PATH`; Windows with the MSVC build tools, Node.js and `@tauri-apps/cli`) builds `sesa` and `sesad` with `-C target-feature=+crt-static` (no Visual C++ redistributable; the script fails if a program imports it), then `tauri build --config tauri.msi.conf.json --bundles msi`.

CI installs the Tauri CLI with `npm ci` from the lockfile in `.github/tauri-cli/` and pins third-party actions by commit SHA (the tag is the comment). To update either: change the version in `.github/tauri-cli/package.json` and run `npm install --package-lock-only` there; resolve an action tag with `gh api repos/OWNER/REPO/git/ref/tags/TAG`.

- `crates/sesa-gui/tauri.msi.conf.json` is separate on purpose: a `tauri.windows.conf.json` would be merged into every Windows build, including clippy. It keeps the product name `sesa` (install folder and file name), sets the fixed `upgradeCode` (never change it) and embeds the WebView2 bootstrapper.
- The bundler (WiX 3) installs `sesa-gui.exe` and the shortcut from its own template; `crates/sesa-gui/wix/sesa.wxs` adds the other programs, the remote payload, `PATH`, the fixed install folder (the template's folder dialog is skipped and `INSTALLDIR` is overridden) and four custom actions: end running sesa programs (`taskkill`, as SYSTEM; upgrade, repair, uninstall), `sesad --install-autostart` / `--remove-autostart` and removal of the GUI's `Run` value (as the installing user; not removed during an upgrade). Their failures are logged and ignored; the smoke test checks the results.
- `-MuslDir` holds the static x86_64 Linux `sesa` and `sesad` (for both MSI architectures) (checked against its `SHA256SUMS` if there is one). Without it the MSI has no `remote` folder.
- The MSI version is the workspace version without a pre-release suffix (MSI needs numbers; major and minor at most 255).
- The MSI has no Authenticode signature. The release job signs it for the in-app update with `tauri signer sign --app-version X.Y.Z` (`sesa_X.Y.Z_x64.msi.sig`, `sesa_X.Y.Z_arm64.msi.sig`); the CI workflow does not. A failed signature (wrong key or password secret) only warns: the release goes out without `.sig` and `latest.json`, so installed GUIs see no in-app update for it. The pinned Tauri CLI version (2.13.1) keeps the bundler template the fragment relies on; check `sesa.wxs` when raising it.

The `.zip` holds the plain `sesa.exe`, `sesad.exe`, `sesa-gui.exe`, `LICENSE.txt` and `README.md` (no installation steps).

**APT repository.** The `.deb` files are published in [ddimension/debian_repository](https://github.com/ddimension/debian_repository) (signed, GitHub Pages, suite `trixie`). That repository does not build sesa: its workflow `import` (entry `ddimension/sesa trixie sesa prerelease` in `.github/ci/imports`) downloads the `.deb` assets of the newest release (pre-releases included), verifies them against the release's `SHA256SUMS` and publishes them; it skips a release whose files are already in the pool. The last step of the `release` job sends it a `repository_dispatch` (`release-import`, payload `{repo: "ddimension/sesa"}`) when the secret `APT_REPO_DISPATCH_TOKEN` is set (CI passes it on to the called release workflow explicitly, `secrets:` of the `workflow_call`) (a fine-grained token with *Contents: read and write* on `ddimension/debian_repository`); without the secret, or if the call fails, the step only notes it and the repository's own import (every 6 hours) picks the release up. By hand there: Actions -> import -> repo `ddimension/sesa`.

Only the `release` job has `permissions: contents: write`; all other jobs are read-only. The built binaries carry the short commit id in their version (`0.1.0+<id>`, `SESA_BUILD_ID`), like local builds.

Check a downloaded release: `sha256sum -c SHA256SUMS --ignore-missing`. On Windows: `Get-FileHash .\sesa_X.Y.Z_x64.msi` and compare with `SHA256SUMS`.

### macOS app and DMG

`scripts/macos-package.sh` (on macOS only; it compiles nothing and executes none of the packaged programs) takes the `sesa.app` that `tauri build --config tauri.macos.conf.json --bundles app` produced, the release builds of `sesa` and `sesad` and the static x86_64 Linux binaries, and writes:

- `sesa.app/Contents/MacOS/{sesa-gui,sesad,sesa}` and `Contents/Resources/remote/linux-x86_64-musl/{sesa,sesad,SHA256SUMS}` (for `sesa remote add`, in both architectures), in `sesa_X.Y.Z_<arch>.dmg`;
- `sesa_X.Y.Z_macos_<arch>.tar.gz` with `sesa`, `sesad`, `remote/`, `LICENSE` and `README.md` for headless hosts.

Signing (`scripts/macos-sign.sh`) uses `codesign` after the build, not Tauri: `sesa` and `sesad` first, then the bundle, all with the hardened runtime, then the DMG. The certificate and key are imported from the secrets into a temporary keychain. The script verifies the app against the requirement a `sesad` must demand of the GUI ([ADR 0048](adr/0048-macos-support.md)). There is no notarization and `latest.json` has no macOS entry.

**Build and signing are separate jobs** in both workflows. The build jobs run third-party code (npm packages, cargo build scripts) and see no signing secret; their unsigned output travels as a tar file to a job on a fresh runner, which checks out only `scripts/` and `contrib/macos/` (plus the files in the repository root), unpacks outside the checkout, refuses links and special files, and passes the key to the one step that signs. A compromised dependency can still get its own build signed, but it cannot take the key.

**Two certificates:**

| | Production | Test |
| --- | --- | --- |
| Used by | release workflow (`sign-macos`) | CI test artifacts (`macos-sign`) |
| Public certificate | `contrib/macos/sesa-codesign.pem` | `contrib/macos/sesa-codesign-test.pem` |
| SHA-1 | `CF4E5D26A794B0BB6A38B61679A9E2FB871C1AAF` | `250C186522531922A49154AA0FEDA0669B64C4DF` |
| Secrets | `MACOS_SIGNING_P12`, `MACOS_SIGNING_P12_PASSWORD` | `MACOS_TEST_SIGNING_P12`, `MACOS_TEST_SIGNING_P12_PASSWORD` |
| `sesad` trusts the GUI | by default | only with `[approver] macos_gui_requirement` ([test machine](macos-testing.md#setup)) |

`--identity production|test` selects the certificate the key must belong to; `--require-signature` (release) fails without the secrets. A new production certificate needs the new hash in `crates/sesad/src/gui_signature.rs` and `scripts/macos-sign.sh`; a new test certificate in `scripts/macos-sign.sh` and on the test machine.

**Environment `macos-signing`.** `sign-macos` names this environment. GitHub creates a missing environment on first use, without secrets or protection rules, so the repository secrets work without any setup. To restrict the production key further (repository settings, admin), move the two secrets into the environment and add required reviewers; `ci.yml` keeps passing them by name, and an environment secret takes precedence over a repository secret of the same name. With reviewers the release waits for the approval or rejection of the signing job before it is published. A branch or tag restriction of the environment must allow `main` (releases called by CI run on it) and `v*` tags.

## Secrets

All optional; a release without them succeeds and skips the step (without the macOS secrets it has no macOS assets, and the `sign-macos` jobs fail).

| Secret | Used for |
| --- | --- |
| `APT_REPO_DISPATCH_TOKEN` | immediate APT import (above) |
| `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | minisign signature of the MSI and `latest.json`. Without them installed GUIs see no new release. Key handling and rotation: [ADR 0041](adr/0041-update-notifications-and-signed-updates.md) |
| `MACOS_SIGNING_P12`, `MACOS_SIGNING_P12_PASSWORD` | the production code-signing certificate and key of the macOS programs (base64 PKCS#12 and its password). Required by the release job `sign-macos` |
| `MACOS_TEST_SIGNING_P12`, `MACOS_TEST_SIGNING_P12_PASSWORD` | the test certificate for the CI job `macos-sign` (ad-hoc without them); not passed to the release workflow |
| `WINGET_TOKEN` | GitHub classic token with `public_repo` for pull requests to `microsoft/winget-pkgs` |

CI passes each of them except the test certificate on to the called release workflow (`secrets:` in `ci.yml`, only for a push to `main` that tags a new version).

## winget

Package identifier `ddimension.sesa`. The `winget` job downloads `wingetcreate.exe` (it checks Microsoft's signature) and runs `wingetcreate update ddimension.sesa --version X.Y.Z --urls <MSI URLs> --submit`. `update` needs one URL per installer of the published manifest, so the arm64 MSI is passed only if the newest manifest already lists an arm64 installer; otherwise the job warns and submits x64 only. It skips without `WINGET_TOKEN` or while `manifests/d/ddimension/sesa` does not exist in winget-pkgs. The manifests use schema 1.28.0 (winget-pkgs accepts 1.12 or newer) and carry `PrivacyUrl` ([PRIVACY.md](../PRIVACY.md), required by winget policy 1.5.1); `update` keeps both from the published manifest. No winget manifests are attached to the release: `wingetcreate` can only derive them from an accepted package or interactively.

**First submission (by hand, once, on Windows):**

```powershell
winget install wingetcreate
wingetcreate new https://github.com/ddimension/sesa/releases/download/vX.Y.Z/sesa_X.Y.Z_x64.msi
# identifier ddimension.sesa, publisher ddimension, name sesa, license GPL-3.0-or-later; submit at the end
```

It opens a pull request in `microsoft/winget-pkgs` that Microsoft reviews. After it is merged, set the secret `WINGET_TOKEN`.

**Adding arm64 (by hand, once, with the first release that has the arm64 MSI):** add a second entry (`Architecture: arm64`, `InstallerUrl`, `InstallerSha256`, `ProductCode` of the arm64 MSI) to `ddimension.sesa.installer.yaml` of that version in a pull request to `winget-pkgs` (`wingetcreate new` with both URLs generates it). Later releases then submit both.

## Not verified locally

The workflows cannot run outside GitHub. Locally verified: `actionlint` (v1.7.12) is clean, `scripts/check-version.sh` and `scripts/changelog-notes.sh`, the commands of the lint, test and GUI jobs, and the `cargo cyclonedx` invocation. Not run: the hosted-runner steps themselves (the Windows jobs and `scripts/build-msi.ps1` / `smoke-msi.ps1` (PowerShell syntax checked and `sesa.wxs` compiled and linked with WiX 3.14 under mono, no MSI built), the RPM jobs and the `tauri build --bundles rpm` output (desktop file name, dependency list) on the runner, rust-cache paths, `taiki-e/install-action`, `tauri build` bundling for `.deb`/`.AppImage`, the Docker static build on a runner, the whole `deb` job of `ci.yml` (lintian version on the runner, `pkaction` and `systemd-analyze verify --user` availability), `gh release create`), the MSI signing step, the `winget` job and the in-app update itself (needs a signed release newer than an installed one). Expect to adjust them on the first runs.

Also not run: every arm64 job (`ubuntu-24.04-arm`, `windows-11-arm`), in particular the arm64 AppImage and MSI bundling. The arm64 `.deb`/`.rpm` scripts were tried locally with a dummy aarch64 binary only. Not run yet on macOS: `scripts/macos-package.sh`, the signing, and the jobs `macos-app`, `macos-sign`, `build-macos` and `sign-macos`.
