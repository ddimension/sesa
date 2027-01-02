# Operations: build, cache, cleanup, installation

All paths are configurable via `SESA_RELEASE_ROOT` (default `/vol/release/sesa`). There is no `target/` in the project folder.

## Environment (`scripts/env.sh`)

Sets `SESA_RELEASE_ROOT`, `CARGO_TARGET_DIR=$SESA_RELEASE_ROOT/cache/target`, `SCCACHE_DIR=.../cache/sccache`, the pnpm store `.../cache/pnpm-store`, and creates the directories. The global Cargo registry (`~/.cargo/registry`) is shared. If `$SESA_RELEASE_ROOT/cache/tools/bin` exists it is put on `PATH`, and each optional tool is enabled only if present (graceful fallback to plain `cargo`/`cc`):

- `sccache` -> `RUSTC_WRAPPER=sccache`, `SCCACHE_CACHE_SIZE` (default `10G`).
- `mold` -> `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=mold"` (host target only; opt out with `SESA_NO_MOLD=1`; an already set variable is kept).
- `SESA_TARGET_MAX_SIZE` (default `30G`), `SESA_GUI_TARGET_MAX_SIZE` (default `15G`), `SESA_WIN_TARGET_MAX_SIZE` (default `15G`, `cache/target-win`): size bounds for `scripts/clean.sh`.

## Build tools (`scripts/tools.sh [--check] [--force]`)

Idempotent installer with pinned versions into `$SESA_RELEASE_ROOT/cache/tools` (nothing in `~/.cargo`, `~/bin` or system-wide). `--check` only reports installed vs. pinned versions (exit 1 if something is missing), `--force` reinstalls. Binary downloads are verified against SHA-256 (the release's `.sha256` file for sccache and nextest; mold publishes none, so the digest from the GitHub release metadata is pinned in the script; zig's digest is pinned from `https://ziglang.org/download/index.json`; cargo-zigbuild uses the release's `.sha256` file). Linux x86_64 only.

| Tool | Version | Purpose |
| --- | --- | --- |
| `sccache` | 0.23.0 | compiler cache for dependencies (registry/git crates) |
| `mold` | 3.1.0 | fast linker (`ld.mold` symlink for `gcc -fuse-ld=mold`) |
| `cargo-nextest` | 0.9.154 | parallel test runner |
| `zig` | 0.17.1 | C compiler, linker and resource compiler for the Windows cross-check (the whole tree in `cache/tools`, `bin/zig` links to it) |
| `cargo-zigbuild` | 0.25.1 | runs `cargo check/clippy/test` with zig as the C toolchain for the target |

## Windows cross-check (`scripts/check-windows.sh`)

Verifies Windows code from Linux without a Windows machine, with the target `x86_64-pc-windows-gnu`. It is a development aid only: the Windows release is built in CI on `windows-latest` with MSVC, so it does not replace a test there or on Windows 11.

Once: `rustup target add x86_64-pc-windows-gnu` and `scripts/tools.sh`; `--test` also needs `wine` (tried with wine 10).

| Call | Effect |
| --- | --- |
| `scripts/check-windows.sh` | `cargo check --workspace --all-targets --keep-going` |
| `scripts/check-windows.sh --clippy` | clippy with `-D warnings` for the target |
| `scripts/check-windows.sh --test [filter]` | builds the test binaries and runs them under wine (private prefix `cache/wine`, or `$SESA_WINEPREFIX` for parallel runs) |
| `scripts/check-windows.sh --gui [--clippy]` | the same for `crates/sesa-gui` (no GTK and no container needed) |

Arguments after `--` go to cargo (`-- -p sesa-core` narrows the run). Output lives in `cache/target-win`, zig's caches in `cache/zig` (`scripts/clean.sh` bounds the first to `SESA_WIN_TARGET_MAX_SIZE` and drops the second above 5 GiB). `--gui` substitutes placeholders for a missing `ui/dist` and a missing `icons/icon.ico` (via `TAURI_CONFIG`) and compiles resources with `zig rc`. Wine is not Windows: named pipes, ACLs, ConPTY and WebView2 behaviour still need a real Windows run.

Design decisions:

- **sccache and incremental compilation:** sccache cannot cache incremental crates, and Cargo enables incremental compilation only for workspace (path) crates in the dev profile. So both are kept on: workspace crates stay incremental (`incremental/` is no longer wiped after each build, see cleanup), all dependencies (registry and git, the bulk of the compile time) go through sccache and survive `cargo clean`, sweeps and profile or flag changes. `CARGO_INCREMENTAL` is not touched. Release builds are non-incremental and fully cached by sccache.
- **mold** is used for the host target only. The GUI build runs in a container (`scripts/build-gui.sh`) that receives only an explicit list of environment variables (`CARGO_HOME`, `CARGO_TARGET_DIR`, ...), so neither `RUSTFLAGS` nor `RUSTC_WRAPPER` reach it: the container keeps `cc` as linker, its `target-gui` cache is not invalidated, and the image does not need mold. Changing the linker flags once rebuilds the host `target` completely (first build after `scripts/tools.sh`).
- **Profiles** (root `Cargo.toml`): `[profile.dev] debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, `[profile.dev.package."*"] debug = false` (plus the existing `opt-level = 3` for the bignum crates). Backtraces and panics still show `file:line`; only variable debug info is gone. The release profile is unchanged (no LTO change: not measured as necessary).
- **nextest:** `scripts/test.sh` runs `cargo nextest run --no-fail-fast` plus `cargo test --doc` if nextest is installed, else plain `cargo test`.

## Build (`scripts/build.sh [--release|--debug] [--ci]`)

1. Version from `Cargo.toml` (`workspace.package.version`), plus `+<git short hash>` if a commit exists.
2. `cargo build --workspace` (default: `--release`).
3. Copies `sesa` and `sesad` to `$SESA_RELEASE_ROOT/<version>/<platform>/` (platform from `uname`, e.g. `linux-x86_64`), writes `SHA256SUMS`.
4. Sets the `latest` symlink atomically (`ln -sfn` to a temporary name, then `mv -T`).
5. Builds the static musl binaries (`<version>/linux-x86_64-musl/`, see below; skip with `--no-static`).
6. Calls `scripts/clean.sh`.

`--ci`: no colors/progress, last line on stdout `{"status":"ok","version":"...","path":"..."}`, errors with a non-zero exit code. Interactive: colored messages on stderr.

## Static server build (`scripts/build-static.sh`, R1b)

`scripts/build.sh` also builds `sesa` and `sesad` for `x86_64-unknown-linux-musl` (on an arm64 host: `aarch64-unknown-linux-musl`, output `linux-aarch64-musl/`; fully static) unless `--no-static` is given; `scripts/build-static.sh [--release|--debug] [--ci]` does only that; it needs docker or podman ([container engine](#container-engine-docker-or-podman)). It runs `cargo build -p sesa-cli -p sesad --locked` in the container `sesa-build-musl:alpine` (`contrib/build/Dockerfile.musl`: Alpine 3.25, Rust 1.101.0 from rustup, pinned like the GUI image; rebuilt when the Dockerfile changes; base images from the first registry mirror that answers, `mirror.gcr.io` then public.ecr.aws then Docker Hub (`scripts/docker-image.sh`, override with `SESA_LIBRARY_MIRRORS`); the project is mounted read-only, `RUSTUP_TOOLCHAIN` pins the installed toolchain so `rust-toolchain.toml` components are not fetched). Caches: `$SESA_RELEASE_ROOT/cache/target-musl` and `cache/cargo-home-musl` (bounded by `clean.sh`, `SESA_MUSL_TARGET_MAX_SIZE`, default 10G; no mold or sccache in the container). Output `<version>/linux-x86_64-musl/{sesa,sesad,SHA256SUMS}` (stripped, `static-pie`; about 17 MB and 29 MB); the script fails unless `file` reports static linking and `ldd` finds no shared library. The folder belongs to the version folder, so `clean.sh` keeps and removes it with it (last 5 versions). No dependency needed a change for musl (rustls TLS and bundled SQLite compile as they are, D-Bus is pure Rust); a glibc fallback was not necessary. Smoke test: copy both files to the Alpine sshd test container, `sesa --version`, `sesad --version`, `sesad --relay --help`.

### Debian package (`scripts/build-deb.sh`, D1)

Releases are also published in the APT repository [ddimension/debian_repository](https://github.com/ddimension/debian_repository) (install and update with `apt`, see [howto.md](howto.md#2-install) and [release.md](release.md)).

`scripts/build-deb.sh [--source DIR] [--out DIR] [--ci]` builds `sesa_<version>_amd64.deb` with `dpkg-deb --root-owner-group -Zxz` (no fakeroot) from the static musl binaries (default source `$SESA_RELEASE_ROOT/latest/linux-x86_64-musl`; it checks that both are static and match `SHA256SUMS`). Default output `$SESA_RELEASE_ROOT/<version>+<hash>/linux-x86_64-deb/` (own folder, because the musl folder is copied to remote hosts) with a `SHA256SUMS`; the staging directory lives under `$SESA_RELEASE_ROOT/cache` and is removed on exit. `scripts/build.sh` runs it after the static build when `dpkg-deb` exists (`clean.sh` removes the folder with its version). Without `--ci` it runs `lintian` (the findings about the embedded libyaml and missing manual pages are accepted and overridden in the package). Content: `/usr/bin/{sesa,sesad}`, links `docker-credential-sesa` and `git-credential-sesa`, `/usr/share/polkit-1/actions/org.sesa.quick-unlock.policy`, `/usr/lib/systemd/user/sesad.service` (from `contrib/systemd/sesad.service`, `ExecStart=/usr/bin/sesad --foreground`, not enabled), `/usr/lib/sesa/remote/linux-x86_64-musl/` (symlinks and `SHA256SUMS`), docs. No `Depends`, no maintainer scripts; `Recommends: polkitd`, `Suggests: sesa-gui`; the `sesa-gui` package recommends `sesa`. See [ADR 0035](adr/0035-debian-package.md).

### Upgrading remote hosts

Stale forward sockets on a remote host are removed by the relay every 10 s (`sesa relay prune` does it once; see [remote-ssh.md](integration/remote-ssh.md#stale-forward-sockets)). After a new release build: `sesa remote status` shows `differs`/`older` per host, `sesa remote upgrade --all` (or **Upgrade** on the Status page) copies the new static binaries (sha256 verified on the host, atomic rename) and restarts the relay there (only the `sesad` processes of that user that run from the remote's bin dir; the CLI starts the new relay on the next use; open agent connections end). Hosts with a packaged sesa or a `sesad` user unit are updated there (`sudo apt install --only-upgrade sesa`), not from the desktop; older binaries are never copied over newer ones. Upgrade the desktop daemon first (a new relay against an old daemon fails the hello). `scripts/install.sh` also copies the static folder to `~/.local/share/sesa/remote/linux-x86_64-musl` so `sesa remote` works without the release root; the Debian package provides the same under `/usr/lib/sesa/remote/linux-x86_64-musl` (last candidate).

## Cleanup (`scripts/clean.sh [--all [--yes]]`)

Runs after every build; the build directories stay bounded while the cache stays warm.

- `incremental/` is kept (cache hits for the next build): entries older than `${SESA_INCREMENTAL_DAYS:-7}` days are removed, then every `incremental/` directory (target, target-gui, target-musl, also per-triple) is bounded to `${SESA_INCREMENTAL_MAX_SIZE:-10G}` by deleting its oldest session dirs first. Entries modified in the last `${SESA_INCREMENTAL_MIN_AGE_MIN:-60}` minutes are never removed (a running build may use them), so the bound can be exceeded temporarily.
- Compiled units (`<profile>/build/<package>/<hash>/`, the layout of Cargo 1.101 and newer) that no build used for `${SESA_SWEEP_DAYS:-14}` days are removed, then the least recently used ones until `target` is below `$SESA_TARGET_MAX_SIZE` (30G), `target-gui` below `$SESA_GUI_TARGET_MAX_SIZE` (15G), `target-musl` below `${SESA_MUSL_TARGET_MAX_SIZE:-10G}` and `target-win` below `$SESA_WIN_TARGET_MAX_SIZE` (15G). Units used in the last `${SESA_INCREMENTAL_MIN_AGE_MIN:-60}` minutes stay. `deps/` and `.fingerprint/` left over from an older Cargo count as one unit each. The script does this itself: `cargo-sweep` 0.8.0 knows only the old layout and finds nothing to delete in the new one.
- sccache is bounded by `SCCACHE_CACHE_SIZE` (10G).
- Keeps the last `${SESA_KEEP_VERSIONS:-5}` version folders; never `cache`, never the target of `latest`.
- `--all`: additionally deletes the entire cache (including `cache/tools`), with a confirmation prompt unless `--yes`.

## Measured effect of the build tuning (B1)

Host: 20 cores, 62 GB RAM, gcc 14.2, Rust 1.98.1. "Before" = plain `cc` linker, full debuginfo, no sccache; "after" = mold, line-tables-only, sccache (warm), incremental kept.

| Step | Before | After |
| --- | --- | --- |
| `touch sesa-core/src/lib.rs; cargo test --workspace --no-run` | 43.4 s | 20.2 s |
| `touch sesad/src/lib.rs; cargo build -p sesad` | 2.8 s | 1.7 s |
| `cargo test --workspace` (compile warm + run) | 54.6 s | 37.3 s |
| `cargo nextest run --workspace` (no doctests) | n/a | 11.9 s |
| `target` size | 108 GB (`debug/deps` 104 GB) | 26 GB (bounded at 30 GB) |
| `target-gui` size | 19 GB | 12 GB (bounded at 15 GB) |

Cold `cargo test --workspace --no-run` after wiping the host target (empty sccache): about 2 min.

## Installation (`scripts/install.sh [--ci]`)

Usage: `scripts/install.sh [--ci] [--desktop]`. Copies `sesa`, `sesad` and, if present, `sesa-gui` from `$SESA_RELEASE_ROOT/latest/<platform>/` atomically to `~/bin` (temporary file `.name.tmp.$$`, `chmod 755`, `mv -f`). After copying, `~/bin/sesa --json daemon status` tells whether a `sesad` runs with a different version than the installed one. Interactively (terminal, no `--ci`) the script then asks "Restart it now? [y/N]" and runs `~/bin/sesa daemon restart` on `y` (this locks all accounts). With `--ci` or without a terminal it only prints the hint; it never restarts automatically in `--ci` mode. `sesa-gui` is installed as well if it was built (see below).

## Container engine (docker or podman)

These scripts run containers: `build-gui.sh`, `build-static.sh`, `build-rpm.sh`, `smoke-rpm.sh` (and `build.sh` through the first two), `gui-screenshots.sh`, `test-ssh-real.sh`, `e2e-testenv.sh`, `hostnet-run.sh` and the `testenv/` scripts. Docker is the default. Rootless podman is used when `docker` is missing or with `SESA_CONTAINER_ENGINE=podman`; set it also with the `podman-docker` package, because then a `docker` command exists but the uid mapping is not adjusted.

For podman, `scripts/container.sh` puts `scripts/podman-shim/docker` on `PATH`, which calls podman and adds `--userns=keep-id` to `run -u ...` so that bind mounts stay writable for the own user. The test environment also needs `podman-compose` (or another compose provider of `podman compose`). Podman is not tested on hosts with SELinux enforcing.

## GUI build (`scripts/build-gui.sh`)

`crates/sesa-gui` (Tauri v2) is excluded from the root workspace (it needs GTK/WebKit headers) and is built in the container `sesa-build-gui:trixie` (`contrib/build/Dockerfile.gui`, Debian 13, Rust 1.101.0, Node.js 26 from the official image, Xvfb). Rationale: [ADR 0006](adr/0006-gui-build-container.md); usage: [gui.md](gui.md). Requires docker or podman ([container engine](#container-engine-docker-or-podman)).

```bash
scripts/build-gui.sh [--release|--debug] [--ci] [--smoke]
scripts/build.sh --with-gui [--release|--debug] [--ci]   # main workspace + GUI in one release folder
```

- The image is built when missing or when the Dockerfile changed (label with its hash). The container runs as the host uid:gid, mounts the project at the same path and `$SESA_RELEASE_ROOT`; `HOME=/tmp`.
- Caches below `$SESA_RELEASE_ROOT/cache`: `target-gui` (GUI Cargo target, separate from `target`), `cargo-home` (registry/git), `npm`, `gui-node_modules` (bind-mounted onto `crates/sesa-gui/ui/node_modules`, which stays an empty gitignored directory in the project).
- Steps: `npm ci` (lock file `ui/package-lock.json` is committed) and frontend build; with `--debug` additionally `svelte-check`, `vitest`, `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test`; then `cargo build -p sesa-gui` (release: `--release`; the `custom-protocol` feature embeds the frontend). `Cargo.lock` of the GUI crate is committed and used with `--locked`.
- The binary is copied to `<version>/<platform>/sesa-gui` and added to `SHA256SUMS`; `latest` is only updated when the folder also contains `sesa` and `sesad` (use `build.sh --with-gui`). `clean.sh` also bounds `target-gui` (size and age). The container does not use mold or sccache.
- `--smoke`: starts the GUI headless under Xvfb against a mock `sesad` (`scripts/gui-smoke.sh`), creates a pairing request with `sesa pair` and checks that the GUI connected and noticed it.
- The binary needs the host runtime libraries `libwebkit2gtk-4.1`, `libgtk-3`, `libayatana-appindicator3`, `librsvg` (check with `ldd`). `sesa-gui --version` works without a display.

Desktop integration: the Debian package `sesa-gui` installs the menu entry `/usr/share/applications/sesa-gui.desktop` (from `contrib/desktop/sesa-gui.deb.desktop`, name *sesa*, categories Utility and Security) with the app icon `/usr/share/icons/hicolor/256x256/apps/sesa-gui.png`; the AppImage carries the same entry. For a manual install, `scripts/install.sh --desktop` additionally installs `contrib/desktop/sesa-gui.desktop` (with an absolute `Exec=` path) to `~/.local/share/applications/` and `contrib/desktop/icons/sesa.svg` to `~/.local/share/icons/hicolor/scalable/apps/` (`$XDG_DATA_HOME` honoured); without the flag nothing is written there. Such a user entry shadows the package's entry of the same name: after switching from `~/bin` to the package, remove `~/.local/share/applications/sesa-gui.desktop` (`sesa doctor` check `gui.desktop` warns when its `Exec=` program is gone, as desktops then hide the GUI from the menu). Autostart on login: toggle **Start sesa-gui in the tray when I log in** in the GUI settings (writes/removes `~/.config/autostart/sesa-gui.desktop`, `Exec=<sesa-gui path> --background`) or copy `contrib/desktop/sesa-gui.desktop` there yourself. The entry starts `sesa-gui --background` (tray only). Daemon autostart: [systemd user unit](#systemd-user-unit); without it the GUI offers "Start sesad".

## Quality checks

```bash
source scripts/env.sh
cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && scripts/test.sh
```

`scripts/test.sh` uses nextest plus doctests when installed (`scripts/tools.sh`), else `cargo test --workspace`. Note: `pwgen::tests::every_alphabet_char_appears_and_distribution_is_sane` is a statistical test and fails on rare random runs; rerun it.

Markdown: `npx markdownlint-cli2` checks all `.md` files with the rules in `.markdownlint-cli2.jsonc` (also used by the VS Code extension markdownlint); it is not part of CI.

Open: `cargo-deny`, `cargo-about`, `cargo audit` (not installed, phase 0).

### CI (GitHub Actions)

`.github/workflows/ci.yml` runs fmt, clippy (`-D warnings`), `scripts/test.sh`, the GUI frontend checks and the GUI Rust checks on every push to `main` and every pull request; `.github/workflows/release.yml` builds and publishes a release on a `v*` tag. CI sets `SESA_RELEASE_ROOT=$RUNNER_TEMP/sesa`, so `scripts/env.sh` works unchanged (no path below `/vol/release` is used); `scripts/build-gui.sh` (Docker) is not used there, the workflow calls npm and cargo directly. Tests that need the test environment are `#[ignore]`d and stay skipped. Details and the release procedure: [docs/release.md](release.md). `scripts/check-version.sh [TAG]` and `scripts/changelog-notes.sh VERSION` are the helpers the release workflow uses.

## Running the daemon (`sesad`)

Paths, autostart and reload differ on Windows: see [sesad on Windows](#sesad-on-windows-adr-0040). On macOS see [sesad on macOS](#sesad-on-macos-adr-0048).

```text
sesad [--config PATH] [--state-dir DIR] [--socket PATH] [--mock] [--foreground]
sesad --version | -h | --help
```

- `--config`: default `$XDG_CONFIG_HOME/sesa/config.toml`; a missing file means no accounts (with `--mock`: one built-in mock account `mock`).
- `--state-dir`, `--socket`: override `[paths]` and the XDG defaults (`$XDG_STATE_HOME/sesa/`, `$XDG_RUNTIME_DIR/sesa/sesad.sock`).
- `--mock`: in-memory mock backend with demo items (`demo-login`, `org-item`, `readonly-item`; master password `mock-master-password`). Without `--mock`, `sesad` uses the real Vaultwarden backend (`SdkFactory` -> `sesa-backend-sdk`, cargo feature `sdk`, on by default); accounts start locked and are unlocked with `sesa login`.
- `--foreground`: the only mode (accepted for forward compatibility; there is no `--daemonize`, the spawner detaches the process, see below). Log level via `RUST_LOG=error|warn|info|debug` (default `info`).
- Auto-lock (Linux, `[lock]` in `config.toml`): `on_screen_lock = true` (logind `Lock`/`LockedHint`, GNOME/freedesktop/KDE screen saver `ActiveChanged(true)`), `on_sleep = true` (`PrepareForSleep(true)`), `idle_lock_secs = 0` (`0` = off; lock after that many seconds without an access). The daemon locks all accounts (backends zeroize their keys), audits `locked` with the cause and pushes `lock_state_changed`. Grants stay valid; unlock again with `sesa login`. Without D-Bus (headless, no session bus) the daemon logs one warning and continues without screen-lock/sleep locking; the idle lock still works. Changes apply on `SIGHUP`.
- Agent keys: `sesa pair` stores Ed25519 agent keys in `$XDG_CONFIG_HOME/sesa/agents/<name>.key` (directory 0700, files 0600; back up or delete like any private key; deleting the file makes the agent unusable until re-paired, `sesa agents remove` revokes it server side).
- Signals: `SIGTERM`/`SIGINT` lock all accounts, remove the socket and exit; `SIGHUP` reloads `config.toml`.
- Reload and stop without signals: the IPC requests `reload_config` and `shutdown` do the same on every platform and answer with the result (an invalid file is reported to the caller). They are taken from processes of the daemon's user on this machine only (not through a relay or a remote approver, not from a container). Clients use them first and fall back to the signals for an older daemon.

State directory (mode 0700):

| File | Content |
| --- | --- |
| `sesa.db` | SQLite: agents (token hash for bearer agents only; key-paired agents have none), grants (every row signed, ADR 0039), metadata. No secret values. |
| `audit.jsonl` | append-only audit log, one JSON event per line (no values) |
| `devices/<account>.json` | written by the SDK backend (0600, dir 0700): stable device id and, after a TOTP login, the two-factor remember token (plain text, see the [threat model](security/threat-model.md)). Delete to forget the device (the next login asks for TOTP again); see [two-factor codes and expired sessions](#two-factor-codes-and-expired-sessions). |
| `approver.key` | approver secret: 32 random bytes, base64url, mode 0600, created on first start. Local clients (CLI, GUI) authenticate as approver by reading this file (`sesad::approver::read`, which refuses group/other-accessible files). Delete it and restart to rotate. |

The socket is created with mode 0600 inside a 0700 directory. A stale socket file is removed only if nothing answers on it; a second daemon on the same socket refuses to start. Connections from another uid are dropped.

### Inbox for agent-created secrets (P2.7a)

```toml
[inbox]
account = "home"          # default: the default account; its PERSONAL vault holds the folder
max_open_per_agent = 20   # open (not yet placed) entries per agent
auto_grant = "unlimited"  # grant of the creating agent: unlimited | until_placed | off (ADR 0032)
existing_item_grant_expiry = "1d"   # expiry preselected for proposals against existing items (1m..30d)
```

- The folder `sesa inbox` is created in the personal vault of the inbox account on first use. Creating a secret needs that account unlocked; otherwise `create_secret` fails with `locked` (no entry is written).
- Entries are ordinary Vaultwarden ciphers: list and place them with `sesa inbox list|place|discard` ([cli.md](cli.md)). Anything you place by hand in another client must remove the `sesa_inbox` field.
- Clean-up of stale entries: `sesa inbox list` shows agent and age; `sesa inbox discard <id>` deletes the cipher permanently and revokes its grants. A full per-agent inbox answers `rate_limited`.
- **Access of the creating agent ([ADR 0032](adr/0032-adjustable-inbox-auto-grant.md)).** `auto_grant = "unlimited"` (default) gives the agent an unlimited, masked grant that stays after placement; `"until_placed"` revokes it when the entry is placed unless the approver keeps it in the place dialog (`sesa inbox place --grant keep`); `"off"` creates no grant, the agent gets only the `secret_id` and every use needs the normal approval. The grant is bound like an approval would bind it (project root, relay host, container of the caller). The place dialog and `sesa inbox place` let the approver keep or revoke it and set an expiry and "confirm each use"; `existing_item_grant_expiry` (default `1d`) is preselected for proposals against existing items. Both keys are guarded configuration ([ADR 0024](adr/0024-guarded-configuration-changes.md)): loosening (`off` -> `until_placed` -> `unlimited`, a longer expiry) waits for a confirmation, tightening applies at once.
- Changes apply with `sesa daemon reload` (on Linux `SIGHUP` works too), like the rest of the configuration.

### Quickstart from zero (real Vaultwarden)

```bash
sesa server add --id home --url https://vault.example.org --sso auto      # connection test + SSO detection
sesa account add --server home --email me@example.org --auth password --default
sesad --foreground &                      # or: systemctl --user start sesad (contrib/systemd)
sesa login me                             # master password (+ TOTP / SSO browser URL)
sesa status
sesa pair --name my-agent --token-file ~/.config/sesa/my-agent.token &   # agent side
sesa pending; sesa decide <id> --approve --renew 1h                      # or: sesa approve
SESA_TOKEN_FILE=~/.config/sesa/my-agent.token sesa run --item github --map GH_TOKEN=password --reason test -- sh -c 'echo $GH_TOKEN'
claude mcp add sesa -- sesa mcp --token-file ~/.config/sesa/my-agent.token   # MCP for Claude Code
```

The end-to-end run of this flow against the local test environment is `scripts/e2e-testenv.sh` ([test-environment.md](test-environment.md)).

### Servers, accounts and profiles with the CLI

`sesa server add|list|remove|test|edit` and `sesa account add|list|remove` edit `config.toml` with comments preserved (`toml_edit`), validate with the `sesa-core` rules, write atomically (temp file + rename, mode 0600) and then reload the running daemon (`reload_config` request; `SIGHUP` for an older daemon). Without a running daemon the change applies at the next start. `server add` runs a connection test (`/api/config`, `/api/alive`) and detects SSO via `GET /identity/sso/prevalidate?domainHint=x` (Vaultwarden 1.37.5, `src/api/identity.rs`: HTTP 200 with a `token` = SSO enabled, HTTP 400 "SSO sign-in is not available" = disabled). Reference: [cli.md](cli.md).

Profiles (item + mapping) live in `$XDG_CONFIG_HOME/sesa/profiles/<name>.toml` (mode 0600): `sesa profile save|list|show|remove`, `sesa pick --save NAME`, and `--profile NAME` for `run`/`get`.

### Changing servers at runtime

Edit `config.toml` (add/remove `[[instance]]`/`[[account]]`) and run `sesa daemon reload` (on Linux also `pkill -HUP sesad` or `systemctl --user reload sesad`). The result is logged. An invalid file is rejected and the running configuration stays. New accounts start locked (log in via an approver client). Removed accounts are locked and dropped; their grants remain stored but access is denied with "account is not configured" until the account is configured again. Changing an instance URL or an account definition counts as remove + add (the account is locked afterwards); moving `default = true` to another account is applied in place and keeps the accounts unlocked. The daemon remembers the config path even if the file did not exist at start, so a file created later (e.g. by `sesa server add` or the GUI) is picked up on the next reload; a missing file reloads as an empty configuration.

### Autostart (P2.8)

The process details below are Linux (on macOS see [below](#sesad-on-macos-adr-0048)). On Windows clients start a detached `sesad.exe` (log `%LOCALAPPDATA%\sesa\sesad.log`).

Clients start the daemon themselves, so nothing has to be launched by hand: `sesa` commands that talk to the daemon, `sesa mcp`, `sesa run`, `sesa pair` and `sesa-gui` (once at startup) check the socket and, if nothing answers, spawn `sesad --foreground --socket S --state-dir D --config C` with the resolved paths. The `sesad` binary is looked up in `SESA_SESAD_BIN`, then next to the current executable, then in `PATH`.

- Detaching: the child gets its own session (`setsid` in a `pre_exec` hook, no controlling terminal, survives the terminal and the starting process), `umask 077`, stdin `/dev/null`, inherited descriptors above 2 are closed on exec, stdout and stderr are appended to `$XDG_STATE_HOME/sesa/sesad.log` (mode 0600, `<state dir>/sesad.log`). The log is rotated when a start finds it larger than 10 MiB (`sesad.log` becomes `sesad.log.1`, one old file is kept). Log lines carry no escape codes when stdout is not a terminal.
- Race safety: check and spawn happen under an exclusive `flock` on `$XDG_RUNTIME_DIR/sesa/spawn.lock` (waiting clients re-check the socket after getting the lock), and `sesad` itself refuses a second instance on the same socket.
- One daemon per state directory: `sesad` holds a lock on `<state dir>/sesad.lock` (not the relay, which has no state). A second daemon exits with status 3 and names the socket of the running one, and the client that tried to start it reports that: it looked for the daemon at another socket (set `SESA_SOCKET` or `XDG_RUNTIME_DIR`). Rationale: [ADR 0049](adr/0049-runtime-dir-and-one-daemon.md).
- Without `XDG_RUNTIME_DIR` (some agents start MCP servers with a minimal environment), Linux uses `/run/user/<uid>` when it is a directory of this user that others cannot write to.
- The client waits up to 5 s for the socket. On failure it reports the reason (binary not found, early exit with the log path) and the command then fails with the usual "unreachable" error (exit 4).
- Linux: when the systemd user unit `sesad.service` is enabled and the client uses the default socket (`/run/user/<uid>/sesa/sesad.sock`), config and state directory, the daemon is started with `systemctl --user start sesad.service`. Otherwise, with `SESA_SESAD_BIN`, without `systemctl` or when the unit cannot be started, `sesad` is spawned directly.
- Disable with `autostart_daemon = false` (top level of `config.toml`, default true) or `SESA_NO_AUTOSTART=1` (any value except empty/`0`). `sesa daemon start` ignores both switches.
- The daemon inherits the environment of the client that started it (also `WAYLAND_DISPLAY`/`DISPLAY`, relevant for the GUI on demand below). A daemon started by systemd or at boot usually has no display and never launches the GUI.

GUI on demand: when an approval request becomes pending (access, pairing, multi, pick) and no approver client with an event subscription is connected (GUI or `sesa approve`), `sesad` starts `sesa-gui` (next to its own binary, else `PATH`) in its own process group if `WAYLAND_DISPLAY` or `DISPLAY` is set in its environment. A running or recently launched GUI is not started again (backoff 30 s). Switch off with `[gui] autostart_on_approval = false`.

Version check: the daemon reports its build version (`0.0.1`, or `0.0.1+<git id>` when built with `scripts/build.sh`, which sets `SESA_BUILD_ID`) in the handshake. Clients compare it with their own; `sesa` prints `sesa: warning: sesad X is running, installed is Y - restart it with `sesa daemon restart``, `sesa mcp` logs the same to stderr only (never to the agent), the GUI shows the banner. `SESA_TEST_VERSION` overrides the reported/own version for tests only.

Restarting (`sesa daemon restart`) sends the `shutdown` request, or `SIGTERM` to an older daemon (graceful: all accounts are locked, the socket is removed), waits up to 10 s, then spawns the installed `sesad`. Accounts must be unlocked again afterwards; a new sign-in is normally not needed (see [two-factor codes and expired sessions](#two-factor-codes-and-expired-sessions)).

### Diagnosis (`sesa doctor`, U1)

`sesa doctor` is the first thing to run when something does not work: it lists the copies of `sesa`/`sesad`/`sesa-gui` in `PATH` (an old `~/bin` or `~/.local/bin` copy shadowing `/usr/bin` after a package update), whether the running daemon is an old or deleted binary, whether the daemon can inspect its clients (sandboxed unit), the user unit, lingering, the polkit policy and agent, the GUI trust path, a stale running GUI, the tray host and, with `--all-hubs`, the links to the attached hubs. Every non-ok line carries the command that fixes it. It is read-only and prints no secrets; exit code 1 means at least one `fail`; `--json` is for scripts and the GUI. The daemon answers part of it through the read-only request `self_check` (approver role, no presence session needed, not available to remote approvers), which reports its version, executable, systemd unit, whether it can read `/proc/<pid>` of the caller, hub mode and socket, held configuration keys (names only) and the attached hubs with the versions they reported. Check ids and meaning: [cli.md](cli.md#diagnosis-sesa-doctor-u1).

### systemd user unit

Linux only; Windows uses a logon task ([below](#sesad-on-windows-adr-0040)).

`contrib/systemd/sesad.service` (not installed by any script). Install manually:

```bash
install -Dm644 contrib/systemd/sesad.service ~/.config/systemd/user/sesad.service
systemctl --user daemon-reload && systemctl --user enable --now sesad
```

The unit needs `sesad` in `~/bin` (see `scripts/install.sh`). systemd is optional since P2.8: with the unit running, the socket answers and clients never autostart a second daemon (set `autostart_daemon = false` if you want a failing unit to be visible instead of being replaced by an autostarted one). A daemon started by the unit has no display, so the GUI on demand does not apply to it.

**No `PrivateTmp`/`ProtectSystem`/`ProtectHome`/`ReadWritePaths` in the user unit (since 0.2.7):** a user instance implements them with a private user namespace, and sesad then cannot read `/proc/<pid>/fd/*` and `/proc/<pid>/exe` of its clients (permission denied). The CLI presence check then failed with "a presence check needs stdin and stdout on the terminal" and the GUI trust check classified `sesa-gui` as a CLI. The unit keeps `NoNewPrivileges=yes` and `LimitCORE=0` (neither creates a namespace); sesad's own hardening (no core dumps, non-dumpable, `mlock`) still applies. The same holds for `sesad-hub.user.service`. If sesad does see a refused `/proc/<pid>` entry (EACCES/EPERM) it now says so: "sesad cannot inspect the calling process (/proc/\<pid> not accessible: is sesad running in a sandbox / user namespace, e.g. a systemd unit with PrivateTmp/ProtectHome?)" (also in the log). The system unit `sesad-hub.service` uses a mount namespace only; `/proc` stays visible and the presence check works for local clients of the same user.

### sesad on Windows ([ADR 0040](adr/0040-windows-11-support.md))

`sesad.exe` runs as a process of the logged-on user, not as a service. The options are the same as above, plus:

- `--install-autostart` / `--remove-autostart`: register or remove the scheduled task `\sesa\sesad-<user SID>` for the current user (no administrator rights): at logon, with the user's own token (not elevated), hidden, restarted three times at one minute intervals after a failure, no time limit. It starts `sesad.exe --foreground --no-console` from the path of the program that registered it, so run it again after moving the installation. It uses `schtasks.exe` from the system directory. `sesa daemon install|uninstall` calls these options; an installer runs them as the installing user.
- `--no-console`: leave the console and write the log to `<state dir>\sesad.log` (rotated at 10 MiB). Used by the logon task.

Endpoints are named pipes derived from the socket paths; `sesa status`, `ssh-agent env` and the Vault API report the pipe name (`\\.\pipe\sesa-...`), which `ssh` accepts as `IdentityAgent`. The `vault` CLI cannot use a named pipe: enable the loopback TCP listener, or use `sesa run --vault`.

Differences to Linux:

- Reload and stop: `sesa daemon restart` and the GUI use the IPC requests; Ctrl+C, closing the console, logoff and system shutdown lock all accounts and end the daemon.
- Auto-lock: screen lock and logoff (session notifications) and suspend (power notifications) lock as `[lock]` says.
- GUI on demand: `sesa-gui.exe` next to `sesad.exe`, when the daemon runs in an interactive session.
- CLI approver (`sesa approve`, `login`, `status`, ...): **off by default** (`[approver] cli = false`), only the GUI approves and unlocks. To enable it: `sesa config set approver.cli true` (or the GUI Settings page), then confirm the held change in the GUI ([ADR 0040](adr/0040-windows-11-support.md), point 13). When enabled it needs a console with console standard input and output in the daemon's session or the active console session, and a sesad without a console of its own (logon task, autostart). With `sesad` started in a terminal only that terminal counts. An approver run as administrator cannot be inspected.
- Quick unlock: `method = "pin"` or `"hello"` (Windows Hello, verified by the daemon; needs Hello set up under Settings > Accounts > Sign-in options; not available in Remote Desktop sessions). polkit and fingerprint (`fprint`) are refused; a fingerprint reader works through Hello. The GUI and the CLI approver let the daemon bring its prompt to the front; a prompt nobody in the foreground asked for may still open behind other windows (it flashes in the taskbar).
- Containers are not detected (callers in WSL or Docker Desktop do not reach the pipes).
- Not available (run the hub or relay on Linux): `--hub`, `--relay`, `[hub]` (ignored with an error in the log), hub tunnels and the approver socket; a Windows desktop attaches to Linux hubs and sets up `sesa remote` hosts over `sesa link-stdio`.

Manual tests on a real machine: [windows-testing.md](windows-testing.md).

### Install, upgrade and remove on Windows

The MSI `sesa_X.Y.Z_x64.msi` of a release ([build](release.md#windows-msi)) is a per-machine, unsigned package (SmartScreen and UAC warn). Silent use: `msiexec /i sesa_X.Y.Z_x64.msi /qn /l*v install.log`, `msiexec /x sesa_X.Y.Z_x64.msi /qn`.

| What | Where |
| --- | --- |
| Programs: `sesa-gui.exe`, `sesad.exe`, `sesa.exe`, `sesa-askpass.exe`, `git-credential-sesa.exe`, `docker-credential-sesa.exe`, `LICENSE.txt` | `%ProgramFiles%\sesa` (fixed: not selectable, users cannot write to it) |
| Static Linux `sesa`, `sesad`, `SHA256SUMS` for `sesa remote add` | `%ProgramFiles%\sesa\remote\linux-x86_64-musl` |
| `PATH` | the program folder, system-wide (open a new terminal) |
| Start menu | `sesa` (AppUserModelID `org.sesa.gui`, needed for toasts); the installer also puts a shortcut on the desktop |
| Logon task of `sesad` | `\sesa\sesad-<user SID>` in Task Scheduler, for the user who runs the installer |
| Configuration | `%APPDATA%\sesa` |
| State, database, log (`sesad.log`), temporary secret files (`tmp`) | `%LOCALAPPDATA%\sesa` |

- **Autostart.** The installer runs `sesad.exe --install-autostart` as the installing user (never as SYSTEM: an installation by a deployment service registers no task). For other users of the machine the GUI sets up the task on its first start: only when `autostart_daemon` is on and the user has no task, with the `sesad.exe` next to `sesa-gui.exe`, at most once per user. The file `%LOCALAPPDATA%\sesa\logon-task` records that the task was handled; `sesad --install-autostart` and `--remove-autostart` (hence `sesa daemon install`/`uninstall` and the MSI) write it too, so a removed task is not recreated by the GUI. `sesa daemon install` registers it again at any time. The GUI's own autostart is the switch in its settings.
- **Upgrade.** Run the newer MSI. It ends all running sesa programs of all users (accounts lock, MCP servers of running agents stop), replaces the files and registers the logon task again. `sesad` starts again with the next client or logon; restart agent sessions that used the MCP server. Downgrades are refused.
- **Uninstall** (Settings > Apps). It ends the running programs and removes the files, the `PATH` entry, the shortcuts and, for the user who uninstalls, the logon task and the GUI's `Run` entry. Other users remove theirs before (`sesa daemon uninstall`). Configuration and state stay; delete `%APPDATA%\sesa` and `%LOCALAPPDATA%\sesa` to remove them.

### sesad on macOS ([ADR 0048](adr/0048-macos-support.md))

macOS 13 or newer; not released yet. Installation, the CLI link, updates and uninstall: [install-macos.md](install-macos.md).

- **Autostart:** `sesa daemon install` (`sesad --install-autostart`) writes the launchd agent `~/Library/LaunchAgents/org.sesa.sesad.plist` (relay: `org.sesa.sesad-relay.plist`) and loads it; `sesa daemon start|restart` then go through `launchctl kickstart`. It refuses a `sesad` that runs from a disk image or a translocated copy. Log: `~/.local/state/sesa/sesad.log`; state: `launchctl print gui/$(id -u)/org.sesa.sesad`.
- **Paths:** configuration and state as on Linux (`~/.config/sesa`, `~/.local/state/sesa`); without `XDG_RUNTIME_DIR` the sockets are in `~/.local/state/sesa/run`.
- **GUI on demand:** only in an Aqua (graphical) session, with `open -g -a sesa.app --args --background`. A GUI that already runs but is not connected is not opened again (`sesad` logs "the GUI runs but is not connected" at debug level).
- **GUI trust:** `sesa-gui` next to `sesad`, in `/Applications/sesa.app` or `~/Applications/sesa.app` (or only `[approver] gui_path`), signed with the sesa certificate and the hardened runtime. `[approver] macos_gui_requirement` replaces the requirement for development builds and for CI test builds (test certificate, [release](release.md#macos-app-and-dmg)) (guarded: after editing `config.toml`, confirm the held change with `sesa config accept` or restart with `sesad --accept-config`; without a trusted GUI and with `cli = false` only the latter works).
- **Approvals and quick unlock:** `[approver] hello_confirm` asks for Touch ID; `[quick_unlock] method = "touch_id"` or `"pin"` (polkit, `fprint` and `hello` are refused). Touch ID needs Apple silicon or an Intel Mac with a built-in sensor. While Touch ID cannot be used for the moment (a MacBook with a closed lid, a lockout), `hello_confirm = "auto"` blocks approvals instead of letting them pass: open the lid.

## ssh-agent (P2.10)

Windows (named pipe, PowerShell syntax): [integration/ssh-agent.md](integration/ssh-agent.md#windows).

`sesad` can serve SSH keys from Vaultwarden over the OpenSSH agent protocol ([integration/ssh-agent.md](integration/ssh-agent.md), [ADR 0012](adr/0012-ssh-agent.md)).

```toml
[ssh_agent]
enabled = true                 # default false
# socket = "/run/user/1000/sesa/ssh-agent.sock"   # default: ssh-agent.sock next to sesad.sock
expose = "granted"             # "granted" | "all_in_scope" | "list"
# keys = ["deploy key"]        # only with expose = "list"
# known_hosts = ["/home/me/.ssh/known_hosts"]     # default ~/.ssh/known_hosts and /etc/ssh/ssh_known_hosts
```

- **Enable/disable:** edit `config.toml` and send `SIGHUP`, or `sesa ssh-agent enable|disable` (edits the file and reloads). The socket is created in the directory of `sesad.sock` (`$XDG_RUNTIME_DIR/sesa/`, directory 0700, socket 0600), removed on disable and on daemon stop. A path in `socket` replaces the default; a missing directory is created with mode 0700. Check with `sesa ssh-agent status`.
- **Shell:** `eval "$(sesa ssh-agent env)"` (works from the configuration alone, without a running daemon) or `export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/sesa/ssh-agent.sock"`. For one host: `IdentityAgent <socket>` in `~/.ssh/config`.
- **systemd user units and the desktop session:** `~/.config/environment.d/50-sesa-ssh.conf` with `SSH_AUTH_SOCK=%t/sesa/ssh-agent.sock`, or `systemctl --user set-environment SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/sesa/ssh-agent.sock` (affects units started afterwards).
- **git commit signing:** `git config gpg.format ssh`, `git config user.signingkey "key::<public key>"` (or `gpg.ssh.defaultKeyCommand "ssh-add -L"`); every commit needs a grant or an approval for the key (namespace `git`).
- **Conflicts:** another agent that already exports `SSH_AUTH_SOCK` (gnome-keyring, a running `ssh-agent`, gpg-agent) wins until the variable is overridden; sesa never touches `~/.ssh`.
- **Approvals:** the ssh client waits for the decision up to `[policy] approval_timeout_secs` (default 120 s); with no approver connected `sesa-gui` is started on demand like for any pending approval. When an ssh client asks for a key of a locked account, `sesad` emits an unlock notice (at most once per minute and account) and starts the GUI the same way.
- **First key:** with `expose = "granted"` a key is listed only after a grant exists: create one with `sesa grants add --agent "ssh client" --item <key item> --map SSH_SIGN=ssh.sign` or switch to `list`/`all_in_scope` for the first approval.
- **Troubleshooting:** see the table in [integration/ssh-agent.md](integration/ssh-agent.md#troubleshooting); audit entries are `ssh_sign` (`sesa log`).
- **Build notes:** new dependencies `ssh-key`, `rsa`, `hmac`, `sha1`; the root `Cargo.toml` raises the optimization level of `crypto-bigint`, `crypto-primes` and `rsa` in `[profile.dev.package.*]` because RSA key generation in the tests is far too slow unoptimised.

## Credential helpers (C2)

On Windows the MSI installs both helpers as `.exe` in `%ProgramFiles%\sesa`.

`scripts/install.sh` also creates the symlinks `~/bin/docker-credential-sesa` and `~/bin/git-credential-sesa` pointing to `sesa`. docker and git find them only through `PATH`, so `~/bin` must be on the `PATH` of the processes that run docker/git, including non-interactive agent shells. Configure the tools with `sesa docker setup` and `sesa git setup`; options in `[credential_helpers]` ([integration/credential-helpers.md](integration/credential-helpers.md), [ADR 0017](adr/0017-credential-helpers.md)).

## Sharing through Bitwarden Sends (P2.12)

Agents can ask to share a secret with a third party through a Send ([ADR 0015](adr/0015-share-via-send.md)). The feature is **off by default**.

```toml
[send]
allowed = true          # default false: must be enabled
max_expiry = "7d"       # default 7d, valid 1m..30d; longer requests are clamped
max_access_count = 10   # cap for the maximum access count (default 10, valid 1..100)
url_to_agent = false    # default false: the URL goes only to the approver
```

- **Defaults of a request:** maximum access count 1, expiry 24 h, deletion date = expiry + 1 day, email hidden, no password. Requested values above `max_expiry` / `max_access_count` are clamped (also at decision time); zero values are errors. With `allowed = false` a request is denied with a message naming `[send] allowed` and audited as `access_denied`.
- **URL delivery:** `url_to_agent = false` means the agent only ever gets the Send id and the approver forwards the URL. With `true` the agent may ask for `deliver = agent` and then sees link and key (see the [threat model](security/threat-model.md#sharing-with-a-third-party-bitwarden-send-p212-adr-0015)); the approver can still downgrade.
- **Server side:** Vaultwarden must allow Sends: `SENDS_ALLOWED` (default `true`) and no organization policy "Disable Send" that applies to the account; otherwise creation fails with the server's error.
- **Audit:** `send_created` and `send_revoked` in `audit.jsonl` / `sesa log` (URL without the key fragment, never key, password or values).
- **Management:** `sesa sends list` shows the Sends created through sesa (item, agent, recipient hint, limits, access count, state `active|expired|exhausted|revoked|gone`); `sesa sends revoke <id>` deletes the Send on the server. The GUI has the same in the "Sends" section. The list is kept in `sesa.db` (no URL, key, password or values).
- Changes apply with `sesa daemon reload` (on Linux `SIGHUP` works too), like the rest of the configuration.

## Quick unlock, device login, keyring (P2.9)

- **Quick unlock** (`[quick_unlock]` in `config.toml`, `sesa quick-unlock enable|disable|status`, GUI Settings): `enabled`, `method = pin|polkit|fprint|hello|touch_id` (`hello`: Windows only, `touch_id`: macOS only; Touch ID keeps the key in the memory of `sesad`, so a daemon restart needs the full login), `lifetime_secs` (default 86400, counted from the last full unlock), `max_pin_attempts` (default 5). Runtime changes are stored in `<state dir>/quick-unlock.json` (0600; settings only, never keys) and layered over the config. PIN: 4 to 64 characters, Argon2id (m = 64 MiB, t = 3, p = 1, 16-byte random salt), key seals the user key with XChaCha20-Poly1305 (AAD = account id); a derivation takes about 0.2 s. Keys live in mlock'ed memory and are zeroized on drop. A new PIN is needed after a wipe or daemon restart (status: `needs a PIN`, set while unlocked).
- **polkit:** `pkcheck --action-id org.sesa.quick-unlock --process <pid>,<start-time>,<uid> --allow-user-interaction`. The subject is the calling process (the CLI or GUI behind the local connection, from `SO_PEERCRED`; start time from `/proc/<pid>/stat` field 22, refused if unreadable), not the daemon: as a systemd user service (`systemctl --user enable --now sesad.service`, linger) the daemon is in no active logind session and polkit would refuse at once (`allow_inactive = no`). Only a request without a local peer falls back to the daemon pid; remote approvers never reach polkit. A password prompt needs an authentication agent for the caller's session: on a desktop terminal the desktop agent answers; over ssh or without a desktop session the CLI starts `pkttyagent --process <own pid> --fallback --notify-fd 1` (package `polkitd`/`pkexec`; waits up to 5 s for it, stops it afterwards; override `SESA_PKTTYAGENT`) and the prompt appears in the terminal. Without any agent the error says so (`polkit could not ask for your password ...`) and the CLI does not retry; use the master password (`sesa login <account>`, `--method password`). A missing policy reads `the polkit policy org.sesa.quick-unlock is not installed`. Ship-only policy file: `assets/polkit/org.sesa.quick-unlock.policy`; the `sesa` Debian package installs it; otherwise install it yourself with `sudo install -m 0644 assets/polkit/org.sesa.quick-unlock.policy /usr/share/polkit-1/actions/` (sesa never does). **fprint:** `fprintd-verify` (fingerprints must be enrolled). Overrides: `SESA_PKCHECK`, `SESA_FPRINTD_VERIFY` (binary names/paths). The shipped policy asks for the user's own password (`auth_self`) in active, inactive and remote (ssh) sessions alike.
- **Login with device:** `unlock = ["password", "device"]` per account, `device_login_timeout_secs` (default 300) globally.
- **Keyring:** the remember token is stored in the Secret Service (service `sesa`, key `remember-token:<instance>:<account>`). Without a keyring (headless) it falls back to `devices/<account>.json` with a log warning; an existing file token is migrated and the file copy removed after a successful write. `SESA_KEYRING=off` forces the file (used by the e2e script).
- Token requests are logged (`token request`, grant type only) to make "no login needed" testable.

### Two-factor codes and expired sessions

- **When a sign-in (and with it a code) is needed.** Lock and unlock only need the master password (or quick unlock): the refresh token stays in the memory of `sesad`. An orderly restart keeps it for a short time (next point). A full sign-in happens after a reboot or a stop that lasted longer, after a crash or a killed process, without a keyring, and when the server refuses the refresh token.
- **Restart without a new sign-in ([ADR 0042](adr/0042-refresh-token-across-restarts.md)).** On `systemctl --user restart sesad`, `sesa daemon restart` (or `stop`) and other orderly stops, `sesad` puts the refresh token of each signed-in account into the OS keyring for `[daemon] restart_token_ttl` (default `15m`, `0` = off, at most `1h`, guarded). The next start reads and deletes it; the accounts are then `locked` instead of `logged out`, and unlocking needs no sign-in and no two-factor code. Vault keys are not kept. Without a keyring (headless, `SESA_KEYRING=off`) nothing is kept and the log says `refresh token not kept across the restart: no keyring`. There is no file fallback. On Windows, logoff, system shutdown and ending the logon task do not reach the daemon, so nothing is kept then.
- **Remember token.** After a TOTP sign-in sesa asks the server to remember the device and sends that token instead of a code at the next sign-in. It is kept in the keyring (file fallback, see above), dropped when the server rejects it or the account is removed from the configuration, and turned off per account with `remember_two_factor = false` in `[[account]]`. The log of `sesad` says `two-factor remember token stored`, or `the server returned no remember token` (the server has remembering disabled, for Vaultwarden `DISABLE_2FA_REMEMBER`). The same applies to SSO accounts with two-factor login in Vaultwarden: after the browser sign-in, sesa asks for the TOTP code (GUI dialog or terminal prompt) and repeats the token request. A second factor of the identity provider is asked in the browser; how often depends on its session settings. Only TOTP is supported as Vaultwarden two-factor method.
- **"session of account ... expired".** The server refused the refresh token (revoked device or sessions, changed password, expired SSO session). `sesa status` and the GUI show `session expired — sign in again` for the account; items already loaded stay readable until a lock, writes and sync fail. Run `sesa login <account>` or use **Sign in** in the GUI. Errors that are no refusal (server or proxy restarting: 404, 502, 503) keep the session and are retried.

## Approver presence, headless servers and test mode (S1a)

The CLI approver (`sesa decide`, `approve`, `grants`, `agents`, `login`, `status`, ...) needs a presence check on a terminal, the sesa GUI does not ([ADR 0023](adr/0023-approver-presence.md)). Settings in `[approver]` (see `docs/examples/config.toml`): `cli` (default true, on Windows false), `cli_presence` (`required` default, `off` = test mode), `cli_session` (default `10m`, `1m`..`8h`), `cli_session_idle` (default `5m`), `methods` (default `pin, password, polkit, fprint`; Windows has no polkit or fprint), `gui_path` (default `sesa-gui` next to `sesad`), `gui_allow_ld_env`, `macos_gui_requirement` (macOS only, [above](#sesad-on-macos-adr-0048)), `hello_confirm` (Windows and macOS: a Windows Hello or Touch ID check by `sesad` before every allowing decision, for the GUI and the CLI approver alike; if Hello or Touch ID stops working, edit `config.toml` and restart with `sesad --accept-config`; [ADR 0040](adr/0040-windows-11-support.md) point 12).

- **Pitfall (GUI treated as CLI approver):** the daemon trusts the GUI only if `sesa-gui` lies in the same directory as the running `sesad` (`gui_path` default). If `sesad` is started through a symlink whose target directory has no `sesa-gui` (e.g. `~/bin/sesad` -> `~/.local/bin/sesad`), the GUI counts as a CLI approver and approvals fail with `PresenceRequired`. Fix: start `/usr/bin/sesad` (Debian package, next to `/usr/bin/sesa-gui`) or set `[approver] gui_path`.
- **Desktop:** use the GUI; the CLI asks for the PIN or the master password once per terminal and period. `cli = false` makes the GUI the only approver.
- **Headless server (no GUI):** keep `cli = true`. Open the first session by `sesa login <account>` on the terminal (it asks for the master password anyway); with a quick-unlock PIN set, `sesa approver unlock` asks for the PIN. polkit and fingerprint need a running authentication agent and are normally not available there. Run the approver commands from that terminal; `sesa approver lock` when done. A cron job or script without a terminal cannot approve (by design). For a headless **hub**, admins unlock and approve from a desktop instead (`sesa --hub NAME unlock ACCOUNT`; SSO accounts included), see [Remote approvers](#remote-approvers-h1b).
- **Test and automation (e2e script, CI):** set `[approver] cli_presence = "off"`. The daemon logs a warning at start and reload, writes the audit event `approver_presence_off`, `sesa status` prints a warning and `sesa status --verbose` and the GUI status page show a CLI approver section; any process of the user holding `approver.key` can then approve. Never use it on a machine with agents and real secrets. `scripts/e2e-testenv.sh` uses it and checks that `required` refuses a non-terminal `sesa pending`/`sesa decide`.
- Presence methods that could not be verified on a headless host: polkit (`pkcheck` with `--allow-user-interaction` needs an agent) and fingerprint (`fprintd-verify`); the PIN and master password paths are covered by tests on pseudo terminals with the mock backend (the SDK password check needs the server: prelogin and sync).

## Vault sync (V1)

The daemon keeps an in-memory cache of each unlocked account. How it follows the server:

- **Live (normal):** a websocket to `/notifications/hub` delivers change notifications. `Changed` notifications are collected for 2 s and the items are then re-read one by one (`GET /api/ciphers/{id}`); more than 50 pending items are replaced by one full sync (`GET /api/sync`).
- **Polling (fallback):** while the hub is not connected for any reason (502/503/404 from a proxy, network down), the daemon asks `GET /api/accounts/revision-date` every `[sync] poll_interval` (default `5m`, `30s`..`1h`, not guarded, needs a daemon restart) and does a full sync only when the revision is newer than the one of the last full sync. After a hub (re)connect the same cheap check runs once instead of an unconditional full sync.
- **Hub retries:** a failed websocket handshake (limit 30 s) is retried after 1 s, 2 s, 4 s, ... up to 5 minutes, then every 5 minutes for as long as the account stays unlocked. If the server still answers `404` on the hub path once the delay has reached 5 minutes, it is taken to have no notification hub and is asked only hourly (a single 404 is not enough: proxies answer it while the server restarts). The first failure is logged as `WARN notification hub error ...`, repeats of the same error at debug level, and `notification hub connected again after N failures` (info) when it recovers.
- **Load protection:** at most one full sync per account runs at a time (callers wait for the running one). Automatic full syncs are at least 60 s apart; further requests inside that window are coalesced into one run at its end. the GUI Refresh button stays immediate (still one at a time). A failed single-item refresh (5xx, 429, network) never triggers a full sync: the item stays queued and is retried after 30 s, 1 m, 2 m, 4 m, then every 5 m (longer if the server sends `Retry-After`); a vanished item (404) is removed from the cache; other errors (for example decryption) request one coalesced full sync. `GET` requests answered with 502/503/504 are retried twice (`Retry-After` or 1 s, 2 s); writes are never retried automatically.
- The grant mirror (and its stale-cache confirmation read) was removed with ADR 0039; sesa writes nothing about grants to the vault.

**When live updates stay off.** Only where an attempt cannot succeed: the account is locked or signed out (also after the server sent its log-out notification), or the server refused the refresh token (`session expired`). The next unlock or sign-in starts them again at once. There is no setting that switches them off.

**Reconnect now.** `sesa reconnect [ACCOUNT]` (all accounts without an argument; `--hub NAME` for a hub running 0.4.1 or newer) or **Reconnect** on the GUI Status page skips the wait and restarts the retry schedule. It never unlocks anything: a locked account answers `locked`. After a suspend the pending wait may run longer than announced; reconnect cuts it short.

**Reverse proxy:** the proxy in front of Vaultwarden must pass websocket upgrades for `/notifications/hub` (nginx: `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";` and `proxy_http_version 1.1;`; Caddy and Traefik do it by default). Without it the daemon works, but only notices changes at the poll interval, so a revocation made in the vault can take up to `poll_interval` (default 5 minutes) to arrive.

**Seeing the mode:** `sesa status` adds a line `live updates (<account>): reconnecting, next attempt in 3 min (`sesa reconnect`)` for an unlocked account that is waiting. `sesa status --verbose` shows the state in the `NOTIFICATIONS` column (`connected`, `reconnecting, next attempt in …`, `unavailable: server has no notification hub, …`, `off: locked` / `signed out` / `session expired`) and prints per unlocked account `sync (<account>): live updates` or `live updates unavailable (<reason>), polling every 5m`, the age of the last revision check and the counters since unlock (`full syncs`, `item refreshes`, `server errors`, `hub failures`); A sync error (`last error (<account>): …`) is current only until the next successful full sync, item refresh or revision check; a successful websocket connect clears the live-updates error (`hub_error`, `hub_failures` back to 0). A resolved error is kept as history for one hour: `recovered HH:MM (5 min ago) after (<account>): …` in `sesa status --verbose`, `recovered_error` / `recovered_at` in the JSON (absent when there is none). A reset of an established websocket is not a sync error any more; it only sets `hub_error` until the reconnect. `sesa status --json` has `sync_mode` (`live`, `polling`, `off`), `last_revision_check`, `full_syncs`, `item_refreshes`, `server_errors`, `hub_failures`, `hub_error`, `poll_interval_secs`, `notifications_reason` (`locked`, `signed_out`, `session_expired`, `no_hub`; absent otherwise) and `next_retry_at` per account (the short `sesa status --json` has them as `live_updates{state, reason, next_retry_at}`). The GUI Status page shows the same under the account row. Monitoring: alert on `sync_mode == "polling"` for longer than expected or on a growing `server_errors`.

## MCP exec timeouts (T1)

`run_with_secrets` kills the command's process group (SIGKILL) when its timeout expires and returns `timed out` with the masked partial output. The timeout comes from the agent's `timeout_secs`; two settings bound it:

- `[mcp] max_exec_timeout` (default `15m`, `1s`..`24h`): the longest timeout an agent may request. Larger values are clamped and the result text says `timeout clamped to N s by [mcp] max_exec_timeout`. There is no unlimited value: `0`, `never` and `unlimited` are rejected with an error. Raising it is a guarded change (S1b, key `mcp.max_exec_timeout`): it is held until an approver confirms it; lowering applies at once.
- `[mcp] default_exec_timeout` (default `2m`, `1s`..`24h`, at most `max_exec_timeout`): used when the agent passes no `timeout_secs`. Not guarded; if a held maximum ends up below it, the default follows the maximum.

`timeout_secs` of `0` or below is refused. The daemon sends both effective values (after the guard) in the hello reply to MCP clients (`ServerHello.mcp_exec`, additive field); `sesa mcp` shows them in the `run_with_secrets` schema (`maximum`) and description ("default 120, max 900 on this machine") and falls back to 120/900 with an older daemon. The values are read when the MCP server connects to the daemon; a changed setting reaches a running MCP server when it reconnects (agent restart or daemon restart). Both keys are editable with `sesa config set mcp.max_exec_timeout 1h` and in the GUI Settings page.

## Review by a local model (R2, [ADR 0037](adr/0037-request-review.md))

Optional second opinion on approval requests: the daemon asks a local OpenAI-compatible model whether the reason fits the command and the requested data, and shows its answer as advisory findings ("source: local model") next to the rule findings. Off by default.

1. Run a local model server, for example Ollama: `ollama pull qwen2.5:7b` (any instruct model that can answer in JSON; small models make more mistakes).
2. Enable it in `config.toml` and reload (`sesa daemon reload`):

   ```toml
   [review.llm]
   enabled = true
   model = "qwen2.5:7b"
   # endpoint = "http://127.0.0.1:11434/v1"   # default (Ollama); vLLM and llama.cpp server use /v1 as well
   # timeout = "20s"                          # 1s..120s
   # api_key_file = "/home/me/.config/sesa/llm-key"  # bearer token, 0600/0400, owned by you (Windows: owner-only ACL)
   # proxy = "socks5h://127.0.0.1:1080"   # optional SOCKS5 proxy to reach the model (e.g. `ssh -D 1080 llm-host`)
   # auto_deny = "high"                       # optional, see below
   # language = "English"                     # language of the review text (e.g. "Deutsch"); one or two ASCII words, otherwise English
   # deep_model = "a-larger-model"            # optional: model of the on-demand "Deep review"
   # deep_timeout = "60s"                     # 1s..120s, for the deep review
   ```

   Or with the CLI, model first (enabling without a model is refused): `sesa config set review.llm.model qwen2.5:7b`, then `sesa config set review.llm.enabled true`.
3. A request is shown at once with "Local model is reviewing..." (GUI) or `[local model reviewing]` (`sesa pending`); the findings arrive in the GUI window and on the Approvals page without reloading. A failed review (timeout, connection, HTTP error, unusable answer) shows the info finding `llm_review_failed` with the reason. The audit log has `review_llm` events with finding codes only.

- **What is sent:** agent name, reason, command, item name, item hosts, requested field names and variable names, access mode, rule finding codes, and the daemon's context (project directory, agent kind, and for an `ssh_exec` the target facts from the daemon's own announcement of that execution: host, user, port, login kind, the direction of an `scp-up`/`scp-down` transfer, first contact, the host's OS name; without an announcement nothing about the target is claimed). Never values, notes, TOTP or attachments. Keep the endpoint on the machine (loopback) or use https; the daemon warns about plain http to another host. It does not follow redirects and ignores proxy variables.
- **Specific review (R3):** the model is asked for a summary of what the command concretely does (hosts, paths, programs, where each secret goes), whether it fits the stated reason (`match` / `partial` / `mismatch` with a reason), findings that each quote the exact piece of the request they are about, and an optional narrower command or field set. The daemon checks every quote against the request text (case-sensitive, whitespace normalised) and drops findings whose quote is not in it (the UIs say how many); findings without a quote are kept and marked "no quoted evidence". The model also gets a trusted `context` written by the daemon: project directory of the agent, agent kind, the item's hosts from the vault and, for ssh strings, the target host with login kind (vault key / password / local agent), first contact and the host's OS from the inventory. The text is in `[review.llm] language` (default English). Still never values.
- **Deep review (R3):** with `deep_model` set (same endpoint, e.g. a larger model; unset = no button) the GUI shows a **Deep review** button in the review box and `sesa approve` offers `[v] deep review`. It runs the same review with the deep model and `deep_timeout` and a prompt that allows a longer analysis; the result appears below the quick review ("Deep review (model)") and stays when the quick review is there. One deep review per request at a time; it never denies automatically; audit kind `review_llm_deep` (finding codes and model name only). Remote approvers on a hub can ask for it too.
- **`auto_deny = "high"`:** a request is denied automatically (`denied by request review (<codes>)`, audit approver `request-review`) when any finding of the rules or the model has severity high. It never approves anything. Use it only if you accept that a false `high` finding blocks a request; setting it back to `off` and changing `endpoint` / `api_key_file` (and enabling with a non-loopback endpoint) need a confirmation (guard).
- **Mixed versions:** the update arrives as the event `approval_updated`, sent only to clients that announced the feature in their hello; older clients (0.2.4) are not disconnected, they just do not get the update and show the state at render time.

## Guarded configuration changes (S1b)

`sesad` holds changes of `config.toml` that make a security setting weaker until an approver confirms them ([ADR 0024](adr/0024-guarded-configuration-changes.md)); stricter changes and unrelated settings apply on a reload as before. The accepted values are kept in `<state dir>/config-accepted.toml` (0600, written by the daemon; do not edit it).

- **What is guarded:** the weakening direction of `[policy]`, `[approver]`, `[quick_unlock]`, `[lock]`, `[review] rules`, `[review.llm]` (switching it off, `auto_deny` high -> off, a changed `endpoint`, `api_key_file` or `proxy` while enabled, or, also while it is off, a new non-loopback endpoint, any proxy or any key file; enabling it when the result has a non-loopback endpoint, a proxy or a key file), `[send]`, `[ssh_agent]`, `[credential_helpers]`, `[limits]`, `[mcp] max_exec_timeout`, `[relay]`, `[ssh_forward]`, the URL, SSO flag and account data of existing servers and accounts, and `[paths]`. The list is in the ADR; `docs/examples/config.toml` marks the settings.
- **Seeing it:** the GUI shows a banner "Configuration change waiting for confirmation" on every page, a card with the accepted and requested values on the Status page, an OS notification and a tray badge. `sesa status` warns, `sesa config pending` prints the table, the daemon log has a `weakens guarded settings` warning and the audit log `config_change_held`. After `sesa daemon reload` (SIGHUP) check `sesa config pending`.
- **Deciding:** GUI buttons Accept (second click confirms) / Reject, or `sesa config accept [--yes]` / `sesa config reject` (presence session, ADR 0023). A reject dismisses the change until the file changes again. If the file changed after the daemon recorded the change, accept answers `conflict`: reload and decide again.
- **First start and upgrades:** on the first start (no snapshot, no `sesa.db`, no `approver.key`) the file is accepted as it is. After an upgrade from a version without the guard there is no snapshot: the defaults are the baseline, so settings that are weaker than the defaults (for example `cli_presence = "off"` or `allow_reveal = true`) are held at the first start and need one confirmation in the GUI.
- **Test and emergency mode:** `sesad --accept-config` accepts the file at start. The log has a warning, the audit log `config_accepted reason=start_flag`, `sesa status --verbose` and the GUI status page show it until the next normal start. The e2e script uses it after checking that required -> off is held.
- **Settings editors** (instead of `SIGHUP`, Windows and newer daemons use the `reload_config` request): a client that writes `config.toml` can compute the hash (`sesa_core::config_guard::hash_bytes` over the file bytes), send SIGHUP, read the change with `config_pending` and send `config_decide { hash, accept }` after the user confirmed.
- **Settings editors (G1, [ADR 0025](adr/0025-settings-editor-schema.md)):** the GUI Settings page edits every setting of `config.toml` and follows exactly this flow (write, SIGHUP, confirm dialog, `config_decide`); `sesa config get|set|unset KEY [VALUE]` does the same from a terminal (a held change then needs `sesa config accept` or the GUI). Both keep comments, order and the file mode, validate before writing and write nothing on an error. A setting that is removed (`unset`, GUI **Reset**) falls back to its default; removing a guarded setting can weaken it (for example `policy.require_reason` is `true` by default, so unsetting `require_reason = false` is stricter and unsetting `allow_unlimited = false` is not) and is held like any other change.

## Moving to another host (E1)

`sesa export` and `sesa import` move the settings, not the secrets ([ADR 0034](adr/0034-settings-export-import.md)): servers, accounts without login data and the settings of `config.toml`. Agents, grants, pairings, tokens, relay keys, keyring entries, device ids, master passwords, the state database, the audit log and the inbox stay behind.

```bash
# old host
sesa export -o sesa-settings.toml            # add --include-host-specific for paths and sockets (rarely wanted)
# copy the file (it holds no secrets, but it names your servers and e-mail addresses)
# new host
sesa import sesa-settings.toml --dry-run     # preview: added / changed / unchanged / skipped per entry
sesa import sesa-settings.toml               # asks; --yes without a terminal
sesa login <account>                         # once per imported account
sesa pair ...                                # agents and relays are paired anew (sesa remote add, sesa mcp --agent auto)
```

- **Merge:** servers and accounts that exist here with another definition are skipped (`--overwrite` replaces them); settings of the file replace local values (the preview shows old -> new); keys that the file does not contain stay as they are. An export only holds settings that the file sets explicitly, so the target's defaults apply for the rest.
- **Host-specific:** `paths.*`, `ssh_agent.socket|known_hosts`, `vault_api.socket|tcp`, `approver.gui_path`, `approver.macos_gui_requirement`, `containers.runtime_cli` and the relay section of relay hosts (`relay.shared_max_grant` is a desktop policy and is exported) are not exported and are skipped on import unless `--include-host-specific`.
- **Safety:** the file is validated as a whole before anything is written; the old `config.toml` is saved as `config.toml.bak-<UTC timestamp>` (0600) next to it; the write is atomic and keeps comments and the file mode. The guard of [ADR 0024](adr/0024-guarded-configuration-changes.md) applies unchanged: a weaker guarded setting (or a new server URL) is held by the daemon until `sesa config accept` or the GUI confirm dialog; the preview lists what will be held. Without a running daemon the file is written and `sesad` applies it (and holds weakenings) when it starts.
- **Format:** TOML, header comment, `[sesa_export] format = 1`. A file with another format version or with keys that this sesa does not know is refused (`--ignore-unknown` skips unknown keys).
- GUI: Settings page, **Export...** and **Import...** (see [gui.md](gui.md#settings)).

## Status and monitoring (G2)

`sesa status --verbose` (or the **Status** page of the GUI, refreshed every 5 s) shows the daemon (version, uptime), accounts (state, last sync, live notifications connection, last sync error), relays, active agents, counters for 1 h / 24 h / 7 d and the endpoints. For monitoring use the JSON form:

```sh
sesa status --json --window 1h | jq '{unlocked: [.accounts[] | select(.status == "unlocked") | .account],
  stale: [.accounts[] | select(.status == "unlocked" and .notifications != "connected") | .account],
  errors: [.accounts[] | select(.last_error != null) | .last_error],
  denied: .counters.problems.denied, bypass: .counters.problems.relay_bypass_rejected}'
```

In PowerShell use `sesa status --json | ConvertFrom-Json`. The command needs the approver key (same user) and exits 4 when the daemon is not running. Useful checks: an unlocked account with `notifications != "connected"` for longer than a few minutes (no live updates, revocations in the vault are only noticed at the next sync); `counters.problems.relay_bypass_rejected > 0` (something tried to use the forwarded socket without a relay); `sesa doctor` reporting `daemon.grants` (invalid or unsigned grant rows, unavailable signing key, unexpected key items); `endpoints.pending_approvals` staying above 0 (nobody approving). The counters come from the audit log (`audit.jsonl`, last 7 days) and survive daemon restarts; connection data (open connections, relay last seen) restarts empty. Details and field list: [interfaces.md](design/interfaces.md#status-report-g2-additive-protocol-stays-v2).

## Signed grant store (G1, [ADR 0039](adr/0039-signed-local-grant-store.md))

- **What it is.** Grants live in `sesa.db`, each row signed with HMAC-SHA256. The key of an account is the hidden field `grant_key` of the secure note `sesa grant signing key` in the folder `sesa` of that account's personal vault (created by sesa at the first unlock; do not edit or delete it; agents cannot see it). Several accounts have one key each. Several computers of one user share it.
- **Rows that do not verify** (edited file, unknown key, lost key item) are never served; each is audited once as `grant_signature_invalid`, counted in `sesa status` / the GUI status page and listed by `sesa doctor` (`daemon.grants`). Fix: approve the access again. Grants of a locked account are not listed until it is unlocked.
- **Key item cannot be created** (the account cannot create personal items, offline at the first unlock): that account's grants are not served, `unavailable` in status, retried at the next unlock and by the sweeper with an exponential pause (30 s, 1 min, 2 min, ... at most 1 h). If the account has no right to create personal items (`Forbidden`), nothing is retried before the next unlock. The same backoff protects the vault when the revocation list cannot be written.
- **Upgrade migration (once).** The first unlock of an account after the upgrade from 0.2.18 or older. On the **first computer to upgrade** (the one that creates the key item) sesa signs the existing grants (trust on upgrade) and starts a background cleanup (the unlock does not wait for it): it applies a revocation that someone made in Vaultwarden (`status: revoked` in a mirror field), writes `grants-backup-<date>.json` into the state directory (0600, no secret values, once), then removes **only the mirror fields of this machine's grants** from the vault items (one update per item, 250 ms apart; fields of grants unknown here belong to other computers still on an older version and stay). The grants are served whatever the cleanup does; it is retried at the next unlocks, **at most three attempts in total**, then it is marked done and the leftover fields are counted in the audit entry `grant_store_migrated`. Progress and completion are recorded in the local store (`grant_store_v2:<account>`, `grant_store_v2_cleaned:<account>`, `..._cleanup_tries`) and with a marker on the key item; **after it completed no migration code reads or writes the vault again**, on any later unlock; the periodic sweep never starts it. A fresh install (database created by this version) never migrates and never touches existing `agent_*` fields.
- **Second computer after an upgrade.** If the key item exists already, this computer's old (unsigned) grants are not signed automatically: they stay unserved and are listed in `sesa status` / `sesa doctor` / the GUI. The same applies after the key item was lost (deleted, moved, folder renamed) on a machine that knew one: a new key item is created but unsigned rows are not signed over. Run **`sesa grants adopt`** once, review the list (agent with id, project, creation date and how it authenticates, the item name **as the vault reports it**, fields, kind, output mode, command pattern, bindings, expiry, a digest per row) and confirm; a row that changed between the list and your confirmation is refused (run the command again). `--yes` only skips the question. Rows you do not recognize: `sesa grants purge-invalid`.
- **Revocation list.** A revoke or a narrowing of a grant writes one entry (`<grant id>:<min rev>:<prune after>`) to the hidden fields `grant_revoked_1..N` of the key item (compact, at most 2500 characters each, written in one item update), right away in the background (one vault write). Failures are retried after 30 s, 1 min, 2 min, ... up to 1 h; the entry is effective in memory meanwhile, but until the write succeeded it exists only in the local database (not authenticated): each failed attempt is audited as `grant_revoked_flush_failed` and `sesa status` / the GUI show "N revocation(s) not yet written to the vault". Every approver change queues an entry; `sesa revoke <id>` of an unverifiable row bans that id. The flush merges on the freshest copy of the key item, so entries written by other computers are kept. At most 1000 entries; `grant_revoked_overflow` in the audit log means entries had to be dropped.
- **Purging.** `sesa grants purge-invalid [--account A]` deletes the rows that do not verify (tampered, unsigned, replayed, signer account removed). `sesa revoke <id>` of an unverifiable row deletes it and says so; for a locked account it asks you to unlock first.
- **Unexpected key items.** Items with the name `sesa grant signing key` other than the oldest personal secure note in the folder `sesa` are ignored and shown as "unexpected signing key items" (status, doctor, audit). Delete them in a vault client after finding out who created them; agents cannot create items with this name.
- **Rotation.** `sesa grants rekey [--account A]` (GUI: Status page). New key, all grants signed again in one transaction, vault updated crash-safe (an interrupted rotation is finished at the next unlock). The previous key stays in the key item for your other computers (they sign their grants with the new key at their next unlock); `sesa grants rekey --drop-previous` removes it afterwards.
- **`[mirror]`** is deprecated: still accepted, ignored, the daemon logs a warning. Delete the section.
- **Revocation** is done in the GUI or with `sesa revoke`; deleting a vault item still revokes its grants.

## Remote relay (P3.1)

Relay mode runs on a remote host and forwards agent connections to the laptop daemon over an SSH-forwarded socket; setup and troubleshooting: [integration/remote-ssh.md](integration/remote-ssh.md), design: [ADR 0016](adr/0016-ssh-relay.md), [ADR 0018](adr/0018-multi-desktop-relay-and-trust.md).

- **Start.** Put `[relay]` in the remote `config.toml` ([example](examples/config.toml)); the `sesa` CLI then autostarts `sesad --relay` (same switches as the daemon autostart, log `<state dir>/sesad.log`). Alternatively a systemd user unit with `ExecStart=sesad --relay`, `Restart=on-failure` and `RuntimeDirectory=sesa` (example in the guide). Check with `sesa relay status`.
- **State.** Only `<config dir>/relays/<desktop id>.key` (one per desktop, 0600; a legacy `relay.key` is moved on first use) and the config; no vault, no database. Local socket `$XDG_RUNTIME_DIR/sesa/sesad.sock`; forwards: `upstream-*.sock` in the forward directory `/tmp/sesa-<user>` (0700, created by the relay; `[relay] forward_dir`), plus the legacy single `upstream.sock`. The laptop keeps a stable desktop id in `<state dir>/desktop-id`.
- **Forward.** The laptop opens `ssh -R '/tmp/sesa-%r/upstream-%C.sock:<laptop sesad.sock>'` (no remote UID needed); the remote sshd needs `StreamLocalBindUnlink yes` (stale socket) and `AllowStreamLocalForwarding yes` (default). Without an active forward agents get `no upstream (ssh session with RemoteForward not active)`; work resumes with the next connection once the forward is back.
- **Revocation.** On the laptop `sesa agents remove <relay id>`; new connections of that relay are refused. Other desktops of the same account are not affected.
- **Trust level.** `shared` (default for new pairings) limits requests through the relay to once/short grants bound to the relay host (`[relay] shared_max_grant` on the laptop, default 15m); `personal` = as before. Legacy pairings show `personal (legacy)`; switch with `sesa agents set <relay> --relay-trust shared`. Changes are audited as `relay_trust_changed`.
- **Key rotation.** On the remote host, in the SSH session of that desktop, `sesa relay pair --force` (replaces only this desktop's key), approve on the laptop (compare the fingerprint), then remove the old relay record on the laptop.
- **Versions.** Keep `sesad` on both sides at the same version (the CLI warns about a different daemon version only for a local daemon).

### CI runner hosts: jobs sockets (H4b)

`[relay] jobs_socket`, `jobs_vault_socket`, `jobs_socket_group`, `jobs_socket_mode` (relay-only, guarded; [ADR 0030](adr/0030-gitlab-runner-gateways.md), [guide](integration/gitlab-runner.md)) open extra sockets for job containers in their own directory; they accept OIDC job tokens only. The log line `sesad relay started` lists the open jobs sockets; `jobs sockets stay closed` / `cannot open the jobs socket` name the cause (group missing, relay user not a member, same directory as the normal sockets). `sesa integrate gitlab-runner` prepares the runner `config.toml`. The container id of a job (from `/proc/<pid>/cgroup`) and "via the jobs socket" appear in the approval and as `container=` in the audit caller text.

## Hub (H1a)

A hub is a headless `sesad --hub` with outbound `ssh -R` tunnels to its gateways and **no inbound port** ([ADR 0027](adr/0027-hub-mode-outbound-tunnels.md), guide [integration/hub.md](integration/hub.md)). Units: `contrib/systemd/sesad-hub.service` (system, user `sesa-hub`, `StateDirectory`, `RuntimeDirectory`, `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome=read-only`, `LimitCORE=0`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; `MemoryDenyWriteExecute` not set, not verified) and `contrib/systemd/sesad-hub.user.service`.

- **Unlock.** The hub starts locked; unlock it at its terminal (`sesa login <account>`, `sesa unlock`), approvals there (`sesa approve`, `sesa decide`) under the presence rules of ADR 0023. After a reboot someone must unlock it (remote unlock from an approver desktop: see below; TPM/systemd-creds quick unlock is backlog).
- **Tunnels.** `sesa hub status` / `sesa status --verbose`; `sesa hub tunnel restart <name>`; audit `hub_tunnel_up|down|failed`; back-off 1 s to 5 min with jitter, reset after a minute up. State files in `<state dir>/hub/` (`ssh_config`, `known_hosts`, `id_ed25519`, `gateways.json`).
- **Reload and guard.** `systemctl reload sesad-hub` (SIGHUP) re-reads the configuration; an added or changed `[[hub.gateway]]` (or another destination, option, forward directory, trust level) is held until `sesa config accept`; removing a gateway stops its tunnel at once.
- **Host keys.** `sesa hub gateway add` stores the confirmed host keys; a changed key makes the tunnel fail with `Host key verification failed` (never trusted automatically).

## Remote approvers (H1b)

**Setting up a desktop hub (U3):** on the office PC, `sesa hub setup --desktop` does the local steps in one go (`[hub] desktop = true`, `systemctl --user enable` and restart of `sesad.service`, lingering check) and prints the attach command for the other computer; `--dry-run` shows the steps first, a restart of a running daemon asks first (it locks all accounts; `--yes` skips the question). It never runs sudo (`sudo loginctl enable-linger <user>` is printed) and does not install the unit file itself (a package or `contrib/systemd/sesad.service`). Afterwards `sesa doctor` shows the hub-side state.

**Attaching the other computer (U2):** on the laptop, `sesa hub attach NAME --ssh DEST --enroll` attaches and enrolls in one terminal (it replaces copying the public key; manual way in [integration/hub.md](integration/hub.md#office-pc-with-remote-approval-from-the-laptop-adr-0036)). **Locked hub** (office PC after screen lock or restart): GUI Status, section of the hub, **Unlock all**; CLI `sesa --hub NAME unlock ACCOUNT`. **After upgrading the GUI** the running window shows "A new version of sesa-gui is installed": press **Restart**.

**Hub features on a desktop** ([ADR 0036](adr/0036-remote-approvers-on-a-desktop.md)): `[hub] desktop = true` keeps the normal desktop daemon (GUI launcher, screen-lock and suspend locking) and runs the approver socket, notifications and gateways of `[hub]` next to it; without it `[hub]` is headless, and `sesad --hub` is always headless. The mode is read when the daemon starts: after changing it run `sesa daemon restart`. `desktop` true -> false is a guarded change (held until `sesa config accept` at the machine itself, a remote approver cannot accept it). `sesa hub status` shows "mode: desktop with remote approvers"; a remote approver with `can_unlock` may also use the inbox; how-to in [integration/hub.md](integration/hub.md#office-pc-with-remote-approval-from-the-laptop-adr-0036).

Admins approve and unlock the hub from their desktops ([ADR 0028](adr/0028-remote-approvers-for-the-hub.md), guide [integration/hub.md](integration/hub.md#remote-approvers-h1b)). Hub side: `approver.sock` (0600; with `[hub] approver_group` 0660 in a directory the group can traverse: tmpfiles.d line in `contrib/systemd/sesad-hub.service`'s comment creates `/run/sesa-approvers`), enrollment `sesa hub approver add|list|remove` (guarded: `sesa config accept` at the hub terminal), `sesa hub status` lists approvers and their live connections. Desktop side: `sesa hub attach|detach|targets`, the key is an SSH key item in the vault (`sesa hub approver (<desktop id>)`, only in memory while the vault is unlocked; `<state dir>/hub-approver.ref` holds the item id and the public key; an old `hub-approver.key` is imported and deleted; back up your vault, or re-enroll after losing the item), the attach records in `<state dir>/hubs.json`, the forwards in `<runtime dir>/sesa/hubs/`. **After a reboot** an admin unlocks the hub remotely (`sesa --hub NAME login <account>` or Unlock in the GUI Status page's hub section) when his approver has `can_unlock`. Hub accounts should use `auth = password` (+ TOTP) or an API key with master password; SSO needs a forward of the hub's `localhost:8065` during the login. **Revoking an admin:** `sesa hub approver remove <name>` on the hub (effective within seconds, audited). **Notifications:** `[hub.notify]` (ntfy/webhook, https, bearer token from a file, `detail = minimal`); failures are audited as `hub_notify_failed` (channel and error, no URL). Audit: `remote_approver_connected|refused|action`, `hub_notify_sent|failed`, and `approver=<name>` on every event caused by a remote approver; desktops audit `hub_attached|detached` and `hub_approver_key_stored|migrated`.

- SSO login of a hub account hangs or fails with "cannot listen on 127.0.0.1:\<port>": another process (an earlier attempt, an old `ssh -L 8065:...`) holds the port on the desktop; stop it and retry. Closing the dialog / Ctrl-C cancels the hub's wait; a login that was abandoned on an older hub holds the account's login lock for up to 5 minutes (restart `sesad` on the hub to clear it).

## Vault-compatible API (H4a)

`[vault_api] enabled = true` starts the socket `vault.sock` next to the daemon socket (0600, directory 0700); `sesa vault status` prints it and `sesa status --verbose` / the GUI Status page show enabled, listening, TCP (with a warning), active tokens and reads. TCP on `127.0.0.1` only through `[vault_api] tcp` (not loopback = refused at load). Token lifetime `token_ttl` (default 1h, 1m..24h). On a relay host `[relay] vault_api = true` serves the socket and forwards to the desktop (which needs `enabled = true`); without a desktop the relay answers HTTP 503 `{"errors":[...]}`. The four `[vault_api]` keys and `[relay] vault_api` are guarded settings (ADR 0024). Tokens are in memory only (a daemon restart invalidates them), at most 16 per agent. Audit kind `vault_api_read` (outcome, path, no values). Test: `cargo test -p sesad --test vault_api`, e2e section "vault api" (curl through the socket, relay read, `sesa integrate terraform`). Details: [integration/vault-api.md](integration/vault-api.md).
