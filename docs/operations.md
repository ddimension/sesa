# Operations: build, cache, cleanup, installation

All paths are configurable via `SESA_RELEASE_ROOT` (default `/vol/release/sesa`). There is no `target/` in the project folder.

## Environment (`scripts/env.sh`)

Sets `SESA_RELEASE_ROOT`, `CARGO_TARGET_DIR=$SESA_RELEASE_ROOT/cache/target`, `SCCACHE_DIR=.../cache/sccache`, the pnpm store `.../cache/pnpm-store`, and creates the directories. `RUSTC_WRAPPER=sccache` only if `sccache` is installed. The global Cargo registry (`~/.cargo/registry`) is shared.

## Build (`scripts/build.sh [--release|--debug] [--ci]`)

1. Version from `Cargo.toml` (`workspace.package.version`), plus `+<git short hash>` if a commit exists.
2. `cargo build --workspace` (default: `--release`).
3. Copies `sesa` and `sesad` to `$SESA_RELEASE_ROOT/<version>/<platform>/` (platform from `uname`, e.g. `linux-x86_64`), writes `SHA256SUMS`.
4. Sets the `latest` symlink atomically (`ln -sfn` to a temporary name, then `mv -T`).
5. Calls `scripts/clean.sh`.

`--ci`: no colors/progress, last line on stdout `{"status":"ok","version":"...","path":"..."}`, errors with a non-zero exit code. Interactive: colored messages on stderr.

## Cleanup (`scripts/clean.sh [--all [--yes]]`)

- Deletes `incremental/` in the target cache.
- `cargo sweep --time 14` if `cargo-sweep` is available.
- Keeps the last `${SESA_KEEP_VERSIONS:-5}` version folders; never `cache`, never the target of `latest`.
- `--all`: additionally deletes the entire cache, with a confirmation prompt unless `--yes`.

## Installation (`scripts/install.sh [--ci]`)

Copies `sesa` and `sesad` from `$SESA_RELEASE_ROOT/latest/<platform>/` atomically to `~/bin` (temporary file `.name.tmp.$$`, `chmod 755`, `mv -f`). If `sesad` is running (`pgrep -u "$USER" -x sesad`), only a notice is printed; restart via systemd --user follows later. `sesa-gui` follows with the GUI.

## Quality checks

```bash
source scripts/env.sh
cargo build && cargo test && cargo clippy -- -D warnings && cargo fmt --check
```

Open: `cargo-deny`, `cargo-about`, `cargo audit` (not installed, phase 0).

## Running the daemon (`sesad`)

```
sesad [--config PATH] [--state-dir DIR] [--socket PATH] [--mock] [--foreground]
```

- `--config`: default `$XDG_CONFIG_HOME/sesa/config.toml`; a missing file means no accounts (with `--mock`: one built-in mock account `mock`).
- `--state-dir`, `--socket`: override `[paths]` and the XDG defaults (`$XDG_STATE_HOME/sesa/`, `$XDG_RUNTIME_DIR/sesa/sesad.sock`).
- `--mock`: in-memory mock backend with demo items (`demo-login`, `org-item`, `readonly-item`; master password `mock-master-password`). Without `--mock`, `sesad` uses the real Vaultwarden backend (`SdkFactory` -> `sesa-backend-sdk`, cargo feature `sdk`, on by default); accounts start locked and are unlocked with `sesa login`.
- `--foreground`: the only mode in Phase 1 (accepted for forward compatibility). Log level via `RUST_LOG=error|warn|info|debug` (default `info`).
- Signals: `SIGTERM`/`SIGINT` lock all accounts, remove the socket and exit; `SIGHUP` reloads `config.toml`.

State directory (mode 0700):

| File | Content |
|---|---|
| `sesa.db` | SQLite: agents (token hash), grants, mirror state, metadata. No secret values. |
| `audit.jsonl` | append-only audit log, one JSON event per line (no values) |
| `devices/<account>.json` | written by the SDK backend (0600, dir 0700): stable device id and, after a TOTP login, the two-factor remember token (plain text, see the [threat model](security/threat-model.md)). Delete to forget the device (the next login asks for TOTP again). |
| `approver.key` | approver secret: 32 random bytes, base64url, mode 0600, created on first start. Local clients (CLI, GUI) authenticate as approver by reading this file (`sesad::approver::read`, which refuses group/other-accessible files). Delete it and restart to rotate. |

The socket is created with mode 0600 inside a 0700 directory. A stale socket file is removed only if nothing answers on it; a second daemon on the same socket refuses to start. Connections from another uid are dropped.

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

`sesa server add|list|remove|test|edit` and `sesa account add|list|remove` edit `config.toml` with comments preserved (`toml_edit`), validate with the `sesa-core` rules, write atomically (temp file + rename, mode 0600) and then send `SIGHUP` to the running daemon (its pid comes from the peer credentials of the CLI's own socket connection). Without a running daemon the change applies at the next start. `server add` runs a connection test (`/api/config`, `/api/alive`) and detects SSO via `GET /identity/sso/prevalidate?domainHint=x` (Vaultwarden 1.37.5, `src/api/identity.rs`: HTTP 200 with a `token` = SSO enabled, HTTP 400 "SSO sign-in is not available" = disabled). Reference: [cli.md](cli.md).

Profiles (item + mapping) live in `$XDG_CONFIG_HOME/sesa/profiles/<name>.toml` (mode 0600): `sesa profile save|list|show|remove`, `sesa pick --save NAME`, and `--profile NAME` for `run`/`get`.

### Changing servers at runtime

Edit `config.toml` (add/remove `[[instance]]`/`[[account]]`) and send `SIGHUP` (`pkill -HUP sesad` or `systemctl --user reload sesad`). The result is logged. An invalid file is rejected and the running configuration stays. New accounts start locked (log in via an approver client). Removed accounts are locked and dropped; their grants remain stored but access is denied with "account is not configured" until the account is configured again. Changing an instance URL or an account definition counts as remove + add (the account is locked afterwards).

### systemd user unit

`contrib/systemd/sesad.service` (not installed by any script). Install manually:

```bash
install -Dm644 contrib/systemd/sesad.service ~/.config/systemd/user/sesad.service
systemctl --user daemon-reload && systemctl --user enable --now sesad
```

The unit needs `sesad` in `~/bin` (see `scripts/install.sh`).
