# ADR 0024: Guarded configuration changes

Status: accepted (S1b). Builds on [ADR 0023](0023-approver-presence.md).

## Context

Every process of the user can edit `~/.config/sesa/config.toml` and send SIGHUP to `sesad`. An AI agent that runs in the user's session could therefore switch off its own guard rails: `policy.allow_reveal = true`, `[approver] cli_presence = "off"`, an instance URL that points to another server (the next login would ask for the master password there), a longer `max_grant`, and so on. The presence check of ADR 0023 does not help because the configuration is not an approver request.

## Decision

1. **Stricter or equal applies at once, weaker is held.** The daemon keeps the last *accepted* values of the guarded settings. Every configuration it reads (start, SIGHUP, reload) runs through `sesa_core::config_guard::guard(accepted, new)`: for each guarded field, a value that is weaker than the accepted one is replaced by the accepted one in the configuration that gets installed and reported as a `Weakening { key, accepted, requested }` (human readable strings; no guarded field is a secret). Stricter values and every non-guarded setting apply immediately. Lists (methods, keys, helper entries, ...) are all or nothing: if the new list grants more, the whole accepted list stays.
2. **Pending change.** The daemon records one `PendingConfig { hash, weakenings, requested_at }`. `hash` is the hex SHA-256 of the bytes of `config.toml` (a missing file counts as an empty one). A newer file replaces the pending change; a file that is not weaker any more clears it. The daemon logs a warning, writes the audit event `config_change_held` (keys only) and pushes `Event::ConfigPendingChanged`.
3. **Decision by an approver only.** `Request::ConfigPending` and `Request::ConfigDecide { hash, accept }` are approver requests: the GUI, or a CLI approver with a presence session (ADR 0023; `cli_presence = "off"` is the test mode and stays visible). `accept` re-reads the file and installs it unguarded only if its hash still equals the pending one (otherwise error `conflict`); it updates the snapshot and audits `config_change_accepted` (keys, actor `gui`/`cli`). `reject` keeps the effective configuration, dismisses the change until the file changes again (a reload of the same bytes stays quiet) and audits `config_change_rejected`.
4. **Accepted snapshot** `state_dir/config-accepted.toml` (0600, atomic write, `version = 1`): the projection `GuardedSettings` of everything guarded, written whenever a configuration is accepted or a stricter one applies. Instances and accounts that were accepted once stay in the snapshot after removal from the file, so removing an instance and re-adding it with another URL is still held.
   - First start (no snapshot, and neither `sesa.db` nor `approver.key` existed): the file is accepted as it is (bootstrap trust), audit `config_accepted reason=bootstrap`.
   - Snapshot missing on a later start or unreadable (warning): the baseline is the guarded values of `Config::default()`; everything weaker than the defaults is held.
5. **`sesad --accept-config`** accepts the file at start without the guard (tests, emergencies, migrations). Loud warning in the log, audit `config_accepted reason=start_flag`, `StatusReport.config.accept_flag`, shown on the GUI status page and by `sesa status --verbose`.
6. **Interface for settings editors (G1).** A client that writes `config.toml` itself computes the hash of the bytes it wrote (`sesa_core::config_guard::hash_bytes`), sends SIGHUP, reads the pending change with `ConfigPending` and sends `ConfigDecide { hash, accept: true }` after the user confirmed it in the editor.

## Comparators

"Weaker" per field (the key in `Weakening.key` is given in parentheses where it differs):

| Area | Weaker is |
| --- | --- |
| `[policy]` | `max_grant_secs` higher or none (`policy.max_grant`); `allow_unlimited` false to true; `require_reason` true to false; `default_renew_secs`, `max_renew_secs`, `approval_timeout_secs`, `verify_max_per_hour` higher; `allow_reveal` false to true |
| `[approver]` | `cli` false to true; `cli_presence` required to off; `cli_session`, `cli_session_idle` longer; `methods` gains a method; `gui_path` any change; `gui_allow_ld_env` false to true; `macos_gui_requirement` any change (macOS, [ADR 0048](0048-macos-support.md)) |
| `[quick_unlock]` | `enabled` false to true; `method` any change; `lifetime_secs`, `max_pin_attempts` higher; per account: `quick_unlock` (resolved with the global switch) false to true, `unlock` gains a method |
| `[lock]` | `on_screen_lock`, `on_sleep` true to false; `idle_lock_secs` longer or `0` (disabled) |
| `[mirror]` | `enabled` true to false |
| `[review]` | `rules` true to false; `llm.enabled` true to false, `llm.auto_deny` high to off, `llm.endpoint` / `llm.api_key_file` / `llm.proxy` changed while enabled or when enabling with a non-loopback endpoint or a proxy (ADR 0037) |
| `[send]` | `allowed` false to true; `max_expiry`, `max_access_count` higher; `url_to_agent` false to true |
| `[ssh_agent]` | `enabled` false to true; `socket` any change; `expose` broader (`granted` < `list` < `all_in_scope`); `keys`, `known_hosts` gain entries |
| `[credential_helpers]` | `store` refuse to inbox; `list` empty to granted; `allow_http` false to true; `docker`/`git` entries gained |
| `[limits]` | `attachment_max_bytes` higher |
| `[mcp]` | `max_exec_timeout` longer (`mcp.max_exec_timeout`, T1; `default_exec_timeout` is not guarded and follows a held maximum) |
| `[relay]` | `shared_max_grant` longer (`once` < duration, default 15m); `upstream`, `host`, `forward_dir` any change; `ssh_agent` false to true |
| `[ssh_forward]` | `ssh_clients` loses an entry (the listed programs must present a relay hello; fewer entries let more connections skip it) |
| instances, accounts | `instance.<id>.url`, `instance.<id>.sso` any change of an accepted instance; `account.<id>.instance`, `.email`, `.auth` any change of an accepted account. New instances and accounts are not weakening: they start locked and need a login |
| other | `device_login_timeout_secs` higher; `inbox.account` any change; `paths.state_dir`, `paths.socket` any change |

Fields beyond the list of the original brief, with the reason: `quick_unlock.method` (a different unlock factor), `ssh_agent.socket` and `known_hosts` (a forged `known_hosts` file mislabels the destination host in an approval), `credential_helpers.store`/`docker`/`git` (route credential requests to other items), `limits.attachment_max_bytes`, `[relay] host`/`forward_dir`/`ssh_agent`, `device_login_timeout_secs`, `inbox.account`, `policy.default_renew_secs`. Not guarded: `autostart_daemon`, `[gui]`, `[mirror] on_revoke`/`throttle_secs`, `inbox.max_open_per_agent`, account `default`, `ssh_agent`/`relay` details that only name files the daemon never trusts.

The `ssh_clients` direction differs from the first sketch ("gaining entries"): an entry makes connections from that program subject to the relay-hello rule, so removing one weakens it.

If a held change would leave the effective configuration inconsistent (an account whose accepted instance was removed, an SSO account on an instance whose `sso` flag was reverted), the affected accounts are left out of the effective configuration until the change is decided. A configuration that is invalid after the guard is rejected like any invalid file (the old one stays).

## Consequences

- An agent (or any same-uid process) that edits `config.toml` cannot weaken the guarded settings of a running daemon: the change shows up as a banner and status card in the GUI, `sesa status` and `sesa config pending`, and needs the GUI or a presence session to apply. Stricter changes, new servers and accounts and unrelated settings need no confirmation, so `sesa server add` and `sesa account add` keep working without prompts. Switching on the ssh-agent (`sesa ssh-agent enable`), sends or the CLI approver is a weakening and waits for a confirmation.
- Residual risks (threat model): (a) whoever can restart the daemon as the user can start it with `--accept-config`, or edit/delete `config-accepted.toml` before a restart; this is visible (log, audit, status) but not prevented. (b) Bootstrap trust: on the very first start the file is taken as it is; a process that prepares the file before the first start wins. (c) `config-accepted.toml` is protected by file permissions only (not signed): an attacker with write access to the state directory and the ability to restart the daemon bypasses the guard.
- Test harnesses that change the configuration at runtime and weaken it confirm through `Daemon::config_decide` (integration tests) or restart with `--accept-config` (e2e script).

## Alternatives considered

- Signing the snapshot with `approver.key` or a keyring secret: the same user can read both; no gain against the main threat.
- Blocking all configuration reloads while an agent is active: no reliable notion of "agent active".
- A confirmation for every change: noisy; the guarded list targets what the threat model needs.
