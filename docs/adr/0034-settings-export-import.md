# ADR 0034: Settings export and import

Status: accepted (v0.2.3); builds on [ADR 0024](0024-guarded-configuration-changes.md) and [ADR 0025](0025-settings-editor-schema.md)

## Context

Setting up a second host meant retyping servers, accounts and a dozen settings. Copying `config.toml` is not safe: it contains paths and sockets of the old host, relay and hub sections, and the file may weaken guarded settings without the new host's approver having seen it.

## Decision

- **Scope: settings only.** An export holds `[[instance]]`, `[[account]]` (id, server, e-mail, auth, default, unlock methods, quick-unlock flag; no login data exists in the file) and every setting of the schema ([ADR 0025](0025-settings-editor-schema.md)) that the file sets explicitly. It is built from the parsed configuration and the schema, never from the raw file, so comments, `[hub]` (gateways, approvers, notification URLs), `[[oidc.issuer]]` and unknown keys cannot leak. Not exported, by construction: agents, grants, pairings, tokens, relay keys, keyring entries, device ids, remember-device tokens, master passwords, state database, audit log, inbox.
- **Host-specific settings are left out.** `SettingSchema.host_specific` (new flag, in the schema and its GUI fixture) marks settings bound to the machine: `paths.*`, `ssh_agent.socket`, `ssh_agent.known_hosts`, `vault_api.socket|tcp`, `approver.gui_path`, `containers.runtime_cli` and every key of `[relay]` that belongs to a relay host (`relay_only`). `relay.shared_max_grant` is a policy of the desktop and is exported. `--include-host-specific` takes them in both directions (export and import).
- **Format.** TOML with a header comment (sesa version, export time, source host) and a table `[sesa_export]` (`format = 1`, `sesa_version`, `exported_at`, `host`, `host_specific`); `--json` prints the same data as JSON. The file is created with mode 0600. Import refuses an unknown or missing format version and unknown keys (listed; `--ignore-unknown` skips them); values are checked with the schema validation.
- **Import is a merge with a preview** (`sesa import FILE [--dry-run] [--yes] [--overwrite] [--include-host-specific] [--ignore-unknown]`, GUI Settings page "Import..."). The preview lists every server, account and setting as added, changed, unchanged or skipped (settings show old -> new). Servers and accounts with the same id are skipped unless `--overwrite`; the default flag of an imported account is dropped when this host has a default account; settings of the file replace local values. The result is computed on a copy of the document and validated as a whole (`Config::from_toml_str`); on any error nothing is written. A terminal confirmation (or `--yes`) is needed.
- **Writing.** The old file is copied to `config.toml.bak-<UTC timestamp>` (0600) first, then the new text goes through the existing atomic, comment-keeping writer (`config_edit`; the file keeps its mode); the write is refused when the file changed after the preview. The daemon is reloaded like for `sesa config set`; without a daemon only the file is written ("start sesad to apply").
- **The guard is not bypassed.** The import only writes the file. The daemon compares it with the accepted snapshot on reload and holds every weakening ([ADR 0024](0024-guarded-configuration-changes.md)); the preview predicts the held changes (`predict_held`), `sesa config accept` or the GUI confirm dialog decides. New servers and instance URLs are guarded entries and are held like any other.
- **After the import** the output lists `sesa login <account>` for every added or replaced account and says that agents and relays have to be paired anew.
- **Code.** One implementation, `sesa_client::settings_transfer` (`export_data`, `parse_export`, `plan_import`, `commit`); the CLI prints and asks, the Tauri commands `settings_export`, `settings_import_preview`, `settings_import_apply` call the same functions. The webview has no save dialog: export takes a typed file name, import reads the file chosen with the file input and passes its text to the commands.

## Alternatives rejected

- **Copying `config.toml` or exporting its raw text:** carries host paths, relay and hub sections and the contents of unknown sections; no preview, no guard check.
- **Including accounts' login state or device ids:** they are secrets or tied to the device; a login on the new host is one command.
- **A merge without preview:** settings of a file from another host would silently replace local values.
- **Importing straight into the accepted snapshot:** would let a file weaken guarded settings without the new host's approver.

## Consequences

Moving to another host is `sesa export -o f`, copy, `sesa import f`, `sesa login <account>`, pair agents. Because only explicitly set keys are exported, defaults of the target apply for everything else (also those of a newer sesa). A skipped server or account that differs locally is visible in the preview, not silently merged.
