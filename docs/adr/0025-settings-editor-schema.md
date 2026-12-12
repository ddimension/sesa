# ADR 0025: Settings editor driven by a schema in `sesa-core`

Status: accepted (G1). Builds on [ADR 0024](0024-guarded-configuration-changes.md).

## Context

The GUI settings page showed a few values read-only and offered three toggles; everything else
meant editing `config.toml` by hand. Every setting should be viewable and changeable in the GUI
and (small) from the CLI, with the same validation, without the editors drifting away from
`Config` and without bypassing the guard of ADR 0024.

## Decision

1. **One schema, in Rust.** `sesa_core::config_schema` describes every setting of `Config`
   (except `[[instance]]` / `[[account]]`, which keep their own page and commands): key (the
   `config.toml` path), section, type (`bool`, `int`, `secs`, `duration`, `enum`, `enum_list`,
   `path`, `text`, `string_list`, `path_list`, `tables`) with bounds and options, unit, help text,
   restart flag and `relay_only`. The **default** is read from `Config::default()` and the
   **guarded** flag from `sesa_core::config_guard::GUARDED_KEYS` (new, next to the guard), so
   neither is written down twice. Tests fail when a `Config` field has no schema entry (walk of the
   serialized default configuration), when an entry has no field, when `GUARDED_KEYS` differs from
   the keys that `guard()` checks, and when the checked-in copy of the schema used by the GUI tests
   (`crates/sesa-gui/ui/src/lib/settings-schema.json`) is out of date.
2. **Generic comment-preserving editing.** `sesa_client::config_edit::ConfigFile` gets
   `get_settings()` (effective values, keys set in the file, file hash, relay mode) and
   `apply_settings(changes)` (`value: null` removes the key, so the default applies again).
   Changes are validated per value against the schema and as a whole by `Config::from_toml_str`;
   on any error nothing is written and the errors carry the key. The file is written atomically and
   keeps its mode. Sections that become empty disappear, except a `[relay]` that had relay keys
   (an empty `[relay]` means relay mode). Lists are replaced as a whole.
3. **The GUI renders from the schema** (`settings_schema`, `settings_get`, `settings_apply`). The
   save flow reuses ADR 0024: the GUI writes, the daemon is reloaded, and a held change is
   confirmed or rejected by the GUI as approver (`config_decide` with the hash of the written
   bytes). After a rejection the GUI offers to put the previous values back into the file.
4. **`sesa config get|set|unset`** use the same backend and schema; values are parsed by
   `parse_cli_value`. They need no approver and no daemon; a weakening is reported from the
   accepted-values snapshot (`predict_held`) and waits for `sesa config accept`.
5. **No new listener, no protocol change.** The editors use the file, SIGHUP and the existing
   requests `config_pending` / `config_decide`.

## Consequences

- A new setting needs one line in `DEFS` (and, if it is guarded, an entry in `GUARDED_KEYS`
  together with its `hold` call); the tests say so.
- The guard key of a setting can differ from its TOML key (`policy.max_grant` for
  `policy.max_grant_secs`); the schema carries both.
- `[relay]` keys except `shared_max_grant` (a setting of the desktop) are shown read-only in the GUI
  unless the host runs as relay.
- Comments inside an edited array are lost (the value is replaced); comments after the value on the
  same line and everything around it are kept.
