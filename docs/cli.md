# `sesa` command line

`sesa` talks to `sesad` over the Unix socket (Windows: a named pipe) (library: `crates/sesa-client`). Approver commands authenticate with `approver.key` in the state directory; agent commands with the agent token. New to sesa? Start with the [user guide](howto.md).

## Global options and environment

| Option / variable | Meaning |
| --- | --- |
| `--socket PATH`, `SESA_SOCKET` | daemon socket (default: `[paths].socket`, else `$XDG_RUNTIME_DIR/sesa/sesad.sock`; Linux without that variable: `/run/user/<uid>/sesa/sesad.sock` when that directory is yours) |
| `--config PATH`, `SESA_CONFIG` | `config.toml` (default `$XDG_CONFIG_HOME/sesa/config.toml`) |
| `SESA_NO_AUTOSTART=1`, config `autostart_daemon = false` | do not start `sesad` automatically when it is not running (default: autostart, see [operations](operations.md#autostart-p28)) |
| `SESA_SESAD_BIN` | `sesad` binary for the autostart (default: next to `sesa`, then `PATH`) |
| `SESA_STATE_DIR` | state directory holding `approver.key` (default: `[paths].state_dir`, else `$XDG_STATE_HOME/sesa`) |
| `--hub NAME` (alias `--target`) | act on the attached hub `NAME` instead of this computer ([ADR 0028](adr/0028-remote-approvers-for-the-hub.md)): approver commands only (status, pending, approve, decide, login/unlock, lock, reconnect, grants, revoke, agents, log, config pending/accept/reject); other commands are refused. The local daemon signs for the hub after its own presence check |
| `--json` | machine-readable JSON on stdout, errors as JSON on stderr, no interactive prompts |
| `--key-file F`, `--agent NAME`, `SESA_AGENT` | Ed25519 agent key: file, or `<config dir>/sesa/agents/NAME.key` (mode 0600). Default method since P2.3a. |
| `--token-file F`, `SESA_TOKEN_FILE`, `SESA_TOKEN` | bearer token sources (after the key options, in this order), then `<config dir>/sesa/token`. `SESA_TOKEN` is least preferred. Token files must be mode 0600. |

## Windows

`sesa.exe` has the same commands as on Linux ([ADR 0040](adr/0040-windows-11-support.md)), with these differences:

| Command | Windows |
| --- | --- |
| approver commands (`login`, `unlock`, `lock`, `status`, `log`, `approve`, `decide`, `grants`, `quick-unlock`, ...) | refused by default: `[approver] cli` is `false` on Windows. Use the GUI, or enable it ([approver commands](#approver-commands)) |
| paths | config `%APPDATA%\sesa\config.toml`, state and socket directory below `%LOCALAPPDATA%\sesa`; endpoints are named pipes derived from the socket paths; private files get an owner-only ACL instead of mode 0600 |
| `doctor` | the systemd, polkit and GUI checks report "not checked on Windows yet" |
| `run --pty`, `run --file`, `run --render` | ConPTY; no `memfd` or `fifo` (owner-only files below `%LOCALAPPDATA%\sesa\tmp`); a `TARGET` symlink needs Developer Mode |
| `quick-unlock` | `pin` or `hello`; polkit and fingerprint are refused |
| `relay`, `integrate gitlab-runner` | error: they configure a Linux host; run them there |
| `hub` (status, key, gateway, tunnel, approver, setup) | error: the hub runs on Linux. `hub targets`, `hub attach` and `hub detach` work (with `[approver] cli = true`, else use the GUI; the link runs over `sesa link-stdio`, ssh destination required) |
| `remote` | works (with the CLI approver off a new link is confirmed with Windows Hello, `list`/`status` show no pairing state and `remove` cannot revoke the relay: remove it on the Agents page of the GUI); `sesad` holds the link to the host over `sesa link-stdio` instead of a `RemoteForward` ([remote-ssh](integration/remote-ssh.md#windows-desktops-and-link--stdio)) |
| `link-stdio` | error: it runs on the Linux host |
| `ssh`, `scp` | work with the OpenSSH Client of Windows ([requirements](integration/ssh-agent.md#the-ssh-tools-on-windows)) |
| `daemon install` / `uninstall` | register or remove the task that starts `sesad` at logon (`sesad --install-autostart` / `--remove-autostart`); Windows only. The GUI sets the task up once for a user without one; after `uninstall` it does not |
| `run --vault` | always bridges `127.0.0.1` to the daemon (tools cannot open the pipe), as `--vault-tcp` does |
| `ssh-agent env` | prints `$env:SSH_AUTH_SOCK = '\\.\pipe\...'` for PowerShell |
| `integrate claude-code` | files below `%USERPROFILE%\.claude`; the hook is written as `command` + `args` and matches `Bash` and `PowerShell` |
| `docker setup`, `git setup` | need `docker-credential-sesa.exe` / `git-credential-sesa.exe` (a copy or hard link of `sesa.exe`) on `PATH` |

### Shell of command strings (`[exec] shell`)

`run_with_secrets` of the MCP server (and verify candidate commands) takes a command **string**. Linux runs it with `sh -c`. Windows:

| `[exec] shell` | Program |
| --- | --- |
| `auto` (default) | Git Bash, else PowerShell 7, else `cmd.exe` |
| `bash` | `<Git for Windows>\bin\bash.exe` (registry `HKLM\SOFTWARE\GitForWindows`, else `%ProgramFiles%\Git`), `bash -c` |
| `pwsh`, `powershell` | `%ProgramFiles%\PowerShell\7\pwsh.exe`, Windows PowerShell 5.1; `-NoProfile -Command`, the exit code of the last program is kept |
| `cmd` | `System32\cmd.exe /d /s /c` |
| absolute path | that program; its file name selects the syntax (`pwsh`, `powershell`, `cmd`, else bash-like `-c`) |

Named shells are only used from locations that administrators own, so a Git installed for one user only (below `%LOCALAPPDATA%`) needs the full path. A path is a guarded setting, because the shell receives the secrets. `sesa mcp` and `sesa verify` take the value from the daemon, never from `config.toml` themselves: a change counts once the daemon has loaded it and, where it is held, you have confirmed it (`sesa config accept` or the GUI); until then the previous value stays in use. A daemon that does not send the value (older version) means `auto`. `{{file:NAME}}` is quoted for the shell in use. For Git Bash, sesa lists the injected variables in `MSYS2_ENV_CONV_EXCL` so that values starting with `/` are not rewritten as paths. `sesa run -- CMD ARGS` uses no shell.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | error |
| 2 | usage error |
| 3 | denied (access/pairing denied, reveal disabled, timed out, mapped field empty or missing) |
| 4 | daemon not reachable |
| 5 | account locked / not authorized |
| 6 | request pending (`--no-wait`) |
| 7 | `sesa verify`: the candidate does not match |

A mapped field that is empty or does not exist is rejected immediately, before any approval prompt: `sesa: access denied: field "username" is empty or does not exist on item "<name>"` (exit code 3). If the field disappears between approval and read, the message distinguishes `is empty` / `does not exist`. Empty fields are not offered by `sesa pick`/`items`.

`sesa run` returns the exit code of the child once it started (128+n if killed by signal n; 126/127 if it cannot be executed). Codes 3-6 can then also come from the child; sesa's own messages go to stderr.

## macOS

`sesa` on macOS ([ADR 0048](adr/0048-macos-support.md), not released yet; [installation](install-macos.md)) has the same commands as on Linux. Differences:

| Command | macOS |
| --- | --- |
| `daemon install` / `uninstall` | write and load, or remove, the launchd agent of the daemon or relay ([operations](operations.md#sesad-on-macos-adr-0048)) |
| `quick-unlock` | `pin` or `touch_id` (asked by `sesad`); polkit, fingerprint and Windows Hello are refused. Touch ID is not a presence method of `approver unlock` |
| `ssh --su` | with a su password from the vault it is refused (`sesad` cannot check the client's signature) |
| `doctor` | `approver.hello` also reports that Touch ID is available and enrolled |

## Daemon autostart and version warning

Every command that talks to the daemon (approver and agent commands, `sesa run`, `sesa pair`, `sesa mcp`) starts `sesad` first when nothing answers on the socket (details and switches in [operations](operations.md#autostart-p28)); `sesa: sesad was not running; started it (pid N, log ...)` (or `... started the systemd user unit sesad.service`) goes to stderr. If the running daemon reports a different version than this `sesa`, one line `sesa: warning: sesad X is running, installed is Y - restart it with `sesa daemon restart`` is printed to stderr per invocation; `sesa mcp` writes it to its stderr log only.

## Approver commands

**Presence (S1a, [ADR 0023](adr/0023-approver-presence.md)).** Every command of this section talks to the daemon as approver. The daemon requires a CLI approver session for it: on a terminal (stdin and stdout are the terminal) the first command asks for a presence check (quick-unlock PIN, else master password of an unlocked account, polkit or fingerprint; order and availability: `[approver] methods`) and the session then covers all commands from the same terminal (same session id and tty) for `[approver] cli_session` (default 10 m, idle 5 m); `sesa approver unlock|lock|status` control it explicitly, `sesa lock` and a vault lock end all sessions. `sesa login` on a terminal asks for the master password anyway and opens the session too (the way in when the vault is locked and no PIN is set). Without a terminal (scripts, agent tools, pipes) the commands fail with exit code 5 and `presence required`; with `[approver] cli = false` (**the default on Windows**, where this covers `sesa login`, `unlock`, `lock`, `status` and `approve` too) they fail with "the CLI approver is disabled; use the sesa GUI". To enable it: `sesa config set approver.cli true`, then confirm in the GUI. Automation (the e2e script, tests) uses `[approver] cli_presence = "off"`; `sesa status` then prints a warning.

| Command | Description |
| --- | --- |
| `status [--verbose] [--window 1h\|24h\|7d]` | accounts with state, number of pending requests. `--verbose`: sections Daemon (version, uptime, socket, config), Accounts (server, auth, state, last sync, live notifications, last error, and per unlocked account a `sync` line: live or polling with the reason and interval, last revision check, counters since unlock), Relays (trust, connected, last seen), Active agents, Counters of the window (deliveries and problems, default 24h) and Endpoints (ssh-agent, credential helpers, pending, inbox). `--json`: the full status report with stable field names for monitoring ([interfaces.md](design/interfaces.md#status-report-g2-additive-protocol-stays-v2)) plus the legacy key `pending`. Without both flags the output is the short table as before. |
| `login <account> [--password-stdin]` | login/unlock; prompts for master password (no echo), TOTP (with `--password-stdin`, master password and, if required, the TOTP code are read from the first two stdin lines; for automation), opens the SSO URL with `xdg-open`/`open` and always prints it On Windows the default browser opens for SSO. |
| `lock [account]` | lock one or all accounts (also ends every CLI approver session) |
| `reconnect [account]` | try the live updates of one or all accounts now instead of at the next scheduled attempt (prints `reconnecting`, `already connected`, `locked`, `signed out` or the session-expired note per account; exit code 5 when the one account named cannot reconnect). Unlocks nothing; see [operations.md](operations.md#vault-sync-v1) |
| `config get [KEY]` | G1, [ADR 0025](adr/0025-settings-editor-schema.md): prints the effective value of a setting of `config.toml` (`policy.allow_reveal`, `lock.idle_lock_secs` -> `900 (15m)`); without a key a table of all settings with value, source (`file` / `default`) and `guarded`. `--json` adds default, `set`, `guarded` and help. Reads the file only (no daemon needed) |
| `config set KEY VALUE` | sets a setting (comments and layout of the file kept, validated like the GUI: type, range, `Config` rules; nothing is written on an error) and reloads `sesad`. Values: `true`/`false`, a number, a duration (`10m`; seconds settings take `15m` or `900`, `off` for `idle_lock_secs`), a name, an absolute path, comma separated lists (`pin,password`) or JSON for lists of tables (`credential_helpers.docker\|git`). A change that weakens a guarded setting is held by the daemon: the output lists it (`sesa config accept` / GUI confirm). `servers`/`accounts` are not settings (`sesa server`, `sesa account`) |
| `config unset KEY` | removes the key from `config.toml`: the default applies again |
| `config pending` | the configuration change `sesad` holds (S1b, [ADR 0024](adr/0024-guarded-configuration-changes.md)): setting, accepted value (in effect), requested value; `--json` |
| `config accept [--yes]` | applies the held change (prints it, asks on a terminal unless `--yes`; without a terminal `--yes` is required) |
| `config reject` | discards the held change; it is not announced again until `config.toml` changes |
| `export [-o FILE] [--include-host-specific] [--json]` | settings export for another host ([ADR 0034](adr/0034-settings-export-import.md)): servers, accounts (no login data) and the settings of `config.toml` that the file sets, as TOML (header with sesa version, time and source host, `[sesa_export] format = 1`), to standard output or to `FILE` (mode 0600); `--json` prints JSON. Never contains agents, grants, pairings, tokens, relay keys, keyring entries, device ids, passwords, `[hub]` or `[[oidc.issuer]]`. Host-specific settings (`paths.*`, sockets, `ssh_agent.known_hosts`, `approver.gui_path`, `approver.macos_gui_requirement`, `containers.runtime_cli`, the relay section except `relay.shared_max_grant`) are left out unless `--include-host-specific`. Reads the file only (no daemon needed) |
| `import FILE [--dry-run] [--yes] [--overwrite] [--include-host-specific] [--ignore-unknown]` | merges an export (`-` reads standard input) into this host: prints a preview per server, account and setting (added / changed / unchanged / skipped, settings as old -> new), then asks on a terminal (`--yes` is required without one; `--dry-run` only prints). Servers and accounts that exist with another definition are skipped unless `--overwrite`; settings of the file replace local values; host-specific settings of the file are skipped unless `--include-host-specific`. Refuses an unknown or missing `format` and unknown keys (listed; `--ignore-unknown` skips them). The whole result is validated first (nothing is written on an error), the old file is saved as `config.toml.bak-<UTC timestamp>` (0600), the new one is written atomically (comments of the old file are kept, the mode stays) and the daemon is reloaded; weaker guarded settings are held (`sesa config pending` / `accept`, the preview lists them). Without a running daemon only the file is written. Prints the next steps: `sesa login <account>` for every added account, pair agents and relays anew |
| `daemon reload` | `reload_config` request (SIGHUP for an older daemon): `sesad` re-reads `config.toml`; changes that weaken guarded settings are held (see `config pending`) |
| `approver unlock [--method pin\|password\|polkit\|fprint] [--account A]` | presence check on this terminal; opens the CLI approver session of the terminal (S1a, below). With `polkit` the check is made for this process and a terminal agent (`pkttyagent`) asks for the password when no desktop agent does |
| `approver lock` | ends the CLI approver session of this terminal |
| `approver status` | approver class (`cli`/`gui`), whether the CLI approver is enabled, presence check off?, available methods, session of this terminal (`--json`) |
| `daemon status` | whether `sesad` runs, its pid and version; warns if the version differs from this `sesa` (exit 4 if not running; `--json`: `running`, `pid`, `daemon_version`, `installed_version`, `mismatch`) |
| `daemon start` | start `sesad` detached (log `<state dir>/sesad.log`), also if autostart is disabled |
| `daemon stop` | graceful stop (approver): locks all accounts, removes the socket, waits up to 10 s |
| `daemon restart` | `stop` (if running) and `start` with the installed binary (approver); accounts must be unlocked again |
| `approve` | interactive approver (needs a terminal), see below |
| `pending` | pending requests |
| `decide <id> --approve\|--deny [--duration D] [--renew R] [--mapping M] [--note N] [--output-mode masked\|exit-code-only\|none] [--command-pattern GLOB]` | headless decision (`--output-mode`: what the agent may see of command output; `--command-pattern`: bind the grant to commands matching the glob, see below); durations `once`, `15m`, `1h`, `8h`, `1d`, `7d`, `30d`, `unlimited`; default `1h`; master password re-prompt items need no `--note` (the CLI adds `reprompt-confirmed`; `grants add` and `grants duplicate` do the same) |
| `grants [--agent A]`, `revoke <grant-id>` | list/revoke grants. A stored row that does not verify (never served) is deleted by `revoke` with a message saying so; for a grant of a locked account the command asks you to unlock it first |
| `grants add --agent NAME --item REF --map M [--reason R] [--expires DUR] [--output MODE] [--command-pattern P] [--cwd-prefix DIR] [--host H]` | create a grant for an agent without a request (approver; validated like an access: empty/missing fields rejected); prints the grant |
| `grants duplicate <grant-id> [--agent --item --map --reason --expires --output --command-pattern --cwd-prefix --host]` | create a copy of a grant with the given changes (independent grant, the original stays) |
| `approve <request-id> --item REF --map M [--duration D ...]` | headless approval of an item-less request (`pick_item`): the approver names item and mapping; `decide <id> --approve --item REF --map M [--extend GRANT-ID]` does the same. `--extend` extends an existing grant instead of creating a new one |
| `grants edit <grant-id> [--expires DUR\|once\|unlimited] [--map M] [--reason R] [--output masked\|exit-code-only\|none] [--command-pattern P \| --clear-command-pattern] [--cwd-prefix DIR \| --clear-cwd-prefix] [--host H \| --local-only]` | edit an active grant (approver); prints the updated grant. Without flags on a terminal every attribute is prompted with the current value as default. `--expires` counts from now; a new expiry reactivates a grant whose time limit has passed; revoked/consumed grants cannot be edited. The mapping is validated against the item like an access request (empty/missing fields and `agent_*` are rejected). `unlimited` asks for the typed confirmation on a terminal and is subject to `allow_unlimited`/`max_grant` of the policy |
| `agents`, `agents remove <id\|name>`, `agents renew-interval <id\|name> <dur>` | manage agents (the list shows the number of scope entries) |
| `agents scope list\|add\|remove\|clear <agent> [ENTRY] [--this-level-only]`, `agents set <agent> [--show-uri-hosts on\|off] [--restrict-requests on\|off] [--relay-trust shared\|personal] [--remote-trust inherit\|personal\|shared]` | search scope of an agent, see [below](#search-scope-of-agents) |
| `pair --scope ENTRY` (repeatable), `decide`/`approve <id> --scope ENTRY` (repeatable) / `--no-scope` | propose a scope when pairing; the approver replaces or drops it (pairing requests only; without either flag the proposal is applied) |
| `sends [list]`, `sends revoke <id>` | Sends created through sesa (see [Sharing via Send](#sharing-via-send)): id, item, kind, fields, recipient, expiry, accesses `n/max`, password yes/no, state, agent; `revoke` deletes the Send on the server (the link stops working at once) |
| `log [-n N] [--follow] [--container TEXT]` | audit log; `--container` keeps entries whose caller or detail mentions the text (container id, name, image, compose service; looks at the last 1000 entries) |
| `items [--account A] [--search S]` | items with their fields (never values) |
| `pick ...`, `profile ...` | field picker and profiles |
| `server ...`, `account ...` | configuration |
| `inbox list`, `inbox show <secret-id>` | inbox of agent-created secrets: entries with agent, what, origin (`generated`, `captured`, `agent-supplied (seen by model)`), purpose, proposal (name, username, URIs, custom fields) and placement hints; never values |
| `inbox place <secret-id> [--account A] [--org O] [--collection C]... [--folder F [--create-folder]] [--personal] [--name N] [--username U] [--notes T] [--uri URL[=MATCH]]... [--field NAME=VALUE]...` | place an entry: new item into a vault (`--personal`, or an organization with at least one collection you can write to), optional folder, edits of the proposal; an entry for an existing item writes the field into that item (the old password goes to the password history) and needs no flags. Without any flag on a terminal an interactive picker (account, vault, collections, folder, name; prefilled from the agent's hints) is used; without a terminal and without flags the command fails and prints the proposal and hints |
| `inbox place <id> ... [--grant keep\|revoke] [--grant-expires DURATION\|never] [--grant-confirm]` | I2 ([ADR 0032](adr/0032-adjustable-inbox-auto-grant.md)): what happens to the creating agent's automatic grant. `--grant revoke` ends its access, `--grant keep` keeps it, `--grant-expires` (`1h`, `1d`, ..., `never`; counted from now) and `--grant-confirm` (every use needs a fresh confirmation) imply keep and cannot be combined with `revoke`. Also with `--all/--filter` (one choice for all selected entries; the review names it). Without the flags a proposal against an EXISTING item keeps the grant with `[inbox] existing_item_grant_expiry` (default `1d`) and a new item follows `[inbox] auto_grant` (`unlimited` leaves it, `until_placed` revokes it). `inbox list` has the column AGENT ACCESS (expiry, confirm each use, bindings), `inbox show` the line `agent grant:` |
| `inbox place <id> ... [--new-folder NAME] [--new-collection NAME]... [--confirm always\|off]` | I1: create the personal folder (`--new-folder`, nested name `Parent/Child`, not with `--folder/--org`) or the organization collection(s) (`--new-collection`, needs `--org`) while placing; an existing container of that name is selected instead (the command says so). `--confirm always` stores the item policy "confirm every use" with the item. Names: non-empty, no leading/trailing `/`, no `//`, at most 200 characters. The same flags work for bulk place; `--dry-run` marks new containers as `(create)`. Collections can only be created where the account may (owner/admin, manager, custom role with "create new collections"); otherwise the command fails with the reason |
| `items policy <item> --confirm always\|off` | I1: set or clear the item policy `sesa_policy` (approver role): `always` = every use needs a fresh confirmation even with a live grant; `items` shows a `confirm-always` flag |
| `grants adopt [--account A] [--yes]` | G1 ([ADR 0039](adr/0039-signed-local-grant-store.md)): lists the unsigned grant rows of this machine (second computer after an upgrade): per row the agent with its authentication, id, project and creation date (the display name alone is not signed), the **item name as the vault reports it**, kind, output mode, fields, command pattern, bindings, expiry and a digest; asks for confirmation (terminal, or `--yes` after reading the list) and signs exactly what was listed (the digests go back to the daemon, which refuses a row that changed in between: exit 1, "changed after it was listed"). Approver role, needs the unlock right for remote approvers. The daemon never signs them by itself |
| `grants purge-invalid [--account A]` | G1: deletes the grant rows that do not verify (tampered, unsigned, replayed, signer account removed); deleting needs no signature, audited. Approver role |
| `grants rekey [--account A] [--drop-previous]` | G1 ([ADR 0039](adr/0039-signed-local-grant-store.md)): rotate the key that signs the stored grants of an account (all accounts by default): new key in the vault item, all grants signed again in one transaction. `--drop-previous` removes the previous key from the key item after your other machines followed. Approver role (presence like other approver commands); unlocked account needed. Rows with an invalid signature are not signed again |
| `grants add\|edit ... --confirm-each-use[=false]`, `decide/approve --confirm-each-use` | I1: grant flag, every use of this grant needs a fresh confirmation (shown in the grant's details) |
| `inbox place (--all \| --filter F) [--account A] [--org O] [--collection C]... [--folder F [--create-folder]] [--personal] [--use-hints] [--dry-run] [--yes]` | bulk place ([below](#bulk-review-of-the-inbox)) |
| `inbox discard (--all \| --filter F) [--yes]` | bulk discard ([below](#bulk-review-of-the-inbox)) |
| `inbox discard <secret-id> [--yes]` | permanently delete the inbox cipher and revoke its grants (asks for confirmation unless `--yes`; without a terminal `--yes` is required) |

### Bulk review of the inbox

`sesa inbox place` and `sesa inbox discard` take `--all` or `--filter KEY=VALUE,...` instead of a secret id. Filter keys (all optional, all must match): `agent` (name, case-insensitive, or id), `project` (substring of the agent's project root), `origin` (`generated`, `captured`, `agent-supplied`, `imported-file`, `stdin`), `kind` (`new` or `existing`). Entries are processed one by one (sequentially, so several fields of the same item never clash); the daemon API stays per entry.

- **Placement** of new entries: the flags `--account`, `--org`, `--collection` (repeatable, needs `--org`), `--folder [--create-folder]` or `--personal` apply to all of them. With `--use-hints` each entry's own placement hints (account, organization + collections, folder) win where present and the flags only fill gaps. A new entry without any placement (no flag, no hint) is an error and nothing is placed. Entries for existing items need no placement. The per-entry edits (`--name`, `--username`, `--notes`, `--uri`, `--field`) are refused in bulk mode.
- **`--dry-run`** prints the review table (marker, secret id, agent, origin, name, change, target; never values; `!` = overwrite or agent-supplied, `x` = no usable placement) and changes nothing.
- **Confirmation:** on a terminal the table is shown once, overwrites ("OVERWRITES: replaces `x`") and agent-supplied entries are listed explicitly, then one yes/no question. Without a terminal `--yes` is required (error otherwise); `--yes` skips the question.
- **Result:** one line per entry, then `N done, M failed` with the reason of each failure; exit code 1 if any entry failed (the others stay placed). `--json` prints `{"results": [...], "failed": N}` (or the review rows for `--dry-run`).

```bash
sesa inbox place --filter agent=claude-code,kind=new --org Ops --collection Network --dry-run
sesa inbox place --filter origin=generated --use-hints --personal --yes
sesa inbox discard --filter project=old-experiment --yes
```

### Search scope of agents

The scope decides what the MCP tool `list_items` shows an agent (metadata only) and, with `--restrict-requests on` ("warn when outside scope"), which requests are flagged with a warning in the approval ([ADR 0011](adr/0011-agent-search-scope.md)). Without any entry the agent cannot search. `<agent>` is the agent id or name; the account of an entry must be unlocked so that names can be resolved to ids.

Entry syntax (one argument):

| Entry | Covers |
| --- | --- |
| `instance:home` | all accounts of the instance |
| `account:alice` | everything the account sees |
| `vault:alice/personal` | the personal vault of the account |
| `org:alice/<org name or uuid>` | all items of the organization |
| `collection:alice/<org>/<collection path>` | the collection and, by default, every collection of that organization named `<path>/...` |
| `folder:alice/<folder path>` | the folder and, by default, every folder named `<path>/...` |
| `item:<item ref>` | one item (`vw://...` reference, or `<account>/<item uuid>`) |

`--this-level-only` (folders and collections) excludes the sub-levels. `sesa agents scope list <agent>` prints the entries with their resolved names (`[not found]` marks entries whose target is gone), `add` resolves the entry to ids and appends it, `remove` takes the same syntax, `clear` removes all entries. Example:

```bash
sesa agents scope add switches-agent 'collection:alice/Ops/Infra/Switches'
sesa agents set switches-agent --show-uri-hosts on --restrict-requests on
```

### ssh-agent (`sesa ssh-agent`, P2.10)

`sesad` can serve the OpenSSH agent protocol on a second socket; every signature needs a grant or an approval ([integration/ssh-agent.md](integration/ssh-agent.md), [ADR 0012](adr/0012-ssh-agent.md)).

| Command | Description |
| --- | --- |
| `ssh-agent status` | enabled/disabled, listening or not, socket path, `expose` mode, number of SSH-key items and how many are listed to ssh clients (approver; `--json`: `enabled`, `running`, `socket`, `expose`, `identities`) |
| `ssh-agent env` | prints `SSH_AUTH_SOCK=<socket>; export SSH_AUTH_SOCK;` for `eval "$(sesa ssh-agent env)"`; reads `config.toml` only, so it works without a running daemon; warns on stderr if the agent is not enabled Windows prints `$env:SSH_AUTH_SOCK = '\\.\pipe\...'`; use `sesa ssh-agent env \| Invoke-Expression`. |
| `ssh-agent keys` | SSH-key items of the unlocked accounts: account, name, type, fingerprint, `LISTED` (currently exposed to ssh clients), `GRANT` (a live grant covers `ssh.sign`), public key (approver; `--json` prints the identity list) |
| `ssh-agent enable` / `disable` | sets `[ssh_agent] enabled` in `config.toml` (comments preserved) and reloads `sesad` |

On a relay host (`[relay]` in `config.toml`, [ADR 0022](adr/0022-ssh-agent-through-the-relay.md)): `ssh-agent env` prints the socket the relay serves when `[relay] ssh_agent = true` (and starts the relay if it does not run), `ssh-agent status` reports enabled/listening of the relay socket (no vault there; keys: `sesa ssh-agent keys` on the desktop). `sesa remote add <host> --ssh-agent` sets `[relay] ssh_agent = true` in the remote config (idempotent, with the other remote setup).

Grants for signing use the normal commands: `sesa grants add --agent "ssh client" --item "deploy key" --map SSH_SIGN=ssh.sign [--command-pattern 'ssh-sign *.example.org *']`, `sesa grants edit`, `sesa revoke`. The pseudo agent `ssh client` appears in `sesa agents`.

### Credential helpers (`sesa docker`, `sesa git`, `sesa credential-helper`, C2)

docker and git get registry/host credentials from sesa through credential helpers ([integration/credential-helpers.md](integration/credential-helpers.md), [ADR 0017](adr/0017-credential-helpers.md)). All commands accept `--json`.

| Command | Description |
| --- | --- |
| `docker setup [--registry HOST]... [--all] [--config-dir DIR] [--podman] [--force] [--dry-run]` | writes `credHelpers` entries (per registry) or `credsStore: "sesa"` (`--all`) into `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`) atomically with a `.bak` backup, keeping all other keys; `--podman` writes `credHelpers` into `${XDG_CONFIG_HOME:-~/.config}/containers/auth.json`; `--config-dir .sesa/docker` gives a project its own `DOCKER_CONFIG`; refuses to replace a different helper without `--force`; warns if `docker-credential-sesa` is not on `PATH` |
| `docker status` | helpers configured, `PATH` check, number of plaintext `auths` entries (no values) |
| `docker import [--dry-run]` | moves base64 `auths` entries from `config.json` into the inbox (origin `docker-config-import`); each entry is removed only after the inbox write succeeded; never prints values |
| `git setup [--host HOST]... [--global \| --local] [--force]` | sets `credential.helper sesa` (or `credential.https://HOST.helper sesa`) through `git config` (respects `GIT_CONFIG_GLOBAL`) |
| `git status` | shows the configured git helpers |
| `credential-helper docker <get\|store\|erase\|list>` / `credential-helper git <get\|store\|erase>` | hidden; the protocol entry points for tests and setups without symlinks |

**argv0 dispatch.** When the executable file name is `docker-credential-sesa` or `git-credential-sesa` (also with `.exe`), `sesa` runs the helper protocol directly (`scripts/install.sh` creates both as symlinks in `~/bin`). docker and git find them only on `PATH`.

**Helper exit codes** (differ from the table above). docker: 0 ok; `get` without credential prints exactly `credentials not found in native keychain` to stdout and exits 1; other failures: one-line stderr message, exit 1. git: `get` without credential prints nothing and exits 0; failures exit non-zero with a one-line stderr message. A locked account prints `sesa: account locked - run "sesa unlock"` on stderr. stderr never contains values.

### Interactive approver (`sesa approve`)

Use confirmations (I1): when a live grant covers a request but the item policy or the grant flag asks for a confirmation of every use, the pending request is shown as "Confirm: use grant \<id> now?" with item, fields, command, agent and process chain, and the reason (item policy or grant flag). The prompt is `[a] allow once  [d] deny (default)  [q] quit`; no duration, mapping or output options. Deny refuses this use only; the grant stays. Allow consumes a once-grant only now. `sesa run`, MCP calls, credential helpers (`docker`/`git`) and the ssh-agent wait for this confirmation like for any approval and time out the same way.

Review findings (R1, [ADR 0037](adr/0037-request-review.md)): when the daemon's rules found something in the command or reason, a block "Review (advisory, never decides):" with one line per finding (`! high network_exfil: ...`, `! warn host_mismatch: ...`, `! info reason_missing: ...`; `[llm]` marks a finding of the optional local model) is printed right above the key line. `sesa pending` appends the same lines to the request's row; `--json` prints the `findings` array (absent when empty). Findings never change a decision.

Local model review (R2, [ADR 0037](adr/0037-request-review.md), `[review.llm]`): while the model works, the Review block of `sesa approve` ends with the line "local model reviewing... (its findings may follow; see sesa pending)" and `sesa pending` marks the row `[local model reviewing]`. The key prompt does not redraw when the findings arrive; `sesa approve` refreshes a queued request just before showing it, so a request that was waiting already carries them, and `sesa pending` shows the current state. `--json` carries `review_state` (`running`, `done`, `failed`; absent without a model review). A failed review is the finding `llm_review_failed` (`[llm]`, info). Auto-denied requests (`auto_deny = "high"`) never reach the prompt. Config: `sesa config set review.llm.enabled true`, `review.llm.model`, `review.llm.endpoint`, `review.llm.timeout`, `review.llm.api_key_file`, `review.llm.auto_deny`.

Specific review and deep review (R3, [ADR 0037](adr/0037-request-review.md)): the Review block of `sesa approve` shows `Summary:` (what the command concretely does), `Fit:` (match / partial / MISMATCH with the reason), the findings (`! warn code [llm]: message`, followed by `> quoted evidence`; `[llm, no evidence]` marks a finding without a verified quote), `Narrower:` and a note when findings were dropped because their quote is not in the request. With `[review.llm] deep_model` set the key line has `[v] deep review`: it asks for the deep review, waits (up to `deep_timeout`) and shows the result as "Deep review (\<model>):" below. `--json` of `sesa pending` carries `review`, `deep_available`, `deep_state` and `deep`. Config: `sesa config set review.llm.language Deutsch`, `review.llm.deep_model`, `review.llm.deep_timeout`.

Shows each new request: agent (name, id), anchor and direct caller, directory, host (`[REMOTE]`), item, requested mapping (target names and selectors only), reason, why the prompt appears, and mode (reveal is highlighted). The command the agent wants to run is shown (`Command:`). Keys: `a` approve, `d`/Enter/Esc deny (default), `e` edit mapping (field picker on the item), `o` output mode (masked / exit-code-only / none), `c` command pattern (any command, the exact command (only offered and preselected for a single-line command up to 512 bytes without `*` / `?`; otherwise the request is approved once by default and a note says why),  for `ssh ...` / `scp-up|scp-down ...` commands "this host" (`ssh -i SHA256:… root@web1 *`, `scp-down db1:*`), its first word + ` *`, or a custom glob), `t` duration (`unlimited` must be typed again), `r` renew interval, `q` quit. For a `uri:` request with several matches the header reads `URI <uri>: N matching items; you pick one of them` and `p` offers only the candidates; the item chooser shows the item type (`(login)`, `(card)`, ...). For an item-less request (`needs item`) key `p` picks the item with the fuzzy search/tree of `sesa pick` and then maps every target to a field (suggestions via `suggest_mapping`, only non-empty fields). When the agent has live grants on the item they are listed and key `x` extends one instead of creating a new grant (preselected when a handle's command is not covered). An extension replaces the grant's single command pattern (kept when it already covers the command); the screen shows `Pattern: REPLACES the grant's pattern: old -> new` and the approve key reads `approve (extend grant, <duration>, replaces pattern)` and a `Duration: REPLACES the grant's duration` line shows what the daemon will set (the grant's own class is preselected: once stays once, unlimited stays unlimited, else the smallest duration covering the remaining time; selecting `x` restores the earlier duration/pattern when you go back to a new grant and never overwrites a value you set with `t`/`c`); the grant's confirm-each-use flag is kept. `[a]` is refused (naming `[c]`) when the command cannot be remembered exactly (wildcards, several lines, over 512 bytes) and the duration is raised or a grant is extended, and for ssh/scp strings without a pattern when the approval is remembered or extends a grant ("any command" is not offered for them); a custom pattern must cover the command. A new `once` approval of an ssh/scp command needs no pattern: without one it is bound to exactly that command line, compared literally (shown as `(exactly this request, once)`). The renew interval is sent only when you set it with `r` (an agent keeps its own value, also when it is unknown). A login pick of `ssh_exec` (key or password choice) creates no grant: `t`, `o` and `c` are not offered and no pattern is demanded; an extension's preselected duration is capped at a shared relay's limit. Keys are ignored for 1 s after a request is displayed. For ssh signature requests (P2.10) it shows an ssh block (key, host and host key, a `Forwarded: YES` warning for `ssh -A`, what is signed, the process chain, the host pattern a remembered grant would carry, e.g. `ssh-sign *.example.org *`); editing the fields (`e`) is refused, the other keys work as usual. Items with master password re-prompt are tagged; approving is the confirmation (sends note `reprompt-confirmed`); reveal requests need an extra confirmation. Strings supplied by agents are stripped of control characters. A request resolved elsewhere shows "not applied" when decided.

Choosing another login for an ssh request (manual choice): an approval of `sesa ssh`, `sesa ssh --su`, `sesa ssh --session` or `sesa scp` shows the extra key `[l] choose another login` when the daemon chose the login itself. It lists what the request offers: pick another SSH key, pick another password login, use the caller's own ssh-agent, pick the item with the su password or the enable password, and the first three for every jump host. The request is then withdrawn (the audit records `approval_denied` with `repick=<what>`), nothing runs, and the same request comes back with the new login for a fresh approval: for a key or password you first get the item picker over the whole vault (not only the items that match the host). Without a terminal: `sesa approve <request-id> --repick key|password|agent|su-password|enable-password [--hop N]` (`N` = 1 for the first jump host); `sesa pending --json` lists the offered choices in `repick`. Rules:

- Logins with an `ssh://` URI for the host are listed first, but the URI does not limit the choice in any login pick: any login item (for a key: any SSH key item) can be picked. If it does not list the host, the audit log (and for a password the approval) says so.
- The item you pick is used alone (no fallback to the other candidates). After the first successful run it replaces the remembered login of the host, so the next call uses it without asking.
- A user the agent named (`user@host`) stays the ssh user: a picked password item only supplies the password. The approval then says "ssh user: U (named by the agent, not taken from the password item)" and, when the item belongs to another user, "password: ITEM (its user name is X)".
- A key the agent named explicitly (`--key`) is not replaced by a choice; only the second factor and the su or enable password can be chosen then.
- A client that does not wait (`--no-wait`) gets a denial with the reason "the approver wants to choose another login"; repeating the same call continues with the choice.

An item reference by name that fits several items (`--item NAME` with two items of that name) no longer fails with `ambiguous`: the approver gets the item picker, restricted to the items of that name.

## Remote hosts: `sesa remote` (R1b, desktop side)

Human/approver tool on the desktop; walkthrough in [integration/remote-ssh.md](integration/remote-ssh.md#quick-path-sesa-remote-add), design in [ADR 0021](adr/0021-static-server-build-and-remote-comfort.md). Uses your normal `ssh` (`BatchMode` when not interactive), never sudo. `--json` prints one JSON document (`add`: `status`, `name`, `host`, `remote_user`, `version`, `relay_id`, `trust`, `already_paired`, `steps[]` with `id`, `state` = `done|planned|skipped|warning`, `title`, `detail` (diffs)); errors as `{"error":..}` on stderr. Local files are changed with a timestamped `.sesa-bak-<time>` backup.

| Command | Description |
| --- | --- |
| `remote add <ssh-host> [--name NAME] [--install\|--no-install] [--bin-dir DIR] [--forward-dir DIR] [--ssh-config PATH] [--source DIR] [--yes] [--dry-run]` | probe, install the static binaries (asks unless `--install`/`--yes`; default bin dir `$HOME/.local/bin`; on a managed host nothing is copied and the host's own sesa is paired and recorded, unless `--install` is given, which warns and installs; never over a newer version), remote `[relay]` config and forward dir (default `/tmp/sesa-%r`, 0700), managed ssh config `config.d/sesa` + `Include` as first line of the ssh config (diff, asks unless `--yes`; refuses headless without `--yes`), pair the relay (approve on this desktop), record. `<ssh-host>` is the alias or host name exactly as for `ssh` (no `user@`, no options) On Windows the binaries are searched in `$SESA_REMOTE_BIN_DIR` and `remote\linux-x86_64-musl` next to `sesa.exe` (shipped by the MSI), see [remote-ssh](integration/remote-ssh.md#quick-path-sesa-remote-add). |
| `remote list` | recorded remotes with version (as last read from the host: `version_checked_at`), `upgrade_available`, `managed` (sesa there comes from a package or systemd), `stale_bin_copy` (a leftover copy of the binaries next to it), pairing, trust, connected, last seen (joined with the daemon; works without it, then pairing is unknown). JSON: `daemon` (true when the daemon answered at all) and `daemon_state` = `running`, `not_running` or `presence_required` (the daemon refuses approver requests without a presence session, ADR 0023: on a terminal the check is asked once; with `--json` or without a terminal the relay fields `paired`, `trust`, `connected`, `open_connections`, `last_seen` are null and the table says "relay pairing: unknown (run `sesa approver unlock`)"). Paired relays that belong to no recorded remote (left over, or paired by hand) are named on stderr, JSON `orphan_relays[]` (`relay_id`, `host`, `user`; absent when the daemon gave no relay reports); remove one with `sesa agents remove <id>` |
| `remote status [NAME]` | ssh probe per remote: reachable, remote version vs the installable one (`same`, `older`, `newer`, `differs`), forward live, relay status of the host; `managed`, `stale_bin_copy`; the version is that of the `sesad` in use there (user unit, package, PATH, bin dir, in this order); records them for `list` and the GUI; exit 4 if a host is unreachable |
| `remote upgrade NAME\|--all [--source DIR] [--yes] [--dry-run]` | copy newer static binaries (hash verified), restart the relay of that bin dir on the host (an active `sesad-relay` user unit running it is restarted through systemd; else the process of its PID file, or one started by that path, is signalled; other `sesad` processes are left alone; a failed unit restart is a warning), update the record; no-op when current. Without `--source`/`SESA_REMOTE_BIN_DIR` the newest usable copy is taken. Refused: binaries older than the host's `sesad`, older than this `sesa` (unless the directory is named, then a warning), and a managed host (a `/usr/bin/sesad`, another `sesa` in its PATH, or an active or enabled user unit `sesad`; a `sesa` or unit that is the bin dir's own does not count: update it there, e.g. `sudo apt install --only-upgrade sesa`). `--all` skips such hosts with a warning |
| `remote remove NAME [--uninstall] [--keep-pairing] [--ssh-config PATH] [--yes] [--dry-run]` | remove the managed `Host` block (the file when empty), revoke the relay on the desktop (unless `--keep-pairing`), forget the record; `--uninstall` also deletes the key, and when no other desktop is paired there the binaries, `[relay]` section and forward dir (asks; before the binaries go the relay is ended, a `sesad-relay` unit running it is stopped and disabled) |

The installable binaries are searched in `--source`, `$SESA_REMOTE_BIN_DIR`, `$SESA_RELEASE_ROOT/latest/linux-x86_64-musl`, `~/.local/share/sesa/remote/linux-x86_64-musl` (copied there by `scripts/install.sh`), `/usr/lib/sesa/remote/linux-x86_64-musl` (shipped by the `sesa` Debian package). On Linux arm64 the folders are named `linux-aarch64-musl`, and `remote add` installs on arm64 hosts only. Directories others can write are skipped; on Windows the folder `remote\linux-x86_64-musl` next to `sesa.exe` comes first and the Unix paths are not used ([remote-ssh](integration/remote-ssh.md)). Environment: `SESA_REMOTE_SSH` (ssh program), `SESA_REMOTE_NO_BATCH` (allow password prompts via `SSH_ASKPASS`).

On Windows, and on Linux with `[ssh_forward] link = "stdio"`, `sesad` holds the link to the host instead of a `RemoteForward` ([remote-ssh](integration/remote-ssh.md#windows-desktops-and-link--stdio)).

`sesa link-stdio [--mode listen|connect] <socket>` is the host end of such a link. `sesad` starts it over ssh; it is not meant to be run by hand (stdin and stdout carry the protocol). Linux only.

## Remote hosts: relay (`sesa relay`, `sesad --relay`, P3.1)

Run on the REMOTE host; guide: [integration/remote-ssh.md](integration/remote-ssh.md), [ADR 0016](adr/0016-ssh-relay.md), [ADR 0018](adr/0018-multi-desktop-relay-and-trust.md) (several desktops per account, trust levels). With `[relay]` in `config.toml` the CLI autostarts `sesad --relay` instead of a full daemon (autostart switches apply).

| Command | Description |
| --- | --- |
| `relay pair [--force] [--forward PATH]` | pair this host's relay with the desktop behind the forward of the current SSH session (else `--forward`, `SESA_UPSTREAM`, the only live forward); waits for the approval on the laptop (it shows host, user, machine id as reported by the relay, the key fingerprint `SHA256:...` and the trust level, default `shared`); writes `<config dir>/relays/<desktop id>.key` (0600). Refuses when this desktop is already paired unless `--force` (replaces only this desktop's key) (`--json`: `relay_id`, `key_file`, `fingerprint`, `desktop_id`) |
| `relay status` | host, user, forward directory, then per desktop: name, desktop id, forward (live or not), key file and fingerprint, paired (id), trust level (`shared`, `personal`, `personal (legacy)`; as answered by the laptop) and whether it is this session's desktop; local socket and whether the relay runs; exit 0 only if this session's desktop (or the only one) is paired and its forward answers (`--json`: `host`, `user`, `forward_dir`, `desktops[]`, `stale_forwards[]`, `local_socket`, `relay_running`); a forward socket without a listener is listed under `stale forwards` with a hint, not as a desktop |
| `relay prune` | removes stale forward sockets (`upstream-*.sock` in the forward directory whose connect is refused; sockets owned by the relay user only, never symlinks or other files) once; the relay daemon does the same every 10 s (`--json`: `forward_dir`, `removed[]`, `failed[]`; exit 1 if a removal failed) |

`sesad --relay [--upstream PATH] [--relay-key PATH] [--socket PATH] [--config PATH]`: relay runtime (no vault, accounts or approver). Defaults: socket as for the daemon, upstream `[relay] upstream` or `upstream.sock` next to the socket, key `<config dir>/relays/<desktop id>.key` per desktop (legacy `relay.key` is moved on first use). `--upstream` selects one forward explicitly; otherwise every `upstream-*.sock` in `[relay] forward_dir` (default `/tmp/sesa-<user>`) is served and a request is mapped to its desktop (session, `SESA_UPSTREAM`, single personal forward).

Trust level (approver, on the laptop): `sesa agents set|edit <relay> --relay-trust shared|personal` (audited), `sesa decide <pairing id> --approve --relay-trust shared|personal` (default `shared`), `sesa approve` key `t` in a relay pairing. For requests through a `shared` relay `sesa decide`/`sesa approve` default to `once`, durations above `[relay] shared_max_grant` (default 15m, once..1h) are refused (also `sesa grants add --host <relay host>` and grant edits), and a warning is shown. `sesa agents` lists a `RELAY TRUST` and a `REMOTE TRUST` column.

Per-agent override ([ADR 0033](adr/0033-per-agent-remote-trust.md)): `sesa agents set <agent> --remote-trust inherit|personal|shared` marks one remote agent as trusted (`personal`, single-user account: its requests through a shared relay get normal grants) or limited (`shared`, on a personal relay); `inherit` removes the override. `sesa decide <id> --approve --remote-trust personal|shared` and `sesa approve` key `u` set it together with an approval of a request through a relay (also for a pairing: the new agent). Warning: every user of that remote account who can read the agent's token can use its grants. Approver action (presence rules as for `--relay-trust`), audited as `agent_remote_trust_changed`; agents cannot set it.

Host binding of grants (approver, on the laptop): `sesa grants add|duplicate --host H` (`*` = any caller, local or remote; default: the agent's binding, for a remote agent its relay host); `sesa grants edit <id> --host H|'*'` or `--local-only` (remove the host binding; the two conflict). `sesa approve` shows a request from a relay as `Host: REMOTE: <host>`, `Via: relay user ...`, `Caller: reported by relay (unverified)` plus the reported chain and project; a relay pairing as `RELAY PAIRING: host ... user ... machine ... (self-reported)` with the key fingerprint. Approver commands are not available on the remote host (the relay refuses the role).

## Hub mode: `sesa hub` (H1a, hub host)

Run on the hub (`sesad --hub`, [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md)); guide: [integration/hub.md](integration/hub.md). The gateway entries are edited with comment-preserving `config_edit` and the daemon is asked to reload; a new or changed gateway is a guarded change (`sesa config accept`).

| Command | Description |
| --- | --- |
| `hub status` | gateways (and enrolled approvers, approver socket, notification channels): tunnel state (`connecting`, `up`, `backoff (failures N, retry in ...)`), last connect, relay paired (host), trust, last seen, last ssh error; `--json`: `{"hub": {"gateways": [...]}}`; exit 1 when the daemon is not a hub |
| `hub key [--force]` | creates `<state dir>/hub/id_ed25519` (ed25519, no passphrase, 0600) and prints the public key and the restricted `authorized_keys` line for the gateways |
| `hub gateway add <name> --ssh <dest> [--ssh-option K=V]... [--trust shared\|personal] [--forward-dir DIR] [--known-host-fingerprint SHA256:...]` | validates, fetches the gateway's host keys (`ssh-keyscan`), shows the fingerprints and asks (headless: the given fingerprint must match, otherwise nothing changes), appends the confirmed keys to `<state dir>/hub/known_hosts`, adds `[[hub.gateway]]`, reloads; the daemon holds the change until `sesa config accept` |
| `hub gateway list` | the configured gateways (name, destination, trust, options, forward directory) |
| `hub gateway remove <name> [--forget-host-key]` | removes the entry (applies at once, the tunnel stops at the reload); `--forget-host-key` also deletes its known_hosts entry; the relay pairing stays (`sesa agents remove`) |
| `hub gateway test <name>` | ssh login with the strict hub settings (`-N`, no forward, 8 s) and the live tunnel state; exit 0 only if the login works and the tunnel is `up` |
| `hub tunnel restart <name>` | ends the supervised ssh process; the tunnel reconnects at once (request `hub_tunnel_restart`, approver only) |

| `hub approver add <name> --pubkey 'ssh-ed25519 ...' [--can-unlock]` | enrolls a remote approver (`[[hub.approver]]`; a guarded change: `sesa config accept` on the hub terminal) |
| `hub approver list` | enrolled approvers: name, fingerprint, unlock right, live connections |
| `hub approver remove <name>` | removes the enrollment; applies at once, its connections end within seconds |
| `hub attach <name> --ssh <dest> [--ssh-option K=V]... [--socket-path PATH] [--approver-name N] [--ssh-config FILE] [--enroll [--can-unlock\|--no-unlock]] [--dry-run] [--yes]` | **desktop:** writes the managed ssh block `Host sesa-hub-<name>` (`LocalForward` of the hub's approver socket, ControlMaster) into `~/.ssh/config.d/sesa`, asks before it adds the `Include` line (a backup is kept), registers the hub with the local daemon and prints the public key and the enrollment command; `--dry-run` shows the plan. **`--enroll` (U2):** then runs `ssh -t <dest> "sesa hub approver add ... && sesa config accept"` in this terminal (polkit asks there; needs a terminal and `sesa` in the hub's non-interactive PATH) and waits up to 20 s for `attached`; `--can-unlock` (default) / `--no-unlock` sets the approver's unlock right; with `--dry-run` the remote command is printed. An old `sesa remote` entry of the same host is pointed out (removed only after you answer yes). Example: `sesa hub attach office --ssh office --enroll` |
| `hub detach <name> [--ssh-config PATH]` | **desktop:** removes the attach record and the managed block (the approver key item stays in the vault) |
| `hub setup --desktop [--dry-run] [--yes]` | **office computer (U3):** makes this machine a desktop hub in one step: sets `[hub] desktop = true` in `config.toml` (comments kept; enabling is not a guarded change), enables and (re)starts the systemd user unit `sesad.service` (a running daemon is restarted only after you confirm: "restarting locks all accounts", or `--yes`; a daemon started by hand is stopped and replaced by the unit; without a unit it prints how to install `contrib/systemd/sesad.service` and falls back to stopping/starting the daemon itself), checks lingering (prints `sudo loginctl enable-linger <user>`, never runs sudo) and ends with the mode, the approver socket, the `sesa hub attach <name> --ssh <this host> --enroll` command for the other computer and the hub-side `sesa doctor` checks. `--dry-run` lists the steps only; `--json` prints the summary (`actions`, `mode`, `approver_socket`, `attach_command`, `held`, `checks`) |
| `hub targets` | **desktop:** attached hubs with state (`connecting`, `attached`, `ssh_down`, `not_enrolled`, `refused`), vault state, pending count, unlock right, last error; `--json` includes the public key |

Remote approvers (H1b, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md)): `sesa hub attach` on the desktop, `sesa hub approver add` + `sesa config accept` on the hub, then `sesa --hub <name> pending|approve|decide|unlock|lock|status|config pending|config accept ...`. Master password and TOTP are read as for local unlocks (`--password-stdin`) and travel over the connection; they are never logged. Audit lines show `approver=<name>`.

Pairing a gateway: `sesa relay pair` on the gateway, `sesa approve` / `sesa decide` on the hub. `SESA_HUB_SSH` names another ssh program. `sesad --hub [--config PATH] [--state-dir DIR] [--socket PATH]` starts the hub headless.

## Diagnosis: `sesa doctor` (U1)

`sesa doctor [--hub NAME | --all-hubs] [--json]` checks the local installation and, on request, the attached hubs, and prints one line per check: `[ok  ]`, `[info]`, `[warn]` or `[fail]`, the check id, the finding, facts below it and the command that fixes it (`->`). It never changes anything, prints no secrets and works with the daemon down (the daemon checks are then skipped with a `fail` on `daemon.running`). Exit code 0 if no check failed, 1 otherwise (`warn` and `info` do not fail).

On Windows the local installation checks differ: `bin.sesa-gui` shows the version from the program's version resource (the GUI is not started) and warns when its release differs from the CLI's; `autostart.task` replaces `systemd.unit`: the per-user logon task `\sesa\sesad-<SID>` exists, is enabled and starts the `sesad.exe` that runs (else the one next to `sesa.exe`); fix: `sesa daemon install`. `gui.binary` checks `sesa-gui.exe` where `sesad` trusts it, with the daemon's own rule (no link, not changeable by other users: else warn); an installation that your own programs can replace (not owned by administrators) is reported as `info`. `systemd.linger`, `polkit.*`, `gui.desktop`, `gui.running` and `gui.tray` are not emitted; Windows Hello is covered by `approver.hello`.

`--json`: `{"passed": bool, "checks": [{"id", "status", "title", "detail", "fix"}]}`; the ids are stable. The same checks are a library call for other front ends: `sesa_client::doctor::run(Opts) -> Vec<Check>`.

| Id | What it checks |
| --- | --- |
| `bin.sesa`, `bin.sesad`, `bin.sesa-gui` | every copy in `PATH` (`which -a`); an earlier copy with another version (or, for the GUI, other content) shadows a later one (warn); a symlink into another directory is noted; `sesa-gui` is never started |
| `config.parse` | `config.toml` parses |
| `daemon.running` | the daemon answers (fail with `sesa daemon start` otherwise) |
| `daemon.version` | running daemon against this CLI and the installed `sesad` |
| `daemon.exe` | the running `sesad` file was replaced or deleted by an update (`/proc/<pid>/exe` says "(deleted)"): fail, restart it |
| `daemon.proc` | the daemon can read `/proc/<pid>` of its clients (presence and GUI trust checks need it); fails in a sandboxed unit. Answered by the new request `self_check` (0.2.8+) |
| `systemd.unit` | `sesad.service` installed, enabled, active; the running daemon runs in it; sandbox directives (`PrivateTmp`, `ProtectHome`, ...) in the unit file |
| `systemd.linger` | `loginctl` lingering; a warning when the machine is a hub or desktop hub (sesad stops at logout otherwise) |
| `polkit.action`, `polkit.pkcheck`, `polkit.agent` | only when `polkit` is among `[approver] methods`: policy `org.sesa.quick-unlock` installed (`pkaction`), `pkcheck`, `pkttyagent` (password prompt over ssh) |
| `gui.desktop` | menu and autostart entries of this user (`~/.local/share/applications/sesa*.desktop`, `~/.config/autostart/sesa*.desktop`) whose `Exec=` `sesa-gui` no longer exists (left by `scripts/install.sh --desktop` after a switch to the Debian package; it hides the package's menu entry): fix `rm <file>` |
| `update.available` | a newer release than this `sesa`, as last seen by the GUI (`state_dir/update.json`); no network request; absent when up to date, unknown or `[update] check = false` |
| `gui.binary`, `gui.running`, `gui.tray` | `sesa-gui` where the daemon trusts it (next to `sesad` or `[approver] gui_path`); a running GUI whose binary was replaced ("Quit in the tray or `pkill -x sesa-gui`") or that runs from another path; the tray host `org.kde.StatusNotifierWatcher` on the session bus of a graphical session (`gnome-shell-extension-appindicator`) |
| `config.pending`, `config.relay` | held guarded changes (`sesa config pending`); a `[relay]` section left on a machine with its own vault (info) |
| `hubside.mode`, `hubside.socket`, `hubside.approvers`, `hubside.held` | this machine as a hub: mode (a `[hub]` section the running daemon does not know yet: restart), approver socket path, enrolled approvers and their connections, a held enrollment |
| `hubs.attached` | without `--hub`/`--all-hubs`: the attached hubs are only listed |
| `hub.<name>.link` | state of the link and the last error mapped to the troubleshooting hints (hostname not resolvable, ssh exit 0, `open failed` / wrong socket path, `vault_locked`, `not_enrolled`, `refused`, sshd forward policy) |
| `hub.<name>.ssh` | `ssh -G` of the managed block `sesa-hub-<name>` against the stored destination and the approver socket the daemon expects |
| `hub.<name>.version` | the hub's version (it reports it in the handshake, 0.2.8+) against this daemon; releases that differ warn (the SSO relay needs 0.2.7+ on both) |

With the global `--hub NAME` (or `--target`) only that hub is checked. Checks that need the daemon do not need an approver session (no presence prompt). Walk-through of the findings: [integration/hub.md](integration/hub.md#office-pc-with-remote-approval-from-the-laptop-adr-0036).

## Field picker and profiles

**Item browsing is GUI only (S1a).** `sesa items` and `sesa pick` never list the vault for a human: without an agent identity they fail with exit code 3 ("item browsing is only available in the sesa GUI; agents use `sesa items` with their identity"). With an agent identity (`--agent`, `--key-file`, `--token-file`, `SESA_AGENT`/`SESA_TOKEN_FILE`, or `.sesa/agent.toml` of the project) they behave like the MCP tool `list_items`: only the items inside the agent's search scope, metadata only (names, type, path, field names, never values), no scope = an error naming the missing scope, outside-scope items never listed. `sesa pick` for an agent chooses from that list and prints mapping / `sesa run` command / profile (no values). `sesa items policy` is an approver command (needs a session).

```bash
sesa pick                                              # interactive (agent identity): fuzzy item of the search scope, multi-select fields, target names (prefilled by convention)
sesa pick --item "prod db" --auto --prefix DB          # headless: DB_USER=username,DB_PASS=password,...
sesa pick --item "prod db" --auto --format run         # ready command; --format profile prints TOML; --save NAME stores it
sesa profile save db --item vw://home/alice/personal/<uuid> --map DB_USER=username,DB_PASS=password
sesa profile list | show db | remove db
sesa run --profile db --reason "migrate" -- ./migrate.sh
```

Profiles are stored in `$XDG_CONFIG_HOME/sesa/profiles/<name>.toml` (Windows: `%APPDATA%\sesa\profiles`) (mode 0600) with `item`, `map`, optional `reason`; `--item`/`--map` override them.

## Servers and accounts

```bash
sesa server add                                         # wizard: URL -> connection test -> SSO detection -> id
sesa server add --id home --url https://vault.example.org --sso auto   # headless (auto = detect; --skip-test with explicit --sso)
sesa server list | test home | edit home --url ... --sso true | remove home
sesa account add --server home --email me@example.org --auth password --default
sesa account list | remove me
```

The configuration is edited with comments preserved, validated (`sesa-core`), written atomically with mode 0600, and the daemon is reloaded if it runs. `account add` offers to log in. `server test` reports reachability, server name and version, `/api/alive` and SSO (`GET /identity/sso/prevalidate?domainHint=x`; 200 with a token means enabled, an error answer means disabled; checked against Vaultwarden 1.37.5). Exit code 1 if unreachable.

## Agent commands

```bash
sesa pair --name my-agent [--key-file F] [--force]          # Ed25519: creates agents/my-agent.key (0600), waits for approval, stores the agent id
sesa pair --name my-agent --bearer [--token-file F | --print-token]   # old behavior: bearer token (0600) or printed
sesa mcp  [--agent NAME | --key-file F | --token-file F]
sesa run  --item REF --map M --reason "why" [--no-mask] [--no-wait] [--quiet] -- CMD ARGS...
sesa run  --grant ID -- CMD ARGS...                 # reuse an approval by its grant id
sesa run  --map DB_USER,DB_PASS --hint netbox --reason R -- CMD   # item-less: the approver picks the item
sesa run  --grant G1 --grant G2 -- CMD                           # several approvals in ONE call
sesa run  --item A --map NETBOX_TOKEN=password --item B --map SWITCH_PASS=password --reason R -- CMD
sesa ssh  [--proxy URL] [--jump HOP]... [--forward-agent] [--shell S] [--user U] [--port P] [--key ITEM] [--item REF --map M | --grant ID ...] --reason R HOST -- CMD   # remote command (ADR 0038, X1)
sesa ssh --session PROFILE [--user U] [--port P] --reason R HOST -- CMD...   # commands on the CLI of a router, switch or firewall (ADR 0045, D1)
sesa scp  [--proxy URL] [--jump HOP]... [-r] [-O] [-l USER] [-P PORT] [--key ITEM] --reason R SRC DST                  # file transfer, one side host:path (ADR 0038, X4)
sesa run  --pty ... -- CMD                                      # command on a pseudo terminal
sesa run  --render app.conf.tpl[:app.conf] ... -- CMD --config '{{file:app.conf.tpl}}'
sesa run  --item uri:https://netbox.example.org --map NETBOX_TOKEN=password -- CMD   # find the item by URL (P2.10b)
sesa run  --item prod --file CERT=attachment:client.pem --file KEY=ssh.private_key -- curl --cert '{{file:CERT}}' --key '{{file:KEY}}' URL   # files (P2.11)
sesa get  --item REF --map M --reason "why" [--format env|dotenv|json]
sesa renew | sesa my-grants
sesa secret new --name "switch admin" --username admin --uri https://sw1=host --purpose "switch admin password"   # sesa GENERATES the value
sesa secret new --existing "core switch" --target-field password --purpose rotate    # overwrite a field of an existing item (after placing)
sesa secret list
sesa secret new --name "ha token" --purpose "import" --value-file secrets/ha_token [--remove-source] [--trim none]   # origin imported-file; any readable path
sesa secret new --name x --purpose p --value-stdin < file      # origin: piped via stdin; not verified whether it was in a model context
sesa run  --capture "ha token" --reason R -- sh -c "tr -d '\\n' < secrets/ha_token"   # capture-only: no secret injected, the COMMAND needs approval
sesa run  --secret SECRET_ID --map SW_PASS -- CMD ARGS...    # use a secret you created (same as --item secret:ID)
```

**Capture-only runs.** `sesa run --capture NAME[=stdout|first-line|regex:RE]` (repeatable) stores the command's output as a NEW login item NAME (field `password`, origin `captured`); output is buffered and printed masked. Without `--item/--map/--grant/--profile` nothing is injected and an approver must approve the COMMAND (`sesa approve`: command, cwd, capture names; `t` duration, once = this run only; `c` pattern, default the exact command). A longer duration remembers the command pattern as an `exec` grant (`sesa grants` shows kind `exec`; editable, revocable; it never gives access to a secret). If the command fails or nothing can be extracted, nothing is stored (exit 1). With `--item/--map` the capture works as part of a normal run.

**Agent identity.** Agent-role commands (`run`, `secret`, `get`, `list`, `my-grants`, ...) without `--agent`, `--key-file`, `--token-file`, `SESA_AGENT`, `SESA_TOKEN_FILE`, `SESA_TOKEN` use the project paired through `.sesa/agent.toml` (git root of the working directory, the main working tree for a git worktree inside the repository, or `SESA_PROJECT`) and its key file, the same detection as `sesa mcp --agent auto`; otherwise the usual "no agent credentials" error. `SESA_VERBOSE=1` prints the identity used to stderr.

`sesa run` prints `sesa: grant <id>` to stderr (never stdout) after a successful access; `--quiet` suppresses it. With `--grant` the item/mapping may be omitted; a rejected handle exits 3 with the machine-readable code (`unknown_grant`, `revoked`, `expired`, `consumed`, `lease_expired`, `command_not_covered`, `binding_mismatch`). Without `--item`, targets in `--map` need no selector. `REF` is a name, UUID or `vw://instance/account/scope/item`. `sesa run` injects the values as environment variables of CMD only (`SESA_AGENT` and `SESA_TOKEN*` are removed from its environment), forwards SIGINT/SIGTERM and returns CMD's exit code. The child's stdout/stderr are pipes (not a TTY). On Windows the command runs in a Job Object: Ctrl+C, Ctrl+Break, closing the console and a timeout end the whole job.

### Items by URI, cards and identities (P2.10b, [ADR 0013](adr/0013-uri-matching.md))

`--item uri:<url-or-host>` (also `--item` inside multi-part calls, MCP `item`) names an item by the login URI stored in it. A missing scheme means `https`; `host`, `host:port` and full URLs work. The daemon searches the items of all unlocked accounts and uses each stored URI's Bitwarden match type (default Domain: same registrable domain, subdomains and ports ignored; Host, Starts with, Exact, Regular expression, Never as set in the vault; the account-wide "default URI match detection" setting is not read).

- **One match:** the request continues as an ordinary request for that item; a resulting grant binds to the item, not to the URI.
- **Several matches:** the request becomes a pick request. `sesa approve` shows `URI <uri>: N matching items; you pick one of them` and offers only those candidates; naming another item is refused. The mapping must be given as `NAME=selector`.
- **No match:** the user is asked to pick the item (`sesa approve` shows `NOT FOUND`, the search is prefilled with the host); denied or timed out: error `not_found`.
- **Scope warning switch:** `agents set --restrict-requests on` (meaning "warn when outside scope" since A1) only flags items outside the agent's search scope in the approval; the scope never limits `uri:` requests, the approval stays the control.
- **Several parts:** a `uri:` part in a multi-part call must match exactly one item, otherwise the call fails and asks for a more specific URI or the `item_ref`.

Selectors for the other item types (use them in `--map`, `NAME=selector`; `*` expands to all non-empty properties):

| Item type | Selectors |
| --- | --- |
| login | `username`, `password`, `totp`, `notes`, `uri[n]`, `field:<name>` |
| card | `card.number`, `card.code`, `card.cardholder` (alias `card.holder`), `card.brand`, `card.exp_month`, `card.exp_year`, `card.expiry` (`MM/YYYY`) |
| identity | `identity.title`, `first_name`, `middle_name`, `last_name`, `address1`, `address2`, `address3`, `city`, `state`, `postal_code`, `country`, `company`, `email`, `phone`, `ssn`, `username`, `passport_number`, `license_number` (each prefixed `identity.`) |
| secure note | `notes` |

`field:<name>` on a Bitwarden linked custom field returns the property it links to (pickers show `linked -> password`); linked fields are not part of `*`. Suggested environment names: `card.number` -> `<PREFIX>_CARD_NUMBER`, `card.cardholder` -> `_CARD_HOLDER`, `identity.first_name` -> `<PREFIX>_IDENTITY_FIRST_NAME`, and so on. Card numbers are masked in all usual spellings (digits only, groups of four with spaces or dashes, 4-6-5 for 15 digits).

#### Several grants or items in one call

`--grant` may be repeated, and `--item` with its `--map` may be repeated (each `--map` binds to the preceding `--item`; a `--map` without a preceding `--item` is an item-less group). Grants, item groups and item-less groups can be mixed. The daemon evaluates every part on its own; if any part needs approval the approver gets **one combined request** that lists all parts (parts already covered by a live grant are shown as such) and one decision approves or denies all of it. Every approved item gets its own new grant (`sesa: grant <id>` is printed once per part); the values of all parts end up in the one environment of CMD and in the masker. Environment target names must be unique across all parts (a duplicate is rejected). Item-less targets of the combined request may come from different items: `sesa approve` offers `[p]` repeatedly for the still open targets, headless `sesa approve <id> --group ITEM MAPPING --group ITEM2 MAPPING2` (also `sesa decide`). `sesa get` takes a single item/grant only. In MCP the same is `run_with_secrets { grants: [...], items: [{item, mapping}, ...] }`.

#### Nesting is refused

Never run `sesa run` inside `sesa run` (or `run_with_secrets`): the command of a run gets `SESA_RUN_DEPTH=1`, and an inner `sesa run` (that variable set, or a `sesa run`/`sesa mcp` among its ancestor processes) exits 2 with `nested sesa run is not supported: pass several --grant/--item to one sesa run`.

#### `--pty`

Windows uses ConPTY; because ConPTY redraws the screen, parts of values may reappear after redraws.

`sesa run --pty -- CMD` runs CMD on a pseudo terminal: sesa's own stdin and stdout must be terminals (otherwise exit 2); the MCP server never uses a pty. CMD gets the slave as stdin/stdout/stderr and as controlling terminal (own session), the window size is copied and `SIGWINCH` is forwarded; sesa's terminal is put into raw mode and restored on every exit path (also after a panic or a signal). **stdout and stderr are merged** (a terminal has one output stream) and pass through the masker; what you type is passed on **unmasked** to CMD (the terminal echo of a typed secret is masked like any other output). The exit code is propagated. Only output mode `masked` works with `--pty`; `--no-mask` and the modes `exit-code-only`/`none` are errors (a terminal session would show the output). `sshpass -e ssh host` with `--pty` is the usual interactive use.

#### `--file`: attachments and fields as files (P2.11, [ADR 0014](adr/0014-attachments-and-file-delivery.md))

`--file NAME=selector` (repeatable; MCP: `file_mapping`) hands a field or an attachment to the command as a FILE instead of an environment value. Any selector works: `--file CERT=attachment:client.pem` (an attachment, quoted when the name has special characters: `attachment:"my file.pem"`; `attachment#<id>` by attachment id), `--file KEY=ssh.private_key`, `--file TOKEN=password`. Like `--map` it binds to the preceding `--item` (put the `--map` entries of an item before its `--file` entries). The command gets the environment variable NAME set to the PATH, and `{{file:NAME}}` in the command arguments is replaced by it (argv verbatim; a shell command string is shell-quoted) and inside `--render` templates (`{{file:NAME}}` inserts the path). The names of `--file` targets and `--render` files share the `{{file:NAME}}` namespace; names must be unique.

| Flag | Meaning |
| --- | --- |
| `--file NAME=selector` | deliver the selector as a file; NAME is the environment variable and the placeholder name |
| `--file-mode memfd\|fifo\|tmpfs` | how the content is handed over (default `memfd` on Linux, `tmpfs` elsewhere); see below |
| `--file-max-reads N` | with `fifo`: how many readers may read the content one after another (default 1) |
| `secret new --attach NAME=PATH` | store a file as an attachment (see [Creating secrets](#creating-secrets-sesa-secret)) |

Attachments are **never** part of `--map`, `sesa get` or the environment: an attachment in plain `--map` is an error (`target X is an attachment: deliver it as a file with --file X=<selector>`), reveal is denied (`attachments can only be delivered to commands as files (sesa run --file), never revealed`), and an attachment larger than `[limits] attachment_max_bytes` (default 10 MiB, at most 16 MiB) stops the run with an error ending in `(raise [limits] attachment_max_bytes to allow it)`. `*` does not include attachments; they must be granted by name. Item pickers and `list_items` show attachments with name and size only.

| | `memfd` (Linux default) | `fifo` | `tmpfs` |
| --- | --- | --- | --- |
| What it is | sealed anonymous in-memory file (`memfd_create`, sealed against write/shrink/grow after filling); path `/proc/self/fd/N` | named pipe in a private 0700 directory below `$XDG_RUNTIME_DIR/sesa/render/<random>/` written by a helper thread | 0600 file in the same kind of private directory |
| Lifetime | the child process tree that inherited the descriptor | one read by default (`--file-max-reads`); unlinked after the last read, a later open fails instead of hanging | until the command ended (also when the child dies by signal; `sesa` forwards SIGINT/SIGTERM and cleans up); stale directories older than 1 h are swept at the next run (after a crash) |
| Re-open / seek | yes | no (readers must come one after another) | yes |
| Works through `sudo`, `su`, `env -i`-like fd-closing wrappers | no | yes (a path) | yes |
| Other containers / namespaces | no | no (path not visible) unless the runtime dir is mounted | only with a bind mount of the file |
| On disk | never | never (a pipe) | only on tmpfs (a warning is printed when `$XDG_RUNTIME_DIR` is not one) |
| Visible to | processes of the same uid that can open `/proc/<pid>/fd/N` of the child, root | whoever opens it first (one reader) | every same-uid process and root while the command runs |

Windows: there is no `memfd` or `fifo`; `memfd` falls back to the `tmpfs` mode, which is an owner-only file below `%LOCALAPPDATA%\sesa\tmp` (on disk). Rendered files (`--render`) live there too.

Details: memfd clears `FD_CLOEXEC` only for the child (`pre_exec`), so the path is valid only inside the child process tree that inherited the descriptor: not after `sudo`/`su` or wrappers that close inherited descriptors, not in other containers or namespaces, and not when the tool itself closes inherited fds. Without `$XDG_RUNTIME_DIR` the private directory is `/dev/shm/sesa-<uid>` on Linux and a directory `sesa-<uid>` in the temp dir elsewhere, with a warning. Fifo and tmpfs files keep the attachment name when it is a plain name (the extension helps tools). `--pty` supports files too (memfd descriptors are inherited).

**Tools that need a file path.** Environment variables are not enough for tools that want a path:

```bash
sesa run --item cluster --file KUBECONFIG=attachment:kubeconfig.yaml --reason R -- kubectl get pods     # KUBECONFIG=<path> is set
sesa run --item cluster --file KC=attachment:kubeconfig.yaml -- kubectl --kubeconfig '{{file:KC}}' get pods
sesa run --item api --file CERT=attachment:client.pem --file KEY=attachment:client.key -- curl --cert '{{file:CERT}}' --key '{{file:KEY}}' https://api.example.org
sesa run --item deploy --file ID=ssh.private_key --file-mode tmpfs -- ssh -i '{{file:ID}}' host
sesa run --item pgp --file K=attachment:key.asc -- gpg --import '{{file:K}}'
```

- `kubectl`: `KUBECONFIG` env or `--kubeconfig`; memfd is fine.
- `curl --cert/--key`: curl may read a file more than once, so use `memfd` or `tmpfs`, not `fifo`.
- `ssh -i`: since X1 `sesa run` refuses `ssh` while `[ssh_exec] refuse_in_run = true` (default); use `sesa ssh --key deploy host -- CMD` (the key never leaves sesad) or set `refuse_in_run = false`. OpenSSH insists on mode 0600 and ownership by the user; `/proc/self/fd/N` of a memfd works in most versions; if not, use `--file-mode tmpfs`. ssh may read the key more than once, so `fifo` is unsuitable.
- `gpg --import`, `openssl ... -in`: memfd or tmpfs; `fifo` only for tools that read exactly once.
- `docker` / `podman`: the container does not see `/proc/self/fd` of the host; pass the content by environment variable where the image supports it, or bind-mount the `tmpfs` file (`-v '{{file:KEY}}:/key:ro'`).
- `sudo` closes inherited descriptors: use `--file-mode tmpfs` (or run only the tool that needs the secret under sesa, not `sudo` itself).

#### `--render`: config files with secrets

`--render TEMPLATE[:TARGET]` (repeatable; MCP: `files: [{template, target?}]`) renders a template into a private file for the command. Template syntax: `{{ NAME }}` with an optional filter `{{ NAME | json|yaml|shell|url }}` (`json` JSON string literal, `yaml` double-quoted scalar, `shell` POSIX single quoting, `url` percent-encoding); `{{{{` and `}}}}` are literal `{{` and `}}`. NAME must be one of the environment targets of the request, otherwise the run stops before spawning (the error names the template, line and NAME, never a value). The file is created in `$XDG_RUNTIME_DIR/sesa/render/<random>/` (directory 0700, file 0600; sesa refuses to run without `XDG_RUNTIME_DIR` and warns if it is not a tmpfs). `{{file:NAME}}` in the command line (NAME = template file name, or the file name of TARGET) is replaced by the rendered path; this is plain text substitution, not shell expansion. With `TARGET` a symlink is created there (relative to the working directory) pointing to the rendered file; an existing regular file or foreign symlink is never overwritten, a stale link of sesa's own is replaced. File, directory and symlink are removed when the command ends (normal and non-zero exit, timeout, SIGINT/SIGTERM, panic); at startup sesa also removes render directories older than one hour that belong to the user. The approval shows `renders N file(s): <template names>` and the audit log records template names only. Rendered files contain the values in plain text for the lifetime of the command: they are not masked, so a command that prints the file shows it unmasked in encoded forms the masker does not know (see the threat model).

#### `sshpass`

`sesa run` refuses `ssh`, `scp`, `sftp` and `sshpass` by default (`[ssh_exec] refuse_in_run = true`, ADR 0038; since X3 also `sshpass`), also behind wrappers and shells (`env`, `timeout`, `sudo`, `sh -c`, `bash -ec`, `script -qec`, `unbuffer`, `expect -c 'spawn ...'`, `find -exec`, `eval`) and in quoted or escaped spellings (`\ssh`, `s''sh`, `$'ssh'`): use [`sesa ssh`](#sesa-ssh-ssh_exec-adr-0038-x1), which logs in with the vault password of a login item (URI `ssh://host`) itself. Setting `refuse_in_run = false` (a weakening change, held until an approver confirms it) allows all four again.

With `refuse_in_run = false`, `sshpass -e` takes the password from `SSHPASS`: `sesa run --item ssh-host --map SSHPASS=password -- sshpass -e ssh host cmd`. A command line with `sshpass -p ...` is refused (exit 2, MCP error) with `use sshpass -e (SSHPASS from the environment); -p exposes the password in the process list`; `sesa run --allow-argv-secret` overrides it for the CLI (never for MCP).

`sesa get` uses reveal mode: denied unless `policy.allow_reveal = true` (exit 3). `--format env` prints shell-quoted `KEY='value'` lines; `--json` forces JSON.

### Output mode and command binding

- `--output-mode` / key `o`: `masked` (default) shows masked stdout/stderr and the exit code; `exit-code-only` shows only the exit code (output is read and dropped); `none` shows only success/failure (exit code 0 or 1). It applies to `sesa run` and to the MCP server; the daemon returns it with the access, agents cannot widen it.
- `--command-pattern` / key `c`: glob over the whole command line, `*` = any run of characters, `?` = one character, no other special characters (an exact command containing `*`/`?` therefore matches more broadly). A `once` approval of an `ssh` / `scp` command without a pattern is not a glob: it serves exactly that command line (any length, several lines). `grants duplicate` of such a grant needs `--command-pattern` or `--clear-command-pattern`, and `grants edit` can only remember it with a pattern. `sesa run` sends its argv shell-quoted and joined (`sesa run ... -- psql -c 'select 1'` is `psql -c 'select 1'`). A command that does not match, or a request without a command, needs a new approval ("the command is not covered by the existing grant"). `sesa get` (reveal) never matches a command-bound grant. Approving again for the same item replaces the previous output mode and pattern.
- `sesa grants` and `sesa my-grants` list `OUTPUT` and `COMMAND`; the pending list shows the command.

### `sesa ssh` (`ssh_exec`, [ADR 0038](adr/0038-ssh-tools-for-agents.md), X1)

```bash
sesa ssh [--proxy URL] [--jump HOP]... [--forward-agent] [--shell posix|cmd|powershell] [--user U] [--port P] [--key ITEM] [--reason R] [--no-mask] [--no-wait] [--quiet] HOST -- CMD [ARGS...]
sesa ssh --item "db admin" --map DB_PASS=password --reason R HOST -- 'psql -h db -c "select 1"'   # secrets for the REMOTE command
sesa ssh --grant ID HOST -- CMD                      # a grant (item secrets and/or a command pattern like `ssh web1 systemctl status *`)
```

Runs one command on a remote host through the system `ssh` and prints its masked output (MCP: tool `ssh_exec { host, command, reason, user?, port?, key?, timeout_secs?, grant/grants/items/item+mapping/profile/targets+hint }`). Several words after `--` are joined with spaces like `ssh` does; a single word is passed on as a shell string.

- **Approval.** The command is approved as the string `ssh <host> <command>` (`ssh -p PORT user@host <command>` only when port or user were given, so a pattern `ssh web1 *` never covers another user or port). With `--key` the daemon inserts the key's fingerprint: `ssh -i SHA256:<fp> web1 <command>`, so a grant for one key (or for the local ssh-agent) never covers another key; a pattern for a vault key reads `ssh -i SHA256:<fp> web1 *`. Grants, durations, output modes, command patterns and masking behave exactly as for `sesa run`; without secret inputs the approval is the one of a command without secrets. The approver sees the reason and a context line: `key: <item> (<fingerprint>) from the vault; signs only for this command` or `key: local ssh-agent (not from the vault); sesa does not approve the key use`. The host is resolved with `ssh -G` (hostname, port, user are shown in the audit entry only; names stay as the user wrote them in `~/.ssh/config`).
- **Jump hosts (J1).** `--jump HOP` (repeatable, `-J`, at most 3; `[user@]host[:port]` or an ssh alias; MCP `jump`, also for `ssh_su_exec` and `ssh_copy`) routes the connection through the hops in order. sesa builds the route with hardened inner `ssh -W` commands; every hop has its own login (vault key, local agent or vault password), its own pinned host key in sesa's inventory and its own askpass socket. The approval string is `ssh -J bastion web1 <command>` (a grant covers only the same route) and the approval lists every hop with its login and host-key fingerprint. Without `--jump`, a `ProxyJump` of `~/.ssh/config` becomes the same route and a route remembered in the host inventory (`via`) is reused; a `ProxyCommand` of the config runs unhardened (no password login) and the approval says so. The key of a host behind a hop is learned through the route: a first approval "learn the host key only, nothing is run on the host" (the jump hosts are logged in to, nothing is authenticated or run on the destination; always asked, never remembered), then the normal approval with the fingerprint the client reported through the route (sesad does not scan it). Patterns match the route hop by hop: a `*` crosses neither a hop nor a hop's login (`~i=`/`~pw=`) decoration. See ADR 0038, "Jump hosts (J1)".
- **Windows remote hosts (R1).** `--shell cmd|powershell` (MCP `shell`) delivers `--item`/`--map`/`--grant`/`--render` values to a Windows host through Windows PowerShell; default: the shell sesa detected for the host, else `posix`. The approved string then reads `ssh --shell cmd <host> <command>`. Not with `--su`. Details and limits: [ssh-agent.md](integration/ssh-agent.md#windows-as-the-remote-host).
- **Proxies ([ADR 0047](adr/0047-proxies-for-ssh-tools.md)).** `--proxy URL` (MCP `proxy` on `ssh_exec`, `ssh_su_exec`, `ssh_session` and `ssh_copy`) connects through a proxy that already exists; sesa opens no tunnel itself. Schemes: `socks4://` (name resolved locally, IPv4), `socks4a://` (resolved by the proxy), `socks5://` (resolved locally), `socks5h://` (resolved by the proxy) and `http://` (`CONNECT`), each with `host:port` (IPv6 as `[::1]:1080`). Credentials are `user:password@` in the URL or `SESA_PROXY_AUTH=user:password`; prefer the variable, because a URL on the command line of `sesa` is visible in the process list. SOCKS4 has a user id only. The approval string is `ssh --proxy socks5h://user:***@127.0.0.1:1080 web1 <command>`; a grant pattern without `--proxy` does not cover a command with one. With `--jump` the proxy carries the first hop. The first contact through a proxy asks twice: once to learn the host key through the proxy (nothing is run or authenticated on the host), then for the command. `sesa hosts probe` and `rekey` connect directly and do not use a proxy.
- **Agent forwarding (F1).** `--forward-agent` (MCP `forward_agent`, also with `--su`; not for `sesa scp`) forwards sesa's agent identity to the destination (like `ssh -A`, but only there): the daemon opens a dedicated forward socket for this run, ssh gets `-o ForwardAgent=<socket>` (OpenSSH 8.2+), the approved string carries `-A` right after the verb (`ssh -A -i SHA256:<fp> web1 <command>`; a grant without forwarding does not cover it and the reverse; `ssh *` does not either) and the approval says "agent forwarding: sesa agent (each signature needs approval)". The forwarded agent lists the SSH keys in the agent's search scope and every signature the remote asks for is a separate approval marked "forwarded via \<host>" (`sesa approve` shows the destination and the onward host key; a remembered approval is bound to `ssh-sign-fwd <host> <onward host> <host key>` patterns, never to local ssh). `[ssh_exec] forward_agent_hosts` (globs over the resolved host name; empty = every host, so list the hosts to restrict it) restricts the destinations; the call is refused otherwise. The list matches the client-announced name: a guard against mistakes, not a boundary against a hostile client. The destination in the approval counts as verified only when sesa checked its host key through the session-bind of the run's own key login, otherwise it reads "reported by the client, not verified"; a forwarded signature without an onward host key can only be approved once; only a trusted `ssh` that is a direct child of the sesa client can use the forward socket. `sesa hosts show` / `list_hosts` show when a host was last used with forwarding. Use it only when the remote command itself has to ssh or git onward.
- **No ssh options.** sesa builds the command line: `ssh -T -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o StrictHostKeyChecking=yes [-p P] [-l U] -- HOST CMD`. Host and user starting with `-` or containing whitespace or control characters are refused. X1 uses the user's normal `known_hosts` (an unknown host fails: connect once yourself or add the key); the sesa-managed host key file and the first-contact approval are package X2.
- **Keys.** With `--key ITEM` (an SSH-key item of the vault) sesa announces the key to the daemon before the approval; the daemon serves a one-shot ssh-agent socket in its private socket directory (mode 0600) that lists only that key and signs only after the approval of exactly this command, within 15 minutes and at most 16 times, only for processes below the `sesa ssh` process, and checks the `session-bind` host key against `known_hosts` for the resolved name. `ssh` gets `-o IdentitiesOnly=yes -o IdentityAgent=<socket> -o IdentityFile=<public key file>` (the public key file, in a private temporary directory, makes ssh offer exactly that key). The socket and the file are removed when the run ends, the client disconnects or after an hour; the private key never leaves `sesad`. No second prompt: the approval covers the signature. Through a relay vault keys are not supported yet (error `vault keys for ssh_exec through a relay are not supported yet`). Without `--key` ssh uses the caller's own ssh-agent (`SSH_AUTH_SOCK`) when `[ssh_exec] local_agent = true` (default); with `false` the call fails. A missing `SSH_AUTH_SOCK` falls back to the standard agent sockets ([ssh-agent](integration/ssh-agent.md#your-own-agent-as-login-of-the-ssh-tools)).
- **Secrets for the remote command** reach it as environment variables over ssh's stdin, never in argv or in the local `ssh` environment and not in the remote command line: the remote command is a fixed POSIX `sh` bootstrap that reads `NAME=<base64>` lines until a line `.`, exports them and `exec`s `sh -c <your command>` with stdin from `/dev/null`. The remote host needs a POSIX `sh` and `base64 -d` (coreutils, busybox). Without secrets your command is passed as it is. `--file`, `--render`, `--capture` and `--pty` are not available (files come with X4).
- **Host keys (X2).** `sesa ssh` verifies the host against sesa's own inventory (below), not the user's `known_hosts`. The first `sesa ssh` to a host shows the scanned host key in the approval and needs a fresh approval even when a grant matches; a changed key fails with the old and new fingerprints (`sesa hosts rekey`).
- **Key choice (X3).** Without `--key` the daemon chooses the login (the agent cannot): (1) the key remembered for the host in the inventory; (2) SSH-key items with the custom field `ssh_hosts` (comma-separated globs over the resolved host name and `hostname:port`, not over the name the agent typed: an item keyed on an ssh-config alias must name the real host; optional `ssh_user`: comma-separated remote users) matching; (3) the user's own ssh-agent when `[ssh_exec] local_agent` (approval line `key: local ssh-agent (not from the vault)`). Several matching items become an item picker in the approval (`sesa approve` shows the candidates); the choice is remembered in the inventory and the call is repeated (`--no-wait` returns pending, a waiting call continues by itself). An explicit `--key` is used as given and never combined with a password.
- **Password logins (X3).** A login item whose URI is `ssh://host[:port]` (matched against the resolved host name only; when only the typed label would match, the approval line says which name the URI must carry) or the login remembered for the host provides the password; its username is the remote user unless `--user` is given (then only logins of that user match). The approved string is `ssh [-i SHA256:<fp>] --password <item id> [-p P] [user@]host <command>`: the daemon builds it, an announced command containing `-i` or `--password` is refused, so a grant for a key never covers a password login and a grant for one login never covers another. The context line reads `password: <item name> from the vault`. A vault key is tried first (`PreferredAuthentications=publickey,keyboard-interactive,password`); without a key only password methods are offered and no default keys. Delivery: with OpenSSH >= 8.4 (`ssh -V`) sesa sets `SSH_ASKPASS` to a `sesa-askpass` symlink (to the `sesa` binary, in a private directory), `SSH_ASKPASS_REQUIRE=force` and `SESA_ASKPASS_SOCKET` for the ssh child only; the helper sends ssh's prompt to a one-shot socket of the daemon, which answers only processes below the client, only after the approval of exactly that command, within 15 minutes and at most 3 password and 3 code prompts per run. Older OpenSSH: `sshpass -e` with `SSHPASS` in the ssh child's environment only (needs `sshpass`; the password is fetched once after the approval and masked in the output; the host facts are not collected in that run). Prompt classification (`classify_prompt`, case-insensitive, whole words): passphrase, PIN, `(yes/no`, fingerprint, `continue connecting` are refused first; then `otp`, `totp`, `2fa`, `mfa`, `code`, `passcode`, `token`, `authenticator`, `verification`, `one-time`, `two-factor` mean a code, answered with the item's current TOTP (no TOTP: the run fails with a clear message); then `password` means the password; everything else is refused. Audit: `event=password outcome=... kind=password|otp item=<id>`, never a value.
- **Config files (X4, `--render`).** `sesa ssh --item db --map DB_PASS=password --render app.conf.tpl HOST -- 'app --config {{file:app.conf.tpl}}'` renders the template locally (as `sesa run --render`; `TEMPLATE:TARGET` is refused) and sends it over the SAME ssh connection to a private remote directory (`mktemp -d`, 0700, file 0600, removed when the command ends, also on error); `{{file:NAME}}` in the command becomes its remote path. The approval stays the `ssh <host> <command>` string (with the placeholder): no second prompt and no second password or askpass round. Needs secrets for the template values, `mktemp -d` and `base64 -d` on the remote; the file name may use letters, digits, `.`, `_`, `-`; 1 MiB per file, 4 MiB together. MCP: `files: [{template}]`.
- **Host and user names.** `HOST` (also `user@HOST`), `--user` and every `--jump` hop are checked before anything is requested: not empty, no leading `-`, no whitespace or control characters, and none of `$`, `` ` ``, `;`, `%`, `'`, `"`, `\|`, `&`, `<`, `>` (the error names the character). Host names, IPv4 and IPv6 addresses (also in brackets) and ssh aliases made of letters, digits, `.`, `-` and `_` pass; jump hosts only take that narrow set. The same holds for `ssh_su_exec`, `ssh_session` and `ssh_copy`, and the daemon refuses such a target too.
- **Not supported:** stdin for the command (it gets `/dev/null`), a terminal (no `ssh -t`); file transfers are [`sesa scp`](#sesa-scp-ssh_copy-adr-0038-x4). A command that starts with `su`, `sudo` or `doas` (also behind wrappers such as `env`, `sh -c`, `script -c`, `unbuffer`, `sshpass`, expect's `spawn`, `eval`, `flock`, `find -exec`) is refused with a pointer to `--su` below.
- **Audit:** kind `ssh_exec`: the end of every run (`event=done`: command, resolved hostname/port/user, key fingerprint or `local-agent`, exit code, duration) and every signature of the one-shot agent (`event=sign`: outcome, key fingerprint, host key fingerprint); never output, values or keys.
- Exit codes as for `sesa run` (the exit code of the remote command, 255 for ssh's own errors, 2 for refused input, 6 pending, 4 denied).

#### `sesa proxy-connect PROXY HOST PORT`

The `ProxyCommand` helper behind `--proxy`: connects to `PROXY` (forms as above, credentials from the URL or `SESA_PROXY_AUTH`), asks for `HOST:PORT` and copies stdin/stdout to the socket. It needs no running daemon. You can use it in `~/.ssh/config`:

```text
Host behind-proxy
    ProxyCommand sesa proxy-connect socks5h://127.0.0.1:1080 %h %p
```

sesa treats exactly this form (sesa by name or at its installed path, no other options) as a hardened route: vault passwords are allowed and the approval names the proxy. Any other `ProxyCommand` of the ssh configuration keeps the rules described under jump hosts.

#### `sesa ssh --su USER` (`ssh_su_exec`, [ADR 0038](adr/0038-ssh-tools-for-agents.md), S1)

```bash
sesa ssh --su root [--user U] [--port P] [--key ITEM] [--reason R] [--no-mask] [--no-wait] HOST -- CMD [ARGS...]
sesa ssh --su root --su postgres [options] HOST -- CMD [ARGS...]   # a chain: root first, then postgres
```

Runs the command as `USER` on the remote host: ssh login as for `sesa ssh` (key, password or ssh-agent, host key checks), then `su - USER -c ...` on a remote terminal (`ssh -tt`); su is started by absolute path (`/bin/su`, else `/usr/bin/su`, through `env -i PATH=/usr/bin:/bin`), never found through the ssh account's `PATH`. Locally, `ssh` (and `sshpass`) are taken only from `/usr/bin`, `/bin`, `/usr/local/bin` (root-owned, not group/other-writable; otherwise the run is refused before the approval), never from your `PATH`; the PTY run uses `-o EscapeChar=none`. Your `~/.ssh/config` (`ProxyCommand` etc.) still applies. If the daemon answers "restart the agent session after an upgrade", the `sesa` of the agent is not the one installed next to `sesad`. Ctrl-C / TERM / HUP of `sesa` are forwarded to the ssh process group; the cleanup below still runs. MCP: the separate tool `ssh_su_exec { host, su_user, command, reason, user?, port?, key?, timeout_secs? }` (`su_user` is required; sudo is not supported; the secret arguments of `ssh_exec` and `files` are accepted too). The command is the plain command line, without `su` or `sudo`; it runs through `sh -c` in the su user's login environment.

- **Approval.** The string is `ssh-su [-i SHA256:<fp>] [--password <id>] [-p PORT] [user@]host --su USER [--su-password <id>] <command>`; the approval shows the ssh user, the su user and the command (`Runs as:  root via su on web1 (ssh login as deploy); su password from the vault`). Patterns work token by token like for `ssh` (`ssh-su web1 --su root *` = "this host" with that su user; `ssh *` never covers `ssh-su` and the other way round; a grant without a command pattern never serves it).
- **su password.** From a vault login item with the URI `ssh://host[:port]` (the resolved host) and the user name `USER`, typed into su's prompt once by sesa (prompt matched in English, German, French, Spanish, Portuguese, Dutch, Swedish, Polish, Russian, Chinese and Japanese: a last line without newline that ends in `:` and contains the word for password); never in argv, environment, files or logs, masked in the output. Order: your recent pick; the item remembered for this host and su user (not for an ssh login as `root`); the one such item; else (several, or none) you pick the item (with no `ssh://host` item at all the whole vault is offered). **Remembering:** after a run in which `su` accepted the typed password, the item is stored in the host inventory for that su user (also a picked one without URI; a manual choice replaces it). An item su never asked for is not stored; a rejected password removes the stored one. `sesa hosts show` lists them (`Su password:`). Only with an ssh login as `root` and no item for the host does su run without a password, and the run stops with a clear message if su asks anyway. A rejected password stops the run (one try). The daemon hands the password only to the `sesa` process that announced the run (the installed binary next to `sesad`), never to another process of the agent. **Whoever controls the ssh account `user@host` (or the agent process) can learn this su password**: the approval says so, and the review warns (`su_password_capture`) when the agent already holds an ssh grant for the same account.
- **Output.** stdout and stderr of the remote command arrive merged (one terminal), `\r\n` becomes `\n`, su's prompt and sesa's marker line are removed. The command gets no input: sesa sends one ^D after the marker, so a command that reads stdin sees end of file.
- **Secrets and files (S1b).** `--item/--map/--grant/--secret/--profile` and `--render TEMPLATE` work as for `sesa ssh` (the approval shows the mapping). They never go through the su terminal: before the su run sesa writes the values (as `NAME='...'` lines of an env file) and the rendered files into a private directory of the ssh user on the remote host (`mktemp -d`, 0700), makes it readable for the su user only with POSIX ACLs (`setfacl -m u:USER:rx` on the directory, `u:USER:r` on the files; the remote needs the `acl` package unless USER is `root`, otherwise the command is refused and nothing runs), sources the env file inside su (`set -a; . DIR/.sesa-env; set +a`; `{{file:NAME}}` becomes `DIR/NAME`) and removes the directory afterwards in every case: the stage connection stays open for the whole run and its remote script removes the directory when `sesa` says `done` or the connection ends (a killed `sesa`, a lost network), so the removal needs no further login. A failed or unconfirmed removal is printed as a warning and recorded in the audit (`note=su_secrets=staged cleanup=failed`). Nothing is staged when there are no values and no files. Password logins use two askpass prompts (stage, run; the daemon allows three); a host that refuses to accept the same one-time code twice fails at the run login. A killed remote sshd or a crashed remote host can leave the directory (the ssh user's `TMPDIR`, mode 0700). Root and the ssh user of the remote host can read the directory while the command runs. Output masking is the same as for `sesa ssh`.
- **Not supported:** `--capture`, `--pty`, `--render TEMPLATE:TARGET`, stdin (the command gets end of file), interactive sessions. Audit kind `ssh_su_exec` (ssh user, su user, `su_password=served|none`, exit code; never a value).
- **su chains.** `--su` may be repeated: `sesa ssh --su root --su postgres db1 -- psql -c 'select 1'` goes to root first and from there to postgres (at most 4 steps; MCP: `su_user: ["root", "postgres"]`). sesa nests and quotes the su calls itself; the command runs as the last user (secrets and `--render` files are staged for that user). Approval string: `ssh-su [markers] [user@]host --su root [--su-password <id>] --su postgres [--su-password <id>] <command>`, one `--su` per step, each followed by the daemon's `--su-password` marker when sesa has a vault login for that step. The approval shows the chain ("su chain: technik → root (password: ITEM) → postgres (no password) → command"); "this host" keeps the whole chain, and a grant covers exactly that chain (not one step of it, not another order, not a longer one). Passwords: the first step as for a single `--su` (including the approver's pick and the manual choice); a later step is chosen the same way (your pick, the remembered item, the one login item with an `ssh://host` URI whose user name is that step's user, else you pick; no manual re-choice), and gets none when it follows `root` (su from root never asks). Each password is typed only into the prompt of its own step, at most once; a second prompt of a step, or a prompt of a step without a password, stops the run with a message that names the user. The request review reports `runs_as_user` as high as soon as one step is `root`.
- **No hand-built switch.** `sesa ssh --su` refuses a command that itself starts `su`, `sudo` or `doas` (same detection as `sesa ssh`: wrappers, `sh -c`, quoting) and a command that begins with `--su` or `--su-password`: use the repeated `--su`.

#### `sesa ssh --session PROFILE` (`ssh_session`, [ADR 0045](adr/0045-device-sessions-with-enable-passwords.md), D1)

```bash
sesa ssh --session cisco-ios [--user U] [--port P] [--key ITEM] [--jump HOP] [--reason R] [--timeout SECS] [--no-wait] HOST -- 'show version' 'show interfaces status'
sesa ssh --session-template template.json HOST -- 'display version'
```

Opens an interactive session on the CLI of a network device (router, switch, firewall) and types the commands one by one; every argument after `--` is one command line (quote a command with spaces). The ssh login works as for `sesa ssh` (key, password or ssh-agent, jump hosts, host key checks; a user named with `--user` or `user@host` stays the ssh user), then ssh runs with a remote terminal and without a remote command (`ssh -tt`, escape character off).

- **Profiles.** A profile describes one CLI dialect: `prompt` (pattern of the user-level prompt), `enable` (optional: `command`, `password_prompt`, `prompt` of the privileged level, `failures` texts), `setup` (commands typed first, e.g. `terminal length 0`), `pager` (a pager line that is answered with a space), `exit` (commands that end the session) and `newline` (`lf` default, `cr`, `crlf`). Built in: `cisco-ios` (also IOS-XE), `cisco-asa`, `cisco-nxos`, `aruba-os`, `hp-procurve`, `huawei-vrp`, `juniper-junos`, `mikrotik-routeros`, `fortios`. They are tested against transcripts written from the documented behavior of these systems, not against captures of real devices: report a device whose prompts differ.
- **How sesa types.** sesa acts only when the output has been quiet for 150 ms and only on the last unfinished line: the prompt of the profile gets the next command, the pager line a space, the enable password prompt the password. Output that merely looks like a prompt inside a command's output is followed by more output and is ignored. Escape sequences are removed, `\r\n` becomes `\n`.
- **Enable password.** From the vault: the custom field `enable_password` (also `enable`, `enable_secret`) of the login item sesa uses or finds for the host, else a login item with the URI `ssh://host[:port]` and the user name `enable` (such an item is never used for the ssh login), else the approver picks the item; only with no login item for the host does the session run without one (a device that then asks ends with exit code 2). sesa types it at most once, only into a line the profile's `password_prompt` matches and only after it sent the enable command; a second password prompt or a failure text ends the session (exit code 2), nothing is retried. The value is released by the daemon only for the approved execution, never reaches the agent and is masked in the transcript. A login that is privileged already (the prompt after login is the privileged prompt) skips the enable step.
- **Templates.** `--session-template FILE` (MCP `template`) passes a profile as JSON for a device without a built-in one. Before anything is asked sesa checks it: unknown fields are refused; every pattern compiles, has at most 200 characters, is anchored at the end (`$`, also in every `|` alternative) and matches neither an empty line, a bare `#`, `>`, `$` nor ordinary command output; the enable password prompt contains a password word and matches no CLI prompt; typed lines hold no control characters; no text holds ` | ` or ` ; ` with the spaces (the separators of the lines the approver reads); at most 20 setup, exit and failure entries, 8 KiB in total. The approval shows the whole template line by line, binds it by its SHA-256 (`--template <sha256>`, never matched by a glob: a changed template needs a new approval), and the request review always reports it (`session_template`; `session_template_enable` when it has an enable step; `session_template_enable_command`, high, when the enable command is not one of `enable`, `en`, `enable 15`, `super`, `system-view`). The language model review (`[review.llm]`) gets the template as untrusted data and judges whether it fits the reason. Saving an approved template as a user profile is not implemented yet.
- **Approval.** The string is `ssh-session [-i SHA256:<fp>] [--password <id>] [-J <hops>] [-p PORT] [user@]host --profile NAME|--template <sha256> [--enable-password <id>] -- CMD1 ; CMD2`; `sesa approve` and the GUI show the profile or template, where the enable password comes from and every command on its own line. A command must not contain ` ; ` (pass separate entries) or control characters. Patterns: the exact string or "this host" (`ssh-session sw1 --profile cisco-ios --enable-password <id> -- *`: profile, template hash and enable item bind, the commands are free); there is no pattern for all sessions, `ssh *` never covers a session, and a grant without a command pattern never serves one.
- **Review rules.** The typed commands get the remote rules of `sesa ssh` plus device rules: `device_destructive` (high) for `reload`, `reboot`, `write erase`, `erase startup-config`, `format`, `delete`, `configure replace`, `reset saved-configuration`, `request system zeroize|reboot|halt|power-off`, `execute factoryreset|reboot`, `/system reset-configuration|reboot|shutdown`; `device_config_change` (warn) for `configure terminal`, `configure`, `copy running-config startup-config`, `write memory`, `system-view`, `commit`, `save`, `config ...`, `edit ...`; also in the abbreviations a device accepts (`conf t`, `wr mem`, `wr er`) and behind `do`.
- **Output and exit code.** The transcript after the setup commands, prompts included, masked like any output, at most 32 KiB. Exit code 0: every command returned to the prompt; 2: the enable step failed; 124: timeout (a command did not return to the prompt: wrong profile, or a command that asks a question); otherwise the exit code of ssh (or 1) when the connection ended early. A warning names what sesa waited for.
- **Not supported:** secrets (`--item`, `--grant`, ...), `--render`, `--capture`, `--forward-agent`, `--su`, `--shell`, stdin; a `Username:` prompt in the enable step; answering questions of a command (`[confirm]`). `sesa ssh HOST -- enable` is refused with a pointer to this mode. Audit kind `ssh_session` (ssh user, profile or template hash, `enable_password=served|none`, exit code; never output or a value).

### `sesa scp` (`ssh_copy`, [ADR 0038](adr/0038-ssh-tools-for-agents.md), X4)

```bash
sesa scp [--proxy URL] [--jump HOP]... [-r] [-O] [-l USER] [-P PORT] [--key ITEM] [--reason R] [--no-wait] SRC DST
sesa scp --reason "backup" db1:/var/backups/db.sql ./backups/db.sql     # download
sesa scp --reason "deploy" ./dist.tar web1:/srv/releases/dist.tar         # upload
```

Exactly one of SRC and DST is `[user@]host:path` (a `:` before any `/`, as for scp); the direction follows. MCP: tool `ssh_copy { host, direction: "upload"|"download", local_path, remote_path, recursive?, user?, port?, key?, reason, timeout_secs? }`. `sesa scp` is an agent-role command like `sesa ssh` (same identity: the project pairing or `--agent`/token); the local side is confined to the project root of the working directory (git root, or the main working tree for a worktree). `SESA_PROJECT` may only name that same project, or a paired project (`.sesa/agent.toml`) that contains the working directory (nested repository, submodule, non-git project); any other value (e.g. `~/.config`) and a working directory outside a project are refused.

- **Transport.** The system `scp -s` with `LogLevel=ERROR` (sftp protocol; OpenSSH 8.7 or newer locally, the remote needs its sftp subsystem). The remote path is a literal name, never expanded by a remote shell. The command line is built by sesa like for `sesa ssh` (identity agent socket for vault keys, managed known_hosts, askpass/`sshpass -e` for password logins, no forwarding, no multiplexing); the agent passes no scp or ssh option.
- **Hosts without an SFTP server** (dropbear, OpenWrt): `-O` / `--legacy-scp` (MCP `legacy_scp: true`) uses the legacy SCP protocol (`scp -O`). The remote login shell reads the path then, so sesa escapes it for a POSIX shell: the file name stays exactly what you gave (the remote login shell must be a POSIX shell; on a Windows client a path that would need escaping is refused). The approved string is the same as without `-O`; the audit event notes `scp_protocol=legacy`. A failed transfer without `-O` whose errors say that there is no SFTP server ends with a hint to retry with it.
- **Approval.** The transfer is approved as `scp-up [-p PORT] [user@]host:<remote path> <local path>` or `scp-down ...`; with a vault key or password login the daemon inserts `-i SHA256:<fp>` / `--password <item id>` after the verb (never claimable by the agent), so a grant covers one login only. `command_pattern` grants work: `scp-down db1:/var/backups/* ./backups/*` covers downloads from that directory into `./backups/`, nothing else (not another host, not uploads, not `ssh db1 ...`). The first transfer to a host is a first contact (host key approval, never skipped by a grant). The local path in the string is canonical: `./sub/file` inside the working directory, else absolute.
- **Remote path rules.** Literal: no glob characters (`* ? [ ] { }`), no whitespace or control characters (the string `<remote> <local>` stays unambiguous), no leading `-` or `~`, no `..` component, no backslash; relative paths start in the login directory. Several files: several calls, or a directory with `-r`.
- **Local path rules.** Inside the project root, no `..`, canonical; a symlink that leaves the project is refused; an upload needs an existing regular file (a directory only with `-r`, and then without symlinks or special files inside); a download never writes through a symlink (not the target, not a file inside an existing target directory, not inside a recursive target tree), the target directory must exist, and an existing directory as target receives the file under its remote name (like scp). Paths with whitespace are not supported.
- **Result and audit.** The exit code of scp, and `uploaded|downloaded N bytes` on stderr (measured on the local side). Audit kind `ssh_copy` (`event=done`: command string, resolved destination, key, bytes, exit code, duration; never content). The host inventory is updated (last seen, key) like after `ssh_exec`.
- `run_with_secrets` / `sesa run` refuse `scp`, `sftp` and, with a remote spec, `-e ssh` or `rsync://`, also `rsync` (`[ssh_exec] refuse_in_run`), with a pointer to `ssh_copy`.

### `sesa hosts` (host inventory, [ADR 0038](adr/0038-ssh-tools-for-agents.md), X2)

```bash
sesa hosts list [QUERY] [--json]          # name, destination, user, key, system, last used
sesa hosts show HOST [--json]             # keys, remembered key and su items, first/last use, system facts
sesa hosts forget HOST [--yes]            # next ssh_exec is a first contact again
sesa hosts rekey HOST [--yes]             # re-scan; shows stored and offered fingerprints, then replaces the keys
sesa hosts probe HOST                     # collect the system facts again (read-only ssh run)
```

`HOST` is the name, the host name or `host:port`. The inventory is a vault folder (`sesa hosts`, account `[ssh_exec] inventory_account`), so every desktop and hub sees the same hosts. `forget`, `rekey` and `probe` are approver actions and need presence (as the other approver commands); `rekey` asks for confirmation unless `--yes` (the fingerprints are always printed), and the daemon stores exactly the previewed keys without asking the host again (the preview is valid for 10 minutes). A scan is one connection and is not repeated: a host that rate-limits new connections on the ssh port (nftables/iptables `limit rate`) may not answer; wait a minute and try again. `probe` runs ssh on this machine with the remembered vault key (one-shot agent, no extra approval: you are the approver) or your ssh-agent. Audit kinds: `ssh_host_added`, `ssh_hostkey_changed`, `ssh_host_rekeyed`, `ssh_host_forgotten`, `ssh_facts_collected`.

### MCP server

`sesa mcp [--agent NAME|auto | --key-file F | --token-file F] [--project DIR]` runs the stdio MCP server for AI agents; see [integration/generic.md](integration/generic.md#mcp-server-sesa-mcp). Logs go to stderr (warnings only, never values).

### Output masking

Child output is filtered through the masker (`sesa_client::masker`, reused by the MCP server) that replaces matches with `<concealed by sesa>`:

- exact value and whitespace-trimmed value; base64 (standard and URL-safe, padded/unpadded, all three byte alignments; shifted alignments may leave the last character visible), hex (lower/upper), percent-encoding (also `+` for space), JSON string form;
- all patterns are matched in one pass (Aho-Corasick, about 550 MiB/s for 4 secrets versus 5.5 MiB/s for the former per-byte scan; see `crates/sesa-client/benches/masker.rs`); overlapping matches become one marker;
- matches split across read chunks are found. **Hold-back rule:** only the trailing bytes of a chunk that are a proper prefix of some secret pattern (usually none) are withheld until the next chunk or end of stream; a prompt such as `Password: ` is therefore shown immediately. If output literally ends in such a prefix it appears with the next output or at EOF (masked if it was a secret, unchanged otherwise);
- stdout and stderr are pumped by separate concurrent tasks (64 KiB reads, one flush per written chunk); with `--no-mask` the child inherits the file descriptors directly. `exit-code-only`/`none` skip masking and just drain the output; MCP capture stops masking once the cap is reached (the rest is drained);
- values shorter than 4 characters are not masked (a warning is printed once); encodings with a stable core shorter than 8 characters are skipped;
- attachments (P2.11): the content of a text attachment is masked (valid UTF-8, no control characters other than tab/CR/LF, at most 64 KiB): every non-empty line of at least 8 characters becomes a pattern, so a printed PEM line is concealed. Binary or larger attachments are NOT masked at all. A text field delivered with `--file` is masked like any environment value;
- limits: reversed, partial, otherwise transformed or file-written output is not caught. Masking is a guard against accidental leakage, not a boundary (see the [threat model](security/threat-model.md)). `--no-mask` disables it.

### Compare without reveal (`sesa verify`, A1, [ADR 0019](adr/0019-verify-and-secret-ids.md))

```bash
sesa verify --item REF|--grant ID --field SELECTOR \
  ( --candidate-file PATH [--extract SPEC] | --candidate-command [--extract SPEC] -- CMD... | --candidate-stdin [--extract SPEC] ) \
  [--reason TEXT] [--no-wait]
```

Prints `match` (exit 0) or `no_match` (exit 7); the stored value is never shown, nor its length. `--item` accepts every item reference including a remembered `secret_id`; a live grant covering the field needs no approval, otherwise the approver sees a "compare only - the value is not revealed" request. `--extract`: `whole` (default; one trailing newline trimmed), `env:KEY`, `json:/pointer`, `yaml:a.b.c`, `regex:PATTERN` (exactly one capture group). `--candidate-file` is confined to the agent's project root exactly like the MCP file candidate (`SESA_PROJECT`, else the git root of the working directory; `..`, symlinks out of the project and non-regular files are refused; a path outside gives a clear error). Files up to 16 KiB (256 KiB with an extract mode); for `attachment:<name>` fields the bytes of the file are compared. `--candidate-command` runs the command like a capture-only run (the approver approves the command; stdout is the candidate). More than `[policy] verify_max_per_hour` compares of the same field within an hour need a fresh approval. Every successful `sesa run`/`verify` prints `sesa: remember secret_id ...` on stderr.

### Passkeys (`sesa passkey`, [ADR 0046](adr/0046-passkeys-for-agents.md))

```bash
sesa passkey get --rp-id example.org --origin https://sso.example.org --challenge B64URL \
  [--allow CREDENTIAL_ID]... [--item REF] --reason TEXT
sesa passkey create --rp-id example.org [--rp-name NAME] --origin URL --challenge B64URL \
  --user-id B64URL --user-name NAME [--user-display-name NAME] [--exclude CREDENTIAL_ID]... \
  [--item REF | --name NAME [--org ORG] [--collection C]... [--folder F]] --reason TEXT
```

`sesad` is the WebAuthn authenticator for the passkeys of Bitwarden login items. Both commands print the response as JSON (all binary values base64url) for the script to send to the relying party; the private key never leaves the daemon. `get` prints `item_name`, `credential_id`, `authenticator_data`, `client_data_json`, `signature`, `user_handle`; `create` prints `item_name`, `credential_id`, `attestation_object` (format `none`), `client_data_json`, `public_key` (SPKI DER), `authenticator_data`. Exit 3 if denied.

- **Origin.** `https://host[:port]` without a path; the host equals `--rp-id` or is a subdomain of it (`http` only for `localhost` and `127.0.0.1`). `sesad` builds `clientDataJSON` itself, so post exactly the returned value.
- **Approval.** A sign-in is approved as `passkey-get <rp_id> <origin>` for the item. A grant may remember this command or `passkey-get <rp_id> *` (the two suggestions); only a grant whose pattern is a `passkey-get` pattern covers a passkey, never one without a pattern. A passkey grant serves no field values. A registration is approved every time.
- **Which item.** `--item`, else the one item with a passkey for the relying party in the agent's search scope (or covered by a passkey grant); otherwise the approver picks. Without exactly one such item the picker opens, also when nothing matches, so the agent cannot tell whether a passkey exists outside its scope.
- **Registration.** Without `--item` a new login item (URI = origin, user name, passkey) is created in the sesa inbox like any agent-created secret. An item holds one passkey; only the same user of the same relying party replaces it.
- **Verification.** The approval (or the grant) counts as user verification: the UV flag is always set. Use *confirm every use* for items where each sign-in needs a person.

### Creating secrets (`sesa secret`)

`sesa secret new` asks sesa to generate a value and store it; the value is never printed and never reaches the agent. No approval is needed: the entry lands in the **inbox** (folder "sesa inbox" in the personal vault of the `[inbox] account`) and an approver places it later (`sesa inbox place`, GUI). It can be used at once through an automatic grant bound to the caller (project, relay host, container); `[inbox] auto_grant` decides whether it stays (`unlimited`, default), ends at placement (`until_placed`) or is not created (`off`: the output has no `grant_id` and says to request access with the secret id) ([ADR 0032](adr/0032-adjustable-inbox-auto-grant.md)).

| Flag | Meaning |
| --- | --- |
| `--name N` | new item; or `--existing ITEM` (name, UUID, `vw://`, `secret:ID`) with `--target-field`: add or overwrite a field of an existing item (not touched until placed) |
| `--type login\|note`, `--username`, `--uri URL[=MATCH]` (`domain`, `host`, `starts_with`, `exact`, `regex`, `never`), `--notes`, `--field NAME=VALUE`, `--bool NAME=true\|false` | non-secret data of the new item (names `agent_*`, `sesa_secret_id` are reserved and refused) |
| `--target-field password\|username\|totp\|notes\|field:NAME` | which field receives the value (default `password`; `field:NAME` is a hidden custom field; a `totp` value must be a base32 seed or `otpauth://totp/...` URI) |
| `--purpose TEXT` | what it is for (inbox, audit, item) |
| `--account A`, `--org O`, `--collection C` (repeatable), `--folder F` | placement hints for the approver |
| `--gen password\|passphrase\|hex\|base64\|uuid` | generator (default `password`, preset `strong_shell_safe`: 32 chars, `@%+=_-.,:` symbols, no ambiguous characters, every class present, never starting with `-`). `--gen password:PRESET` or `--preset PRESET` (`strong_shell_safe`, `strong` = symbols `!@#$%^&*`, `config_safe` = `_-.`, `alnum`); overrides: `--length` (8-128, default 32), `--symbols SET` (`none`, `bitwarden`, `shell_safe`, `config_safe`, `custom:CHARS`), `--no-lower`, `--no-upper`, `--no-digits`, `--avoid-ambiguous`, `--min-lower/--min-upper/--min-digits/--min-symbols N`, `--no-require-each-class`; passphrase: `--words` (3-20, default 5), `--separator`, `--capitalize`, `--number`; hex/base64: `--bytes` (8-1024, default 32) |
| `--attach NAME=PATH` | store the file PATH as an ATTACHMENT called NAME instead of a field (binary safe, at most `[limits] attachment_max_bytes`; excludes `--value-stdin`/`--value-file`/`--gen`); with `--name X` a new item, with `--existing ITEM` an attachment of that item (an attachment of the same name is replaced). The content goes straight from the file to the daemon and is uploaded to the inbox item at once; an automatic grant on `attachment:NAME` exists, so `sesa run --secret ID --file CERT=attachment:NAME -- CMD` works immediately |
| `--value-stdin` | use a value read from stdin instead (allowed, flagged `agent-supplied (seen by model)` in the inbox and audit, warning on stderr; discouraged) |

It prints `secret_id`, `grant_id`, `status` (`inbox`), the field and the origin. The grant for the creating agent is created automatically (unlimited, masked output), so `sesa run --secret SECRET_ID --map NAME -- CMD` or `sesa run --grant GRANT_ID -- CMD` work immediately and keep working after the entry was placed or the item renamed/moved. `--secret ID` binds to the following `--map` (just the variable name, default `SECRET`) like `--item`; it can be repeated and mixed with `--item`/`--grant`. `sesa secret list` shows the agent's own secrets with status `inbox`/`placed`. A secret whose `sesa_secret_id` line was deleted in Vaultwarden answers `unknown_secret`.

Capturing a command's output as a secret is available through the MCP tool `run_with_secrets` (`capture`), see [integration/generic.md](integration/generic.md#mcp-server-sesa-mcp).

`--agent auto` (or `SESA_AGENT=auto`) pairs per project: root from `--project`/`SESA_PROJECT`, MCP roots, the anchor agent's cwd, own cwd (`SESA_AGENT_TYPE` overrides the detected type); tool `pair_project` starts the pairing, which you approve with `sesa approve` ("Pairing request: \<name> (\<type>) for project \<root>"). `sesa agents` has a PROJECT column. Details: [agent-auth.md](agent-auth.md#per-project-self-pairing-p24).

### Sharing via Send

`sesa share` lets an agent hand a secret to a THIRD PARTY through a Bitwarden/Vaultwarden Send link ([ADR 0015](adr/0015-share-via-send.md)). `sesad` creates the Send after a human approved it, reads the values itself and never hands them to the agent. Every call needs a fresh approval (no grant covers it). The feature is off by default (`[send] allowed = false`); then the request is denied with a message that names the switch.

```bash
sesa share --item "customer portal" --field password --field username --recipient "Alice at ACME" \
  --reason "handover of the portal login" --max-access 1 --expires 24h [--password] [--hide-email|--show-email] \
  [--deliver agent|approver] [--no-wait]
sesa share --item "vpn" --attachment client.ovpn --recipient "Bob" --reason "onboarding"
```

| Flag | Meaning |
| --- | --- |
| `--item REF` | item (name, UUID, `vw://`, `uri:URL`) |
| `--field SELECTOR` (repeatable or comma separated) / `--attachment NAME` | what to share; exactly one of them is required. One field is sent raw, several fields as `key: value` lines; `*`, `ssh.sign` and `agent_*` fields are refused |
| `--recipient TEXT`, `--reason TEXT` | who gets the link and why (both shown to the approver; the reason is required) |
| `--max-access N`, `--expires DUR` | limits (default 1 access, 24h; the policy caps them: `[send] max_access_count`, `max_expiry`) |
| `--password` | protect the link with a generated password that only the approver sees |
| `--hide-email` / `--show-email` | show the sender's email on the Send page (default hidden) |
| `--deliver agent\|approver` | who should receive the URL; the policy decides (default `[send] url_to_agent = false`: only the approver) |
| `--no-wait` | do not wait for the decision: exit 6 with the request id |

Output: send id, expiry, max accesses, password yes/no, delivery and, only when the daemon delivered it to the agent, the URL (stdout; a note on stderr says "link + key = access"). Without a URL the approver received it and forwards it. The agent never gets a password. Exit codes as for `sesa run` (3 denied, 6 pending).

**Approver side.** `sesa approve` shows the request (agent, item, fields or attachment name and size, recipient, reason, limits, password, delivery) with the warning "This creates a link that anyone with the URL can open. The value leaves your vault." Keys: `a` approve (creates the Send), `d` deny, `m` max access (1 to the policy cap), `t` expiry (up to the policy maximum), `w` password on/off, `v` deliver to the approver only (a downgrade; never an upgrade to the agent). After approval the approver's terminal prints the URL (last line, for copying) and the password, if any ("give the password to the recipient on a separate channel"); neither is logged or audited. Headless: `sesa approve <request-id> [--max-access N] [--expires 24h] [--password|--no-password] [--deliver approver]` (or `sesa decide <id> --approve ...`; `--json` includes `url` and `password`); `sesa decide <id> --deny` denies. `sesa pending` lists send requests with a "SEND" marker.

`sesa sends list [--json]` shows the Sends created through sesa (never URL, key, password or content), `sesa sends revoke <id>` deletes one on the server.

## Examples (headless)

The examples use POSIX shell syntax (Linux, or Git Bash on Windows).

```bash
sesa pair --name ci --token-file /run/user/1000/sesa-ci.token &
sesa pending                                  # in another shell
sesa decide <request-id> --approve --renew 1h
SESA_TOKEN_FILE=/run/user/1000/sesa-ci.token sesa run --item db --map PGPASSWORD=password --reason deploy -- psql -c 'select 1'
```

## Unlock, quick unlock and login with device (P2.9)

- `sesa unlock [ACCOUNT] [--pin]`: tries quick unlock first (PIN from the tty or stdin with `--pin`; polkit/fprint/Touch ID authenticate through their own prompt), then falls back to the full login. Status shows `locked (quick unlock available: pin|polkit|fprint|hello|touch_id)`.
- `sesa quick-unlock enable [ACCOUNT] [--method pin|polkit|fprint|hello|touch_id] [--lifetime HOURS] [--pin-stdin]`, `sesa quick-unlock disable [ACCOUNT]` (wipes the key), `sesa quick-unlock status`.
- `sesa login ACCOUNT --device` (conflicts with `--password-stdin`): login with device; prints `Confirm on your other device; fingerprint: <phrase>` and waits. Ctrl-C cancels. With several allowed methods an interactive login asks which one to use.

### Vault API (`sesa vault`, `sesa run --vault`, `sesa integrate`, H4a)

Read-only Vault-compatible API for tools such as Terraform ([integration/vault-api.md](integration/vault-api.md), [ADR 0026](adr/0026-vault-api-subset.md)).

| Command | Meaning |
| --- | --- |
| `vault token [--ttl DURATION] [agent options]` | prints a short-lived token to stdout (for piping; a warning is printed when stdout is a terminal); the lifetime is capped by `[vault_api] token_ttl` (default 1h). Needs `[vault_api] enabled = true` (relay host: `[relay] vault_api = true`) |
| `vault status` | enabled or not, socket path, the `VAULT_ADDR` line and a hint for `--vault-tcp`; reads `config.toml` only. On Windows `sesa run --vault` always uses the loopback bridge. |
| `run --vault [agent options] -- CMD` | runs CMD with `VAULT_ADDR=unix://<socket>`, `VAULT_TOKEN` and (if unset) `VAULT_CLIENT_TIMEOUT=300` in ITS environment only and revokes the token afterwards; no `--item/--map`; the output is not masked; conflicts with `--no-mask`, `--pty`, `--render`, `--file`, `--capture` |
| `run --vault-tcp [agent options] -- CMD` | like `--vault` (implied), for tools that cannot use a Unix socket (Terraform/OpenTofu `vault` provider): `sesa run` opens an ephemeral bridge on `127.0.0.1:<random port>` that lives only while CMD runs and forwards to the Vault API socket (the relay's socket on a relay host); `VAULT_ADDR=http://127.0.0.1:<port>`. The token is still required on every request; the daemon attributes the read to the `sesa run` process chain. No `[vault_api] tcp` needed |
| `integrate terraform [--dir DIR] [--print] [--yes]` | writes the managed `sesa_vault.tf` (provider `vault` pinned to `~> 5.14`, no `address` (taken from `VAULT_ADDR`), `skip_child_token = true`; recommends ephemeral resources, warns that data sources put values into the state), shows a diff, asks (`--yes` for scripts, `--print` only prints), ensures `.sesa/` and `*.vault-token` are git-ignored, idempotent; on a relay host uses the relay socket ([integration/terraform.md](integration/terraform.md)) |
| `integrate docker\|git [options]` | aliases of `docker setup` and `git setup` |
| `integrate gitlab-runner [--config FILE] [--runner NAME] [--print] [--yes] [--jobs-dir DIR] [--jobs-socket-name N] [--jobs-vault-socket-name N] [--jobs-group GROUP\|GID] [--sesa-bin FILE] [--audience AUD] [--issuer NAME]` | on a GitLab runner host (docker executor, H4b): checks the relay, shows a diff of the runner `config.toml` (read-only volumes for the jobs socket directory and the static sesa binary, `group_add`, `environment` `SESA_SOCKET`/`SESA_VAULT_SOCKET`; comment-preserving, backup `config.toml.sesa-backup-<time>`, atomic, idempotent), applies it with `--yes` (a permission error prints the `sudo` command), never restarts the runner, prints the `.gitlab-ci.yml` snippets (`--print`: only those); paths and group come from `[relay] jobs_socket / jobs_vault_socket / jobs_socket_group` unless given ([integration/gitlab-runner.md](integration/gitlab-runner.md), [ADR 0030](adr/0030-gitlab-runner-gateways.md)) |
| `integrate devcontainer [--dir DIR] [--sesa-bin FILE] [--mount-dir]` | C1: prints a `devcontainer.json` fragment (read-only socket and static binary mounts, `SESA_SOCKET`, `updateRemoteUserUID`); never writes a file. `--mount-dir` mounts the runtime directory (survives a daemon restart, wider exposure) ([integration/containers.md](integration/containers.md)) Linux snippets only. |
| `integrate compose [--service NAME] [--sesa-bin FILE] [--mount-dir]` | C1: prints a compose service fragment (`user: "${UID}:${GID}"`, read-only mounts, `SESA_SOCKET`); never writes. Linux snippets only. |
| `integrate claude-code [--project DIR \| --user] [--hook] [--instructions] [--dry-run] [--remove]` | X5: installs the Claude Code PreToolUse hook (matcher `Bash`, command `sesa hook claude-code-pretooluse` for a project install when `sesa` is on `PATH` (the file is usually committed, so no machine-specific path), else the absolute path with a warning; always the absolute path with `--user`) into `<DIR>/.claude/settings.json` (default `.`) or `~/.claude/settings.json` and the managed sesa snippet into `CLAUDE.md` (`~/.claude/CLAUDE.md` with `--user`); without `--hook` / `--instructions` both. JSON is merged (other keys and hooks stay), idempotent, atomic; a symlinked file (`CLAUDE.md -> AGENTS.md`) is written through and stays a link, but only when the target lies inside the project (`~/.claude` with `--user`), else it is refused with the resolved path; the project-level command is plain `sesa` only when the first `sesa` on `PATH` is this binary (the note says Claude Code's `PATH` must contain it); new files get mode 0644 (umask), existing modes are kept; `settings.json.bak` (the first version, never overwritten) and `settings.json.bak.latest` (the previous one, replaced safely) when the file changed, both with the file's mode and never through a symlink, a file that is not valid JSON is refused. `--dry-run` prints the diff, `--remove` removes exactly what was added On Windows the hook also watches the PowerShell tool. |
| `integrate opencode [--project DIR] [--dry-run] [--remove]` | opencode v2 ([integration/opencode.md](integration/opencode.md), [ADR 0050](adr/0050-opencode-v2.md)): in `~/.config/opencode/` (or `<DIR>/.opencode/`) the MCP entry `mcp.servers.sesa` (`mcp --agent auto`, `codemode: false`, `timeout.execution` 24 h), the plugin `plugins/sesa.ts` that denies ssh/scp/sftp/rsync in the shell tool, at user level a first `shell * ask` permission rule, and the sesa snippet in `AGENTS.md` (or the `CLAUDE.md` opencode reads instead). JSONC comments and other settings stay, backups as for `claude-code`, foreign files and entries are refused, `--remove` undoes only what was added |
| `integrate agents-md [--project DIR] [--dry-run] [--remove]` | X5: the same snippet (use `ssh_exec` / `ssh_copy` / `list_hosts`, never ssh/scp/sftp/rsync yourself, never handle keys or passwords) between `<!-- BEGIN sesa-ssh -->` markers in `AGENTS.md` |
| `integrate --list` | lists the integrations |

Environment: `SESA_VAULT_SOCKET=<path>` makes `vault token` / `run --vault` use that Vault API socket and treat the API as enabled (job containers of a CI runner host have no `config.toml`).

### `sesa hook claude-code-pretooluse` (hidden, [ADR 0038](adr/0038-ssh-tools-for-agents.md), X5)

On Windows the hook also watches the PowerShell tool.

Run by Claude Code, not by hand (install with `sesa integrate claude-code --hook`). Reads the PreToolUse JSON on stdin; for the Bash tool it denies `ssh`, `scp`, `sftp`, `sshpass` and rsync over ssh (same detector as the `run_with_secrets` refusal) with the documented `hookSpecificOutput` / `permissionDecision: "deny"` answer on stdout, exit 0. Other tools, other commands, `sesa ssh|scp|hosts ...` and unreadable input print nothing (unreadable input: a note on stderr) and exit 0. No daemon, no network, no configuration. Removing the hook (`sesa integrate claude-code --hook --remove`) disables it.

### `sesa hook opencode` (hidden, [ADR 0050](adr/0050-opencode-v2.md))

Run by the sesa plugin of opencode v2, not by hand (install with `sesa integrate opencode`). Reads `{"command": "...", "resources": ["..."]}` on stdin and prints exactly one line, `{"decision":"allow"}` or `{"decision":"deny","reason":"..."}`, exit 0. The command line and every segment are checked with the same detector as the Claude Code hook. Unlike that hook it **fails closed**: input it cannot read is denied. No daemon, no network, no configuration.

### OIDC workload identity (`sesa oidc`, `--oidc-token-env`, H2)

CI jobs authenticate with an OIDC token instead of a stored credential ([ADR 0029](adr/0029-oidc-workload-identity.md), [GitLab CI](integration/gitlab-ci.md)).

| Command | Meaning |
| --- | --- |
| `oidc issuers` | lists the configured `[[oidc.issuer]]` (name, issuer, audiences, algorithms, key source, identity template, number of workload agents) and the workload grant limit `[oidc] max_grant`. Approver command |
| `oidc test [--issuer NAME] (--token-file FILE \| --token-env VAR)` | validates a token (signature, issuer, audience, times, claims; `FILE` `-` = stdin) and prints subject, identity, agent name, expiry, whether the workload is already paired, the claims and the proposed constraints. Creates nothing, prints no token, does not consume a `jti`. Approver command, not available to remote approvers |
| `run\|get\|mcp\|vault token --oidc-token-env VAR` / `--oidc-token-file FILE` | agent options: authenticate as a workload with the JWT in the environment variable or file (never argv; conflicts with `--agent`, `--key-file`, `--token-file`); `sesa run` removes `VAR` from the child's environment. The first token of an unknown identity waits for the pairing approval |
| `agents` | the `AUTH` column shows `oidc <issuer>: <identity>` for workload agents |
| `grants add --claim K=PATTERN` (repeatable) | claim constraints of a grant of a workload agent (`*`, `?` globs); `grants duplicate` copies them |
| `grants edit ID --claim K=PATTERN ...` / `--clear-claims` | replace or remove the constraints (the `grants` list has a `CLAIMS` column) |
| `approve ID --claim K=PATTERN` / `decide ID --claim ...` | constraints chosen by the approver; without `--claim` the daemon applies the proposal (`project_path`, `ref_protected`, `environment` of the token). The interactive approver shows the claims table and edits the constraints with `[k]` |

### Container bindings (C1, [ADR 0031](adr/0031-local-container-callers.md))

| Command | Meaning |
| --- | --- |
| `approve ID` / `decide ID` / `grants add` / `grants duplicate` / `grants edit` `--container-image GLOB --container-image-id ID --compose-project P --compose-service S --devcontainer-folder DIR` | restrict the grant to callers in a matching container (all given fields must match; an image glob without a tag matches every tag). The interactive `sesa approve` shows a Container block for local container callers, pre-selects the compose service, devcontainer or image binding and toggles it with `[i]` |
| `grants edit ID --clear-container` | remove the container binding (conflicts with the container flags); `grants duplicate` has it too |

The `grants` list has a `CONTAINER` column, `sesa status` shows the container of active agents. A connection from a container never gets the approver role (`approver_session_denied`). Config `[containers] inspect = "auto"|"off"`, `runtime_cli = "/abs/path"`; a container whose uid differs from the daemon's is refused and audited as `container_uid_rejected`.

Workload grants are limited by `[oidc] max_grant` (default 30d), never unlimited, also on shared relays.

## SSO login of a hub account (`sesa login --hub NAME <account>`)

For an account with `auth = "sso"` the CLI prints the sign-in URL, opens the browser (best effort) and listens on `127.0.0.1:<port>` (8065-8070, named in the URL) for the redirect. The query is relayed to the hub through the approver connection (`login_input` `sso_callback:<query>`, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md) amendment); the hub does the token exchange. A busy port fails the login; wait up to 5 minutes, Ctrl-C cancels.
