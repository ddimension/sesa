# Desktop GUI (`sesa-gui`)

Tauri v2 application (Rust backend, Svelte 5 + TypeScript frontend) that acts as **approver** of `sesad`: tray icon, notifications, approval window and dashboard. It authenticates like the CLI (reads `approver.key` from the state directory; socket/state/config resolution is identical, see [cli.md](cli.md)). Status: P2.1 foundation and P2.2 pages (Grants, Agents, Items with field picker, Servers & Accounts with login dialog, Settings) implemented; the click-through on a real desktop session is still open (see the end).

## Windows

| Window | Opens | Content |
|---|---|---|
| Approval window | automatically on every new request, or from the tray / dashboard | always on top, centered; one request at a time with a queue indicator ("Request 1 of 3") |
| Dashboard | at start (not with `--background`), from the tray, or when a second `sesa-gui` is started | sidebar: Approvals, Inbox, Grants, Agents, Activity, Items, Servers & Accounts, Settings (all described under [Dashboard pages](#dashboard-pages)). A banner "sesad is not running" with a **Start sesad** button appears while the daemon is unreachable. |

The approval window is never destroyed: after a decision, or when closed with the window button, it is hidden and reused (the page is reloaded when it is shown again, so no state of the previous request is left). Tray tooltip, menu text and icon are only updated when the pending count or the connection state changes. Both measures target `Gtk-CRITICAL: gtk_widget_get_scale_factor: assertion 'GTK_IS_WIDGET (widget)' failed` messages seen on the desktop when the webview window was opened/destroyed. The cause could not be reproduced headless (Xvfb has no tray host or compositor), so the fix is unverified; if the message still appears it originates in WebKitGTK or the tray dependencies and is harmless.

Closing a window does not quit the app; **Quit** in the tray menu does. A second `sesa-gui` process only opens the dashboard of the running one (single-instance).

## Approval flow

The window shows: agent name and id, anchor process, direct caller (exe, pid, uid), working directory, host (`REMOTE` marker), item and account, requested mapping (target names and selectors only, never values), the command the agent wants to run, the reason, and why the prompt appears (`no grant`, `lease expired`, `fields not covered`, `command not covered`, ...). Strings supplied by agents are stripped of control characters. Reveal requests are highlighted and need an extra checkbox.

Controls:

- **Duration:** once, 15 min, 1 h (default), 8 h, 1 d, 7 d, 30 d, unlimited (unlimited needs an extra confirmation checkbox; the backend refuses it without confirmation).
- **Renew interval:** prefilled with the agent's current interval (policy default for pairing), `<n>[smhd]`, 1 minute to 30 days.
- **Output mode:** masked / exit code only / none. **Command pattern:** any command, exactly the requested command, first word + ` *`, or a custom glob (`*`, `?`).
- **Mapping editor:** the item's fields as rows; uncheck fields, rename target names (convention-based suggestions come from `sesa-core::suggest_mapping`). Invalid or duplicate targets block approval; the final mapping is validated by `sesa-core`.
- **Re-prompt items:** the item name must be typed; the backend checks it and only then sends `reprompt-confirmed`.
- Lease renewals (`lease expired`) hide grant parameters ("Approve (renew lease)"). Pairing requests show the code that must match the agent's output; project pairings (`sesa mcp --agent auto`) additionally show "Pairing request: <name> (<agent type>) for project <root>" next to the anchor process, and the notification names the project. The Agents page has a Project column.

Security behavior: **Deny is the default** (focused, Enter and Escape deny); Approve is enabled one second after a request is shown. An unanswered request is denied by the daemon after its timeout. A request resolved elsewhere (CLI, another approver) disappears; the window closes when nothing is pending. Closing the window without deciding leaves the request pending: it stays in the queue, the tray shows the badge/count and the dashboard **Approvals** page lists it; **Reopen approval window** in the tray menu (enabled while something is pending) or **Review** on the Approvals page brings it back.

### Item-less, multi-part and extend requests (P2.6d)

The window handles every request kind of ADR 0007/0008; the reference behaviour is `sesa approve` ([cli.md](cli.md)).

- **Item-less request** (`pick_item`, and the `pick_targets` of a multi-part request): the card *Choose the item for each target* lists every target (environment name) with its state (`needs an item` or the mapped item/field). The shared **ItemPicker** (`ItemPicker.svelte`, the tree of the Items page) starts with the agent's `hint` as search; choosing an item opens the **MappingEditor** in target mode: only that item's non-empty fields are offered, each assigned to one of the still open targets (selector requested by the agent and convention-based suggestions from `suggest_mapping` are pre-assigned). **Use these fields** adds a group; the remaining targets can come from another item (several groups, **Remove** undoes one). Approve stays disabled until every target is mapped exactly once (`lib/pickGroups.ts`). One group is sent as `item` + `mapping`, several as `groups`; a multi-part request always sends `groups`.
- **Multi-part request** (`multi`): *Parts of this request* lists every part that needs a decision (item, fields, why); parts already covered by a grant are collapsed under "n parts covered by grants" (marked `covered by grant ...`). One decision approves or denies all; duration, output and command pattern apply to every new grant; no per-part narrowing, no extend (ADR 0008).
- **Existing grants** (`existing_grants` of an access request): the group *Grant to create* offers "Create a new grant" (default) or "Extend an existing grant" with a select showing fields, command pattern, output and expiry of each; for a handle-based `command_not_covered` request the handle's grant is preselected (`extend_grant`).
- **Renders:** a request with `--render` shows "Renders N files: names" (template names only).
- **Re-prompt items** chosen or named in item-less/multi-part requests each need their exact name typed; the Rust side (`logic::chosen_items`, `check_reprompt_all`) re-checks it and sends `reprompt-confirmed`. Reveal confirmation is enforced for these kinds as well.
- The 1 s approve delay, default deny, keyboard and sticky footer are unchanged.

### Capture-only command requests (P2.7c)

A `capture_command` request (agent runs a command that only captures output, e.g. `sesa run --capture`) is shown as "Command approval request": agent, project (from the agent), directory, the full command, the capture names, the reason and a fixed notice "Runs outside the agent's sandbox. No secrets are injected; the output values are captured into the inbox. Approving this never grants access to any vault item." The footer offers **Approve** = *Once (this run only)* (default) or *Remember for <duration>* (an item-less `exec` grant; *unlimited* needs the confirmation checkbox), the **Command pattern** (exactly this command = no pattern sent, the daemon remembers the exact command line; `first word *`; custom glob; only active when remembering) and the renew interval. No output mode, mapping or item is involved. The decision is the same `decide` command as for other requests (`duration`, `command_pattern`); behaviour matches `sesa approve`. Desktop notification: "<agent> wants to run a command outside its sandbox: <command>".

### Keyboard

| Key | Action |
|---|---|
| Esc | deny |
| Enter | deny (when no button/field has focus; on a focused button it activates that button; in a text field it does nothing) |
| Tab / Shift+Tab | move between controls; Approve is last |
| Space | toggle checkboxes |

## Dashboard pages

Lists reload live from daemon events (`GrantChanged`, `LockStateChanged`, `ApprovalResolved`). All destructive actions ask for confirmation.

### Grants
Table with agent, item (and reason), account/server, mapping targets (names only), expiry (`once`, `unlimited` or time), lease expiry of the agent, output mode, command pattern, uses, mirror, status. The search box filters over agent, item, account, targets, reason, status and command pattern; "Active only" is on by default. **Revoke** (active grants) asks for confirmation. The Output column shows a short pill (`masked`, `exit`, `none`; full text in the tooltip). **Edit** (next to Revoke in the sticky action column) or a click on a row opens the **grant edit dialog** (`GrantEditDialog.svelte`): full, untruncated read-only details (agent, project, item, account/instance, granted at/by, expiry, uses, last access, lease expiry, mirror) and editable fields: duration (same options as the approval window plus *Keep current*; counted from now, also for `once`/unlimited; *unlimited* needs the confirmation checkbox; a new expiry reactivates an expired grant), mapping (the shared mapping editor, offering only the item's fields from the item list; free text validated by the daemon if the item is not available), reason, output mode, command pattern and working-directory prefix (each with **Clear**). Only changed attributes are sent (`lib/grantEdit.ts`: unchanged = absent, emptied = `null`); server errors (e.g. `field username is empty or does not exist`) are shown inline in the dialog. Revoked/consumed grants open read-only (**View**). Several grants on one item are **grouped** by agent + item (collapsible header with the count; collapsed it lists the command patterns); the Command column and the Output pill tell the variants apart. Row actions: **Edit**, **Duplicate** and **Revoke**. **Duplicate** and the toolbar button **New grant** open `GrantCreateDialog.svelte` (agent select, item, mapping editor, reason, duration, output, command pattern, working-directory prefix) and end in `create_grant` (`Api.createGrant`, same as `sesa grants add`): a duplicate is prefilled from the original (only `once`/`unlimited` durations are copied; the dialog lists what differs), a new grant picks the item with the shared ItemPicker and starts with no field selected (least privilege). Change-set logic: `lib/grantCreate.ts`. Backend: Tauri command `update_grant`, `Api.updateGrant(id, changes)`, same semantics as `sesa grants edit`. The *Mirror* column shows the global `[mirror] enabled` setting; the per-grant mirror state (`pending`/`mirrored`/`not_mirrored`) is not part of the daemon protocol yet.

`exec` grants (remembered approvals of capture-only commands, `Grant.kind = exec`) are listed in the same table with an `exec` pill instead of an item (no account, targets or output), can be edited (duration, reason, command pattern which must not be empty, working-directory prefix; no mapping or output mode) and revoked; they cannot be duplicated. They never grant secret access.

### Agents
Name, short id, auth (`ed25519` key pairing or `bearer` token), renew interval, lease expiry, number of active grants. *Last seen* is shown as n/a: the daemon does not record it. **Renew interval** opens a dialog (`<n>[smhd]`, 1 minute to 30 days, presets 5m/15m/1h/4h/1d/7d/30d; the policy maximum is enforced by the daemon). **Remove** revokes all grants of the agent (daemon semantics, mirror updated) after a confirmation. The page shows the pairing hint `sesa pair --name <name>`.

### Items and the field picker
Left: a tree **server > account > personal / organization > collection > item > fields** with a search box (matches at any level and keeps the path; a matching container keeps its whole subtree). Only names and types are shown (`password, secret`, `custom`, ...), never values; `agent_*` fields and `*` are hidden. Account nodes show the lock state; a locked or logged-out account has a **Log in** button (login dialog below).

Right: the **mapping builder** for the selected item.
1. Click an item in the tree, then fields: a click on a field (tree or chip) adds a target row; target names are prefilled with the conventions of `sesa-core::suggest_mapping` (same as `sesa pick`).
2. Alternatively drag a field chip onto a target row (assigns it; a field is mapped once and moves from its old row) or onto the dotted area (adds a row). **Add empty target** creates a row to fill by drop.
3. Rename targets in place; names must be valid environment variable names (letters, digits, `_`, no leading digit) and unique; problems are shown per row and block the result.
4. Enter a reason; the **Result** section shows the canonical mapping (`TARGET=selector,...`, validated by Rust), the ready command `sesa run --item vw://... --map ... --reason '...' -- <command>` and the arguments JSON of the MCP tool `request_access` (`item`, `mapping`, `reason`), each with a **Copy** button (clipboard).
5. **Profiles:** *Save as profile* writes `<config dir>/profiles/<name>.toml` (same format as `sesa pick --save`, usable with `sesa run --profile`); choose one and **Load** (re-selects the item if its account is unlocked, otherwise the mapping is shown with a warning) or **Delete**.

### Search scope (P2.13, [ADR 0011](adr/0011-agent-search-scope.md))
The Agents table has a **Search scope** column (`none`, `n entries`, `restricts requests`) and a **Search scope** button per agent that opens the scope editor (`ScopePicker.svelte`, logic in `lib/scope.ts` with vitest tests). The picker is the Items tree extended to multi-select at every level: server (instance), account, **Personal vault**, organization, collection, folder and single item each have a checkbox. Folders and collections are flat in Vaultwarden; the tree nests them by name with `/` (a level without a folder of its own is a plain label). A ticked folder/collection is **recursive** (pill `recursive ⟲`: covers every folder/collection whose current name starts with `<name>/`, also new ones, following renames) unless **this level only** is ticked; descendants of a recursive entry show as `included`. A list of the selected entries (kind, readable path, this-level-only toggle, remove) sits above the tree, so entries of locked accounts or deleted targets stay visible and removable. A search box filters the tree (a matching container keeps its subtree). Below the tree the **live preview** (`scope_preview`, debounced) shows "N items visible" and the first 100 names with their path (instance › account › vault/org › collection(s) or folder). Two switches complete the dialog: **Show URI hosts in search results** (host only, never full URIs) and **Restrict access requests to this scope**. *Save* sends `agent_set_scope` (entries and switches). Without any entry the agent cannot search (the MCP tool `list_items` explains this).

The same picker (`compact`, smaller tree and a collapsed name list) appears in the **pairing approval** as the optional card *Search scope*: it is prefilled with the scope the agent proposed with `sesa pair --scope` (proposals that could not be resolved, e.g. a locked account, are listed as typed and not applied); the GUI always sends the chosen entries (`DecideInput.scope`, possibly empty). When the agent of an item-less request has *Restrict access requests to this scope* on, the item picker of the approval window only offers in-scope items (`list_items` with `scope_of`, a note says so).

### Servers & Accounts
Servers (id, URL, SSO, account count) and accounts (id, server, email, auth, default, status *logged out / locked / unlocked*). **Add/Edit server:** enter the URL and press **Test connection** (`sesa-client::conntest`: reachable, version, SSO yes/no); the id is suggested from the URL and SSO is preselected from the probe. **Add/Edit account:** server, email, authentication (master password or SSO, SSO only for SSO servers), default. Changes are written to `config.toml` by `sesa-client::config_edit` (validated, atomic, mode 0600, comments kept) and sesad is asked to reload (SIGHUP, the note is shown). Per account: **Log in** (logged out / locked) or **Lock**, **Edit**, **Remove**.

#### Login dialog
Driven by the daemon's login prompt stream (`LoginStart`): *master password* (password field, autofocus), *TOTP code* (6 digits, numeric, autofocus), *open browser* (the system browser is opened with `xdg-open`, the URL is shown for manual use, "Waiting for SSO sign-in..."; **Open browser again**), then *Done* ("unlocked") or *Failed* (message). Cancel/Escape abandons the pending prompt. The secret is held in one input only, passed once to the backend (`login_input`, which wraps it into a zeroizing `SecretValue` immediately) and cleared in the frontend right after submit; it is not part of the dialog state, never logged and never returned. A prompt waits 5 minutes for input.

### Settings
Read-only view of `[policy]`, `[lock]` and `[mirror]` from the config file (with the hint to edit the file and send SIGHUP), the **autostart** toggle and about (versions of sesa-gui, sesad (`sesad --version`) and the protocol). The toggle creates or removes `~/.config/autostart/sesa-gui.desktop` (`$XDG_CONFIG_HOME` honoured; `Exec=<path of sesa-gui> --background`); nothing is written unless the user toggles it. `scripts/install.sh --desktop` installs the application entry and icon, see [operations.md](operations.md#install-scriptsinstallsh).

## Layout

Windows never scroll as a whole (`html, body, #app` are `overflow: hidden`). Long unbroken strings (process chains, commands, paths, item references) wrap (`overflow-wrap: anywhere`) or are truncated with the full value in `title`; nothing may stretch the layout.

- **Approval window:** header (title, queue, expiry), a scrollable middle (agent, item, reason, command; caller details and the field/mapping editor as collapsed `<details>` with one-line summaries) and a footer that is always visible: duration, output, allowed commands, renew interval, confirmations (unlimited, reveal, re-prompt) and the Deny/Approve buttons (the footer wraps instead of overflowing). The whole middle region scrolls as one unit (the info card is never clipped; reason and command blocks scroll internally only beyond about 12 lines). **Auto height:** on open and when the content changes, the window is resized to fit the content (`lib/autosize.ts`, `setSize` with a logical size, clamped between 360 px and the smaller of 820 px and 90% of the screen height; minimum size 520x360; no-op in the mock and outside Tauri; capability `core:window:allow-set-size`).
- **Dashboard:** fixed sidebar, content region per page. Tables (Grants, Agents, Activity, Servers & Accounts) use a fixed layout in a scroll area with a sticky header and a sticky action column; cells are truncated with a tooltip. Items: both panes scroll internally. Modals are limited to 90% of the window height with internal scrolling and sticky action buttons (checked by the harness: modal and its buttons inside the viewport, no horizontal overflow).

### Layout harness

`scripts/gui-screenshots.sh [LABEL]` builds the UI with the mock API (`ui/src/lib/mockApi.ts`, deliberately nasty dummy data: 300-character command, 8-entry process chain, 12 grants, 60 audit events, all approval kinds), serves it on a random local port and takes headless Chrome screenshots (approval 680x820 and 520x560; every dashboard page at 1040x720 and 720x480; light and dark) into `$SCRATCH/gui-shots/LABEL/`. It also runs `ui/src/lib/layoutCheck.ts` per view (no page-level scroll, Approve/Deny and footer controls inside the viewport) and exits non-zero on a violation. The mock is selected by `?mock` in the URL (or `VITE_SESA_MOCK` at build time); parameters: `view=approval`, `kind=access|pairing|capture|reveal|mismatch|notcovered|renew|reprompt|pick|multi|extend`, `page=<approvals|grants|agents|activity|items|servers|settings>`, `theme=dark|light`, `edit=<grant id>` (opens the grant edit dialog; `grant-3` has an empty username, `&autosave` saves a change right away to show the inline server error; also screenshotted as `dash-grants-edit[-error]-*`), `new` (New grant dialog; `&pickitem` chooses an item, `dash-grants-new[-item]-*`), `dup=<grant id>` (`dash-grants-dup-*`), `sel=1,2,4` (selects the n-th inbox entries), `bulk=place|discard` (opens the bulk dialog; `&ack` ticks all confirmations, `&autorun` places right away, `&bulkfail` makes entry 8 fail; `dash-inbox-selected|bulk-review|bulk-report|bulk-discard-*`), `pl=single|empty` (place dialog collections: one writable among read-only ones / none writable; `dash-inbox-place-single|nowritable-*`), `scope=<agent index>` (Agents page: opens the search scope editor, `dash-agents-scope[-empty]-*`; the pairing request shows the compact picker with a proposed scope in `approval-pairing-*`); `grant-6` is an `exec` grant (`dash-grants-exec-edit-*`). Mock data has several grants per item (grouped Grants page), a pick request (2 targets, hint, renders), a multi request (one covered part, one item part, two item-less targets) and an extend request with three existing grants. It is a lazily loaded chunk and never used inside Tauri.

## Tray and notifications

Tray menu: **Pending approvals (n)** and **Reopen approval window** (both open the approval window; the latter is greyed out when nothing is pending), **Open dashboard**, **Lock all**, **Quit**. The icon turns into the variant with a red dot while requests are pending; the tooltip (where supported) shows the count; on Linux AppIndicator the count is also the title next to the icon.

Every new request raises a desktop notification "`<agent>` requests `<item>`" and opens the approval window itself (notification click handling is not available on Linux, so the window never depends on it).

**GNOME:** stock GNOME shows no tray icons; install the *AppIndicator and KStatusNotifierItem Support* extension. The tray is never the only path: notification and approval window work without it, and the dashboard is reachable by starting `sesa-gui` again. If the tray cannot be created, the GUI logs "tray unavailable" and continues.

## Connection

The GUI connects as approver (`ClientKind::Gui`) and subscribes to events. If `sesad` is not running it shows the disconnected state and retries with backoff (1 s after a lost connection, then 2, 4 and every 8 s). At startup the GUI starts `sesad` itself if nothing answers (autostart, once; see [operations](operations.md#autostart-p28); disabled by `autostart_daemon = false` / `SESA_NO_AUTOSTART=1`). **Start sesad** spawns `sesad --foreground` (found in `~/bin`, then `PATH`) detached in its own process group; it keeps running when the GUI quits. The reverse direction: when an approval is pending and no approver client is connected, `sesad` starts `sesa-gui` (needs `WAYLAND_DISPLAY`/`DISPLAY` in the daemon environment, a daemon autostarted from a terminal inherits it; `[gui] autostart_on_approval = false` disables it). Secret values never reach the frontend: there is no command that returns them.

## Architecture

```
frontend (Svelte, ui/)  -- src/lib/api.ts: interface Api --+-- TauriApi (invoke/listen)   [now]
                                                            +-- web implementation        [later, web UI]
Rust (crates/sesa-gui)
  core.rs      connection manager: reconnect, pending queue, UiSink trait (tested in-process against sesad)
  commands.rs  typed Tauri commands (thin wrappers over sesa-client)
  logic.rs     pure logic: decision validation, mapping helpers, texts (unit tests)
  app.rs       Tauri glue: tray, notifications, event forwarding, single instance
  pages.rs     picker output, profiles, config edits, login driver, settings/autostart (unit tested)
  windows.rs   dashboard/approval windows (one bundle, view chosen by an init script)
```

Commands: `inbox_list`, `placement_options`, `inbox_place`, `inbox_discard` (P2.7b), `connection`, `status`, `list_pending`, `approval_context`, `decide`, `list_grants`, `revoke`, `update_grant`, `list_agents`, `audit_tail`, `list_items` (optional `scope_of` agent), `scope_catalog`, `scope_preview`, `agent_set_scope` (P2.13), `lock`, `mapping_parse|build|suggest`, `start_sesad`, `open_dashboard|approval`, `close_approval`, `app_info`; P2.2 (module `pages.rs`): `pick_output`, `profile_list|load|save|delete`, `agent_set_renew`, `agent_remove`, `servers_list`, `server_probe|add|edit|remove`, `account_add|edit|remove`, `login_start|input|cancel`, `open_url` (http/https only), `autostart_get|set`, `settings_info`. Events to the frontend: `sesa://connection`, `sesa://pending`, `sesa://login` (prompt kinds only, no secrets), `sesa://event` (daemon events: `NewApprovalRequest`, `ApprovalResolved`, `GrantChanged`, `LockStateChanged`, `Audit`).

Options: `sesa-gui [--background] [--version] [--help]`; environment as for `sesa` (`SESA_SOCKET`, `SESA_STATE_DIR`, `SESA_CONFIG`).

## Build

GUI builds run in a Docker container, see [ADR 0006](adr/0006-gui-build-container.md) and [operations.md](operations.md#gui-build-scripts-build-guish):

```bash
scripts/build-gui.sh --debug     # fmt, clippy -D warnings, cargo test, npm check/test/build
scripts/build-gui.sh --release   # optimized binary into /vol/release/sesa/<version>/<platform>/
scripts/build.sh --with-gui      # everything in one release folder
```

Frontend development: `cd crates/sesa-gui/ui && npm ci && npm test` (inside the container, or with a local Node.js; `node_modules` is bind-mounted from the cache by the script).

## Inbox page

Dashboard page **Inbox** (P2.7b; reference behaviour `sesa inbox`, [cli.md](cli.md), [ADR 0009](adr/0009-agent-created-secrets-and-inbox.md)). The sidebar badge shows the number of open entries; the list reloads live on the daemon event `inbox_changed`. Values never reach the GUI: the page shows names, proposals and `secret_id`s only.

- **List:** agent (and project of its pairing), purpose, target (pill `new item` or `existing item`, item name, field and the number of proposed custom fields), origin pill (`generated`, `captured` green; `imported-file` green (path in the entry); `stdin` in warning style ("not verified"); `agent-supplied` in warning style with "was in model context"), creation time; **Review...** (opens the place dialog; also a row click) and **Discard**. Search over agent, purpose, item and origin. The empty state explains what the inbox is and how entries appear.
- **New item (place dialog):** account (only accounts that are unlocked, from `placement_options`), vault (Personal or an organization), collections (checkbox list with search; ALL collections of the organization are listed, read-only ones disabled with the reason; an organization with exactly one writable collection preselects it; empty state "There are no collections in this organization you can write to."; at least one is required for an organization), folder (select with search above 5 folders, "(no folder)"; an unknown folder from the agent's hint is offered as "Create folder ..." and sent with `create_folder`), name, username, URIs (one per line, match types of the proposal are kept), notes and custom fields (text/boolean; values editable, extra fields can be added). The agent's placement hints preselect account, organization, collections and folder (matched by name or id, case-insensitive). The secret field is listed by name with its `secret_id` and origin. Validation is inline (name, collections, whitespace in URIs, duplicate/reserved field names); only edits that differ from the proposal are sent (`Placement.edits`). Server errors are shown inline and keep the dialog open.
- **Existing item:** shows the target item with its path (account / vault / collection) and the change: "replaces `password` (old value kept in password history)" (needs the confirmation checkbox) or "adds field `api_token`". The target item is not touched until **Write value**.
- **Bulk review (P2.13c):** every row has a checkbox (header checkbox = all shown); **Select all filtered (n)** and **Select all (n)** buttons; filters for agent, project, origin and kind next to the search (all combine; "Clear filters"); entries are grouped by project (collapsible, group checkbox selects the group, switch "Group by project"; agents without a project form the last group). With at least one entry selected the bulk bar shows the count (and how many are hidden by filters) and **Place...** / **Discard...**.
  - **Bulk place dialog** (`BulkPlaceDialog.svelte`, logic in `lib/inbox.ts`: `reviewRows`, `bulkForm`, `canPlace`, `runSequential`): the common placement uses the same picker as the place dialog (`PlacementPicker.svelte`: account, vault/organization, collections with writable/reason, folder) and the option **Use the agents' proposals where present** (hints win, the common placement only fills gaps). The review table has one row per entry: a Place checkbox (exclude), the editable item name (new items), target (account / vault / collections / folder, resolved), origin pill, the change text of existing-item entries ("replaces `x`" / "adds field `x`") and a confirmation tick. Rows that overwrite an existing field or whose origin is agent-supplied are highlighted and need their tick; **Place N** is enabled only when N >= 1, no included row has an error (e.g. an organization without collection) and every included highlighted row is ticked. Execution is sequential (one `inbox_place` per entry, never parallel) with "Placing 3 of 8..."; the report states "N placed, M failed" with the reason per failed entry; failed entries stay selected in the inbox for correction and retry.
  - **Bulk discard** asks in a confirmation dialog that lists the count and the names; the result ("N discarded, M failed (reason)") is shown as a banner and failed entries stay selected.
- **Discard** (list and dialog) asks for confirmation: the staged value is deleted permanently and the agent's grants for it are revoked.
- Rust commands (module `commands.rs`): `inbox_list`, `placement_options`, `inbox_place`, `inbox_discard` (thin wrappers over `sesa-client`). Logic (labels, diff text, form prefill/validation/request building) is in `ui/src/lib/inbox.ts` with vitest tests. A new inbox entry (`inbox_changed` with an unseen secret id) triggers a desktop notification "sesa: new secret in inbox (<agent>)" (agent name only, never a value); the tray tooltip appends the number of open inbox entries.

## Daemon version banner

When `daemon_version_status` reports a mismatch between the running `sesad` and this GUI (for example after an upgrade while the old daemon keeps running), the dashboard shows the banner "sesad is outdated" with the two versions and a **Restart daemon** button (`restart_daemon`). Restarting locks all accounts: unlock them again afterwards. The Rust side: `daemon_version_status` returns `{daemon_version, gui_version, mismatch}` (versions as reported in the handshake / `sesa_core::version::current()`), `restart_daemon` stops the daemon gracefully (`SIGTERM`), waits for it to exit and starts the installed `sesad`; the connection loop reconnects on its own.

## Not yet verified / open

Click-through of the windows needs a desktop session; automated tests cover the Rust logic, the connection manager against an in-process daemon, the frontend helpers and a headless start (`scripts/build-gui.sh --smoke`). The pages, login dialog, drag and drop in the picker (WebKitGTK), clipboard, tray `Reopen` entry, autostart toggle and browser opening are implemented but need a click-through on a real desktop session; with a real Vaultwarden the login prompts (TOTP, SSO) were not exercised by the GUI tests (the Rust login driver is covered against the mock daemon only for the unit-level parts).

## Quick unlock and login with device (P2.9)

- **Login dialog** starts with quick unlock when it is available for a locked account: PIN field (shows attempts left after a wrong PIN) or immediate polkit/fingerprint authentication, with a "Use full login" button. If the quick key was wiped (too many attempts, lifetime over) the dialog says so and continues with the full login. The full-login password step has an optional "PIN for quick unlock" field. With several unlock methods a choice step is shown; the device step shows `Confirm on your other device` and the fingerprint phrase, the timeout and a note that without push notifications the phone app shows the request only after opening/refreshing; closing the dialog cancels the wait.
- **Settings** has a Quick unlock table per account (state, method, lifetime in hours, new PIN, Enable/Apply/Disable) and shows the device login timeout. A PIN can only be set while the account is unlocked and is sent once, never stored in the UI.
- Mock + screenshots: `scripts/gui-screenshots.sh` renders `dash-login-quick-pin`, `-quick-wrongpin`, `-quick-fprint`, `-choose`, `-device`, `-device-failed` and the Settings page.
