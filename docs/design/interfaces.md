# Interfaces (P1.1)

Binding contracts that the daemon, CLI, MCP server, GUI and backends build on. Source of truth is the code; this page explains it.

## Crate boundaries

```
sesa-core      pure logic: ids, ItemRef, selectors, mapping, model, policy, token, grant field, config
sesa-backend   trait VaultBackend + LoginInteractor + mock (feature `mock`); depends on sesa-core
sesa-ipc       wire protocol (proto), framing, peer identification; depends on sesa-core, sesa-backend
sesad          daemon: AccountManager, approval broker, stores, GrantMirror (uses all of the above)
sesa-cli / sesa-mcp / GUI / web   clients of sesa-ipc only
```

`sesa-core` has no networking and no async runtime. Secret values never appear in `sesa-core` types; they exist only as `secrecy::SecretString` in `sesa-backend` results and as `SecretValue` on the wire.

## VaultBackend

One instance per account; the daemon holds `Box<dyn VaultBackend>` (object safe via `async-trait`).

| Method | Notes |
|---|---|
| `account()`, `capabilities()` | `Capabilities { sso, password, api_key, totp_2fa, write_fields, watch }` |
| `status()` | `LoggedOut` / `Locked` / `Unlocked` |
| `login_and_unlock(ui)` | interactive via `LoginInteractor` (`master_password`, `totp_code`, `open_browser`) |
| `lock()`, `sync()` | |
| `list_items()` | `ItemSummary` without values; `agent_*` fields never listed |
| `resolve(&ItemRef)` | by id or name; `NotFound` or `Ambiguous(candidates)` |
| `read_fields(id, selectors)` | values as `SecretString`; `All` expands to all non-`agent_*` fields; `agent_*` selector gives `Forbidden` |
| `agent_fields(id)` | `(name, value)` of `agent_*` custom fields (for the mirror reverse direction) |
| `upsert_text_field`, `remove_field` | only names starting with `agent_` (else `Forbidden`); read-only items give `Forbidden` |
| `subscribe()` | `broadcast::Receiver<BackendEvent>`: `ItemChanged`, `ItemDeleted`, `FullSyncRequired`, `LoggedOut`, `Locked` |

P2.7a additions (all default to `Unsupported`; `Capabilities.create_items`): `meta_items()` (items with `sesa_secret_id`/`sesa_inbox`: raw field text, folder, org), `list_folders`, `create_folder(name)`, `list_orgs`, `list_collections` (with `writable`), `create_item(CreateItem)` (personal item; secret value, non-secret fields, meta fields, folder), `update_item(id, UpdateItem)`, `write_secret_field(id, selector, value)` (add/overwrite `password`/`username`/`totp`/`notes`/`field:<name>` hidden; replaced password or hidden value goes to the password history; reserved names `Forbidden`), `set_meta_field(id, name, Option<value>)` (`sesa_secret_id`/`sesa_inbox` text fields), `move_item(id, MoveItem{org?, collections, folder: None=unchanged\|Some(None)=no folder\|Some(Some(id))})` (org: SDK share, re-encrypts with the org key), `read_proposal(id)` (non-secret data as `NewItemSpec`), `delete_item_permanent(id)` (not trash). `read_fields` never returns `sesa_secret_id`/`sesa_inbox` (`FieldSelector::touches_agent_field` is true for them; `*` skips them).

P2.11 additions (default `Unsupported`): `read_attachment(item, selector, max_bytes) -> Zeroizing<Vec<u8>>` (selector `attachment:<name>` or `attachment#<id>`; decrypted into zeroizing memory; `max_bytes` is checked against the announced size before the download and against the real size after it, never logged) and `add_attachment(item, file_name, content)` (upload with a fresh attachment key; an attachment of the same name is replaced). `CreateItem` can carry an attachment selector as its secret target: the item is created first, then `add_attachment` uploads the content. Errors add `TooLarge{field, size, max}` (see [ADR 0014](../adr/0014-attachments-and-file-delivery.md)).

Errors: `NotUnlocked, NotFound` (item only)`, FieldUnavailable{field, reason: Missing|Empty}` (item exists, field absent or empty string; message never contains values)`, Ambiguous, Forbidden, Conflict, TwoFactorRequired, Auth, Network, RateLimited{retry_after}, Unsupported, Internal`.

`ItemSummary.fields` (and `*` expansion) list only non-empty fields, so pickers and `suggest_mapping` offer usable fields only. `sesad` reports `FieldUnavailable` on access as `AccessDenied` with `field "<selector>" is empty|does not exist on item "<item name>"`. Before any approval, `sesad` checks every mapped selector against `ItemSummary.fields` and denies immediately with `field "<selector>" is empty or does not exist on item "<name>"`.

Clarifications from the real backend (`sesa-backend-sdk`, P1.2): `login_and_unlock` on an unlocked backend is a no-op; after `lock()` the status is `Locked` (refresh token kept in memory) and the next `login_and_unlock` only asks for the master password; `LoggedOut` event/state means the session is gone. `ApiKey` accounts return `Unsupported`. `remove_field` of a missing field gives `NotFound`; `upsert_text_field` with an unchanged value writes nothing. Trashed items are not listed. Own writes emit `ItemChanged` (and the server notification may emit it again). `ItemSummary.scope` is `Org{org name, first collection name}` for org items; `resolve` by name matches case-sensitively first, then case-insensitively inside the given scope (org and collection by name or id).

The mock (`sesa_backend::mock`, feature `mock`) offers `MockBackend` with `MockItem`, a `ScriptedInteractor`, `fail_next`, a call log, `set_writable` and `external_set_field` (simulates a change in Vaultwarden, emits `ItemChanged`).

## Protocol (sesa-ipc `proto`)

Framing: `u32` big-endian length + JSON, maximum 32 MiB (`MAX_FRAME_LEN`; 1 MiB before P2.11, raised so that a base64 attachment of up to `MAX_ATTACHMENT_BYTES` = 16 MiB fits). `PROTOCOL_VERSION = 2` (the daemon accepts 1 and 2; version 2 adds the Ed25519 handshake).
Handshake: `ClientHello { version, client: cli|mcp|gui|web|relay, auth: agent_token{token} | approver{secret} | pairing{display_name} | ed25519{agent_id} }` answered by `HelloReply: accepted{version, role} | rejected{code, message} | challenge{challenge}`; for `ed25519` (v2 only) the server sends `challenge{challenge: base64 of 32 random bytes}`, the client answers with the frame `ClientProof{signature: base64}` over `"sesa-auth-v1" || challenge || socket inode (u64 BE)`, then the server sends `accepted` or `rejected{unauthorized}` (see [agent-auth.md](../agent-auth.md)); role is `agent{agent_id}`, `approver`, `pairing` or `relay{relay_id}` (P3.1).
After that: `RequestEnvelope { id, body }` from the client; the server sends `ServerMessage`: `response{id, body}` or `event{...}`.
Secrets cross the wire as `SecretValue` (the only serializer of secret strings; `Debug` is redacted).

| Request (`type`) | Role | Response |
|---|---|---|
| `access{item?, mapping, reason, mode, wait, command?, dry_run?, grant?, hint?}` (P2.6b: `grant` = access by handle: the daemon uses exactly that grant, `item`/`mapping` may be omitted; without `item` and `grant` the request is item-less: `mapping` lists targets (`DB_USER,DB_PASS=password`) and `hint` is a search string, the approver picks item and fields; `dry_run`, default false: full policy evaluation and approval, the grant is created/updated, but no value is read, no use counted, a `once` grant not consumed; answer `access_granted` with empty `values`; used by MCP `request_access`) | agent | `access_granted{grant_id, item_name?, values[(target, secret)], lease_expires_at, output_mode}` (`grant_id` is always set, also when an existing grant matched), `access_pending{request_id}`, `access_denied{reason}`, `grant_rejected{code, reason}` (handle access only; `code` = `unknown_grant\|unknown_secret\|revoked\|expired\|consumed\|lease_expired\|command_not_covered\|binding_mismatch`; the agent should call `request_access` again) |
| `wait_decision{request_id}` | agent | as `access` |
| `renew` | agent | `renewed{lease_expires_at}` |
| `list_grants` | agent | `grants{grants[GrantHandle]}` (no values; handle: `grant_id, item, item_name, targets, mapping, expires_at, once, status, output_mode, command_pattern, lease_expires_at`) |
| `pair_start{display_name, public_key?, project?, agent_type?}` | pairing | `pair_pending{request_id, code}` (`public_key`: base64 Ed25519; `project` (absolute path) and `agent_type` are additive `#[serde(default)]` fields of P2.4; the pending `kind: pairing` carries them, `AgentInfo`/`Agent` get `project`/`agent_type`) |
| `pair_wait{request_id}` | pairing | `paired{agent_id, token?}` (`token` is absent for key pairings) or `access_denied` |
| `status` | approver | `status{accounts[{account, instance, status}]}` |
| `login_start{account}`, `login_input{session, value}` | approver | `login_prompt{session, kind: master_password\|totp\|open_browser{url}\|done\|failed{message}}` |
| `lock{account?}` | approver | `ok` |
| `list_pending` | approver | `pending{requests[PendingApproval]}` |
| `decide{request_id, approve, duration, renew_secs?, mapping?, bindings?, note?, output_mode?, command_pattern?, extend_grant?, item?}` (P2.6b: approval creates a NEW grant; `extend_grant` = id of an existing grant of the same agent and item to extend/replace instead; for `pick_item` requests `item` and `mapping` are required and validated: item exists, every target mapped, no extra targets, fields non-empty) | approver | `ok` |
| `create_grant{agent_id, item, mapping, reason?, duration, output_mode?, command_pattern?, cwd_prefix?, note?}` (P2.6b, approver only, validated like `access`; `sesa grants add/duplicate`) | approver | `grant_created{grant}` |
| `list_agents`, `remove_agent`, `set_renew_interval` | approver | `agents{...}` / `ok` (`AgentInfo`: id, display_name, renew_interval_secs, lease_expires_at, created_at, bindings, `auth` = `bearer`\|`ed25519`, `#[serde(default)]`) |
| `list_all_grants`, `revoke{grant_id}` | approver | `all_grants{...}` / `ok` |
| `update_grant{grant_id, changes}` (additive, protocol stays v2) | approver | `grant_updated{grant}` |

`changes` (`GrantChanges`) holds optional `expires` (`once`, `unlimited`, `<n>[smhd]`, counted from now), `mapping`, `reason`, `output_mode`, `command_pattern` and `cwd_prefix`; an absent key leaves the attribute unchanged, JSON `null` clears `command_pattern`/`cwd_prefix`. Only active grants (and grants whose time limit passed; a new `expires` reactivates them) can be edited; revoked/consumed give `conflict`. The mapping is validated like an access request (`bad_request` for empty/missing fields or `agent_*`), `expires` against the policy. The daemon applies the change under the operation lock, audits `grant_updated` (`changed=<attribute list>`, never values), pushes `grant_changed` and rewrites the mirror field (new `updated:` line). Agents get `forbidden` (role check).
| `list_items{account?}` | approver | `items{items[{account, item: ItemSummary}]}` |
| `audit_tail{n}` | approver | `audit{events}` |
| `subscribe` | approver | `ok`, then pushed events |
| `create_secret{target, generate?, value?, captured?, source?, purpose}` (P2.7a/c, additive) | agent | `secret_created{secret_id, grant_id?, selector, item_name, status: inbox\|placed, origin, hint?}` (I2: `grant_id` is absent and `hint` says to request access with the secret id when `[inbox] auto_grant = off`, [ADR 0032](../adr/0032-adjustable-inbox-auto-grant.md)); exactly one of `generate` (`GenSpec`) or `value`; `GenSpec::Password` (P2.13b, additive, old specs still read): `preset?` (`strong_shell_safe` default, `strong`, `config_safe`, `alnum`; resolved on reading, never written), `length` 8-128 (default 32), `lowercase/uppercase/digits`, `symbols` (`none`\|`bitwarden` `!@#$%^&*`\|`shell_safe` `@%+=_-.,:`\|`config_safe` `_-.`\|`custom:<chars>`; legacy bool: true = bitwarden, false = none), `avoid_ambiguous` (removes `Il1O0o|`), `require_each_class` (default true when absent), `min_lowercase/min_uppercase/min_digits/min_symbols`; own generator `sesa_core::pwgen` (OsRng, rejection sampling, minimums placed then Fisher-Yates, never a leading `-`); `GenSpec::describe()` gives the readable summary used in the inbox origin text and audit (`password, 32 chars, 4 classes, shell-safe symbols, ...`, never a value); `target` = `new{item: NewItemSpec, field}` or `existing{item, field}` (`item` may be `secret:<id>`); `captured` (set by the client library) marks command output, a plain `value` is `agent-supplied (seen by model)` unless `source` says otherwise: `source: stdin` gives origin `piped via stdin; not verified whether it was in a model context`, `source: {file: path}` gives `imported-file` and records the (project-relative) path as `source:` line and in the audit detail, never the content (the client library reads the file: MCP `value_file` confined to the project root, CLI `--value-file` any readable path); no approval; errors: `bad_request` (validation, reserved names, limits, bad TOTP seed), `rate_limited` (open-entry cap), `locked` (inbox account), `not_found` |
| `capture_command{command, cwd?, captures[], reason, wait}` (P2.7c) | agent | `ok` (approved once or covered by a live `exec` grant whose `command_pattern` matches), `access_pending{request_id}` (then `wait_decision` answers `ok`/`access_denied`) or `access_denied`; pending kind `capture_command{agent_id, command, cwd, captures, reason}`; `decide` approves once (`duration` once) or remembers: `duration` + `command_pattern` (default: the exact command; needs an explicit pattern if it contains `*`/`?`; the pattern must match the command) creates a grant `kind: exec` (item-less placeholder item, no mapping, never mirrored, not usable as an access handle: `unknown_grant`; `update_grant` may change pattern/expiry/bindings, not the mapping). Used by `run_with_secrets` with `capture` but without any secret access |
| `list_secrets` | agent | `secrets{secrets[SecretInfo]}`: own secrets (`secret_id, selector, account, item_id, item_name, status, origin, purpose, created, grant_id`), no values |
| `inbox_list` | approver | `inbox{entries[InboxEntry]}`: `secret`, `kind: new\|existing`, `agent_id/agent_name`, `hints`, `target`/`target_item`/`target_field` (existing), `proposal` (non-secret `NewItemSpec`), I2: `auto_grant` (`AutoGrantInfo`: grant id, status, `expires_at`, `confirm_each_use`, output mode, bindings, `bindings_summary`) and `auto_grant_setting` (`mode`, `existing_expiry_secs`), both optional |
| `inbox_place{secret_id, placement}` | approver | `placed{account, item_id, item_name}`; `Placement{account?, org?, collections[], folder?, create_folder, auto_grant?: AutoGrantAdjust{keep, expires_in?, confirm_each_use} (I2, applied after a successful placement), edits: ItemEdits{name?, username?, notes?, uris?, set_fields[]}}` (names or ids; for an existing target only the confirmation matters) |
| `inbox_discard{secret_id}` | approver | `ok` |
| `placement_options{account?}` | approver | `placements{accounts[{account, folders, orgs, collections}]}`; collections: ALL collections of the organizations with `writable` and, when not writable, a `reason` (owners/admins also get collections that `/api/sync` does not list, merged from `/api/organizations/{id}/collections`); placing into a non-writable or unknown collection fails with an error that lists the writable ones |
| `ssh_agent_info` (P2.10, additive) | approver | `ssh_agent_info{enabled, running, socket, expose, identities[SshIdentityInfo]}`; `SshIdentityInfo{account, item_id, item_name, key_type, fingerprint, public_key, granted, exposed}`: every SSH-key item of the unlocked accounts (public data only), `exposed` = currently listed to ssh clients, `granted` = a live grant covers `ssh.sign` |

Bulk review (P2.13c) adds no request: clients (GUI bulk dialog, `sesa inbox place|discard --all|--filter`) call `inbox_place` / `inbox_discard` once per entry and strictly one after the other (the daemon serializes them with its operation lock; several field updates of one target item work in sequence, covered by a `sesad` test).

Any request may be answered with `error{code, message}`. Pushed events: `new_approval_request`, `approval_resolved{outcome}`, `grant_changed`, `lock_state_changed`, `audit`, `inbox_changed` (P2.7a: entry added, placed or discarded; approvers refresh `inbox_list`), `unlock_needed{account, reason}` (P2.10: an ssh client asked for a key of a locked account, at most one per minute and account).
`item` (string) is an `ItemRefInput`, `mapping` (string) follows the mapping grammar below; the server parses and validates.

## Decision rules (`Policy::evaluate`)

In order: locked -> `Deny(Locked)`; mode `reveal` and not `allow_reveal` -> `Deny(RevealDisabled)`; empty reason and `require_reason` -> `Deny(ReasonRequired)`; mapping touches an `agent_*` field -> `Deny(ForbiddenField)`; lease expired (`now >= lease_expires_at`) -> `NeedApproval(LeaseExpired)`.
Then the agent's grants for the resolved item (same instance, account, item id; revoked and consumed are ignored). Grants are independent and are never pooled: the request is allowed iff ONE live grant (Active, before `expires_at`) covers everything (all mapped fields, command pattern, bindings of grant and agent). If several match, the most specific wins: (a) a command pattern beats none, (b) more literal (non-wildcard) pattern characters, (c) fewer mapped fields, (d) more restrictive output mode (`none` > `exit-code-only` > `masked`), (e) newest -> `Allow{grant_id}`. Otherwise the reason is relative to the best partial match: `BindingMismatch`, `CommandNotCovered`, `FieldsNotCovered`, else `GrantExpired`, else `NoGrant`.

`evaluate_handle` (access by `grant`): foreign or missing grant -> `UnknownGrant` (no details), then `Revoked`/`Consumed`/`Expired`, reveal/reason checks, lease -> `NeedApproval(LeaseExpired)`, bindings -> `BindingMismatch`, command -> `CommandNotCovered`; only the last three may lead to an approval (on a handle "extend this grant" is preselected). `PendingKind::Access` carries `grant` and `existing_grants` (handles of the agent's live grants on the item, for "extend"); `PendingKind::PickItem{agent_id, targets[{target, selector?}], hint?, reason, mode, command, needs_item_pick}` is the item-less request.
An unlimited grant with a lapsed lease still needs approval (`LeaseExpired`). `apply_access` extends the lease, counts the use and consumes `once` grants; `expire_sweep` marks timed-out grants `Expired`.

## Grant and lease state machine

```
 approval granted              access (apply_access)
 ───────────────► Active ─────────────────────────────┐ lease := now + renew_interval
                    │  │                              │ uses += 1
   expires_at passed│  │ revoke (approver, or field     ▼
   (expire_sweep)   │  │ deleted / status: revoked)   [once?]──yes──► Consumed
                    ▼  ▼
                 Expired  Revoked                     Lease (per agent, independent of grants):
                                                      valid ──now >= lease_expires_at──► lapsed
                                                      lapsed ──approval "Renew?"/renew──► valid
```

## Selector and mapping grammar

```
mapping   = entry { "," entry } ;           (* whitespace around tokens is ignored *)
entry     = [ target "=" ] selector ;       (* bare selector: target derived from a prefix *)
target    = ( letter | "_" ) { letter | digit | "_" } ;
selector  = "username" | "password" | "totp" | "notes"
          | "uri" | "uri[" n "]"            (* "uri" = uri[0] *)
          | "field:" name
          | "ssh.private_key" | "ssh.public_key"
          | "ssh.sign"                      (* signing through the ssh-agent, never a value *)
          | "card.number" | "card.code" | "card.cardholder" | "card.brand"
          | "card.exp_month" | "card.exp_year" | "card.expiry"   (* "card.holder" is an alias, normalized to card.cardholder *)
          | "identity." idfield             (* FieldSelector::Identity(IdentityField), P2.10b *)
          | "attachment:" name              (* attachment by file name, P2.11; quoted when the name has special characters, e.g. attachment:"my file.pem" *)
          | "attachment#" id                 (* attachment by Vaultwarden attachment id *)
          | "*" ;                           (* all fields except agent_* and attachments *)
idfield   = "title" | "first_name" | "middle_name" | "last_name" | "address1" | "address2" | "address3"
          | "city" | "state" | "postal_code" | "country" | "company" | "email" | "phone"
          | "ssn" | "username" | "passport_number" | "license_number" ;
name      = plain | quoted ;
plain     = { letter | digit | "_" | "." | "-" } ;
quoted    = '"' { char | "\\" char } '"' ;  (* may contain "," and "=" *)
```

Auto targets (`prefix` = slugified item name: uppercase, non-alphanumerics to `_`): `_USER`, `_PASS`, `_TOTP`, `_NOTES`, `_URI` / `_URI_n`, `_<NAME>` for custom fields, `_SSH_PRIVATE_KEY`, `_SSH_PUBLIC_KEY`, `_SSH_SIGN`, `_CARD_NUMBER|CODE|EXPIRY|HOLDER|BRAND|EXP_MONTH|EXP_YEAR` (`card.cardholder` -> `_CARD_HOLDER`), `_IDENTITY_<FIELD>` (e.g. `_IDENTITY_FIRST_NAME`); `*` uses the prefix itself. Duplicate targets are an error; `suggest_mapping` appends `_2`, `_3`, ... instead. `Mapping::covers`: every selector of the request is present in the grant, or the grant has `*`; `agent_*` fields are never covered. Exception (P2.10): a grant holding `ssh.private_key` also covers `ssh.sign`. `ssh.sign` (`FieldSelector::SshSign`) is a capability of SSH-key items, not a readable field: it is valid only on SSH-key items (`check_fields`) and normal `access` requests for it are refused (`access_denied`: "ssh.sign is only used through the ssh-agent socket, it cannot be requested").

## ItemRef URI

```
itemref  = "vw://" instance "/" account "/" scope "/" item ;
scope    = "personal" | "org:" org [ "/col:" collection ] ;
item     = uuid | name ;                    (* every segment percent-encoded *)
input    = itemref | "vw://" instance "/" account "/" item | bare ;   (* partial forms, resolved later *)
bare     = uuid | name ;
```

Segments are percent-encoded except `A-Za-z0-9-._~`. A name that looks like a UUID is stored with its first character escaped so it stays a name.

Reference forms accepted wherever an agent names an item (`access.item`, parts, `run_with_secrets`, `request_access`): `vw://...` / UUID / name (above), `secret:<id>` (P2.7a) and `uri:<url-or-host>` (P2.10b). `uri:` is parsed by `sesa_core::uri_match::parse_uri_ref` / `UriQuery::parse`: trimmed, at most 2048 characters, a missing scheme means `https`, `host`, `host:port`, `//host/path` and full URLs work, IDN hosts become punycode; empty or unparsable input is an error "invalid URI reference".

Mapping and files (P2.11): `attachment:` and `attachment#` selectors are valid only as `--file NAME=selector` / MCP `file_mapping` entries (same `NAME=selector` grammar as `mapping`; any other selector such as `password` or `ssh.private_key` is allowed there too and is delivered as a file). An attachment in a plain mapping is an error (`target X is an attachment: deliver it as a file with --file X=<selector>`). `*` never covers attachments: they must be granted by name (a grant holding `attachment:<name>` covers exactly that attachment; the grant mirror line shows `attachment:<name>`). Attachment targets get suggested names from `sesa_core::mapping::attachment_target_suffix`: `client.pem` -> `CLIENT_CERT_FILE`, `tls.key` -> `TLS_KEY_FILE`, `bundle.p12` -> `BUNDLE_PKCS12_FILE`, `*.kubeconfig` -> `KUBECONFIG`, `id_*` -> `..._SSH_KEY_FILE`, other -> `<STEM>_FILE`; with an item prefix the auto target is e.g. `PROD_CLIENT_CERT_FILE`.

## Config schema (`config.toml`)

See `docs/examples/config.toml`. Unknown keys are rejected.

| Section | Keys |
|---|---|
| `[[instance]]` | `id`, `url` (http/https), `sso` (default false) |
| `[[account]]` | `id` (alias `alias`), `instance`, `email`, `auth` = `sso`\|`password`\|`api_key` (default from instance), `default` |
| `[policy]` | `max_grant_secs`, `allow_unlimited`, `require_reason`, `default_renew_secs`, `max_renew_secs`, `approval_timeout_secs`, `allow_reveal` |
| `[mirror]` | `enabled` (true), `on_revoke` = `status`\|`remove`, `throttle_secs` (default: agent renew interval) |
| Guarded settings (S1b, ADR 0024) | the weakening direction of the keys of `[policy]`, `[approver]`, `[quick_unlock]`, `[lock]`, `[mirror] enabled`, `[send]`, `[ssh_agent]`, `[credential_helpers]`, `[limits]`, `[relay]`, `[ssh_forward]`, instance URLs/SSO and account data, `[paths]` need an approver confirmation (see the ADR); SIGHUP alone does not apply them |
| `[approver]` (S1a, ADR 0023) | `cli` (default true; false = only the GUI approves), `cli_presence` = `required` (default) \| `off` (test mode, reported everywhere), `cli_session` (default `10m`, 1m..8h), `cli_session_idle` (default `5m`, 30s..8h), `methods` (default `["pin", "password", "polkit", "fprint"]`), `gui_path` (default `sesa-gui` next to `sesad`), `gui_allow_ld_env` (default false) |
| `[inbox]` (P2.7a) | `account` (default: default account; must be a configured account; its PERSONAL vault holds the folder `sesa inbox`), `max_open_per_agent` (default 20), `auto_grant` (I2, [ADR 0032](../adr/0032-adjustable-inbox-auto-grant.md): `unlimited` default, `until_placed`, `off`; guarded), `existing_item_grant_expiry` (default `1d`, `1m`..`30d`; guarded) |
| `[ssh_agent]` (P2.10) | `enabled` (false), `socket` (default `ssh-agent.sock` in the directory of the daemon socket), `expose` = `granted` (default)\|`all_in_scope`\|`list`, `keys` (item references, for `list`), `known_hosts` (files; default `~/.ssh/known_hosts` and `/etc/ssh/ssh_known_hosts`) |
| `[limits]` (P2.11) | `attachment_max_bytes` (default 10485760 = 10 MiB, valid 1..16 MiB = 16777216; larger attachments are refused with an error naming the limit) |
| `[send]` (P2.12) | `allowed` (default false: sharing through Sends must be enabled), `max_expiry` (default `7d`, valid 1m..30d), `max_access_count` (cap for the maximum access count, default 10, valid 1..100), `url_to_agent` (default false: the agent never receives the URL) |
| `[credential_helpers]` (C2) | `store` = `inbox` (default)\|`refuse`, `list` = `empty` (default)\|`granted`, `allow_http` (false), `[[credential_helpers.docker]]` (`server`, `item`, `username`, `secret`), `[[credential_helpers.git]]` (`host`, `path_prefix`, `item`, `username`, `secret`) |
| `[relay]` (P3.1) | presence = this host is a relay: the CLI autostarts `sesad --relay`. `ssh_agent` (R1c, default false: also serve an ssh-agent socket), `forward_dir` (default `/tmp/sesa-<user>`, ADR 0018), `upstream` (legacy single forward / explicit choice), `shared_max_grant` (laptop: default `15m`, `once`..`1h`; the section with only this key does not make a host a relay), `host` (name shown to the approver, default system host name) |
| `[paths]` | `state_dir`, `socket` |

Defaults: config `$XDG_CONFIG_HOME/sesa/config.toml`, state `$XDG_STATE_HOME/sesa/`, socket `$XDG_RUNTIME_DIR/sesa/sesad.sock` (fallback `<state>/run/sesad.sock`). Validation: unique ids, account to existing instance, `sso` auth needs `sso = true`, at most one default account, valid policy bounds.

## Clarifications from P1.3 (sesad)

- The daemon holds `Arc<dyn VaultBackend>` per account (created by a `BackendFactory`), not `Box`.
- Handshake: Ed25519 challenge-response (fresh 32-byte challenge per connection, verification with the stored public key), agent token (hash compared in constant time), approver secret (`state_dir/approver.key`), pairing role (only `pair_start`/`pair_wait`; max 5 pending pairings, one new request per 2 s per uid, otherwise `error{rate_limited}`). Peers with a different uid are dropped before the handshake. A request not allowed for the role yields `error{forbidden}`.
- `login_start` answers with a stream of `login_prompt` responses that all carry the `login_start` request id; the first one contains the `session`. `login_input{session, value}` answers `ok`. The stream ends with `done` or `failed{message}`.
- **Output mode and command binding (P1.5).** `Grant.output_mode` (`masked` default, `exit_code_only`, `none`; wire form snake_case, CLI/mirror form `exit-code-only`) and `Grant.command_pattern` (glob over the whole command line, `*`/`?`) are set by the approver in `decide` and are `#[serde(default)]` everywhere (old stores and messages stay valid). `AccessRequest.command` is the command line the agent wants to run. `evaluate`: a grant with a pattern allows a request only if the request has a command that matches; otherwise `NeedApproval(CommandNotCovered)`. Reveal-mode requests never match a command-bound or output-restricted grant. Approving creates a new grant; with `extend_grant` the approver's choice replaces that grant's output mode and pattern (P2.6b). `PendingKind::Access` carries the `command` for the prompt. The client enforces `output_mode` (`sesa_client::exec`); the daemon stays the authority and returns it with every `access_granted`.
- **`sesa_client::exec`** (shared by `sesa run` and the MCP server): `run_with_secrets(client, ExecSpec) -> ExecResult::{Ran(ExecOutcome), Pending, Denied}`. `ExecSpec { item, mapping, reason, command: Argv|Shell, cwd, env_clear_tokens, timeout, capture, mask, wait, max_output }`; `ExecOutcome { exit_code, stdout, stderr, truncated, timed_out, output_mode, .. }`. `capture=false` streams masked output to the process's stdout/stderr and forwards signals (CLI); `capture=true` collects it (default cap 32 KiB per stream, truncated after masking). `exit-code-only` drops the output, `none` drops output and reduces the exit code to 0/1. A timeout kills the command's process group.
- **MCP server (`sesa-mcp`, `sesa mcp`)**: hand-written JSON-RPC 2.0 over stdio, see [../integration/generic.md](../integration/generic.md#mcp-server-sesa-mcp). Tools `list_access`, `list_items`, `request_access`, `run_with_secrets`; `initialize.instructions` = `sesa_mcp::INSTRUCTIONS` (text in [../integration/agent-rules.md](../integration/agent-rules.md)). Connects as an `agent` with `ClientKind::Mcp`.
- `access` / `wait_decision`: after an approval the response contains the values of the *approved* mapping. A decision is delivered once. `renew` with an expired lease answers `access_denied`.
- `decide` for a pairing request: `renew_secs` is the agent's renew interval, `bindings` the agent's bindings; the token is delivered to `pair_wait` once. For an access request `duration` is ignored when the prompt only renews the lease (`why = lease_expired`).
- Approvals for `reprompt` items require `note = "reprompt-confirmed"`.
- Item references: with a partial `vw://` / bare name the default account is used (marked `default`, else the only account, else an error asking for a full reference); without a scope the personal vault is searched first, then all scopes.
- `remove_agent` revokes (and mirrors) its grants, then deletes agent and grants.
- Client crate: `sesa-client` (see [cli.md](../cli.md)).
- Audit `detail` strings: `source=vault|approver|agent_removed` on `grant_revoked`; `grant expired` / `agent lease expired` on `lease_expired` (no dedicated grant-expired kind exists).

## Automatic locking (P2.3a)

`sesad::session_watch` locks all unlocked accounts (audit `locked`, `detail = "account=<id> cause=screen-lock|sleep|idle"`, `lock_state_changed` events) on logind `Lock`/`LockedHint=true`, `PrepareForSleep(true)`, `org.gnome.ScreenSaver`/`org.freedesktop.ScreenSaver` `ActiveChanged(true)` and after `[lock].idle_lock_secs` without access (`access`/`wait_decision`). Event sources sit behind the `EventSource` trait (`DbusSource` via `zbus`; `ChannelSource` for tests). Grants stay valid; accounts need a new login.
- **Optional token hash (P2.2).** `Agent.token_hash` is `Option<TokenHash>` with `#[serde(default)]`: only bearer agents have a hash; key-paired (Ed25519) agents store none (the `agents.token_hash` column holds an empty string for them). Existing rows keep loading unchanged. The bearer handshake matches only agents with `auth = bearer_token` and `Some(hash)`; the hash is never part of `AgentInfo`.

- **Project pairing (P2.4).** `Agent.project`/`agent_type` (`serde(default)`); policy returns `NeedApproval(BindingMismatch)` for a project agent whose caller cwd is outside the project; the grant mirror gets a `project:` line. MCP: tool `pair_project`, server-to-client `roots/list`.

## Agent-created secrets (P2.7a, additive, protocol stays v2)

- `Grant.secret_id: Option<SecretId>` (`#[serde(default)]`): set for the automatic grant of a created secret. On `access{grant}` the daemon re-resolves the secret through its index (`secret_id -> account, item, field`), repairs the grant's item reference/selector if the item was renamed or moved and answers `grant_rejected{unknown_secret}` when the `sesa_secret_id` line is gone.
- `item = "secret:<id>"` in `access` (and parts, renders) is rewritten by the daemon to the current item; the mapping then lists targets only (`DB_PASS`), the selector comes from the secret. Without a covering grant the normal approval flow applies.
- The index is built from `meta_items()` at unlock/sync and updated on `ItemChanged`/`ItemDeleted`/`FullSyncRequired`.
- Config `[inbox]`, audit kinds `secret_created`, `secret_captured`, `secret_placed`, `secret_discarded` (names only), event `inbox_changed`. Formats: [grant-field-format.md](../grant-field-format.md). Decision: [ADR 0009](../adr/0009-agent-created-secrets-and-inbox.md).

## Multi-part requests, renders (P2.6c, additive, protocol stays v2)

- `Request::Access` gains `parts: Vec<AccessPart>` and `renders: Vec<String>` (both `#[serde(default, skip_serializing_if = "Vec::is_empty")]`: single-part requests keep their exact wire shape). `AccessPart { item?, mapping, grant?, hint? }` is one of the three single-part forms (item + mapping, grant handle, item-less targets); when `parts` is not empty the top-level `item/mapping/grant/hint` are ignored. At most 8 parts. `renders` are the template names of `sesa run --render` (names only, sanitised: at most 16 names of 128 printable characters) and appear in the approval (`PendingKind::{Access,PickItem,Multi}.renders`) and in the audit detail (`renders=a,b`).
- `sesad` evaluates every part (policy for items, `evaluate_handle` for handles). A deny or rejection of any part answers the whole request. If every part is covered the values are served at once; otherwise ONE `PendingKind::Multi { agent_id, parts: [PendingPart { item, item_display, mapping, grant?, why? }], pick_targets, hint, reason, mode, command, renders, needs_item_pick }` is created (`why: null` marks a covered part; item-less targets of all parts are merged into `pick_targets`). Environment target names must be unique across all parts (`bad_request` otherwise; `*` wildcards are checked when the values arrive).
- `Decide` gains `groups: Vec<PickGroup { item, mapping }>` (additive): item-less requests (`PickItem` or the `pick_targets` of `Multi`) may be answered with one item per group of targets; every requested target must be mapped in exactly one group, no extra targets, fields validated as for a single `item` + `mapping` (which stays valid and is equivalent to one group). For `Multi`, `extend_grant` and a narrowed `mapping` (other than the pick) are rejected; duration, output mode, command pattern, bindings and note apply to every part that gets a new grant (reprompt/duration are checked for all parts before any grant is created).
- `Response::AccessGranted` gains `parts: Vec<GrantedPart { grant_id, item_name?, targets }>` (skipped when empty): for multi-part requests `grant_id` is the first part's, `values` hold all values in part order, `output_mode` is the most restrictive of the parts and `item_name` joins the names. `Client`/`AccessOutcome::Granted.parts`, `DecideParams.groups`, `ExecSpec::{multi, parts, render, pty, allow_argv_secret}` and `ExecOutcome.grants` mirror this.
- Broker: `EntryKind::Multi` / `EntryKind::MultiApproved` (serve after decision: each part through `serve_approved`, then merged by `combine`).

## Search scope and `list_items` (P2.13, additive, protocol stays v2)

- `sesa_core::scope`: `SearchScope { entries: Vec<ScopeEntry>, show_uri_hosts, restrict_requests_to_scope }` (stored as `Agent.scope`, `#[serde(default)]`); `ScopeEntry { target, this_level_only }` flattened: `{"type": "instance|account|vault|org|collection|folder|item", ...ids, "this_level_only"?: true}`. `SearchScope::resolve(&VaultCatalog) -> ResolvedScope` evaluates the entries of one account against the current folder/org/collection names (prefix `<name>/`), `ResolvedScope::contains(&ItemPlacement)`. `ScopeRef::parse` is the textual entry syntax (`instance:ID`, `account:ID`, `vault:ACCOUNT/personal`, `org:ACCOUNT/ORG`, `collection:ACCOUNT/ORG/PATH`, `folder:ACCOUNT/PATH`, `item:REF`).
- `VaultBackend::list_item_meta() -> Vec<ItemMeta>` (default `Unsupported`): id, name, kind, folder, org, collection ids, non-empty field labels (never `agent_*`/`sesa_*`), raw URIs (the daemon reduces them to hosts), attachment names and sizes. No values, no notes.
- Agent request `SearchItems { query?, kind?, path?, limit?, cursor? }` -> `SearchResults { items: [SearchHit { item_ref, name, kind, path, fields, attachments, uri_hosts? }], total, next_cursor? }`; `forbidden` with "no search scope assigned; ..." when the agent has no scope; `limit` default 50, max 200; `cursor` is an opaque offset. Rank: all query tokens are substrings of name (or host when enabled), then fuzzy subsequence; ties by name. Audit kind `items_listed` (query, filters, count).
- Approver requests: `ScopeCatalog` -> `ScopeCatalog { accounts: [CatalogAccount { account, instance, unlocked, folders, orgs, collections, items: [CatalogItem { id, name, kind, folder, org, collections }] }] }` (picker data, metadata only); `ScopePreview { entries, limit? }` -> `ScopePreview { total, items: [{ account, id, name, path }] }`; `ScopeResolve { spec, this_level_only }` -> `ScopeResolved { entry: ScopeEntryInfo { entry, display, stale } }`; `SetAgentScope { agent_id, entries?, show_uri_hosts?, restrict_requests? }` (audit `scope_changed`). `ListItems.scope_of: agent` limits the picker list to the agent's scope. `AgentInfo` gains `scope: [ScopeEntryInfo]`, `show_uri_hosts`, `restrict_requests`.
- Pairing: `PairStart.scope: [string]` (entry syntax, validated; at most 50), `PendingKind::Pairing.proposed_scope` / `proposed_unresolved`, `Decide.scope: Option<[ScopeEntry]>` (`None` = apply the proposal, `Some` = exactly these, empty = none).
- A1 (ADR 0019): `restrict_requests_to_scope` no longer rejects; it only sets `outside_scope` on the approval (see "Verify, secret ids, not-found picker, scope warning" below). Historical text of P2.13: checked in `prepare` (item and `secret:` references), for grant handles (single and multi-part), when the approver picks an item for an item-less request (`bad_request`), and at once for item-less requests of an agent with an empty scope.
- P2.10b: `SearchItems` gains `uri: Option<String>` (see below). Decision: [ADR 0011](../adr/0011-agent-search-scope.md). MCP tool `list_items`: [generic.md](../integration/generic.md#mcp-server-sesa-mcp).

## URI matching, cards, identities, linked fields (P2.10b, additive, protocol stays v2)

- `sesa_core::uri_match`: `UriQuery::parse`, `UriQuery::matches(stored_uri, match_type)`; the match type is Bitwarden's per-URI setting (`UriSpec { uri, match_type }`; `ItemMeta.uris` now carries the types, internal to the daemon/backend). Semantics: [concept.md](../concept.md#uri-matching-p210b-adr-0013), decision [ADR 0013](../adr/0013-uri-matching.md).
- `SearchItems.uri: Option<String>` (`#[serde(default)]`): keeps only in-scope items with a login URI that matches; still needs a search scope. Invalid value: error "invalid uri filter". Audit detail of `items_listed` gets ` uri_host=<host>` (host only). `uri_hosts` in `SearchHit` stays tied to `show_uri_hosts`.
- `item = "uri:<url>"` is resolved by `sesad::access::resolve_uri` over the items of ALL unlocked accounts (inside the agent's scope when `restrict_requests_to_scope` is on; an empty scope denies at once). Exactly one match: rewritten to that item (like `secret:`), the request goes on as usual and a grant binds to the item id (`ItemKey::Id`), never to the URI. Several matches: `PendingKind::PickItem` with the additive fields `uri: Option<String>` (as given, control characters removed, at most 300 characters) and `candidates: Vec<String>` (item refs `vw://<instance>/<account>/<uuid>`); approver UIs offer only the candidates and `Decide` naming another item is rejected ("the item does not match the requested URI"). It needs a non-empty mapping (`NAME=selector`). No match: `not_found` "no item matches the URI (host <host>)" (+ " inside this agent's search scope" with the switch on). In multi-part requests a `uri:` part must match exactly one item, otherwise the request fails and asks for a more specific URI or the `item_ref`.
- Audit: the PickItem approval detail is `uri request (host H, N matches)`; only the host is ever written.
- `FieldDescriptor.linked_to: Option<String>` (omitted when null): for Bitwarden linked custom fields (type 3) the target selector (`password`, `card.number`, `identity.full_name`). `field:<name>` on a linked field returns the target property (`identity.full_name` = first, middle, last joined by spaces); `secret` follows the target. Linked fields are not part of `*`.
- Card and identity items: `ItemSummary.fields` / `SearchHit.fields` list selector names (`card.number`, `identity.first_name`) so that agents can map them; `*` expands to all non-empty properties. Secret selectors: `card.number`, `card.code`, `identity.ssn`, `identity.passport_number`, `identity.license_number`.
- `sesa_client::masker::card_number_forms`: card numbers (12-19 digits, only digits/spaces/dashes) are masked in every spelling (digits only, groups of four with spaces or dashes, 4-6-5 for 15 digits) in addition to the usual encodings.

## ssh-agent (P2.10, additive, protocol stays v2)

- **Second socket.** `[ssh_agent] enabled = true` makes `sesad` listen on `ssh-agent.sock` (OpenSSH agent protocol, see [../integration/ssh-agent.md](../integration/ssh-agent.md)). It is not part of the JSON protocol above: no handshake, no roles. The caller is identified by peer credentials and process chain and attributed to a registered agent (binding/project match, most specific wins) or to the pseudo agent `ssh client` (`Agent.agent_type = "ssh-client"`, created on first use, no token).
- **A sign request is an access request** for the SSH-key item with mapping `SSH_SIGN=ssh.sign`, reason `ssh signature (<kind>)`, mode `exec` and `command = "ssh-sign <host|-> <hostkey-fingerprint|->"`. It is evaluated by `Policy::evaluate` like any request (grants of the attributed agent, bindings, project, lease; `command_pattern` is the host pattern). Without a covering grant `PendingKind::Access` is created with the additive field `ssh: SshSignInfo` (skipped when absent).
- `SshSignInfo { key_name, fingerprint, key_type, host?, host_key?, forwarded?, remote? (R1c: relay host of a relayed request), host_reported (R1c: `host` comes from the remote ssh command line, unverified), data_kind, user?, namespace?, process_chain[], command }`: metadata only, never the data to sign. `data_kind` is `ssh_userauth` (+`user`), `sshsig` (+`namespace`) or `unknown`; `host_key` is the verified `session-bind` host key fingerprint, `host` the name found in `known_hosts`, `forwarded` the bind's forwarding flag.
- `decide` for an ssh request: `mapping` is rejected (`bad_request`: the fields cannot be changed); `command_pattern`, if given, must match `SshSignInfo.command` ("the host pattern does not match this request"); duration, renew interval and bindings work as usual. After the approval the signature is produced inside `sesad` (key read, parsed, used, dropped); there is no response carrying a value.
- **Events and audit.** `Event::UnlockNeeded { account, reason }` (see above; also starts `sesa-gui` when no approver listens). Audit kind `ssh_sign` with `detail = "outcome=<signed|denied|timed_out|unknown_key|denied_by_policy|<error>> fingerprint=... host=... hostkey=... kind=... [namespace=...]"`, item = key name. Grants, approvals, revocations are audited as for other grants.
- **Mirror.** The grant's field shows `fields: SSH_SIGN=ssh.sign` and, when a host pattern is set, `command: ssh-sign ...` ([grant-field-format.md](../grant-field-format.md)).
- **Through the relay (R1c, [ADR 0022](../adr/0022-ssh-agent-through-the-relay.md)).** After the signed relay hello the relay sends a second `ClientHello` with `auth: {"type":"ssh_agent"}` (`ClientAuth::SshAgent`, `client: relay`); the daemon answers `HelloReply::Accepted` with `role: {"type":"ssh_agent"}` (`Role::SshAgent`) or `Rejected{forbidden}` (ssh-agent disabled, or no verified relay hello before). Afterwards the connection carries raw OpenSSH agent frames both ways (no JSON); `Role::SshAgent` allows no requests. Config `[relay] ssh_agent` (bool, default false) on the relay host; `Config::relay_ssh_socket(local_socket)` resolves the relay's agent socket. Pseudo agent `ssh client@<relay host>` (bindings `host`).
- `Config::ssh_socket(daemon_socket)` resolves the socket path; `sesa ssh-agent env` uses it without a daemon. Decision: [ADR 0012](../adr/0012-ssh-agent.md).

## Credential helpers (C2, additive, protocol stays v2)

- **Auth and role.** New handshake auth `ClientAuth::Helper { helper }` (`docker` or `git`) gives the role `helper`, which may ONLY send `helper_credential`. Agents (token/key) may send the same request. Decision: [ADR 0017](../adr/0017-credential-helpers.md), guide: [../integration/credential-helpers.md](../integration/credential-helpers.md).
- **Request.** `helper_credential { helper: docker|git, op: get|store|erase|list, target, protocol?, path?, username?, secret?, import? }`. **Answer** `Response::Helper { outcome: found|not_found|stored|unchanged|erased|listed, server, username?, secret?, item_name?, list[] }`; `secret` only for `found`, only to the helper process.
- **`get` is an access request** (mode `exec`, mapping `USERNAME=<sel>,SECRET=<sel>`, reason `docker credential (<registry>)` / `git credential (<host>)`, command `docker-credential get <registry>` / `git-credential get <protocol>://<host>/<path>`), so `command_pattern`, grants, leases, scope restriction, once-grants and lock state apply unchanged. `PendingKind::Access` and `PickItem` get an optional `helper` block (helper, op, target, protocol, path, command, process_chain).
- **Attribution.** Project pairing / `SESA_TOKEN*` / `SESA_AGENT`, else peer credentials and process chain, else the pseudo agents `docker client` (`docker-client`) / `git client` (`git-client`).
- **`store`** creates an inbox entry (ADR 0009 machinery; origin `docker-login`, `git-credential` or `docker-config-import` for `import`); duplicates and credentials the daemon just served (in-memory hashes, limited time) are skipped (`unchanged`). **`erase`** is audited only. **`list`** follows `[credential_helpers] list`.
- **Audit** kind `credential_helper`: helper, op, target host, outcome, item name, agent; never values.
- **Config** `[credential_helpers]`: `store` = `inbox` (default) | `refuse`, `list` = `empty` (default) | `granted`, `allow_http` (default false), `[[credential_helpers.docker]]` (`server`, `item`, `username`, `secret`) and `[[credential_helpers.git]]` (`host`, `path_prefix`, `item`, `username`, `secret`); see [../examples/config.toml](../examples/config.toml).

## Attachments and file delivery (P2.11, additive, protocol stays v2)

Details and rationale: [ADR 0014](../adr/0014-attachments-and-file-delivery.md).

- Selectors `FieldSelector::Attachment(name)` and `FieldSelector::AttachmentId(id)` (`is_attachment()`); not part of `*`; covered by a grant only by name.
- `FieldDescriptor.size: Option<u64>` (additive): size of an attachment in bytes (label "Attachment: <name>"); never content. `AttachmentMeta.id` carries the Vaultwarden attachment id; `InboxEntry.attachment_size` the size of an agent-created attachment. `list_items` lists attachment names and sizes.
- `AccessGranted.values` carries the attachment as base64 inside the usual `SecretValue`; `AccessGranted.binary: Vec<String>` lists the target names whose value is base64 of binary content (the client decodes them into `Zeroizing` buffers; absent = empty). `CreateSecret.binary: bool` (additive) marks a value as base64 binary (used by `attachment`, `value_file` bytes and `generate`).
- Reveal mode (`sesa get`, `access{mode: reveal}`) is denied for attachments: `attachments can only be delivered to commands as files (sesa run --file), never revealed`. An attachment larger than `[limits] attachment_max_bytes` is refused with `<error> (raise [limits] attachment_max_bytes to allow it)` (`BackendError::TooLarge`).
- Client side: `sesa_client::exec` splits the targets into environment values and `Injection` files (`file_targets`); `sesa_render::files::FileDelivery` (memfd, fifo, tmpfs) creates the files and the child gets NAME=path in its environment; `{{file:NAME}}` in the command (argv verbatim; shell command strings shell-quoted) and in `--render` templates is replaced by the path. File targets and `--render` files share the `{{file:NAME}}` namespace. `sesa_client::masker::attachment_patterns` derives mask patterns from text attachments.
- Creation: `create_secret` with an attachment target (`target` selector `attachment:<name>`, `binary: true`, content base64 in the value) uploads the attachment to the inbox item at once and creates the automatic grant on `attachment:<name>`; `inbox_place` moves/recreates/uploads as described in [vaultwarden-backends.md](../vaultwarden-backends.md#attachments).
- Memory: `sesa_ipc::secmem::LockedBytes` (`Zeroizing<Vec<u8>>` plus best-effort `mlock`; `EPERM`/`ENOMEM` only logged at debug level).


## Share via Send (P2.12, additive, protocol stays v2)

Details and rationale: [ADR 0015](../adr/0015-share-via-send.md). MCP tool `share_via_send`, CLI `sesa share`, `sesa sends list|revoke`.

| Request (`type`) | Role | Response |
|---|---|---|
| `share_via_send{item, fields[], attachment?, recipient_hint, reason, max_access_count?, expires_in_secs?, password_protect (default false), hide_email?, deliver?: agent\|approver, wait}` | agent | `access_pending{request_id}` (then `wait_decision`), with `wait` held until decided: `send_shared{...}` or `access_denied{reason}`. `fields` (selectors) and `attachment` (name) are mutually exclusive, one is required; `*`/`all`, `ssh.sign` and `agent_*` are refused. Disabled by `[send] allowed = false` (default): `access_denied` naming the switch. Limits above the policy are clamped; zero values are errors; defaults: 1 access, 24 h, no password, email hidden. Always needs a fresh approval (never covered by a grant) |
| `decide_send{request_id, decision: SendDecision{max_access_count?, expires_in_secs?, password_protect?, hide_email?, deliver?}}` | approver | `send_created{send: SendInfo, url, password?}`; `None` = as requested, values are clamped again, `deliver` may only downgrade `agent` to `approver`. `decide{approve: true}` on a send request is refused, `decide{approve: false}` denies it |
| `list_sends` | approver | `sends{sends[SendInfo]}`, newest first, access count and state refreshed from the server (best effort) |
| `revoke_send{id}` | approver | `ok`; deletes the Send on the server, state `revoked`, audit `send_revoked` |

- `send_shared{send_id, url?, expires_at, max_access_count, password_protected, deliver}` goes to the agent. `url` (a `SecretValue`) is set only when the effective delivery is `agent`, which needs `[send] url_to_agent = true`; otherwise only the approver gets the URL. The password is never part of it.
- `send_created{send, url, password?}` goes to the approver only: `url` includes the key in the fragment, `password` is the generated passphrase when protection is on.
- `SendInfo{id, agent_id, agent_name, account, item, fields[], kind: text|file, recipient_hint, reason, created_at, expires_at, max_access_count, access_count?, password_protected, deliver, state: active|expired|exhausted|revoked|gone}`: metadata only, never URL, key, password or content.
- Pending kind `send{agent_id, item, item_display, fields[], attachment?{name, size?}, recipient_hint, reason, max_access_count, expires_in_secs, password_protect, hide_email, deliver, max_expiry_secs, max_access_cap, url_to_agent}`: limits as requested but already clamped, plus the policy bounds the approver may not exceed.
- Types: `SendDeliver` (`agent`, `approver`), `SendKind`, `SendState`, `SendDecision`, `SendAttachmentInfo`.
- Backend: `VaultBackend::create_send(NewSend{name, content: text|file, max_access_count, expires_at, deletion_date, password?, hide_email}) -> CreatedSend{id, access_id, url}`, `send_statuses() -> Vec<SendStatus>` (id, access count, dates), `delete_send(id)`; `Capabilities.sends`. Default `Unsupported`.
- Store: table of created Sends (item ref, agent, account, created, expiry, maximum, kind, field labels, recipient hint, reason, password yes/no, deliver, state; never URL, key, password or values).
- Config: `[send]` `allowed` (false), `max_expiry` (default `7d`, valid 1m..30d), `max_access_count` (cap, default 10, valid 1..100), `url_to_agent` (false). Audit kinds `send_created`, `send_revoked`.

## Relay (P3.1, additive, protocol stays v2)

Details and rationale: [ADR 0016](../adr/0016-ssh-relay.md); guide: [integration/remote-ssh.md](../integration/remote-ssh.md).

- **Handshake.** `ClientHello{version >= 2, client: relay, auth: relay{relay_id, hello: RelayHello}}`. `RelayHello{relay_host, relay_user, relay_machine_id, relay_socket_inode, peer{pid, uid, exe?, cmdline[], cwd?, chain[{pid, exe?, cmdline[]}], project?}}`; limits: host and user 1..255 characters without control characters, chain at most 16 entries (`bad_request` otherwise). The daemon answers `challenge`; the relay sends `ClientProof{signature}` over `"sesa-relay-v1" || challenge || len(hello) (u32 BE) || canonical JSON(hello)` (no daemon socket inode: the relay reaches the daemon through a forwarded socket with another inode); the daemon replies `accepted{role: relay{relay_id}}`. Unknown, unpaired, forged or unsigned hellos get `rejected{unauthorized}`, indistinguishable. The record must be a relay (`AgentInfo.relay` set): a relay record never authenticates as an agent and agent keys never as a relay.
- **Second hello.** After `accepted` the connection carries the forwarded agent's own `ClientHello` (agent token, `ed25519` or `pairing`). `approver` or `relay` there is answered with `rejected{forbidden, "the approver role is not available over a relay"}`. The agent's `ed25519` proof (`"sesa-auth-v1" || challenge || socket inode`) uses `relay_socket_inode` from the signed hello instead of the daemon's inode. A connection with the `relay` role accepts no requests.
- **Remote caller.** `CallerContext` gains `remote: bool` and `relay: Option<RemoteCaller{relay_id, relay_host, relay_user, chain[ReportedProcess{pid, exe?, cmdline[]}], project?}>`; `host` is the relay host. Process data is reported by the relay and unverified. Audit caller text ends with `[remote: <host>]`.
- **Pairing.** `pair_start{..., relay?: RelayInfo{host, user, machine_id}}` (needs `public_key`) registers a relay instead of an agent. Pending kind `pairing` gains `relay?` and `fingerprint?` (`SHA256:<base64 of the key hash>`; the relay prints the same with `sesa relay status`). `AgentInfo.relay?: RelayInfo` marks relay records.
- **Host binding.** `Bindings.host: Option<String>`: `None` = local callers only (a remote caller never matches), `"*"` (`HOST_ANY`) = any caller, `"X"` = callers whose `CallerContext.host` is `X`. Agents paired through a relay and grants created from remote requests are bound to the relay host by default (the agent's binding is inherited). `decide{bindings{host?}}` widens or sets it in the approval; `create_grant{..., host?}` (default: the agent's host binding); `GrantChanges.host: Option<Option<String>>` (`Some(None)` = local only, `Some(Some("*"))` = any). The mirror writes `host: <relay host>` for bound grants.
- **Errors.** `ErrorCode::unavailable`: daemon or upstream not reachable; the relay answers the agent's first frame with it when the forward is missing, the relay is unpaired or the upstream does not answer; a refused relay gets `unauthorized` with a message that names the cause.
- **Relay runtime** (`sesad --relay`): upstream connect timeout 5 s, relay handshake 10 s, no idle timeout; one upstream connection per agent connection; a different uid on the relay socket is dropped.
- **Several desktops and trust ([ADR 0018](../adr/0018-multi-desktop-relay-and-trust.md), additive).** `ClientHello.hints{upstream, ssh_connection}` (client-reported `SESA_UPSTREAM` and `SSH_CONNECTION`; the relay only accepts paths inside its forward directory and forwards the agent's first frame unchanged). `RelayHello.route: ReportedRoute{forward, desktop_id, mapping: explicit|session|single|hub|legacy, sshd_pid, client_addr}` (omitted from the signed bytes when empty). `Request::DesktopInfo` (pairing role, also from ssh peers) answers `Response::Desktop{desktop_id, name}`; the desktop id is `desk-<16 hex>` in `<state dir>/desktop-id`. `RelayInfo.trust: Option<RelayTrust>` (`shared|personal`; `None` = legacy, behaves as personal; a relay's own claim is ignored), `Decide.relay_trust` (pairing approvals, default `shared`), `Request::SetRelayTrust{agent_id, trust}` (audit `relay_trust_changed`), `ServerHello.relay_trust/relay_trust_legacy` (relay handshake), `ReportedRoute.container` (container id from `/proc/<pid>/cgroup`, at most 64 hex characters) and `ReportedRoute.listener` (`jobs` = the connection came in on a CI jobs socket of the relay; the daemon then accepts only `ClientAuth::Oidc` / `VaultApi` hellos and, on the Vault API, only tokens with OIDC claims; ADR 0030, additive, omitted when empty), `RemoteCaller.route/trust/shared_max_secs` (trust and limit are set by the daemon from its own record, refreshed per request). Policy: through a `shared` relay `Grant::usable_by` requires `Bindings.host == relay host` and a grant that is `once` or no longer than `shared_max_grant`. Audit caller text: `relay_trust=<shared|personal|personal(legacy)> desktop=<id> sshd_pid=<n> client=<addr>`. `Response::Desktop` has an additive `hub` flag (ADR 0027, absent = false); a relay uses the only live hub forward for processes outside any desktop ssh session.

## Placement targets and always confirm (I1, additive, protocol stays v2)

- Backend: `VaultBackend::create_folder(name)` (existing) and `create_collection(org, name) -> CollectionInfo` (default `Unsupported`; SDK: name encrypted with the org key through `CollectionsClient`, `POST /organizations/{org}/collections`, creator writable; `Forbidden` when the org rules do not allow it), `item_policy(id) -> Option<String>` (raw `sesa_policy` text; default `None`). `OrgInfo.can_create_collections` + `create_collections_reason` (from the profile: owner/admin/manager or custom permission `createNewCollections`). `set_meta_field` accepts `sesa_policy`.
- `Placement { new_collections: [name], confirm: always|off, folder + create_folder }`: containers are created at place time (nothing is created when the dialog is cancelled). Existing names are selected (case-sensitive match first, then case-insensitive). `Response::Placed.notes` lists what happened (`created folder ...`, `created collection ...`, `... already exists; selected it`). Audit `folder_created`, `collection_created` (names, account/org).
- `Request::SetItemPolicy { item, confirm }` (approver) -> `Response::ItemPolicy`; audit `item_policy_changed`. `ListedItem.confirm_always`.
- Grants: `Grant.confirm_each_use`, `Decide.confirm_each_use`, `CreateGrant.confirm_each_use`, `GrantChanges.confirm_each_use`; mirror line `confirm: each_use`.
- Light confirmation: `ApprovalReason::ConfirmUse`, `PendingKind::Access.confirm_use { grant_id, reason: item_policy|grant_flag }`. The daemon gate `confirm_needed` runs after `policy::evaluate` returned Allow (policy stays pure) for access, handles, multi-part, verify and ssh signatures (credential helpers use the access path); dry runs skip it. Approving creates no grant and renews no lease; the request is re-evaluated so once-grants are consumed only on confirm. Fresh approvals that create a grant serve at once (they are the confirmation). Sends always need approval. Audit `use_confirmed`, `use_denied`. A backend error while reading the policy (other than not found) fails closed to a confirmation.

## Verify, secret ids, not-found picker, scope warning (A1, additive, protocol stays v2)

- `Request::VerifySecret { item?, grant?, field, candidate: SecretValue, binary, source: VerifySource, reason, wait }` (agent role) -> `Response::Verified { result: match|no_match, grant_id?, item_name?, secret_id? }`, or `AccessPending { request_id }` (compare-only approval; `WaitDecision` then returns `Verified`). `VerifySource` is `file { path } | command { command } | stdin | literal` (informational, shown to the approver and audited; the candidate is held in memory only and redacted in `Debug`). `binary` = standard base64 of bytes (attachments, compared by SHA-256 equivalent).
- Policy: `AccessMode::Verify`, `GrantKind::Verify` (item-bound, serves only verify, not mirrored), `ApprovalReason::ManyCompares`, `Policy.verify_max_per_hour` (1..100, default 10). Audit `secret_verified`.
- Secret ids: `AccessGranted.secret_id`, `GrantedPart.secret_id`, `GrantHandle.secret_id`, `SearchHit.secret_id`. Accepted as `item`: `vw://<instance>/<account>/<uuid>` (scope segment optional), `secret:<uuid>`, a bare agent secret uuid.
- `PendingKind::PickItem { not_found, stale_id }`: the picker opened because the named item was not found (`not_found` = the term, `uri:` as host only; `stale_id` = the term was an id). Deny/timeout answers `not_found`.
- `PendingKind::Access { outside_scope, verify: VerifyInfo { field, source, many_compares } }`, `PendingKind::Send.outside_scope`, `PendingPart.outside_scope`, `ListedItem.outside_scope` (set by `ListItems { scope_of }` when the agent's switch is on; the list is no longer filtered).
- CLI/MCP: `sesa verify`, MCP `verify_secret`; both build the candidate in the client (`sesa_client::verify`: extract modes whole/env/json/yaml/regex, project file confinement, capture-command approval).

## Status report (G2, additive, protocol stays v2)

`Request::StatusReport { window?: "1h"|"24h"|"7d" }` (approver only; agents and relays get `forbidden`) -> `Response::StatusReport { report }`. Default window `24h`. `sesa status --json` prints `report` as the top-level object (plus the legacy key `pending`); the field names below are stable and meant for monitoring (additions only).

| Field | Content |
|---|---|
| `generated_at` | time of the report |
| `daemon` | `version`, `protocol_version`, `pid`, `started_at`, `uptime_secs`, `socket`, `config_path` (null when started without a file), `desktop_id`, `hostname` |
| `accounts[]` | `account`, `instance`, `instance_url`, `auth` (`password`/`sso`/`api_key`), `status` (`unlocked`/`locked`/`logged_out`), `quick_unlock`, `last_sync` (last successful full sync; null while locked), `notifications` (`connected`/`reconnecting`/`off`: the live websocket hub), `last_error` (short, secret-free; cleared by the next successful sync), `unlock_methods`, and additive since V1: `sync_mode` (`live`/`polling`/`off`), `last_revision_check`, `full_syncs`, `item_refreshes`, `server_errors` (counters since unlock), `hub_failures` (consecutive failed hub handshakes), `hub_error` (short reason while the hub is down), `poll_interval_secs` |
| `relays[]` | paired relays (agent records with relay info): `id`, `host`, `user`, `machine_id`, `trust` (`shared`/`personal`/`legacy`), `connected`, `open_connections`, `last_seen` (since the daemon started), `reported_desktop_id` (reported by the relay, unverified) |
| `agents[]` | active agents only (open connection or a delivery in the last 15 minutes): `id`, `name`, `open_connections`, `last_access`, `lease_expires_at`, `lease_active`, `active_grants`, `relay_host` |
| `counters` | `window`, `since` (minute resolution), `deliveries { access, run, ssh_sign, credential_helper, verify, send, files }`, `problems { denied, timed_out, errors, relay_bypass_rejected, mirror_failed, rate_limited }` |
| `endpoints` | `ssh_agent { enabled, running, socket, identities }`, `docker_entries`, `git_entries` (configured `[[credential_helpers.*]]` entries), `pending_approvals`, `inbox` |

**Counters.** They count audit events of the window (events, not requests):

| Counter | Audit event |
|---|---|
| `access` | `access_allowed` with `mode=reveal` (or without a `mode=` token: events of older daemons) |
| `run` | `access_allowed` with `mode=exec`, and capture-only runs (`capture_command`) |
| `files` | `access_allowed` with `files=N`, N > 0 (a subset of `access`/`run`) |
| `ssh_sign` | `ssh_sign` with `outcome=signed` |
| `credential_helper` | `credential_helper` with `op=get outcome=found` (the access it caused is audited with `mode=helper` and not counted again) |
| `verify` | `secret_verified` with `outcome=match` or `no_match` |
| `send` | `send_created` |
| `denied` | `access_denied`, `approval_denied`, `use_denied`; ssh outcomes `denied`, `denied_by_policy`, `unknown_key`; helper outcome `denied` |
| `timed_out` | `approval_timed_out`; ssh outcome `timed_out` |
| `errors` | ssh outcomes other than the above; helper outcomes `error`, `config_error`, `store_failed`; `secret_verified` with `outcome=error` |
| `relay_bypass_rejected`, `mirror_failed` | the audit kinds of the same name |
| `rate_limited` | `secret_verified` with `many_compares=1` (the compare limit was exceeded and an approver confirmed) |

`access_allowed` details now end with `mode=<reveal|exec|helper> files=<n>` (additive; the GUI Activity filter in `ui/src/lib/status.ts` parses the same tokens).

**Cost.** `sesad` keeps per-minute buckets (13 counters each) of the last 7 days, built when the audit file is opened (the file is read backwards in 256 KiB chunks until it is older than 7 days: cost proportional to the window, not to the history) and updated for every recorded event. A query sums at most 10,080 buckets; nothing is scanned per refresh. A window starts at the beginning of the minute `now - window` falls into (up to one minute more, never less). "Last access" per agent comes from the same pass. The connection data (`open_connections`, relay `last_seen`) is in memory only and starts empty with the daemon.

**Backend sync state.** `VaultBackend::sync_info() -> SyncInfo { last_sync, notifications, last_error, last_revision_check, mode, full_syncs, item_refreshes, server_errors, hub_failures, hub_error, poll_interval_secs }` (the last eight are additive, `serde(default)`); `VaultBackend::refresh_item(id)` re-reads one item (default: `sync`) (default: nothing known; the SDK backend tracks full syncs and the websocket hub, the mock reports unlocked = connected). Error text is truncated to 200 characters and access tokens in URLs are cut.

**Not part of the report.** A daemon in relay mode (`sesad --relay`) has no approver socket and cannot answer; use `sesa relay status` on the remote host.


## Remote management (R1b): no protocol change

`sesa remote ...` and the GUI section use the existing requests only (`StatusReport` for relay trust/last seen, `ListAgents`, `RemoveAgent` to revoke); the protocol stays v2. New file interface: `<state dir>/remotes.json` (0600) `{"version":1,"remotes":[{"name","ssh_host","ssh_config"?,"remote_user","bin_dir","forward_dir","version","relay_id","added_at"}]}`, written only by `sesa remote`. The JSON output of `sesa --json remote list|status|add|upgrade|remove` is what the GUI backend parses (`crates/sesa-gui/src/remotes.rs`); field names are listed in [cli.md](../cli.md#remote-hosts-sesa-remote-r1b-desktop-side).

## Approver presence (S1a, [ADR 0023](../adr/0023-approver-presence.md); additive, protocol stays v2)

- **Classification** at connect for `approver` hellos: `gui` (peer executable = installed `sesa-gui`, see the ADR) or `cli`. A `cli` connection needs a session unless `[approver] cli_presence = "off"`; with `[approver] cli = false` it is always refused (`forbidden`, "the CLI approver is disabled; use the sesa GUI").
- **Error code `presence_required`:** every approver request of a `cli` connection without a session of its terminal (uid, session id, controlling tty from `/proc/<pid>/stat`). Not an authentication failure: `sesa approver unlock` on a terminal fixes it.
- **Requests** (approver only, allowed without a session): `approver_presence` (answer `approver_presence{info}`: `class` `gui|cli`, `cli_enabled`, `presence_off`, `methods` usable now, `session?` of the caller's terminal with `method`, `tty`, `pid`, `opened_at`, `expires_at`, `idle_expires_at`), `approver_unlock{method: pin|password|polkit|fprint, secret?, account?}` (needs a terminal: controlling tty, stdin and stdout of the peer are that tty; errors `presence_required` (no terminal), `unauthorized` (wrong secret), `rate_limited` (lock-out after 5 failures in 5 min), `unsupported`/`unavailable`/`locked` (method not usable)), `approver_lock`. `login_start/login_input/login_cancel` are also accepted without a session from a terminal; a login that asked for and received the master password opens the session of that terminal.
- **Status:** `StatusReport.approver { cli_enabled, presence_off, sessions[] }` (sessions as in `info.session`).
- **Audit kinds:** `approver_session_opened` (method, tty, pid), `approver_session_closed` (reason: lifetime, idle, locked, vault locked), `approver_session_denied` (failed check, refused request; never secrets), `approver_presence_off` (daemon start/reload with `cli_presence = "off"`).
## Guarded configuration (S1b, [ADR 0024](../adr/0024-guarded-configuration-changes.md); additive, protocol stays v2)

- **Requests** (approver only; a CLI approver needs a presence session): `config_pending` answers `config_pending { pending }` with `pending` = `null` or `{ hash, weakenings: [{ key, accepted, requested }], requested_at }`; `config_decide { hash, accept }` accepts or rejects the pending change and answers with the same response (the change still pending, normally `null`). Errors: `conflict` (no pending change with that hash, or the file no longer has that hash), `bad_request` (file unreadable).
- **`hash`** is the lower-case hex SHA-256 of the bytes of `config.toml` (a missing file hashes like an empty one): `sesa_core::config_guard::hash_bytes`. A settings editor (G1) writes the file, computes the hash of what it wrote, triggers a reload (SIGHUP), and sends `config_decide { hash, accept: true }` after the user confirmed.
- **Event:** `config_pending_changed { pending }` (`null` when decided or cleared) to subscribers.
- **Status:** `StatusReport.config { pending, pending_keys[], accept_flag }` (`pending` = number of held settings; `accept_flag` = started with `--accept-config`).
- **Audit kinds:** `config_accepted` (detail `reason=bootstrap|start_flag`), `config_change_held` (keys), `config_change_accepted` and `config_change_rejected` (keys, actor `gui|cli`). Never values.
- **Files:** `<state dir>/config-accepted.toml` (0600, `version = 1`, projection of the guarded settings). Daemon flag `sesad --accept-config`. Library: `sesa_core::config_guard` (`guard`, `GuardedSettings`, `Weakening`, `hash_bytes`); `ReloadReport.held`.

- **Backend trait:** `verify_master_password(&SecretString)` (default `Unsupported`; mock compares, the SDK backend performs an unlock-equivalent check on a throw-away SDK instance and needs the server).

## Settings editor (G1, [ADR 0025](../adr/0025-settings-editor-schema.md); no protocol change)

- **Schema** (`sesa_core::config_schema`, serialized to the GUI by `settings_schema`): `{sections[{id, title, help}], settings[SettingSchema]}`; `SettingSchema{key, section, kind, default, nullable, null_label, unit, help, guarded, guard_key, restart, relay_only}`. `key` is the `config.toml` path (`policy.max_grant_secs`); `guard_key` is how the guard reports it in a `Weakening` (`policy.max_grant`). `kind` is tagged by `type`: `bool`, `int{min,max}`, `secs{min,max,zero?}` (integer seconds in the file, entered as `<n>[smhd]`), `duration{min,max,allow_once}` (string in the file), `enum{options}`, `enum_list{options}`, `path`, `text`, `string_list`, `path_list`, `tables{fields[{key,label,required,help}]}` (`[[credential_helpers.docker|git]]`). Not in the schema: `[[instance]]`, `[[account]]`.
- **Values** are JSON: `bool`, integer, string, array of strings, array of objects; `null` = key not set in the file. `sesa_core::config_schema::{validate_value, parse_cli_value, example_value, effective_values}` are the shared helpers.
- **`sesa_client::config_edit`:** `ConfigFile::get_settings() -> SettingsSnapshot{file, config_error, values, set[], hash, relay_mode}`; `apply_changes(&[SettingChange{key, value: Option<Value>}])` (in memory) and `apply_settings(..) -> Result<hash, Vec<FieldError{key, message}>>` (writes atomically, keeps the mode; `key` empty = problem of the file as a whole); `predict_held(state_dir, &Config)` = the weakenings the daemon will hold according to `config-accepted.toml`.
- **GUI commands:** `settings_schema()`, `settings_get() -> SettingsSnapshot`, `settings_apply(changes) -> {errors[], hash, note, pending}`. `pending` is the `PendingConfigInfo` of the change just written when the daemon holds it (the command polls `config_pending` after the reload, up to 3 s when `predict_held` expects a weakening); the GUI then confirms with `config_decide{hash, accept}`.
- **CLI:** `sesa config get [KEY]`, `set KEY VALUE`, `unset KEY` (see [cli.md](../cli.md)).

## Hub mode (H1a, [ADR 0027](../adr/0027-hub-mode-outbound-tunnels.md); additive, protocol stays v2)
- **Config.** `[hub]` (presence = hub mode) with `[[hub.gateway]] {name, ssh, ssh_options[], trust = "shared"|"personal" (default shared), forward_dir?}` (`HubConfig`, `HubGateway` in `sesa_core::config`, validated at load: name `[A-Za-z0-9_-]{1,32}`, destination, allow-listed `Key=Value` options, absolute forward directory without `:`; at most 64). `Config::is_hub()`, `hub_gateways()`. Guarded key `hub.gateway` (a `GuardedSettings.hub` projection; an entry the accepted configuration lacks is weakening). The gateway list is excluded from the settings schema (`NOT_SETTINGS`), managed by `sesa hub gateway`.
- **Status.** `StatusReport.hub: Option<HubReport{gateways[HubGatewayReport{name, ssh, trust, state (connecting|up|backoff|stopped), since?, last_connect?, last_error?, failures, next_retry?, paired, relay_host?, relay_trust?, relay_last_seen?}]}>`, `None` on a daemon that is not a hub.
- **Request.** `hub_tunnel_restart { name }` (approver only; answer `ok`, `not_found` for an unknown gateway).
- **Audit kinds.** `hub_tunnel_up`, `hub_tunnel_down`, `hub_link_failed` (desktop: detail `hub=<name> error=<exit status and last ssh stderr lines>`), `hub_tunnel_failed` (detail `gateway=<name> ssh=<destination> ...`, never options); `agent_paired` of a relay through a tunnel has `hub_gateway=<name>`.
- **Files** in `<state dir>/hub/`: `ssh_config`, `known_hosts`, `id_ed25519`, `gateways.json` (`{ "<gateway>": "<relay agent id>" }`).
- **Pure helpers** `sesa_core::hub`: `tunnel_args` / `check_args` (argument vectors), `valid_destination`, `valid_ssh_option`, `valid_forward_dir`, `backoff_delay`, `HubPaths`.
- **H1b** built: see [Remote approvers for the hub](#remote-approvers-for-the-hub-h1b-adr-0028-additive-protocol-stays-v2).

## Vault API (H4a, [ADR 0026](../adr/0026-vault-api-subset.md); additive, protocol stays v2)
`ClientAuth::VaultApi` / `Role::VaultApi` (relay only, after a verified relay hello; raw HTTP bytes follow), requests `vault_token { ttl_secs? }` (agent role; answer `vault_token { token, expires_at, ttl_secs, socket? }`) and `vault_token_revoke { token }` (agent role, answer `ok`), `HelperKind::vault` in the helper block of `PendingKind::Access`, `DeliveryCounts.vault_api`, `EndpointsReport.vault_api { enabled, running, socket, tcp?, active_tokens }`, audit kind `vault_api_read` (`outcome=read|denied|error|not_found|token_issued`). Config `[vault_api] enabled|socket|tcp|token_ttl`, `[relay] vault_api`. HTTP endpoints: see [integration/vault-api.md](../integration/vault-api.md).

## Remote approvers for the hub (H1b, [ADR 0028](../adr/0028-remote-approvers-for-the-hub.md); additive, protocol stays v2)
- **Config.** `[hub] approver_group`, `approver_socket`, `[[hub.approver]] {name, pubkey ("ssh-ed25519 ..."), can_unlock (default false)}` (at most 32, unique names), `[hub.notify] {ntfy_url?, webhook_url?, detail = "minimal"|"names", token_file?}` (at least one URL; https, or http to localhost). Guarded keys (ADR 0024): `hub.approver` (new, changed key, raised `can_unlock` held), `hub.approver_group`, `hub.approver_socket`, `hub.notify` (new or changed held). Pure helpers in `sesa_core::hub`: `parse_ssh_ed25519`, `ed25519_line`, `ed25519_fingerprint`, `valid_group_name`, `valid_notify_url`, `notify_text`, `Debounce`; default socket names `APPROVER_SOCKET_NAME`, `DEFAULT_REMOTE_APPROVER_SOCKET`.
- **Hello.** `ClientAuth::RemoteApprover { name, desktop_id }` (only accepted on `approver.sock`; the main socket refuses it and `approver.sock` refuses every other auth). `HelloReply::Challenge { challenge, hub_id? }`; the proof is an Ed25519 signature over `approver_message(challenge, hub_id, desktop_id, name)` with domain `sesa-approver-v1` (`sesa_ipc::proto::APPROVER_DOMAIN`). Unknown or revoked key: `unauthorized`. The connection has role `Approver` and presence class `ApproverClassInfo::Remote`.
- **Requests for remote approvers.** `Request::remote_approver_allowed()` (allow-list) and `needs_unlock_right()` (`login_start`, `login_input`, `lock` need `can_unlock`); rights are re-read from the live config on every request, the link is closed within about 2 s after the enrollment is removed. Local-only: reload, config edits, enrolling, ssh-agent and quick-unlock management, token management, tunnel control.
- **Desktop requests (local daemon, approver gate of ADR 0023).** `hub { hub, request }` (wraps any allowed request for the attached hub; login prompts stream back with the outer request id), `hub_targets` -> `hub_targets { public_key?, targets[HubTargetInfo{name, state, locked?, can_unlock, pending, hub_id?, ssh?, approver_name, socket, remote_socket, last_error?, since?}] }`, `hub_attach { name, ssh?, approver_name?, remote_socket? }` -> `hub_attached { target, public_key }`, `hub_detach { name }`. Link states `connecting|attached|ssh_down|vault_locked|not_enrolled|refused`; `hub_attach` needs the default account unlocked (`locked` error otherwise).
- **Events.** `approval_decided_by { request_id, by, outcome }` (hub, after a remote decision), `hub { hub, event }` (an event of an attached hub, delivered to the desktop's subscribers), `hub_state { target }`.
- **Status and audit.** `HubReport.approvers[HubApproverReport{name, fingerprint, can_unlock, connections, last_seen?}]`, `approver_socket?`, `notify[]` (channel names only). `AuditEvent.approver?` (omitted when empty; `sesa log` prints `approver=<name>`); kinds `remote_approver_connected`, `remote_approver_refused`, `remote_approver_action`, `hub_attached`, `hub_detached`, `hub_approver_key_stored`, `hub_approver_key_migrated`, `hub_notify_sent`, `hub_notify_failed`.
- **Desktop files** in `<state dir>`: `hub-approver.ref` (account, vault item id and public key of the approver key, 0600; the key itself is a reserved SSH key item in the vault, ADR 0028; a legacy `hub-approver.key` is imported and deleted), `hubs.json` (attach records with the pinned hub id). Sockets in `<socket dir>/hubs/<name>.sock`. `SESA_HUB_SSH` also selects the ssh program of the desktop links.
- **ssh text.** `sesa_client::sshconf` (managed blocks `# BEGIN/END sesa hub <name>`, shared with the R1b remote blocks) and `sesa_client::hub_attach` (plan/apply/detach); `Client::set_target(hub)` wraps requests in `hub` and unwraps events.

## OIDC workload identity (H2, [ADR 0029](../adr/0029-oidc-workload-identity.md); additive, protocol stays v2)
- **Config.** `[[oidc.issuer]] {name, issuer, audiences[], jwks_url?, allowed_algs = ["RS256","ES256"], max_token_age = "1h", clock_skew = "60s", claims_display[], identity?, jti_replay = false}`, `[oidc] max_grant = "30d"`. Guarded keys `oidc.issuer`, `oidc.max_grant` (the issuer list is not part of the settings schema; `oidc.max_grant` is).
- **Hello.** `ClientAuth::Oidc { jwt }` (role `agent`; the reply is withheld until a pairing approval is decided; rights end at the token's `exp` + 60 s).
- **Requests.** `oidc_issuers` -> `oidc_issuers { issuers[OidcIssuerInfo], max_grant_secs }`, `oidc_test { issuer?, jwt }` -> `oidc_tested { info: OidcTestInfo{issuer, subject, identity, agent_name, expires_at, claims[], agent?, proposed[]} }` (approver only; not for remote approvers). `create_grant.claims[]`, `GrantChanges.claims`, `Decide.bindings.claims` (`ClaimConstraint {claim, pattern}`).
- **Containers (C1, additive, ADR 0031).** `CallerContext.container: ContainerInfo{id (12 hex), runtime docker|podman|containerd|crio|unknown, inspected, reported, name?, image?, image_id?, compose_project?, compose_service?, devcontainer_folder?, mounts[{source,destination}], cwd_inside?, anchor_exe_inside?}`; for a container caller `cwd` is the host-translated path or null and `anchor_exe` is null. `Bindings.container: ContainerBinding{image?, image_id?, compose_project?, compose_service?, devcontainer_folder?}`; `Request::CreateGrant.container`, `GrantChanges.container` (`null` removes), `Decide.bindings.container`, `AgentReport.container` (status). Mirror line `container:` (see grant-field-format). Config `[containers] inspect|runtime_cli`. Audit kind `container_uid_rejected`; the approver role is refused for container connections (`approver_session_denied`). Test seam: `DaemonOptions.container_proc_root`.
- **Types.** `AgentAuthKind::oidc { issuer, identity }`, `AgentInfo.workload { issuer, identity }`, `PendingKind::pairing.workload`, `CallerContext.oidc` (issuer, subject, identity, claims, display names, `exp`), `Bindings.claims`, grant mirror line `claims:`, audit kind `oidc_login` (`outcome=ok|rejected|denied`, issuer, identity, reason).
- **Vault API.** `POST /v1/auth/jwt/login|oidc/login|<issuer>/login`, see [integration/vault-api.md](../integration/vault-api.md).
