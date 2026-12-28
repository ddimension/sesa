# Vaultwarden backends

All variants implement the trait `VaultBackend` (see [Architecture](architecture.md)).

| # | Variant | Advantages | Disadvantages / risks |
| --- | --- | --- | --- |
| 1 | `backend-sdk` (default): `bitwarden/sdk-internal` | Crypto incl. v2, blob ciphers, per-item key | SDK API internal and unstable (pin version, encapsulate access); SSO login against Vaultwarden possibly to be built ourselves |
| 2 | `backend-bwcli` (fallback): one `bw serve` per account with its own `BITWARDENCLI_APPDATA_DIR`, loopback, random port | official, robust | needs Node, slow start; `bw serve` without its own authentication (make reachable only for the daemon) |
| 3 | `backend-native` (optional, later): own implementation modeled on rbw (MIT) | fast, lean | v2 only if kept up to date; only if 1 and 2 are not enough |
| 4 | Server add-on service (optional) | Accesses as events in Vaultwarden (`POST /events/collect`) | cannot read secrets; org items only; needs `ORG_EVENTS_ENABLED` |
| 5 | Agent access interop `sesa-aac` (optional, phase 4) | `aac run`/`aac connect` clients against sesa; `ap-client` (`UserClient`) embedded | pinned `ap-client` revision, self-hosted relay, PSK pairing only; aac is "early preview" |

## Notes

- **License:** The Bitwarden SDK is GPLv3; together with Vaultwarden (AGPL) we end up at GPLv3-only (decision see [ADR 0002](adr/0002-gplv3-bitwarden-sdk.md)). Open: license check with `cargo-deny`/`cargo-about`.
- **v2 encryption:** Account encryption v2 (COSE, blob ciphers, PR #7764) is coming on the Vaultwarden main branch. Self-written crypto code would break; hence the SDK as main backend.
- **SSO facts:** Vaultwarden SSO since 1.35.0 (currently 1.37.5); the master password remains necessary for decryption. For own clients `client_id=cli`, redirect only to `http://localhost:8065-8070`, PKCE with S256. Live updates via `/notifications/hub` (SignalR/MessagePack).
- Spike A ([result](spikes/spike-a-sdk-vaultwarden.md)): the SDK (rev `e78c632`) handles crypto, unlock (user and org keys), encryption/decryption incl. per-item key and TOTP against Vaultwarden 1.37.5. The SSO code exchange (and password/API key login) is **not** handled by the SDK but built with our own HTTP (SDK login needs a `TokenHandler`); the SSO chain works headless against Keycloak. Writing via `PUT /api/ciphers/{id}` with `lastKnownRevisionDate` works, a stale revision is rejected with HTTP 400. Websocket notifications (MessagePack) arrive.
- - P0.6: password login with TOTP 2FA, remember token (`TwoFactorToken`, provider 5), multi-instance (two independent SDK clients in one process) and password history work; see the [Spike A addendum](spikes/spike-a-sdk-vaultwarden.md#instance-without-sso-2fa-multi-instance-password-history). Password history is client logic (Hidden fields only), the GrantMirror writes Text fields and is therefore unaffected.
- Open: V2 accounts (blob ciphers), Argon2 KDF, 2FA methods other than TOTP, password history on a real password change, license check (`cargo-deny`), pin/lockfile strategy for the SDK (yanked `p521`).

## backend-sdk (`crates/sesa-backend-sdk`, P1.2)

`SdkBackend::new(&InstanceConfig, &AccountConfig, state_dir)` implements `VaultBackend` on top of the Bitwarden SDK (rev `1de9a6a8fa3a2839601cf5b0789cde2611406f2b`, crates `bitwarden-core` (feature `internal`), `-crypto`, `-vault`, `-api-api`, `-collections`). The SDK does crypto only (unlock, decrypt/encrypt, TOTP); HTTP, login flows, sync and the websocket are our own code (the SDK login needs a `TokenHandler`).

| Feature | Status |
| --- | --- |
| Password login (prelogin, KDF PBKDF2/Argon2id, token) | done |
| TOTP 2FA (provider 0) with remember token (provider 5); a replayed/invalid code prompts again (no sleeping) | done |
| SSO (PKCE S256, `client_id=cli`, loopback `127.0.0.1:8065-8070`, 5 min timeout, then master password for unlock); Vaultwarden TOTP two-factor and remember token after the browser sign-in | done |
| API key | **unsupported** (`BackendError::Unsupported`): Phase 4, the client secret needs secure storage first |
| Other 2FA methods (email, WebAuthn, Duo) | not supported (error) |
| Unlock (user + org keys), sync, in-memory decrypted cache (secrets as `SecretString`) | done |
| `list_items`/`resolve`/`read_fields` incl. org items, TOTP, `uri[n]`, custom fields, ssh/card fields | done; trashed items are not listed |
| Cards and identities (P2.10b): all card properties (`card.number\|code\|cardholder\|brand\|exp_month\|exp_year\|expiry`) and identity properties (`identity.*`, including title, address lines, ssn, passport, license) | done; `list_items` kinds `card`, `identity` |
| Linked custom fields (type 3, `linkedId`: login 100/101, card 300-305, identity 400-418) | done: resolved to the target property, `FieldDescriptor.linked_to`; unknown link = missing field |
| Per-URI match types (`uris[].match`: Domain, Host, Starts with, Exact, RegEx, Never; none = Domain) | done: read by `list_item_meta` (`UriSpec`) and used by `uri:` matching ([ADR 0013](adr/0013-uri-matching.md)); the account-wide "default URI match detection" is not part of `/api/sync` and not read |
| `agent_fields`, `upsert_text_field`, `remove_field` (`PUT /api/ciphers/{id}`, field type Text, password history untouched) | done |
| Websocket `/notifications/hub` (SignalR MessagePack), reconnect with backoff (1 s doubling to 5 min after failed handshakes) | done |
| Cheap change check `GET /api/accounts/revision-date` (epoch ms): after a reconnect and as polling fallback (`[sync] poll_interval`) while the hub is down; full sync only when newer than the last full sync | done (V1) |
| `Changed` notifications: debounced 2 s, then `GET /api/ciphers/{id}` per item (more than 50: one full sync); failed refreshes (5xx/429/network) are retried with backoff and never become a full sync | done (V1) |
| Single-flight full sync per account, 60 s minimum interval for automatic syncs (explicit `sync` immediate); `GET` retried twice after 502/503/504 | done (V1) |
| Token refresh before expiry and after HTTP 401 (one retry); HTTP 429 -> bounded backoff, then `RateLimited` | done |

Behaviour notes:

- **Writes:** the item is fetched fresh (`GET /api/ciphers/{id}`) before every write, then decrypted, changed, re-encrypted and sent with `lastKnownRevisionDate`. Vaultwarden rejects a stale revision only if the server copy is more than about one second newer (HTTP 400 "out of date"), so a cached copy could overwrite a change made moments earlier; the fresh read avoids that. A 400 "out of date" is retried (max 3 attempts, then `Conflict`). Writability: personal items are writable; org items need `edit` and `viewPassword` and a collection that is not read-only.
- **Lock:** `lock()` stops the watcher and drops the SDK client (keys) and the cache; the refresh token stays in memory, so the next `login_and_unlock` skips the identity login and only asks for the master password. Device id and remember token stay on disk. Without a refresh token (or if it is rejected) a full login runs. Only HTTP 400/401 count as a rejection; any other failure of the refresh keeps the token.
- **SSO two-factor:** an account with two-factor login gets the usual challenge (`TwoFactorProviders`) on the `authorization_code` request. Vaultwarden (checked in the 1.38.0 source: `sso::exchange_code` caches the identity provider answer, `sso::redeem` deletes the entry only when tokens are issued) accepts the same code and PKCE verifier again, for 10 minutes, so sesa repeats the request with `two_factor_token`, `two_factor_provider` and `two_factor_remember`, exactly like the password login, and does not restart the browser flow.
- **Restart:** an orderly stop puts the refresh token into the keyring for a short time ([ADR 0042](adr/0042-refresh-token-across-restarts.md)).
- **Sync load (V1):** see [operations.md](operations.md#vault-sync-v1). Vaultwarden behind a proxy that does not pass websockets answers the hub with 502: the backend then polls `revision-date` every `[sync] poll_interval` instead of syncing on every failure.
- **Events:** our own writes also produce `ItemChanged` (once from the write, once from the websocket).
- **Collection names** are decrypted with the org key; if that fails the collection id is used as name.
- **Headers:** `Bitwarden-Client-Name: cli`, `Bitwarden-Client-Version: 2026.11.5` (`CLIENT_VERSION`; Vaultwarden 1.38 refuses older clients, such as 2026.6.0, at login for accounts with V2 encryption; bump with the SDK rev), `Device-Type: 25` (Linux CLI), `device_name=sesa`, user agent `sesa/<version>`.
- **Vaultwarden 1.38** (tested; 1.37.5 too): the account keys come from `profile.accountKeys` (V1 and V2 encryption; without it `privateKey` means V1), a Send needs `authType`, an open auth request has `requestApproved: false` instead of null (only `responseDate` marks an answer) and a denied or expired request is deleted (poll answers 400 "AuthRequest doesn't exist").
- **State files** (in `state_dir/devices/<account>.json`, mode 0600, directory 0700): `device_id` (UUID, stable per account) and `remember_token` (Vaultwarden `TwoFactorToken`, only if TOTP 2FA was used and there is no keyring), plus the non-secret flag `restart_token` (ADR 0042). On Windows the file and its directory get an owner-only DACL. See the [threat model](security/threat-model.md).
- **Runtime:** the SDK HTTP client loads the system CA certificates and panics without a CA bundle (see [Spike A](spikes/spike-a-sdk-vaultwarden.md)).
- **Tests:** unit tests in the crate; integration tests `tests/testenv.rs` (ignored by default) against the [test environment](test-environment.md): `scripts/hostnet-test.sh` (sandbox shells) or `cargo test -p sesa-backend-sdk --test testenv -- --ignored --test-threads=1`. The test environment raises the login rate limit (`LOGIN_RATELIMIT_*` and `UNAUTHENTICATED_RATELIMIT_*` in `testenv/compose.yaml`), so no waiting between runs is needed.

### SDK revision and lockfile

The SDK pins some crypto crates exactly (`argon2`, `p256`, `p384`, `p521`, `xaes-256-gcm`). If one of these versions is yanked on crates.io, a fresh resolution fails ("version ... is yanked") until the rev moves to a commit with a newer pin; Cargo keeps a yanked version only while it is in `Cargo.lock`. This happened with `p521` 0.14.0 at rev `e78c632`; the current rev uses 0.14.1, so `cargo update` works. Always commit `Cargo.lock`. The SDK also needs `rusqlite` below 0.44, and only one crate may link SQLite, so `sesad` follows that bound. All SDK crates are declared once in the root `Cargo.toml` (`[workspace.dependencies]`) with the same rev.

### Agent-created secrets (P2.7a)

`SdkBackend` implements the write side for the inbox (ADR 0009). Verified against Vaultwarden 1.37.5 (`alice_agent_secrets_create_place_delete` in `crates/sesa-backend-sdk/tests/testenv.rs`):

| Operation | API |
| --- | --- |
| create item | SDK `ciphers().encrypt` of a `CipherView` built from JSON (login or secure note, URIs with `match`, text/boolean/hidden fields, `folderId`), `POST /api/ciphers` |
| create folder | `POST /api/folders {name: <EncString>}` (name encrypted with the user key) |
| share into org | `view.move_to_organization` + collection ids, re-encrypt (item key re-wrapped with the org key), `PUT /api/ciphers/{id}/share {cipher, collectionIds}` |
| folder change | `PUT /api/ciphers/{id}/partial {folderId: <uuid>\|null, favorite}`; the folder is per user, also for organization items; `null` removes the item from its folder (applied as a separate step after the share) |
| overwrite a field | fresh `GET /api/ciphers/{id}`, change, `PUT /api/ciphers/{id}` with `lastKnownRevisionDate` (retry on conflict) |
| password history | built like Bitwarden clients: the replaced password and the old value of a changed hidden field (`name: value`) are prepended, at most 5 entries; creating a field adds none |
| permanent delete | `DELETE /api/ciphers/{id}` (the trash is `PUT /api/ciphers/{id}/delete`); a deleted cipher then answers `GET` with 400 (Vaultwarden) |
| folders / orgs / collections | from `/api/sync` (`folders` names decrypted with the user key, collection names with the org keys); collection `writable = !readOnly` |
| generator | `sesa_backend_sdk::generate(&GenSpec)`: `bitwarden-generators` for password/passphrase, OS RNG for hex/base64, UUID v4 |

The custom text fields `sesa_secret_id` and `sesa_inbox` are kept out of the item model: they are not listed in `ItemSummary`, not expanded by `*` and `field:sesa_*` is `Forbidden` (like `agent_*`); `meta_items()` returns their raw text with the item's folder and organization.

<a id="attachments"></a>

### Attachments (P2.11)

`SdkBackend` implements `read_attachment` and `add_attachment` ([ADR 0014](adr/0014-attachments-and-file-delivery.md)):

| Operation | API |
| --- | --- |
| list | `attachments` of the cipher in `/api/sync` (file name and size are encrypted/announced; `ItemSummary` carries name, size and attachment id only) |
| download | `GET /api/ciphers/{id}/attachment/{aid}` returns a `url`; the encrypted blob is fetched from it; the announced size is checked against `[limits] attachment_max_bytes` before the download and the real size after it (`TooLarge`) |
| decrypt | Bitwarden SDK `AttachmentsClient`: the attachment key (wrapped by the cipher key) decrypts the blob into a `Zeroizing<Vec<u8>>` |
| upload | `POST /api/ciphers/{id}/attachment/v2` with the encrypted attachment key, the encrypted file name and the size, then a multipart `POST` of the encrypted blob to the returned upload URL; an attachment of the same name is replaced |

Placement of agent-created attachments: the attachment is uploaded to the inbox item right away. Placing a NEW item moves the inbox item (same account) and keeps its attachment; across accounts the item is recreated and the attachment re-uploaded; placing into an EXISTING item uploads the attachment to the target item (replacing one of the same name) and deletes the staging item. Moving an item with attachments into an organization (re-encryption with the organization key, attachment keys wrapped by the new cipher key): not verified against org shares; depending on the server it may be refused or need re-sharing. Content is never logged.

## P2.9: quick unlock, device login, keyring

- `export_user_key` / `unlock_with_user_key`: the SDK backend re-initialises crypto with `InitUserCryptoMethod::DecryptedKey`, re-syncs and rebuilds the cache. Tokens are kept across `lock()`; a token request happens only if the access token has expired.
- Login with device: see [spike C](spikes/spike-c-login-with-device.md); implemented in `sesa-backend-sdk/src/device_login.rs` (`InitUserCryptoMethod::AuthRequest`).
- Remember token store: the store crates of `keyring-core` (Secret Service over `zbus`, Windows Credential Manager; MIT/Apache-2.0; [ADR 0043](adr/0043-tls-and-keyring-access.md)), file fallback, `SESA_KEYRING=off`.

## Sends (P2.12)

The SDK backend implements `create_send`, `send_statuses` and `delete_send` (`Capabilities.sends = true`); code in `crates/sesa-backend-sdk/src/send.rs` plus thin glue in `backend.rs`.

Endpoints (all below `/api`, bearer token as for the other calls):

- text Send: `POST /sends`; file Send: `POST /sends/file/v2`, then multipart `POST /sends/<id>/file/<fileId>` (field `data`) with the encrypted bytes (Vaultwarden 1.37.5 supports the direct upload type only; a failed upload deletes the Send again).
- `GET /sends` (access count, max access, expiration/deletion date, disabled; either key casing), `DELETE /sends/<id>` (404 counts as deleted).

Construction (same as the Bitwarden clients):

- send key `k` = 16 random bytes; the shareable key is derived from `k` with the SDK key store (`derive_shareable_key(k, "send", Some("send"))`, HKDF to an AES-256-CBC-HMAC key).
- name, notes, text and file name are encrypted with the shareable key (EncString); file bytes are encrypted with the same key (`fileLength` = ciphertext length). `k` itself is encrypted with the user key into the request field `key`.
- password protection: `password` = base64(PBKDF2-HMAC-SHA256(password, salt = k, 100000 iterations)); the plaintext password never leaves the process.
- URL = `<instance base URL>/#/send/<accessId>/<base64url-no-padding(k)>`; the fragment holds the key, so the URL is a secret and is never logged. Plaintext is limited to 16 MiB (`TooLarge`) on top of the daemon's `[limits]` check.

Why not the `bitwarden-send` crate: it needs `bitwarden-auth`, a state repository and a platform `Client` state that sesa does not have (it does its own HTTP, like for attachments). The construction is re-implemented with `bitwarden-crypto` primitives; PBKDF2 uses `sha2` (no extra dependency) and is checked against a Python vector in the unit tests.

Server prerequisites: Vaultwarden has `SENDS_ALLOWED=true` by default (admin setting "Allow Sends"); with `false` the server refuses creation. For organizations, the policy "Disable Send" blocks creating Sends for its members. sesa additionally requires `[send] allowed = true` in its own config.
