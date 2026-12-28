# Spike A: Bitwarden SDK against Vaultwarden 1.37.5 (P0.4)

Status: done, feasibility shown. Code: `spikes/spike-a-sdk/` (standalone Cargo project with an empty `[workspace]`, excluded from the root workspace via `exclude = ["spikes/*"]`). Binaries `seed` and `probe`. Test environment: [test-environment.md](../test-environment.md).

## Setup

- SDK: `https://github.com/bitwarden/sdk-internal`, pinned rev `e78c632cb4daefaa10b7ec8fd485fd11cf7f1cc1` (main, 2026-12-10). Crates: `bitwarden-core` (feature `internal`), `bitwarden-crypto`, `bitwarden-vault`, `bitwarden-api-api` (models only), `bitwarden-encoding`.
- License: the SDK `LICENSE` says each file is GPL-3.0 **or** "Bitwarden Software Development Kit License v2.0" (user's choice); `bitwarden_license/` directories are SDK-license only (not used here). We choose GPL-3.0 (fits ADR 0002).
- Toolchain: the SDK repo pins 1.99.0 with `rust-version = 1.89`; it builds with our 1.98.1 (`spikes/spike-a-sdk/rust-toolchain.toml` = 1.98.1, no deviation). Since 2026-12-28 the project follows the main workspace: Rust 1.101.0, SDK rev `1de9a6a8`, latest crates.
- **Cargo.lock pitfall:** the SDK pins `p521 = "=0.14.0"`, which is yanked on crates.io; resolution fails without a lockfile. Fix: copy the SDK's `Cargo.lock` (same rev) into the spike project as the starting lockfile and commit it. Do the same in Phase 1 and re-check on every rev bump.
- Build: cold about 1 min (20 cores); debug binaries about 240 MB each; the shared cache `/vol/release/sesa/cache/target` grew by about 2.6 GB (debug, all dependencies).
- Runtime: the SDK HTTP client (`bitwarden-api-base`) loads the system CA certificates on creation (rustls-platform-verifier) and **panics without a CA bundle** ("No CA certificates were loaded"), even for plain http. `scripts/hostnet-run.sh` therefore mounts `/etc/ssl/certs/ca-certificates.crt` and sets `SSL_CERT_FILE`.

## SDK APIs used

| Purpose | API |
| --- | --- |
| Client | `bitwarden_core::Client::new(Some(ClientSettings{identity_url, api_url, device_type, bitwarden_client_version, ..}))` |
| Registration keys | `client.auth().make_register_keys(email, pw, kdf)` -> `RegisterKeyResponse{master_password_hash, encrypted_user_key, keys}` (local only, no HTTP) |
| Password hash for login | `bitwarden_crypto::MasterKey::derive(pw, email, &kdf)` + `derive_master_key_hash(pw, HashPurpose::ServerAuthorization)` |
| Prelogin | `client.auth().prelogin(email)` (works against Vaultwarden) |
| Unlock | `client.crypto().initialize_user_crypto(InitUserCryptoRequest{user_id, kdf_params, email, account_cryptographic_state: WrappedAccountCryptographicState::V1{private_key}, method: MasterPasswordUnlock{password, MasterPasswordUnlockData{kdf, master_key_wrapped_user_key, salt}}})`; data from `/api/sync` `profile.{id,key,privateKey}` |
| Org keys | `client.crypto().initialize_org_crypto(InitOrgCryptoRequest{organization_keys: {orgId -> UnsignedSharedKey}})` from `profile.organizations[].key` |
| Decrypt | `serde_json` -> `bitwarden_api_api::models::CipherDetailsResponseModel` -> `bitwarden_vault::Cipher::try_from` -> `client.vault().ciphers().decrypt(cipher)` -> `CipherView` (`VaultClientExt`) |
| Encrypt | `CipherView` (built via serde_json) -> `client.vault().ciphers().encrypt(view)` -> `EncryptionContext` -> `CipherRequestModel::from(ctx)` -> JSON for `POST /api/ciphers` or `PUT /api/ciphers/{id}` |
| TOTP | `bitwarden_vault::generate_totp(secret, None)` -> `TotpResponse{code, period}` |
| Org creation (no high-level API) | `UserKey::new(org_key).make_key_pair()` (RSA pair, private key wrapped with the org key), `UnsignedSharedKey::encapsulate_key_unsigned` (deprecated, `#[allow(deprecated)]`), `"agents".encrypt_with_key(&org_key)`; org key = 64 random bytes as `SymmetricCryptoKey::try_from(B64)` |

HTTP (registration, token, sync, SSO) uses our own `reqwest` (rustls, cookie store): `auth().login_password` needs a `TokenHandler` (with `Client::new` it panics: "Cannot set tokens on NoopTokenHandler"); we need the token ourselves anyway, so this was not pursued.

## Results per step

| # | Result |
| --- | --- |
| 1 SDK setup | ✅ see above |
| 2 Seeding | ✅ `alice@sesa.test` created; items "DB prod (test)" (login with username/password/uri/totp, fields `api_secret` Hidden + `region` Text), "Note (test)" (secure note), org `sesa-test-org` with collection `agents` and "Org-Login (test)". A second run skips everything (idempotent). |
| 3a Password login | ✅ prelogin -> PBKDF2 600000 -> `/identity/connect/token` (`grant_type=password`, `scope=api offline_access`, `client_id=cli`, `device_identifier/name/type`) -> sync -> `initialize_user_crypto` ok. The token response contains `Key`, `PrivateKey`, `UserDecryptionOptions.MasterPasswordUnlock`. |
| 3b SSO | ✅ Chain: `GET /identity/connect/authorize?...&domain_hint=sesa` (307) -> Keycloak `/auth` (200, form `kc-form-login`) -> POST username/password (302) -> `http://localhost:18080/identity/connect/oidc-signin?code&state` (307) -> `http://localhost:8065/?code=..&state=..`. Then `POST /identity/connect/token` (`grant_type=authorization_code`, `code`, `code_verifier`, `redirect_uri`, `client_id=cli`, **`scope=api offline_access`**, device fields). The response contains `Key` (master-password user); unlock with the master password works, same `profile.id` as with the password login. |
| 3c API key | ✅ `POST /api/accounts/api-key {masterPasswordHash}` -> `apiKey`; token with `grant_type=client_credentials`, `client_id=user.<uuid>`, `client_secret`, `scope=api` returns an access token **without** refresh token; `/api/sync` returns encrypted data incl. `profile.key`; decrypting still needs the master password. |
| 4 Read | ✅ username, password, TOTP secret and current code (SDK), notes, uris, custom fields (type 0/1), org item via org key. All items have `key` (per-item key), including SDK-created ones. |
| 5 Write | ✅ Field `agent_testagent_<uuid>` (type Text, multiline per `grant-field-format.md`) appended via `PUT /api/ciphers/{id}`; after sync it is present, type Text, value identical; password and per-item key unchanged; `revisionDate` changed; field removed again. Password history: weak test (0 entries before and after); changes to Hidden fields were not tested. **Conflict:** `PUT` with a stale `lastKnownRevisionDate` -> HTTP 400 "The client copy of this cipher is out of date. Resync the client and try again." (expected rejection, optimistic locking works). |
| 6 Websocket | ✅ `ws://.../notifications/hub?access_token=<jwt>`, handshake `{"protocol":"messagepack","version":1}\x1e` -> `{}\x1e`; after the PUTs, 2 MessagePack frames with `ReceiveMessage` (cipher updates, 226 bytes each) plus a ping frame arrived. Payload not decoded (MessagePack parsing is a Phase 1 task). |

## Pitfalls

- **Registration (1.37.5):** `POST /identity/accounts/register/send-verification-email {email,name,receiveMarketingEmails}` returns the token when mail is disabled (JSON string; raw without `Accept: application/json`), then `POST /identity/accounts/register/finish` with `emailVerificationToken`, `masterPasswordAuthentication{kdf{kdfType,iterations},salt,masterPasswordAuthenticationHash}`, `masterPasswordUnlock{kdf,salt,masterKeyWrappedUserKey}`, `userAsymmetricKeys{publicKey,encryptedPrivateKey}`. Salt = lower-cased email. The old `/api/accounts/register` is no longer a public path.
- Headers: we send `Bitwarden-Client-Name: cli`, `Bitwarden-Client-Version: 2026.6.0`, `Device-Type: 25`; everything worked with them, whether Vaultwarden strictly requires them was not isolated.
- **Rate limit:** Vaultwarden limits `/identity/connect/token` (default burst 10, refill 1 per 60 s); repeated probe runs return HTTP 429 "Too many login requests". Wait between runs or raise `LOGIN_RATELIMIT_*` in the test environment. The daemon must cache/refresh tokens (password login with `offline_access` returns a `refresh_token`; API-key login does not).
- **The SSO token request needs `scope`** (otherwise "Missing scope").
- **Keycloak test realm:** the imported users had no realm roles, so the exchange failed with "Offline tokens not allowed for the user or client" (Vaultwarden requests `offline_access` from Keycloak). Fixed: role `default-roles-sesa` assigned live via the admin API and `realmRoles` added to `testenv/keycloak/realm-sesa.json` (takes effect on a fresh import after `--purge`).
- **Email linking:** the Keycloak user `alice@sesa.test` was matched on first SSO login, without further steps, to the existing Vaultwarden user (registered with a password) (`SSO_SIGNUPS_MATCH_EMAIL`, default true; `emailVerified=true` in the realm); identical `profile.id`, no duplicate. The master password is still required for decryption.
- Cookies: the cookie store must handle cookies of `localhost:18080` and `:18081` (cookies are not port-bound; `VW_SSO_BINDING` is sent along); follow redirects manually (`redirect::Policy::none`) and never contact `:8065`.
- SDK: `CipherView`/`InitUserCryptoRequest` use `deny_unknown_fields`; views can be built with `serde_json::from_value` (options may be omitted). `encrypt` needs a set `user_id` (via `initialize_user_crypto`). New accounts are V1 (legacy cipher format); blob ciphers only apply from security-state version 2.
- Container: a CA bundle is required (see above); all binaries run via `scripts/hostnet-run.sh`.

## Assessment

`backend-sdk` is viable: key generation, unlock (incl. org keys), decryption, encryption with per-item key, TOTP and writing via `PUT /api/ciphers/{id}` work against Vaultwarden 1.37.5, also for SSO accounts.

To build ourselves (a thin layer around the SDK, all encapsulated in `backend-sdk`):

- HTTP client for identity/API (token, refresh, rate-limit handling, headers, device registration) and the SSO flow (browser/loopback redirect on `:8065-8070` instead of headless).
- Sync/cipher mapping (JSON -> `CipherDetailsResponseModel`, `CipherRequestModel` -> JSON incl. `lastKnownRevisionDate`, conflict retry with resync).
- Websocket client (SignalR/MessagePack) for live updates; org creation/key wrapping only if ever needed (seeding only).
- Pin the SDK rev together with the lockfile; the API is internal and unstable (`deny_unknown_fields`, frequent renames), update in a controlled way only.
- Open: V2 accounts (blob ciphers, COSE keys), Argon2 KDF accounts, 2FA methods other than TOTP (email, WebAuthn, Duo), password-history test with a real password change, memory hardening (zeroize) of decrypted values in the daemon.

## Instance without SSO, 2FA, multi-instance, password history

P0.6. Second instance `vaultwarden-nosso` (port 18082, `SSO_ENABLED=false`, data `.testenv/vw-nosso-data`), user `bob@sesa.test` (`VW_BOB_MASTER_PASSWORD`). Code: `seed --instance nosso`, `probe --instance nosso`, `probe --multi` (the instance is selected per task via `BASE.scope(url, ...)` in `lib.rs`, default from `SESA_VW_URL`). Run with `scripts/hostnet-run.sh`.

| Step | Result |
| --- | --- |
| Seed | bob registered, login "Service API (test)" (username, password, Hidden field `token`); idempotent. TOTP enabled via `POST /api/two-factor/get-authenticator {masterPasswordHash}` (returns `key`, `userVerificationToken`, `enabled`), then `PUT /api/two-factor/authenticator {key, token, userVerificationToken}`; secret stored in `.testenv/.env` as `VW_BOB_TOTP_SECRET` (dummy). The TOTP code is computed by the SDK (`generate_totp`). |
| 4a login without code | HTTP 400, `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null},"MasterPasswordPolicy":{"Object":"masterPasswordPolicy"}}`; no `access_token`. |
| 4b login with TOTP | `two_factor_provider=0`, `two_factor_token=<code>`, `two_factor_remember=1` -> 200, token response additionally contains **`TwoFactorToken`** (remember token). Login with `two_factor_provider=5`, `two_factor_token=<TwoFactorToken>` -> 200 (no new `TwoFactorToken`). The same token with a different `device_identifier` -> 400. |
| 4c SDK unlock/read | Identical to the SSO instance: unlock with master password, all fields readable. |
| 4d password history | See below. |
| 4e multi-instance | One process, `alice@18080` and `bob@18082`, two independent SDK clients (each created inside its own `BASE.scope`), each reads its own item; the SDK stores the URLs at client creation. |

**Password history.** Vaultwarden does not compute it; it is part of the encrypted cipher (client logic). In the SDK it is only added by the high-level edit path (`CiphersClient::edit` -> `CipherView::update_password_history`, `pub(crate)`): it records changes of the login password and of **Hidden** custom fields (entry `"<name>: <old value>"`, max. 5), never of Text fields. Our path (`encrypt()` + `PUT /api/ciphers/{id}`) does not call it. Measured: changing the Hidden field `token`, adding an `agent_*` Text field and changing its value all leave `passwordHistory` at 0 entries. Implication: the GrantMirror (Text fields, own PUT path) never pollutes the password history, also not if a regular client edits the item later (clients only compare Hidden/password values). Grant fields must therefore stay type Text; a Hidden grant field would add its old value to the history on every change when edited through a regular client or the SDK edit path.

Pitfalls: a TOTP code of an already used 30 s step is rejected ("Invalid TOTP code"; replay protection), so consecutive logins within one step need to wait for the next one (`login_totp` retries after 31 s). The remember token is not renewed on use.
