# ADR 0010: Quick unlock, login with device, keyring for the remember token

Status: accepted (P2.9)

## Context

After every auto-lock the user had to repeat the full login (master password, 2FA), which costs a token request (Vaultwarden rate limit) and is annoying. The 2FA remember token lived in a 0600 file.

## Decision

- **Quick unlock, in memory only.** At lock time the daemon exports the account's decrypted user key (`VaultBackend::export_user_key`), seals it with XChaCha20-Poly1305 (AAD `sesa-quick-unlock:<account>`) and keeps the blob in memory; the backend drops everything else. Unlock re-initialises the SDK crypto with `DecryptedKey` and re-syncs (`unlock_with_user_key`). Tokens already survive `lock()`, so no password login is needed.
- **Sealing key.** PIN: Argon2id (m = 64 MiB, t = 3, p = 1, 16-byte salt, 32-byte output), 4-64 characters. polkit/fprint: random 32-byte key in mlock'ed memory, released after `pkcheck` / `fprintd-verify` succeeds (behind the `QuickAuth` trait; tests use a fake). Keys are zeroized on drop.
- **Limits.** `max_pin_attempts` (5) then wipe; `lifetime_secs` (24 h) from the last full unlock, not extended by quick unlocks; daemon restart = full unlock; disabling wipes. Settings persist in `quick-unlock.json` (no keys).
- **Honesty.** Without a PIN the in-memory key only stops casual access, not root or memory dumps (threat model).
- **Login with device.** Per account `unlock = ["password","device"]`; auth request via the SDK helpers, fingerprint phrase shown in CLI/GUI, poll every 2 s until approved/denied/timeout (default 300 s) or cancelled; password-less token request. Findings and limits: spike C.
- **Keyring.** `keyring` v3 with `sync-secret-service` + `crypto-rust` + `vendored` (libdbus built in, binaries stay portable; since [ADR 0043](0043-tls-and-keyring-access.md) the store crates directly), service `sesa`, key `remember-token:<instance>:<account>`. File fallback with a warning, migration file -> keyring, `SESA_KEYRING=off`. Tests use an in-memory store.

## Alternatives rejected

- Persisting the wrapped key to disk: survives restarts but exposes a PIN-guessable blob offline.
- Pure-Rust zbus keyring: feature unification with the daemon's zbus/tokio runtime caused conflicts.
- A second secret service implementation inside sesa.
