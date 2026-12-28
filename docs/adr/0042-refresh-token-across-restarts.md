# ADR 0042: Keep the refresh token across a daemon restart

Status: accepted (2026-12-28).

## Context

The refresh token of each account lived only in the memory of `sesad`. Every restart (package update, `systemctl --user restart sesad`, `sesa daemon restart`) therefore forced a full sign-in including the two-factor code, although nothing about the session had changed.

## Decision

1. **Only an orderly stop writes.** When `sesad` ends through its shutdown path (`SIGTERM`, `SIGINT`, the `Shutdown` request of `sesa daemon stop|restart` and the GUI, Windows console events), it puts the refresh token of every signed-in account into the OS keyring (service `sesa`, key `restart-refresh-token:<instance>:<account>`). Signed in includes locked. `sesad` cannot know whether it is started again, so a plain stop keeps the token too. A lock, a removed account and an expired session write nothing; a crash or a killed process writes nothing.
2. **Keyring only.** Without a usable keyring (headless host, `SESA_KEYRING=off`) nothing is kept and the log says so. There is no file fallback.
3. **Short life.** The entry carries an expiry of now plus `[daemon] restart_token_ttl` (default `15m`, `0` = off, at most `1h`). A longer value is a weakening of a guarded setting ([ADR 0024](0024-guarded-configuration-changes.md)).
4. **Read once.** At the next start the entry is read and deleted before anything else happens with it, also when it is expired, invalid or the feature is off meanwhile. It is used only if server URL, email and device id match. The session is then refreshed; if the server refuses the token, the ordinary sign-in follows without an "expired" notice; if the server is unreachable, the next use refreshes.
5. **No keyring access on ordinary starts.** The device file records that an entry was written (`restart_token: true`, no secret). Only then the start reads the keyring, so a start does not raise an unlock prompt. The read is limited to 10 s.
6. **Vault keys are not kept.** Unlocking is unchanged (master password, quick unlock, device login); only the server sign-in is skipped.
7. **Pieces.** A Windows credential holds 2560 bytes, less than an SSO refresh token (which wraps the one of the identity provider) can need, so the entry is split.

## Threat

While the daemon runs, other processes of the same user cannot read its memory (non-dumpable process, [ADR 0040](0040-windows-11-support.md) for Windows). A keyring entry is different: any process of the user session can read an unlocked Secret Service or the Credential Manager. Between stop and start this is **additional exposure**, and the keyring also writes the token to disk (encrypted with the login secret).

What a stolen refresh token gives: access tokens for the account, that is the encrypted vault and the account API (change or delete items, create Sends), **without** the two-factor code. It does not decrypt anything. The expiry limits what sesa accepts, not what the server accepts: a copied token stays valid until the server revokes it or it runs out (revoke with "Deauthorize sessions" in the web vault). If `sesad` is never started again, the expired entry stays in the keyring until it is.

The two-factor remember token already lives in the same keyring permanently; it needs the master password to be of use, the refresh token does not. That is why the window is short, the setting guarded and `0` available.

## Not covered

- Windows: a `sesad` started by the logon task has no console, so logoff and system shutdown do not reach it, and ending the task or `taskkill /F` cannot be caught. Nothing is kept then. The MSI asks the daemon of the installing user to stop before it ends the programs.
- An account removed from the configuration while `sesad` is stopped is not read at the next start; its expired entry stays.
