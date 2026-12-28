# ADR 0043: One TLS configuration, direct keyring stores

Status: accepted (2026-12-28).

## Context

- `reqwest` 0.13 dropped the feature that bundled the ring provider with the webpki roots. Its default is `aws-lc-rs` with the system CA store, which adds a C build and changes which certificates sesa trusts.
- `keyring` 4 is a wrapper around one store crate per platform. It connects once per process and keeps the result: a keyring that is missing at the first access (D-Bus session not up yet) stays unavailable until `sesad` restarts. Its Secret Service store also stays on `zbus` 5, which has a known vulnerability (RUSTSEC-2026-0724) that only version 6.9 fixes.

## Decision

1. **TLS in one place.** `sesa_core::tls` builds the rustls client configuration for every HTTP and websocket client of sesa: ring provider, compiled-in webpki roots, no client certificates. `reqwest` is built without a provider, so a client that does not use it fails when it is built (panic) instead of silently trusting other roots. The HTTP client of the Bitwarden SDK and the Tauri updater keep their own configuration.
2. **Keyring stores without the wrapper.** `KeyringStore` uses `zbus-secret-service-keyring-store` (Linux) and `windows-native-keyring-store` (Windows) through `keyring-core`, with a new connection for every access, as `keyring` 3 did.
3. **A thread per keyring access.** The store blocks. On a thread of the daemon's Tokio runtime `zbus` would run the connection on the runtime that the call blocks.

## Consequences

- The trusted roots stay what they were. A server with a private CA still needs a reverse proxy with a public certificate.
- Entries written by earlier versions are found and updated, and earlier versions read the new ones (same `service` and `username` attributes, same target name on Windows).
- libdbus is no longer compiled in; the static build needs no C code for D-Bus.
- rustls marks `ring::default_provider()` as deprecated because ring has no post-quantum key exchange. The single call carries an `#[expect(deprecated)]`. Revisit when the SDK leaves ring.
