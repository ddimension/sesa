# ADR 0046: Passkeys (WebAuthn) for agents without a browser extension

Status: accepted (2026-12-29, package PK1), implemented (unreleased). Builds on [ADR 0038](0038-ssh-tools-for-agents.md) (the daemon signs with a key that never leaves it) and on the approval and grant model of the access requests.

## Context

Single sign-on portals (Keycloak and others) increasingly ask for a passkey or a TOTP code. TOTP already works: the selector `totp` hands the current code to the approved command. Passkeys do not: an agent that logs in with a script (curl, Python, Playwright) has no authenticator, and handing the private key to the script or the browser (for example as a CDP virtual authenticator) would give the agent the key.

Bitwarden and Vaultwarden store passkeys in login items (`login.fido2Credentials`: credential id, key type and algorithm, curve, the PKCS#8 private key, relying party id and name, user handle, user name, counter, discoverable flag, creation date; all fields encrypted like the other item fields). Passkeys created by the Bitwarden browser extension or apps live there.

## Decision

- **The daemon is the authenticator.** sesa reads the passkeys of a login item and computes WebAuthn assertions (and, for registration, attestations) inside `sesad`. The private key never leaves the daemon; the agent receives only the WebAuthn response, which is bound to one challenge and one origin.
- **Storage format = Bitwarden's.** Passkeys sesa creates are written as `fido2Credentials` in the format of the Bitwarden clients, so the browser extension and the apps can use them too, and passkeys created there work in sesa. Only what Bitwarden supports: ECDSA P-256 with SHA-256 (COSE alg -7), key type `public-key`.
- **Tools.**
  - MCP `passkey_get { rp_id, origin, challenge, allow_credentials?, item?, user_verification?, reason }` and CLI `sesa passkey get --rp-id ID --origin URL --challenge B64URL [--allow ID]... [--item ITEM]`: returns `{ credential_id, authenticator_data, client_data_json, signature, user_handle }` (base64url) plus the item name.
  - MCP `passkey_create { rp_id, rp_name?, origin, challenge, user_id, user_name, user_display_name?, exclude_credentials?, item? | placement?, reason }` and CLI `sesa passkey create ...`: generates a new P-256 key in the daemon, stores it as a `fido2Credential` in the named login item (or a new login item, like `create_secret`), and returns `{ credential_id, attestation_object, client_data_json, public_key, authenticator_data }` with attestation format `none`.
- **The daemon builds `clientDataJSON`.** It contains exactly `type` (`webauthn.get` / `webauthn.create`), `challenge`, `origin` and `crossOrigin: false`; the agent cannot add fields. The origin must be `https://` and its host must equal `rp_id` or be a subdomain of it; `http://` is accepted only for `localhost` and `127.0.0.1` (the browser rules for secure contexts). The `rp_id` must equal the credential's stored `rpId`.
- **Choosing the passkey.** `item` names the login item; without it the daemon looks for passkeys with that `rp_id` in the agent's search scope, filtered by `allow_credentials` when given. One match is used; several matches or none open the approver's picker (like the login picker of `ssh_exec`); the agent never sees credential lists from outside its scope.
- **Approval.** Each use is approved like an access request. The approval string is `passkey-get <rp_id> <origin>` (`passkey-create <rp_id> <origin> <user_name>`) with the item, and the reason is shown. A grant with a command pattern (for example `passkey-get sso.example.org *`) may cover later assertions for the same relying party for its lifetime; `passkey-create` is never covered by a grant. The request review (ADR 0037) sees the same string.
- **Flags.** User present (UP) and user verified (UV) are set in every assertion: the approval, or the grant the user created, is the verification. The documentation says so, so a relying party that needs a fresh human verification per login knows to keep grants off (`confirm each use`). Backup eligible and backup state (BE/BS) are set, as for synced passkeys.
- **Counter.** The stored counter is sent unchanged (Bitwarden-created passkeys keep 0, which relying parties accept). sesa does not write the counter back: that would cost a vault write per login and needs edit rights.
- **Output.** The response is not a reusable secret (bound to one challenge and origin; a replay fails at the relying party), so it is returned to the agent unmasked. Private keys, the PKCS#8 field and the user handle of other credentials are never returned or logged.

## Consequences

- Agents can log in to passkey-protected portals with scripts; no browser extension is needed. A browser path (Claude in Chrome) stays out of scope; it would need an extension as the bridge.
- Passkeys created in the Bitwarden apps become usable by agents after approval, so the documentation tells users which items hold passkeys an agent could use (the item list shows a `passkey` marker).
- The daemon gains an ECDSA P-256 signer and the WebAuthn encodings (CBOR for attestation objects and COSE keys). Tests cover them against a relying party (the test Keycloak with a WebAuthn passwordless flow) and against known vectors.

## Implementation notes

Deviations and details:

- The passkey of an item appears as the field selector `passkey` (label "Passkey"). It marks the item in listings; it cannot be read, is not part of `*`, and Send, `verify`, `create_secret` targets and the Vault API refuse or omit it.
- A sign-in is an access request with the fixed mapping `PASSKEY=passkey`. The approver remembers it with a `passkey-get` pattern (suggested: this exact command or `passkey-get <rp_id> *`; a custom pattern must still start with `passkey-get` and cover the request) and cannot extend another grant with it.
- A registration is a command approval (`CaptureCommand` with passkey information), given once.
- When the item is not clear, one picker decision chooses the item and approves the sign-in. The picker also opens when no item has a matching passkey (it then says that nothing matches): denying at once would tell the agent that there is none outside its scope either. A named item outside the scope without a matching passkey opens the same picker. Items without a matching passkey cannot be picked.\n- `exclude_credentials` is answered before the approval only for items in the search scope; a match elsewhere is reported after a person approved the registration.
- Several matching passkeys in one item: the newest is used. A registration writes one passkey per item and replaces only a passkey of the same relying party and user handle.
- Without `item`, `passkey_create` makes a new login item through the `create_secret` path (inbox) and stores the passkey in it; a failure to store it deletes the item again. A `uri:` reference that matches several items is refused.
- AAGUID is 16 zero bytes, attestation `none`, sign count of a new passkey 0.
- `user_verification` is accepted and ignored: UV is always set, as described above.

Verified end to end (`e2e_passkey_keycloak` in `scripts/e2e-testenv.sh`, Keycloak 26.8 with a passwordless browser flow, Vaultwarden through the SDK backend):

- Keycloak accepts the `none` attestation of `passkey_create` (rpId `localhost`, ES256, user verification required) and the assertions of `passkey_get` (MCP and CLI), and refuses a tampered signature.
- The credential is written to Vaultwarden and read back by a new SDK session with the `fido2Credential` fields of the Bitwarden clients (UUID credential id, `public-key`, `ECDSA`, `P-256`, counter 0, discoverable).
- Foreign origins are refused before any approval.

Gaps:

- Created passkeys have not been tried with the Bitwarden browser extension or apps; the end-to-end test only reads them back with the Bitwarden SDK.
- Passkeys created by Bitwarden clients have not been used with sesa against a real relying party.
- Finding the passkeys without `item` decrypts the passkeys of every login item of the unlocked accounts.
