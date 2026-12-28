# Spike C: login with device (auth requests) against Vaultwarden 1.37.5

Question: can sesa unlock an account without the master password, by having another logged-in client (the phone app, a browser vault) approve an auth request?

Result: **yes** (test environment, Vaultwarden 1.37.5, SDK rev e78c632). Tests: `spike_c_device_login` (alice, SSO-linked on :18080) and `spike_c_bob_device_login_2fa` (bob, no SSO, TOTP on :18082) in `crates/sesa-backend-sdk/tests/testenv.rs` (ignored; run with `scripts/hostnet-test.sh sesa-backend-sdk testenv <name>`). Device B ("the phone") is a second SDK session of the same user that is logged in normally and approves via `SdkBackend::__answer_auth_requests`.

## Flow and endpoints

1. **Create** (device A, unauthenticated): `POST /api/auth-requests` with `{email, publicKey, deviceIdentifier, accessCode, type: 0}`. `publicKey` is a fresh RSA public key (SPKI, base64) from `client.auth().new_auth_request(email)`; `accessCode` is a random code that later acts as the "password". The response has `id`, `creationDate`, `requestApproved: null`, `origin`, ...
2. **Fingerprint:** both sides derive the same five-word phrase from the email and the public key (`bitwarden_crypto::fingerprint`); the user compares them. sesa shows it as `Confirm on your other device; fingerprint: <phrase>`.
3. **List** (device B, authenticated): `GET /api/auth-requests` (pending ones). List item keys: `creationDate, id, key, masterPasswordHash, object, origin, publicKey, requestApproved, requestDeviceType, requestIpAddress, responseDate`.
4. **Approve/deny** (device B): `PUT /api/auth-requests/{id}` with `{deviceIdentifier, key, requestApproved}`; `key` is B's user key encrypted to A's public key (`client.auth().approve_auth_request(publicKey)`, an `UnsignedSharedKey`); deny sends `requestApproved: false`.
5. **Poll** (device A, unauthenticated): `GET /api/auth-requests/{id}/response?code=<accessCode>` until `requestApproved` is true (key present) or false. Vaultwarden expires requests after 15 minutes.
6. **Token request** (A): `POST /identity/connect/token`, `grant_type=password`, `username=<email>`, `password=<accessCode>`, `authRequest=<id>`, `scope=api offline_access`, `client_id=cli` plus the usual device fields. No master password hash is sent.
7. **Unlock crypto** (A): `InitUserCryptoMethod::AuthRequest { request_private_key, method: UserKey { protected_user_key } }` (inner field names are snake_case, outer variants camelCase), then sync: items decrypt, password and TOTP read correctly.

## Findings

- Works end to end for alice and bob; items readable afterwards. No master password prompt (asserted).
- **Known device required:** `POST /api/auth-requests` is refused unless `deviceIdentifier` belongs to a device the user has already logged in with (same device type header). sesa keeps a stable device id per account (`devices/<account>.json`), so the account must have had one normal login once; for a never-logged-in install the daemon reports an error and the user must use the password.
- **SSO account (alice):** an account configured with `auth = "sso"` and `unlock = ["device"]` unlocks without a browser and without the master password: the token request is the password-style grant above, not the SSO code flow.
- **2FA (bob):** device login does NOT bypass TOTP. The token request still returns the two-factor challenge and sesa prompts for the code (2 TOTP prompts counted during A's device login, the second being the replayed-code retry). The remember-device token applies as for password logins.
- Denied, timeout, cancel and unknown-device handling are covered by the mock e2e (`crates/sesad/tests/quick_unlock.rs`); against the real server these branches could not be verified in the test run because the shared login rate limit was already drained (the test reports `rate limited ... not verified` and stops there). The code path is: a denied answer from `GET .../response` ends the wait with `device login denied on the other device` and no token request.
- The login rate limit (burst 10, 1/min refill) applies to the token request; sesa waits and retries up to 4 times (20 s) instead of discarding a valid approval. Creating requests is limited too.

## Limitations

- **Notification of the approving device:** Vaultwarden only pushes auth requests to the Bitwarden mobile app through the Bitwarden push relay (needs `PUSH_ENABLED=true` with relay credentials). Without it no notification arrives: the phone app shows the pending request only when opened or refreshed (the browser vault / desktop client likewise). The sesa dialog says this. The test environment has no push; the spike approves programmatically.
- The approving device must be unlocked or the user must unlock it first (it needs the user key).
- Approval gives full access to the vault key: the fingerprint comparison is the only protection against a hostile request; sesa shows it prominently.
- Request IP, device type and origin are shown by the phone, not by sesa.
