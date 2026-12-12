# Local test environment (Vaultwarden + Keycloak + sshd)

Purpose: reproducible environment for spikes and integration tests (SSO login, SDK seeding, org events). Dummy data only, local only.

## Components

| Service | Image | Port | Container |
|---|---|---|---|
| Vaultwarden (SSO on, `SSO_ONLY=false`) | `vaultwarden/server:1.37.5` | 18080 | `sesa-testenv-vaultwarden` |
| Vaultwarden without SSO (`SSO_ENABLED=false`, user `bob@sesa.test`, TOTP 2FA) | `vaultwarden/server:1.37.5` | 18082 | `sesa-testenv-vaultwarden-nosso` |
| Keycloak (`start-dev`, realm import) | `quay.io/keycloak/keycloak:26.4` (running: 26.4.7) | 18081 | `sesa-testenv-keycloak` |
| OpenSSH server for `sshpass` tests (password auth, user `sesa`, no root login) | built from `testenv/sshd/Dockerfile` (`alpine:3.22` + `openssh-server`), image `sesa-testenv-sshd:1` | 18022 | `sesa-testenv-sshd` |

Compose project `sesa-testenv`, files in `testenv/`. All containers use `network_mode: host` so that Vaultwarden (in the container) and browser/CLI (host) see the same issuer `http://localhost:18081/realms/sesa`. Vaultwarden binds only to `127.0.0.1`; sshd listens only on `127.0.0.1:18022` (`ListenAddress` in `testenv/sshd/entrypoint.sh`). Keycloak also binds only to localhost via `KC_HTTP_HOST=127.0.0.1` (HTTP 18081 and management port 9000). The test environment is therefore not reachable from outside.

Prerequisite: Docker with `docker-compose` (v2 standalone) or `docker compose`; the scripts detect both.

## Start / stop / status

```bash
testenv/up.sh               # starts, waits for health, creates .testenv/.env from .env.example
testenv/status.sh           # container and health status, Vaultwarden version
testenv/down.sh             # stops and removes containers, data is kept
testenv/down.sh --purge     # additionally deletes .testenv/vw-data, .testenv/vw-nosso-data and .testenv/kc-data (prompts; --yes skips)
```

`up.sh` builds the sshd image (`--build`) and waits for a TCP connect on 18022 (`wait_tcp` in `testenv/lib.sh`); `status.sh` reports it as well. The sshd container has no persistent data (host keys are generated at start; use `-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null`). To start only it: `docker compose -p sesa-testenv --env-file .testenv/.env -f testenv/compose.yaml up -d --build sshd`.

Health: Vaultwarden `GET /alive`, Keycloak `GET /realms/sesa/.well-known/openid-configuration`. The scripts call curl through a throwaway container on the host network (`hcurl` in `testenv/lib.sh`); in environments with direct access to localhost, plain `curl` works as well.

Data lives under `.testenv/` (gitignored): `vw-data` (SQLite, keys), `kc-data` (H2), `.env`. The realm import uses `IGNORE_EXISTING`: changes to `realm-sesa.json` only take effect after `--purge`.

## Credentials (all dummy)

Defined in `testenv/.env.example` (copy in `.testenv/.env`) and `testenv/keycloak/realm-sesa.json`:

- Vaultwarden admin (`http://localhost:18080/admin`): token `sesa-test-only-admin-token` (plain, produces a warning; test only).
- Keycloak admin (`http://localhost:18081`): `admin` / `sesa-test-only-kc-admin`.
- Client `vaultwarden` (confidential): secret `sesa-test-only-client-secret` (must match in `.env` and realm).
- Instance without SSO (`http://localhost:18082/admin`): token `VW2_ADMIN_TOKEN` (`sesa-test-only-admin-token-nosso`). User `bob@sesa.test` with master password `VW_BOB_MASTER_PASSWORD`; its TOTP secret is written by `seed --instance nosso` to `VW_BOB_TOTP_SECRET` in `.testenv/.env` (dummy, gitignored; add it to an authenticator or let `probe` compute codes).
- Realm users `alice@sesa.test` (`sesa-test-only-alice`), `bob@sesa.test` (`sesa-test-only-bob`), email verified.

- SSH test server (`127.0.0.1:18022`): user `sesa`, password `SSH_TEST_PASSWORD` (default `sesa-ssh-dummy-pw-1`, set in `testenv/.env.example`; the compose default applies when `.testenv/.env` predates the variable). The same dummy password is stored in the seeded login item `testenv-ssh` of alice (username `sesa`, uri `ssh://127.0.0.1:18022`); keep both in sync.

The values do not come from the user profile or real systems.

## Seeding (Spike A)

Creating `alice@sesa.test` (master password `VW_ALICE_MASTER_PASSWORD`, dummy) together with test data is done by the seeding binary from `spikes/spike-a-sdk/` via the Bitwarden SDK (idempotent): login "DB prod (test)" (username, password, uri, totp, fields `api_secret`/`region`), secure note "Note (test)", login "testenv-ssh" (sshd test server, see above), organization `sesa-test-org` with the collections `agents` and `lab` (P2.7a, created idempotently by `seed`) and an org login. The test `alice_agent_secrets_create_place_delete` additionally creates the personal folder `sesa inbox` of alice (reused afterwards) and removes its own test items (`sesa-it-*`).

```bash
source scripts/env.sh
(cd spikes/spike-a-sdk && cargo build)
SESA_ENV_FILE=.testenv/.env "$CARGO_TARGET_DIR/debug/seed"   # normal shells
scripts/hostnet-run.sh seed                           # isolated sandbox shells (see below)
scripts/hostnet-run.sh probe                          # login paths, read, write (Spike A)
scripts/hostnet-run.sh seed --instance nosso          # bob@18082: item "Service API (test)" + TOTP 2FA (idempotent)
scripts/hostnet-run.sh probe --instance nosso         # 2FA login, remember token, password history
scripts/hostnet-run.sh probe --multi                  # alice@18080 + bob@18082 in one process
```

`scripts/hostnet-run.sh <bin>` is a dev helper only for isolated sandbox shells without access to `localhost:18080/18081`: it starts the debug binary from `$CARGO_TARGET_DIR` in a throwaway container (`debian:trixie-slim`, host network, `.testenv` at `/data`, host CA bundle). Normal shells call the binary directly (`SESA_ENV_FILE=.testenv/.env`, default in the container: `/data/.env`).

Note: earlier seed runs created the note item as "Notiz (test)"; re-seeding on a running environment therefore adds an additional "Note (test)" item (`testenv/down.sh --purge` followed by re-seeding cleans this up).

Notes: Vaultwarden rate-limits token requests (burst 10, refill 1 per minute); on HTTP 429 wait a bit. The SSO login of `alice` links to the account created this way by email; the master password is still needed afterwards for decryption. The manual alternative (browser SSO, set master password) remains possible. Details: [Spike A](spikes/spike-a-sdk-vaultwarden.md).

## End-to-end test (P1.6)

`scripts/e2e-testenv.sh` (needs the seeded environment, `testenv/up.sh` + `seed` for both instances) builds `sesa`, `sesad` and the backend probe test and runs everything inside one throwaway hostnet container (`debian:trixie-slim`, binaries mounted read-only, config/state/socket in a temp dir that is deleted afterwards; `SESA_PROFILE=release` uses release binaries). Steps, each printed as `PASS`/`FAIL`, exit code non-zero on any failure:

1. `sesad` starts with the real SDK backend and a config with instances `vw-sso` (:18080) and `vw-plain` (:18082) and accounts `alice` (password) and `bob` (password + TOTP).
2. `sesa login alice --password-stdin`; `sesa login bob --password-stdin` (master password on line 1, the TOTP code on line 2; the script computes the code from `VW_BOB_TOTP_SECRET` with coreutils only); `sesa status`.
3. `sesa pair` (default: Ed25519 key, key file 0600) + headless approval (`pending --json`/`decide`); later steps authenticate with `SESA_AGENT` / `sesa mcp --agent`. The mirror probe matches the exact agent id (`SESA_PROBE_AGENT_ID`), so leftover fields of earlier runs cannot produce a false pass.
4. `sesa run` on alice's `DB prod (test)` and on bob's `Service API (test)` (full reference `vw://vw-plain/bob/...`) with approval; output masked, exit 0.
5. Grant mirror: the ignored test `probe_grant_mirror` (`crates/sesa-backend-sdk/tests/testenv.rs`) waits until a per-grant field `agent_e2e-agent_<grant uuid>` (first line `format: sesa/1`, `agent: <agent id>`) on `DB prod (test)` shows `status: active`, after `sesa revoke` `status: revoked`.
6. MCP: `sesa mcp` via a FIFO, `initialize` + `tools/call run_with_secrets` (approved with `decide`); the reply contains no secret value.
7. `sesa lock`, daemon stopped, log scanned for secrets.

sshpass section (runs between the MCP step and the revoke step): the throwaway container installs `openssh-client` and `sshpass` with apt (inside the container only; nothing is installed on the host; without network access the section prints `SKIP`). It needs the sshd test container and the seeded item `testenv-ssh`.

- `sesa run --item testenv-ssh --map SSHPASS=password -- sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 18022 sesa@127.0.0.1 'echo ok; printf %s "<dummy password>"'`: `ok` is printed, the dummy password is masked.
- The same through MCP `run_with_secrets`.
- `sshpass -p ...` must be refused with a message containing `use sshpass -e` (the password would be visible in the process list).
- Always: several items in one run (`--item A --map X=.. --item B --map Y=..`, plus several `--grant`, plus the refusal of a nested `sesa run` with exit 2), `--render` (template rendered to a private file; only its size, mode and removal are checked), and `--pty` under `script(1)` (child sees a tty, secret masked; `sshpass -e ssh -tt` variant). Skipped with a message when `script` is missing.

SSO interactive login is covered by the backend integration test (`scripts/hostnet-test.sh`). The run needs about 5 token requests (burst 10, refill 1/min): after repeated runs wait a few minutes or on HTTP 429 retry.

## Verification (P0.2, Vaultwarden 1.37.5, Keycloak 26.4.7)

- `GET /api/config`: JSON, `environment.identity=http://localhost:18080/identity`, config version `2026.6.0` (Bitwarden compatibility version, not the image tag).
- Keycloak discovery: `issuer = http://localhost:18081/realms/sesa`.
- `GET /identity/sso/prevalidate?domainHint=sesa`: 200 with JWT token.
- `GET /identity/connect/authorize?client_id=cli&redirect_uri=http://localhost:8065&response_type=code&scope=api%20offline_access&state=x&code_challenge=<S256>&code_challenge_method=S256`: `307` with `Location` pointing to `http://localhost:18081/realms/sesa/protocol/openid-connect/auth?...client_id=vaultwarden&redirect_uri=http://localhost:18080/identity/connect/oidc-signin&code_challenge_method=S256&nonce=...` and cookie `VW_SSO_BINDING`. Vaultwarden thus acts as an OIDC client toward Keycloak (its own PKCE/state); the CLI redirect (`localhost:8065`) is only served after a successful login. The full browser login was not tested in an automated way.

## Known limitations

- No TLS termination (http); `start-dev` and H2 are not production-ready.
- Port conflicts (18080/18081/18082/18022) abort `up.sh`.
- Without seeding (or browser login) no Vaultwarden user exists.
- Keycloak users need the realm role `default-roles-sesa` (contains `offline_access`); set in the realm import, for an already imported environment add via the admin API or `--purge`.
- `--purge` deletes data via a throwaway container (files belong to container UIDs).

## P2.9 tests

- `scripts/hostnet-test.sh sesa-backend-sdk testenv spike_c_device_login` and `spike_c_bob_device_login_2fa` (ignored tests; a second SDK session plays the phone). They need token requests: wait for the rate limit between runs.
- `scripts/e2e-testenv.sh` section 8b: enable quick unlock with a PIN, lock, wrong PIN, unlock, items readable, and the sesad log shows no new `token request`.
