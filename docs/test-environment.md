# Local test environment (Vaultwarden + Keycloak + sshd)

Purpose: reproducible environment for spikes and integration tests (SSO login, SDK seeding, org events). Dummy data only, local only.

## Components

| Service | Image | Port | Container |
|---|---|---|---|
| Vaultwarden (SSO on, `SSO_ONLY=false`) | `vaultwarden/server:1.37.5` | 18080 | `sesa-testenv-vaultwarden` |
| Vaultwarden without SSO (`SSO_ENABLED=false`, user `bob@sesa.test`, TOTP 2FA) | `vaultwarden/server:1.37.5` | 18082 | `sesa-testenv-vaultwarden-nosso` |
| Keycloak (`start-dev`, realm import) | `quay.io/keycloak/keycloak:26.4` (running: 26.4.7) | 18081 | `sesa-testenv-keycloak` |
| OpenSSH server for `sshpass` and ssh-agent tests (password and public-key auth, user `sesa`, no root login) | built from `testenv/sshd/Dockerfile` (`alpine:3.22` + `openssh-server` + `openssh-client-default`, the client for the relay ssh-agent test), image `sesa-testenv-sshd:1` | 18022 | `sesa-testenv-sshd` |

Compose project `sesa-testenv`, files in `testenv/`. All containers use `network_mode: host` so that Vaultwarden (in the container) and browser/CLI (host) see the same issuer `http://localhost:18081/realms/sesa`. Vaultwarden binds only to `127.0.0.1`; sshd listens only on `127.0.0.1:18022` (`ListenAddress` in `testenv/sshd/entrypoint.sh`). Keycloak also binds only to localhost via `KC_HTTP_HOST=127.0.0.1` (HTTP 18081 and management port 9000). The test environment is therefore not reachable from outside.

Prerequisite: Docker with `docker-compose` (v2 standalone) or `docker compose`; the scripts detect both.

## Start / stop / status

```bash
testenv/up.sh               # starts, waits for health, creates .testenv/.env from .env.example
testenv/status.sh           # container and health status, Vaultwarden version
testenv/down.sh             # stops and removes containers, data is kept
testenv/down.sh --purge     # additionally deletes .testenv/vw-data, .testenv/vw-nosso-data and .testenv/kc-data (prompts; --yes skips)
```

`up.sh` builds the sshd image (`--build`) and waits for a TCP connect on 18022 (`wait_tcp` in `testenv/lib.sh`); `status.sh` reports it as well. The sshd container has no persistent data (host keys are generated at start; use `-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null`). Public-key login reads `/ssh-auth/authorized_keys` at every login: the compose file mounts `.testenv/ssh/` (created by `up.sh`, written by `seed`, see below) read-only at `/ssh-auth` (`AuthorizedKeysFile`, `StrictModes no` because the file belongs to the host user). The image has to be rebuilt after changes (`dc up -d --build sshd`). To start only it: `docker compose -p sesa-testenv --env-file .testenv/.env -f testenv/compose.yaml up -d --build sshd`.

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

Creating `alice@sesa.test` (master password `VW_ALICE_MASTER_PASSWORD`, dummy) together with test data is done by the seeding binary from `spikes/spike-a-sdk/` via the Bitwarden SDK (idempotent): login "DB prod (test)" (username, password, uri, totp, fields `api_secret`/`region`), secure note "Note (test)", login "testenv-ssh" (sshd test server, see above), the SSH-key item "testenv-ssh-key" (cipher type 5, P2.10: an Ed25519 key pair generated by `seed` with the `ssh-key` crate at the first run, never committed; its public half is written to `.testenv/ssh/authorized_keys`, which also happens on every later run when the item already exists, so a purged `.testenv/ssh` is restored from the vault), the P2.10b items (card "Visa (test)": holder Alice Tester, Visa, 4111111111111111, 12/2031, code 123; identity "Identity (test)": Dr Alice Q Tester, alice@sesa.test, address, ssn 000-00-0000; logins for the `uri:` match types, each under its own registrable domain because for unknown TLDs like `.test` every `<label>.test` is one base domain: "uri-domain (test)" `https://app.netbox-uri.test` (default Domain match, plus the Linked custom fields "login password" -> password and "login user" -> username), "uri-host (test)" `https://host.hostonly-uri.test:8443` (Host), "uri-never (test)" `https://app.never-uri.test` (Never), "uri-multi-a (test)" `https://multi-uri.test/a` and "uri-multi-b (test)" `https://www.multi-uri.test/b` (two Domain matches for one URL), "uri-exact (test)" `https://exact-uri.test/login` (Exact), "uri-regex (test)" `^https://[a-z]+\.regex-uri\.test/` (RegularExpression), "uri-starts (test)" `https://starts-uri.test/admin` (StartsWith); each is created only if no item of that name exists), organization `sesa-test-org` with the collections `agents` and `lab` (P2.7a, created idempotently by `seed`) and an org login. The test `alice_agent_secrets_create_place_delete` additionally creates the personal folder `sesa inbox` of alice (reused afterwards) and removes its own test items (`sesa-it-*`).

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

Notes: The login rate limit of the test Vaultwarden is raised (`testenv/compose.yaml`: `LOGIN_RATELIMIT_*` for token requests and `UNAUTHENTICATED_RATELIMIT_*` for prelogin, each 1 s and burst 1000; prelogin has its own limiter and ran dry after about 50 requests with only the login variables), so HTTP 429 is not expected and no waiting between runs is needed (recreate the containers after changing it). The SSO login of `alice` links to the account created this way by email; the master password is still needed afterwards for decryption. The manual alternative (browser SSO, set master password) remains possible. Details: [Spike A](spikes/spike-a-sdk-vaultwarden.md).

## End-to-end test (P1.6)

`scripts/e2e-testenv.sh` (needs the seeded environment, `testenv/up.sh` + `seed` for both instances) builds `sesa`, `sesad` and the backend probe test and runs everything inside one throwaway hostnet container (`debian:trixie-slim`, binaries mounted read-only, config/state/socket in a temp dir that is deleted afterwards; `SESA_PROFILE=release` uses release binaries). Steps, each printed as `PASS`/`FAIL`, exit code non-zero on any failure:

1. `sesad` starts with the real SDK backend and a config with instances `vw-sso` (:18080) and `vw-plain` (:18082) and accounts `alice` (password) and `bob` (password + TOTP).
2. `sesa login alice --password-stdin`; `sesa login bob --password-stdin` (master password on line 1, the TOTP code on line 2; the script computes the code from `VW_BOB_TOTP_SECRET` with coreutils only); `sesa status`.
3. `sesa pair` (default: Ed25519 key, key file 0600) + headless approval (`pending --json`/`decide`); later steps authenticate with `SESA_AGENT` / `sesa mcp --agent`. The mirror probe matches the exact agent id (`SESA_PROBE_AGENT_ID`), so leftover fields of earlier runs cannot produce a false pass.
4. `sesa run` on alice's `DB prod (test)` and on bob's `Service API (test)` (full reference `vw://vw-plain/bob/...`) with approval; output masked, exit 0.
5. Grant mirror: the ignored test `probe_grant_mirror` (`crates/sesa-backend-sdk/tests/testenv.rs`) waits until a per-grant field `agent_e2e-agent_<grant uuid>` (first line `format: sesa/1`, `agent: <agent id>`) on `DB prod (test)` shows `status: active`, after `sesa revoke` `status: revoked`.
6. MCP: `sesa mcp` via a FIFO, `initialize` + `tools/call run_with_secrets` (approved with `decide`); the reply contains no secret value.
7. `sesa lock`, daemon stopped, log scanned for secrets.

The e2e script sets `[ssh_exec] refuse_in_run = false` because these sections run `sshpass`/`ssh` through `sesa run` (refused by default since X3). sshpass section (runs between the MCP step and the revoke step): the throwaway container installs `openssh-client` and `sshpass` with apt (inside the container only; nothing is installed on the host; without network access the section prints `SKIP`). It needs the sshd test container and the seeded item `testenv-ssh`.

- `sesa run --item testenv-ssh --map SSHPASS=password -- sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 18022 sesa@127.0.0.1 'echo ok; printf %s "<dummy password>"'`: `ok` is printed, the dummy password is masked.
- The same through MCP `run_with_secrets`.
- `sshpass -p ...` must be refused with a message containing `use sshpass -e` (the password would be visible in the process list).
- Always: several items in one run (`--item A --map X=.. --item B --map Y=..`, plus several `--grant`, plus the refusal of a nested `sesa run` with exit 2), `--render` (template rendered to a private file; only its size, mode and removal are checked), and `--pty` under `script(1)` (child sees a tty, secret masked; `sshpass -e ssh -tt` variant). Skipped with a message when `script` is missing.

ssh-agent section (P2.10, runs after the pty section and needs the same `openssh-client` as the sshpass section; skipped with a message otherwise or when `.testenv/ssh/authorized_keys` is missing, i.e. before `seed`): the generated config has `[ssh_agent] enabled = true, expose = "list", keys = ["testenv-ssh-key"], known_hosts = ["<temp>/known_hosts"]`. Steps:

- `eval "$(sesa ssh-agent env)"` sets `SSH_AUTH_SOCK` to the daemon's `ssh-agent.sock`; `sesa ssh-agent status` / `keys` show the key; `ssh-add -L` lists exactly the public key and `ssh-add <file>` is refused (read-only agent).
- `ssh -o IdentitiesOnly=no -o PreferredAuthentications=publickey -o BatchMode=yes -p 18022 sesa@127.0.0.1` logs in using the sesa agent: the first login is approved with `sesa decide --duration once` (the pending JSON shows key name, fingerprint, `ssh_userauth`, user, the verified host key fingerprint and the `ssh` process chain), the second asks again (once is consumed), shows the host name `127.0.0.1` (resolved from the hashed `known_hosts` entry) and is remembered for 1 h with `--command-pattern 'ssh-sign 127.0.0.1 *'`; the third login needs no approval. After revoking the grants a login is denied (`sesa decide --deny`) and fails.
- `ssh-keygen -Y sign -U -n git` through the agent: the approval shows `sshsig` and namespace `git`; the signature is verified with `ssh-keygen -Y verify`.
- The audit log has `ssh_sign` events with `outcome=signed` and `outcome=denied`; neither the sesad log nor `audit.jsonl` contains private key material.

URI / card / identity section (P2.10b, runs after the pty section; needs the seeded items above, i.e. `seed` re-run once after updating): alice's agent has no search scope here, `uri:` requests are not limited by it.

- `sesa run --item uri:https://sub.netbox-uri.test/login --map X=password`: resolves to "uri-domain (test)" (Domain match ignores subdomain and path), approved, exit 0, 21 characters delivered, output masked.
- `--item uri:https://other.netbox-uri.test --map 'X=field:login password'`: the Linked custom field delivers the password (length and a hash prefix of the dummy value are compared, nothing printed), masked.
- `uri:https://never-uri.test` (Never) and `uri:https://exact-uri.test/other` (Exact, other path): error `no item matches the URI`, no approval request.
- `uri:https://x.multi-uri.test --map X=password`: two matches, so a pick request (`sesa pending --json` lists exactly two `candidates`); `sesa decide <id> --approve --item 'DB prod (test)' --map X=password` is rejected ("does not match the requested URI", the request stays pending), `--item <candidate ref> --map X=password` approves and the run delivers the value masked.
- `sesa run --item 'Visa (test)' --map N=card.number`: 16 characters delivered; a child printing the number plain, as `4111 1111 1111 1111` and as `4111-1111-1111-1111` shows no `4111` (all spellings masked).
- `sesa run --item 'Identity (test)' --map F=identity.first_name,S=identity.ssn`: 5 and 11 characters delivered, the ssn is masked.

The ignored test `alice_card_identity_linked_uri_items` (`scripts/hostnet-test.sh sesa-backend-sdk testenv alice_card_identity`) reads the card and identity properties, the linked fields (`linked_to`, secret flag, not part of `*`) and the URIs with their match types from the real Vaultwarden, which checks the numeric `linkedId` / match-type mapping of the SDK types.

Attachment section (P2.11, ADR 0014; needs the seeded login `attachment-demo (test)`, i.e. re-run `seed` once after updating): the seed creates for alice that login with a text attachment `dummy.pem` (132 bytes, dummy PEM-like content) and a binary attachment `dummy.bin` (128 bytes: 64 x 0x00, 64 x 0xff), uploaded with the v2 attachment API. The e2e step `e2e_attachments` runs `sesa run --item 'attachment-demo (test)' --file CERT=attachment:dummy.pem --file-mode memfd|fifo|tmpfs -- sh -c 'sha256sum < "$CERT"'` and compares the hash with the one it computes from the same literal text, checks the binary attachment (hash and size), the `{{file:CERT}}` placeholder, that an attachment in `--map` is refused with a hint, and that no content appears in output. It then creates an attachment secret with `sesa secret new --name N --attach client.pem=PATH`, checks the size in `inbox show`, places it into the personal vault and delivers it again (upload/download roundtrip with the original hash). Finally the daemon log and audit log must not contain attachment content. Placement into an organization was not exercised.

SSO interactive login is covered by the backend integration test (`scripts/hostnet-test.sh`). The run needs about 5 token requests; the raised login rate limit (burst 1000, refill 1/s in `testenv/compose.yaml`) means no waiting between runs.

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

## P2.12 tests (share via Send)

- Unit and integration tests (`cargo test -p sesad` and the other crates) use the mock backend (`MockBackend::sends()`) and do not need the test environment.
- The Vaultwarden container needs no extra setting for Sends: `SENDS_ALLOWED` defaults to `true`. The e2e config sets `[send] allowed = true` for the throwaway `sesad`.
- The end-to-end steps are part of `scripts/e2e-testenv.sh`: a text Send and a file Send are created through the CLI approver (`sesa share` + headless `sesa decide`); the Send is then opened as a third party would, by the SDK test probe `probe_send_fetch` (`crates/sesa-backend-sdk/tests/testenv.rs`): Vaultwarden 1.37 no longer has the anonymous `POST /api/sends/access/<id>`, a recipient first requests a `send_access` token (`POST /identity/connect/token`, `grant_type=send_access`, `client_id=send`, `send_id=<access id>`, `password_hash_b64` for password Sends) and then calls `POST /api/sends/access` (and `POST /api/sends/access/file/<file id>` for the download URL of a file Send) with the bearer token; the key from the URL fragment is used to decrypt, and the SHA-256 of the result is compared with the source value; a second access fails for a Send with maximum access count 1; `sesa sends revoke` deletes the Send and a later access fails. The token endpoint shares the login rate limit, which is raised in the test environment (`LOGIN_RATELIMIT_*`), so no gap between runs is needed. Dummy data only; the URL, key and password are not written to logs.

## P2.10 tests (ssh-agent)

- Unit and integration tests (`cargo test -p sesad`, `crates/sesad/tests/sshagent.rs`) use the mock backend and throwaway keys generated at test time; they also run `ssh-add -L` and `ssh-keygen -Y sign` / `verify` against an in-process daemon when OpenSSH is installed (skipped otherwise). They do not need the test environment.
- The end-to-end step above is part of `scripts/e2e-testenv.sh`; it needs the seeded `testenv-ssh-key` item (run `scripts/hostnet-run.sh seed` once after updating) and a rebuilt sshd container (`testenv/up.sh` rebuilds it, or `dc up -d --build sshd`).

## P2.9 tests

- `scripts/hostnet-test.sh sesa-backend-sdk testenv spike_c_device_login` and `spike_c_bob_device_login_2fa` (ignored tests; a second SDK session plays the phone). They need token requests; the login rate limit is raised in the test environment, so no waiting between runs is needed.
- `scripts/e2e-testenv.sh` section 8b: enable quick unlock with a PIN, lock, wrong PIN, unlock, items readable, and the sesad log shows no new `token request`.

## R1b tests (`sesa remote`)

- `cargo test -p sesa-cli --test remote` runs the commands against a fake `ssh` script and fake remote binaries in a temporary directory (no network, no sshd, nothing outside the temp dir; the fake remote's `pkill` is a stub): dry run, add (install with hash, config merge, managed ssh file, Include first, backups), idempotence, list/status, upgrade, remove with uninstall, custom `--ssh-config`, existing user forward, unreachable host. Unit tests cover ssh config generation and Include insertion, remote config merge, `remotes.json`, version comparison, probe parsing and the diff; GUI: vitest `lib/remotes.test.ts`, cargo tests in `crates/sesa-gui/src/remotes.rs`.
- `scripts/e2e-testenv.sh`, section "`sesa remote add`": the sshd container is the remote host (password via `SSH_ASKPASS`, `SESA_REMOTE_NO_BATCH=1`), the newest `<version>/linux-x86_64-musl` folder is mounted at `/static`; checks dry run, add (static binaries run in Alpine, sha256 = SHA256SUMS, config, managed ssh file, pairing approved through the CLI approver), the managed `RemoteForward` opening the socket, `remote status`, idempotent re-run, `upgrade --all` no-op, `remove --uninstall` and revocation. It is skipped when the static build or the container is missing.

## P3.1 tests (relay over ssh)

- Unit and integration tests (`cargo test -p sesad --test relay`, plus the core, ipc and CLI tests) run a mock-backed daemon and a relay in one process and need no test environment: relay pairing display, remote marking, host binding of grants, Ed25519 agent end to end, approver refusal, missing upstream, unpaired and revoked relays, forged or unsigned hellos.
- The end-to-end steps are part of `scripts/e2e-testenv.sh`, section "relay over ssh": the sshd container (127.0.0.1:18022, user `sesa`) allows `AllowStreamLocalForwarding yes` and `StreamLocalBindUnlink yes`; the script runs `sesad --relay` inside the container with the statically available release binaries, opens `ssh -R <container socket>:<host test daemon socket>`, and runs `sesa run --item ... -- sh -c 'sha256sum'` in the container; the request is approved through the host CLI approver, and the script checks the value hash and that the approval showed the remote host. A rebuilt sshd container is needed after updating (`testenv/up.sh`).

- R1c (ssh-agent through the relay): `cargo test -p sesad --test sshagent_relay` (relay and desktop in one process: identities, approval with remote/host marks, host-bound grant, shared limits, no upstream = FAILURE, disabled agent, ambiguous desktops). The e2e section "relay over ssh" continues with real OpenSSH inside the sshd container (the script installs `openssh-client-default` there with `apk` if the image predates it): the relay config has `ssh_agent = true`; `sesa ssh-agent env`, `ssh-add -L`, `ssh sesa@localhost` (name unknown to the desktop's `known_hosts`, so "reported by relay"), approval JSON checks (`remote`, `host_reported`, `ssh client@e2e-remote`, not forwarded), remembered host-bound grant, `ssh-keygen -Y sign`/`verify` on the remote host, denial, audit `remote=`, status counter, and `FAILURE` without the forward. `sesa remote add --ssh-agent` is checked in the `remote add` section (`ssh_agent = true` in the remote config, `ssh-add -L` on the host).
- H1a (hub mode, [ADR 0027](adr/0027-hub-mode-outbound-tunnels.md)): `cargo test -p sesad --test hub` needs no test environment: a mock-backed hub daemon supervises `tests/support/fake-ssh` (a python3 script that records its arguments, fails on demand and plays `ssh -N -R` by listening on the remote path and copying to the hub socket from its own process); tests cover the strict arguments, back-off and recovery, a killed process, `hub_tunnel_restart`, reload add (held)/change (held)/remove, and a relay pairing through the tunnel (gateway trust applied, recorded per gateway) with a served request. The e2e section "hub mode" (inside the relay section, which stages the binaries) starts a second `sesad --hub` (account alice, own config/state/socket below the scratch directory) and a **restricted second sshd** as user `sesa` in the sshd container on 127.0.0.1:18023 (own host key, `authorized_keys` line `restrict,port-forwarding,command="/bin/false"` and the `Match` block of the hub guide; started and stopped by the script). Checks: the hub key runs no command and opens no TCP forward, a wrong host key fingerprint is refused, `gateway add` is held until `config accept`, the tunnel comes up and the forward socket exists on the gateway, pairing and a `sesa run` and a Vault API read on the gateway are served and approved by the hub (the desktop daemon's audit does not contain them), killing the ssh process and `hub tunnel restart` reconnect, `gateway test`, `gateway remove` stops the tunnel and the forward disappears.

- `scripts/e2e-testenv.sh` section 6b (G2): `sesa status --json --window 1h` has the documented fields (compacted and matched with grep: the container has no python3/jq), alice is unlocked with a last sync time, the notifications state is reported, the e2e agent is listed as active, the `run` delivery counter rises after a further grant-covered `sesa run`, `sesa status --verbose` prints the sections and the JSON contains no secret values.
- H1b (remote approvers, [ADR 0028](adr/0028-remote-approvers-for-the-hub.md)): `cargo test -p sesad --test hub_approver` needs no test environment: a mock-backed hub and two desktop daemons run in-process; the desktop's `ssh -L` is replaced by a symlink from the forward socket to the hub's `approver.sock` (the same Unix socket protocol; ssh itself is covered by the e2e). Tests: enrolled vs unknown key, proof bound to hub/desktop/name/connection, agent hello refused on `approver.sock` and vice versa, first decision wins and the other approver sees "decided by", the audit names the approver, remote unlock with and without `can_unlock`, remote config accept (not for `hub.approver`), revocation ends the link, desktop presence enforced for a CLI without a session, group/permissions of the socket, notifications against a loopback HTTP stub (minimal vs names, bearer token, debounce, failures audited without URL). The e2e section "hub remote approvers" (inside the hub section) installs `openssh-server` and `netcat-openbsd` in the throwaway container (skipped when apt is unavailable), runs a real `sshd` on 127.0.0.1:18024 for the "hub host", a second desktop daemon (own HOME/state/socket, `SESA_HUB_SSH` wrapper with a private ssh config file) that attaches with `sesa hub attach`, enrolls the printed key with `sesa hub approver add` + `config accept`, approves a gateway request with `sesa --hub hub1 decide` through the real `ssh -L` (the hub audit shows `approver=desk1`, the notification stub got a count-only message with the bearer token), unlocks the locked hub with `sesa --hub hub1 login`, and revokes the approver. The desktop daemon of the e2e has the dummy account `alice` too, because its approver key lives in the vault (ADR 0028): the e2e checks that attach is refused while the vault is locked, then unlocks it, which imports a prepared legacy `hub-approver.key` (same identity, file deleted, `hub_approver_key_migrated`). The item `sesa hub approver (<desktop id>)` stays in the dummy vault (one per run; the daemon hides it from every client, delete it with a Bitwarden client). `cargo test -p sesad --test hub_key` and the unit tests in `reserved.rs` cover create/lock/unlock/migration and the exclusion from listings, resolving, reads and edits. Use `cli_presence = "off"` in test configs.
- H4b (GitLab runner hosts, [ADR 0030](adr/0030-gitlab-runner-gateways.md)): unit tests (`cargo test -p sesa-cli gitlab_runner`: comment-preserving edit of a runner `config.toml`, idempotence, conflicts, backup/atomic write, snippets, ELF check; `-p sesad relay` cgroup parsing and the jobs hello rule; `-p sesa-core relay_jobs_sockets`) and in-process tests (`cargo test -p sesad --test oidc jobs_`, `--test vault_api jobs_vault`: jobs agent socket serves OIDC hellos only, mode and directory, the daemon's own enforcement from the signed `listener` marker, jobs Vault socket accepts only OIDC-issued tokens, jobs socket in its own directory, unknown group keeps the sockets closed). The e2e section "runner jobs" (inside the OIDC section, uses its JWKS stub and tokens) needs docker-in-docker, which is not available, so the "job container" is a **process of another uid**: the outer part of the script prepares the sshd container (the gateway) with `docker exec -u root`: package `sudo`, group `sesa-jobs` (the relay user `sesa` is a member), user `sesajob` with that group as a supplementary group (what `group_add` does), a sudo rule `sesa ALL=(sesajob) NOPASSWD: ALL`, and a copy of the staged binaries in `/opt/sesa-job`. The relay of the hub section then serves `/tmp/sesa-jobs-e2e/{agent,vault}.sock`. Checks: socket group/mode/directory, the normal relay socket unusable for the job uid, `sesa run --oidc-token-env` as `sesajob` approved by the remote approver (approval JSON shows `listener: jobs` and the gateway host, value correct, token not in the child's environment), a bearer-token hello refused ("CI job tokens only"), `sesa run --vault` of the workload through the jobs Vault socket (`SESA_VAULT_SOCKET`), pattern B call sequence (jwt login and KV v2 read) with `curl` as the job uid, a non-OIDC agent token accepted on the normal Vault socket and refused (403) on the jobs socket, `sesa integrate gitlab-runner` against a sample `config.toml` (print, no write without `--yes`, diff, comments kept, backup, idempotent, unknown runner), and no job token in logs or audit. Not available: a real gitlab-runner, docker executor, bind mounts, mount namespaces, container cgroups.

## A1c tests (hub desktop mode, [ADR 0036](adr/0036-remote-approvers-on-a-desktop.md))

- `scripts/e2e-testenv.sh`, section "hub desktop mode (A1)" (function `hub_desktop`, runs right after the hub section; needs the same openssh-server/netcat install as the H1b section). Same topology as H1b, but the "office" daemon is a normal desktop daemon with `[hub] desktop = true` (own HOME/state/socket under `$W/office`, no `--hub`, no DISPLAY/WAYLAND_DISPLAY so the GUI launcher has nothing to start), a second sshd on 127.0.0.1:18026 stands in for the office host, a "laptop" daemon (`$W/laptop`) attaches with `sesa hub attach office`.
- Checks: the office log says "hub features on a desktop" and not "hub mode: headless"; `sesa hub status` shows "mode: desktop with remote approvers"; attach, enroll with `sesa hub approver add` (held) + `sesa config accept`; `sesa --hub office status`; an agent paired on the office daemon is approved from the laptop (`--hub office decide`, `--duration 15m --output-mode masked`) and gets a masked result; the grant and the `approver=laptop` audit entry live on the office daemon only; an approver without `can_unlock` is refused (`--hub office lock`), after re-enrolling with `--can-unlock` the laptop locks and unlocks the office vault remotely; switching `desktop` off in the office config + SIGHUP is held (`sesa config pending` shows `hub.desktop`, the daemon stays desktop) and a remote approver cannot accept it; no master or dummy password in any log or audit.
- Not covered by the e2e (the CLI has no way to do it): the remote inbox (`InboxList/Place/Discard` need `can_unlock`; the CLI refuses `--hub ... inbox`) and `SettingsGet`. Both are covered by `cargo test -p sesad --test hub_approver`; the rights check they share with lock/unlock (`needs_unlock_right`) is what the e2e exercises.
- Not verified: a real two-machine setup and the real GUI against a desktop hub (the GUI only with the mock harness, preset `?mock&unified`, where the hub "office-hub" is shown as desktop with remote approvers).

