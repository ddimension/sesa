# Vault-compatible API

sesa serves a read-only subset of the HashiCorp Vault HTTP API so that tools which can read secrets from Vault (OpenTofu/Terraform `vault` provider via `sesa run --vault-tcp`, the Vault CLI, later GitLab `secrets: vault:` and Ansible `community.hashi_vault`) use your Vaultwarden items without sesa code in the tool. Decisions: [ADR 0026](../adr/0026-vault-api-subset.md).

## Enable

```toml
[vault_api]
enabled = true            # default false
# socket = "/run/user/1000/sesa/vault.sock"   # default: vault.sock next to the daemon socket
# tcp = "127.0.0.1:8200"  # opt-in, loopback only (warned about; see below)
# token_ttl = "1h"        # default 1h, 1m..24h
```

Changing `enabled`, `socket`, `tcp` or a longer `token_ttl` is a guarded setting (an approver confirms it, ADR 0024). `sesa vault status` shows the socket.

## Use

```bash
sesa run --vault -- some-tool             # VAULT_ADDR=unix://..., VAULT_TOKEN only for this command, revoked afterwards
sesa run --vault-tcp -- tofu plan        # implies --vault; ephemeral 127.0.0.1 bridge to the socket while the command runs, VAULT_ADDR=http://127.0.0.1:<port>
sesa vault token --ttl 30m | some-tool   # token on stdout (a terminal gets a warning)
```

The first read of an item opens an approval ("values handed to terraform via the Vault API", process chain, target `sesa/data/...`); a grant covers later reads. A grant can be limited to this delivery with the command pattern `vault-api read *`. `sesa run --vault` sets `VAULT_CLIENT_TIMEOUT=300` (the Vault default of 60 s is shorter than an approval); set it yourself when you launch a tool differently. The output of a `--vault` command is NOT masked (the daemon reads the values, the client does not know them).

## Paths

KV v2 mount `sesa/`:

| Path | Meaning |
| --- | --- |
| `sesa/data/<instance>/<account>/personal/<item name>` | personal item |
| `sesa/data/<instance>/<account>/org:<org>[/col:<collection>]/<item name>` | organization item |
| `sesa/data/id/<secret id, vw:// reference or item uuid>` | by stable id |

Add `?fields=username,password` (provider: not available, use the full path; curl: query) to restrict the request and the grant. Keys returned: `username`, `password`, `totp`, `uri`/`uris`, custom fields by name, card and ssh selectors with `.` replaced by `_`. Never: notes (only with `?fields=notes`, granted separately), attachments, `agent_*` mirror fields, `sesa_*` policy fields.

## Endpoints

`GET /v1/sys/health`, `/v1/sys/seal-status` (unsealed = an account is unlocked), `/v1/sys/mounts`, `/v1/sys/internal/ui/mounts/<path>`, `GET /v1/sesa/data/<path>`, `GET /v1/sesa/metadata/<path>` (existence, only for items in the agent's search scope), `GET /v1/auth/token/lookup-self`, `POST /v1/auth/token/renew-self`, `POST /v1/auth/token/revoke-self`. `LIST`, writes and deletes: 405. `POST /v1/auth/token/create`: 403 (use `skip_child_token = true`). `POST /v1/auth/jwt/login` (also `auth/oidc/login`, `auth/<issuer>/login`): see "JWT login" below. Errors are `{"errors":[...]}`.

## Sockets and TCP

Prefer the Unix socket (Linux; 0600, runtime directory). `unix://` status per tool:

| Tool | `unix://` |
| --- | --- |
| curl (`--unix-socket`) | works (verified by the e2e test) |
| Vault CLI (Go client) | documented (`VAULT_ADDR=unix:///path`), not run here (the Terraform provider's failure is in its own transport wrapper) |
| OpenTofu 1.13.11 / Terraform `vault` provider (4.8, 5.0, 5.14) | does NOT work: `attempting to specify unix:// address with non-transport transport` (the provider wraps the HTTP transport). Use `sesa run --vault-tcp` (ephemeral loopback bridge, no daemon `tcp` needed); checked with OpenTofu + provider 5.14.0 against the real daemon, see [terraform](terraform.md). Terraform itself: not run |
| Ansible `community.hashi_vault` (hvac / requests) | not supported: needs `tcp` |
| GitLab runner `secrets: vault:` | works with `VAULT_SERVER_URL=unix:///path/to/jobs-vault.sock`: the runner process on the host reads (openbao API client, accepts `unix://`; from the runner source, not run against a real runner), GitLab Premium/Ultimate; setup in [gitlab-runner.md](gitlab-runner.md) (H4b, [ADR 0030](../adr/0030-gitlab-runner-gateways.md)) |

`tcp = "127.0.0.1:8200"` is an explicit opt-in: every local process can connect (the approval shows "tcp \<peer> (process unknown)"), tokens still need approval. Never bind a non-loopback address (refused at load).

## Windows

The socket is a named pipe, which Vault clients and curl cannot open. `sesa run --vault` therefore always bridges `127.0.0.1` (`VAULT_ADDR=http://127.0.0.1:<port>`, as `--vault-tcp` does). For a tool outside `sesa run` (with `sesa vault token`) enable `[vault_api] tcp = "127.0.0.1:8200"`; then every local process can connect, and a token is still required.

## JWT login (CI jobs, H2)

`POST /v1/auth/jwt/login` with `{"role": "<issuer name>", "jwt": "<id_token>"}` (`role` may be omitted when exactly one `[[oidc.issuer]]` exists; `auth/<issuer>/login` takes the issuer from the path). sesa validates the token ([ADR 0029](../adr/0029-oidc-workload-identity.md)), pairs the workload agent on first contact (the request **blocks until the approver decides**; set `VAULT_CLIENT_TIMEOUT`, e.g. 300) and answers a Vault `auth` object (`client_token`, `lease_duration`, `renewable: true`, `metadata: {role, identity}`). The token is bound to the workload agent and carries the token's claims, so grants with claim constraints apply to every read. TTL: at most `[vault_api] token_ttl` and at most the remaining validity of the JWT; `renew-self` never extends past the JWT's `exp`. Errors: 400 (no `jwt`, unknown issuer, wrong role), 403 (token refused: the message names the reason, never the token), 503 (Vault API disabled). Works on a relay (`[relay] vault_api = true`); the hub validates. Example: [GitLab CI](gitlab-ci.md).

## Remote hosts

On a relay host set `[relay] vault_api = true` (and `[vault_api] enabled = true` on the desktop). The relay serves `vault.sock` next to its agent socket and forwards the HTTP bytes over the existing `ssh -R` upstream; approvals show the remote host, grants are bound to it (shared relays: once/short grants only). See [remote-ssh](remote-ssh.md). `sesa run --vault` and `sesa vault token` work on the relay host.

## Jobs socket of a CI runner host (H4b)

`[relay] jobs_vault_socket` makes a relay serve a second Vault API socket for CI jobs and the GitLab runner (own directory, group and mode from `jobs_socket_group` / `jobs_socket_mode`, [gitlab-runner.md](gitlab-runner.md)). On it only tokens that carry OIDC claims work (issued by `auth/jwt/login` or by a workload's `sesa vault token`/`sesa run --vault`); a token of a normal agent answers 403. `SESA_VAULT_SOCKET=<path>` tells `sesa run --vault` / `sesa vault token` (which otherwise read `[vault_api]` from `config.toml`) which socket to use, for job containers that have no configuration.

## Not supported

Writes, KV v1, listing, dynamic secrets, namespaces, wrapping, child tokens, TLS.

## Behind a hub (H1a)

A relay on a CI runner host can have a **hub** as its upstream instead of a laptop: the hub opens the tunnel itself and serves the same Vault API (`[vault_api] enabled = true` on the hub, `[relay] vault_api = true` on the gateway); tokens, approvals and grants live on the hub. See [hub.md](hub.md) and [ADR 0027](../adr/0027-hub-mode-outbound-tunnels.md).
