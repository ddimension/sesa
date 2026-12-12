# GitLab CI: secrets for jobs without a stored credential (H2)

A GitLab job proves who it is with an OIDC token (`id_tokens:`), sesa validates it and asks a human to approve the first use. No secret is stored in GitLab or on the runner. Design: [ADR 0029](../adr/0029-oidc-workload-identity.md). The runner host is a gateway (`sesad --relay`), the hub holds the vault ([hub guide](hub.md)); H3 will turn the snippets below into a CI template. Runner host setup (jobs socket, mounts, `sesa integrate gitlab-runner`, `secrets: vault:`): [gitlab-runner.md](gitlab-runner.md).

## 1. Trust GitLab on the hub
In `config.toml` of the hub (guarded: a new issuer is held until `sesa config accept`):

```toml
[[oidc.issuer]]
name = "gitlab"
issuer = "https://gitlab.example.org"      # the `iss` claim; no trailing slash
audiences = ["sesa"]                        # must equal `aud:` of the job below
# jwks_url = "https://gitlab.example.org/oauth/discovery/keys"   # default: via /.well-known/openid-configuration
# identity = "{project_path}"               # default; `{project_path}:{ref}` makes one agent per branch
# max_token_age = "1h"

[oidc]
max_grant = "30d"        # longest grant of a CI workload (default 30d)

[vault_api]
enabled = true           # needed for the jwt login; on the gateway: [relay] vault_api = true
```

The hub needs outbound HTTPS to GitLab (JWKS). Check a token without creating anything: `sesa oidc issuers`, `sesa oidc test --issuer gitlab --token-file token.txt` (shows claims, identity, agent).

## 2. The job
```yaml
deploy:
  id_tokens:
    SESA_ID_TOKEN:
      aud: sesa
  script:
    # command with secrets in its environment (masked output)
    - sesa run --oidc-token-env SESA_ID_TOKEN --item "switch-admin" --map SW_PASS=password -- ./deploy.sh
```

The token comes from the environment (or `--oidc-token-file PATH`), never from argv; `sesa run` removes the variable from the child's environment. `sesa mcp --oidc-token-env VAR` works the same.

### Vault API login (Terraform, curl)
```yaml
terraform:
  id_tokens:
    SESA_ID_TOKEN:
      aud: sesa
  variables:
    VAULT_ADDR: "unix:///run/sesa-jobs/vault.sock"   # the gateway's jobs Vault API socket (docker executor); TCP-only tools: `sesa run --vault-tcp`
    VAULT_CLIENT_TIMEOUT: "300"                 # the first login waits for the approval
  script:
    - |
      export VAULT_TOKEN=$(curl -sS --unix-socket /run/sesa-jobs/vault.sock \
        -H 'Content-Type: application/json' \
        -d "{\"role\":\"gitlab\",\"jwt\":\"$SESA_ID_TOKEN\"}" \
        http://sesa/v1/auth/jwt/login | jq -r .auth.client_token)
    - terraform plan
```
The token's TTL is at most `[vault_api] token_ttl` and at most the remaining validity of the id_token. Reading `sesa/data/...` is a normal access: the first read asks for an approval (or uses a grant whose claims match).

## 3. Docker executor
The job runs in a container: a gateway socket must be visible in it. Do **not** mount the relay's normal sockets (they are private to the relay user and would give a job the identities of that account). The relay serves dedicated **jobs sockets** (`[relay] jobs_socket`, `jobs_vault_socket`, `jobs_socket_group`, `jobs_socket_mode`) that accept OIDC job tokens only; mount their directory **read-only**, add the socket group with `group_add`, set `SESA_SOCKET` (and `SESA_VAULT_SOCKET`) and mount the static `sesa` binary (`linux-x86_64-musl`). `sesa integrate gitlab-runner` proposes and applies exactly these changes to the runner's `config.toml` ([gitlab-runner.md](gitlab-runner.md), [ADR 0030](../adr/0030-gitlab-runner-gateways.md)). The tunnel between gateway and hub is the hub's job ([hub guide](hub.md)); the job needs no network access to the hub.

GitLab's own `secrets: vault:` (Premium/Ultimate) is read by the **runner process on the host** and works over the jobs Vault socket with `VAULT_SERVER_URL=unix://...`; see [gitlab-runner.md](gitlab-runner.md#5-pattern-b-secrets-vault-gitlab-premiumultimate). The examples above (pattern A) work on every tier.

## 4. Approval and constraints
The first token of an identity (`ci:gitlab:infra/switches`) opens a pairing approval on the hub (GUI of a remote approver, `sesa --hub NAME approve`) showing issuer, claims, gateway host and process chain. Afterwards each access asks as usual; the approval window proposes the constraints **`project_path`, `ref_protected`, `environment`** (those present in the token) pre-checked. Edit them (`*` and `?` globs, e.g. `ref=release/*`); grants can be changed later with `sesa grants edit ID --claim ref_protected=true`. A job whose claims do not match (for example a feature branch) does not get a silent denial but a new approval.

## 5. Advice
- Keep `ref_protected=true` (and `environment=prod` for production secrets) in the constraints: claims of unprotected branches are controlled by whoever can push a branch.
- Use a dedicated `aud` for sesa, not GitLab's default, and list only that audience.
- Make the jobs that use secrets run on protected branches/tags and on runners you control; do not print the token (GitLab masks nothing in `id_tokens` by default).
- Grants of workloads last at most `[oidc] max_grant`; prefer short grants plus `confirm_each_use` for production items.
- `jti_replay = true` is only for issuers that mint a token per call: a GitLab job reuses its token for all commands.
