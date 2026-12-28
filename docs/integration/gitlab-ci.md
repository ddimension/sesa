# GitLab CI: secrets for jobs without a stored credential (H2, H3)

A GitLab job proves who it is with an OIDC token (`id_tokens:`), sesa validates it and asks a human to approve the first use. No secret is stored in GitLab or on the runner. Design: [ADR 0029](../adr/0029-oidc-workload-identity.md). The runner host is a gateway (`sesad --relay`), the hub holds the vault ([hub guide](hub.md)); the [CI template and component](#ci-template-and-component-h3) (H3) turn the snippets below into something you include. Runner host setup (jobs socket, mounts, `sesa integrate gitlab-runner`, `secrets: vault:`): [gitlab-runner.md](gitlab-runner.md).

## CI template and component (H3)

Instead of copying the snippets, include the template from `contrib/gitlab/` (repository content, nothing is built or installed). It works on every tier (pattern A: jobs socket plus `sesa run --oidc-token-env`) and needs a runner host prepared with `sesa integrate gitlab-runner` ([gitlab-runner.md](gitlab-runner.md)).

| File | Purpose |
| --- | --- |
| `contrib/gitlab/templates/sesa.yml` | hidden jobs: `.sesa` (id_token, variables, sanity checks), `.sesa-run` (generic job), `.sesa-tofu` / `.sesa-terraform` / `.sesa-tofu-apply` |
| `contrib/gitlab/component/` | the same generic job as a CI/CD component (`spec: inputs`, GitLab 16+), with README and release pipeline |
| `contrib/gitlab/examples/.gitlab-ci.yml` | deploy with an item mapping, OpenTofu plan/apply, protected-branch deploy, pattern B |

### Include the template

Copy `contrib/gitlab/templates/sesa.yml` into a project of yours (for example `infra/ci-templates`, file `sesa.yml`), then in any project:

```yaml
include:
  - project: 'infra/ci-templates'
    ref: v1                      # a tag or protected branch: a template change affects every includer
    file: '/sesa.yml'            # also works as `local:` (copy in the repo) or `remote:` (raw URL)

deploy:
  extends: .sesa-run
  tags: [protected-runner]
  variables:
    SESA_ITEM: "switch-admin"
    SESA_MAP: "SW_PASS=password"
    SESA_COMMAND: "./deploy.sh"
```

Variables (job level; the defaults are what `sesa integrate gitlab-runner` sets up):

| Variable | Default | Meaning |
| --- | --- | --- |
| `SESA_AUDIENCE` | `sesa` | `aud` of `SESA_ID_TOKEN`; one of the issuer's `audiences` on the hub |
| `SESA_BIN` | `sesa` | the static sesa binary in the container (the integration mounts it at `/usr/local/bin/sesa`) |
| `SESA_SOCKET` | `/run/sesa-jobs/agent.sock` | jobs socket in the container |
| `SESA_ITEM`, `SESA_MAP`, `SESA_REASON`, `SESA_COMMAND` | | `.sesa-run`: item, space separated `ENV=field` pairs, approval text, shell command line (write `$$VAR` for a variable the command should expand; GitLab expands `$VAR` in variable values) |
| `SESA_IAC`, `SESA_VAULT_SOCKET` | `tofu`, `/run/sesa-jobs/vault.sock` | `.sesa-tofu` (`.sesa-terraform` sets `terraform`) |

`.sesa` stops the job with a clear message when the id_token is missing, the binary is not in the container (runner host not prepared), or the socket is missing, then prints `sesa --version`. A job's own `before_script:` replaces it; keep it with `before_script: [!reference [.sesa, before_script], ...]`. `.sesa-tofu` runs `sesa run --oidc-token-env SESA_ID_TOKEN --vault-tcp -- tofu init|plan` with a plugin cache (`.plugin-cache/`, cached by GitLab) outside the secrets path; read secrets with `ephemeral "vault_kv_secret_v2"`, never a data source (the value would land in the state and in `plan.tfplan`; do not put the plan file in artifacts), see [terraform.md](terraform.md).

### Use it as a CI/CD component (GitLab 16+)

```yaml
include:
  - component: $CI_SERVER_FQDN/infra/sesa-ci/sesa@1.0.0
    inputs:
      audience: sesa
      item: switch-admin
      map: "SW_PASS=password"
      reason: "deploy switches"
      command: "./deploy.sh"
```

Inputs: `audience`, `item`, `command` (required); `map`, `reason`, `job_name` (`sesa-run`), `stage` (`deploy`), `image` (`alpine:3`), `tags` (`[]`), `socket_path`, `sesa_bin`. Several jobs: include the component several times with different `job_name`.

**Publishing** cannot be done from the sesa repository. Create a GitLab project (for example `infra/sesa-ci`), copy the contents of `contrib/gitlab/component/` into its root (`templates/sesa.yml`, `README.md`, `.gitlab-ci.yml`), enable "CI/CD Catalog resource" in its settings and push a tag `1.0.0` (the release job of the included pipeline creates the release that publishes the version). The component and the template carry the same script; `scripts/check-gitlab-templates.sh` checks that they stay identical.

### Validation

`scripts/check-gitlab-templates.sh` (part of `scripts/test.sh`, offline) parses all files with PyYAML (`!reference` aware), resolves `extends`, checks the structure (required jobs, `id_tokens`, declared and used component inputs, component script equal to the template's), runs `sh -n` over every job script and rejects secret-looking strings and a token in argv or `echo`. Without PyYAML only a minimal check runs. The e2e test (`scripts/e2e-testenv.sh`) extracts the script of `.sesa-run` with `--extract` and runs it as the emulated job (other uid, jobs socket, test-minted id_token), plus the failure messages. **Not verified:** a GitLab server lint (`glab ci lint` and `gitlab-ci-local` need a server or are not installed here), `aud: $SESA_AUDIENCE` expansion, `tags: $[[ inputs.tags ]]` with an empty array and the catalog release on a real GitLab.

### Examples

`contrib/gitlab/examples/.gitlab-ci.yml`: deploy with an item mapping; OpenTofu plan on every branch, apply only on the protected default branch (ephemeral resource); a production deploy restricted with `rules: $CI_COMMIT_REF_PROTECTED == "true"` and `environment: prod` (the claims `ref_protected` and `environment` become grant constraints, see [section 4](#4-approval-and-constraints); the rule only keeps the job from starting, the grant constraint is the protection); pattern B (`secrets: vault:` with `VAULT_SERVER_URL=unix://...`, `VAULT_AUTH_PATH`, `VAULT_AUTH_ROLE`, `token: $VAULT_ID_TOKEN`; Premium/Ultimate).

### Security notes

- Run jobs that use secrets on **protected runners** (tags) that you control and on protected branches or tags; claims of unprotected branches are controlled by whoever can push one. Constrain grants to `ref_protected=true` (and `environment`).
- Never `echo` or `export` secrets or the id_token in a script; do not use `set -x`/`CI_DEBUG_TRACE` in these jobs (the trace shows variables). The template never prints the token and never puts it in argv.
- Artifacts, caches and the Terraform state outlive the job: keep values out of them (ephemeral resources, no data sources, no `plan.tfplan` artifact, restrict and encrypt the state).
- Pin includes to a tag or a protected ref; a changed template runs in every project that includes it.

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
