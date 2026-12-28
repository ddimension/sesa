# Terraform / OpenTofu

Checked with **OpenTofu 1.13.11** and the **hashicorp/vault provider 5.14.0** against the real daemon (init, plan, apply, ephemeral resource, data source) and in the e2e section `e2e_vault_tofu` (`scripts/e2e-testenv.sh`). Terraform itself: expected to behave the same (same provider), not run here.

```bash
sesa integrate terraform --dir infra/   # writes sesa_vault.tf, asks before changing anything (--yes: headless, --print: only show)
sesa run --vault-tcp -- tofu plan      # or terraform (implies --vault)
```

## The provider cannot use the Unix socket

On Windows the socket is a named pipe and `sesa run --vault` behaves like `--vault-tcp` (not tested with Terraform on Windows).

The `vault` provider fails with `unix://` addresses (`failed to configure Vault API: attempting to specify unix:// address with non-transport transport`; the provider wraps the HTTP transport, the Vault Go client refuses `unix://` on a wrapped one). Checked with provider 4.8.0, 5.0.0 and 5.14.0, in the data source and in the ephemeral resource. sesa cannot fix this on the server side, and a permanent TCP listener would let every local process connect anonymously. So `sesa run --vault-tcp` starts an **ephemeral loopback bridge**: the `sesa run` process listens on `127.0.0.1:<random port>` for as long as the command runs, copies the bytes to the Vault API Unix socket (on a relay host to the relay's socket) and sets `VAULT_ADDR=http://127.0.0.1:<port>` and `VAULT_TOKEN` for that command only. When the command ends the bridge closes and the token is revoked. No `[vault_api] tcp` setting is needed.

The token is still required on every request: another local user who finds the port gets `403`. The daemon sees the `sesa run` process (Unix peer credentials), so the approval shows the `sesa run` process chain (not "tcp ... (process unknown)"); the first read of an item needs an approval, a grant covers later runs.

## The managed file

`sesa integrate terraform` writes `sesa_vault.tf` (no `address`: the provider reads `VAULT_ADDR`):

```hcl
terraform {
  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "~> 5.14"
    }
  }
}

provider "vault" {
  skip_child_token = true # sesa does not create child tokens
}
```

plus commented examples. `skip_child_token = true` is required: without it the provider calls `POST auth/token/create`, which sesa refuses (403). `skip_tls_verify` is not needed (plain HTTP on loopback). The file shows a diff, is idempotent, refuses a foreign file of the same name, and in a git repository adds `.sesa/` and `*.vault-token` to `.gitignore`. On a relay host `sesa run` bridges to the relay's socket (`[relay] vault_api = true`).

## What the provider calls

Per run and per read: `GET /v1/auth/token/lookup-self` (token check, with `skip_child_token`) and `GET /v1/sesa/data/<path>` (the secret). Nothing else: no mount detection (`sys/internal/ui/mounts`), no `sys/health`, no token creation, no renew. The ephemeral resource reads twice per `plan` + `apply` (once in each), the data source once per refresh; the first read opens the approval. Every endpoint the provider needs exists in sesa.

## Read secrets without putting them into the state

Ephemeral resources keep the value out of plan and state (OpenTofu 1.11 or newer, Terraform 1.10 or newer; provider 5.x has `ephemeral "vault_kv_secret_v2"`):

```hcl
ephemeral "vault_kv_secret_v2" "db" {
  mount = "sesa"
  name  = "home/alice/personal/db-admin"
}
# use: ephemeral.vault_kv_secret_v2.db.data["password"]
# allowed only in provider configurations, write-only arguments, provisioner/connection blocks
```

Checked against the real daemon: the value reached a `local-exec` provisioner (environment variable) and was absent from stdout, stderr and the state file. The e2e proof compares a sha256 inside the provisioner and prints only `proof-ok`.

The classic `data "vault_kv_secret_v2"` works (deprecated in the provider) but **stores the value in the state in plain text** (checked against the real daemon: the dummy value is in `terraform.tfstate`). Encrypt and restrict the state, or avoid it.

## Notes

- The first read of an item asks for an approval; a grant covers later runs.
- `sesa run --vault`/`--vault-tcp` does not mask output. Terraform hides `sensitive` values in its output, but a value used in a resource argument can appear in logs or diffs of other tools.
- Child tokens are refused (`skip_child_token = true` is required).
- Provider plugin download needs the registry; keep a plugin cache (`TF_PLUGIN_CACHE_DIR`) outside the project.
