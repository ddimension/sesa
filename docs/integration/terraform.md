# Terraform

```bash
sesa integrate terraform --dir infra/   # writes sesa_vault.tf, asks before changing anything (--yes: headless, --print: only show)
sesa run --vault -- terraform plan
```
`sesa integrate terraform` writes a managed file `sesa_vault.tf` with the `vault` provider:
```hcl
provider "vault" {
  address          = "unix:///run/user/1000/sesa/vault.sock"
  skip_child_token = true
}
```
The token comes from `VAULT_TOKEN`, which `sesa run --vault` sets for that command only (it is revoked afterwards). The command shows a diff, is idempotent, refuses a foreign file of the same name, and in a git repository adds `.sesa/` and `*.vault-token` to `.gitignore`. On a relay host it uses the relay's socket. Prerequisites: [Vault API](vault-api.md) enabled.

## Read secrets without putting them into the state
Data sources store values in the Terraform state (plain text in the state file and in the backend). Prefer ephemeral resources, which keep the value out of plan and state (Terraform 1.10 or newer and a `vault` provider version that has the ephemeral `vault_kv_secret_v2` resource; check the provider changelog, not verified here):
```hcl
ephemeral "vault_kv_secret_v2" "db" {
  mount = "sesa"
  name  = "home/alice/personal/db-admin"
}
# use: ephemeral.vault_kv_secret_v2.db.data["password"]  (only in provider configs, write-only arguments, provisioners)
```
The classic form `data "vault_kv_secret_v2"` works too but puts the value into the state: encrypt and restrict the state, or avoid it.

## Notes
- The first read of an item asks for an approval; a grant covers later runs. The approval shows the Terraform process chain.
- `sesa run --vault` does not mask output. Terraform hides `sensitive` values in its output, but a value used in a resource argument can appear in logs or diffs of other tools.
- `unix://` with the Terraform `vault` provider is expected to work (Go client) but is NOT verified in sesa's test environment; if it fails, use `tcp = "127.0.0.1:8200"` and `address = "http://127.0.0.1:8200"` (explicit opt-in with warning, see the Vault API guide).
- Child tokens are refused (`skip_child_token = true` is required).
