# sesa CI component

Runs a command with the fields of a vault item in its environment, through the sesa jobs socket of the runner host (no stored secret; the job proves itself with its `id_token`). Documentation: `docs/integration/gitlab-ci.md` in the sesa repository.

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

| Input | Default | Meaning |
| --- | --- | --- |
| `audience` | required | `aud` of the id_token; one of `audiences` of the hub's `[[oidc.issuer]]` |
| `item` | required | item name or id |
| `command` | required | shell command line (`$$VAR` for variables the command itself should expand) |
| `map` | `""` | space separated `ENV=field` pairs |
| `reason` | `""` | text in the approval |
| `job_name` | `sesa-run` | job name (use different names for several jobs) |
| `stage` | `deploy` | stage |
| `image` | `alpine:3` | job image (shell only) |
| `tags` | `[]` | runner tags |
| `socket_path` | `/run/sesa-jobs/agent.sock` | jobs socket in the container |
| `sesa_bin` | `sesa` | static sesa binary in the container |

Requires a runner host prepared with `sesa integrate gitlab-runner`. Publish: see the sesa documentation (own GitLab project, catalog resource, release tag).
