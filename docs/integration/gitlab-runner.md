# GitLab runner hosts as gateways (H4b)

**Linux only.** `sesa integrate gitlab-runner` reports an error on Windows.

How a GitLab runner host with the **docker executor** (no Kubernetes) gets secrets from the hub without any stored credential: the runner host runs `sesad --relay` as a **gateway**, job containers reach it through a dedicated **jobs socket**, jobs prove themselves with their `id_token`, a remote approver decides. Design and the research behind it: [ADR 0030](../adr/0030-gitlab-runner-gateways.md). Related: [hub](hub.md), [GitLab CI and OIDC](gitlab-ci.md), [Vault API](vault-api.md), [Terraform](terraform.md).

```text
 runner host                                              hub (no inbound port)
 ┌───────────────────────────────────────────────────┐    ┌────────────────────┐
 │ gitlab-runner (user gitlab-runner)                │    │ sesad --hub        │
 │   pattern B: secrets: vault: ──► jobs vault.sock ─┼─┐  │ [[oidc.issuer]]    │
 │ job container (any uid, group_add)                │ │  │ grants, approvals  │
 │   pattern A: sesa run --oidc-token-env ──┐        │ │  └─────────▲──────────┘
 │ /run/sesa-jobs/  (own directory, ro mount)       │ │            │ ssh -N -R (hub connects out)
 │   agent.sock, vault.sock (OIDC identities only)  │ │  ┌─────────┴──────────┐
 │ sesad --relay (user sesa) ◄──────────────────────┴─┘  │ forward socket     │
 └───────────────────────────────────────────────────┘    └────────────────────┘
```

## Which pattern

| | A: `sesa run` in the job | B: GitLab `secrets: vault:` |
| --- | --- | --- |
| GitLab tier | **every tier** (`id_tokens` are in Free) | **Premium or Ultimate** (`secrets:` keyword) |
| Who reads from sesa | the job container (static `sesa` binary mounted from the host) | the **runner process on the host**, before the container starts |
| Socket | jobs agent socket (and jobs Vault socket for Terraform) | jobs Vault API socket, `VAULT_SERVER_URL=unix://...` (no TCP) |
| Values | only in the environment of the command (masked output) | job variables (masked in the log, visible to every script of the job) |
| Needs in the job image | nothing (binary is mounted) | nothing |

Pattern A is the recommended one: the value reaches only the command that needs it and sesa masks its output. Pattern B is how GitLab's own feature works; use it when you want `secrets:` in the YAML.

## 1. Hub and gateway

As in [hub.md](hub.md): hub with `[vault_api] enabled = true`, the gateway added (`sesa hub gateway add runner-1 --ssh sesa@runner-1.example.org`, `sesa config accept`), the relay installed on the runner host (`sesa remote add` from a desktop, or a package) and paired (`sesa relay pair` on the host, approve on the hub). On the hub trust GitLab: `[[oidc.issuer]]` with `audiences = ["sesa"]` ([gitlab-ci.md](gitlab-ci.md#1-trust-gitlab-on-the-hub)). Run the relay as a **dedicated user** (not `gitlab-runner`, not root): `sesa` in the examples.

## 2. The jobs sockets (on the runner host, in the relay's `config.toml`)

```toml
[relay]
host = "runner-1"
vault_api = true                                  # the normal Vault socket, for admins of the host
jobs_socket = "/run/sesa-jobs/agent.sock"         # pattern A (and the control channel of `sesa run --vault` in jobs)
jobs_vault_socket = "/run/sesa-jobs/vault.sock"   # Terraform in jobs, and pattern B
jobs_socket_group = "sesa-jobs"                   # name or numeric gid; the relay user must be a member
jobs_socket_mode = "0660"                         # 0600, 0660 (default) or 0666
```

```bash
sudo groupadd --system sesa-jobs && sudo usermod -aG sesa-jobs sesa       # relay user
sudo usermod -aG sesa-jobs gitlab-runner                                  # pattern B only: the runner process connects
sudo install -d -m 0755 /opt/sesa/bin && sudo install -m 0755 sesa /opt/sesa/bin/sesa   # the STATIC build (linux-x86_64-musl)
```

Restart the relay (`systemctl --user restart sesad-relay`, or any `sesa` command autostarts it). It creates `/run/sesa-jobs` itself (mode 0750, group `sesa-jobs`); with a systemd unit use `RuntimeDirectory=sesa-jobs`, `RuntimeDirectoryMode=0750` and the group. Rules:

- The jobs sockets must be in **their own directory**: that directory is mounted into the job containers; the relay refuses to open them next to its normal sockets.
- `jobs_socket_group` needs the relay user as a member (the relay applies it with `chown`); if the group is missing or cannot be applied, the jobs sockets stay closed and the log says why (the relay keeps running).
- `jobs_socket_mode = "0666"` lets every local user connect. That is acceptable (only valid OIDC job tokens work on these sockets, nothing else is accepted: no bearer token, no key, no approver) but prefer a group.
- The settings are guarded and relay-only (`sesa config accept` on the host).

What the jobs sockets accept: **only** a hello with an OIDC job token (`sesa run --oidc-token-env`, `sesa mcp --oidc-token-env`, `ClientAuth::Oidc`) on the agent socket, and on the Vault socket only tokens obtained by an OIDC login (`auth/jwt/login`, or `sesa vault token`/`sesa run --vault` of a workload). A bearer token, an Ed25519 key, a pairing request or the approver role is refused by the relay ("this socket accepts CI job tokens only") **and** by the hub; a token of a normal agent of this gateway is refused (403) on the jobs Vault socket. So a job container never acts as one of the host account's agents or as an approver.

## 3. `sesa integrate gitlab-runner`

On the runner host:

```bash
sesa integrate gitlab-runner --print                    # only the .gitlab-ci.yml snippets
sesa integrate gitlab-runner                            # check, show the diff, ask
sudo sesa integrate gitlab-runner --yes                 # apply (the file is usually root-owned)
```

Options: `--config FILE` (default `/etc/gitlab-runner/config.toml`), `--runner NAME` (default: every runner with `executor = "docker"`), `--print`, `--yes`, `--jobs-dir DIR`, `--jobs-socket-name`, `--jobs-vault-socket-name`, `--jobs-group GROUP|GID`, `--sesa-bin FILE` (default `/opt/sesa/bin/sesa`), `--audience` (default `sesa`), `--issuer` (default `gitlab`). Without `--jobs-dir` the paths come from the relay's `[relay]` section (as root that file is not yours: when `sudo` is needed the command prints the full `sudo sesa integrate gitlab-runner --config ... --jobs-dir ... --yes` line with every value resolved).

It checks the relay (running, paired, a live upstream, the jobs socket; the issuer on the hub cannot be checked from here) and changes, for each docker runner:

```toml
[[runners]]
  name = "docker-1"
  environment = ["SESA_SOCKET=/run/sesa-jobs/agent.sock", "SESA_VAULT_SOCKET=/run/sesa-jobs/vault.sock"]
  [runners.docker]
    volumes = ["/cache", "/run/sesa-jobs:/run/sesa-jobs:ro", "/opt/sesa/bin/sesa:/usr/local/bin/sesa:ro"]
    group_add = ["990"]        # numeric gid of sesa-jobs
```

Comments and everything else stay; the file is backed up (`config.toml.sesa-backup-<time>`), replaced atomically and keeps its mode and owner; a second run changes nothing. A conflicting entry (the container path already mounted from elsewhere, another `SESA_SOCKET`) leaves that runner untouched and is reported; a volume that is not read-only is kept but warned about (a read-write mount would let a container replace sockets or the binary). The runner is **not restarted**: it re-reads `config.toml` every few seconds (`sudo gitlab-runner restart` forces it). Shell and other executors are skipped.

## 4. Pattern A in `.gitlab-ci.yml`

The [CI template and component](gitlab-ci.md#ci-template-and-component-h3) provide these jobs ready-made (`include:` and `extends: .sesa-run`); the plain snippets:

```yaml
deploy:
  id_tokens:
    SESA_ID_TOKEN:
      aud: sesa
  script:
    - sesa run --oidc-token-env SESA_ID_TOKEN --item "switch-admin" --map SW_PASS=password -- ./deploy.sh
```

The first run of a project asks for the **workload pairing** on the hub, then the access; the approval shows the claims (`project_path`, `ref`, `ref_protected`, `environment`, `pipeline_source`, `user_login`, ...), the gateway host and, when the kernel tells, the container id and "via the jobs socket". Approve with constraints (`ref_protected=true`, `environment=prod`), then later jobs run without a question ([gitlab-ci.md](gitlab-ci.md#4-approval-and-constraints)).

Terraform/OpenTofu in a job (the provider cannot use a Unix socket; `sesa run` opens an ephemeral loopback bridge that lives as long as the command):

```yaml
plan:
  id_tokens:
    SESA_ID_TOKEN:
      aud: sesa
  script:
    - sesa run --oidc-token-env SESA_ID_TOKEN --vault-tcp -- tofu plan
```

`SESA_VAULT_SOCKET` (set by the integration) tells the job where the jobs Vault socket is. Set `VAULT_CLIENT_TIMEOUT` yourself in tools that are not started by `sesa run --vault` (it sets 300 s).

## 5. Pattern B: `secrets: vault:` (GitLab Premium/Ultimate)

Verified from the gitlab-runner source (v19.4.6): the **runner process on the host** logs in (`POST /v1/auth/<VAULT_AUTH_PATH>/login` with `{"jwt","role"}`) and reads (`GET /v1/<engine>/data/<path>`) before the job container exists, and the client accepts `unix://`. Nothing else is called. Set as CI/CD variables (project/group settings or `variables:`):

| Variable | Value |
| --- | --- |
| `VAULT_SERVER_URL` | `unix:///run/sesa-jobs/vault.sock` (the **host** path of the jobs Vault socket) |
| `VAULT_AUTH_ROLE` | the name of the `[[oidc.issuer]]` (`gitlab`); may be omitted when the hub has exactly one issuer |
| `VAULT_AUTH_PATH` | omit (default `jwt` is accepted) |

```yaml
read-secret:
  id_tokens:
    VAULT_ID_TOKEN:
      aud: sesa
  secrets:
    DEPLOY_PASSWORD:
      # <instance>/<account>/personal/<item name>/<field>@sesa -> sesa/data/<instance>/<account>/personal/<item name>
      vault: vw-main/alice/personal/switch-admin/password@sesa
      token: $VAULT_ID_TOKEN
      file: false          # default is a file variable
  script:
    - ./deploy.sh          # $DEPLOY_PASSWORD
```

Notes: the runner user must be able to connect (group `sesa-jobs` or mode 0666); the first approval can take longer than the client's 60 s default, so set `VAULT_CLIENT_TIMEOUT=300` in the runner's service environment (a systemd drop-in), or let pattern A pair the identity first; the approval names the runner process (not a container) and the job's claims; paths follow [vault-api.md](vault-api.md) (`id/<secret_id>` addresses an item by its stable id; how GitLab treats spaces in the `vault:` shorthand was not tested, use the long form with `engine:`, `path:`, `field:` if in doubt).

## 6. Security notes

- **Shared runners.** Every job of every project on the host reaches the same jobs socket. What separates them is the OIDC token (it names the project) and the claim constraints of the grants. Keep `project_path`, `ref_protected` and `environment` constraints; use `confirm_each_use` for production items. A job sees only its own token; a leaked token lives until its `exp` and only works for matching grants.
- **Protected branches, tags and runners.** Run jobs that use secrets on protected branches/tags and on runners you control (protected runners and runner tags keep other projects' jobs off them). `ref_protected=true` in the constraints is what makes a feature branch ask again; a job on an unprotected branch gets an approval that shows `ref_protected=false`, never a silent denial.
- **Socket permissions.** The jobs directory is mounted read-only; a read-write mount lets a container with `CAP_DAC_OVERRIDE` delete sockets or put a fake socket in the directory. The sockets accept connections from every uid in the group (or everyone with 0666) by design; the protection is the token, checked by the hub. Do not add job containers to groups that grant more (docker, the relay user's group).
- **What the relay user can do.** Anyone who is the relay user (or root) on the host can read what passes through it; the host is part of the trust base ([threat model](../security/threat-model.md)). Do not run the relay as `gitlab-runner` (job containers that escape would be the relay user), and do not give the jobs group to anything else.
- **Process information.** The relay reads `/proc/<pid>` of the connecting job process: the command line and the parent chain are shown; the executable path and working directory of container processes are usually unreadable for an unprivileged relay user; the container id comes from `/proc/<pid>/cgroup` (no docker socket is used, so the image name is not shown). All of it is reported by the relay and unverified.
- **Not verified:** a real gitlab-runner, a real docker executor and GitLab server (see the [ADR](../adr/0030-gitlab-runner-gateways.md)); the e2e test emulates the job container with a process of another uid and the runner with `curl`.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `this socket accepts CI job tokens only` | the job used `--token-file`/`--agent` against the jobs socket; use `--oidc-token-env` |
| `connect: permission denied` on the jobs socket | the container has no `group_add` of the socket group, or the directory is not mounted (`sesa integrate gitlab-runner`), or mode 0660 without the group |
| `no upstream` / `unavailable` | the hub's tunnel is down (`sesa hub status` on the hub), or the relay is not paired |
| the job hangs at the start | the first approval is pending on the hub (remote approvers' GUI, `sesa --hub NAME approve`); Vault clients may time out after 60 s (`VAULT_CLIENT_TIMEOUT`) |
| `jobs sockets stay closed` in the relay log | `jobs_socket_group` unknown or the relay user is not a member; the jobs socket was configured next to the normal sockets |
| pattern B: `permission denied` / `403` | the runner user is not in the socket group; the role (`VAULT_AUTH_ROLE`) is not an issuer name; the audience of the token is not one of the issuer's |
