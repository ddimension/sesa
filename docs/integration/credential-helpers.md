# Credential helpers: docker and git (C2)

`docker`, `podman` and the other tools that read the Docker config, as well as `git` over HTTPS, can get their registry or host credentials straight from sesa. The value goes from `sesad` to the docker/git process through the helper's stdout and never to the AI agent or model, never into argv, never into logs or the audit. Every use is an access request: a live grant allows it, otherwise you see an approval that names the registry or host, the item, the fields and the process that asks. Decision: [ADR 0017](../adr/0017-credential-helpers.md); threat model: [threat-model.md](../security/threat-model.md#credential-helpers-c2-adr-0017).

## Binaries and how the tools find them

There is no extra program. `scripts/install.sh` creates the symlinks `~/bin/docker-credential-sesa` and `~/bin/git-credential-sesa` pointing to `sesa`, which dispatches on its own file name (also with `.exe`). Where symlinks are impossible (and in tests) use the hidden subcommands `sesa credential-helper docker <action>` and `sesa credential-helper git <action>`.

On Windows the MSI installs `git-credential-sesa.exe` and `docker-credential-sesa.exe` in `%ProgramFiles%\sesa`, which is on `PATH`.

**PATH requirement.** docker and git look up `docker-credential-sesa` / `git-credential-sesa` on the `PATH` of the docker/git process. Non-interactive agent shells often lack `~/bin`: put `~/bin` on the `PATH` for those shells (for example in `~/.zshenv` or `~/.bashrc` sections that non-interactive shells read, or in the agent's environment). git also accepts an absolute helper: `credential.helper = '!/home/user/bin/sesa credential-helper git'`. docker only supports `PATH` lookup.

### Docker

```bash
sesa docker setup --registry registry.example.org --registry ghcr.io   # credHelpers per registry
sesa docker setup --all                                                # credsStore "sesa" for every registry
sesa docker status                                                     # helpers, PATH check, number of plaintext auths
```

`setup` writes `credHelpers` entries (per registry) or `credsStore: "sesa"` (`--all`) into `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`) atomically with a `.bak` backup and keeps all other keys. It refuses to replace a different existing helper (`desktop`, `pass`, ...) without `--force`, warns when `docker-credential-sesa` is not on `PATH`, and supports `--dry-run` and `--json`. Equivalent manual configuration: On Windows the default file is `%USERPROFILE%\.docker\config.json`; Docker Desktop sets `credsStore: "desktop"`, so use `--force` or per-registry entries.

```json
{ "credHelpers": { "registry.example.org": "sesa" } }
```

(`"credsStore": "sesa"` applies to all registries.)

### Git

```bash
sesa git setup --global                       # credential.helper sesa
sesa git setup --host gitlab.example --local  # credential.https://gitlab.example.helper sesa
sesa git status
```

`setup` uses `git config` (so `GIT_CONFIG_GLOBAL` is respected); `--force` replaces an existing different setting. Only `protocol=https` is served; `http` only with `[credential_helpers] allow_http = true` (default false).

Git for Windows configures Git Credential Manager in its system configuration, and git asks it before sesa (not verified on Windows). To use only sesa, reset the list first:

```powershell
git config --global --add credential.helper ""
git config --global --add credential.helper sesa
```

## Per-project DOCKER_CONFIG

`sesa docker setup --config-dir .sesa/docker --registry registry.example.org` writes the configuration into a project directory. Set `DOCKER_CONFIG=<project>/.sesa/docker` in the agent's environment so that its docker uses only sesa and not your personal login. Do not commit that directory together with other `.sesa/` content.

## Podman, Buildah, Skopeo, Helm, oras, crane

- **Podman, Buildah, Skopeo:** read `${XDG_CONFIG_HOME:-~/.config}/containers/auth.json` (and the Docker config as a fallback). `sesa docker setup --podman --registry HOST` writes `credHelpers` there.
- **Helm (OCI registries), oras, crane:** use the Docker config (`$DOCKER_CONFIG/config.json`), so `sesa docker setup` covers them. Helm's `helm registry login` stores through the same helper.
- Each of these tools starts the helper per operation, so the approval and grant rules below are identical.

## Who is asking: attribution

1. A project pairing (`.sesa/agent.toml` walking up from the working directory, or `SESA_PROJECT`) or `SESA_TOKEN` / `SESA_TOKEN_FILE` / `SESA_AGENT`: the helper authenticates as that agent.
2. Otherwise the daemon attributes by peer credentials and process chain like for the ssh-agent: the registered agent whose binding matches.
3. Otherwise the built-in pseudo agents **`docker client`** (agent type `docker-client`) or **`git client`** (`git-client`) are used. They are created on first use, have no token or key (they cannot authenticate over IPC) and their lease is refreshed on every request, like `ssh client`.

Helper requests are local only; a helper started on a remote host through the ssh relay is not supported.

## Item resolution

1. **Explicit entries** in `config.toml` (see the reference below).
2. Otherwise **URI matching** ([ADR 0013](../adr/0013-uri-matching.md)): docker server -> `uri:https://<host[:port]>`, git -> `uri:<protocol>://host/path`. Several matches open the usual item picker for the approver; none means "not found". Docker Hub aliases (`index.docker.io`, `docker.io`, `registry-1.docker.io`, `https://index.docker.io/v1/`) are normalised to `index.docker.io`; the vault item needs a URI that matches `https://index.docker.io` (for example match type Host) or use an explicit entry.
3. **Default fields:** username <- `username`, secret <- `password`. A username given by git restricts matching to items with that username. If the mapping's username is `<token>` (identity token), that string is returned literally as the docker username.

## Grants, approvals and command patterns

A helper `get` is a normal access request: mode `exec`, mapping `USERNAME=<sel>,SECRET=<sel>`, reason `docker credential (<registry>)` or `git credential (<host>)`, command `docker-credential get <registry>` or `git-credential get <protocol>://<host>/<path>`. The approval window and `sesa approve` show the helper kind, registry/host, item, fields, process chain and agent. Policy, leases, `restrict_requests_to_scope`, once-grants and lock state work as for any request. The helper waits for approval like other clients (up to `[policy] approval_timeout_secs`).

docker asks per image and layer pull, so the GUI suggests 8 h rather than `once`. Bind a remembered grant with the command pattern:

```bash
sesa grants add --agent "docker client" --item "registry login" \
    --map USERNAME=username,SECRET=password --expires 8h \
    --command-pattern 'docker-credential get *.example.org'

sesa grants add --agent "git client" --item "gitlab token" \
    --map USERNAME=username,SECRET=password --expires 8h \
    --command-pattern 'git-credential get https://gitlab.example/group/*'
```

A grant for a pseudo agent applies to every docker (or git) process of the user; limit it with the command pattern and prefer a registered agent with a project binding for AI agents.

## store, erase, list, import

| Operation | Behaviour |
| --- | --- |
| `store` | Creates an agent-created secret in the INBOX ([ADR 0009](../adr/0009-agent-created-secrets-and-inbox.md)): login item with username, password and URI (registry host, or `protocol://host[/path]`); origin `docker-login` / `git-credential`. The entry is not usable before an approver places it. `[credential_helpers] store = "refuse"` exits 1 with a message. Skipped (unchanged) when an inbox entry for the same registry and username exists, or when the credential equals what sesa itself just served (git calls `store` after every successful authentication, docker after `docker login`). |
| `erase` | Never deletes anything in the vault; it is only audited and exits 0. |
| `list` (docker) | Prints `{}` by default. `list = "granted"` returns only registries for which the attributed caller has a live grant (server -> username). |

`sesa docker import [--dry-run]` moves existing base64 `auths` entries from `config.json` into the inbox (origin `docker-config-import`). Each entry is removed from `config.json` only after the inbox write succeeded; values are never printed. After placing the entries, run `sesa docker setup` so docker uses the helper. `sesa docker status` shows how many plaintext `auths` entries remain (no values).

## Exit codes and output

| Tool | `get` without credential | Failures |
| --- | --- | --- |
| docker | prints exactly `credentials not found in native keychain` on stdout, exit 1 (docker treats it as "no credentials") | one-line stderr message, exit 1 |
| git | prints nothing, exit 0 (git continues with the next helper or prompt) | non-zero exit with a one-line stderr message |

A locked account prints `sesa: account locked - run "sesa unlock"` on stderr and triggers the `unlock_needed` event (GUI start), like the ssh-agent. stderr never contains values.

## Configuration reference

```toml
[credential_helpers]
store = "inbox"        # or "refuse"
list = "empty"         # or "granted"
allow_http = false

[[credential_helpers.docker]]
server = "registry.gitlab.example"   # host[:port]; wildcard *.example.org (subdomains only)
item = "vw://..."                    # any item reference form (name, UUID, vw://..., uri:...)
username = "username"                # field selector, "literal:<value>", or "<token>" for identity tokens
secret = "password"                  # field selector, e.g. field:deploy_token

[[credential_helpers.git]]
host = "gitlab.example"
path_prefix = "group/"               # optional
item = "..."
username = "username"
secret = "password"
```

## Audit

Kind `credential_helper`: helper, op, target host, outcome (`found`, `not_found`, `stored`, `unchanged`, `erased`, `listed` or an error), item name and agent. Never values and never paths that could contain tokens.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| docker asks for a login / `credentials not found in native keychain` | No item matched: check the item's URI (Docker Hub needs one matching `https://index.docker.io`), the account is unlocked, the agent's search scope with `restrict_requests_to_scope`, or add an explicit `[[credential_helpers.docker]]` entry |
| `docker-credential-sesa: executable file not found in $PATH` / git ignores the helper | `~/bin` is not on the `PATH` of that process (typical for agent shells); fix the `PATH`, or for git use the absolute `!` form (Windows: `%ProgramFiles%\sesa`, open a new terminal) |
| `sesa: account locked - run "sesa unlock"` | Unlock the account (`sesa unlock`, GUI); the GUI is started and shows an unlock notice |
| The docker/git command hangs | It waits for the approval (up to `approval_timeout_secs`); open the GUI or `sesa approve`. On timeout the request is denied and docker/git fail with an error |
| The wrong item is used | Several items matched and the approver picked another; make the URI more specific or add an explicit entry. A username from git restricts matching to that username |
| `store` creates nothing | `store = "refuse"`, a duplicate inbox entry exists, or the credential equals what sesa just served |
| Setup refuses to write | A different helper (`desktop`, `pass`, ...) is configured: use `--force` after checking `sesa docker status` |

## Security notes

- Any process of your user can invoke the helper. The protection is the grant/approval model and the process chain shown to the approver, not secrecy of the helper.
- The value travels only on the pipe from the helper to docker/git. Never use `docker login -p` or `--password` and never put tokens into URLs (`https://user:token@host`): both expose them in argv, history, logs and the model's context.
- Grants for the pseudo agents `docker client` / `git client` apply to every docker/git process of the user unless limited by command patterns or host binding.
- Inbox entries from `store` and `docker import` are agent-created secrets: not usable before an approver places them ([ADR 0009](../adr/0009-agent-created-secrets-and-inbox.md)).
- `erase` never deletes anything in the vault.
- The `store` dedupe compares in-memory hashes of what was served (kept for a limited time). A re-store of served credentials creates no inbox entry; because only recently served values are compared, it is not an oracle for vault content.
- Helpers are local only (no ssh relay). See also [agent-rules.md](agent-rules.md#docker-and-git-credential-helpers-c2).
