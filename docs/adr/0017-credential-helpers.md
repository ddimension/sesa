# ADR 0017: Credential helpers for docker and git

Status: accepted (C2)

## Context

Docker (and Podman, Buildah, Skopeo, Helm, oras, crane through the Docker config) and Git over HTTPS need registry or host credentials. Today they sit in plaintext (`~/.docker/config.json` as base64, `~/.git-credentials`) or an agent is tempted to run `docker login -p` or to put tokens into URLs, which exposes them in argv, shell history and logs. Both tools have a standard extension point, the credential helper: a program on `PATH` that prints the credential on stdout. That fits the sesa model: the value travels from `sesad` to the tool process and never to the agent or model.

## Decision

- **No new binary.** `sesa` dispatches on the file name in argv[0]: `docker-credential-sesa` and `git-credential-sesa` (also with `.exe`). `scripts/install.sh` creates both as symlinks to `sesa` in `~/bin`. For tests and setups without symlinks there are hidden subcommands `sesa credential-helper docker <action>` and `sesa credential-helper git <action>`.
- **The helper is a short-lived client on the normal agent socket.** It sends one request `helper_credential { helper, op, target, protocol?, path?, username?, secret?, import? }` and gets `Response::Helper { outcome, server, username?, secret?, item_name?, list[] }`. The value is written only to the helper's stdout pipe to docker/git, never to argv, logs or audit.
- **Protocol additions (additive, version stays 2).** New handshake auth `ClientAuth::Helper { helper }` giving the role `helper`, which may send ONLY `helper_credential`. Agents (token/key) may send the same request. New audit kind `credential_helper` (helper, op, target host, outcome, item name, agent; never values or paths with tokens). `PendingKind::Access` and `PickItem` get an optional `helper` block (helper, op, target, protocol, path, command, process chain) that approvers see.
- **Item resolution.** (1) Explicit entries in `config.toml` (`[[credential_helpers.docker]]` by `server`, `[[credential_helpers.git]]` by `host` and optional `path_prefix`) name the item, the username selector and the secret selector. (2) Otherwise URI matching ([ADR 0013](0013-uri-matching.md)): docker server -> `uri:https://<host[:port]>`, git -> `uri:<protocol>://host/path`; several matches use the existing PickItem flow, none means "not found". Docker Hub aliases (`index.docker.io`, `docker.io`, `registry-1.docker.io`, `https://index.docker.io/v1/`) are normalised to `index.docker.io`. (3) Default fields: username <- `username`, secret <- `password`. An identity token is expressed by the username `<token>`.
- **Attribution.** (a) A project pairing (`.sesa/agent.toml` walking up from the working directory, or `SESA_PROJECT`) or `SESA_TOKEN` / `SESA_TOKEN_FILE` / `SESA_AGENT` authenticates the helper as that agent. (b) Otherwise the daemon attributes by peer credentials and process chain like the ssh-agent ([ADR 0012](0012-ssh-agent.md)). (c) Otherwise the built-in pseudo agents `docker client` (agent type `docker-client`) and `git client` (`git-client`) are used: created on first use, no token or key (they cannot authenticate over IPC), lease refreshed per request.
- **Access is a normal request.** `AccessRequest` in mode `exec` (no reveal to the agent), mapping `USERNAME=<sel>,SECRET=<sel>`, reason `docker credential (<registry>)` / `git credential (<host>)`, command `docker-credential get <registry>` / `git-credential get <protocol>://<host>/<path>`. Because the command is set, the existing `command_pattern` grant binding works (e.g. `docker-credential get *.example.org`). Policy, leases, scope restriction, approvals, once-grants and lock state behave as for any request. The GUI suggests 8 h instead of `once`, because docker asks per image and layer pull.
- **`store`.** Creates an agent-created secret in the inbox ([ADR 0009](0009-agent-created-secrets-and-inbox.md)), origin `docker-login` or `git-credential` (login item with username, password, URI). `[credential_helpers] store = "inbox"` (default) or `"refuse"`. No duplicates: skipped when an inbox entry for the same registry and username exists, and when the credential equals what sesa itself just served (the daemon keeps hashes in memory for a limited time and never logs values; git calls `store` after each successful authentication, docker after `docker login`).
- **`erase`** never deletes anything in the vault; it is only audited.
- **`list`** (docker) prints `{}` by default; `[credential_helpers] list = "granted"` returns only registries for which the attributed caller has a live grant.
- **Protocol details.** Docker `get` without a credential prints exactly `credentials not found in native keychain` on stdout and exits 1 (docker reads that as "no credentials"); git `get` without a credential prints nothing and exits 0 so git tries the next helper. Only `protocol=https` is served for git; `http` only with `allow_http = true`. A locked account prints `sesa: account locked - run "sesa unlock"` on stderr and emits the `unlock_needed` event like the ssh-agent.
- **Setup commands.** `sesa docker setup|status|import` and `sesa git setup|status` configure the tools (atomic write with `.bak`, no overwrite of a different helper without `--force`). `sesa docker import` moves existing base64 `auths` entries into the inbox (origin `docker-config-import`).
- **Local only.** Helper requests over an ssh relay ([ADR 0016](0016-ssh-relay.md)) are not supported.

## Consequences

- Agents that run `docker pull/push` or `git clone/push` get credentials per approval or grant, with no value in argv, environment, logs or chat; the approver sees registry/host, item, fields and the process chain.
- Any process of the user can invoke the helper. The protection is the grant/approval model, not secrecy of the helper. Grants for the pseudo agents `docker client` / `git client` apply to every docker or git process of the user unless limited by command patterns or host binding.
- docker and git find the helper only through `PATH`; non-interactive agent shells often lack `~/bin`, which must be fixed by the user (git also accepts an absolute `!command` helper; docker does not).
- The `store` dedupe compares in-memory hashes of recently served values only; it is not an oracle for vault content.
- A request per layer pull means many approvals unless a duration grant exists; hence the 8 h suggestion.

## Alternatives considered

- **Separate binaries** (`docker-credential-sesa`, `git-credential-sesa` as own crates): more build and install artifacts and version skew with the daemon protocol; a symlink to `sesa` shares the client code and the version check.
- **A daemon-side socket per tool:** docker and git only know helper executables, not sockets; an extra socket would also need its own authentication and attribution.
- **Plaintext in the docker config or `~/.git-credentials`** (what `docker login` does by default): the secret sits unprotected on disk, readable by any process, outside approval and audit.
- **File-based credentials** (token files, `--password-stdin` from a file): the value is again at rest on disk and the agent can read it; the helper delivers it only on the pipe to the tool.
