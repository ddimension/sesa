# Agents in local containers (C1)

**Linux only.** On Windows containers are not detected, and WSL or Docker Desktop containers cannot reach the named pipes.

How an agent that runs in a container on the same machine as `sesad` (devcontainer, compose service, `docker run`, rootless podman) uses sesa. Design: [ADR 0031](../adr/0031-local-container-callers.md). For containers on other hosts see [remote-ssh.md](remote-ssh.md); for CI job containers see [gitlab-runner.md](gitlab-runner.md).

## What the daemon sees

The container id comes from the kernel (`/proc/<pid>/cgroup`). With `[containers] inspect = "auto"` (default) the daemon asks **your own** `docker`/`podman` CLI (`inspect`, 2 s timeout, cached 5 min) for name, image, image id, compose project/service, devcontainer folder and bind mounts. The approval window and `sesa approve` show a Container block; the audit log, `sesa log` and the activity page carry the same text. If the CLI is missing or fails, the block says "details unavailable" and only the host directory binding is available.

These details are chosen by whoever starts the container. They scope a grant, they do not protect it from other processes of the same user (see the [threat model](../security/threat-model.md#local-containers-c1-adr-0031)).

## Requirements

1. The container's process must run under **your uid**: `docker run --user $(id -u):$(id -g)`, podman `--userns=keep-id`, devcontainer `updateRemoteUserUID: true`. Another uid is refused: the daemon logs a warning, writes the audit event `container_uid_rejected` (once a minute per container) and drops the connection, so the client only sees "connection closed". Rootful docker with a container running as root is therefore refused.
2. The socket must be mounted. The mount can be read-only: connecting to a Unix socket works through a `ro` mount. A bind mount of the single socket file goes stale when `sesad` restarts (the container keeps the old inode); restart the container or mount the runtime directory instead (`--mount-dir`; it also exposes the other files in it, so prefer the single socket).
3. A `sesa` binary in the container: mount the static build (`<release>/latest/linux-x86_64-musl/sesa` or `~/.local/share/sesa/remote/linux-x86_64-musl/sesa`) read-only at `/usr/local/bin/sesa`.
4. `SESA_SOCKET=/run/sesa/sesad.sock` (or whatever path you mount to).
5. For the inspection the **daemon** needs a `docker`/`podman` it can run as your user (`DOCKER_HOST`, `PATH`); otherwise set `[containers] runtime_cli = "/usr/bin/docker"`.

`sesa integrate devcontainer` and `sesa integrate compose` print a snippet with all of this (they never write a file; `devcontainer.json` is JSONC and compose files are often generated). Use `--print` output as a starting point.

## Devcontainer

```bash
sesa integrate devcontainer
```

prints `mounts`, `containerEnv`, `remoteUser`/`updateRemoteUserUID` entries using `${localEnv:XDG_RUNTIME_DIR}`. Run commands with `sesa run --item ... -- cmd` in the container terminal (per command, not as `containerEnv` secrets: environment values are visible to every process of the container and to `docker inspect`).

## Compose

```bash
sesa integrate compose
```

prints a service fragment: `user: "${UID}:${GID}"`, the socket and binary as read-only volumes, `SESA_SOCKET`. Export `UID`/`GID` before `docker compose up` (`export UID GID=$(id -g)`; bash does not export `UID`).

## Podman rootless

Use `--userns=keep-id` so that the in-container uid equals your uid, and mount `$XDG_RUNTIME_DIR/sesa/sesad.sock`. The daemon uses `podman inspect`.

## Directories and path translation

Inside a container `/proc/<pid>/cwd` is a container path. The daemon maps it to the host path through the container's bind mounts (longest destination prefix) and uses the **host path** for `cwd_prefix`, projects and the pairing. The approval shows both (`/workspaces/shop -> /home/me/projects/shop`). A directory that no mount covers is shown as "container-internal" and matches no host `cwd_prefix`; `anchor_exe` is never matched for container callers.

## Binding grants to a container

The approval offers: this compose service, this devcontainer, this image (any tag). The first available is pre-checked; you can uncheck all. The binding is stored in the grant (`bindings.container`, mirror line `container:`) and in a new agent made by a pairing approval.

- `sesa approve ID --container-image GLOB --container-image-id ID --compose-project P --compose-service S --devcontainer-folder DIR`, same for `decide`, `grants add|duplicate|edit`; `grants edit --clear-container` removes it.
- All set fields must match; a field the daemon could not learn means no match; a caller outside a container never matches a bound grant.
- A grant **without** a container binding is also usable from containers (and from the host). Add a binding to restrict it.
- Image globs: `ghcr.io/acme/app` matches any tag, `ghcr.io/acme/app:1.2` only that tag; `image_id` pins the exact image content.

## The approver role

A connection from a container never gets the approver role, even with the same uid: it is refused with an audit event `approver_session_denied`. Approve in the GUI or in a host terminal. Consequence: `sesa approve` does not work inside a toolbox/distrobox container.

## Limits

- docker-in-docker and remote Docker contexts (`DOCKER_HOST=ssh://...`): not supported; the cgroup and mounts are read on the host that runs `sesad`.
- containerd/CRI-O (Kubernetes) have no CLI the daemon uses: id only.
- A second socket for other uids is an open option (ADR 0031), not built.
- Tested with Docker and rootless podman (`scripts/e2e-testenv.sh`).
