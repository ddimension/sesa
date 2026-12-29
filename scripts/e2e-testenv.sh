#!/usr/bin/env bash
# End-to-end test of sesad (real SDK backend) + sesa + MCP against the local test environment
# (testenv/up.sh, seeded). Dummy data only. Prints PASS/FAIL per step, exits non-zero on failure.
#
# Usage: scripts/e2e-testenv.sh            (build + run inside one hostnet container)
#   SESA_E2E_CONTAINERS=0       skip the local-container phase (C1; runs a test sesad on the host and real docker containers)
#   SESA_E2E_ONLY_CONTAINERS=1  run only that phase
#   SESA_PROFILE=debug|release  binaries to use (default debug; release needs scripts/build.sh --release
#                               output in the cache target dir, built here if missing)
# The binaries are mounted read-only into a debian:trixie-slim container on the host network;
# state, config, socket and tokens live in a temp dir inside the container.
# The container installs openssh-client + sshpass (apt, inside the throwaway container only);
# without network access the sshpass section is skipped.
# The test Vaultwarden has a raised login rate limit (testenv/compose.yaml LOGIN_RATELIMIT_*): no
# waiting between runs is needed.
set -uo pipefail

# ---------------- local containers (C1, ADR 0031), runs on the host ----------------
# A TEST sesad (--mock, throwaway state, never the user's daemon) runs on the host, real docker
# containers (debian:trixie-slim, our glibc binaries mounted read-only) connect to its socket as the
# same uid (--user $(id -u):$(id -g)). The daemon inspects them with the real `docker` CLI. Dummy data only.
# Checks: container block (id, image, compose labels) in the pending request, cwd translation through a
# bind mount, a container-bound grant (compose service) covers the same service and not another one or
# the host, a container-internal directory matches no host project, the uid rule (a root container is
# refused and audited) and the approver role is refused from a container.
e2e_containers_host() {
  local PASS=0 FAIL=0 SKIP=0
  cpass() { echo "PASS  containers: $*"; PASS=$((PASS + 1)); }
  cfail() { echo "FAIL  containers: $*"; FAIL=$((FAIL + 1)); }
  cskip() { echo "SKIP  containers: $*"; SKIP=$((SKIP + 1)); }
  cdone() { echo "containers: PASS $PASS FAIL $FAIL SKIP $SKIP"; [ "$FAIL" -eq 0 ]; }
  cchk() { local n="$1"; shift; if "$@"; then cpass "$n"; else cfail "$n"; fi; }
  if [ "${SESA_E2E_CONTAINERS:-1}" = 0 ]; then cskip "disabled (SESA_E2E_CONTAINERS=0)"; cdone; return; fi
  if ! docker info >/dev/null 2>&1 || ! docker image inspect debian:trixie-slim >/dev/null 2>&1; then
    cskip "docker or podman, or the debian:trixie-slim image, is not available"; cdone; return
  fi
  local BIN="$CARGO_TARGET_DIR/$PROFILE" W P
  [ -x "$BIN/sesa" ] && [ -x "$BIN/sesad" ] || { cskip "binaries missing in $BIN"; cdone; return; }
  # daemons of an earlier, interrupted run of this phase (only this phase's own socket pattern)
  pkill -u "$(id -u)" -f "sesad --mock --foreground --socket ${TMPDIR:-/tmp}/sesa-e2e-ct\." 2>/dev/null || true
  W="$(mktemp -d "${TMPDIR:-/tmp}/sesa-e2e-ct.XXXXXX")"; chmod 700 "$W"
  mkdir -p "$W/config/sesa" "$W/state" "$W/run" "$W/home" "$W/proj"; chmod 700 "$W/run"
  P="$(cd "$W/proj" && pwd -P)"
  local PIDS="" SESA="$BIN/sesa" SESAD="$BIN/sesad"
  # podman finds its images and containers through HOME and XDG_*, which are redirected below.
  if [ "${SESA_CONTAINER_ENGINE:-}" = podman ]; then
    local podman v; podman="$(command -v podman)"
    mkdir -p "$W/bin"
    { echo '#!/bin/bash'
      for v in HOME XDG_RUNTIME_DIR XDG_CONFIG_HOME XDG_STATE_HOME; do
        if [ -n "${!v:-}" ]; then printf 'export %s=%q\n' "$v" "${!v}"; else echo "unset $v"; fi
      done
      printf 'exec %q "$@"\n' "$podman"; } >"$W/bin/podman"
    chmod 755 "$W/bin/podman"; export PATH="$W/bin:$PATH"
  fi
  # the test daemon's environment (this phase runs at the very end of the script, nothing else follows)
  export XDG_CONFIG_HOME="$W/config" XDG_STATE_HOME="$W/state" XDG_RUNTIME_DIR="$W/run" HOME="$W/home" \
    SESA_SOCKET="$W/run/sesad.sock" SESA_STATE_DIR="$W/state/sesa" SESA_NO_AUTOSTART=1 SESA_KEYRING=off
  unset SESA_AGENT SESA_TOKEN SESA_TOKEN_FILE
  ct_env() { "$@"; }
  ct_cleanup() {
    docker rm -f $(docker ps -aq --filter 'name=^sesa-e2e-ct-') >/dev/null 2>&1 || true
    [ -n "$PIDS" ] && kill $PIDS 2>/dev/null && wait $PIDS 2>/dev/null
    if [ -n "${SESA_E2E_KEEP:-}" ]; then echo "kept $W"; else rm -rf "$W"; fi
  }
  cat >"$W/config/sesa/config.toml" <<TOML
[[instance]]
id = "mock"
url = "https://mock.invalid"

[[account]]
id = "mock"
instance = "mock"
email = "mock@example.invalid"
auth = "password"
default = true

[approver]
cli_presence = "off"

[containers]
inspect = "auto"
TOML
  chmod 600 "$W/config/sesa/config.toml"
  # started directly (not through ct_env): $! must be the daemon itself, not a subshell
  "$SESAD" --mock --foreground --socket "$W/run/sesad.sock" >"$W/sesad.log" 2>&1 &
  PIDS="$!"
  trap 'ct_cleanup; exit 130' INT TERM
  local i up=0
  for i in $(seq 100); do ct_env "$SESA" status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  if [ "$up" = 0 ]; then cfail "test sesad did not start"; tail -5 "$W/sesad.log"; ct_cleanup; cdone; return; fi
  cpass "test sesad (mock backend) started"
  printf 'mock-master-password\n' | ct_env "$SESA" login mock --password-stdin >/dev/null 2>&1 \
    && cpass "mock account unlocked" || cfail "mock account login"
  # first pending request id (waits up to 30 s); prints the compact JSON of `pending --json` to $W/pending.json
  ct_pending() {
    local n
    for n in $(seq 300); do
      ct_env "$SESA" pending --json 2>/dev/null | tr -d ' \n' >"$W/pending.json"
      id="$(grep -o '"id":"[^"]*"' "$W/pending.json" | head -1 | cut -d'"' -f4)"
      [ -n "$id" ] && { echo "$id"; return 0; }
      sleep 0.1
    done
    return 1
  }
  # pair the agent from the host directory (project = $P)
  ( cd "$P" && ct_env "$SESA" pair --name ct-agent >"$W/pair.out" 2>&1 ) &
  local pp=$!
  local pid; pid="$(ct_pending)" && ct_env "$SESA" decide "$pid" --approve >/dev/null 2>&1
  wait "$pp" && cpass "agent paired from the host directory" || { cfail "pairing"; cat "$W/pair.out"; }
  ct_run() { # NAME [docker options...] -- sesa args...   (runs a container as the same uid unless --user is given)
    local name="$1"; shift
    local opts=()
    while [ "$#" -gt 0 ] && [ "$1" != -- ]; do opts+=("$1"); shift; done
    shift
    docker run --rm --name "sesa-e2e-ct-$name" "${opts[@]}" \
      -v "$W/run:/run/sesa" -v "$BIN:/t:ro" -v "$W/config:/cfg:ro" \
      -e SESA_SOCKET=/run/sesa/sesad.sock -e XDG_CONFIG_HOME=/cfg -e HOME=/tmp -e SESA_NO_AUTOSTART=1 -e SESA_KEYRING=off \
      debian:trixie-slim /t/sesa "$@"
  }
  local ME="--user $(id -u):$(id -g)" ARGS
  ARGS=(run --item demo-login --map CT_USER=username --reason e2e-container -- sh -c 'echo user=$CT_USER')
  # 1. a request from a compose-labelled container: block, translation, binding
  timeout 90 docker run --rm --name sesa-e2e-ct-a $ME -w /work -e SESA_AGENT=ct-agent \
    --label com.docker.compose.project=shop --label com.docker.compose.service=web \
    -v "$W/run:/run/sesa" -v "$BIN:/t:ro" -v "$W/config:/cfg:ro" -v "$P:/work" \
    -e SESA_SOCKET=/run/sesa/sesad.sock -e XDG_CONFIG_HOME=/cfg -e HOME=/tmp -e SESA_NO_AUTOSTART=1 -e SESA_KEYRING=off \
    debian:trixie-slim /t/sesa "${ARGS[@]}" >"$W/a.out" 2>"$W/a.err" &
  local ap=$! id
  if id="$(ct_pending)"; then
    local cid; cid="$(docker inspect -f '{{.Id}}' sesa-e2e-ct-a 2>/dev/null | cut -c1-12)"
    cchk "pending request names the container id" grep -q "\"id\":\"$cid\"" "$W/pending.json"
    cchk "pending request names the image" grep -Eq '"image":"(docker\.io/library/)?debian:trixie-slim"' "$W/pending.json"
    cchk "pending request names the compose project and service" bash -c "grep -q '\"compose_project\":\"shop\"' '$W/pending.json' && grep -q '\"compose_service\":\"web\"' '$W/pending.json'"
    cat "$W/pending.json" >"$W/pending-a.json"
    cchk "container cwd /work is translated to the host directory" bash -c "grep -q '\"cwd\":\"$P\"' '$W/pending.json' && grep -q '\"cwd_inside\":\"/work\"' '$W/pending.json'"
    cchk "approve with a compose binding" ct_env "$SESA" decide "$id" --approve --duration 1h --compose-project shop --compose-service web
  else
    cfail "no pending request from the container"; cat "$W/a.err"
  fi
  wait "$ap" && cpass "container run: exit 0 after the approval" || { cfail "container run failed"; cat "$W/a.err"; }
  cchk "the output is masked (no dummy value)" bash -c "! grep -q 'demo-user' '$W/a.out' '$W/a.err'"
  cchk "grants list shows the container binding" bash -c "'$SESA' grants 2>/dev/null | grep -q 'shop'"
  # 2. another container of the same compose service: covered, no new approval
  timeout 60 docker run --rm --name sesa-e2e-ct-b $ME -w /work -e SESA_AGENT=ct-agent \
    --label com.docker.compose.project=shop --label com.docker.compose.service=web \
    -v "$W/run:/run/sesa" -v "$BIN:/t:ro" -v "$W/config:/cfg:ro" -v "$P:/work" \
    -e SESA_SOCKET=/run/sesa/sesad.sock -e XDG_CONFIG_HOME=/cfg -e HOME=/tmp -e SESA_NO_AUTOSTART=1 -e SESA_KEYRING=off \
    debian:trixie-slim /t/sesa "${ARGS[@]}" >"$W/b.out" 2>"$W/b.err"
  local brc=$?
  cchk "same compose service: covered by the grant (exit 0, nothing pending)" bash -c "[ $brc -eq 0 ] && ! '$SESA' pending --json 2>/dev/null | grep -q '\"id\"'"
  # 3. another service: not covered -> approval -> deny
  timeout 60 docker run --rm --name sesa-e2e-ct-c $ME -w /work -e SESA_AGENT=ct-agent \
    --label com.docker.compose.project=shop --label com.docker.compose.service=db \
    -v "$W/run:/run/sesa" -v "$BIN:/t:ro" -v "$W/config:/cfg:ro" -v "$P:/work" \
    -e SESA_SOCKET=/run/sesa/sesad.sock -e XDG_CONFIG_HOME=/cfg -e HOME=/tmp -e SESA_NO_AUTOSTART=1 -e SESA_KEYRING=off \
    debian:trixie-slim /t/sesa "${ARGS[@]}" >"$W/c.out" 2>"$W/c.err" &
  local cp=$!
  if id="$(ct_pending)"; then
    cpass "another compose service is not covered: a new approval is requested"
    ct_env "$SESA" decide "$id" --deny >/dev/null 2>&1
  else
    cfail "another compose service: no approval requested"
  fi
  wait "$cp" && cfail "denied run exited 0" || cpass "denied run fails"
  # 4. the host caller: the container-bound grant does not cover it
  ( cd "$P" && SESA_AGENT=ct-agent timeout 60 "$SESA" "${ARGS[@]}" >"$W/h.out" 2>"$W/h.err" ) &
  local hp=$!
  if id="$(ct_pending)"; then
    cpass "host caller: the container-bound grant does not cover it"
    ct_env "$SESA" decide "$id" --deny >/dev/null 2>&1
  else
    cfail "host caller: no approval requested"
  fi
  wait "$hp" 2>/dev/null
  # 5. container-internal directory: no host path, shown as container-internal data
  timeout 60 docker run --rm --name sesa-e2e-ct-d $ME -w /tmp -e SESA_AGENT=ct-agent \
    --label com.docker.compose.project=shop --label com.docker.compose.service=api \
    -v "$W/run:/run/sesa" -v "$BIN:/t:ro" -v "$W/config:/cfg:ro" \
    -e SESA_SOCKET=/run/sesa/sesad.sock -e XDG_CONFIG_HOME=/cfg -e HOME=/tmp -e SESA_NO_AUTOSTART=1 -e SESA_KEYRING=off \
    debian:trixie-slim /t/sesa "${ARGS[@]}" >"$W/d.out" 2>"$W/d.err" &
  local dp=$!
  if id="$(ct_pending)"; then
    cchk "unmapped container directory: no host path, cwd_inside is reported" bash -c "grep -q '\"cwd_inside\":\"/tmp\"' '$W/pending.json' && ! grep -q '\"cwd\":\"/tmp\"' '$W/pending.json'"
    ct_env "$SESA" decide "$id" --deny >/dev/null 2>&1
  else
    cfail "unmapped directory: no approval requested"
  fi
  wait "$dp" 2>/dev/null
  # 6. uid rule: a root container (rootful docker) is refused and audited
  # Explicit uid 0: rootless podman would map a default root to our own uid.
  ct_run root --user 0:0 -- pair --name e2e-root-pair >"$W/r.out" 2>"$W/r.err"
  local rrc=$?
  cchk "container with another uid is refused (client fails)" bash -c "[ $rrc -ne 0 ]"
  sleep 0.5
  cchk "audit has container_uid_rejected" bash -c "'$SESA' log -n 100 2>/dev/null | grep -q container_uid_rejected"
  cchk "the daemon log warns about the uid" grep -qi 'container.*uid\|uid.*container' "$W/sesad.log"
  # 7. approver role from a container is refused
  timeout 30 docker run --rm --name sesa-e2e-ct-e $ME -v "$W/run:/run/sesa" -v "$BIN:/t:ro" -v "$W/config:/cfg:ro" -v "$W/state:/st:ro" \
    -e SESA_SOCKET=/run/sesa/sesad.sock -e SESA_STATE_DIR=/st/sesa -e XDG_CONFIG_HOME=/cfg -e HOME=/tmp -e SESA_NO_AUTOSTART=1 -e SESA_KEYRING=off \
    debian:trixie-slim /t/sesa pending >"$W/e.out" 2>"$W/e.err"
  local erc=$?
  cchk "approver role from a container is refused" bash -c "[ $erc -ne 0 ]"
  cchk "audit has approver_session_denied (container)" bash -c "'$SESA' log -n 200 2>/dev/null | grep approver_session_denied | grep -qi container"
  cchk "audit lines carry the container" bash -c "'$SESA' log -n 200 --container shop 2>/dev/null | grep -q ."
  cchk "no secret value in the daemon log" bash -c "! grep -q 'demo-user\|s3cr3t-demo-pw' '$W/sesad.log'"
  trap - INT TERM
  ct_cleanup
  cdone
}

if [ -z "${SESA_E2E_INSIDE:-}" ]; then
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  source "$ROOT/scripts/env.sh"
  source "$ROOT/scripts/container.sh"
  PROFILE="${SESA_PROFILE:-debug}"
  PFLAG=(); [ "$PROFILE" = release ] && PFLAG=(--release)
  cd "$ROOT"
  cargo build "${PFLAG[@]}" -p sesa-cli -p sesad >&2 || exit 1
  exe="$(cargo test "${PFLAG[@]}" -p sesa-backend-sdk --test testenv --no-run --message-format=json 2>/dev/null \
    | python3 -c 'import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="testenv": print(m["executable"])' | tail -1)"
  [ -n "$exe" ] || { echo "probe test binary not found" >&2; exit 1; }
  # Relay test (P3.1): the Alpine sshd container is the "remote host". Our binaries are glibc, so
  # they are copied together with the host's loader and libraries and started through the loader.
  RELAY_ENV=()
  JOBS_ENV=()
  if docker ps --format '{{.Names}}' | grep -qx sesa-testenv-sshd; then
    STAGE="$(mktemp -d "${TMPDIR:-/tmp}/sesa-relay-stage.XXXXXX")"
    mkdir -p "$STAGE/bin" "$STAGE/lib"
    cp "$CARGO_TARGET_DIR/$PROFILE/sesa" "$CARGO_TARGET_DIR/$PROFILE/sesad" "$STAGE/bin/"
    for l in $(ldd "$CARGO_TARGET_DIR/$PROFILE/sesad" | awk '/=>/{print $3} /ld-linux/{print $1}'); do cp -L "$l" "$STAGE/lib/"; done
    docker exec -u root sesa-testenv-sshd rm -rf /tmp/sesa-relay >/dev/null 2>&1
    if docker cp "$STAGE" sesa-testenv-sshd:/tmp/sesa-relay >/dev/null 2>&1 \
      && docker exec -u root sesa-testenv-sshd chown -R sesa:sesa /tmp/sesa-relay; then RELAY_ENV=(-e SESA_E2E_RELAY=1); fi
    # CI runner host (H4b, ADR 0030): docker-in-docker is not available, so a "job container" is a process
    # of another uid (sesajob) that has the jobs group as a SUPPLEMENTARY group (what `group_add` does) and
    # its own copy of the sesa binary under /opt/sesa-job (world readable; the relay user's /tmp/sesa-relay
    # is private). `sesa` may run commands as sesajob through sudo; no other privilege is added.
    docker exec -u root sesa-testenv-sshd rm -rf /opt/sesa-job >/dev/null 2>&1
    if [ -n "${RELAY_ENV[*]:-}" ] && docker cp "$STAGE" sesa-testenv-sshd:/opt/sesa-job >/dev/null 2>&1 \
      && docker exec -u root sesa-testenv-sshd sh -c '
           command -v sudo >/dev/null 2>&1 || apk add --no-cache sudo >/dev/null 2>&1
           command -v sudo >/dev/null 2>&1 || exit 1
           getent group sesa-jobs >/dev/null || addgroup -g 4300 sesa-jobs
           id sesajob >/dev/null 2>&1 || adduser -D -u 4301 -s /bin/sh sesajob
           addgroup sesajob sesa-jobs >/dev/null 2>&1 || true
           addgroup sesa sesa-jobs >/dev/null 2>&1 || true
           mkdir -p /etc/sudoers.d
           echo "sesa ALL=(sesajob) NOPASSWD: ALL" > /etc/sudoers.d/sesa-e2e && chmod 440 /etc/sudoers.d/sesa-e2e
           chmod -R a+rX /opt/sesa-job
           printf "%s\n" "#!/bin/sh" "exec /opt/sesa-job/lib/ld-linux-x86-64.so.2 --library-path /opt/sesa-job/lib /opt/sesa-job/bin/sesa \"\$@\"" > /opt/sesa-job/run
           chmod 755 /opt/sesa-job/run' >/dev/null 2>&1; then JOBS_ENV=(-e SESA_E2E_JOBS=1); fi
    rm -rf "$STAGE"
  fi
  # ssh client in the sshd container (R1c: the relay's ssh-agent test runs ssh/ssh-add/ssh-keygen there).
  if docker ps --format '{{.Names}}' | grep -qx sesa-testenv-sshd \
    && ! docker exec sesa-testenv-sshd sh -c 'command -v ssh-add >/dev/null'; then
    docker exec -u root sesa-testenv-sshd apk add --no-cache openssh-client-default >/dev/null 2>&1 || true
  fi
  # curl in the sshd container (H4a: the relay's Vault API test reads through `curl --unix-socket`).
  if docker ps --format '{{.Names}}' | grep -qx sesa-testenv-sshd \
    && ! docker exec sesa-testenv-sshd sh -c 'command -v curl >/dev/null'; then
    docker exec -u root sesa-testenv-sshd apk add --no-cache curl >/dev/null 2>&1 || true
  fi
  # `sesa remote add` test (R1b): the static musl binaries are mounted read-only, the sshd container is the remote host.
  STATIC_DIR="$(ls -dt "$SESA_RELEASE_ROOT"/*/linux-x86_64-musl 2>/dev/null | head -1 || true)"
  REMOTE_ENV=()
  if [ -n "$STATIC_DIR" ] && docker ps --format '{{.Names}}' | grep -qx sesa-testenv-sshd; then
    REMOTE_ENV=(-e SESA_E2E_REMOTE=1 -v "$STATIC_DIR:/static:ro")
  fi
  # OpenTofu (H4a: the vault provider check): the host binary (static Go) and a read-only copy source of
  # the provider plugin cache; without tofu the check is skipped.
  TOFU_ENV=()
  if command -v tofu >/dev/null 2>&1; then
    mkdir -p "$SESA_RELEASE_ROOT/cache/tofu-plugins"
    TOFU_ENV=(-v "$(command -v tofu):/usr/local/bin/tofu:ro" -v "$SESA_RELEASE_ROOT/cache/tofu-plugins:/tofu-plugins-ro:ro")
  fi
  # GitLab CI template (H3): the script of the template's generic job (.sesa-run, before_script + script, extends
  # resolved) is extracted here and run by the emulated job inside the container; without PyYAML it is skipped.
  H3_ENV=()
  H3_JOB="$(mktemp "${TMPDIR:-/tmp}/sesa-h3-job.XXXXXX")"
  trap 'rm -f "$H3_JOB"' EXIT
  if "$ROOT/scripts/check-gitlab-templates.sh" --extract contrib/gitlab/templates/sesa.yml .sesa-run >"$H3_JOB" 2>/dev/null && [ -s "$H3_JOB" ]; then
    H3_ENV=(-v "$H3_JOB:/h3-job.sh:ro")
  fi
  if [ "${SESA_E2E_ONLY_CONTAINERS:-0}" = 1 ]; then e2e_containers_host; exit $?; fi
  docker run --rm --network host "${RELAY_ENV[@]}" "${JOBS_ENV[@]}" "${REMOTE_ENV[@]}" "${TOFU_ENV[@]}" "${H3_ENV[@]}" \
    -v "$CARGO_TARGET_DIR:/t:ro" -v "$ROOT/.testenv:/data:ro" -v "$ROOT/scripts/e2e-testenv.sh:/e2e.sh:ro" \
    -v "$ROOT/scripts/e2e:/e2e-lib:ro" \
    -v /etc/ssl/certs/ca-certificates.crt:/ca.crt:ro -e SSL_CERT_FILE=/ca.crt \
    -e SESA_E2E_INSIDE=1 -e SESA_ENV_FILE=/data/.env \
    -e "SESA_BINDIR=/t/$PROFILE" -e "SESA_PROBE_EXE=/t/${exe#"$CARGO_TARGET_DIR"/}" \
    debian:trixie-slim bash /e2e.sh
  rc=$?
  # Local containers (C1, ADR 0031): a separate phase on the host (see e2e_containers_host).
  e2e_containers_host || rc=1
  exit $rc
fi

# ---------------- inside the container ----------------
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; return 1; fi; }

W="$(mktemp -d)"; chmod 700 "$W"
export XDG_CONFIG_HOME="$W/config" XDG_STATE_HOME="$W/state" XDG_RUNTIME_DIR="$W/run" HOME="$W/home"
mkdir -p "$XDG_CONFIG_HOME/sesa" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR" "$HOME"; chmod 700 "$XDG_RUNTIME_DIR"
export SESA_SOCKET="$XDG_RUNTIME_DIR/sesad.sock" SESA_STATE_DIR="$XDG_STATE_HOME/sesa"
# This script starts its own daemon (and polls for it): no autostart racing with it.
export SESA_NO_AUTOSTART=1
# Never touch a real keyring: the remember token stays in the throwaway state dir.
export SESA_KEYRING=off
SESA="$SESA_BINDIR/sesa"; SESAD="$SESA_BINDIR/sesad"
SESAD_PID=""; MCP_PID=""
cleanup() {
  [ -n "$MCP_PID" ] && kill "$MCP_PID" 2>/dev/null
  [ -n "${HUB_PID:-}" ] && kill "$HUB_PID" 2>/dev/null
  [ -n "$SESAD_PID" ] && kill "$SESAD_PID" 2>/dev/null && wait "$SESAD_PID" 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT

envval() { grep -E "^$1=" "$SESA_ENV_FILE" | head -1 | cut -d= -f2-; }
ALICE_PW="$(envval VW_ALICE_MASTER_PASSWORD)"; BOB_PW="$(envval VW_BOB_MASTER_PASSWORD)"; BOB_TOTP="$(envval VW_BOB_TOTP_SECRET)"
[ -n "$ALICE_PW" ] && [ -n "$BOB_PW" ] && [ -n "$BOB_TOTP" ] || { echo "FAIL  test environment not seeded (.testenv/.env)"; exit 1; }

# RFC 6238 TOTP (SHA-1, 6 digits, 30 s) from a base32 secret using coreutils only.
totp() {
  local key ctr ipad="" opad="" b i inner mac off bin
  key="$(printf '%s' "$1" | base32 -d | od -An -tx1 -v | tr -d ' \n')"
  while [ ${#key} -lt 128 ]; do key+=00; done
  for ((i = 0; i < 128; i += 2)); do
    b=$((16#${key:i:2})); ipad+="$(printf %02x $((b ^ 0x36)))"; opad+="$(printf %02x $((b ^ 0x5c)))"
  done
  ctr="$(printf %016x $(($(date +%s) / 30)))"
  h2b() { printf "$(echo "$1" | sed 's/../\\x&/g')"; }
  inner="$(h2b "$ipad$ctr" | sha1sum | cut -d' ' -f1)"
  mac="$(h2b "$opad$inner" | sha1sum | cut -d' ' -f1)"
  off=$((16#${mac:39:1})); bin=$((16#${mac:off*2:8} & 0x7fffffff))
  printf %06d $((bin % 1000000))
}

# Approves the next pending request (headless), waits up to ~30 s for it to appear.
approve_next() {
  local i id
  for ((i = 0; i < 300; i++)); do
    id="$("$SESA" pending --json 2>/dev/null | tr -d ' \n' | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
    if [ -n "$id" ]; then "$SESA" decide "$id" --approve --duration 1h --renew 1h >/dev/null 2>&1; return $?; fi
    sleep 0.1
  done
  return 1
}

cat >"$XDG_CONFIG_HOME/sesa/config.toml" <<TOML
[[instance]]
id = "vw-sso"
url = "http://localhost:18080"
sso = true

[[instance]]
id = "vw-plain"
url = "http://localhost:18082"
sso = false

[[account]]
id = "alice"
instance = "vw-sso"
email = "alice@sesa.test"
auth = "password"
default = true

[[account]]
id = "bob"
instance = "vw-plain"
email = "bob@sesa.test"
auth = "password"

# ssh-agent (P2.10): the seeded SSH-key item of alice is the only listed identity.
[ssh_agent]
enabled = true
expose = "list"
keys = ["testenv-ssh-key"]
known_hosts = ["$W/known_hosts"]

# ssh_exec (ADR 0038): some sections run plain `ssh` through `sesa run` (ssh-agent, relay
# checks), which is refused by default; `sshpass` (used throughout this script through
# `sesa run`) is refused by default since X3 as well, so `refuse_in_run = false` re-allows both.
[ssh_exec]
refuse_in_run = false

# Vault-compatible API (H4a, ADR 0026): Unix socket next to the daemon socket.
[vault_api]
enabled = true

# Sends (P2.12): off by default; the e2e run enables them and lets the agent receive the URL.
[send]
allowed = true
url_to_agent = true

# Approver presence (ADR 0023): this run drives the CLI approver without a terminal (sesa decide,
# approve, grants add, ...), which needs the test mode. A check below makes sure that the default
# ("required") refuses a non-TTY approver.
[approver]
cli_presence = "off"
TOML
chmod 600 "$XDG_CONFIG_HOME/sesa/config.toml"

# 1. daemon with the real backend
"$SESAD" --foreground --socket "$SESA_SOCKET" >"$W/sesad.log" 2>&1 &
SESAD_PID=$!
up() { for _ in $(seq 100); do "$SESA" status >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
check "sesad starts (real SDK backend)" up || { cat "$W/sesad.log"; exit 1; }
check "status lists both accounts locked" bash -c "'$SESA' status | grep -q 'alice.*vw-sso.*loggedout\|alice.*vw-sso.*locked' && '$SESA' status | grep -q 'bob.*vw-plain'"
# Approver presence (ADR 0023): `required` must refuse approver functions without a terminal.
E2E_CFG="$XDG_CONFIG_HOME/sesa/config.toml"
presence_mode() { sed -i "s/^cli_presence = .*/cli_presence = \"$1\"/" "$E2E_CFG"; kill -HUP "$SESAD_PID"; sleep 1.5; }
presence_mode required
check "presence required: non-TTY 'sesa pending' is refused" bash -c "! '$SESA' pending >/dev/null 2>&1 && '$SESA' pending 2>&1 | grep -qi 'presence required'"
check "presence required: non-TTY 'sesa decide' is refused" bash -c "! '$SESA' decide 00000000-0000-0000-0000-000000000000 --deny >/dev/null 2>&1 && '$SESA' decide 00000000-0000-0000-0000-000000000000 --deny 2>&1 | grep -qi 'presence required'"
check "presence required: 'sesa items' without an agent identity is refused" bash -c "'$SESA' items 2>&1 | grep -q 'only available in the sesa GUI'"
# Guarded configuration (ADR 0024): required -> off WEAKENS the check, so SIGHUP only holds it; the
# strict value stays in effect. (Stricter changes, like off -> required above, apply at once.)
sed -i 's/^cli_presence = .*/cli_presence = "off"/' "$E2E_CFG"; kill -HUP "$SESAD_PID"; sleep 1.5
check "guard: required -> off via SIGHUP is held (non-TTY approver still refused)" bash -c "! '$SESA' pending >/dev/null 2>&1 && '$SESA' pending 2>&1 | grep -qi 'presence required'"
check "guard: the daemon log reports the held change" grep -q 'weakens guarded settings' "$W/sesad.log"
check "guard: audit has config_change_held" grep -q config_change_held "$XDG_STATE_HOME/sesa/audit.jsonl"
check "guard: the snapshot exists with mode 600" bash -c "[ \"\$(stat -c %a '$XDG_STATE_HOME/sesa/config-accepted.toml')\" = 600 ]"
# Emergency/test path: restart with --accept-config (loud in the log, audited, shown in the status).
kill "$SESAD_PID" 2>/dev/null; wait "$SESAD_PID" 2>/dev/null
"$SESAD" --foreground --socket "$SESA_SOCKET" --accept-config >>"$W/sesad.log" 2>&1 &
SESAD_PID=$!
check "guard: sesad restarts with --accept-config" up
check "guard: --accept-config applied the file (presence off: 'sesa pending' works)" "$SESA" pending
check "guard: --accept-config is logged, audited and shown" bash -c "grep -q 'started with --accept-config' '$W/sesad.log' && grep -q 'reason=start_flag' '$XDG_STATE_HOME/sesa/audit.jsonl' && '$SESA' status --verbose | grep -q 'accept-config'"
check "presence off: 'sesa status --verbose' warns" bash -c "'$SESA' status --verbose | grep -q 'presence check is OFF'"
# allow_reveal = true via SIGHUP is held; `sesa config pending|reject` (presence is off in this run).
printf '\n[policy]\nallow_reveal = true\n' >>"$E2E_CFG"; kill -HUP "$SESAD_PID"; sleep 1.5
check "guard: allow_reveal = true via SIGHUP is held (sesa config pending lists it)" bash -c "'$SESA' config pending | grep -q 'policy.allow_reveal'"
check "guard: sesa status warns about the held change" bash -c "'$SESA' status 2>&1 | grep -qi 'held'"
check "guard: sesa config reject discards it" bash -c "'$SESA' config reject >/dev/null && '$SESA' config pending | grep -q 'no configuration change'"
sed -i '/^\[policy\]$/,$d' "$E2E_CFG"; kill -HUP "$SESAD_PID"; sleep 1.5
check "guard: back to the accepted file: nothing pending" bash -c "'$SESA' config pending | grep -q 'no configuration change'"

# Settings editor (G1, ADR 0025): `sesa config get|set|unset` validate, keep comments, reload the daemon
# and report held (weakening) changes.
printf '# e2e: keep this comment\n' >>"$E2E_CFG"
check "config get: the default value" bash -c "[ \"\$('$SESA' config get policy.require_reason)\" = true ]"
check "config set: a weakening (require_reason=false) is reported as held and listed by 'config pending'" bash -c "'$SESA' config set policy.require_reason false | grep -q 'held' && sleep 1.5 && '$SESA' config pending | grep -q 'policy.require_reason'"
check "config set: the held change is rejected, unset puts the file back" bash -c "'$SESA' config reject >/dev/null && '$SESA' config unset policy.require_reason >/dev/null && ! grep -q require_reason '$E2E_CFG' && sleep 1.5 && '$SESA' config pending | grep -q 'no configuration change'"
check "config set: a stricter value (lock.idle_lock_secs 15m) applies at once" bash -c "'$SESA' config set lock.idle_lock_secs 15m >/dev/null && [ \"\$('$SESA' config get lock.idle_lock_secs)\" = '900 (15m)' ] && sleep 1.5 && '$SESA' config pending | grep -q 'no configuration change'"
check "config set: comments of the file are preserved" grep -q '# e2e: keep this comment' "$E2E_CFG"
check "config set: an invalid value is refused and nothing is written" bash -c "cp '$E2E_CFG' '$W/cfg.before' && ! '$SESA' config set policy.verify_max_per_hour 500 >/dev/null 2>&1 && cmp -s '$E2E_CFG' '$W/cfg.before'"
check "config unset: the default applies again" bash -c "'$SESA' config unset lock.idle_lock_secs >/dev/null && [ \"\$('$SESA' config get lock.idle_lock_secs)\" = off ]"
sleep 1.5

check "daemon status reports the running daemon" bash -c "'$SESA' daemon status | grep -q 'sesad is running'"

# 2. logins
login_alice() { printf '%s\n' "$ALICE_PW" | "$SESA" login alice --password-stdin; }
check "login alice (password, no 2FA)" login_alice
# avoid the TOTP step boundary and reuse of a code
[ $(($(date +%s) % 30)) -ge 26 ] && sleep 6
login_bob() { printf '%s\n%s\n' "$BOB_PW" "$(totp "$BOB_TOTP")" | "$SESA" login bob --password-stdin; }
check "login bob (password + TOTP)" login_bob
check "status: both unlocked" bash -c "[ \$('$SESA' status | grep -c unlocked) -eq 2 ]"

# 3. pairing + headless approval
# Default pairing: Ed25519 key in $XDG_CONFIG_HOME/sesa/agents/e2e-agent.key (proof of possession).
KEY="$XDG_CONFIG_HOME/sesa/agents/e2e-agent.key"
"$SESA" pair --name e2e-agent >"$W/pair.out" 2>&1 &
PAIR=$!
check "approve pairing" approve_next
wait "$PAIR"; PAIR_RC=$?
check "pairing completes, key file is 0600" bash -c "[ $PAIR_RC -eq 0 ] && [ -s '$KEY' ] && [ \$(stat -c %a '$KEY') = 600 ]"
export SESA_AGENT=e2e-agent

# 4. run with approval, masked output (alice, default account)
run_alice() {
  approve_next &
  local ap=$!
  "$SESA" run --item 'DB prod (test)' --map DB_USER=username,DB_PASS=password --reason e2e \
    -- sh -c 'echo user=$DB_USER; echo pass=$DB_PASS' >"$W/run1.out" 2>"$W/run1.err"
  local rc=$?; wait $ap; return $rc
}
check "run alice item: approved, exit 0" run_alice
check "run alice output is masked" bash -c "grep -q 'concealed by sesa' '$W/run1.out' && ! grep -q 'dbadmin\|s3cret-Dummy-pw' '$W/run1.out' '$W/run1.err'"

# 5. second instance (bob), full reference
BOB_ITEM='vw://vw-plain/bob/Service%20API%20(test)'
run_bob() {
  approve_next &
  local ap=$!
  "$SESA" run --item "$BOB_ITEM" --map SVC_USER=username --reason e2e -- sh -c 'echo user=$SVC_USER' >"$W/run2.out" 2>"$W/run2.err"
  local rc=$?; wait $ap; return $rc
}
check "run bob item (second instance): exit 0" run_bob
check "run bob output is masked" bash -c "grep -q 'concealed by sesa' '$W/run2.out' && ! grep -q 'svc-api' '$W/run2.out'"

# 6b. status report (G2): `sesa status --json` has the documented fields, the counters rise after a
# further (grant-covered) access, `--verbose` prints the sections. No values involved.
# (The container has no python3/jq: the JSON is compacted and matched with grep/sed.)
st_load() { "$SESA" status --json --window 1h 2>"$W/status.err" | tr -d ' \n' >"$W/status.json"; }
st_run() { sed -n 's/.*"deliveries":{[^}]*"run":\([0-9]*\).*/\1/p' "$W/status.json"; }
st_load
check "status --json: report fields present" bash -c "for k in generated_at daemon accounts relays agents counters endpoints pending version started_at socket deliveries problems ssh_agent; do grep -q \"\\\"\$k\\\":\" '$W/status.json' || { echo missing \$k; exit 1; }; done"
# one line per account, split at its id: the objects are nested, so braces cannot delimit them
check "status --json: alice unlocked with a last sync time" bash -c "sed 's/\"account\":\"/\n&/g' '$W/status.json' | grep '^\"account\":\"alice\"' | grep '\"status\":\"unlocked\"' | grep -q '\"last_sync\":\"'"
check "status --json: notifications state is reported" bash -c "grep -qE '\"notifications\":\"(connected|reconnecting|off)\"' '$W/status.json'"
check "status --json: the e2e agent is active" bash -c "grep -q '\"name\":\"e2e-agent\"' '$W/status.json'"
RUN0="$(st_run)"
run_covered() { "$SESA" run --item 'DB prod (test)' --map DB_USER=username --reason e2e -- true >"$W/run-st.out" 2>"$W/run-st.err"; }
check "a grant-covered run after the first status call" run_covered
st_load
check "status counters: run deliveries increased ($RUN0 -> $(st_run))" bash -c "[ -n '$RUN0' ] && [ \"$(st_run)\" -gt '$RUN0' ]"
check "status --verbose prints the sections" bash -c "'$SESA' status --verbose | grep -q '^Daemon' && '$SESA' status --verbose | grep -q '^Counters (last 24h' && '$SESA' status --verbose | grep -q '^Endpoints'"
check "status output has no secret values" bash -c "! grep -q \"$ALICE_PW\\|s3cret-Dummy-pw\\|bob-Dummy-pw-1\" '$W/status.json'"

# ---------------- sshpass / multi-item / render / pty (P2.6c) ----------------
SSH_PW="$(envval SSH_TEST_PASSWORD)"; SSH_PW="${SSH_PW:-sesa-ssh-dummy-pw-1}"   # dummy; item testenv-ssh
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 18022"
skip() { echo "SKIP  $*"; }
# Approves a pending request if one shows up within ~3 s (covered grants need no approval).
approve_maybe() { approve_next_timeout 30; return 0; }
approve_next_timeout() {
  local i id
  for ((i = 0; i < $1; i++)); do
    id="$("$SESA" pending --json 2>/dev/null | tr -d ' \n' | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
    if [ -n "$id" ]; then "$SESA" decide "$id" --approve --duration 1h --renew 1h >/dev/null 2>&1; return $?; fi
    sleep 0.1
  done
  return 1
}
have_sshpass() {
  command -v sshpass >/dev/null 2>&1 && command -v ssh >/dev/null 2>&1 && return 0
  (apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-client sshpass) >/dev/null 2>&1
  command -v sshpass >/dev/null 2>&1 && command -v ssh >/dev/null 2>&1
}

e2e_sshpass_cli() {
  approve_maybe &
  local ap=$!
  # shellcheck disable=SC2086
  "$SESA" run --item testenv-ssh --map SSHPASS=password --reason e2e \
    -- sshpass -e ssh $SSH_OPTS sesa@127.0.0.1 "echo ok; printf %s \"$SSH_PW\"" >"$W/ssh1.out" 2>"$W/ssh1.err"
  local rc=$?; wait $ap
  check "sshpass -e via sesa run: exit 0, ok present" bash -c "[ $rc -eq 0 ] && grep -q '^ok' '$W/ssh1.out'" || return 1
  check "sshpass run: dummy password masked" bash -c "grep -q 'concealed by sesa' '$W/ssh1.out' && ! grep -qF '$SSH_PW' '$W/ssh1.out' '$W/ssh1.err'"
}

e2e_sshpass_mcp() { # needs the MCP connection on fd 3 (section 7)
  local cmd="sshpass -e ssh $SSH_OPTS sesa@127.0.0.1 'echo ok; printf %s \\\"$SSH_PW\\\"'"
  mcp_send "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"run_with_secrets\",\"arguments\":{\"item\":\"testenv-ssh\",\"mapping\":\"SSHPASS=password\",\"reason\":\"e2e mcp ssh\",\"command\":\"$cmd\"}}}"
  approve_maybe
  check "mcp run_with_secrets sshpass -e: no error, ok present" bash -c "$(declare -f mcp_wait mcp_result_ok); W='$W'; mcp_wait 3 && mcp_result_ok 3 && grep '\"id\":3[,}]' '$W/mcp.out' | grep -q 'ok'"
  check "mcp sshpass result: password masked" bash -c "grep '\"id\":3[,}]' '$W/mcp.out' | grep -q 'concealed by sesa' && ! grep -qF '$SSH_PW' '$W/mcp.out'"
}

# `sshpass -p` exposes the password in the process list: refused (exit != 0, message names -e).
e2e_sshpass_p_refused() {
  # shellcheck disable=SC2086
  timeout 20 "$SESA" run --item testenv-ssh --map SSHPASS=password --reason e2e \
    -- sshpass -p x ssh $SSH_OPTS sesa@127.0.0.1 true >"$W/ssh3.out" 2>"$W/ssh3.err"
  local rc=$?
  check "sshpass -p is refused with a hint to use sshpass -e" bash -c "[ $rc -ne 0 ] && grep -q 'use sshpass -e' '$W/ssh3.err'"
}

# Several items in one call (each --map binds to the preceding --item).
e2e_multi_items() {
  approve_maybe &
  local ap=$!
  "$SESA" run --item testenv-ssh --map SSHPASS=password --item 'DB prod (test)' --map DB_PASS=password --reason e2e-multi \
    -- sh -c 'echo a=$SSHPASS; echo b=$DB_PASS; echo n=$(env | grep -c "^SSHPASS=\|^DB_PASS=")' >"$W/multi.out" 2>"$W/multi.err"
  local rc=$?; wait $ap
  check "multi-item run: exit 0, both values present in the child" bash -c "[ $rc -eq 0 ] && grep -q '^n=2' '$W/multi.out'"
  check "multi-item run: both values masked" bash -c "[ \$(grep -c 'concealed by sesa' '$W/multi.out') -ge 2 ] && ! grep -qF -e '$SSH_PW' -e 's3cret-Dummy-pw' '$W/multi.out' '$W/multi.err'"
  # two grants of the first run can be reused as handles
  local g1 g2
  g1="$(grep -o 'grant [0-9a-f-]\{36\}' "$W/multi.err" | head -1 | cut -d' ' -f2)"; g2="$(grep -o 'grant [0-9a-f-]\{36\}' "$W/multi.err" | sed -n 2p | cut -d' ' -f2)"
  [ -n "$g1" ] && [ -n "$g2" ] || { skip "grant ids not printed per part; handle reuse not checked"; return 0; }
  "$SESA" run --grant "$g1" --grant "$g2" --reason e2e-multi -- sh -c 'echo $SSHPASS$DB_PASS' >"$W/multi2.out" 2>/dev/null
  check "multiple --grant handles in one run, masked" bash -c "grep -q 'concealed by sesa' '$W/multi2.out' && ! grep -qF -e '$SSH_PW' -e 's3cret-Dummy-pw' '$W/multi2.out'"
  # nesting is refused (exit 2)
  "$SESA" run --item testenv-ssh --map SSHPASS=password --reason e2e-nest -- "$SESA" run --item testenv-ssh --map SSHPASS=password -- true >/dev/null 2>"$W/nest.err"
  local nrc=$?
  check "nested sesa run is refused with exit 2" bash -c "[ $nrc -eq 2 ] && grep -q 'nested sesa run is not supported' '$W/nest.err'" || { echo "    rc=$nrc"; sed 's/^/    | /' "$W/nest.err"; }
}

# Rendered config file: only a derived non-secret fact (byte count) is printed.
e2e_render() {
  printf 'password={{ SSHPASS }}\n' >"$W/tpl.conf"
  local want=$((9 + ${#SSH_PW} + 1))
  approve_maybe &
  local ap=$!
  "$SESA" run --item testenv-ssh --map SSHPASS=password --reason e2e-render --render "$W/tpl.conf" \
    -- sh -c 'wc -c < "$1"; stat -c %a "$1"; grep -c "^password=" "$1"; echo "$1"' sh '{{file:tpl.conf}}' >"$W/render.out" 2>"$W/render.err"
  local rc=$?; wait $ap
  check "render: file has the expected size, mode 600, one password line" bash -c "[ $rc -eq 0 ] && [ \"\$(sed -n 1p '$W/render.out' | tr -d ' ')\" = '$want' ] && [ \"\$(sed -n 2p '$W/render.out')\" = 600 ] && [ \"\$(sed -n 3p '$W/render.out')\" = 1 ]"
  local path; path="$(sed -n 4p "$W/render.out")"
  check "render: rendered file removed after the run" bash -c "[ -n '$path' ] && [ ! -e '$path' ]"
  check "render: secret never in output or stderr" bash -c "! grep -qF '$SSH_PW' '$W/render.out' '$W/render.err'"
  printf 'x={{ NOT_A_TARGET }}\n' >"$W/bad.conf"
  "$SESA" run --item testenv-ssh --map SSHPASS=password --reason e2e-render --render "$W/bad.conf" -- true >/dev/null 2>"$W/render2.err"
  local rrc=$?
  check "render: unknown placeholder fails before spawn, no value in error" bash -c "[ $rrc -ne 0 ] && grep -q 'NOT_A_TARGET' '$W/render2.err' && ! grep -qF '$SSH_PW' '$W/render2.err'" || { echo "    rc=$rrc"; sed 's/^/    | /' "$W/render2.err"; }
}

# --pty: the child sees a terminal (needs script(1) to give sesa a tty).
e2e_pty() {
  command -v script >/dev/null 2>&1 || { skip "pty: script(1) not available"; return 0; }
  approve_maybe &
  local ap=$!
  script -qefc "'$SESA' run --pty --item 'DB prod (test)' --map DB_PASS=password --reason e2e-pty -- sh -c 'test -t 1 && echo tty; echo pw=\$DB_PASS'" /dev/null >"$W/pty.out" 2>&1
  wait $ap
  tr -d '\000\r' <"$W/pty.out" >"$W/pty.clean"
  check "pty run: child has a tty, secret masked" bash -c "grep -q 'tty$' '$W/pty.clean' && grep -q 'concealed by sesa' '$W/pty.clean' && ! grep -qF 's3cret-Dummy-pw' '$W/pty.clean'" || { od -c "$W/pty.clean" | head -12 | sed 's/^/    | /'; }
  if have_sshpass; then
    approve_maybe &
    ap=$!
    # interactive-style ssh with a pty: remote `tty` succeeds and the password stays masked
    script -qefc "'$SESA' run --pty --item testenv-ssh --map SSHPASS=password --reason e2e-pty -- sshpass -e ssh $SSH_OPTS -tt sesa@127.0.0.1 'tty; printf %s \"$SSH_PW\"; exit'" /dev/null >"$W/pty2.out" 2>&1
    wait $ap
    check "pty sshpass -e ssh -tt: remote tty, password masked" bash -c "grep -q '/dev/pts' '$W/pty2.out' && ! grep -qF '$SSH_PW' '$W/pty2.out'"
  fi
}

# uri: item references, linked fields, cards and identities (P2.10b). Needs the seeded items
# `uri-*`, `Visa (test)` and `Identity (test)` of alice (run seed). No secret value is printed:
# only lengths, a hash of the dummy value and the masking marker are checked.
e2e_uri_items() {
  local want_pw="uri-domain-pw-Dummy-1" want_h rc ap
  want_h="$(printf %s "$want_pw" | sha256sum | cut -c1-16)"
  # (a) Domain match: a subdomain URL with a path resolves to "uri-domain (test)" (the only match)
  approve_maybe &
  ap=$!
  "$SESA" run --item 'uri:https://sub.netbox-uri.test/login' --map X=password --reason e2e-uri \
    -- sh -c 'echo len=${#X}; echo pw=$X' >"$W/uri1.out" 2>"$W/uri1.err"
  rc=$?; wait $ap
  check "uri: subdomain URL resolves to uri-domain (test): exit 0, 21 chars" bash -c "[ $rc -eq 0 ] && grep -q '^len=21' '$W/uri1.out'"
  check "uri: output masked" bash -c "grep -q 'concealed by sesa' '$W/uri1.out' && ! grep -qF '$want_pw' '$W/uri1.out' '$W/uri1.err'"
  # (b) linked custom field (linkedId 101 = password) delivers the password of the item
  approve_maybe &
  ap=$!
  "$SESA" run --item 'uri:https://other.netbox-uri.test' --map 'X=field:login password' --reason e2e-uri \
    -- sh -c 'echo len=${#X}; echo h=$(printf %s "$X" | sha256sum | cut -c1-16); echo pw=$X' >"$W/uri2.out" 2>"$W/uri2.err"
  rc=$?; wait $ap
  check "uri: linked field 'login password' delivers the password (length and hash)" bash -c "[ $rc -eq 0 ] && grep -q '^len=21' '$W/uri2.out' && grep -q '^h=$want_h' '$W/uri2.out'"
  check "uri: linked field output masked" bash -c "grep -q 'concealed by sesa' '$W/uri2.out' && ! grep -qF '$want_pw' '$W/uri2.out' '$W/uri2.err'"
  # (c) match type Never and non-matching Exact: nothing matches -> the user is asked to pick the
  # item (A1, ADR 0019); with --no-wait the run exits 6 (pending), denying gives not_found
  "$SESA" run --no-wait --item 'uri:https://never-uri.test' --map X=password --reason e2e-uri -- true >"$W/uri3.out" 2>"$W/uri3.err"
  rc=$?
  check "uri: match type Never -> pick request (exit 6, pending)" bash -c "[ $rc -eq 6 ] && grep -q 'pending approval' '$W/uri3.out'"
  local nid
  nid="$(pending_json | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
  check "uri: the pick request is flagged as not found" bash -c "'$SESA' pending --json 2>/dev/null | grep -q '\"not_found\"'"
  "$SESA" decide "$nid" --deny >/dev/null 2>&1
  "$SESA" run --no-wait --item 'uri:https://exact-uri.test/other' --map X=password --reason e2e-uri -- true >"$W/uri3b.out" 2>"$W/uri3b.err"
  rc=$?
  check "uri: Exact does not match a different path -> pick request (exit 6)" bash -c "[ $rc -eq 6 ]"
  nid="$(pending_json | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
  "$SESA" decide "$nid" --deny >/dev/null 2>&1
  # (d) two matches: PickItem approval offering only the candidates
  "$SESA" run --item 'uri:https://x.multi-uri.test' --map X=password --reason e2e-uri \
    -- sh -c 'echo len=${#X}; echo pw=$X' >"$W/uri4.out" 2>"$W/uri4.err" &
  local rp=$! i id="" j="" cands c1 c2
  for ((i = 0; i < 300; i++)); do
    j="$(pending_json)"
    id="$(printf '%s' "$j" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
    [ -n "$id" ] && break
    sleep 0.1
  done
  cands="$(printf '%s' "$j" | grep -o '"candidates":\[[^]]*\]' | grep -o 'vw://[^"]*')"
  c1="$(printf '%s\n' "$cands" | sed -n 1p)"; c2="$(printf '%s\n' "$cands" | sed -n 2p)"
  check "uri: several matches -> pick request with exactly 2 candidates" bash -c "[ -n '$id' ] && [ -n '$c1' ] && [ -n '$c2' ] && [ \$(printf '%s\n' '$cands' | wc -l) -eq 2 ]"
  "$SESA" decide "$id" --approve --duration 1h --renew 1h --item 'DB prod (test)' --map X=password >"$W/uri4d.out" 2>&1
  rc=$?
  check "uri: a pick outside the candidates is rejected" bash -c "[ $rc -ne 0 ] && grep -q 'does not match the requested URI' '$W/uri4d.out'"
  check "uri: the request is still pending after the rejected pick" bash -c "'$SESA' pending --json 2>/dev/null | grep -q '$id'"
  "$SESA" decide "$id" --approve --duration 1h --renew 1h --item "$c1" --map X=password >/dev/null 2>&1
  wait "$rp"; rc=$?
  check "uri: picking a candidate: run exit 0, value delivered (20+ chars), masked" bash -c "[ $rc -eq 0 ] && grep -q '^len=2[0-9]' '$W/uri4.out' && grep -q 'concealed by sesa' '$W/uri4.out' && ! grep -q 'uri-multi-[ab]-pw' '$W/uri4.out' '$W/uri4.err'"
  # (e) card: the number is masked in all spellings (digits, spaces, dashes)
  approve_maybe &
  ap=$!
  "$SESA" run --item 'Visa (test)' --map N=card.number --reason e2e-card \
    -- sh -c 'echo len=${#N}; echo plain=$N; echo "spaced=4111 1111 1111 1111"; echo "dashed=4111-1111-1111-1111"' >"$W/card.out" 2>"$W/card.err"
  rc=$?; wait $ap
  check "card: card.number delivered (16 chars)" bash -c "[ $rc -eq 0 ] && grep -q '^len=16' '$W/card.out'"
  check "card: number masked plain, with spaces and with dashes" bash -c "grep -q 'concealed by sesa' '$W/card.out' && ! grep -q '4111' '$W/card.out' '$W/card.err'"
  # (f) identity properties
  approve_maybe &
  ap=$!
  "$SESA" run --item 'Identity (test)' --map F=identity.first_name,S=identity.ssn --reason e2e-identity \
    -- sh -c 'echo f=${#F}; echo s=${#S}; echo ssn=$S' >"$W/ident.out" 2>"$W/ident.err"
  rc=$?; wait $ap
  check "identity: identity.first_name (5 chars) and identity.ssn (11 chars) delivered" bash -c "[ $rc -eq 0 ] && grep -q '^f=5' '$W/ident.out' && grep -q '^s=11' '$W/ident.out'"
  check "identity: ssn masked" bash -c "! grep -qF '000-00-0000' '$W/ident.out' '$W/ident.err'"
}

# `sesa ssh --proxy` (ADR 0047): the test sshd through a SOCKS5 and an HTTP CONNECT proxy
# (scripts/e2e/testproxy.py, started in this container), with the vault SSH key (the name
# `localhost`, resolved by the proxy) and with the password login testenv-ssh (matched by its
# URI 127.0.0.1). sesad cannot scan the host key through a proxy: the first contact learns it
# through the proxy (first approval), then the command is approved (second approval).
e2e_ssh_proxy() {
  command -v python3 >/dev/null 2>&1 || apt-get install -y -qq --no-install-recommends python3 >/dev/null 2>&1
  command -v python3 >/dev/null 2>&1 || { skip "ssh --proxy: python3 not installable in the container"; return 0; }
  python3 -I /e2e-lib/testproxy.py 19080 "$W/proxy.log" >"$W/proxy.out" 2>&1 &
  local proxy_pid=$!
  sleep 0.5
  # approves every request of the run until it ends; writes the pending JSON to $W/proxy.pending
  approve_while() {
    local id n
    for ((n = 0; n < 600; n++)); do
      kill -0 "$1" 2>/dev/null || return 0
      pending_json >"$W/proxy.pend.one"
      id="$(grep -o '"id":"[^"]*"' "$W/proxy.pend.one" | head -1 | cut -d'"' -f4)"
      if [ -n "$id" ]; then "$SESA" pending --json >>"$W/proxy.pending" 2>/dev/null; "$SESA" decide "$id" --approve --duration once >/dev/null 2>&1; fi
      sleep 0.1
    done
  }
  # the inventory is in the vault and outlives a run: forget the hosts so that both are first contacts
  "$SESA" hosts forget localhost --yes >/dev/null 2>&1
  "$SESA" hosts forget 127.0.0.1 --yes >/dev/null 2>&1
  proxied() { # NAME URL HOST [OPTIONS...]
    : >"$W/proxy.pending"
    SESA_PROXY_AUTH=proxyuser:proxy-dummy-pw timeout 60 "$SESA" ssh --proxy "$2" "${@:4}" -p 18022 "sesa@$3" --reason e2e-proxy -- echo "via-$1" \
      >"$W/proxy-$1.out" 2>"$W/proxy-$1.err" &
    local sp=$!
    approve_while "$sp"
    wait "$sp"
  }
  proxied socks socks5h://127.0.0.1:19080 localhost --key testenv-ssh-key
  local rc=$?
  check "ssh --proxy socks5h: exit 0, command ran" bash -c "[ $rc -eq 0 ] && grep -q '^via-socks' '$W/proxy-socks.out'" || sed 's/^/    | /' "$W/proxy-socks.err"
  check "ssh --proxy socks5h: first contact learned the key through the proxy, approval names it" bash -c "grep -q 'learn the host key only' '$W/proxy.pending' && grep -q 'ssh -i SHA256:[^ ]* -p 18022 --proxy socks5h://proxyuser:\*\*\*@127.0.0.1:19080 sesa@localhost echo via-socks' '$W/proxy.pending'"
  check "ssh --proxy socks5h: the proxy carried the connection to the name" grep -q '^socks5 localhost:18022' "$W/proxy.log"
  check "ssh --proxy socks5h: the host is in the inventory" bash -c "'$SESA' hosts list | grep -q localhost"
  proxied http http://127.0.0.1:19080 127.0.0.1
  rc=$?
  check "ssh --proxy http: exit 0, command ran" bash -c "[ $rc -eq 0 ] && grep -q '^via-http' '$W/proxy-http.out'" || sed 's/^/    | /' "$W/proxy-http.err"
  check "ssh --proxy http: password login, approval names it" grep -q 'ssh --password [0-9a-f-]* -p 18022 --proxy http://proxyuser:\*\*\*@127.0.0.1:19080 sesa@127.0.0.1 echo via-http' "$W/proxy.pending"
  check "ssh --proxy http: the proxy carried the connection" grep -q '^http 127.0.0.1:18022' "$W/proxy.log"
  check "ssh --proxy: no proxy or ssh password in output, logs or audit" bash -c "! grep -qF -e proxy-dummy-pw -e '$SSH_PW' '$W/proxy-socks.out' '$W/proxy-socks.err' '$W/proxy-http.out' '$W/proxy-http.err' '$W/proxy.pending' '$W/sesad.log' '$XDG_STATE_HOME/sesa/audit.jsonl'"
  kill "$proxy_pid" 2>/dev/null
  wait "$proxy_pid" 2>/dev/null
}

# A1 (ADR 0019): compare without reveal. The seeded login `uri-domain (test)` has the dummy
# password "uri-domain-pw-Dummy-1". Candidates come from stdin / a file; the value is never printed.
e2e_verify() {
  local pw="uri-domain-pw-Dummy-1" rc ap
  approve_maybe &
  ap=$!
  printf '%s\n' "$pw" | "$SESA" verify --item 'uri-domain (test)' --field password --candidate-stdin --reason e2e-verify >"$W/ver1.out" 2>"$W/ver1.err"
  rc=$?; wait $ap
  check "verify: matching candidate -> match (exit 0), value not printed" bash -c "[ $rc -eq 0 ] && grep -qx match '$W/ver1.out' && ! grep -qF '$pw' '$W/ver1.out' '$W/ver1.err'"
  printf '%s\n' "not-the-password" | "$SESA" verify --item 'uri-domain (test)' --field password --candidate-stdin --reason e2e-verify >"$W/ver2.out" 2>"$W/ver2.err"
  rc=$?
  check "verify: different candidate -> no_match (exit 7), no new approval (compare grant covers it)" bash -c "[ $rc -eq 7 ] && grep -qx no_match '$W/ver2.out'"
  mkdir -p "$W/proj" && printf 'APP_PW=%s\nOTHER=x\n' "$pw" >"$W/proj/ver.env" && printf 'APP_PW=%s\n' "$pw" >"$W/ver-outside.env"
  SESA_PROJECT="$W/proj" "$SESA" verify --item 'uri-domain (test)' --field password --candidate-file "$W/proj/ver.env" --extract env:APP_PW --reason e2e-verify >"$W/ver3.out" 2>"$W/ver3.err"
  rc=$?
  check "verify: env:KEY extract from a file inside the project -> match" bash -c "[ $rc -eq 0 ] && grep -qx match '$W/ver3.out'"
  SESA_PROJECT="$W/proj" "$SESA" verify --item 'uri-domain (test)' --field password --candidate-file "$W/ver-outside.env" --extract env:APP_PW --reason e2e-verify >"$W/ver3b.out" 2>"$W/ver3b.err"
  rc=$?
  check "verify: a candidate file outside the project is refused" bash -c "[ $rc -ne 0 ] && grep -q 'outside the project' '$W/ver3b.err'"
  check "verify: audit has secret_verified without the value" bash -c "'$SESA' log -n 50 2>/dev/null | grep -q secret_verified && ! '$SESA' log -n 50 2>/dev/null | grep -qF '$pw'"
  # a compare-only grant does not read (field `username`: no read grant exists for it)
  approve_maybe &
  ap=$!
  printf '%s\n' "not-the-user" | "$SESA" verify --item 'uri-domain (test)' --field username --candidate-stdin --reason e2e-verify >"$W/ver4a.out" 2>"$W/ver4a.err"
  rc=$?; wait $ap
  check "verify: compare of username -> no_match (exit 7)" bash -c "[ $rc -eq 7 ]"
  "$SESA" run --no-wait --item 'uri-domain (test)' --map X=username --reason e2e-verify -- true >"$W/ver4.out" 2>"$W/ver4.err"
  rc=$?
  check "verify: a compare-only grant does not serve reads (run exits 6, pending)" bash -c "[ $rc -eq 6 ]"
  local vid
  vid="$(pending_json | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
  [ -n "$vid" ] && "$SESA" decide "$vid" --deny >/dev/null 2>&1
  # the secret_id of a resolved item is accepted as item
  approve_maybe &
  ap=$!
  "$SESA" run --item 'uri-domain (test)' --map X=password --reason e2e-secret-id -- true >"$W/ver5.out" 2>"$W/ver5.err"
  rc=$?; wait $ap
  local sid
  sid="$(grep -o 'secret_id [^ ]*' "$W/ver5.err" | head -1 | cut -d' ' -f2)"
  check "secret_id: printed on stderr after a run (vw://...)" bash -c "[ $rc -eq 0 ] && printf '%s' '$sid' | grep -q '^vw://'"
  "$SESA" run --item "$sid" --map X=password --reason e2e-secret-id -- true >"$W/ver6.out" 2>"$W/ver6.err"
  rc=$?
  check "secret_id: accepted as item (covered by the grant, exit 0)" bash -c "[ $rc -eq 0 ]"
}

# attachments (P2.11): the seeded login `attachment-demo (test)` of alice has a text attachment
# `dummy.pem` and a 128-byte binary `dummy.bin` (run seed). Delivered as files in all three modes;
# only hashes and lengths are printed. Also: an agent-created attachment is uploaded and placed.
e2e_attachments() {
  local pem_h bin_h rc ap mode
  pem_h="$(printf '%s\n%s\n%s\n%s\n' '-----BEGIN DUMMY CERTIFICATE-----' 'ZHVtbXktY2VydC1saW5lLW9uZS0wMDAx' 'ZHVtbXktY2VydC1saW5lLXR3by0wMDAy' '-----END DUMMY CERTIFICATE-----' | sha256sum | cut -d' ' -f1)"
  bin_h="$({ head -c 64 /dev/zero; head -c 64 /dev/zero | tr '\0' '\377'; } | sha256sum | cut -d' ' -f1)"
  for mode in memfd fifo tmpfs; do
    approve_maybe &
    ap=$!
    "$SESA" run --item 'attachment-demo (test)' --file CERT=attachment:dummy.pem --file-mode $mode --reason e2e-attach \
      -- sh -c 'sha256sum < "$CERT"; case "$CERT" in /proc/self/fd/*) echo memfd-path;; esac' >"$W/att-$mode.out" 2>"$W/att-$mode.err"
    rc=$?; wait $ap
    check "attachment $mode: dummy.pem delivered, sha256 matches" bash -c "[ $rc -eq 0 ] && grep -q '^$pem_h' '$W/att-$mode.out'"
    check "attachment $mode: no content in output or errors" bash -c "! grep -q 'DUMMY CERTIFICATE' '$W/att-$mode.out' '$W/att-$mode.err'"
  done
  check "attachment memfd: path is /proc/self/fd/N" grep -q memfd-path "$W/att-memfd.out"
  approve_maybe &
  ap=$!
  "$SESA" run --item 'attachment-demo (test)' --file BLOB=attachment:dummy.bin --reason e2e-attach \
    -- sh -c 'sha256sum < "$BLOB"; echo size=$(wc -c < "$BLOB")' >"$W/att-bin.out" 2>"$W/att-bin.err"
  rc=$?; wait $ap
  check "attachment binary: sha256 and size (128) match" bash -c "[ $rc -eq 0 ] && grep -q '^$bin_h' '$W/att-bin.out' && grep -q '^size=128' '$W/att-bin.out'"
  # {{file:NAME}} placeholder in the command line, memfd is readable by a grandchild
  approve_maybe &
  ap=$!
  "$SESA" run --item 'attachment-demo (test)' --file CERT=attachment:dummy.pem --reason e2e-attach \
    -- sh -c 'cat {{file:CERT}} | sha256sum' >"$W/att-ph.out" 2>"$W/att-ph.err"
  rc=$?; wait $ap
  check "attachment: {{file:CERT}} placeholder in the command" bash -c "[ $rc -eq 0 ] && grep -q '^$pem_h' '$W/att-ph.out'"
  # attachment targets must use --file; reveal is refused
  timeout 30 "$SESA" run --item 'attachment-demo (test)' --map X=attachment:dummy.pem --reason e2e-attach -- true >"$W/att-m.out" 2>"$W/att-m.err"
  check "attachment in --map is refused with a hint" bash -c "[ $? -ne 0 ] && grep -q -- '--file' '$W/att-m.err'"
  # agent-created attachment: upload to the inbox item, place it, deliver it again
  local nm="e2e-attach-$SUFA" in="$W/client.pem" sid
  printf '%s\n%s\n' '-----BEGIN DUMMY CERTIFICATE-----' 'YWdlbnQtY3JlYXRlZC1kdW1teS1saW5lLTAwMDE=' >"$in"
  local want_h; want_h="$(sha256sum <"$in" | cut -d' ' -f1)"
  "$SESA" secret new --name "$nm" --attach "client.pem=$in" --purpose "e2e attachment" >"$W/att-new.out" 2>&1
  sid="$(grep -o 'secret_id: [0-9a-f-]\{36\}' "$W/att-new.out" | head -1 | awk '{print $2}')"
  check "secret new --attach creates an inbox entry" bash -c "[ -n '$sid' ]"
  check "inbox shows the attachment size" bash -c "'$SESA' inbox show '$sid' | grep -q 'size:'"
  check "place the attachment secret into the personal vault" "$SESA" inbox place "$sid" --personal
  approve_maybe &
  ap=$!
  "$SESA" run --item "$nm" --file CERT=attachment:client.pem --reason e2e-attach -- sh -c 'sha256sum < "$CERT"' >"$W/att-new-run.out" 2>"$W/att-new-run.err"
  rc=$?; wait $ap
  check "placed attachment is delivered with the original hash (upload/download roundtrip)" bash -c "[ $rc -eq 0 ] && grep -q '^$want_h' '$W/att-new-run.out'"
  check "no attachment content in the daemon log or audit log" bash -c "! grep -q 'DUMMY CERTIFICATE\|ZHVtbXktY2VydC1saW5l' '$W/sesad.log' '$XDG_STATE_HOME/sesa/audit.jsonl'"
}

# ssh-agent (P2.10): the sesa agent socket serves the vault's SSH key; `ssh` logs in to the test sshd
# (public key auth, authorized_keys written by `seed`); every signature needs an approval.
pending_json() { "$SESA" pending --json 2>/dev/null | tr -d ' \n'; }
# approve_ssh DURATION [PATTERN]: waits for a pending ssh request, keeps its JSON in $W/ssh-pending.json.
approve_ssh() {
  local i id j
  for ((i = 0; i < 300; i++)); do
    j="$(pending_json)"
    id="$(printf '%s' "$j" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
    if [ -n "$id" ]; then
      printf '%s' "$j" >"$W/ssh-pending.json"
      if [ "$1" = deny ]; then "$SESA" decide "$id" --deny >/dev/null 2>&1; return $?; fi
      if [ -n "${2:-}" ]; then "$SESA" decide "$id" --approve --duration "$1" --renew 1h --command-pattern "$2" >/dev/null 2>&1
      else "$SESA" decide "$id" --approve --duration "$1" --renew 1h >/dev/null 2>&1; fi
      return $?
    fi
    sleep 0.1
  done
  return 1
}
e2e_ssh_agent() {
  local OPTS="-o IdentitiesOnly=no -o PreferredAuthentications=publickey -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$W/known_hosts -o HashKnownHosts=yes -p 18022"
  local PUB; PUB="$(cut -d' ' -f2 /data/ssh/authorized_keys 2>/dev/null)"
  [ -n "$PUB" ] || { skip "ssh-agent: /data/ssh/authorized_keys missing (run seed)"; return 0; }
  command -v ssh-keygen >/dev/null 2>&1 || { skip "ssh-agent: ssh-keygen missing"; return 0; }
  eval "$("$SESA" ssh-agent env)"
  check "sesa ssh-agent env points to the daemon's agent socket" bash -c "[ '$SSH_AUTH_SOCK' = '$XDG_RUNTIME_DIR/ssh-agent.sock' ] && [ -S '$SSH_AUTH_SOCK' ]"
  check "sesa ssh-agent status: enabled and listening" bash -c "'$SESA' ssh-agent status | grep -q 'enabled (listening)'"
  check "sesa ssh-agent keys lists the vault key" bash -c "'$SESA' ssh-agent keys | grep -q testenv-ssh-key"
  check "ssh-add -L lists the vault key (no private key in the agent output)" bash -c "ssh-add -L | grep -q '$PUB' && ! ssh-add -L | grep -q PRIVATE"
  check "ssh-add cannot add keys to the read-only agent" bash -c "ssh-keygen -q -t ed25519 -N '' -f '$W/other' && ! ssh-add '$W/other' 2>/dev/null"
  # 1. first login, approved once
  # shellcheck disable=SC2086
  ssh $OPTS sesa@127.0.0.1 'echo ssh-agent-ok' >"$W/ssha1.out" 2>"$W/ssha1.err" &
  local sp=$!
  check "ssh login: approval request appears and is approved once" approve_ssh once
  wait "$sp"; local rc=$?
  check "ssh login through the sesa agent succeeds" bash -c "[ $rc -eq 0 ] && grep -q ssh-agent-ok '$W/ssha1.out'"
  check "approval shows key, fingerprint, ssh_userauth with user sesa and a verified host key" bash -c "grep -q '\"key_name\":\"testenv-ssh-key\"' '$W/ssh-pending.json' && grep -q '\"fingerprint\":\"SHA256:' '$W/ssh-pending.json' && grep -q '\"data_kind\":\"ssh_userauth\"' '$W/ssh-pending.json' && grep -q '\"user\":\"sesa\"' '$W/ssh-pending.json' && grep -q '\"host_key\":\"SHA256:' '$W/ssh-pending.json'"
  check "approval request names the ssh client process chain" bash -c "grep -q '\"process_chain\":\[\"[^\"]*/ssh\"' '$W/ssh-pending.json'"
  # 2. once is consumed: asks again; the host name now comes from known_hosts (hashed entry)
  # shellcheck disable=SC2086
  ssh $OPTS sesa@127.0.0.1 true >"$W/ssha2.out" 2>"$W/ssha2.err" &
  sp=$!
  check "second login asks again; remembered for 1h for this host only" approve_ssh 1h 'ssh-sign 127.0.0.1 *'
  wait "$sp"; rc=$?
  check "second login succeeds; host name resolved from known_hosts" bash -c "[ $rc -eq 0 ] && grep -q '\"host\":\"127.0.0.1\"' '$W/ssh-pending.json'"
  # 3. remembered grant: no approval needed
  # shellcheck disable=SC2086
  timeout 30 ssh $OPTS sesa@127.0.0.1 true >"$W/ssha3.out" 2>"$W/ssha3.err"; rc=$?
  check "third login succeeds without an approval (remembered host-bound grant)" bash -c "[ $rc -eq 0 ] && [ \$(printf '%s' \"\$('$SESA' pending --json 2>/dev/null)\" | grep -c '\"id\"') -eq 0 ]"
  # 4. denial
  for g in $("$SESA" grants 2>/dev/null | awk '/testenv-ssh-key/{print $1}'); do "$SESA" revoke "$g" >/dev/null 2>&1; done
  # shellcheck disable=SC2086
  ssh $OPTS sesa@127.0.0.1 true >"$W/ssha4.out" 2>"$W/ssha4.err" &
  sp=$!
  approve_ssh deny
  wait "$sp"; rc=$?
  check "denied approval: ssh login fails" bash -c "[ $rc -ne 0 ]"
  # 5. git-style signature (SSHSIG) through the same socket, verified with the public key
  printf 'signed by the sesa agent\n' >"$W/msg.txt"
  printf '%s sesa-testenv\n' "$(cut -d' ' -f1-2 /data/ssh/authorized_keys)" >"$W/key.pub"
  printf 'tester %s\n' "$(cut -d' ' -f1-2 /data/ssh/authorized_keys)" >"$W/allowed_signers"
  (cd "$W" && ssh-keygen -Y sign -U -f key.pub -n git msg.txt >"$W/sig.out" 2>&1) &
  sp=$!
  check "ssh-keygen -Y sign: approval shows the SSHSIG namespace" bash -c "$(declare -f approve_ssh pending_json); SESA='$SESA'; W='$W'; approve_ssh once && grep -q '\"data_kind\":\"sshsig\"' '$W/ssh-pending.json' && grep -q '\"namespace\":\"git\"' '$W/ssh-pending.json'"
  wait "$sp"
  check "SSHSIG signature verifies with ssh-keygen -Y verify" bash -c "cd '$W' && ssh-keygen -Y verify -f allowed_signers -I tester -n git -s msg.txt.sig <msg.txt"
  check "audit log has ssh_sign events (signed and denied)" bash -c "'$SESA' log -n 100 | grep ssh_sign | grep -q 'outcome=signed' && '$SESA' log -n 100 | grep ssh_sign | grep -q 'outcome=denied'"
  check "no private key material in the daemon log or the audit log" bash -c "! grep -q 'OPENSSH PRIVATE KEY' '$W/sesad.log' '$XDG_STATE_HOME/sesa/audit.jsonl'"
  unset SSH_AUTH_SOCK
}

# 7. dry run via MCP request_access consumes nothing, MCP run
mkfifo "$W/mcp.in"
"$SESA" mcp --agent e2e-agent <"$W/mcp.in" >"$W/mcp.out" 2>"$W/mcp.err" &
MCP_PID=$!
exec 3>"$W/mcp.in"
mcp_send() { printf '%s\n' "$1" >&3; }
mcp_wait() { for _ in $(seq 300); do grep -q "\"id\":$1[,}]" "$W/mcp.out" && return 0; sleep 0.1; done; return 1; }
mcp_result_ok() { grep "\"id\":$1[,}]" "$W/mcp.out" | grep -q '"isError":false'; }
mcp_send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}'
mcp_send '{"jsonrpc":"2.0","method":"notifications/initialized"}'
check "mcp initialize" mcp_wait 1
mcp_send '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_with_secrets","arguments":{"item":"vw://vw-plain/bob/Service%20API%20(test)","mapping":"SVC_TOKEN=field:token","reason":"e2e mcp","command":"echo token=$SVC_TOKEN"}}}'
check "approve mcp run" approve_next
check "mcp run_with_secrets result (no error)" bash -c "$(declare -f mcp_wait mcp_result_ok); W='$W'; mcp_wait 2 && mcp_result_ok 2"
check "mcp result contains no secret" bash -c "! grep -q 'hidden-dummy-token-1\|bob-Dummy-pw-1\|s3cret-Dummy-pw' '$W/mcp.out' && grep -q 'concealed by sesa' '$W/mcp.out'"
# 7b. sshpass against the sshd test container (user sesa, dummy password, item testenv-ssh)
if have_sshpass; then
  e2e_sshpass_cli
  e2e_sshpass_mcp
  e2e_sshpass_p_refused
  e2e_ssh_proxy
else
  skip "sshpass section (openssh-client/sshpass not installable in the container, or sshd test container not running)"
fi
e2e_multi_items
e2e_render
e2e_pty
e2e_uri_items
# TOTP: `--map ...=totp` delivers the current code, checked by a real verifier. The Keycloak user
# `otp-user` has an OTP credential (realm import); the seeded login `keycloak-otp (test)` of alice holds
# the same seed. The client `otp-test` uses the direct access grant. Only "ok"/"rejected" is printed.
e2e_totp_keycloak() {
  command -v curl >/dev/null 2>&1 \
    || (apt-get update -qq && apt-get install -y -qq --no-install-recommends curl) >/dev/null 2>&1
  command -v curl >/dev/null 2>&1 || { skip "totp keycloak: curl not available"; return 0; }
  curl -fsS -o /dev/null --max-time 10 http://localhost:18081/realms/sesa/.well-known/openid-configuration 2>/dev/null \
    || { skip "totp keycloak: Keycloak is not up"; return 0; }
  # $1: good (the delivered code) | wrong (another 6-digit code) | none (no code). Parameters go to
  # curl on stdin (printf is a shell builtin), so no value is in an argument list.
  cat >"$W/kc-login.sh" <<'KC'
otp=$KC_OTP
case $1 in
  wrong) otp=$(printf '%06d' $(( (1$KC_OTP - 1000000 + 500000) % 1000000 ))) ;;
  none) otp= ;;
esac
r=$(printf 'grant_type=password&client_id=otp-test&username=%s&password=%s%s' "$KC_USER" "$KC_PASS" "${otp:+&totp=$otp}" \
  | curl -s --max-time 20 -d @- http://localhost:18081/realms/sesa/protocol/openid-connect/token)
case $r in
  *'"access_token"'*) echo ok ;;
  *) echo "rejected: $(printf %s "$r" | sed -n 's/.*"error":"\([a-z_]*\)".*/\1/p')"; exit 1 ;;
esac
KC
  kc_run() { # kc_run MODE
    local ap rc
    approve_maybe &
    ap=$!
    "$SESA" run --item 'keycloak-otp (test)' --map KC_USER=username,KC_PASS=password,KC_OTP=totp --reason e2e-totp \
      -- sh "$W/kc-login.sh" "$1" >"$W/kc-$1.out" 2>"$W/kc-$1.err"
    rc=$?; wait $ap; return $rc
  }
  # Keycloak accepts a code only once: if an earlier run used this window's code, take the next one.
  # shellcheck disable=SC2329 # called in the bash -c below (declare -f)
  kc_good() { kc_run good && return 0; sleep $((31 - $(date +%s) % 30)); kc_run good; }
  check "totp keycloak: login with the delivered code succeeds" bash -c "$(declare -f kc_good kc_run approve_maybe approve_next_timeout); SESA='$SESA'; W='$W'; kc_good && grep -qx ok '$W/kc-good.out'" \
    || cat "$W/kc-good.out" "$W/kc-good.err" >&2
  kc_run wrong
  local rc=$?
  check "totp keycloak: a wrong code is rejected" bash -c "[ $rc -ne 0 ] && grep -qx 'rejected: invalid_grant' '$W/kc-wrong.out'"
  kc_run none
  rc=$?
  check "totp keycloak: a login without a code is rejected" bash -c "[ $rc -ne 0 ] && grep -qx 'rejected: invalid_grant' '$W/kc-none.out'"
  check "totp keycloak: no password or seed in the output, daemon log or audit log" bash -c "! grep -q 'sesa-test-only-otp-user\|sesa-test-only-totp1\|ONSXGYJNORSXG5BNN5XGY6JNORXXI4BR' '$W'/kc-good.* '$W'/kc-wrong.* '$W'/kc-none.* '$W/sesad.log' '$XDG_STATE_HOME/sesa/audit.jsonl'"
}
e2e_totp_keycloak
# Passkeys (ADR 0046): a passkey of the Keycloak user `passkey-user` is registered into the seeded
# login `keycloak-passkey (test)` of alice and used for a passwordless login (scripts/e2e/).
e2e_passkey_keycloak() {
  command -v python3 >/dev/null 2>&1 \
    || (apt-get update -qq && apt-get install -y -qq --no-install-recommends python3) >/dev/null 2>&1
  command -v python3 >/dev/null 2>&1 || { skip "passkey keycloak: python3 not available"; return 0; }
  python3 -c 'import urllib.request as u; u.urlopen("http://localhost:18081/realms/sesa/.well-known/openid-configuration", timeout=10)' 2>/dev/null \
    || { skip "passkey keycloak: Keycloak is not up"; return 0; }
  SESA="$SESA" W="$W" python3 -I /e2e-lib/passkey_keycloak.py
  FAILS=$((FAILS + $?))
  check "passkey keycloak: no password or private key in the output, daemon log or audit log" \
    bash -c "! grep -q 'sesa-test-only-passkey-user\|MIGHAgEAMBMGByqGSM49' '$W/mcp.out' '$W/sesad.log' '$XDG_STATE_HOME/sesa/audit.jsonl'"
}
e2e_passkey_keycloak
# Sends (P2.12): the agent shares a value through a Bitwarden Send; the approver (headless
# `decide`) gets URL and password; an anonymous recipient (SDK probe `probe_send_fetch`) opens it and
# the content hash is compared. Only hashes are printed.
sendprobe() { # sendprobe MODE SHA256 URL [PASSWORD] [expect-fail]
  SESA_PROBE_SEND_MODE="$1" SESA_PROBE_SEND_SHA256="$2" SESA_PROBE_SEND_URL="$3" SESA_PROBE_SEND_PW="${4:-}" SESA_PROBE_SEND_EXPECT="${5:-}" \
    "$SESA_PROBE_EXE" --ignored --exact probe_send_fetch --nocapture >"$W/snd-probe.out" 2>&1
  grep -q 'PROBE-OK' "$W/snd-probe.out" || { grep -E -A4 "panicked|PROBE-|file access" "$W/snd-probe.out" | cut -c1-300; return 1; }
}
# Approves the next pending send request headless; prints the approver JSON to $1.
approve_send_next() {
  local i id
  for ((i = 0; i < 300; i++)); do
    id="$("$SESA" pending --json 2>/dev/null | tr -d ' \n' | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
    if [ -n "$id" ]; then "$SESA" --json decide "$id" --approve $2 >"$1" 2>/dev/null; return $?; fi
    sleep 0.1
  done
  return 1
}
jget() { python3 -c 'import sys,json; print(json.load(open(sys.argv[1])).get(sys.argv[2]) or "")' "$1" "$2" 2>/dev/null \
  || sed -n 's/.*"'"$2"'": *"\([^"]*\)".*/\1/p' "$1" | head -1; }
e2e_sends() {
  local want_h rc ap url pw sid att_h
  # reference hash of the value, computed the way a command would see it (no output of the value)
  approve_maybe &
  ap=$!
  "$SESA" run --item 'DB prod (test)' --map P=password --reason e2e-send-ref -- sh -c 'printf %s "$P" | sha256sum' >"$W/snd-ref.out" 2>/dev/null
  wait $ap
  want_h="$(cut -d' ' -f1 <"$W/snd-ref.out" | head -1)"
  check "send: reference hash of the item value" test "${#want_h}" -eq 64 || return 0
  # 1. text send, one field, password protected, URL delivered to the agent too
  approve_send_next "$W/snd-appr1.json" "--password --max-access 1 --expires 1h" &
  ap=$!
  "$SESA" --json share --item 'DB prod (test)' --field password --recipient e2e-recipient --reason e2e-send \
    --max-access 1 --expires 1h --password --deliver agent >"$W/snd-agent1.json" 2>"$W/snd-agent1.err"
  rc=$?; wait $ap
  url="$(jget "$W/snd-agent1.json" url)"; pw="$(jget "$W/snd-appr1.json" password)"; sid="$(jget "$W/snd-agent1.json" send_id)"
  local aurl; aurl="$(jget "$W/snd-appr1.json" url)"
  check "send: share approved, agent got id and URL, approver got URL and password" bash -c "[ $rc -eq 0 ] && [ -n '$url' ] && [ -n '$pw' ] && [ -n '$sid' ] && [ '$url' = '$aurl' ]"
  check "send: agent output has no password" bash -c "! grep -qF -e '$pw' '$W/snd-agent1.json' '$W/snd-agent1.err'"
  check "send: anonymous recipient opens the text Send with the password, hash matches" sendprobe text "$want_h" "$url" "$pw"
  check "send: second access fails (max access 1)" sendprobe text "$want_h" "$url" "$pw" fail
  check "send: sends list shows it as exhausted or accessed" bash -c "'$SESA' sends list | grep -q '$sid'"
  check "send: audit has send_created without the key" bash -c "'$SESA' log -n 50 | grep -q send_created && ! '$SESA' log -n 50 | grep -qF '${url##*/}'"
  # 2. file send (attachment), URL for the approver only (deliver approver)
  att_h="$(printf '%s\n%s\n%s\n%s\n' '-----BEGIN DUMMY CERTIFICATE-----' 'ZHVtbXktY2VydC1saW5lLW9uZS0wMDAx' 'ZHVtbXktY2VydC1saW5lLXR3by0wMDAy' '-----END DUMMY CERTIFICATE-----' | sha256sum | cut -d' ' -f1)"
  approve_send_next "$W/snd-appr2.json" "--deliver approver" &
  ap=$!
  "$SESA" --json share --item 'attachment-demo (test)' --attachment dummy.pem --recipient e2e-recipient --reason e2e-send \
    --max-access 1 --expires 1h >"$W/snd-agent2.json" 2>"$W/snd-agent2.err"
  rc=$?; wait $ap
  url="$(jget "$W/snd-appr2.json" url)"; sid="$(jget "$W/snd-agent2.json" send_id)"
  check "send: file send approved, approver has the URL, agent only the id" bash -c "[ $rc -eq 0 ] && [ -n '$url' ] && [ -n '$sid' ] && ! grep -q '#/send/' '$W/snd-agent2.json'"
  check "send: anonymous recipient downloads the file Send, sha256 matches" sendprobe file "$att_h" "$url"
  check "send: file send second access fails" sendprobe file "$att_h" "$url" "" fail
  # 3. revoke
  approve_send_next "$W/snd-appr3.json" "--max-access 3 --expires 1h" &
  ap=$!
  "$SESA" --json share --item 'DB prod (test)' --field password --recipient e2e-recipient --reason e2e-send --max-access 3 --expires 1h --deliver agent >"$W/snd-agent3.json" 2>/dev/null
  wait $ap
  url="$(jget "$W/snd-agent3.json" url)"; sid="$(jget "$W/snd-agent3.json" send_id)"
  check "send: third Send works before the revoke" sendprobe text "$want_h" "$url"
  check "send: sends revoke" "$SESA" sends revoke "$sid"
  check "send: revoked Send can no longer be opened" sendprobe text "$want_h" "$url" "" fail
  check "send: sends list shows revoked" bash -c "'$SESA' sends list | grep '$sid' | grep -q revoked"
  check "send: no URL key or password in the daemon log" bash -c "! grep -qF -e '${url##*/}' -e '$pw' '$W/sesad.log'"
}

SUFA="$(date +%s)"
e2e_attachments
e2e_verify
e2e_sends
if have_sshpass; then e2e_ssh_agent; else skip "ssh-agent section (openssh-client not installable in the container)"; fi

# ---------------- relay over ssh (P3.1, ADR 0016) ----------------
# The sshd container is the remote host; this container is the laptop (daemon + approver). The relay
# runs in the sshd container, `ssh -R` forwards its upstream socket to this container's daemon.
# Approves the next pending request after saving its JSON (to inspect the caller) in $1.
approve_capture() {
  local i id
  for ((i = 0; i < 600; i++)); do
    "$SESA" pending --json >"$1.tmp" 2>/dev/null
    id="$(tr -d ' \n' <"$1.tmp" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
    if [ -n "$id" ]; then mv "$1.tmp" "$1"; "$SESA" decide "$id" --approve --duration 1h --renew 1h ${2:-} >/dev/null 2>&1; return $?; fi
    sleep 0.1
  done
  return 1
}
# Vault-compatible API (H4a, ADR 0026). `sesa run --vault` puts VAULT_ADDR/VAULT_TOKEN into the child's
# environment only; the child reads the dummy value from the KV v2 path through curl (the token header
# goes through stdin, never through argv). The value is only compared (grep -q), never printed.
VAULT_CURL='printf "X-Vault-Token: %s\n" "$VAULT_TOKEN" | curl -s --unix-socket "${VAULT_ADDR#unix://}" -H @-'
e2e_vault() {
  if ! command -v curl >/dev/null 2>&1; then
    apt-get install -y -qq --no-install-recommends curl >/dev/null 2>&1 || true
  fi
  command -v curl >/dev/null 2>&1 || { skip "vault api: curl not available"; return 0; }
  local VS="$XDG_RUNTIME_DIR/vault.sock" P="http://sesa/v1/sesa/data/vw-sso/alice/personal/testenv-ssh"
  check "vault api: socket exists (0600)" bash -c "[ -S '$VS' ] && [ \"\$(stat -c %a '$VS')\" = 600 ]"
  check "vault api: sys/health reports unsealed, no token needed" bash -c "curl -s --unix-socket '$VS' http://sesa/v1/sys/health | grep -q '\"sealed\":false'"
  check "vault api: no token is refused (403)" bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' --unix-socket '$VS' $P)\" = 403 ]"
  check "sesa vault status names the socket" bash -c "'$SESA' vault status | grep -q 'unix://$VS'"
  "$SESA" run --vault --agent e2e-agent -- sh -c "$VAULT_CURL $P" >"$W/vault1.out" 2>"$W/vault1.err" &
  local vp=$!
  check "vault api: the read needs an approval; it names the Vault API, the target path and the curl process" bash -c "$(declare -f approve_capture); SESA='$SESA'; approve_capture '$W/vault-pending.json' && j=\$(tr -d ' \n' <'$W/vault-pending.json') && echo \"\$j\" | grep -q '\"helper\":\"vault\"' && echo \"\$j\" | grep -q 'sesa/data/vw-sso/alice/personal/testenv-ssh' && echo \"\$j\" | grep -q 'curl'"
  wait "$vp"
  check "vault api: the response carries the KV v2 data (dummy password) and no notes" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$W/vault1.out' && grep -q '\"username\":\"sesa\"' '$W/vault1.out' && ! grep -q '\"notes\"' '$W/vault1.out'"
  check "vault api: the token is not in the sesa output or the logs" bash -c "! grep -q 'sesa_' '$W/vault1.err'"
  "$SESA" run --vault --agent e2e-agent -- sh -c "$VAULT_CURL -o /dev/null -w '%{http_code}' $P" >"$W/vault2.out" 2>"$W/vault2.err"
  check "vault api: the second read is covered by the grant (no approval)" bash -c "grep -q '^200' '$W/vault2.out'"
  "$SESA" run --vault --agent e2e-agent -- sh -c "$VAULT_CURL -o /dev/null -w '%{http_code}' -X POST http://sesa/v1/auth/token/create -d '{}'" >"$W/vault3.out" 2>&1
  check "vault api: child token creation is refused (403)" bash -c "grep -q '403' '$W/vault3.out'"
  check "vault api: audit has vault_api_read (outcome=read), no value" bash -c "'$SESA' log -n 100 | grep vault_api_read | grep -q 'outcome=read' && ! '$SESA' log -n 200 | grep -q '$SSH_PW'"
  check "vault api: the status report counts the read" bash -c "'$SESA' status --json | tr -d ' \n' | grep -q '\"vault_api\":[1-9]'"
  check "vault api: sesa integrate terraform --print shows the provider (no address, pinned version)" bash -c "'$SESA' integrate terraform --print | grep -q 'skip_child_token' && '$SESA' integrate terraform --print | grep -q '~> 5.14' && ! '$SESA' integrate terraform --print | grep -q 'address *='"
  mkdir -p "$W/tf" && check "vault api: sesa integrate terraform --yes writes the managed file (idempotent)" bash -c "cd '$W/tf' && '$SESA' integrate terraform --yes >/dev/null && grep -q skip_child_token sesa_vault.tf && '$SESA' integrate terraform --yes | grep -q 'up to date'"
}
# OpenTofu with the hashicorp/vault provider against the Vault API (H4a). The provider cannot use
# `unix://` ("non-transport transport", verified with provider 4.8/5.0/5.14), so this runs through the
# ephemeral loopback bridge of `sesa run --vault-tcp` (no daemon TCP listener). Proof without printing the value: an
# ephemeral resource is used in a provisioner environment; the shell compares sha256 against a
# variable and prints only "proof-ok". The state must not contain the dummy value; the data-source
# variant must (documented warning). State files are removed right after the check.
tofu_dump() { # diagnostics on failure (value masked)
  local f; for f in "$@"; do [ -f "$f" ] && { echo "--- $f"; tail -c 2500 "$f" | sed "s/$SSH_PW/<dummy>/g"; }; done
}
e2e_vault_tofu() {
  command -v tofu >/dev/null 2>&1 || { skip "vault api: tofu not available"; return 0; }
  local T="$W/tf" D="$W/tf-data" exp TOFU_FAILS0=$FAILS
  exp="$(printf %s "$SSH_PW" | sha256sum | cut -d' ' -f1)"
  mkdir -p "$W/plugcache" "$D" "$T"
  [ -d /tofu-plugins-ro ] && cp -a /tofu-plugins-ro/. "$W/plugcache/" 2>/dev/null
  # Offline, deterministic init: the copied plugin cache is a filesystem mirror for hashicorp/vault.
  cat >"$W/tofurc" <<RC
provider_installation {
  filesystem_mirror {
    path    = "$W/plugcache"
    include = ["registry.opentofu.org/hashicorp/vault"]
  }
  direct {
    exclude = ["registry.opentofu.org/hashicorp/vault"]
  }
}
RC
  export TF_CLI_CONFIG_FILE="$W/tofurc" TF_IN_AUTOMATION=1 TF_INPUT=0 CHECKPOINT_DISABLE=1 TF_VAR_expect_sha256="$exp"
  cat >"$T/proof.tf" <<'TF'
variable "expect_sha256" {
  type = string
}
ephemeral "vault_kv_secret_v2" "item" {
  mount = "sesa"
  name  = "vw-sso/alice/personal/testenv-ssh"
}
resource "terraform_data" "proof" {
  provisioner "local-exec" {
    command = "test \"$(printf %s \"$PW\" | sha256sum | cut -d' ' -f1)\" = \"$EXPECT\" && echo proof-ok"
    environment = {
      PW     = ephemeral.vault_kv_secret_v2.item.data["password"]
      EXPECT = var.expect_sha256
    }
  }
}
TF
  [ -f "$T/sesa_vault.tf" ] || ( cd "$T" && "$SESA" integrate terraform --yes >/dev/null )
  cp "$T/sesa_vault.tf" "$D/sesa_vault.tf"
  cat >"$D/data.tf" <<'TF'
data "vault_kv_secret_v2" "item" {
  mount = "sesa"
  name  = "vw-sso/alice/personal/testenv-ssh"
}
output "length" {
  sensitive = true
  value     = length(data.vault_kv_secret_v2.item.data["password"])
}
TF
  # The earlier checks left a grant for this item: revoke it so that the tofu read needs an approval.
  for g in $("$SESA" grants 2>/dev/null | awk '/testenv-ssh/ && !/testenv-ssh-key/{print $1}'); do "$SESA" revoke "$g" >/dev/null 2>&1; done
  local R="$SESA run --vault-tcp --agent e2e-agent --"
  check "tofu: init downloads/uses hashicorp/vault ~> 5.14 (through sesa run --vault-tcp)" bash -c "cd '$T' && $R tofu init -no-color >'$W/tofu-init.out' 2>&1 && grep -q 'hashicorp/vault' '$W/tofu-init.out'"
  ( cd "$T" && $R tofu plan -no-color >"$W/tofu-plan.out" 2>"$W/tofu-plan.err" ) &
  local tp=$!
  check "tofu: the ephemeral read needs an approval (helper vault, attributed to the sesa run process)" bash -c "$(declare -f approve_capture); SESA='$SESA'; approve_capture '$W/tofu-pending.json' && j=\$(tr -d ' \n' <'$W/tofu-pending.json') && echo \"\$j\" | grep -q '\"helper\":\"vault\"' && echo \"\$j\" | grep -q 'testenv-ssh' && echo \"\$j\" | grep -q '/sesa' && ! echo \"\$j\" | grep -q 'process unknown'"
  wait "$tp"; local prc=$?
  check "tofu: plan succeeds with the ephemeral resource" bash -c "[ $prc -eq 0 ] && grep -q 'Plan: 1 to add' '$W/tofu-plan.out'"
  ( cd "$T" && $R tofu apply -auto-approve -no-color >"$W/tofu-apply.out" 2>"$W/tofu-apply.err" ); local arc=$?
  check "tofu: apply succeeds and the provisioner proves the value arrived (sha256 matches)" bash -c "[ $arc -eq 0 ] && grep -q 'proof-ok' '$W/tofu-apply.out'"
  check "tofu: the ephemeral value is not in stdout, stderr or the state" bash -c "cd '$T' && ! grep -rqF -- '$SSH_PW' '$W'/tofu-*.out '$W'/tofu-*.err terraform.tfstate* && [ -f terraform.tfstate ]"
  ( cd "$D" && $R tofu init -no-color >"$W/tofu-d-init.out" 2>&1 && $R tofu apply -auto-approve -no-color >"$W/tofu-d-apply.out" 2>"$W/tofu-d-apply.err" ); local drc=$?
  check "tofu: the data source works (deprecated warning is fine)" bash -c "[ $drc -eq 0 ] && grep -q 'Apply complete' '$W/tofu-d-apply.out'"
  check "tofu: the data source DOES store the value in the state (documented warning); not in stdout/stderr" bash -c "grep -qF -- '$SSH_PW' '$D/terraform.tfstate' && ! grep -qF -- '$SSH_PW' '$W/tofu-d-apply.out' '$W/tofu-d-apply.err'"
  if [ "$FAILS" -gt "${TOFU_FAILS0:-0}" ]; then tofu_dump "$W"/tofu-pending.json "$W"/tofu-init.out "$W"/tofu-plan.out "$W"/tofu-plan.err "$W"/tofu-apply.out "$W"/tofu-apply.err "$W"/tofu-d-init.out "$W"/tofu-d-apply.err; fi
  rm -f "$D"/terraform.tfstate* "$T"/terraform.tfstate*
  local bo; bo="$("$SESA" run --vault-tcp --agent e2e-agent -- sh -c 'echo "$VAULT_ADDR"' 2>/dev/null)"
  check "tofu: the loopback bridge is gone after the command (127.0.0.1 only, random port)" bash -c "a='$bo'; case \"\$a\" in http://127.0.0.1:*) ;; *) exit 1;; esac; p=\${a##*:}; ! (exec 3<>/dev/tcp/127.0.0.1/\$p) 2>/dev/null"
  check "tofu: audit shows vault_api_read for the agent, without the value" bash -c "'$SESA' log -n 300 | grep vault_api_read | grep 'testenv-ssh' | grep -q 'outcome=read' && ! '$SESA' log -n 300 | grep -qF -- '$SSH_PW'"
}
# ---------------- hub mode (H1a, ADR 0027) ----------------
# A second daemon `sesad --hub` (own config/state/socket below $W/hub, account alice) opens the tunnel
# itself: `ssh -N -R` to a restricted second sshd that runs as user sesa in the sshd container on
# 127.0.0.1:18023 (the gateway). The relay on the gateway pairs with the HUB, the hub serves a
# `sesa run` and a Vault API read, restarts the tunnel and stops it when the gateway is removed. The
# desktop daemon of this run must not see any of it. Called from e2e_relay (needs its staged binaries).
HUB_PID=""
e2e_hub() {
  local R=/tmp/sesa-relay H="$W/hub" D=/tmp/sesa-relay/hubsshd HS="$W/hubsesa"
  # jobs sockets of the gateway's relay (H4b): only when the sshd container has the job user (see the outer part)
  local JOBS_CFG=""
  [ -n "${SESA_E2E_JOBS:-}" ] && JOBS_CFG='jobs_socket = "/tmp/sesa-jobs-e2e/agent.sock"\njobs_vault_socket = "/tmp/sesa-jobs-e2e/vault.sock"\njobs_socket_group = "sesa-jobs"\njobs_socket_mode = "0660"\n'
  mkdir -p "$H/config/sesa" "$H/state" "$H/run" "$H/home"; chmod 700 "$H" "$H/run"
  cat >"$HS" <<EOS
#!/bin/bash
export XDG_CONFIG_HOME="$H/config" XDG_STATE_HOME="$H/state" XDG_RUNTIME_DIR="$H/run" HOME="$H/home" SESA_SOCKET="$H/run/sesad.sock" SESA_STATE_DIR="$H/state/sesa"
exec "$SESA" "\$@"
EOS
  chmod 700 "$HS"
  hub_decide() { # $1 duration, $2 file for the pending JSON
    local i id
    for ((i = 0; i < 300; i++)); do
      "$HS" pending --json >"$2.tmp" 2>/dev/null
      id="$(tr -d ' \n' <"$2.tmp" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
      if [ -n "$id" ]; then mv "$2.tmp" "$2"; "$HS" decide "$id" --approve --duration "$1" --renew 1h >/dev/null 2>&1; return $?; fi
      sleep 0.1
    done
    return 1
  }
  hub_up() { "$HS" hub status --json 2>/dev/null | tr -d ' \n' | grep -q '"name":"gw1"[^}]*"state":"up"'; }
  hub_wait_up() { local i; for ((i = 0; i < 80; i++)); do hub_up && return 0; sleep 0.5; done; return 1; }
  hub_ssh_pid() { local p; for p in /proc/[0-9]*; do if tr '\0' ' ' <"$p/cmdline" 2>/dev/null | grep -q "^ssh .*-F $H/state/sesa/hub/ssh_config"; then basename "$p"; return 0; fi; done; return 1; }
  rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 "$@"; }
  export SSHPASS="$SSH_PW"
  # Diagnostics of a failed hub check: relevant outputs and log tails, secret values redacted.
  hub_redact() { sed -e "s|$SSH_PW|<redacted>|g; s|$ALICE_PW|<redacted>|g" | cut -c1-300; }
  hub_diag() {
    {
      echo "---- hub diagnostics for: $1"
      echo "-- hub status"; "$HS" hub status 2>&1 | tail -n 8
      echo "-- gateway forward dir"; rssh "ls -la /tmp/sesa-sesa/ 2>&1" 2>&1 | tail -n 8
      echo "-- relay status on the gateway"; rssh ". $R/env.sh; sesa relay status" 2>&1 | tail -n 8
      local f
      for f in hub-ragent hub-run hub-run2 hub-vault; do
        [ -f "$W/$f.err" ] && { echo "-- $f stderr"; tail -n 6 "$W/$f.err"; }
        [ -f "$W/$f.out" ] && echo "-- $f stdout: $(wc -c <"$W/$f.out") bytes (not shown)"
      done
      [ -f "$W/hub-ragent.out" ] && { echo "-- hub-ragent output"; tail -n 6 "$W/hub-ragent.out"; }
      echo "-- relay log (gateway)"; rssh "tail -n 15 $R/hub-relay.log" 2>&1
      echo "-- hub log"; tail -n 15 "$W/hub.log"
      echo "-- hub audit (last kinds)"; tail -n 6 "$H/state/sesa/audit.jsonl" | grep -o '"kind":"[a-z_]*"' | tr '\n' ' '; echo
    } 2>&1 | hub_redact >&2
  }
  dcheck() { check "$@" || { hub_diag "$1"; return 1; }; }

  cat >"$H/config/sesa/config.toml" <<TOML
[[instance]]
id = "vw-sso"
url = "http://localhost:18080"
sso = true

[[account]]
id = "alice"
instance = "vw-sso"
email = "alice@sesa.test"
auth = "password"
default = true

[hub]

[vault_api]
enabled = true

[approver]
cli_presence = "off"
TOML
  chmod 600 "$H/config/sesa/config.toml"
  ( export XDG_CONFIG_HOME="$H/config" XDG_STATE_HOME="$H/state" XDG_RUNTIME_DIR="$H/run" HOME="$H/home" SESA_STATE_DIR="$H/state/sesa"
    exec "$SESAD" --hub --foreground --socket "$H/run/sesad.sock" >"$W/hub.log" 2>&1 ) &
  HUB_PID=$!
  hub_up_daemon() { for _ in $(seq 100); do "$HS" status >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
  check "hub: sesad --hub starts headless (no GUI, no session watcher), starts locked" bash -c "$(declare -f hub_up_daemon); HS='$HS'; hub_up_daemon && grep -q 'hub mode: headless' '$W/hub.log' && ! \"\$HS\" status | grep -q unlocked" || return 1
  check "hub: unlock the vault on the hub terminal (sesa login)" bash -c "printf '%s\n' '$ALICE_PW' | '$HS' login alice --password-stdin"
  check "hub: sesa hub status without gateways says so" bash -c "'$HS' hub status | grep -q 'no gateways'"

  # The gateway: a restricted sshd of user sesa on 127.0.0.1:18023 (own host key, own authorized_keys).
  check "hub: sesa hub key creates the hub key (0600) and prints the restricted authorized_keys line" bash -c "'$HS' hub key >'$W/hubkey.out' && [ \"\$(stat -c %a '$H/state/sesa/hub/id_ed25519')\" = 600 ] && grep -q '^restrict,port-forwarding,command=\"/bin/false\" ssh-ed25519 ' '$W/hubkey.out'"
  local AKL; AKL="$(grep '^restrict,' "$W/hubkey.out")"
  rssh "kill \$(cat $D/sshd.pid 2>/dev/null) 2>/dev/null; rm -rf $D; mkdir -p $D && cd $D && ssh-keygen -q -t ed25519 -N '' -f hostkey
    printf '%s\n' '$AKL' > authorized_keys
    printf '%s\n' 'Port 18023' 'ListenAddress 127.0.0.1' 'HostKey $D/hostkey' 'AuthorizedKeysFile $D/authorized_keys' 'PidFile $D/sshd.pid' 'StrictModes no' 'StreamLocalBindUnlink yes' 'LogLevel ERROR' 'AllowTcpForwarding remote' 'AllowStreamLocalForwarding remote' 'PermitListen none' 'PermitTTY no' > sshd_config
    setsid /usr/sbin/sshd -f $D/sshd_config -E $D/sshd.log </dev/null >/dev/null 2>&1; sleep 1" >/dev/null 2>&1
  local FP; FP="$(rssh "ssh-keygen -lf $D/hostkey.pub" 2>/dev/null | awk '{print $2}')"
  check "hub: the gateway sshd answers on 18023 (host key fingerprint known)" bash -c "case '$FP' in SHA256:*) true;; *) false;; esac"
  rssh "pkill -f '^([^ ]+ --library-path [^ ]+ )?[^ ]*sesad( .*)? --relay'; sleep 1; rm -rf $R/cfg/sesa/relays $R/cfg/sesa/agents $R/cfg/sesa/relay.key $R/state/sesa /tmp/sesa-sesa /tmp/sesa-jobs-e2e; mkdir -m 700 /tmp/sesa-sesa
    printf '[relay]\nhost = \"e2e-hub-gw\"\nvault_api = true\n$JOBS_CFG' > $R/cfg/sesa/config.toml
    . $R/env.sh; setsid nohup $R/lib/ld-linux-x86-64.so.2 --library-path $R/lib $R/bin/sesad \"--relay\" >$R/hub-relay.log 2>&1 </dev/null &" >/dev/null 2>&1

  # The hub key can only forward: no command, no TCP forward (OpenSSH permitlisten does not take Unix paths).
  local HK="$H/state/sesa/hub/id_ed25519" KO="-i $H/state/sesa/hub/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p 18023"
  check "hub: the restricted hub key runs no command on the gateway" bash -c "! ssh $KO sesa@127.0.0.1 'echo hubkey-shell-ok' 2>&1 | grep -q hubkey-shell-ok"
  check "hub: the restricted hub key cannot open a TCP remote forward" bash -c "! timeout 6 ssh -N -o ExitOnForwardFailure=yes $KO -R 127.0.0.1:19999:127.0.0.1:1 sesa@127.0.0.1"

  # Add the gateway: a wrong fingerprint is refused and changes nothing; the right one is stored.
  cp "$H/config/sesa/config.toml" "$W/hub-cfg.before"
  check "hub gateway add: a wrong host key fingerprint is refused, nothing is written" bash -c "! '$HS' hub gateway add gw1 --ssh sesa@127.0.0.1 --ssh-option Port=18023 --known-host-fingerprint SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA >/dev/null 2>&1 && cmp -s '$H/config/sesa/config.toml' '$W/hub-cfg.before' && [ ! -s '$H/state/sesa/hub/known_hosts' ]"
  check "hub gateway add: an unsafe destination is refused" bash -c "! '$HS' hub gateway add bad --ssh '-oProxyCommand=x' --known-host-fingerprint '$FP' >/dev/null 2>&1 && ! '$HS' hub gateway add bad --ssh sesa@h --ssh-option ProxyCommand=x --known-host-fingerprint '$FP' >/dev/null 2>&1"
  check "hub gateway add: the right fingerprint stores the host key, the change is held (guarded)" bash -c "'$HS' hub gateway add gw1 --ssh sesa@127.0.0.1 --ssh-option Port=18023 --known-host-fingerprint '$FP' | grep -q 'held' && grep -q '^\[127.0.0.1\]:18023 ' '$H/state/sesa/hub/known_hosts' && grep -q '^name = \"gw1\"' '$H/config/sesa/config.toml'"
  sleep 2
  check "hub: sesa config pending lists hub.gateway; no tunnel before the confirmation" bash -c "'$HS' config pending | grep -q 'hub.gateway' && [ -z \"\$(for p in /proc/[0-9]*; do tr '\0' ' ' <\$p/cmdline 2>/dev/null | grep '^ssh .*-F $H/state/sesa/hub/ssh_config'; done)\" ]"
  check "hub: sesa config accept --yes applies the gateway" bash -c "'$HS' config accept --yes >/dev/null"
  check "hub: the tunnel comes up (sesa hub status)" hub_wait_up
  check "hub: the forward socket exists on the gateway (/tmp/sesa-%r/upstream-%C.sock, 0600)" rssh "ls -l /tmp/sesa-sesa/ | grep -q '^srw------- .*upstream-[0-9a-f]*\\.sock\$'"
  check "hub: the hub opened it: the ssh process runs with the strict options (no inbound port: the hub has no TCP listener)" bash -c "p=\$(for p in /proc/[0-9]*; do tr '\0' ' ' <\$p/cmdline 2>/dev/null | grep -q '^ssh .*-F $H/state/sesa/hub/ssh_config' && echo \$p; done | head -1); c=\$(tr '\0' ' ' <\$p/cmdline); echo \"\$c\" | grep -q 'ExitOnForwardFailure=yes' && echo \"\$c\" | grep -q 'StrictHostKeyChecking=yes' && echo \"\$c\" | grep -q 'ServerAliveInterval=15' && echo \"\$c\" | grep -q 'ControlMaster=no'"
  check "hub: audit has hub_tunnel_up" grep -q hub_tunnel_up "$H/state/sesa/audit.jsonl"
  check "hub: sesa status --verbose shows the Hub section" bash -c "'$HS' status --verbose | grep -q '^Hub (gateways' && '$HS' status --verbose | grep -q 'gw1'"

  # Pair the relay of the gateway with the HUB (approved on the hub).
  rssh ". $R/env.sh; sesa relay pair" >"$W/hub-rpair.out" 2>&1 &
  local P1=$!
  check "hub: relay pairing request (via the hub's tunnel) shows the gateway host and a fingerprint" bash -c "$(declare -f hub_decide); HS='$HS'; hub_decide 15m '$W/hub-pair.json' && grep -q 'e2e-hub-gw' '$W/hub-pair.json' && grep -q 'SHA256:' '$W/hub-pair.json'"
  wait $P1
  check "hub: relay status on the gateway: paired" rssh ". $R/env.sh; sesa relay status | grep -q 'paired:     yes'"
  check "hub: relay trust is the gateway default shared" rssh ". $R/env.sh; sesa relay status | grep -q 'trust:      shared'"
  check "hub: sesa hub status shows the gateway paired (host, trust shared)" bash -c "'$HS' hub status | grep gw1 | grep -q 'yes (e2e-hub-gw)' && '$HS' hub status | grep gw1 | grep -q shared"
  check "hub: the desktop daemon did not see the pairing" bash -c "! '$SESA' log -n 200 | grep -q 'e2e-hub-gw'"

  # An agent on the gateway: pair through the relay, run with a secret, read through the Vault API.
  rssh ". $R/env.sh; sesa pair --name hub-agent" >"$W/hub-ragent.out" 2>&1 &
  local P2=$!
  dcheck "hub: agent pairing through the relay is shown as remote on the hub" bash -c "$(declare -f hub_decide); HS='$HS'; hub_decide 15m '$W/hub-agent.json' && tr -d ' \n' <'$W/hub-agent.json' | grep -q '\"remote\":true'"
  wait $P2
  rssh ". $R/env.sh; sesa run --agent hub-agent --item testenv-ssh --map X=password --reason e2e-hub -- sh -c 'printf %s \"\$X\" | sha256sum'" >"$W/hub-run.out" 2>"$W/hub-run.err" &
  local P3=$!
  dcheck "hub: access request from the gateway reaches the hub (remote, relay host e2e-hub-gw)" bash -c "$(declare -f hub_decide); HS='$HS'; hub_decide 10m '$W/hub-run.json' && j=\$(tr -d ' \n' <'$W/hub-run.json') && echo \"\$j\" | grep -q '\"relay_host\":\"e2e-hub-gw\"'"
  wait $P3
  local want; want="$(printf %s "$SSH_PW" | sha256sum | cut -d' ' -f1)"
  dcheck "hub: the process on the gateway got the value served by the hub (sha256 matches)" grep -q "$want" "$W/hub-run.out"
  dcheck "hub: the hub's audit has the access, the desktop's audit does not" bash -c "'$HS' log -n 100 | grep -q 'hub-agent' && ! '$SESA' log -n 300 | grep -q 'hub-agent'"
  local VSOCK="$R/run/sesa/vault.sock" RP="http://sesa/v1/sesa/data/vw-sso/alice/personal/testenv-ssh"
  rssh ". $R/env.sh; sesa run --vault --agent hub-agent -- sh -c '$VAULT_CURL $RP'" >"$W/hub-vault.out" 2>"$W/hub-vault.err" &
  local P4=$!
  dcheck "hub: Vault API read on the gateway needs an approval on the hub (helper vault, remote)" bash -c "$(declare -f hub_decide); HS='$HS'; hub_decide 10m '$W/hub-vault.json' && j=\$(tr -d ' \n' <'$W/hub-vault.json') && echo \"\$j\" | grep -q '\"helper\":\"vault\"' && echo \"\$j\" | grep -q '\"relay_host\":\"e2e-hub-gw\"'"
  wait $P4
  dcheck "hub: the Vault API answer on the gateway carries the dummy password" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$W/hub-vault.out'"

  # Supervision: kill the ssh process; the hub reconnects; then an explicit restart.
  local P0; P0="$(hub_ssh_pid)"
  check "hub: found the supervised ssh process" bash -c "[ -n '$P0' ]"
  kill "$P0" 2>/dev/null
  check "hub: after killing ssh the tunnel is reported down or reconnecting, then up again with a new process" bash -c "$(declare -f hub_up hub_wait_up hub_ssh_pid); HS='$HS'; H='$H'; sleep 1; hub_wait_up && n=\$(hub_ssh_pid) && [ -n \"\$n\" ] && [ \"\$n\" != '$P0' ]"
  check "hub: audit has hub_tunnel_down" grep -q hub_tunnel_down "$H/state/sesa/audit.jsonl"
  check "hub: the forward socket is back on the gateway" rssh "ls /tmp/sesa-sesa/ | grep -q '^upstream-.*\\.sock\$'"
  rssh ". $R/env.sh; sesa run --agent hub-agent --item testenv-ssh --map X=password --reason again -- true" >"$W/hub-run2.out" 2>"$W/hub-run2.err" &
  local P5=$!
  hub_decide 10m "$W/hub-run2.json" >/dev/null 2>&1 &
  local A5=$!
  wait $P5; local rc5=$?; kill $A5 2>/dev/null; wait $A5 2>/dev/null
  dcheck "hub: after the reconnect a request from the gateway is served by the hub again" bash -c "[ $rc5 -eq 0 ]"
  local P6; P6="$(hub_ssh_pid)"
  check "hub: sesa hub tunnel restart ends the ssh process, the tunnel returns with a new one" bash -c "$(declare -f hub_up hub_wait_up hub_ssh_pid); HS='$HS'; H='$H'; '$HS' hub tunnel restart gw1 >/dev/null && sleep 1 && hub_wait_up && n=\$(hub_ssh_pid) && [ -n \"\$n\" ] && [ \"\$n\" != '$P6' ]"
  check "hub: sesa hub gateway test: login works with the strict settings (no command, no forward)" bash -c "'$HS' hub gateway test gw1 | grep -q 'ssh login to sesa@127.0.0.1 works'"

  hub_remote_approvers
  # Removal: the tunnel stops, the forward disappears from the gateway.
  check "hub: sesa hub gateway remove stops the tunnel" bash -c "$(declare -f hub_ssh_pid); H='$H'; '$HS' hub gateway remove gw1 --forget-host-key >/dev/null; for i in \$(seq 30); do hub_ssh_pid >/dev/null || exit 0; sleep 0.5; done; exit 1"
  check "hub: the status shows no gateway, the forward socket is gone from the gateway" bash -c "'$HS' hub status | grep -q 'no gateways'" && dcheck "hub: the forward is no longer live on the gateway (sshd may leave the stale socket file; the relay ignores it)" rssh "for i in \$(seq 20); do . $R/env.sh; sesa relay status 2>&1 | grep -q 'forward:    none' && exit 0; sleep 0.5; done; exit 1"
  check "hub: the host key was forgotten (--forget-host-key)" bash -c "! grep -q '18023' '$H/state/sesa/hub/known_hosts'"
  check "hub: sesad log and audit have no secret values" bash -c "! grep -q \"$ALICE_PW\|s3cret-Dummy-pw\|$SSH_PW\" '$W/hub.log' '$H/state/sesa/audit.jsonl'"

  # Stop what this section started.
  "$HS" lock >/dev/null 2>&1
  kill "$HUB_PID" 2>/dev/null; wait "$HUB_PID" 2>/dev/null; HUB_PID=""
  rssh "kill \$(cat $D/sshd.pid) 2>/dev/null; rm -rf $D" >/dev/null 2>&1
}
# ---------------- OIDC workload identity (H2, ADR 0029) ----------------
# A CI job on the gateway logs in to the Vault API with a JWT (GitLab id_token stand-in). The tokens are
# minted here with a throwaway RSA key (openssl, dummy; never stored outside $W); the JWKS stub is a netcat
# loop on 127.0.0.1:18026 (one request per nc run, like the notification stub). The issuer is added to the
# hub's configuration (guarded: held until accepted) and the approvals are done by the REMOTE approver
# (`sesa --hub hub1 decide`, desk_decide from hub_remote_approvers). Needs $H $HS $R $DS, rssh, desk_decide.
hub_oidc() {
  local O="$W/oidc" PORT=18026 ISS=http://127.0.0.1:18026 AUD=sesa-e2e
  have_oidc_tools() { command -v openssl >/dev/null 2>&1 && command -v nc >/dev/null 2>&1; }
  have_oidc_tools || apt-get install -y -qq --no-install-recommends openssl netcat-openbsd >/dev/null 2>&1
  if ! have_oidc_tools; then skip "oidc (openssl/netcat not installable in the container)"; return 0; fi
  mkdir -p "$O"; chmod 700 "$O"
  openssl genrsa -out "$O/key.pem" 2048 >/dev/null 2>&1
  b64u() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  local MOD; MOD="$(openssl rsa -in "$O/key.pem" -noout -modulus 2>/dev/null | sed 's/^Modulus=//')"
  local N; N="$(printf "$(echo "$MOD" | sed 's/../\\x&/g')" | b64u)"
  printf '{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"%s","e":"AQAB"}]}' "$N" >"$O/jwks.json"
  # the JWKS stub: answers only after the request arrived
  : >"$O/stub.req"
  ( while true; do
      : >"$O/stub.cur"
      { until [ -s "$O/stub.cur" ]; do sleep 0.05; done; sleep 0.2
        printf 'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %s\r\nconnection: close\r\n\r\n' "$(wc -c <"$O/jwks.json")"; cat "$O/jwks.json"; } \
        | nc -N -l 127.0.0.1 $PORT >>"$O/stub.cur" 2>/dev/null || sleep 0.2
      head -n 1 "$O/stub.cur" >>"$O/stub.req"
    done ) &
  local STUB2=$!
  # mint PROTECTED REF AUD EXP_OFFSET -> token on stdout
  mint() {
    local now h p s; now="$(date +%s)"
    h="$(printf '{"alg":"RS256","typ":"JWT","kid":"k1"}' | b64u)"
    p="$(printf '{"iss":"%s","aud":"%s","sub":"project_path:infra/switches:ref_type:branch:ref:%s","iat":%s,"nbf":%s,"exp":%s,"jti":"e2e-%s-%s","project_path":"infra/switches","ref":"%s","ref_protected":"%s","environment":"prod","pipeline_id":"4711","user_login":"dummy-user"}' \
      "$ISS" "$3" "$2" "$((now - 5))" "$((now - 5))" "$((now + $4))" "$RANDOM" "$now" "$2" "$1" | b64u)"
    s="$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -sign "$O/key.pem" -binary | b64u)"
    printf '%s.%s.%s' "$h" "$p" "$s"
  }
  local VSOCK="$R/run/sesa/vault.sock" RP="http://sesa/v1/sesa/data/vw-sso/alice/personal/testenv-ssh"
  # login TOKEN OUTFILE (blocks until the workload is paired); the token goes through stdin, not argv
  jwt_login() { printf '{"role":"gitlab","jwt":"%s"}' "$1" | rssh "curl -s --max-time 150 -o /dev/null -w '%{http_code}' --unix-socket $VSOCK -X POST -d @- http://sesa/v1/auth/jwt/login" >"$2.code"; }
  jwt_login_body() { printf '{"role":"gitlab","jwt":"%s"}' "$1" | rssh "curl -s --max-time 150 --unix-socket $VSOCK -X POST -d @- http://sesa/v1/auth/jwt/login"; }
  vtoken() { tr -d ' \n' <"$1" | sed -e 's/.*"client_token":"\([^"]*\)".*/\1/'; }
  vread() { printf 'X-Vault-Token: %s\n' "$1" | rssh "curl -s --max-time 150 --unix-socket $VSOCK -H @- $RP"; }

  # trust the issuer: a new issuer is a guarded change (held), accepted on the hub terminal
  printf '\n[[oidc.issuer]]\nname = "gitlab"\nissuer = "%s"\naudiences = ["%s"]\njwks_url = "%s/jwks"\n' "$ISS" "$AUD" "$ISS" >>"$H/config/sesa/config.toml"
  kill -HUP "$HUB_PID" 2>/dev/null; sleep 1
  check "oidc: adding a trusted issuer is held (guarded), listed as oidc.issuer in the pending changes" bash -c "'$HS' config pending | grep -q 'oidc.issuer' && ! '$HS' oidc issuers | grep -q gitlab"
  check "oidc: sesa config accept --yes trusts the issuer; sesa oidc issuers lists it" bash -c "'$HS' config accept --yes >/dev/null && '$HS' oidc issuers | grep -q 'gitlab.*127.0.0.1:18026'"
  local T0; T0="$(mint true main $AUD 1800)"
  printf '%s' "$T0" >"$O/t0.jwt"; chmod 600 "$O/t0.jwt"
  check "oidc: sesa oidc test validates the token and prints the claims (no token, no secret)" bash -c "out=\$('$HS' oidc test --issuer gitlab --token-file '$O/t0.jwt') && echo \"\$out\" | grep -q 'project_path' && echo \"\$out\" | grep -q 'infra/switches' && ! echo \"\$out\" | grep -q '$(printf %s "$T0" | cut -c1-40)'"
  check "oidc: the JWKS was fetched by the daemon (outbound HTTPS/HTTP only, stub saw a request)" bash -c "grep -q 'GET /jwks' '$O/stub.req'"
  local BAD1 BAD2 BAD3
  BAD1="$(mint true main wrong-audience 1800)"; BAD2="$(mint true main $AUD -600)"
  BAD3="$(printf '%s' "$T0" | awk -F. '{print $1"."$2"."substr($3,1,length($3)-4)"AAAA"}')"
  check "oidc: login with a wrong audience is refused (403)" bash -c "$(declare -f jwt_login b64u); rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"\$@\"; }; export SSHPASS='$SSH_PW'; VSOCK='$VSOCK'; jwt_login '$BAD1' '$O/bad1' && [ \"\$(cat '$O/bad1.code')\" = 403 ]"
  check "oidc: login with an expired token is refused (403)" bash -c "$(declare -f jwt_login); rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"\$@\"; }; export SSHPASS='$SSH_PW'; VSOCK='$VSOCK'; jwt_login '$BAD2' '$O/bad2' && [ \"\$(cat '$O/bad2.code')\" = 403 ]"
  check "oidc: login with a broken signature is refused (403)" bash -c "$(declare -f jwt_login); rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"\$@\"; }; export SSHPASS='$SSH_PW'; VSOCK='$VSOCK'; jwt_login '$BAD3' '$O/bad3' && [ \"\$(cat '$O/bad3.code')\" = 403 ]"
  check "oidc: no workload agent exists after the refused logins" bash -c "! '$HS' agents | grep -q 'oidc'"

  # first login: workload pairing, approved by the remote approver
  jwt_login_body "$T0" >"$O/login1.json" 2>"$O/login1.err" &
  local L1=$!
  check "oidc: the first login asks for a workload pairing on the hub; the remote approver sees issuer, claims and the gateway host" bash -c "$(declare -f desk_decide); DS='$DS'; desk_decide 10m '$O/pair.json' && j=\$(tr -d ' \n' <'$O/pair.json') && echo \"\$j\" | grep -q '\"workload\":{\"issuer\":\"gitlab\",\"identity\":\"infra/switches\"}' && echo \"\$j\" | grep -q '\"project_path\":\"infra/switches\"' && echo \"\$j\" | grep -q '\"relay_host\":\"e2e-hub-gw\"'"
  wait $L1
  check "oidc: the login answered with a Vault token (client_token, bounded lease)" bash -c "grep -q '\"client_token\"' '$O/login1.json' && ! grep -q '$T0' '$O/login1.json'"
  local VT; VT="$(vtoken "$O/login1.json")"
  check "oidc: sesa agents lists the workload agent with issuer and identity" bash -c "'$HS' agents | grep -q 'oidc gitlab: infra/switches'"
  # first read: approval with the claims, constraints proposed from the token (project_path, ref_protected, environment)
  vread "$VT" >"$O/read1.json" 2>"$O/read1.err" &
  local R1=$!
  check "oidc: the read asks for an approval carrying the validated claims (remote approver)" bash -c "$(declare -f desk_decide); DS='$DS'; desk_decide 10m '$O/acc.json' && j=\$(tr -d ' \n' <'$O/acc.json') && echo \"\$j\" | grep -q '\"helper\":\"vault\"' && echo \"\$j\" | grep -q '\"ref_protected\":\"true\"'"
  wait $R1
  check "oidc: the read returned the dummy password" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$O/read1.json'"
  check "oidc: the grant carries the proposed claim constraints (sesa grants shows the claims column)" bash -c "'$HS' grants | grep -q 'project_path=infra/switches' && '$HS' grants | grep -q 'ref_protected=true'"
  # a second token with the same claims: login and read need no approval
  local T1; T1="$(mint true main $AUD 1800)"
  check "oidc: a second token with matching claims logs in and reads without a new approval" bash -c "$(declare -f jwt_login_body vtoken vread); rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"\$@\"; }; export SSHPASS='$SSH_PW'; VSOCK='$VSOCK'; RP='$RP'; jwt_login_body '$T1' >'$O/login2.json'; t=\$(vtoken '$O/login2.json'); vread \"\$t\" | grep -q '\"password\":\"$SSH_PW\"'"
  # an unprotected branch: same identity, claims do not match -> a NEW approval (no silent deny)
  local T2; T2="$(mint false feature $AUD 1800)"
  jwt_login_body "$T2" >"$O/login3.json" 2>/dev/null
  local VT3; VT3="$(vtoken "$O/login3.json")"
  vread "$VT3" >"$O/read3.json" 2>"$O/read3.err" &
  local R3=$!
  check "oidc: claims that do not match the grant (ref_protected=false) lead to a new approval showing the claims" bash -c "$(declare -f desk_decide); DS='$DS'; desk_decide 10m '$O/acc3.json' && j=\$(tr -d ' \n' <'$O/acc3.json') && echo \"\$j\" | grep -q '\"ref_protected\":\"false\"' && echo \"\$j\" | grep -q '\"ref\":\"feature\"'"
  wait $R3
  check "oidc: after that approval the unprotected-branch read succeeds" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$O/read3.json'"
  # sesa run --oidc-token-env on the gateway (sesa protocol ClientAuth::Oidc through the relay)
  local T3; T3="$(mint true main $AUD 1800)"
  printf '%s' "$T3" | rssh "cat > $R/ci.jwt; chmod 600 $R/ci.jwt" >/dev/null 2>&1
  rssh ". $R/env.sh; CI_JOB_JWT=\$(cat $R/ci.jwt) sesa run --oidc-token-env CI_JOB_JWT --item testenv-ssh --map X=password --reason e2e-oidc-run -- sh -c 'printf %s \"\$X\" | sha256sum; test -z \"\${CI_JOB_JWT:-}\" && echo jwt-not-in-child'" >"$O/run.out" 2>"$O/run.err" &
  local R4=$!
  desk_decide 10m "$O/run.json" >/dev/null 2>&1 &
  local A4=$!
  wait $R4; local rc4=$?; kill $A4 2>/dev/null; wait $A4 2>/dev/null
  local want; want="$(printf %s "$SSH_PW" | sha256sum | cut -d' ' -f1)"
  check "oidc: sesa run --oidc-token-env on the gateway got the value, and the token is not in the child's environment" bash -c "[ $rc4 -eq 0 ] && grep -q '$want' '$O/run.out' && grep -q 'jwt-not-in-child' '$O/run.out'"
  rssh "rm -f $R/ci.jwt" >/dev/null 2>&1
  check "oidc: the hub audit has oidc_login entries (ok and rejected), no token anywhere in log or audit" bash -c "grep -q 'oidc_login' '$H/state/sesa/audit.jsonl' && grep -q 'rejected' '$H/state/sesa/audit.jsonl' && ! grep -qF '$(printf %s "$T0" | cut -d. -f2)' '$H/state/sesa/audit.jsonl' '$W/hub.log' '$O/login1.json'"
  check "oidc: the desktop daemon of this run did not see the workload" bash -c "! '$SESA' agents | grep -q 'oidc'"
  if [ -n "${SESA_E2E_JOBS:-}" ]; then hub_runner; else skip "runner jobs (the sshd container has no job user: sudo/adduser not available)"; fi
  pkill -P "$STUB2" -x nc 2>/dev/null; kill "$STUB2" 2>/dev/null; wait "$STUB2" 2>/dev/null
  rm -rf "$O"
}
# ---------------- GitLab runner host: jobs sockets (H4b, ADR 0030) ----------------
# Called by hub_oidc (needs its locals: $O $AUD $ISS, mint, and $H $HS $R $DS, rssh, desk_decide). The gateway's relay
# serves the jobs sockets (/tmp/sesa-jobs-e2e: agent socket and Vault API socket, group sesa-jobs, 0660). A "job
# container" is emulated by the process of ANOTHER uid (sesajob, supplementary group sesa-jobs, set up by the outer part
# of this script) with its own sesa binary: docker is not available inside this container and a real gitlab-runner
# is not installed. The job gets a throwaway id_token (hub_oidc's key); approvals come from the remote approver.
hub_runner() {
  local J=/tmp/sesa-jobs-e2e JR=/opt/sesa-job/run JU="sudo -n -u sesajob" RO="$O/runner"
  mkdir -p "$RO"
  if ! rssh "$JU true" >/dev/null 2>&1; then skip "runner jobs: the job user is not usable through sudo"; return 0; fi
  local VP="http://sesa/v1/sesa/data/vw-sso/alice/personal/testenv-ssh"
  local want; want="$(printf %s "dbadmin" | sha256sum | cut -d' ' -f1)"
  check "runner jobs: the relay serves the jobs sockets in their own directory (group sesa-jobs, sockets 0660, directory 0750)" rssh "[ \"\$(stat -c '%a %G' $J/agent.sock)\" = '660 sesa-jobs' ] && [ \"\$(stat -c '%a %G' $J/vault.sock)\" = '660 sesa-jobs' ] && [ \"\$(stat -c %a $J)\" = 750 ]"
  check "runner jobs: the normal relay socket stays private (the job uid cannot use it)" bash -c "! sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"$JU env SESA_SOCKET=$R/run/sesa/sesad.sock SESA_NO_AUTOSTART=1 $JR status\" >/dev/null 2>&1"
  rssh "cat > /tmp/e2e-job-run.sh; chmod 755 /tmp/e2e-job-run.sh" >/dev/null 2>&1 <<'EOS'
#!/bin/sh
# emulated CI job: only what the runner gives the container
CI_JOB_JWT=$(cat /tmp/e2e-job.jwt); export CI_JOB_JWT
export SESA_SOCKET=/tmp/sesa-jobs-e2e/agent.sock SESA_VAULT_SOCKET=/tmp/sesa-jobs-e2e/vault.sock SESA_NO_AUTOSTART=1
case "$1" in
  run) exec /opt/sesa-job/run run --oidc-token-env CI_JOB_JWT --item "DB prod (test)" --map X=username --reason e2e-runner-job -- sh -c 'printf %s "$X" | sha256sum; test -z "${CI_JOB_JWT:-}" && echo jwt-not-in-child' ;;
  vault) exec /opt/sesa-job/run run --oidc-token-env CI_JOB_JWT --vault -- sh -c 'printf "X-Vault-Token: %s\n" "$VAULT_TOKEN" | curl -s --unix-socket "${VAULT_ADDR#unix://}" -H @- http://sesa/v1/sesa/data/vw-sso/alice/personal/testenv-ssh' ;;
  bearer) (umask 077; printf 'sesa_dummy-bearer-never-valid' > /tmp/e2e-job.bearer); exec /opt/sesa-job/run run --token-file /tmp/e2e-job.bearer --item testenv-ssh --map X=password -- true ;;
esac
EOS
  local TJ; TJ="$(mint true main $AUD 1800)"
  printf '%s' "$TJ" | rssh "$JU sh -c 'umask 077; cat > /tmp/e2e-job.jwt'" >/dev/null 2>&1
  # 1. pattern A: sesa run with the id_token through the jobs socket, approved by the remote approver
  rssh "$JU /tmp/e2e-job-run.sh run" >"$RO/run.out" 2>"$RO/run.err" &
  local RJ=$!
  rdiag() { echo "---- approval json ($2):" >&2; tr -d ' \n' <"$2" | head -c 1800 >&2; echo >&2; }
  check "runner jobs: the job's request reaches the hub as a workload through the jobs socket (approval shows listener jobs, gateway host, claims)" bash -c "$(declare -f desk_decide); DS='$DS'; desk_decide 10m '$RO/run.json' && j=\$(tr -d ' \n' <'$RO/run.json') && echo \"\$j\" | grep -q '\"listener\":\"jobs\"' && echo \"\$j\" | grep -q '\"relay_host\":\"e2e-hub-gw\"' && echo \"\$j\" | grep -q '\"ref_protected\":\"true\"'" || rdiag x "$RO/run.json"
  wait $RJ; local rcj=$?
  check "runner jobs: the job process (other uid) got the value; the token is not in the child's environment" bash -c "[ $rcj -eq 0 ] && grep -q '$want' '$RO/run.out' && grep -q 'jwt-not-in-child' '$RO/run.out'"
  # 1b. GitLab CI template (H3): the script of the template's generic job (.sesa-run: sanity checks + `sesa run
  # --oidc-token-env SESA_ID_TOKEN --item ... --map ...`, extracted from contrib/gitlab/templates/sesa.yml) run as the job uid
  if [ -s /h3-job.sh ]; then
    rssh "cat > /tmp/e2e-h3-job.sh; chmod 644 /tmp/e2e-h3-job.sh" </h3-job.sh >/dev/null 2>&1
    rssh "cat > /tmp/e2e-h3-run.sh; chmod 755 /tmp/e2e-h3-run.sh" >/dev/null 2>&1 <<'EOS'
#!/bin/sh
# emulated job environment of the template: the variables GitLab sets from id_tokens and the job's `variables:`
SESA_ID_TOKEN=$(cat /tmp/e2e-job.jwt); export SESA_ID_TOKEN
export SESA_NO_AUTOSTART=1 SESA_BIN=/opt/sesa-job/run SESA_SOCKET=/tmp/sesa-jobs-e2e/agent.sock
export SESA_ITEM="DB prod (test)" SESA_MAP="X=username" SESA_REASON="e2e-h3-template"
export SESA_COMMAND='printf %s "$X" | sha256sum; test -z "${SESA_ID_TOKEN:-}" && echo jwt-not-in-child'
case "$1" in
  ok) ;;
  nosock) SESA_SOCKET=/nonexistent/agent.sock ;;
  nobin) SESA_BIN=/nonexistent/sesa ;;
  notoken) SESA_ID_TOKEN= ;;
  nocmd) SESA_COMMAND= ;;
esac
export SESA_BIN SESA_SOCKET SESA_ID_TOKEN SESA_COMMAND
exec sh -e /tmp/e2e-h3-job.sh
EOS
    rssh "$JU /tmp/e2e-h3-run.sh ok" >"$RO/h3.out" 2>"$RO/h3.err" &
    local HJ=$!
    desk_decide 10m "$RO/h3.json" >/dev/null 2>&1 &
    local HA=$!
    wait $HJ; local rch=$?; kill $HA 2>/dev/null; wait $HA 2>/dev/null
    check "template job: the extracted .sesa-run script ran as the job uid (sesa --version, socket checks, sesa run with item and map), got the value, the token is not in the child's environment" bash -c "[ $rch -eq 0 ] && grep -q '$want' '$RO/h3.out' && grep -q 'jwt-not-in-child' '$RO/h3.out'" || { echo "---- h3 stderr:" >&2; head -c 600 "$RO/h3.err" >&2; }
    for c in nosock:"socket '/nonexistent/agent.sock' not found" nobin:"'/nonexistent/sesa' not found" notoken:"SESA_ID_TOKEN is empty" nocmd:"SESA_ITEM and SESA_COMMAND must be set"; do
      rssh "$JU /tmp/e2e-h3-run.sh ${c%%:*}" >"$RO/h3-${c%%:*}.out" 2>&1; local rcn=$?
      check "template job: ${c%%:*} fails fast with a clear message" bash -c "[ $rcn -ne 0 ] && grep -qF \"${c#*:}\" '$RO/h3-${c%%:*}.out'" || { echo "---- h3 ${c%%:*} output:" >&2; head -c 400 "$RO/h3-${c%%:*}.out" >&2; }
    done
    rssh "rm -f /tmp/e2e-h3-job.sh /tmp/e2e-h3-run.sh" >/dev/null 2>&1
  else
    skip "template job (the extracted script is not available: PyYAML missing on the host)"
  fi
  # 2. a bearer-token hello on the jobs socket is refused by the relay
  rssh "$JU /tmp/e2e-job-run.sh bearer" >"$RO/bearer.out" 2>&1
  check "runner jobs: a bearer token on the jobs socket is refused (CI job tokens only)" bash -c "grep -q 'CI job tokens only' '$RO/bearer.out'" || { echo "---- bearer output:" >&2; head -c 500 "$RO/bearer.out" >&2; }
  # 3. Vault API through the jobs socket: `sesa run --vault` of the workload (token carries the claims)
  rssh "$JU /tmp/e2e-job-run.sh vault" >"$RO/vault.out" 2>"$RO/vault.err" &
  local VJ=$!
  desk_decide 10m "$RO/vault.json" >/dev/null 2>&1 &
  local VA=$!
  wait $VJ; kill $VA 2>/dev/null; wait $VA 2>/dev/null
  check "runner jobs: sesa run --oidc-token-env --vault in the job reads through the jobs Vault API socket (SESA_VAULT_SOCKET)" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$RO/vault.out'"
  # 4. pattern B (emulated: the call sequence of the GitLab runner, jwt login then KV v2 read, as the job uid)
  jwt_login_body_jobs() { printf '{"role":"gitlab","jwt":"%s"}' "$1" | rssh "$JU curl -s --max-time 150 --unix-socket $J/vault.sock -X POST -d @- http://sesa/v1/auth/jwt/login"; }
  local TB; TB="$(mint true main $AUD 1800)"
  jwt_login_body_jobs "$TB" >"$RO/login.json" 2>/dev/null
  local BT; BT="$(vtoken "$RO/login.json")"
  check "runner jobs: pattern B: jwt login on the jobs Vault API socket returns a token" bash -c "grep -q '\"client_token\"' '$RO/login.json' && ! grep -q '$TB' '$RO/login.json'"
  printf 'X-Vault-Token: %s\n' "$BT" | rssh "$JU curl -s --max-time 150 --unix-socket $J/vault.sock -H @- $VP" >"$RO/read.json" 2>/dev/null &
  local BR=$!
  desk_decide 10m "$RO/read.decide.json" >/dev/null 2>&1 &
  local BA=$!
  wait $BR; kill $BA 2>/dev/null; wait $BA 2>/dev/null
  check "runner jobs: pattern B: the KV v2 read through the jobs socket returns the dummy password" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$RO/read.json'"
  # 5. a token of a normal remote agent works on the normal Vault API socket but not on the jobs socket
  rssh ". $R/env.sh; sesa vault token --agent hub-agent" >"$RO/agent.tok" 2>/dev/null
  chmod 600 "$RO/agent.tok"
  check "runner jobs: a non-OIDC token is accepted on the normal Vault API socket (200)" bash -c "export SSHPASS='$SSH_PW'; printf 'X-Vault-Token: %s\n' \"\$(cat '$RO/agent.tok')\" | sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"curl -s -o /dev/null -w '%{http_code}' --unix-socket $R/run/sesa/vault.sock -H @- http://sesa/v1/auth/token/lookup-self\" | grep -q '^200\$'"
  check "runner jobs: the same token is refused on the jobs Vault API socket (403)" bash -c "export SSHPASS='$SSH_PW'; printf 'X-Vault-Token: %s\n' \"\$(cat '$RO/agent.tok')\" | sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"$JU curl -s -o /dev/null -w '%{http_code}' --unix-socket $J/vault.sock -H @- http://sesa/v1/auth/token/lookup-self\" | grep -q '^403\$'"
  # 6. sesa integrate gitlab-runner against a sample runner configuration (no real runner here)
  cat >"$RO/runner.toml" <<'EOS'
# sample runner configuration (dummy)
concurrent = 2

[[runners]]
  name = "docker-1"   # keep this comment
  url = "https://gitlab.example.invalid"
  token = "dummy-runner-token"
  executor = "docker"
  [runners.docker]
    image = "alpine:3"
    volumes = ["/cache"]

[[runners]]
  name = "shell-1"
  url = "https://gitlab.example.invalid"
  token = "dummy-runner-token-2"
  executor = "shell"
EOS
  local IG="--config $RO/runner.toml --jobs-dir $J --jobs-socket-name agent.sock --jobs-vault-socket-name vault.sock --jobs-group 4300 --sesa-bin /opt/sesa/bin/sesa"
  check "runner integrate: --print shows the pattern A and B job snippets (id_tokens, oidc-token-env, secrets: vault)" bash -c "o=\$('$SESA' integrate gitlab-runner --print $IG) && echo \"\$o\" | grep -q 'id_tokens' && echo \"\$o\" | grep -q -- '--oidc-token-env SESA_ID_TOKEN' && echo \"\$o\" | grep -q 'VAULT_SERVER_URL = unix://$J/vault.sock' && echo \"\$o\" | grep -q 'secrets:'"
  cp "$RO/runner.toml" "$RO/runner.before"
  check "runner integrate: without --yes and without a terminal nothing is written" bash -c "! '$SESA' integrate gitlab-runner $IG >'$RO/int0.out' 2>&1 && cmp -s '$RO/runner.toml' '$RO/runner.before' && grep -q 'not applied' '$RO/int0.out'"
  check "runner integrate: --yes shows a diff, adds the read-only volumes, group_add and SESA_SOCKET, keeps the comments, leaves the shell runner alone" bash -c "'$SESA' integrate gitlab-runner $IG --yes >'$RO/int1.out' 2>&1 && grep -q '^+' '$RO/int1.out' && grep -q '$J:$J:ro' '$RO/runner.toml' && grep -q '/opt/sesa/bin/sesa:/usr/local/bin/sesa:ro' '$RO/runner.toml' && grep -q 'group_add = \[\"4300\"\]' '$RO/runner.toml' && grep -q 'SESA_SOCKET=$J/agent.sock' '$RO/runner.toml' && grep -q 'keep this comment' '$RO/runner.toml' && grep -q 'sample runner configuration' '$RO/runner.toml' && grep -q 'shell-1: executor' '$RO/int1.out' && ! grep -A6 'shell-1' '$RO/runner.toml' | grep -q 'sesa'"
  check "runner integrate: a backup of the previous file was kept; the runner is not restarted (the command is only printed)" bash -c "ls '$RO'/runner.toml.sesa-backup-* >/dev/null 2>&1 && cmp -s \$(ls '$RO'/runner.toml.sesa-backup-* | head -1) '$RO/runner.before' && grep -q 'sesa did not restart anything' '$RO/int1.out'"
  check "runner integrate: a second run is idempotent (up to date, file unchanged)" bash -c "cp '$RO/runner.toml' '$RO/runner.after'; '$SESA' integrate gitlab-runner $IG --yes 2>&1 | grep -q 'up to date' && cmp -s '$RO/runner.toml' '$RO/runner.after'"
  check "runner integrate: an unknown runner name is an error" bash -c "! '$SESA' integrate gitlab-runner $IG --runner nope --yes >/dev/null 2>&1"
  check "runner integrate: sesa integrate --list names it" bash -c "'$SESA' integrate --list | grep -q gitlab-runner"
  # 7. no token anywhere
  check "runner jobs: the job token is in no log or audit of the hub, the relay or the job output" bash -c "! grep -qF '$(printf %s "$TJ" | cut -d. -f2)' '$H/state/sesa/audit.jsonl' '$W/hub.log' '$RO'/*.out '$RO'/*.err '$RO'/*.json 2>/dev/null && ! sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"grep -F '$(printf %s "$TJ" | cut -d. -f2)' $R/hub-relay.log\" | grep -q ."
  rssh "$JU rm -f /tmp/e2e-job.jwt /tmp/e2e-job.bearer; rm -f /tmp/e2e-job-run.sh; rm -rf $J" >/dev/null 2>&1
  rm -rf "$RO"
}
# ---------------- remote approvers for the hub (H1b, ADR 0028) ----------------
# Topology: the hub (`sesad --hub`, started by e2e_hub in this container) has its approver socket at
# $H/run/approver.sock. A real sshd in THIS container (127.0.0.1:18024, installed with apt, skipped
# when unavailable) stands in for the hub host: a second, separate desktop daemon (own HOME, state,
# socket under $W/hubdesk) runs `ssh -N` with the managed block that `sesa hub attach` wrote
# (LocalForward <desktop runtime>/hubs/hub1.sock -> $H/run/approver.sock; ControlMaster is off in the
# test via a private ssh config file). The hub notifies a netcat stub on 127.0.0.1:18025 (the stub answers only after the
# request arrived).
# Needs from e2e_hub: $H $HS $R, the paired relay agent `hub-agent`, `rssh`, `hub_decide`.
hub_remote_approvers() {
  local K="$W/hubdesk" DS="$W/hubdesk-sesa" DP=""
  have_hubsshd() { [ -x /usr/sbin/sshd ] && command -v nc >/dev/null 2>&1; }
  have_hubsshd || apt-get install -y -qq --no-install-recommends openssh-server netcat-openbsd >/dev/null 2>&1
  if ! have_hubsshd; then
    skip "hub remote approvers (openssh-server/netcat not installable in the container)"; return 0
  fi
  # Diagnostics of a failed check of this section (no secret values: the stub file holds the dummy token only).
  happ_diag() {
    echo "-- notify stub requests (token redacted)"; sed 's/tk-e2e-dummy-token/<token>/' "$W/notify.req" 2>&1 | tail -n 30
    echo "-- hub audit (notify, decisions)"; grep -E 'hub_notify|approver' "$H/state/sesa/audit.jsonl" 2>&1 | tail -n 8 | cut -c1-300
    echo "-- hub log"; tail -n 12 "$W/hub.log" 2>&1
    echo "-- desktop targets"; "$DS" hub targets 2>&1
    echo "-- stub process"; pgrep -a nc 2>&1 | head -n 3; (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep 18025
    echo "-- desktop pending (json)"; cat "$W/hub-rpend.json" "$W/hub-rpend.json.tmp" 2>&1 | head -c 1500; echo; echo "-- decide output"; cat "$W/hub-rpend.json.decide" 2>&1 | head -c 400
  }
  mkdir -p "$K/config/sesa" "$K/state/sesa" "$K/run" "$K/home" "$K/ssh" /run/sshd; chmod 700 "$K" "$K/state/sesa" "$K/run" "$K/ssh"
  # ssh reads the user's configuration from the passwd home, not $HOME: the daemon's ssh runs through
  # a wrapper that selects the test's private ssh config file (the managed block is written to it).
  cat >"$K/ssh-wrapper" <<EOS
#!/bin/bash
exec ssh -F "$K/ssh/config" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=VERBOSE "\$@" 2>>"$K/ssh.err"
EOS
  chmod 700 "$K/ssh-wrapper"
  : >"$K/ssh/config"; chmod 600 "$K/ssh/config"
  cat >"$DS" <<EOS
#!/bin/bash
export XDG_CONFIG_HOME="$K/config" XDG_STATE_HOME="$K/state" XDG_RUNTIME_DIR="$K/run" HOME="$K/home" SESA_SOCKET="$K/run/sesad.sock" SESA_STATE_DIR="$K/state/sesa" SESA_NO_AUTOSTART=1
exec "$SESA" "\$@"
EOS
  chmod 700 "$DS"
  # the sshd of the "hub host"
  local A="$W/hubsshd"; mkdir -p "$A"; chmod 700 "$A"
  ssh-keygen -q -t ed25519 -N '' -f "$A/hostkey"; ssh-keygen -q -t ed25519 -N '' -f "$A/client"
  cp "$A/client.pub" "$A/authorized_keys"
  printf '%s\n' 'Port 18024' 'ListenAddress 127.0.0.1' "HostKey $A/hostkey" "AuthorizedKeysFile $A/authorized_keys" "PidFile $A/sshd.pid" 'StrictModes no' 'PermitRootLogin prohibit-password' 'StreamLocalBindUnlink yes' 'LogLevel VERBOSE' 'AllowTcpForwarding local' 'AllowStreamLocalForwarding local' 'PermitTTY no' 'UsePAM no' >"$A/sshd_config"
  /usr/sbin/sshd -f "$A/sshd_config" -E "$A/sshd.log"; sleep 1
  check "hub approvers: a sshd of the hub host answers on 127.0.0.1:18024" bash -c "[ -s '$A/sshd.pid' ] && ssh -F /dev/null -i '$A/client' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 18024 root@127.0.0.1 true"

  # the notification stub (one request per nc run)
  : >"$W/notify.req"
  ( while true; do
      : >"$W/notify.cur"
      # answer only after the request arrived (an answer before it made the client fail: "unexpected message")
      { until [ -s "$W/notify.cur" ]; do sleep 0.1; done; sleep 0.5; printf 'HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n'; } | nc -N -l 127.0.0.1 18025 >>"$W/notify.cur" 2>/dev/null || sleep 0.2
      cat "$W/notify.cur" >>"$W/notify.req"; printf '\n=====\n' >>"$W/notify.req"
    done ) &
  local STUB=$!
  printf '%s\n' 'tk-e2e-dummy-token' >"$W/notify.token"; chmod 600 "$W/notify.token"

  # the desktop daemon
  # The desktop has the (dummy) account too: its approver key is a reserved SSH key item in that vault (ADR 0028).
  printf '[[instance]]\nid = "vw-sso"\nurl = "http://localhost:18080"\nsso = true\n\n[[account]]\nid = "alice"\ninstance = "vw-sso"\nemail = "alice@sesa.test"\nauth = "password"\ndefault = true\n\n[approver]\ncli_presence = "off"\n' >"$K/config/sesa/config.toml"; chmod 600 "$K/config/sesa/config.toml"
  # A key file of an older version, to be imported into the vault (same identity, file deleted).
  head -c 32 /dev/urandom | base64 >"$K/state/sesa/hub-approver.key"; chmod 600 "$K/state/sesa/hub-approver.key"
  ( export XDG_CONFIG_HOME="$K/config" XDG_STATE_HOME="$K/state" XDG_RUNTIME_DIR="$K/run" HOME="$K/home" SESA_STATE_DIR="$K/state/sesa" SESA_HUB_SSH="$K/ssh-wrapper"
    exec "$SESAD" --foreground --socket "$K/run/sesad.sock" >"$W/hubdesk.log" 2>&1 ) &
  DP=$!
  check "hub approvers: the second desktop daemon starts" bash -c "for i in \$(seq 100); do '$DS' status >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1"
  check "hub approvers: attach with a locked vault is refused and asks to unlock (no key is created)" bash -c "! '$DS' hub attach hub1 --ssh root@127.0.0.1 --socket-path '$H/run/approver.sock' --ssh-config '$K/ssh/config' --yes >'$W/hub-attach-locked.out' 2>&1 && grep -qi 'unlock' '$W/hub-attach-locked.out' && [ ! -e '$K/state/sesa/hub-approver.ref' ]"
  check "hub approvers: unlocking the desktop vault imports the old key file into the vault and deletes it (audited)" bash -c "printf '%s\n' '$ALICE_PW' | '$DS' login alice --password-stdin >/dev/null && for i in \$(seq 80); do [ ! -e '$K/state/sesa/hub-approver.key' ] && [ -s '$K/state/sesa/hub-approver.ref' ] && exit 0; sleep 0.25; done; exit 1"
  check "hub approvers: the state dir holds only the reference (no private key), the audit has hub_approver_key_migrated" bash -c "! grep -q 'PRIVATE' '$K/state/sesa/hub-approver.ref' && ! grep -rq 'OPENSSH PRIVATE' '$K/state' && grep -q 'hub_approver_key_migrated' '$K/state/sesa/audit.jsonl'"
  local OPTS=(--ssh-option "Port=18024" --ssh-option "IdentityFile=$A/client" --ssh-option IdentitiesOnly=yes)
  "$DS" --json hub attach hub1 --ssh root@127.0.0.1 "${OPTS[@]}" --socket-path "$H/run/approver.sock" --approver-name desk1 --ssh-config "$K/ssh/config" --yes >"$W/hub-attach.json" 2>"$W/hub-attach.err"
  check "hub approvers: sesa hub attach writes the managed ssh block (LocalForward to the hub's approver.sock) and prints the public key" bash -c "grep -q '\"public_key\": \"ssh-ed25519 ' '$W/hub-attach.json' && grep -q 'LocalForward .*hubs/hub1.sock $H/run/approver.sock' '$K/ssh/config.d/sesa' && grep -q '^Include ' '$K/ssh/config'"
  local KEY; KEY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["public_key"])' "$W/hub-attach.json" 2>/dev/null || tr -d '\n' <"$W/hub-attach.json" | sed -e 's/.*"public_key": "\([^"]*\)".*/\1/')"
  check "hub approvers: the key is not enrolled yet: state not_enrolled (or ssh_down until the socket exists)" bash -c "for i in \$(seq 80); do '$DS' hub targets | grep hub1 | grep -q 'not_enrolled' && exit 0; sleep 0.25; done; '$DS' hub targets >&2; echo '-- desktop ssh stderr'; tail -n 15 '$K/ssh.err'; echo '-- sshd log'; tail -n 15 '$A/sshd.log'; echo '-- hub log'; tail -n 8 '$W/hub.log'; echo '-- sockets'; ls -ln '$H/run' '$K/run/sesa/hubs' 2>&1; exit 1"
  check "hub approvers: the hub audit has remote_approver_refused for the unknown key" bash -c "grep -q 'remote_approver_refused' '$H/state/sesa/audit.jsonl'"
  check "hub approvers: locking the desktop vault drops the key (the link reports vault_locked after a reconnect), unlocking brings it back" bash -c "'$DS' lock >/dev/null; '$DS' hub targets >/dev/null; printf '%s\n' '$ALICE_PW' | '$DS' login alice --password-stdin >/dev/null && '$DS' hub targets | grep hub1 | grep -qv vault_locked"
  check "hub approvers: no TCP listener of the hub for the approver socket (Unix socket only, mode 0600 without a group)" bash -c "[ \"\$(stat -c %a '$H/run/approver.sock')\" = 600 ] && [ \"\$(stat -c %a '$H/run/sesad.sock')\" = 600 ]"
  # enroll and configure the notification on the hub terminal (guarded changes, held until accepted)
  check "hub approvers: sesa hub approver add holds the new approver (guarded)" bash -c "'$HS' hub approver add desk1 --pubkey '$KEY' --can-unlock | grep -q 'guarded change' && '$HS' config pending | grep -q 'hub.approver'"
  check "hub approvers: an unenrolled approver is still refused until the change is accepted" bash -c "sleep 1; '$DS' hub targets | grep hub1 | grep -q 'not_enrolled'"
  check "hub approvers: sesa config accept --yes enrolls the desktop" bash -c "'$HS' config accept --yes >/dev/null"
  check "hub approvers: the desktop attaches (state attached)" bash -c "for i in \$(seq 120); do '$DS' hub targets | grep hub1 | grep -q ' attached ' && exit 0; sleep 0.25; done; '$DS' hub targets >&2; exit 1"
  check "hub approvers: the hub status lists the approver with a connection" bash -c "'$HS' hub status | grep -q 'approver desk1 .*: [1-9] connection'"
  printf '\n[hub.notify]\nntfy_url = "http://127.0.0.1:18025/sesa"\ndetail = "minimal"\ntoken_file = "%s"\n' "$W/notify.token" >>"$H/config/sesa/config.toml"
  kill -HUP "$HUB_PID" 2>/dev/null; sleep 1
  check "hub approvers: the notification setting is held, then accepted" bash -c "'$HS' config pending | grep -q 'hub.notify' && '$HS' config accept --yes >/dev/null"

  # remote approval of a gateway request, from the desktop, through ssh -L
  # The earlier hub checks left a grant for hub-agent and this item: revoke it, or the request is allowed
  # without an approval (no pending request, no notification).
  for g in $("$HS" grants 2>/dev/null | awk '/testenv-ssh/ && !/testenv-ssh-key/{print $1}'); do "$HS" revoke "$g" >/dev/null 2>&1; done
  rssh ". $R/env.sh; sesa run --agent hub-agent --item testenv-ssh --map X=password --reason e2e-remote-approve -- sh -c 'printf %s \"\$X\" | sha256sum'" >"$W/hub-rrun.out" 2>"$W/hub-rrun.err" &
  local PR=$!
  desk_decide() { # $1 duration, $2 file
    local i id
    for ((i = 0; i < 300; i++)); do
      "$DS" --hub hub1 pending --json >"$2.tmp" 2>/dev/null
      id="$(tr -d ' \n' <"$2.tmp" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
      if [ -n "$id" ]; then mv "$2.tmp" "$2"; "$DS" --hub hub1 decide "$id" --approve --duration "$1" --renew 1h >"$2.decide" 2>&1; local rc=$?; echo "decide rc=$rc: $(head -c 300 "$2.decide")" >&2; return $rc; fi
      sleep 0.1
    done
    return 1
  }
  check "hub approvers: the request is still pending: the stub got a minimal message (count only) with the bearer token" bash -c "for i in \$(seq 80); do grep -q 'approval(s) pending on hub' '$W/notify.req' && break; sleep 0.25; done; grep -q 'approval(s) pending on hub' '$W/notify.req' && grep -qi 'authorization: bearer tk-e2e-dummy-token' '$W/notify.req' && ! grep -q 'testenv-ssh\|hub-agent' '$W/notify.req'" || happ_diag >&2
  check "hub approvers: the desktop sees the gateway request of the hub and approves it (sesa --hub hub1 decide)" bash -c "$(declare -f desk_decide); DS='$DS'; desk_decide 10m '$W/hub-rpend.json' && tr -d ' \n' <'$W/hub-rpend.json' | grep -q '\"relay_host\":\"e2e-hub-gw\"'" || happ_diag >&2
  wait $PR
  local want; want="$(printf %s "$SSH_PW" | sha256sum | cut -d' ' -f1)"
  check "hub approvers: the gateway process got the value after the remote approval (sha256 matches)" grep -q "$want" "$W/hub-rrun.out"
  check "hub approvers: the hub audit names the approver on the decision (approver=desk1)" bash -c "'$HS' log -n 200 | grep -q 'approver=desk1'"
  check "hub approvers: the local desktop daemon of this run did not see the request" bash -c "! '$SESA' log -n 300 | grep -q 'e2e-remote-approve'"
  check "hub approvers: the hub audit has hub_notify_sent without URL or token" bash -c "grep -q hub_notify_sent '$H/state/sesa/audit.jsonl' && ! grep -q 'tk-e2e-dummy-token\|18025' '$H/state/sesa/audit.jsonl'" || happ_diag >&2

  hub_oidc

  # remote unlock after a lock on the hub
  "$HS" lock >/dev/null 2>&1
  check "hub approvers: after the lock the hub is locked and the desktop shows it" bash -c "for i in \$(seq 40); do '$DS' hub targets | grep hub1 | grep -q ' locked ' && exit 0; sleep 0.25; done; '$DS' hub targets >&2; exit 1"
  check "hub approvers: sesa --hub hub1 login alice unlocks the hub remotely (master password on stdin only)" bash -c "printf '%s\n' '$ALICE_PW' | '$DS' --hub hub1 login alice --password-stdin >/dev/null"
  check "hub approvers: the hub is unlocked and the audit shows the approver (unlocked_by / approver=desk1)" bash -c "'$HS' status | grep -q unlocked && '$HS' log -n 100 | grep -i 'unlock' | grep -q 'desk1'"
  check "hub approvers: the master password is in no log, audit or notification" bash -c "! grep -q \"$ALICE_PW\" '$W/hub.log' '$W/hubdesk.log' '$H/state/sesa/audit.jsonl' '$K/state/sesa/audit.jsonl' '$W/notify.req'"

  # revocation and detach
  check "hub approvers: removing the enrollment ends the remote access (accepted at once, lowering rights is not held)" bash -c "'$HS' hub approver remove desk1 >/dev/null && for i in \$(seq 40); do '$DS' hub targets | grep hub1 | grep -q 'not_enrolled' && exit 0; sleep 0.25; done; '$DS' hub targets >&2; exit 1"
  check "hub approvers: sesa hub detach removes the record and the managed ssh block" bash -c "'$DS' hub detach hub1 --ssh-config '$K/ssh/config' >/dev/null && ! grep -q 'sesa-hub-hub1' '$K/ssh/config.d/sesa' 2>/dev/null && '$DS' hub targets | grep -q 'no hub attached'" || happ_diag >&2
  kill "$DP" 2>/dev/null; wait "$DP" 2>/dev/null
  kill "$STUB" 2>/dev/null; wait "$STUB" 2>/dev/null; pkill -x nc 2>/dev/null
  kill "$(cat "$A/sshd.pid" 2>/dev/null)" 2>/dev/null
}
# ---------------- hub desktop mode (A1, ADR 0036) ----------------
# Same topology as the remote approvers above, but the "office" daemon is a normal desktop daemon with
# `[hub] desktop = true` (own HOME/state/socket under $W/office, account alice, vault unlocked) instead of
# a headless hub. A sshd of the "office host" listens on 127.0.0.1:18026; a "laptop" daemon ($W/laptop)
# attaches with `sesa hub attach office` and decides requests of an agent on the office daemon with the
# CLI (`sesa --hub office ...`). No graphical session exists in the container (no DISPLAY or
# WAYLAND_DISPLAY), so the GUI launcher is configured but never starts anything. SettingsGet has no CLI
# and is covered by the sesad integration test (hub_approver.rs). Needs: $W $SESA $SESAD $ALICE_PW $SSH_PW.
hub_desktop() {
  local O="$W/office" L="$W/laptop" OS="$W/office-sesa" LS="$W/laptop-sesa" OP="" LP="" A="$W/officesshd"
  have_hubsshd() { [ -x /usr/sbin/sshd ] && command -v nc >/dev/null 2>&1; }
  have_hubsshd || apt-get install -y -qq --no-install-recommends openssh-server netcat-openbsd >/dev/null 2>&1
  if ! have_hubsshd; then skip "hub desktop mode (openssh-server not installable in the container)"; return 0; fi
  mkdir -p "$O/config/sesa" "$O/state/sesa" "$O/run" "$O/home" "$L/config/sesa" "$L/state/sesa" "$L/run" "$L/home" "$L/ssh" "$A" /run/sshd
  chmod 700 "$O" "$O/state/sesa" "$O/run" "$L" "$L/state/sesa" "$L/run" "$L/ssh" "$A"
  cat >"$L/ssh-wrapper" <<EOS
#!/bin/bash
exec ssh -F "$L/ssh/config" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=VERBOSE "\$@" 2>>"$L/ssh.err"
EOS
  chmod 700 "$L/ssh-wrapper"; : >"$L/ssh/config"; chmod 600 "$L/ssh/config"
  local D n dir
  for n in office laptop; do
    dir="$W/$n"
    cat >"$W/$n-sesa" <<EOS
#!/bin/bash
export XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_RUNTIME_DIR="$dir/run" HOME="$dir/home" SESA_SOCKET="$dir/run/sesad.sock" SESA_STATE_DIR="$dir/state/sesa" SESA_NO_AUTOSTART=1
exec "$SESA" "\$@"
EOS
    chmod 700 "$W/$n-sesa"
  done
  ssh-keygen -q -t ed25519 -N '' -f "$A/hostkey"; ssh-keygen -q -t ed25519 -N '' -f "$A/client"; cp "$A/client.pub" "$A/authorized_keys"
  printf '%s\n' 'Port 18026' 'ListenAddress 127.0.0.1' "HostKey $A/hostkey" "AuthorizedKeysFile $A/authorized_keys" "PidFile $A/sshd.pid" 'StrictModes no' 'PermitRootLogin prohibit-password' 'StreamLocalBindUnlink yes' 'LogLevel VERBOSE' 'AllowTcpForwarding local' 'AllowStreamLocalForwarding local' 'PermitTTY no' 'UsePAM no' >"$A/sshd_config"
  /usr/sbin/sshd -f "$A/sshd_config" -E "$A/sshd.log"; sleep 1
  check "hub desktop: a sshd of the office host answers on 127.0.0.1:18026" bash -c "[ -s '$A/sshd.pid' ] && ssh -F /dev/null -i '$A/client' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 18026 root@127.0.0.1 true"
  local ACC='[[instance]]\nid = "vw-sso"\nurl = "http://localhost:18080"\nsso = true\n\n[[account]]\nid = "alice"\ninstance = "vw-sso"\nemail = "alice@sesa.test"\nauth = "password"\ndefault = true\n'
  printf "$ACC"'\n[hub]\ndesktop = true\n\n[approver]\ncli_presence = "off"\n' >"$O/config/sesa/config.toml"; chmod 600 "$O/config/sesa/config.toml"
  printf "$ACC"'\n[approver]\ncli_presence = "off"\n' >"$L/config/sesa/config.toml"; chmod 600 "$L/config/sesa/config.toml"
  # no graphical session: the GUI launcher has nothing to start
  ( unset DISPLAY WAYLAND_DISPLAY; export XDG_CONFIG_HOME="$O/config" XDG_STATE_HOME="$O/state" XDG_RUNTIME_DIR="$O/run" HOME="$O/home" SESA_STATE_DIR="$O/state/sesa"
    exec "$SESAD" --foreground --socket "$O/run/sesad.sock" >"$W/office.log" 2>&1 ) &
  OP=$!
  ( unset DISPLAY WAYLAND_DISPLAY; export XDG_CONFIG_HOME="$L/config" XDG_STATE_HOME="$L/state" XDG_RUNTIME_DIR="$L/run" HOME="$L/home" SESA_STATE_DIR="$L/state/sesa" SESA_HUB_SSH="$L/ssh-wrapper"
    exec "$SESAD" --foreground --socket "$L/run/sesad.sock" >"$W/laptop.log" 2>&1 ) &
  LP=$!
  off_diag() {
    echo "-- office log"; tail -n 12 "$W/office.log" 2>&1; echo "-- laptop log"; tail -n 8 "$W/laptop.log" 2>&1
    echo "-- laptop targets"; "$LS" hub targets 2>&1; echo "-- laptop ssh stderr"; tail -n 8 "$L/ssh.err" 2>&1; echo "-- office hub status"; "$OS" hub status 2>&1 | tail -n 8
    echo "-- office audit (approver)"; grep -E 'approver' "$O/state/sesa/audit.jsonl" 2>&1 | tail -n 6 | cut -c1-250
  }
  check "hub desktop: both daemons start; the office daemon logs 'hub features on a desktop' (no hub-headless line)" bash -c "for i in \$(seq 100); do '$OS' status >/dev/null 2>&1 && '$LS' status >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1" || { off_diag >&2; kill $OP $LP 2>/dev/null; return 0; }
  check "hub desktop: the log says hub features on a desktop and not headless" bash -c "grep -q 'hub features on a desktop' '$W/office.log' && ! grep -q 'hub mode: headless' '$W/office.log'"
  check "hub desktop: sesa hub status on the office shows mode desktop with remote approvers" bash -c "'$OS' hub status | grep -q 'mode: desktop with remote approvers'" || off_diag >&2
  check "hub desktop: unlock both vaults" bash -c "printf '%s\n' '$ALICE_PW' | '$OS' login alice --password-stdin >/dev/null && printf '%s\n' '$ALICE_PW' | '$LS' login alice --password-stdin >/dev/null"
  local OPTS=(--ssh-option "Port=18026" --ssh-option "IdentityFile=$A/client" --ssh-option IdentitiesOnly=yes)
  "$LS" --json hub attach office --ssh root@127.0.0.1 "${OPTS[@]}" --socket-path "$O/run/approver.sock" --approver-name laptop --ssh-config "$L/ssh/config" --yes >"$W/office-attach.json" 2>"$W/office-attach.err"
  local KEY; KEY="$(tr -d '\n' <"$W/office-attach.json" | sed -e 's/.*"public_key": *"\([^"]*\)".*/\1/')"
  check "hub desktop: the laptop attached and got a public key; not enrolled yet" bash -c "case '$KEY' in ssh-ed25519\ *) true;; *) false;; esac && for i in \$(seq 80); do '$LS' hub targets | grep office | grep -q 'not_enrolled' && exit 0; sleep 0.25; done; exit 1" || off_diag >&2
  # first enrollment WITHOUT can_unlock
  check "hub desktop: sesa hub approver add (no can_unlock) is held, then accepted" bash -c "'$OS' hub approver add laptop --pubkey '$KEY' | grep -q 'guarded change' && '$OS' config pending | grep -q 'hub.approver' && '$OS' config accept --yes >/dev/null"
  check "hub desktop: the laptop attaches (state attached)" bash -c "for i in \$(seq 120); do '$LS' hub targets | grep office | grep -q ' attached ' && exit 0; sleep 0.25; done; '$LS' hub targets >&2; exit 1" || off_diag >&2
  check "hub desktop: sesa --hub office status shows the office daemon (unlocked, alice)" bash -c "'$LS' --hub office status | grep -qi 'alice' && '$LS' --hub office status | grep -qi unlocked" || off_diag >&2
  check "hub desktop: the office hub status lists the approver with a connection" bash -c "'$OS' hub status | grep -q 'approver laptop .*: [1-9] connection'"
  # a local agent on the office daemon, paired and decided from the laptop
  "$OS" pair --name office-agent >"$W/office-pair.out" 2>&1 &
  local PP=$!
  off_decide() { # $1 file, rest: decide options
    local f="$1" i id; shift
    for ((i = 0; i < 300; i++)); do
      "$LS" --hub office pending --json >"$f.tmp" 2>/dev/null
      id="$(tr -d ' \n' <"$f.tmp" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
      if [ -n "$id" ]; then mv "$f.tmp" "$f"; "$LS" --hub office decide "$id" --approve "$@" >"$f.decide" 2>&1; local rc=$?; echo "decide rc=$rc: $(head -c 300 "$f.decide")" >&2; return $rc; fi
      sleep 0.1
    done
    return 1
  }
  check "hub desktop: the pairing of an agent on the office daemon is approved from the laptop" bash -c "$(declare -f off_decide); LS='$LS'; off_decide '$W/office-pair.json' --renew 1h" || off_diag >&2
  wait $PP
  "$OS" run --agent office-agent --item testenv-ssh --map X=password --reason e2e-office -- sh -c 'printf %s "$X"' >"$W/office-run.out" 2>"$W/office-run.err" &
  local PR=$!
  check "hub desktop: the agent request is decided from the laptop with duration 15m and output mode masked" bash -c "$(declare -f off_decide); LS='$LS'; off_decide '$W/office-run.json' --duration 15m --output-mode masked && tr -d ' \n' <'$W/office-run.json' | grep -q 'testenv-ssh'" || off_diag >&2
  wait $PR
  check "hub desktop: the agent got its masked result (concealed, no dummy password in the output)" bash -c "grep -q 'concealed by sesa' '$W/office-run.out' && ! grep -qF -- '$SSH_PW' '$W/office-run.out' '$W/office-run.err'"
  check "hub desktop: the grant lives on the office daemon with the decision of the laptop in its audit" bash -c "'$OS' grants | grep -q 'testenv-ssh' && '$OS' log -n 200 | grep -q 'approver=laptop' && ! '$LS' grants | grep -q 'testenv-ssh'"
  # rights: the CLI has no remote inbox command (`--hub` supports status, pending, decide, unlock, lock, grants,
  # ...; the inbox is GUI only and covered by hub_approver.rs), so the can_unlock right is checked with lock/unlock,
  # which share the rights check (needs_unlock_right) with the inbox.
  check "hub desktop: without can_unlock the laptop may not lock the office vault (refused, still unlocked)" bash -c "! '$LS' --hub office lock >'$W/office-lock-no.out' 2>&1 && grep -q 'can_unlock' '$W/office-lock-no.out' && '$OS' status | grep -q unlocked"
  check "hub desktop: re-enroll with --can-unlock (held, then accepted)" bash -c "'$OS' hub approver remove laptop >/dev/null && '$OS' hub approver add laptop --pubkey '$KEY' --can-unlock | grep -q 'guarded change' && '$OS' config accept --yes >/dev/null && for i in \$(seq 120); do '$LS' hub targets | grep office | grep -q ' attached ' && exit 0; sleep 0.25; done; exit 1" || off_diag >&2
  check "hub desktop: with can_unlock the laptop locks and unlocks the office vault remotely" bash -c "for i in \$(seq 40); do '$LS' --hub office lock >/dev/null 2>&1 && break; sleep 0.25; done; '$OS' status | grep -q locked && printf '%s\n' '$ALICE_PW' | '$LS' --hub office login alice --password-stdin >/dev/null && '$OS' status | grep -q unlocked" || off_diag >&2
  # guard: desktop true -> false is held
  sed -i 's/^desktop = true/desktop = false/' "$O/config/sesa/config.toml"; kill -HUP "$OP" 2>/dev/null; sleep 1
  check "hub desktop: switching desktop off is held (sesa config pending shows hub.desktop), the daemon stays desktop" bash -c "'$OS' config pending | grep -q 'hub.desktop' && '$OS' hub status | grep -q 'mode: desktop with remote approvers'" || off_diag >&2
  check "hub desktop: a remote approver cannot accept the hub.desktop change" bash -c "! '$LS' --hub office config accept --yes >'$W/office-acc.out' 2>&1; '$OS' config pending | grep -q 'hub.desktop'" || off_diag >&2
  check "hub desktop: the master password and the dummy password are in no log or audit" bash -c "! grep -qF -e '$ALICE_PW' -e '$SSH_PW' '$W/office.log' '$W/laptop.log' '$O/state/sesa/audit.jsonl' '$L/state/sesa/audit.jsonl'"
  kill "$OP" "$LP" 2>/dev/null; wait "$OP" "$LP" 2>/dev/null
  kill "$(cat "$A/sshd.pid" 2>/dev/null)" 2>/dev/null
}
e2e_relay() {
  local R=/tmp/sesa-relay
  export SSHPASS="$SSH_PW"
  rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 "$@"; }
  rssh "mkdir -p $R/run/sesa $R/cfg/sesa $R/state $R/home && chmod 700 $R/run $R/run/sesa && chmod +x $R/bin/*
    printf '[relay]\nhost = \"e2e-remote\"\nssh_agent = true\nvault_api = true\n' > $R/cfg/sesa/config.toml
    cat > $R/env.sh <<'EOS'
R=/tmp/sesa-relay
export XDG_CONFIG_HOME=\$R/cfg XDG_STATE_HOME=\$R/state XDG_RUNTIME_DIR=\$R/run HOME=\$R/home SESA_NO_AUTOSTART=1 SESA_KEYRING=off
sesa() { \$R/lib/ld-linux-x86-64.so.2 --library-path \$R/lib \$R/bin/sesa \"\$@\"; }
sesad() { \$R/lib/ld-linux-x86-64.so.2 --library-path \$R/lib \$R/bin/sesad \"\$@\"; }
EOS" >/dev/null 2>&1
  check "relay: remote host prepared (binaries run through the staged glibc loader)" rssh ". $R/env.sh; sesa --version"
  # ADR 0018: UID-independent forward path in /tmp/sesa-<user> (0700), one socket per desktop
  rssh "mkdir -p -m 700 /tmp/sesa-sesa" >/dev/null 2>&1
  sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR -o ExitOnForwardFailure=yes -N -R "/tmp/sesa-%r/upstream-e2e.sock:$SESA_SOCKET" sesa@127.0.0.1 &
  local FWD=$!
  rssh ". $R/env.sh; setsid nohup $R/lib/ld-linux-x86-64.so.2 --library-path $R/lib $R/bin/sesad --relay >$R/relay.log 2>&1 </dev/null &" >/dev/null 2>&1
  for _ in $(seq 50); do rssh "test -S $R/run/sesa/sesad.sock && test -S /tmp/sesa-sesa/upstream-e2e.sock" && break; sleep 0.2; done
  check "relay: relay socket and the per-desktop forward exist on the remote host" rssh "test -S $R/run/sesa/sesad.sock && test -S /tmp/sesa-sesa/upstream-e2e.sock" || { kill $FWD 2>/dev/null; return 1; }
  # pair the relay
  rssh ". $R/env.sh; sesa relay pair" >"$W/rpair.out" 2>&1 &
  local P1=$!
  check "relay pairing request shows the remote host and a key fingerprint" bash -c "$(declare -f approve_capture); SESA='$SESA'; approve_capture '$W/rpair.json' '--relay-trust personal' && grep -q 'e2e-remote' '$W/rpair.json' && grep -q 'SHA256:' '$W/rpair.json'"
  wait $P1
  check "relay: paired (relay status on the remote host)" rssh ". $R/env.sh; sesa relay status | grep -q 'paired:     yes'"
  check "relay: key stored per desktop (relays/desk-*.key, 0600)" rssh "ls -l $R/cfg/sesa/relays/ | grep -q '^-rw------- .*desk-.*\\.key\$'"
  check "relay: status shows the trust level answered by the laptop (personal)" rssh ". $R/env.sh; sesa relay status | grep -q 'trust:      personal'"
  # pair an agent on the remote host, through the relay
  rssh ". $R/env.sh; sesa pair --name relay-agent" >"$W/ragent.out" 2>&1 &
  local P2=$!
  check "agent pairing through the relay is shown as remote" bash -c "$(declare -f approve_capture); SESA='$SESA'; approve_capture '$W/ragent.json' && tr -d ' \n' <'$W/ragent.json' | grep -q '\"remote\":true'"
  wait $P2
  # run a command on the remote host with a secret from the laptop vault
  rssh ". $R/env.sh; sesa run --agent relay-agent --item testenv-ssh --map X=password --reason e2e-relay -- sh -c 'printf %s \"\$X\" | sha256sum'" >"$W/rrun.out" 2>"$W/rrun.err" &
  local P3=$!
  check "access request from the remote host: caller remote, host and reported chain shown" bash -c "$(declare -f approve_capture); SESA='$SESA'; approve_capture '$W/rrun.json' && j=\$(tr -d ' \n' <'$W/rrun.json') && echo \"\$j\" | grep -q '\"remote\":true' && echo \"\$j\" | grep -q '\"relay_host\":\"e2e-remote\"' && echo \"\$j\" | grep -q 'relay_user'"
  wait $P3
  local want; want="$(printf %s "$SSH_PW" | sha256sum | cut -d' ' -f1)"
  check "remote process got the value (sha256 of the dummy password matches)" grep -q "$want" "$W/rrun.out"
  check "the grant is bound to the relay host" bash -c "'$SESA' grants --json | grep -q 'e2e-remote'"
  check "second remote run is covered by the host-bound grant (no approval)" bash -c "rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"\$@\"; }; export SSHPASS='$SSH_PW'; rssh \". $R/env.sh; sesa run --agent relay-agent --item testenv-ssh --map X=password --reason again -- true\""
  # ssh-agent through the relay (R1c, ADR 0022): ssh/ssh-add/ssh-keygen on the remote host use the vault key of
  # this desktop; every signature is approved here. The destination is the sshd itself (127.0.0.1:18022, reached
  # as `localhost`, a name the desktop's known_hosts does not know: reported by the relay, unverified).
  e2e_relay_ssh() {
    local PUB; PUB="$(cut -d' ' -f2 /data/ssh/authorized_keys 2>/dev/null)"
    [ -n "$PUB" ] || { skip "relay ssh-agent: /data/ssh/authorized_keys missing (run seed)"; return 0; }
    rssh "command -v ssh-add >/dev/null" || { skip "relay ssh-agent: no ssh client in the sshd container"; return 0; }
    local AS="$R/run/sesa/ssh-agent.sock"
    local RO="-o IdentitiesOnly=no -o PreferredAuthentications=publickey -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o AddressFamily=inet -p 18022"
    ragent() { rssh ". $R/env.sh; export SSH_AUTH_SOCK=$AS; $*"; }
    check "relay ssh-agent: the relay serves the agent socket (0600)" rssh "test -S $AS && [ \"\$(stat -c %a $AS)\" = 600 ]"
    check "relay ssh-agent: sesa ssh-agent env prints the socket" bash -c "export SSHPASS='$SSH_PW'; sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \". $R/env.sh; sesa ssh-agent env\" | grep -q 'SSH_AUTH_SOCK=$AS'"
    check "relay ssh-agent: ssh-add -L on the remote host lists the vault key (no private key)" bash -c "export SSHPASS='$SSH_PW'; sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"SSH_AUTH_SOCK=$AS ssh-add -L\" >'$W/rsa-list.out' 2>&1; grep -q '$PUB' '$W/rsa-list.out' && ! grep -q PRIVATE '$W/rsa-list.out'"
    # 1. login from the remote host, approved once on the desktop
    ragent "ssh $RO sesa@localhost 'echo relay-ssh-ok'" >"$W/rsa1.out" 2>"$W/rsa1.err" &
    local sp=$!
    check "relay ssh-agent: login request appears on the desktop and is approved once" approve_ssh once
    wait "$sp"; local rc=$?
    check "relay ssh-agent: ssh on the remote host logs in (signed by the desktop)" bash -c "[ $rc -eq 0 ] && grep -q relay-ssh-ok '$W/rsa1.out'"
    check "relay ssh-agent: approval says remote e2e-remote, host reported by the relay, verified host key, user sesa" bash -c "j='$W/ssh-pending.json'; grep -q '\"remote\":\"e2e-remote\"' \$j && grep -q '\"host_reported\":true' \$j && grep -q '\"host\":\"localhost\"' \$j && grep -q '\"host_key\":\"SHA256:' \$j && grep -q '\"user\":\"sesa\"' \$j && grep -q '\"data_kind\":\"ssh_userauth\"' \$j"
    check "relay ssh-agent: caller is remote (relay host e2e-remote) and the reported chain names the ssh process" bash -c "j='$W/ssh-pending.json'; grep -q '\"remote\":true' \$j && grep -q '\"relay_host\":\"e2e-remote\"' \$j && grep -q '\"process_chain\":\[\"[^\"]*/ssh\"' \$j "
    check "relay ssh-agent: the request is not flagged as agent forwarding" bash -c "! grep -q '\"forwarded\":true' '$W/ssh-pending.json'"
    # 2. remembered for an hour (bound to the relay host), then covered without approval
    ragent "ssh $RO sesa@localhost true" >"$W/rsa2.out" 2>"$W/rsa2.err" &
    sp=$!
    check "relay ssh-agent: second login asks again and is remembered for 1h" approve_ssh 1h
    wait "$sp"; rc=$?
    check "relay ssh-agent: second login succeeds" bash -c "[ $rc -eq 0 ]"
    ragent "timeout 30 ssh $RO sesa@localhost true" >"$W/rsa3.out" 2>"$W/rsa3.err"; rc=$?
    check "relay ssh-agent: third login needs no approval (host-bound grant)" bash -c "[ $rc -eq 0 ] && [ \$(printf '%s' \"\$('$SESA' pending --json 2>/dev/null)\" | grep -c '\"id\"') -eq 0 ]"
    check "relay ssh-agent: the grant is bound to the relay host" bash -c "'$SESA' grants --json | tr -d ' \n' | grep -q 'ssh.sign.*e2e-remote\|e2e-remote.*ssh.sign'"
    # 3. ssh-keygen -Y sign on the remote host through the relay agent (covered by the grant), verified there
    rssh "printf 'signed through the relay agent\n' > $R/home/msg.txt; printf 'ssh-ed25519 %s sesa-testenv\n' '$PUB' > $R/home/key.pub; printf 'tester ssh-ed25519 %s\n' '$PUB' > $R/home/allowed_signers" >/dev/null 2>&1
    # An SSHSIG has no host (`ssh-sign - -`): the remembered host-KEY grant does not cover it, it needs its own approval.
    (ragent "cd $R/home && ssh-keygen -Y sign -U -f key.pub -n git msg.txt" >"$W/rsa-sshsig.out" 2>&1) &
    sp=$!
    check "relay ssh-agent: ssh-keygen -Y sign is NOT covered by the host-key grant (own approval, namespace git, remote)" bash -c "$(declare -f approve_ssh pending_json); SESA='$SESA'; W='$W'; approve_ssh once && grep -q '\"data_kind\":\"sshsig\"' '$W/ssh-pending.json' && grep -q '\"namespace\":\"git\"' '$W/ssh-pending.json' && grep -q '\"remote\":\"e2e-remote\"' '$W/ssh-pending.json'"
    wait "$sp"
    check "relay ssh-agent: the SSHSIG signature verifies on the remote host" ragent "cd $R/home && ssh-keygen -Y verify -f allowed_signers -I tester -n git -s msg.txt.sig <msg.txt"
    # 4. denial
    for g in $("$SESA" grants 2>/dev/null | awk '/testenv-ssh-key/{print $1}'); do "$SESA" revoke "$g" >/dev/null 2>&1; done
    ragent "ssh $RO sesa@localhost true" >"$W/rsa4.out" 2>"$W/rsa4.err" &
    sp=$!
    approve_ssh deny
    wait "$sp"; rc=$?
    check "relay ssh-agent: a denied approval makes the remote ssh fail" bash -c "[ $rc -ne 0 ]"
    check "relay ssh-agent: audit has ssh_sign events with remote=e2e-remote" bash -c "'$SESA' log -n 100 | grep ssh_sign | grep -q 'outcome=signed.*remote=e2e-remote' && '$SESA' log -n 100 | grep ssh_sign | grep -q 'outcome=denied.*remote=e2e-remote'"
    check "relay ssh-agent: the signature is counted as ssh in the status report" bash -c "'$SESA' status --json | tr -d ' \n' | grep -q '\"ssh_sign\":[1-9]'"
  }
  e2e_relay_vault() {
    rssh "command -v curl >/dev/null" || { skip "relay vault api: no curl in the sshd container"; return 0; }
    local VSOCK="$R/run/sesa/vault.sock" RP="http://sesa/v1/sesa/data/vw-sso/alice/personal/testenv-ssh"
    check "relay vault api: the relay serves the socket (0600)" rssh "test -S $VSOCK && [ \"\$(stat -c %a $VSOCK)\" = 600 ]"
    check "relay vault api: sys/health is answered through the forward (unsealed)" rssh "curl -s --unix-socket $VSOCK http://sesa/v1/sys/health | grep -q '\"sealed\":false'"
    rssh ". $R/env.sh; sesa run --vault --agent relay-agent -- sh -c '$VAULT_CURL $RP'" >"$W/rvault1.out" 2>"$W/rvault1.err" &
    local vp=$!
    check "relay vault api: the approval shows the remote host and the Vault API" bash -c "$(declare -f approve_capture); SESA='$SESA'; approve_capture '$W/rvault.json' && j=\$(tr -d ' \n' <'$W/rvault.json') && echo \"\$j\" | grep -q '\"remote\":true' && echo \"\$j\" | grep -q '\"relay_host\":\"e2e-remote\"' && echo \"\$j\" | grep -q '\"helper\":\"vault\"'"
    wait "$vp"
    check "relay vault api: the remote tool got the dummy password through the relay" bash -c "grep -q '\"password\":\"$SSH_PW\"' '$W/rvault1.out'"
  }
  e2e_relay_vault
  e2e_relay_ssh
  # shared trust: requests through the relay get only once/short grants (ADR 0018)
  check "relay: switch the relay to shared (agents set --relay-trust)" "$SESA" agents set relay:e2e-remote --relay-trust shared
  check "relay: audit has relay_trust_changed" bash -c "'$SESA' log -n 50 | grep -q relay_trust_changed"
  check "relay: agents list shows the trust level shared" bash -c "'$SESA' agents | grep 'relay:e2e-remote' | grep -q shared"
  # without the forward: clear error
  kill $FWD 2>/dev/null; wait $FWD 2>/dev/null
  rssh "rm -f /tmp/sesa-sesa/upstream-e2e.sock" >/dev/null 2>&1
  check "relay ssh-agent without the ssh forward: the agent answers FAILURE (ssh-add -L fails, no key)" bash -c "export SSHPASS='$SSH_PW'; ! sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \"SSH_AUTH_SOCK=$R/run/sesa/ssh-agent.sock ssh-add -L\" 2>&1 | grep -q 'ssh-ed25519\\|ssh-rsa'"
  check "relay without the ssh forward: clear 'no upstream' error" bash -c "export SSHPASS='$SSH_PW'; sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 \". $R/env.sh; sesa run --agent relay-agent --item testenv-ssh --map X=password --reason e2e -- true\" 2>&1 | grep -q 'no upstream'"
  e2e_hub
  hub_desktop
  rssh "pkill -f '^([^ ]+ --library-path [^ ]+ )?[^ ]*sesad( .*)? --relay'; rm -rf $R /tmp/sesa-sesa" >/dev/null 2>&1
}
e2e_vault
e2e_vault_tofu
if [ -n "${SESA_E2E_RELAY:-}" ] && have_sshpass; then e2e_relay; else skip "relay section (sshd test container or openssh-client missing)"; fi

# ---------------- `sesa remote add|list|status|upgrade|remove` (R1b) ----------------
# The sshd container is the remote host and is reached with the real ssh client (password through
# SSH_ASKPASS: the test user has no key). The static musl binaries (/static) are copied to
# /home/sesa/.local/bin; the pairing is approved through the CLI approver. Everything on the remote
# host is removed again at the end (`remove --uninstall`).
e2e_remote() {
  export SSHPASS="$SSH_PW"
  rssh() { sshpass -e ssh $SSH_OPTS -o LogLevel=ERROR sesa@127.0.0.1 "$@"; }
  local CFG="$W/rssh/ssh_config" ASK="$W/rssh/askpass.sh" FWD='/tmp/sesa-rm-%r' MANAGED="$W/rssh/config.d/sesa"
  mkdir -p "$W/rssh" && chmod 700 "$W/rssh"
  printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$SSH_PW" > "$ASK"; chmod 700 "$ASK"
  cat > "$CFG" <<EOC
Host e2e-box
    HostName 127.0.0.1
    Port 18022
    User sesa
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR
    PreferredAuthentications password
    PubkeyAuthentication no
EOC
  export SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force SESA_REMOTE_NO_BATCH=1 SESA_REMOTE_BIN_DIR=/static
  rssh "pkill -f '^([^ ]+ --library-path [^ ]+ )?[^ ]*sesad( .*)? --relay'; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -f '^([^ ]+ --library-path [^ ]+ )?[^ ]*sesad( .*)? --relay' >/dev/null || break; sleep 0.5; done; rm -rf ~/.local/bin ~/.config/sesa /tmp/sesa-rm-sesa" >/dev/null 2>&1
  flat() { tr -d ' \n' <"$1"; }
  radd() { "$SESA" --json remote add e2e-box --ssh-config "$CFG" --forward-dir "$FWD" "$@"; }
  c_dry() { radd --dry-run >"$W/radd-dry.json" && grep -q '"ssh_include"' "$W/radd-dry.json" && grep -q '"remote_config"' "$W/radd-dry.json" && [ ! -e "$MANAGED" ] && ! rssh 'test -e ~/.local/bin/sesad'; }
  c_add() { radd --yes --install --ssh-agent >"$W/radd.json" 2>"$W/radd.err" || { tail -3 "$W/radd.err"; return 1; }; grep -q '"status": "ok"' "$W/radd.json"; }
  c_sha() { local want got; want="$(awk '$2=="sesad"{print $1}' /static/SHA256SUMS)"; got="$(rssh 'sha256sum ~/.local/bin/sesad | cut -d" " -f1; stat -c %a ~/.local/bin/sesad' | tr '\n' ' ')"; [ "$got" = "$want 755 " ]; }
  c_cfg() { rssh 'grep -q "forward_dir = \"/tmp/sesa-rm-sesa\"" ~/.config/sesa/config.toml && [ "$(stat -c %a /tmp/sesa-rm-sesa)" = 700 ]'; }
  c_ssh() { grep -q "RemoteForward /tmp/sesa-rm-%r/upstream-%C.sock $SESA_SOCKET" "$MANAGED" && [ "$(head -1 "$CFG")" = "Include $MANAGED" ]; }
  c_list() { "$SESA" --json remote list >"$W/rlist.json" && flat "$W/rlist.json" | grep -q '"name":"e2e-box".*"paired":true.*"trust":"personal"'; }
  c_status() { "$SESA" --json remote status e2e-box >"$W/rstatus.json" && flat "$W/rstatus.json" | grep -q '"reachable":true' && flat "$W/rstatus.json" | grep -q '"relation":"same"' && flat "$W/rstatus.json" | grep -q '"forward_live":true'; }
  c_again() { cp "$CFG" "$W/rssh/cfg.before"; radd --yes --install >"$W/radd2.json" 2>/dev/null && grep -q '"already_paired": true' "$W/radd2.json" && cmp -s "$CFG" "$W/rssh/cfg.before"; }
  c_upgrade() { "$SESA" --json remote upgrade --all --yes --ssh-config "$CFG" | grep -q '"upgraded": false'; }
  c_remove() { "$SESA" --json remote remove e2e-box --uninstall --yes --ssh-config "$CFG" >"$W/rrm.json" 2>/dev/null && grep -q '"revoked": true' "$W/rrm.json" && [ ! -e "$MANAGED" ] && ! rssh 'test -e ~/.local/bin/sesad' && ! "$SESA" --json remote list | grep -q e2e-box; }
  nrelays() { "$SESA" agents | grep -c 'relay:'; }
  c_paired() { [ "$(nrelays)" = "$(( $(cat "$W/rssh/relays.before") + 1 ))" ]; }
  c_revoked() { [ "$(nrelays)" = "$(cat "$W/rssh/relays.before")" ]; }
  check "remote add --dry-run: plans every change, changes nothing" c_dry
  nrelays > "$W/rssh/relays.before"   # relays paired by the earlier relay section stay
  # approve the pairing in the background (the request appears once the relay on the host asks)
  (approve_capture "$W/radd-pair.json" '--relay-trust personal' >/dev/null 2>&1 &)
  check "remote add: probe, install, configure, ssh config, pair" c_add
  check "remote add: the pairing request showed a key fingerprint" grep -q 'SHA256:' "$W/radd-pair.json"
  check "remote add: binaries on the host, sha256 equal to SHA256SUMS, mode 0755" c_sha
  check "remote add: static binary runs on the host (sesad --version)" rssh "~/.local/bin/sesad --version | grep -q '^sesad '"
  check "remote add: remote config has [relay] forward_dir, forward dir is 0700" c_cfg
  check "remote add --ssh-agent: remote config has [relay] ssh_agent = true" rssh 'grep -q "^ssh_agent = true" ~/.config/sesa/config.toml'
  check "remote add: managed ssh file has the RemoteForward, Include is the first line" c_ssh
  check "remote add: the relay is paired on the desktop (agents list)" c_paired
  check "remote list --json: paired, personal" c_list
  # ssh sessions with the managed block share one multiplexed connection (ControlMaster auto, ControlPersist):
  # one forward, no replaced socket when a second terminal opens, the master survives the first session
  rstat() { ssh -F "$CFG" e2e-box '~/.local/bin/sesa --json relay status' 2>/dev/null; }
  ssh -F "$CFG" -o ExitOnForwardFailure=yes e2e-box 'sleep 60' >/dev/null 2>&1 &
  local FS=$!
  for _ in $(seq 40); do rssh "ls /tmp/sesa-rm-sesa/upstream-*.sock" >/dev/null 2>&1 && break; sleep 0.25; done
  check "the managed RemoteForward opens the forward socket on the host" rssh "ls /tmp/sesa-rm-sesa/upstream-*.sock"
  c_mux2() { rstat >"$W/rmux2.json" && flat "$W/rmux2.json" | grep -q '"this_session":true.*"paired":true\|"paired":true.*"this_session":true' && [ "$(rssh 'ls /tmp/sesa-rm-sesa/upstream-*.sock | wc -l')" = 1 ]; }
  check "second concurrent session: same single forward, relay sees this session as paired" c_mux2
  check "the ssh master of the managed config is running (ControlPersist)" ssh -F "$CFG" -O check e2e-box
  check "remote status --json: reachable, same version, forward live" c_status
  c_rsa() { rssh 'eval "$(~/.local/bin/sesa ssh-agent env)"; [ -S "$SSH_AUTH_SOCK" ] && command -v ssh-add >/dev/null && ssh-add -L' >"$W/rsa-add.out" 2>&1 && grep -q "$(cut -d' ' -f2 /data/ssh/authorized_keys)" "$W/rsa-add.out"; }
  check "remote add --ssh-agent: sesa ssh-agent env on the host, ssh-add -L lists the vault key" c_rsa
  if ! c_rsa; then
    echo "--- diagnostics: rsa-add.out"; cat "$W/rsa-add.out" 2>/dev/null | cut -c1-300
    echo "--- diagnostics: desktop status/log tail"; "$SESA" status 2>&1 | head -8
    grep -iE "relay|ssh-agent|reject|WARN" "$W/sesad.log" 2>/dev/null | tail -20 | cut -c1-300
    echo "--- diagnostics: remote side"
    rssh 'ps -eo pid,etime,args | grep "[s]esad"; ls -la ~/.config/sesa ~/.config/sesa/relays 2>&1; ls -la /tmp/sesa-rm-sesa 2>&1; ~/.local/bin/sesa --json relay status 2>&1 | head -c 1500; for f in ~/.local/state/sesa/*.log ~/.cache/sesa/*.log; do [ -f "$f" ] && { echo "== $f"; tail -15 "$f"; }; done; true' 2>&1 | cut -c1-300
  fi
  kill "$FS" 2>/dev/null; wait "$FS" 2>/dev/null; sleep 1
  c_mux3() { rstat >"$W/rmux3.json" && flat "$W/rmux3.json" | grep -q '"forward_live":true'; }
  check "after the first session closed: master persists, a new session still works through the forward" c_mux3
  check "remote add again: idempotent (already paired, ssh config unchanged)" c_again
  check "remote upgrade --all: nothing to do" c_upgrade
  check "remote remove --uninstall: block, record and remote binaries gone" c_remove
  check "remote remove: the relay was revoked on the desktop" c_revoked
  rssh "pkill -f '^([^ ]+ --library-path [^ ]+ )?[^ ]*sesad( .*)? --relay'; rm -rf ~/.local/bin ~/.config/sesa /tmp/sesa-rm-sesa" >/dev/null 2>&1
  unset SSH_ASKPASS SSH_ASKPASS_REQUIRE SESA_REMOTE_NO_BATCH SESA_REMOTE_BIN_DIR
}
if [ -n "${SESA_E2E_REMOTE:-}" ] && have_sshpass; then e2e_remote; else skip "remote add section (static binaries, sshd test container or openssh-client missing)"; fi

SUF="$(date +%s)"; N1="e2e-agent-secret-$SUF"; N2="e2e-target-$SUF"; N3="e2e-discard-$SUF"
# 7c. agent-created secrets (P2.7a): create (MCP + CLI), use, place into org/collection,
# existing-item overwrite with password history, discard. Verified by reading back with the SDK probe.
sprobe() { # sprobe MODE ITEM SECRET_ID [ORG COLLECTION]
  SESA_PROBE_MODE="$1" SESA_PROBE_ITEM="$2" SESA_PROBE_SECRET="$3" SESA_PROBE_ORG="${4:-}" SESA_PROBE_COLLECTION="${5:-}" \
    "$SESA_PROBE_EXE" --ignored --exact probe_secret_item --nocapture >"$W/sprobe.out" 2>&1
  grep -q 'PROBE-OK' "$W/sprobe.out" || { grep -E -A4 "panicked|PROBE-" "$W/sprobe.out" | cut -c1-300; return 1; }
}
uuid_after() { grep -o "$1 [0-9a-f-]\{36\}" | head -1 | awk '{print $2}'; }
mcp_send '{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"create_secret","arguments":{"name":"'"$N1"'","username":"e2e","purpose":"e2e org placement","placement":{"org":"sesa-test-org","collections":["agents"]}}}}'
check "mcp create_secret (no approval needed)" bash -c "$(declare -f mcp_wait mcp_result_ok); W='$W'; mcp_wait 10 && mcp_result_ok 10"
S1="$(grep '"id":10[,}]' "$W/mcp.out" | uuid_after 'secret_id')"; G1="$(grep '"id":10[,}]' "$W/mcp.out" | uuid_after 'grant_id')"
check "create_secret returns secret_id and grant_id" bash -c "[ -n '$S1' ] && [ -n '$G1' ]"
check "inbox lists the entry" bash -c "'$SESA' inbox list | grep -q $N1"
use_secret() { "$SESA" run --secret "$S1" --map E2E_PW --reason e2e -- sh -c 'echo len=${#E2E_PW}; echo pw=$E2E_PW' >"$W/s1.out" 2>"$W/s1.err"; }
check "run --secret works at once, value masked, 32 chars" bash -c "$(declare -f use_secret); SESA='$SESA'; W='$W'; S1='$S1'; use_secret && grep -q 'len=32' '$W/s1.out' && grep -q 'concealed by sesa' '$W/s1.out'"
check "run --grant works" "$SESA" run --grant "$G1" --reason e2e -- true
check "place into org sesa-test-org / collection agents" "$SESA" inbox place "$S1" --org sesa-test-org --collection agents
check "after place: org item, secret line, no inbox field (SDK read-back)" sprobe org "$N1" "$S1" sesa-test-org agents
check "after place: run --secret still works" bash -c "$(declare -f use_secret); SESA='$SESA'; W='$W'; S1='$S1'; use_secret && grep -q 'len=32' '$W/s1.out'"
check "after place: run --grant still works" "$SESA" run --grant "$G1" --reason e2e -- true

# existing-item overwrite: create a personal target through the inbox, then overwrite its password
"$SESA" secret new --name "$N2" --username t --purpose "e2e target" >"$W/t.out" 2>&1
S2="$(uuid_after 'secret_id:' <"$W/t.out")"
check "create target secret (cli)" bash -c "[ -n '$S2' ]"
check "place target into the personal vault" "$SESA" inbox place "$S2" --personal
"$SESA" secret new --existing "$N2" --target-field password --purpose "e2e overwrite" >"$W/o.out" 2>&1
S3="$(uuid_after 'secret_id:' <"$W/o.out")"
check "create secret for existing item (cli)" bash -c "[ -n '$S3' ]"
check "place overwrites the existing item's password" "$SESA" inbox place "$S3"
check "existing item: password history grew, secret line moved (SDK read-back)" sprobe existing "$N2" "$S3"

# discard
"$SESA" secret new --name "$N3" --purpose "e2e discard" >"$W/d.out" 2>&1
S4="$(uuid_after 'secret_id:' <"$W/d.out")"
check "discard an inbox entry" "$SESA" inbox discard "$S4" --yes
check "discarded entry is gone from the vault (SDK read-back)" sprobe gone "$N3" "$S4"
# bulk placement (P2.13c): two inbox entries placed with ONE call (filter, sequential, --yes)
NB1="e2e-bulk-a-$SUF"; NB2="e2e-bulk-b-$SUF"
"$SESA" secret new --name "$NB1" --purpose "e2e bulk" >"$W/b1.out" 2>&1
"$SESA" secret new --name "$NB2" --purpose "e2e bulk" >"$W/b2.out" 2>&1
BS1="$(uuid_after 'secret_id:' <"$W/b1.out")"; BS2="$(uuid_after 'secret_id:' <"$W/b2.out")"
check "bulk: two inbox entries created" bash -c "[ -n '$BS1' ] && [ -n '$BS2' ]"
check "bulk: --dry-run lists both and changes nothing" bash -c "'$SESA' inbox place --filter agent=e2e-agent,kind=new --personal --dry-run | grep -q '$NB1' && '$SESA' inbox list | grep -q '$NB2'"
check "bulk: without --yes and without a terminal the command refuses" bash -c "! '$SESA' inbox place --filter agent=e2e-agent,kind=new --personal </dev/null"
check "bulk: one place --filter ... --yes call places both" bash -c "'$SESA' inbox place --filter agent=e2e-agent,kind=new --personal --yes | grep -q 'done, 0 failed'"
check "bulk: both entries left the inbox" bash -c "! '$SESA' inbox list | grep -q -e '$NB1' -e '$NB2'"
# 7c2. I1: new folder / new collection while placing, always confirm (item policy, grant flag)
NF1="e2e-newplace-a-$SUF"; NF2="e2e-newplace-b-$SUF"; NF3="e2e-confirm-$SUF"
"$SESA" secret new --name "$NF1" --purpose "e2e new folder" >"$W/n1.out" 2>&1
"$SESA" secret new --name "$NF2" --purpose "e2e new folder" >"$W/n2.out" 2>&1
NS1="$(uuid_after 'secret_id:' <"$W/n1.out")"; NS2="$(uuid_after 'secret_id:' <"$W/n2.out")"
check "new-place: two inbox entries created" bash -c "[ -n '$NS1' ] && [ -n '$NS2' ]"
check "new-place: --dry-run shows the collection to create" bash -c "'$SESA' inbox place --filter agent=e2e-agent,kind=new --org sesa-test-org --new-collection 'e2e-$SUF/Lab' --dry-run | grep -q 'e2e-$SUF/Lab (create)'"
check "new-place: --new-collection (nested name) creates the collection and places" bash -c "'$SESA' inbox place '$NS1' --org sesa-test-org --new-collection 'e2e-$SUF/Lab' | tee '$W/n1.place' | grep -q 'created collection'"
check "new-place: item is in the new collection (SDK read-back)" sprobe org "$NF1" "$NS1" sesa-test-org "e2e-$SUF/Lab"
check "new-place: same name again selects the existing collection" bash -c "'$SESA' inbox place '$NS2' --org sesa-test-org --new-collection 'e2e-$SUF/Lab' | grep -q 'already exists'"
"$SESA" secret new --name "$NF3" --purpose "e2e confirm" >"$W/n3.out" 2>&1
NS3="$(uuid_after 'secret_id:' <"$W/n3.out")"
check "new-place: --new-folder (nested name) creates the folder, --confirm always sets the item policy" bash -c "'$SESA' inbox place '$NS3' --new-folder 'e2e-$SUF/Switches' --confirm always | grep -q 'created folder'"
# (item browsing is GUI only since S1a: the policy is proven by the confirmation checks below)
check "always confirm: the covered use asks (confirmation, approved)" bash -c "$(declare -f approve_next approve_next_timeout); SESA='$SESA'; W='$W'; NS3='$NS3'; approve_next & ap=\$!; '$SESA' run --secret '$NS3' --map E2E_PW --reason e2e -- sh -c 'echo len=\${#E2E_PW}' >'$W/c1.out' 2>'$W/c1.err'; rc=\$?; wait \$ap; [ \$rc -eq 0 ] && grep -q 'len=32' '$W/c1.out'"
check "always confirm: a denied use is refused, the grant stays" bash -c "$(declare -f approve_next approve_next_timeout); SESA='$SESA'; W='$W'; NS3='$NS3'; ( for i in \$(seq 1 300); do id=\$('$SESA' pending --json 2>/dev/null | tr -d ' \n' | grep -o '\"id\":\"[^\"]*\"' | head -1 | cut -d'\"' -f4); if [ -n \"\$id\" ]; then '$SESA' decide \$id --deny >/dev/null 2>&1; break; fi; sleep 0.1; done ) & ap=\$!; ! '$SESA' run --secret '$NS3' --map E2E_PW --reason e2e -- true >/dev/null 2>'$W/c2.err'; rc=\$?; wait \$ap; [ \$rc -eq 0 ]"
check "always confirm: audit has use_confirmed and use_denied" bash -c "'$SESA' log -n 100 | grep -q use_confirmed && '$SESA' log -n 100 | grep -q use_denied"
check "always confirm: sesa items policy --confirm off removes it" "$SESA" items policy "$NF3" --confirm off
check "always confirm off: the use is covered again (no approval)" bash -c "'$SESA' run --secret '$NS3' --map E2E_PW --reason e2e -- true"
check "grant flag: grants add --confirm-each-use" bash -c "'$SESA' grants add --agent e2e-agent --item '$NF3' --map X=password --expires 10m --confirm-each-use --reason e2e-confirm | grep -q 'confirm'"
check "mcp output has no generated value" bash -c "! grep -qE '\"text\":\"[^\"]*pw=[A-Za-z0-9]{32}' '$W/mcp.out'"

# 7c3. I2 (an earlier guard step may still hold an unrelated change, so only inbox.auto_grant is looked at): the automatic grant of agent-created secrets (ADR 0032). Tightening [inbox] auto_grant applies at
# once; loosening is held (guarded). until_placed revokes at placement, keep with an expiry, existing-item
# preselection through the CLI, and `off` creates no grant.
grant_of() { awk '/^grant_id:/{print $2}' "$1"; }
grant_row() { "$SESA" grants | grep "^$1"; }
check "I2: config set inbox.auto_grant until_placed (tightening) applies at once" bash -c "'$SESA' config set inbox.auto_grant until_placed >/dev/null && sleep 1.5 && ! '$SESA' config pending | grep -q 'inbox.auto_grant' && '$SESA' config get inbox.auto_grant | grep -q until_placed"
"$SESA" secret new --name "e2e-i2-a-$SUF" --purpose "e2e i2" >"$W/i2a.out" 2>&1
I2S1="$(uuid_after 'secret_id:' <"$W/i2a.out")"; I2G1="$(grant_of "$W/i2a.out")"
check "I2: create returns a grant, usable before placing" bash -c "[ -n '$I2G1' ] && '$SESA' run --grant '$I2G1' --reason e2e -- true"
check "I2: inbox list shows the agent access column" bash -c "'$SESA' inbox list | grep -q 'AGENT ACCESS'"
check "I2: until_placed: placing revokes the automatic grant" bash -c "'$SESA' inbox place '$I2S1' --personal >/dev/null && ! '$SESA' run --grant '$I2G1' --reason e2e -- true >/dev/null 2>&1 && '$SESA' grants | grep '^$I2G1' | grep -q revoked"
"$SESA" secret new --name "e2e-i2-b-$SUF" --purpose "e2e i2" >"$W/i2b.out" 2>&1
I2S2="$(uuid_after 'secret_id:' <"$W/i2b.out")"; I2G2="$(grant_of "$W/i2b.out")"
check "I2: --grant keep --grant-expires 1h --grant-confirm keeps the grant with an expiry" bash -c "'$SESA' inbox place '$I2S2' --personal --grant keep --grant-expires 1h --grant-confirm >/dev/null && '$SESA' grants | grep '^$I2G2' | grep -q active && ! '$SESA' grants | grep '^$I2G2' | grep -q unlimited"
check "I2: the audit log names the adjustment (no values)" bash -c "'$SESA' log -n 200 | grep -q 'adjusted at placement'"
# existing-item proposal: the CLI preselects keep with existing_item_grant_expiry (default 1d)
"$SESA" secret new --existing "e2e-i2-b-$SUF" --target-field password --purpose "e2e i2 existing" >"$W/i2c.out" 2>&1
I2S3="$(uuid_after 'secret_id:' <"$W/i2c.out")"; I2G3="$(grant_of "$W/i2c.out")"
check "I2: existing-item proposal: place without flags keeps the grant with the preselected expiry" bash -c "'$SESA' inbox place '$I2S3' >/dev/null && '$SESA' grants | grep '^$I2G3' | grep -q active && ! '$SESA' grants | grep '^$I2G3' | grep -q unlimited"
check "I2: config set inbox.auto_grant off (tightening) applies at once" bash -c "'$SESA' config set inbox.auto_grant off >/dev/null && sleep 1.5 && ! '$SESA' config pending | grep -q 'inbox.auto_grant' && '$SESA' config get inbox.auto_grant | grep -q off"
"$SESA" secret new --name "e2e-i2-c-$SUF" --purpose "e2e i2 off" >"$W/i2d.out" 2>&1
check "I2: auto_grant off: no grant id and a hint to request access" bash -c "grep -q 'grant_id:  (none' '$W/i2d.out' && grep -q 'request access' '$W/i2d.out'"
check "I2: loosening auto_grant (off -> unlimited) is held" bash -c "'$SESA' config set inbox.auto_grant unlimited | grep -q 'held' && sleep 1.5 && '$SESA' config pending | grep -q 'inbox.auto_grant'"
check "I2: the held loosening is accepted (presence is off in this run)" bash -c "'$SESA' config accept --yes >/dev/null && sleep 1.5 && ! '$SESA' config pending | grep -q 'inbox.auto_grant' && '$SESA' config get inbox.auto_grant | grep -q unlimited"
I2S4="$(uuid_after 'secret_id:' <"$W/i2d.out")"
"$SESA" inbox discard "$I2S4" --yes >/dev/null 2>&1

# 7d. agent search scope (P2.13): without a scope list_items fails; with a collection scope
# (recursive) it lists the item placed above (metadata only, no values).
mcp_send '{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"list_items","arguments":{"query":"'"$N1"'"}}}'
check "mcp list_items without scope: error naming the missing scope" bash -c "$(declare -f mcp_wait); W='$W'; mcp_wait 20 && grep '\"id\":20[,}]' '$W/mcp.out' | grep -q 'no search scope assigned'"
check "agents scope add collection:alice/sesa-test-org/agents" "$SESA" agents scope add e2e-agent collection:alice/sesa-test-org/agents
check "agents scope list shows the entry" bash -c "'$SESA' agents scope list e2e-agent | grep -q 'collection:alice/sesa-test-org/agents'"
mcp_send '{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"list_items","arguments":{"query":"'"$N1"'"}}}'
check "mcp list_items with scope: item found with item_ref, no error" bash -c "$(declare -f mcp_wait mcp_result_ok); W='$W'; mcp_wait 21 && mcp_result_ok 21 && grep '\"id\":21[,}]' '$W/mcp.out' | grep -q 'item_ref' && grep '\"id\":21[,}]' '$W/mcp.out' | grep -q '$N1'"
check "mcp list_items result: no values, no notes" bash -c "! grep '\"id\":21[,}]' '$W/mcp.out' | grep -qE 'pw=|hidden-dummy-token-1|bob-Dummy-pw-1|s3cret-Dummy-pw'"
check "audit log has the items_listed entries" bash -c "'$SESA' log -n 50 | grep -q items_listed"
check "agents scope clear" "$SESA" agents scope clear e2e-agent
exec 3>&-

# 8. revoke
GID="$("$SESA" grants 2>/dev/null | awk '/DB prod/{print $1; exit}')"
check "revoke alice grant" bash -c "[ -n '$GID' ] && '$SESA' revoke '$GID'"

# 8b. quick unlock (P2.9): enable with a PIN, lock, unlock with the PIN: no token request
tokreq() { grep -c 'token request' "$W/sesad.log"; }
check "quick-unlock enable (PIN) for alice" bash -c "printf '%s\n' 4711 | '$SESA' quick-unlock enable alice --pin-stdin"
TOK0="$(tokreq)"
check "lock alice" "$SESA" lock alice
check "status: locked (quick unlock available: pin)" bash -c "'$SESA' status | grep -q 'alice.*locked (quick unlock available: pin)'"
check "wrong PIN is refused, account stays locked" bash -c "! printf '%s\n' 0000 | '$SESA' unlock alice --pin 2>/dev/null && '$SESA' status | grep -q 'alice.*locked'"
check "quick unlock with the PIN" bash -c "printf '%s\n' 4711 | '$SESA' unlock alice --pin"
check "alice is unlocked again without a login" bash -c "'$SESA' status | grep -q 'alice.*unlocked'"
check "no token request for lock + quick unlock" bash -c "[ '$(tokreq)' = '$TOK0' ]"
check "quick-unlock disable" "$SESA" quick-unlock disable alice

# 9. lock and stop
check "lock all accounts" "$SESA" lock
check "status: all locked" bash -c "! '$SESA' status | grep -q unlocked"
kill "$SESAD_PID" 2>/dev/null && wait "$SESAD_PID" 2>/dev/null; SESAD_PID=""
check "sesad log has no secret values" bash -c "! grep -q \"$ALICE_PW\|$BOB_PW\|s3cret-Dummy-pw\|bob-Dummy-pw-1\" '$W/sesad.log'"

echo "----"
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; exit 0; else echo "$FAILS step(s) FAILED"; exit 1; fi
