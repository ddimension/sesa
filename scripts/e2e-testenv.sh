#!/usr/bin/env bash
# End-to-end test of sesad (real SDK backend) + sesa + MCP against the local test environment
# (testenv/up.sh, seeded). Dummy data only. Prints PASS/FAIL per step, exits non-zero on failure.
#
# Usage: scripts/e2e-testenv.sh            (build + run inside one hostnet container)
#   SESA_PROFILE=debug|release  binaries to use (default debug; release needs scripts/build.sh --release
#                               output in the cache target dir, built here if missing)
# The binaries are mounted read-only into a debian:trixie-slim container on the host network;
# state, config, socket and tokens live in a temp dir inside the container.
# Vaultwarden rate-limits logins (burst 10): the run uses about 4 token requests.
set -uo pipefail

if [ -z "${SESA_E2E_INSIDE:-}" ]; then
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  source "$ROOT/scripts/env.sh"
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
  exec docker run --rm --network host \
    -v "$CARGO_TARGET_DIR:/t:ro" -v "$ROOT/.testenv:/data:ro" -v "$ROOT/scripts/e2e-testenv.sh:/e2e.sh:ro" \
    -v /etc/ssl/certs/ca-certificates.crt:/ca.crt:ro -e SSL_CERT_FILE=/ca.crt \
    -e SESA_E2E_INSIDE=1 -e SESA_ENV_FILE=/data/.env \
    -e "SESA_BINDIR=/t/$PROFILE" -e "SESA_PROBE_EXE=/t/${exe#"$CARGO_TARGET_DIR"/}" \
    debian:trixie-slim bash /e2e.sh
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
SESA="$SESA_BINDIR/sesa"; SESAD="$SESA_BINDIR/sesad"
SESAD_PID=""; MCP_PID=""
cleanup() {
  [ -n "$MCP_PID" ] && kill "$MCP_PID" 2>/dev/null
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
TOML
chmod 600 "$XDG_CONFIG_HOME/sesa/config.toml"

# 1. daemon with the real backend
"$SESAD" --foreground --socket "$SESA_SOCKET" >"$W/sesad.log" 2>&1 &
SESAD_PID=$!
up() { for _ in $(seq 100); do "$SESA" status >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
check "sesad starts (real SDK backend)" up || { cat "$W/sesad.log"; exit 1; }
check "status lists both accounts locked" bash -c "'$SESA' status | grep -q 'alice.*vw-sso.*loggedout\|alice.*vw-sso.*locked' && '$SESA' status | grep -q 'bob.*vw-plain'"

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
AGENT_ID="$(sed -n 's/^agent_id: *//p' "$KEY")"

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

# 6. grant mirror on the Vaultwarden item
probe() {
  SESA_PROBE_ITEM='DB prod (test)' SESA_PROBE_AGENT=e2e-agent SESA_PROBE_AGENT_ID="$AGENT_ID" SESA_PROBE_STATUS="$1" SESA_PROBE_TIMEOUT=60 \
    "$SESA_PROBE_EXE" --ignored --exact probe_grant_mirror --nocapture >"$W/probe.out" 2>&1
  grep -q 'PROBE-OK' "$W/probe.out" || { tail -8 "$W/probe.out" | cut -c1-300; return 1; }
}
check "mirror field agent_e2e-agent_<uuid> status: active" probe active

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
exec 3>&-

# 8. revoke -> mirror shows revoked
GID="$("$SESA" grants 2>/dev/null | awk '/DB prod/{print $1; exit}')"
check "revoke alice grant" bash -c "[ -n '$GID' ] && '$SESA' revoke '$GID'"
check "mirror field status: revoked" probe revoked

# 9. lock and stop
check "lock all accounts" "$SESA" lock
check "status: all locked" bash -c "! '$SESA' status | grep -q unlocked"
kill "$SESAD_PID" 2>/dev/null && wait "$SESAD_PID" 2>/dev/null; SESAD_PID=""
check "sesad log has no secret values" bash -c "! grep -q \"$ALICE_PW\|$BOB_PW\|s3cret-Dummy-pw\|bob-Dummy-pw-1\" '$W/sesad.log'"

echo "----"
if [ "$FAILS" -eq 0 ]; then echo "ALL PASS"; exit 0; else echo "$FAILS step(s) FAILED"; exit 1; fi
