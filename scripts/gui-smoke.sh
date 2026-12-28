#!/usr/bin/env bash
# Headless smoke test of sesa-gui (runs inside the build container, or anywhere with xvfb):
# starts a mock sesad, the GUI under Xvfb, creates a pairing request with the CLI and checks
# that the GUI connected and noticed the request. Usage: gui-smoke.sh <sesa-gui> <sesad> <sesa>
set -euo pipefail
T="$(mktemp -d)"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait || true
  # WebKit helper processes outlive the GUI for a moment and still write below $HOME.
  for _ in $(seq 25); do rm -rf "$T" 2>/dev/null && return 0; sleep 0.2; done
  echo "could not remove $T" >&2
}
trap cleanup EXIT
# The daemon trusts only a GUI next to itself, as installed.
mkdir -m 755 "$T/bin"
install -m 755 "$1" "$T/bin/sesa-gui"; install -m 755 "$2" "$T/bin/sesad"; install -m 755 "$3" "$T/bin/sesa"
GUI="$T/bin/sesa-gui"; SESAD="$T/bin/sesad"; SESA="$T/bin/sesa"
export HOME="$T/home" XDG_RUNTIME_DIR="$T/run" SESA_SOCKET="$T/run/sesad.sock" SESA_STATE_DIR="$T/state"
export XDG_CONFIG_HOME="$T/config" WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 WEBKIT_DISABLE_COMPOSITING_MODE=1
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME"; chmod 700 "$XDG_RUNTIME_DIR"

"$SESAD" --mock --foreground --state-dir "$T/state" --socket "$SESA_SOCKET" >"$T/sesad.log" 2>&1 &
for _ in $(seq 50); do [ -S "$SESA_SOCKET" ] && break; sleep 0.1; done
[ -S "$SESA_SOCKET" ] || { cat "$T/sesad.log"; echo "sesad did not start" >&2; exit 1; }

xvfb-run -a dbus-run-session -- sh -c '
  "$0" >"$1/gui.log" 2>&1 &
  gui=$!
  sleep 3
  "$2" pair --name smoke-agent --bearer --print-token >"$1/pair.log" 2>&1 &
  sleep 3
  kill -0 $gui 2>/dev/null && echo "gui alive" >"$1/alive"
  kill $gui 2>/dev/null || true
  wait $gui 2>/dev/null || true
' "$GUI" "$T" "$SESA" || true

echo "--- gui.log"; cat "$T/gui.log"; echo "--- pair.log"; cat "$T/pair.log" 2>/dev/null || true
[ -f "$T/alive" ] || { echo "FAIL: GUI exited early" >&2; exit 1; }
grep -q "connected to sesad" "$T/gui.log" || { echo "FAIL: GUI did not connect" >&2; exit 1; }
grep -q "new approval request" "$T/gui.log" || { echo "FAIL: GUI did not see the pairing request" >&2; exit 1; }
echo "smoke test ok"
