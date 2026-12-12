#!/usr/bin/env bash
# Builds the ignored integration tests of a crate and runs them via hostnet-run.sh
# (for sandbox shells without access to the test environment on localhost).
# Usage: scripts/hostnet-test.sh [crate] [test-target] [extra test args...]
#   defaults: sesa-backend-sdk testenv; tests run with --ignored --test-threads=1
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
crate="${1:-sesa-backend-sdk}"; target="${2:-testenv}"; shift 2 2>/dev/null || shift $# 
exe="$(cd "$ROOT" && cargo test -p "$crate" --test "$target" --no-run --message-format=json 2>/dev/null \
  | python3 -c 'import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]==sys.argv[1]: print(m["executable"])' "$target" | tail -1)"
[[ -n "$exe" ]] || { echo "test binary not found" >&2; exit 1; }
exec "$ROOT/scripts/hostnet-run.sh" "$exe" --ignored --test-threads=1 --nocapture "$@"
