#!/usr/bin/env bash
# Run the workspace tests: cargo-nextest (if installed, scripts/tools.sh) plus doctests, else plain cargo test.
# Usage: scripts/test.sh [extra cargo args...]   e.g. scripts/test.sh -p sesad
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
cd "$(dirname "$SCRIPT_DIR")"
if cargo nextest --version >/dev/null 2>&1; then
  if [ "$#" -eq 0 ]; then set -- --workspace; fi
  cargo nextest run --no-fail-fast "$@"
  cargo test --doc "$@"
else
  if [ "$#" -eq 0 ]; then set -- --workspace; fi
  cargo test "$@"
fi
