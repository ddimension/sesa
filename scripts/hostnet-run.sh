#!/usr/bin/env bash
# Dev helper ONLY for isolated sandbox shells (own network namespace without access to
# localhost:18080/18081): runs a debug binary built in the cache inside a throwaway container
# on the host network. Normal shells run the binary directly.
# Usage: scripts/hostnet-run.sh <bin|/abs/path/in/target> [args...]
#   <bin>            name of a binary in $CARGO_TARGET_DIR/debug (e.g. seed, probe)
#   /abs/path        any file below $CARGO_TARGET_DIR, e.g. a test binary from `cargo test --no-run`
#                    (`scripts/hostnet-test.sh` finds and runs the integration tests this way)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/container.sh
source "$ROOT/scripts/container.sh"
TARGET="${CARGO_TARGET_DIR:-/vol/release/sesa/cache/target}"
bin="${1:?binary name missing}"; shift
if [[ "$bin" == /* ]]; then
  [[ "$bin" == "$TARGET"/* ]] || { echo "path must be below $TARGET" >&2; exit 2; }
  exe="/t/${bin#"$TARGET"/}"
else
  exe="/t/${SESA_PROFILE:-debug}/$bin"
fi
exec docker run --rm --network host \
  -v "$TARGET:/t:ro" -v "$ROOT/.testenv:/data" \
  -v /etc/ssl/certs/ca-certificates.crt:/ca.crt:ro -e SSL_CERT_FILE=/ca.crt \
  -e SESA_ENV_FILE=/data/.env \
  debian:trixie-slim "$exe" "$@"
