#!/usr/bin/env bash
# Installs sesa and sesad from $SESA_RELEASE_ROOT/latest to ~/bin (atomic).
# Usage: scripts/install.sh [--ci]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CI=0
for arg in "$@"; do
  case "$arg" in
    --ci) CI=1 ;;
    -h | --help) sed -n '2,3p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
SRC="$SESA_RELEASE_ROOT/latest/$PLATFORM"
DEST="$HOME/bin"
[ -d "$SRC" ] || { echo "Error: $SRC is missing, run scripts/build.sh first" >&2; exit 1; }
mkdir -p "$DEST"

for bin in sesa sesad; do
  cp -f "$SRC/$bin" "$DEST/.$bin.tmp.$$"
  chmod 755 "$DEST/.$bin.tmp.$$"
  mv -f "$DEST/.$bin.tmp.$$" "$DEST/$bin"
  [ "$CI" -eq 1 ] || echo "installed: $DEST/$bin" >&2
done

if pgrep -u "$USER" -x sesad >/dev/null 2>&1; then
  echo "Note: sesad is still running the old version; please restart it manually (later: systemd --user)." >&2
fi
[ "$CI" -eq 0 ] || printf '{"status":"ok","path":"%s"}\n' "$DEST"
