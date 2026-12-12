#!/usr/bin/env bash
# Cleanup: incremental/, old artifacts (cargo sweep, optional), old version folders.
# Usage: scripts/clean.sh [--all [--yes]]
#   --all  additionally deletes the entire cache (with prompt, unless --yes)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ALL=0
YES=0
for arg in "$@"; do
  case "$arg" in
    --all) ALL=1 ;;
    --yes) YES=1 ;;
    -h | --help) sed -n '2,4p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
KEEP="${SESA_KEEP_VERSIONS:-5}"

echo "==> Removing incremental/" >&2
find "$CARGO_TARGET_DIR" "$SESA_RELEASE_ROOT/cache/target-gui" -maxdepth 3 -type d -name incremental -prune -exec rm -rf {} + 2>/dev/null || true

if command -v cargo-sweep >/dev/null 2>&1; then
  echo "==> cargo sweep --time 14" >&2
  cargo sweep --time 14 --target-dir "$CARGO_TARGET_DIR" >&2 || true
fi

echo "==> Removing old versions (keeping $KEEP)" >&2
latest_target=""
if [ -L "$SESA_RELEASE_ROOT/latest" ]; then
  latest_target="$(readlink "$SESA_RELEASE_ROOT/latest")"
fi
mapfile -t versions < <(
  find "$SESA_RELEASE_ROOT" -mindepth 1 -maxdepth 1 -type d ! -name cache -printf '%T@ %f\n' |
    sort -rn | awk '{print $2}'
)
idx=0
for v in "${versions[@]}"; do
  idx=$((idx + 1))
  [ "$idx" -le "$KEEP" ] && continue
  [ "$v" = "$latest_target" ] && continue
  echo "    removing $v" >&2
  rm -rf "${SESA_RELEASE_ROOT:?}/$v"
done

if [ "$ALL" -eq 1 ]; then
  if [ "$YES" -ne 1 ]; then
    read -r -p "Delete the entire cache $SESA_RELEASE_ROOT/cache? [y/N] " ans
    [ "$ans" = y ] || [ "$ans" = Y ] || { echo "Aborted." >&2; exit 0; }
  fi
  rm -rf "${SESA_RELEASE_ROOT:?}/cache"
  echo "Cache deleted." >&2
fi
