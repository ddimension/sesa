#!/usr/bin/env bash
# Cleanup: bounded build directories (cargo sweep by age and size), old incremental dirs, old version folders.
# Usage: scripts/clean.sh [--all [--yes]]
#   --all  additionally deletes the entire cache (with prompt, unless --yes)
# Environment (defaults): SESA_TARGET_MAX_SIZE=30G, SESA_GUI_TARGET_MAX_SIZE=15G, SESA_MUSL_TARGET_MAX_SIZE=10G,
#   SESA_WIN_TARGET_MAX_SIZE=15G, SESA_SWEEP_DAYS=14,
#   SESA_INCREMENTAL_DAYS=7, SESA_INCREMENTAL_MAX_SIZE=10G, SESA_INCREMENTAL_MIN_AGE_MIN=60, SESA_KEEP_VERSIONS=5.
#   incremental/ is kept (cache hits): entries older than SESA_INCREMENTAL_DAYS go, then the oldest session dirs go until
#   each incremental/ directory is under SESA_INCREMENTAL_MAX_SIZE (never entries modified in the last
#   SESA_INCREMENTAL_MIN_AGE_MIN minutes: a running build may use them).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ALL=0
YES=0
for arg in "$@"; do
  case "$arg" in
    --all) ALL=1 ;;
    --yes) YES=1 ;;
    -h | --help) sed -n '2,5p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
KEEP="${SESA_KEEP_VERSIONS:-5}"

SWEEP_DAYS="${SESA_SWEEP_DAYS:-14}"
INC_DAYS="${SESA_INCREMENTAL_DAYS:-7}"
GUI_TARGET="$SESA_RELEASE_ROOT/cache/target-gui"
MUSL_TARGET="$SESA_RELEASE_ROOT/cache/target-musl"
WIN_TARGET="$SESA_RELEASE_ROOT/cache/target-win"
ZIG_CACHE="$SESA_RELEASE_ROOT/cache/zig"

echo "==> Removing incremental entries older than $INC_DAYS days" >&2
for t in "$CARGO_TARGET_DIR" "$GUI_TARGET" "$MUSL_TARGET" "$WIN_TARGET"; do
  [ -d "$t" ] || continue
  find "$t" -mindepth 3 -maxdepth 4 -type d -path '*/incremental/*' -prune -mtime "+$INC_DAYS" -exec rm -rf {} + 2>/dev/null || true
done

INC_MAX="${SESA_INCREMENTAL_MAX_SIZE:-10G}"
INC_MIN_AGE="${SESA_INCREMENTAL_MIN_AGE_MIN:-60}"
INC_MAX_BYTES="$(numfmt --from=iec "${INC_MAX%B}")"

# bound_incremental DIR: delete the oldest top-level session dirs of one incremental/ directory until it is under the bound.
bound_incremental() {
  local inc="$1" total removed=0 freed=0 mt path sz now cutoff
  total="$(du -sb "$inc" 2>/dev/null | cut -f1)"
  total="${total:-0}"
  [ "$total" -gt "$INC_MAX_BYTES" ] || return 0
  now="$(date +%s)"
  cutoff=$((now - INC_MIN_AGE * 60))
  while IFS=$'\t' read -r -d '' mt path; do
    [ "$total" -gt "$INC_MAX_BYTES" ] || break
    [ "${mt%.*}" -lt "$cutoff" ] || break # sorted oldest first: everything after is too recent
    sz="$(du -sb "$path" 2>/dev/null | cut -f1)"
    sz="${sz:-0}"
    rm -rf -- "$path"
    total=$((total - sz))
    freed=$((freed + sz))
    removed=$((removed + 1))
  done < <(find "$inc" -mindepth 1 -maxdepth 1 -type d -printf '%T@\t%p\0' | sort -z -n)
  echo "    $inc: removed $removed entries ($((freed / 1048576)) MiB), now $((total / 1048576)) MiB (max $INC_MAX)" >&2
}

echo "==> Bounding incremental directories to $INC_MAX (not touching entries newer than $INC_MIN_AGE min)" >&2
for t in "$CARGO_TARGET_DIR" "$GUI_TARGET" "$MUSL_TARGET" "$WIN_TARGET"; do
  [ -d "$t" ] || continue
  while IFS= read -r -d '' inc; do
    bound_incremental "$inc"
  done < <(find "$t" -mindepth 2 -maxdepth 3 -type d -name incremental -print0 2>/dev/null)
done

if command -v cargo-sweep >/dev/null 2>&1; then
  PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
  size_of() { du -sh "$1" 2>/dev/null | cut -f1; }
  echo "==> cargo sweep: target (>${SWEEP_DAYS} days, max ${SESA_TARGET_MAX_SIZE}); now $(size_of "$CARGO_TARGET_DIR")" >&2
  (cd "$PROJECT_DIR" \
    && cargo sweep --time "$SWEEP_DAYS" . >&2 \
    && cargo sweep --maxsize "${SESA_TARGET_MAX_SIZE%B}B" . >&2) || echo "warning: cargo sweep failed (target)" >&2
  if [ -d "$GUI_TARGET" ] && [ -f "$PROJECT_DIR/crates/sesa-gui/Cargo.toml" ]; then
    echo "==> cargo sweep: target-gui (>${SWEEP_DAYS} days, max ${SESA_GUI_TARGET_MAX_SIZE}); now $(size_of "$GUI_TARGET")" >&2
    (cd "$PROJECT_DIR/crates/sesa-gui" && export CARGO_TARGET_DIR="$GUI_TARGET" \
      && cargo sweep --time "$SWEEP_DAYS" . >&2 \
      && cargo sweep --maxsize "${SESA_GUI_TARGET_MAX_SIZE%B}B" . >&2) || echo "warning: cargo sweep failed (target-gui)" >&2
  fi
  if [ -d "$MUSL_TARGET" ]; then
    echo "==> cargo sweep: target-musl (>${SWEEP_DAYS} days, max ${SESA_MUSL_TARGET_MAX_SIZE:-10G}); now $(size_of "$MUSL_TARGET")" >&2
    (cd "$PROJECT_DIR" && export CARGO_TARGET_DIR="$MUSL_TARGET" \
      && cargo sweep --time "$SWEEP_DAYS" . >&2 \
      && cargo sweep --maxsize "$(v=${SESA_MUSL_TARGET_MAX_SIZE:-10G}; echo ${v%B}B)" . >&2) || echo "warning: cargo sweep failed (target-musl)" >&2
  fi
  if [ -d "$WIN_TARGET" ]; then
    echo "==> cargo sweep: target-win (>${SWEEP_DAYS} days, max ${SESA_WIN_TARGET_MAX_SIZE}); now $(size_of "$WIN_TARGET")" >&2
    (cd "$PROJECT_DIR" && export CARGO_TARGET_DIR="$WIN_TARGET" \
      && cargo sweep --time "$SWEEP_DAYS" . >&2 \
      && cargo sweep --maxsize "${SESA_WIN_TARGET_MAX_SIZE%B}B" . >&2) || echo "warning: cargo sweep failed (target-win)" >&2
  fi
  echo "==> after sweep: target $(size_of "$CARGO_TARGET_DIR"), target-gui $(size_of "$GUI_TARGET"), target-musl $(size_of "$MUSL_TARGET"), target-win $(size_of "$WIN_TARGET")" >&2
else
  echo "==> cargo-sweep not installed (scripts/tools.sh): build directories are not bounded" >&2
fi

# zig's cache has no eviction of its own and is cheap to rebuild: drop it when it grows too large.
if [ -d "$ZIG_CACHE" ] && [ "$(du -sb "$ZIG_CACHE" | cut -f1)" -gt $((5 * 1024 * 1024 * 1024)) ]; then
  echo "==> Removing zig cache (over 5 GiB)" >&2
  rm -rf -- "$ZIG_CACHE"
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
