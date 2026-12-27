#!/usr/bin/env bash
# Cross-check (and cross-test under wine) the Windows 11 build from Linux, target x86_64-pc-windows-gnu.
# Usage: scripts/check-windows.sh [--clippy | --test [filter]] [--gui] [-- cargo args...]
#   (none)          cargo check --all-targets of the workspace
#   --clippy        cargo clippy --all-targets -- -D warnings
#   --test [filter] build the test binaries for Windows and run them under wine
#   --gui           check/clippy crates/sesa-gui (its own cargo project) instead of the workspace
#   -- args         passed to cargo (e.g. -- -p sesa-core, -- --message-format=short)
# Needs: rustup target add x86_64-pc-windows-gnu, scripts/tools.sh (zig, cargo-zigbuild), wine for --test.
# The GNU target is for local verification only; CI builds the release with MSVC on windows-latest.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
TARGET=x86_64-pc-windows-gnu

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

MODE=check
GUI=0
FILTER=""
EXTRA=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --clippy) MODE=clippy ;;
    --test)
      MODE=test
      if [ "$#" -gt 1 ] && [ "${2#-}" = "$2" ]; then FILTER="$2"; shift; fi
      ;;
    --gui) GUI=1 ;;
    --) shift; EXTRA=("$@"); break ;;
    -h | --help) sed -n '2,10p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
export CARGO_TARGET_DIR="$SESA_RELEASE_ROOT/cache/target-win"
# Keep zig's caches and the generated compiler wrappers below the release root (not in ~/.cache).
export CARGO_ZIGBUILD_ZIG_PATH="$SESA_TOOLS_DIR/bin/zig"
export CARGO_ZIGBUILD_CACHE_DIR="$SESA_RELEASE_ROOT/cache/zig/zigbuild"
export ZIG_GLOBAL_CACHE_DIR="$SESA_RELEASE_ROOT/cache/zig/global"
export ZIG_LOCAL_CACHE_DIR="$SESA_RELEASE_ROOT/cache/zig/local"
ZIGBUILD="$SESA_TOOLS_DIR/bin/cargo-zigbuild"
[ -x "$ZIGBUILD" ] && [ -x "$CARGO_ZIGBUILD_ZIG_PATH" ] || fail "zig/cargo-zigbuild missing: run scripts/tools.sh"
rustup target list --installed 2>/dev/null | grep -qx "$TARGET" || fail "run: rustup target add $TARGET"
mkdir -p "$CARGO_TARGET_DIR"

cd "$PROJECT_DIR"
SCOPE=(--workspace)
for a in "${EXTRA[@]}"; do # -p/--package narrows the run
  case "$a" in -p | -p?* | --package | --package=*) SCOPE=() ;; esac
done
if [ "$GUI" -eq 1 ]; then
  [ "$MODE" != test ] || fail "--gui supports check and --clippy only"
  cd crates/sesa-gui
  SCOPE=()
  # tauri-build compiles a Windows resource file. There is no windres/llvm-rc here: embed-resource takes $RC,
  # and `zig rc` is rc.exe-compatible, so wrap it and announce it as an LLVM-RC style compiler.
  RC_WRAPPER="$SESA_RELEASE_ROOT/cache/zig/bin/zig-rc"
  mkdir -p "$(dirname "$RC_WRAPPER")"
  cat > "$RC_WRAPPER" <<WRAPPER
#!/bin/sh
case "\$*" in *'/?'*) echo 'Resource Converter (zig rc)'; exit 0 ;; esac
exec "$CARGO_ZIGBUILD_ZIG_PATH" rc "\$@"
WRAPPER
  chmod +x "$RC_WRAPPER"
  export RC_x86_64_pc_windows_gnu="$RC_WRAPPER"
  # Files that only a real build needs are replaced by placeholders outside the project (TAURI_CONFIG is
  # merged over tauri.conf.json); good enough for a check, never for a build.
  STUB="$SESA_RELEASE_ROOT/cache/gui-stub"
  mkdir -p "$STUB"
  OVERRIDE=()
  if [ ! -f ui/dist/index.html ]; then # frontend not built (scripts/build-gui.sh)
    echo '<!doctype html><title>stub</title>' > "$STUB/index.html"
    OVERRIDE+=("\"build\":{\"frontendDist\":\"$STUB\"}")
  fi
  if [ ! -f icons/icon.ico ]; then # ICO container around the PNG icon
    python3 -I - icons/icon.png "$STUB/icon.ico" <<'PY'
import struct, sys
png = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(struct.pack("<HHHBBBBHHII", 0, 1, 1, 0, 0, 0, 0, 1, 32, len(png), 22) + png)
PY
    OVERRIDE+=("\"bundle\":{\"icon\":[\"$STUB/icon.ico\"]}")
    echo "note: crates/sesa-gui/icons/icon.ico is missing (needed for a real Windows build); using a placeholder" >&2
  fi
  if [ "${#OVERRIDE[@]}" -gt 0 ]; then
    TAURI_CONFIG="{$(IFS=,; echo "${OVERRIDE[*]}")}"
    export TAURI_CONFIG
  fi
fi

case "$MODE" in
  check)
    "$ZIGBUILD" check "${SCOPE[@]}" --all-targets --keep-going --target "$TARGET" "${EXTRA[@]}"
    ;;
  clippy)
    "$ZIGBUILD" clippy "${SCOPE[@]}" --all-targets --keep-going --target "$TARGET" "${EXTRA[@]}" -- -D warnings
    ;;
  test)
    command -v wine >/dev/null || fail "wine is required for --test"
    export WINEPREFIX="${SESA_WINEPREFIX:-$SESA_RELEASE_ROOT/cache/wine}" # set SESA_WINEPREFIX per parallel run
    export WINEDEBUG=-all
    export WINEDLLOVERRIDES="mscoree,mshtml=" # no Mono/Gecko installer dialogs
    unset DISPLAY WAYLAND_DISPLAY
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine
    mkdir -p "$WINEPREFIX"
    trap 'wineserver -k >/dev/null 2>&1 || true' EXIT # only the server of the private prefix
    "$ZIGBUILD" test "${SCOPE[@]}" --no-fail-fast --target "$TARGET" "${EXTRA[@]}" ${FILTER:+"$FILTER"}
    ;;
esac
