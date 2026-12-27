#!/usr/bin/env bash
# End-to-end test of the Windows programs under wine, mock backend, dummy data only
# (scenarios: scripts/e2e_windows.py, the same ones CI runs on real Windows via e2e-windows.ps1).
# Usage: scripts/e2e-wine.sh
#   SESA_E2E_WINE_BUILD=0   use the binaries already built (no cargo)
# Needs: wine, python3, rustup target x86_64-pc-windows-gnu, scripts/tools.sh (zig, cargo-zigbuild).
# Private wine prefix $SESA_RELEASE_ROOT/cache/wine-e2e; its processes are ended at exit.
# wine is not Windows: DACLs, mitigation policies, Hello and the logon task are not tested here.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"
TARGET=x86_64-pc-windows-gnu
WIN_TARGET_DIR="$SESA_RELEASE_ROOT/cache/target-win"

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
command -v wine >/dev/null || fail "wine is required"
command -v python3 >/dev/null || fail "python3 is required"

cd "$ROOT"
if [ "${SESA_E2E_WINE_BUILD:-1}" != 0 ]; then
  export CARGO_ZIGBUILD_ZIG_PATH="$SESA_TOOLS_DIR/bin/zig"
  export CARGO_ZIGBUILD_CACHE_DIR="$SESA_RELEASE_ROOT/cache/zig/zigbuild"
  export ZIG_GLOBAL_CACHE_DIR="$SESA_RELEASE_ROOT/cache/zig/global"
  export ZIG_LOCAL_CACHE_DIR="$SESA_RELEASE_ROOT/cache/zig/local"
  ZIGBUILD="$SESA_TOOLS_DIR/bin/cargo-zigbuild"
  [ -x "$ZIGBUILD" ] && [ -x "$CARGO_ZIGBUILD_ZIG_PATH" ] || fail "zig/cargo-zigbuild missing: run scripts/tools.sh"
  CARGO_TARGET_DIR="$WIN_TARGET_DIR" "$ZIGBUILD" build -p sesa-cli -p sesad --target "$TARGET"
  # the fake ssh of the stdio link: a throwaway cargo project in the cache around scripts/e2e/fake_ssh.rs
  helper="$SESA_RELEASE_ROOT/cache/e2e-fake-ssh"
  mkdir -p "$helper"
  printf '[package]\nname = "fake-ssh"\nversion = "0.0.0"\nedition = "2024"\n\n[[bin]]\nname = "fake-ssh"\npath = "%s"\n\n[workspace]\n' \
    "$ROOT/scripts/e2e/fake_ssh.rs" >"$helper/Cargo.toml"
  CARGO_TARGET_DIR="$WIN_TARGET_DIR" "$ZIGBUILD" build --manifest-path "$helper/Cargo.toml" --target "$TARGET"
  # the Linux end of the stdio link
  cargo build -p sesa-cli -p sesad
fi
BIN="$WIN_TARGET_DIR/$TARGET/debug"
[ -f "$BIN/sesad.exe" ] && [ -f "$BIN/sesa.exe" ] || fail "no Windows binaries in $BIN"

export WINEPREFIX="$SESA_RELEASE_ROOT/cache/wine-e2e"
export WINEDEBUG=-all
export WINEDLLOVERRIDES="mscoree,mshtml=" # no Mono/Gecko installer dialogs
unset DISPLAY WAYLAND_DISPLAY
mkdir -p "$WINEPREFIX"
trap 'wineserver -k >/dev/null 2>&1 || true' EXIT # only the server of the private prefix
wineserver -k >/dev/null 2>&1 || true             # leftovers of an interrupted run
wine cmd /c exit >/dev/null 2>&1 || true          # create / update the prefix

# The profile directories of the private prefix, emptied for every run.
profile="$WINEPREFIX/drive_c/users/$(id -un)/AppData"
[ -d "$profile" ] || fail "no wine profile at $profile"
rm -rf "$profile/Roaming/sesa" "$profile/Local/sesa"
WORK="$WINEPREFIX/drive_c/e2e"
rm -rf "$WORK"
mkdir -p "$WORK/bin"
cp "$BIN/sesa.exe" "$BIN/sesad.exe" "$BIN/fake-ssh.exe" "$WORK/bin/"
rm -rf "$WINEPREFIX/drive_c/users/$(id -un)/.ssh"

python3 -I "$ROOT/scripts/e2e_windows.py" --wine --bin "$WORK/bin" --work "$WORK" \
  --appdata "$profile/Roaming" --localappdata "$profile/Local" --linux-bin "$CARGO_TARGET_DIR/debug" --fake-ssh "$WORK/bin/fake-ssh.exe"
