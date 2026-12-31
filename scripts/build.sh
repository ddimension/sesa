#!/usr/bin/env bash
# Build with cache reuse, output under $SESA_RELEASE_ROOT, and cleanup.
# Usage: scripts/build.sh [--release|--debug] [--ci] [--with-gui] [--no-static]
#   --with-gui   also builds sesa-gui in the build container (scripts/build-gui.sh, needs docker or podman)
#   --no-static  skip the static musl server build (scripts/build-static.sh, needs docker or podman); it produces
#                <version>/linux-<arch>-musl/ for `sesa remote add|upgrade`; with dpkg-deb present it then also
#                builds <version>/linux-<arch>-deb/sesa_<version>_<amd64|arm64>.deb (scripts/build-deb.sh)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PROFILE=release
CI=0
WITH_GUI=0
STATIC=1
for arg in "$@"; do
  case "$arg" in
    --release) PROFILE=release ;;
    --debug) PROFILE=debug ;;
    --ci) CI=1 ;;
    --with-gui) WITH_GUI=1 ;;
    --no-static) STATIC=0 ;;
    -h | --help) sed -n '2,8p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$CI" -eq 0 ] && [ -t 2 ]; then
  C_OK=$'\033[32m'; C_ERR=$'\033[31m'; C_INFO=$'\033[36m'; C_OFF=$'\033[0m'
else
  C_OK=""; C_ERR=""; C_INFO=""; C_OFF=""
fi
info() { [ "$CI" -eq 1 ] || printf '%s==>%s %s\n' "$C_INFO" "$C_OFF" "$*" >&2; }
ok() { [ "$CI" -eq 1 ] || printf '%s ok%s %s\n' "$C_OK" "$C_OFF" "$*" >&2; }
fail() { printf '%sError:%s %s\n' "$C_ERR" "$C_OFF" "$*" >&2; exit 1; }

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
cd "$PROJECT_DIR"

VERSION="$(awk '/^\[workspace.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$0); sub(/^version=/,"",$0); print; exit}' Cargo.toml)"
[ -n "$VERSION" ] || fail "Version not found in Cargo.toml"
if HASH="$(git rev-parse --short HEAD 2>/dev/null)"; then
  FULL_VERSION="$VERSION+$HASH"
else
  FULL_VERSION="$VERSION"
fi

# Compiled into the version string reported by sesad and compared by the clients.
export SESA_BUILD_ID="${HASH:-}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
[ "$ARCH" != arm64 ] || ARCH=aarch64
PLATFORM="$OS-$ARCH"
DEST="$SESA_RELEASE_ROOT/$FULL_VERSION/$PLATFORM"

CARGO_FLAGS=(--workspace)
[ "$PROFILE" = release ] && CARGO_FLAGS+=(--release)
[ "$CI" -eq 1 ] && CARGO_FLAGS+=(--quiet --color never)

info "Build $FULL_VERSION ($PROFILE, $PLATFORM)"
cargo build "${CARGO_FLAGS[@]}" >&2 || fail "cargo build failed"

info "Copying binaries to $DEST"
mkdir -p "$DEST"
for bin in sesa sesad; do
  src="$CARGO_TARGET_DIR/$PROFILE/$bin"
  [ -f "$src" ] || fail "Binary missing: $src"
  cp -f "$src" "$DEST/.$bin.tmp.$$"
  chmod 755 "$DEST/.$bin.tmp.$$"
  mv -f "$DEST/.$bin.tmp.$$" "$DEST/$bin"
done
(cd "$DEST" && sha256sum sesa sesad > SHA256SUMS)

if [ "$WITH_GUI" -eq 1 ]; then
  GUI_ARGS=("--$PROFILE" --embedded)
  [ "$CI" -eq 1 ] && GUI_ARGS+=(--ci)
  "$SCRIPT_DIR/build-gui.sh" "${GUI_ARGS[@]}" >&2 || fail "GUI build failed"
fi

if [ "$STATIC" -eq 1 ]; then
  STATIC_ARGS=("--$PROFILE" --embedded)
  [ "$CI" -eq 1 ] && STATIC_ARGS+=(--ci)
  "$SCRIPT_DIR/build-static.sh" "${STATIC_ARGS[@]}" >&2 || fail "static build failed (use --no-static to skip)"
fi

if [ "$STATIC" -eq 1 ] && command -v dpkg-deb >/dev/null 2>&1; then
  DEB_ARGS=(--source "$SESA_RELEASE_ROOT/$FULL_VERSION/linux-$ARCH-musl")
  [ "$CI" -eq 1 ] && DEB_ARGS+=(--ci)
  "$SCRIPT_DIR/build-deb.sh" "${DEB_ARGS[@]}" >&2 || fail "deb build failed"
fi

info "Setting symlink latest"
ln -sfn "$FULL_VERSION" "$SESA_RELEASE_ROOT/.latest.tmp.$$"
mv -T "$SESA_RELEASE_ROOT/.latest.tmp.$$" "$SESA_RELEASE_ROOT/latest"

"$SCRIPT_DIR/clean.sh" >&2 || fail "Cleanup failed"

ok "done: $DEST"
if [ "$CI" -eq 1 ]; then
  printf '{"status":"ok","version":"%s","path":"%s"}\n' "$FULL_VERSION" "$DEST"
fi
