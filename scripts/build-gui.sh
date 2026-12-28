#!/usr/bin/env bash
# Builds the Tauri GUI (crates/sesa-gui) in the build container (contrib/build/Dockerfile.gui).
# Usage: scripts/build-gui.sh [--release|--debug] [--ci] [--smoke]
#   --debug    also runs fmt, clippy -D warnings, cargo tests and the frontend checks/tests
#   --smoke    after the build, starts the GUI headless (Xvfb) against a mock sesad (needs sesa, sesad)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PROFILE=release
CI=0
SMOKE=0
EMBEDDED=0 # called from build.sh: it sets `latest` and runs the cleanup
for arg in "$@"; do
  case "$arg" in
    --release) PROFILE=release ;;
    --debug) PROFILE=debug ;;
    --ci) CI=1 ;;
    --smoke) SMOKE=1 ;;
    --embedded) EMBEDDED=1 ;;
    -h | --help) sed -n '2,5p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

info() { [ "$CI" -eq 1 ] || printf '==> %s\n' "$*" >&2; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
# shellcheck source=scripts/container.sh
source "$SCRIPT_DIR/container.sh"
command -v docker >/dev/null || fail "docker or podman is required for the GUI build"
cd "$PROJECT_DIR"

IMAGE="sesa-build-gui:trixie"
DOCKERFILE="contrib/build/Dockerfile.gui"
R="$SESA_RELEASE_ROOT"
GUI_TARGET="$R/cache/target-gui"
UI_MODULES="$R/cache/gui-node_modules"
mkdir -p "$GUI_TARGET" "$R/cache/cargo-home" "$R/cache/npm" "$UI_MODULES" "$PROJECT_DIR/crates/sesa-gui/ui/node_modules"

# Build the image if it is missing or the Dockerfile changed.
WANT="$(sha256sum "$DOCKERFILE" | cut -d' ' -f1)"
HAVE="$(docker image inspect "$IMAGE" --format '{{ index .Config.Labels "sesa.dockerfile" }}' 2>/dev/null || true)"
if [ "$HAVE" != "$WANT" ]; then
  info "Building image $IMAGE (first run takes a few minutes)"
  docker build -q --label "sesa.dockerfile=$WANT" -f "$DOCKERFILE" -t "$IMAGE" contrib/build >/dev/null \
    || fail "docker build failed"
fi

VERSION="$(awk '/^\[workspace.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$0); sub(/^version=/,"",$0); print; exit}' Cargo.toml)"
[ -n "$VERSION" ] || fail "Version not found in Cargo.toml"
if HASH="$(git rev-parse --short HEAD 2>/dev/null)"; then FULL_VERSION="$VERSION+$HASH"; else FULL_VERSION="$VERSION"; fi
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
DEST="$R/$FULL_VERSION/$PLATFORM"

CARGO_FLAGS=""
[ "$PROFILE" = release ] && CARGO_FLAGS="--release"
[ "$CI" -eq 1 ] && CARGO_FLAGS="$CARGO_FLAGS --quiet --color never"
LOCKED=""
[ -f crates/sesa-gui/Cargo.lock ] && LOCKED="--locked"

# Everything inside the container runs as the host user; node_modules and all caches live
# under $SESA_RELEASE_ROOT/cache (node_modules is bind-mounted onto the empty ui/node_modules).
INNER='
set -euo pipefail
cd crates/sesa-gui/ui
npm ci --no-audit --no-fund
if [ "$SESA_GUI_PROFILE" = debug ]; then npm run check; npm test; fi
npm run build
cd ..
if [ "$SESA_GUI_PROFILE" = debug ]; then
  cargo fmt --check
  cargo clippy --all-targets $SESA_GUI_LOCKED -- -D warnings
  cargo test $SESA_GUI_LOCKED
fi
cargo build $SESA_GUI_CARGO_FLAGS $SESA_GUI_LOCKED
'
info "Building sesa-gui ($PROFILE) in $IMAGE"
TTY=(); [ -t 1 ] && [ "$CI" -eq 0 ] && TTY=(-t)
docker run --rm "${TTY[@]}" -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e CARGO_HOME="$R/cache/cargo-home" -e CARGO_TARGET_DIR="$GUI_TARGET" \
  -e npm_config_cache="$R/cache/npm" -e CI=true \
  -e SESA_BUILD_ID="${HASH:-}" \
  -e SESA_GUI_PROFILE="$PROFILE" -e SESA_GUI_CARGO_FLAGS="$CARGO_FLAGS" -e SESA_GUI_LOCKED="$LOCKED" \
  -v "$PROJECT_DIR:$PROJECT_DIR" -v "$R:$R" \
  -v "$UI_MODULES:$PROJECT_DIR/crates/sesa-gui/ui/node_modules" \
  -w "$PROJECT_DIR" "$IMAGE" bash -c "$INNER" >&2 || fail "GUI build failed"

BIN="$GUI_TARGET/$PROFILE/sesa-gui"
[ -f "$BIN" ] || fail "Binary missing: $BIN"
info "Copying sesa-gui to $DEST"
mkdir -p "$DEST"
cp -f "$BIN" "$DEST/.sesa-gui.tmp.$$"
chmod 755 "$DEST/.sesa-gui.tmp.$$"
mv -f "$DEST/.sesa-gui.tmp.$$" "$DEST/sesa-gui"
(cd "$DEST" && { grep -v ' sesa-gui$' SHA256SUMS 2>/dev/null || true; sha256sum sesa-gui; } > .SHA256SUMS.tmp && mv -f .SHA256SUMS.tmp SHA256SUMS)

if [ "$SMOKE" -eq 1 ]; then
  info "Smoke test (Xvfb, mock sesad)"
  SD="$DEST/sesad"; SE="$DEST/sesa"
  [ -x "$SD" ] || SD="$R/cache/target/$PROFILE/sesad"
  [ -x "$SE" ] || SE="$R/cache/target/$PROFILE/sesa"
  [ -x "$SD" ] && [ -x "$SE" ] || fail "sesa/sesad not found for the smoke test (run scripts/build.sh first)"
  docker run --rm -u "$(id -u):$(id -g)" -v /etc/passwd:/etc/passwd:ro -v "$PROJECT_DIR:$PROJECT_DIR" -v "$R:$R" -w "$PROJECT_DIR" "$IMAGE" \
    "$PROJECT_DIR/scripts/gui-smoke.sh" "$DEST/sesa-gui" "$SD" "$SE" >&2 || fail "smoke test failed"
fi

if [ "$EMBEDDED" -eq 0 ]; then
  if [ -x "$DEST/sesa" ] && [ -x "$DEST/sesad" ]; then
    ln -sfn "$FULL_VERSION" "$R/.latest.tmp.$$"
    mv -T "$R/.latest.tmp.$$" "$R/latest"
  else
    info "Note: $DEST has no sesa/sesad, 'latest' unchanged (use scripts/build.sh --with-gui for a complete release)"
  fi
  "$SCRIPT_DIR/clean.sh" >&2 || fail "Cleanup failed"
fi
if [ "$CI" -eq 1 ] && [ "$EMBEDDED" -eq 0 ]; then
  printf '{"status":"ok","version":"%s","path":"%s","binary":"sesa-gui"}\n' "$FULL_VERSION" "$DEST"
fi
exit 0
