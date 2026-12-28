#!/usr/bin/env bash
# Builds the fully static server binaries (sesa, sesad) for x86_64-unknown-linux-musl in the Docker
# build container (contrib/build/Dockerfile.musl, Alpine). They run on any Linux x86_64 host and are
# what `sesa remote add|upgrade` copies to remote hosts.
# Usage: scripts/build-static.sh [--release|--debug] [--ci]
#   Output: $SESA_RELEASE_ROOT/<version>/linux-x86_64-musl/{sesa,sesad,SHA256SUMS}
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PROFILE=release
CI=0
EMBEDDED=0 # called from build.sh: it sets `latest` and runs the cleanup
for arg in "$@"; do
  case "$arg" in
    --release) PROFILE=release ;;
    --debug) PROFILE=debug ;;
    --ci) CI=1 ;;
    --embedded) EMBEDDED=1 ;;
    -h | --help) sed -n '2,6p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

info() { [ "$CI" -eq 1 ] || printf '==> %s\n' "$*" >&2; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
# shellcheck source=scripts/container.sh
source "$SCRIPT_DIR/container.sh"
command -v docker >/dev/null || fail "docker or podman is required for the static build (or use --no-static with build.sh)"
cd "$PROJECT_DIR"

IMAGE="sesa-build-musl:alpine"
DOCKERFILE="contrib/build/Dockerfile.musl"
R="$SESA_RELEASE_ROOT"
MUSL_TARGET="$R/cache/target-musl"
mkdir -p "$MUSL_TARGET" "$R/cache/cargo-home-musl"

# Build the image if it is missing or the Dockerfile changed.
WANT="$(sha256sum "$DOCKERFILE" | cut -d' ' -f1)"
HAVE="$(docker image inspect "$IMAGE" --format '{{ index .Config.Labels "sesa.dockerfile" }}' 2>/dev/null || true)"
if [ "$HAVE" != "$WANT" ]; then
  info "Building image $IMAGE (first run takes a minute)"
  # the registry mirror fails now and then (HTTP errors on the base image): retry
  ok=0
  for attempt in 1 2 3; do
    if docker build -q --label "sesa.dockerfile=$WANT" -f "$DOCKERFILE" -t "$IMAGE" contrib/build >/dev/null; then
      ok=1
      break
    fi
    [ "$attempt" -lt 3 ] && { info "docker build failed (attempt $attempt), retrying in $((attempt * 20)) s"; sleep $((attempt * 20)); }
  done
  [ "$ok" = 1 ] || fail "docker build failed"
fi

VERSION="$(awk '/^\[workspace.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$0); sub(/^version=/,"",$0); print; exit}' Cargo.toml)"
[ -n "$VERSION" ] || fail "Version not found in Cargo.toml"
if HASH="$(git rev-parse --short HEAD 2>/dev/null)"; then FULL_VERSION="$VERSION+$HASH"; else FULL_VERSION="$VERSION"; fi
DEST="$R/$FULL_VERSION/linux-x86_64-musl"

CARGO_FLAGS=""
[ "$PROFILE" = release ] && CARGO_FLAGS="--release"
[ "$CI" -eq 1 ] && CARGO_FLAGS="$CARGO_FLAGS --quiet --color never"

# The image has no rust-toolchain.toml components: RUSTUP_TOOLCHAIN pins the installed toolchain.
# The project is mounted read-only; strip keeps the binaries small for the copy to remote hosts.
info "Building sesa and sesad (static, musl, $PROFILE) in $IMAGE"
docker run --rm -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e RUSTUP_TOOLCHAIN=1.101.0-x86_64-unknown-linux-musl \
  -e CARGO_HOME="$R/cache/cargo-home-musl" -e CARGO_TARGET_DIR="$MUSL_TARGET" \
  -e CARGO_PROFILE_RELEASE_STRIP=symbols \
  -e SESA_BUILD_ID="${HASH:-}" \
  -v "$PROJECT_DIR:$PROJECT_DIR:ro" -v "$R:$R" \
  -w "$PROJECT_DIR" "$IMAGE" \
  cargo build -p sesa-cli -p sesad --locked $CARGO_FLAGS >&2 || fail "static build failed"

mkdir -p "$DEST"
for bin in sesa sesad; do
  src="$MUSL_TARGET/$PROFILE/$bin"
  [ -f "$src" ] || fail "Binary missing: $src"
  cp -f "$src" "$DEST/.$bin.tmp.$$"
  chmod 755 "$DEST/.$bin.tmp.$$"
  mv -f "$DEST/.$bin.tmp.$$" "$DEST/$bin"
done
(cd "$DEST" && sha256sum sesa sesad > SHA256SUMS)

# Static means static: no dynamic loader, no shared libraries.
for bin in sesa sesad; do
  file "$DEST/$bin" | grep -Eq 'statically linked|static-pie linked' || fail "$bin is not statically linked: $(file "$DEST/$bin")"
  if ldd "$DEST/$bin" 2>&1 | grep -q '=>'; then fail "$bin has shared library dependencies"; fi
done
info "static binaries in $DEST ($("$DEST/sesad" --version))"

if [ "$EMBEDDED" -eq 0 ]; then
  "$SCRIPT_DIR/clean.sh" >&2 || fail "Cleanup failed"
fi
if [ "$CI" -eq 1 ] && [ "$EMBEDDED" -eq 0 ]; then
  printf '{"status":"ok","version":"%s","path":"%s"}\n' "$FULL_VERSION" "$DEST"
fi
exit 0
