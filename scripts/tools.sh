#!/usr/bin/env bash
# Install/update the optional build tools into $SESA_RELEASE_ROOT/cache/tools (idempotent, pinned versions).
# Usage: scripts/tools.sh [--check] [--force]
#   (none)   install every tool whose pinned version is not installed yet
#   --check  only report installed vs. pinned versions (exit 1 if something is missing/outdated)
#   --force  reinstall everything
# Tools: sccache (compiler cache), mold (linker), cargo-nextest (test runner), cargo-sweep (cache cleanup).
# Nothing is installed outside $SESA_RELEASE_ROOT/cache/tools; downloads are verified against SHA-256.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Pinned versions (bump here, then run scripts/tools.sh).
SCCACHE_VERSION=0.21.0
MOLD_VERSION=3.0.0
# SHA-256 of mold-<version>-x86_64-linux.tar.gz as published in the GitHub release metadata (mold ships no .sha256 file).
MOLD_SHA256_X86_64=6c90d4a474c7c0409dfb575be03a5345878ac14fdba18de8b40fa58c60121189
NEXTEST_VERSION=0.9.152
SWEEP_VERSION=0.8.0

CHECK=0
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK=1 ;;
    --force) FORCE=1 ;;
    -h | --help) sed -n '2,7p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
TOOLS="$SESA_RELEASE_ROOT/cache/tools"
BIN="$TOOLS/bin"
mkdir -p "$BIN"

installed_version() { # <tool>
  case "$1" in
    sccache) "$BIN/sccache" --version 2>/dev/null | awk '{print $2}' ;;
    mold) [ -e "$BIN/ld.mold" ] && "$BIN/mold" --version 2>/dev/null | awk '{print $2}' ;;
    nextest) "$BIN/cargo-nextest" nextest --version 2>/dev/null | awk 'NR==1{print $2}' ;;
    sweep) "$BIN/cargo-sweep" sweep --version 2>/dev/null | awk '{print $NF}' ;;
  esac
}
pinned_version() {
  case "$1" in
    sccache) echo "$SCCACHE_VERSION" ;;
    mold) echo "$MOLD_VERSION" ;;
    nextest) echo "$NEXTEST_VERSION" ;;
    sweep) echo "$SWEEP_VERSION" ;;
  esac
}

WORK="$(mktemp -d "$SESA_RELEASE_ROOT/cache/.tools-work.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
verify() { # <file> <sha256>
  echo "$2  $1" | sha256sum --check --status || { echo "Checksum mismatch for $1" >&2; exit 1; }
}
# Extracts <member> (path suffix inside the archive) of <archive> to $BIN/<name>.
extract_bin() { # <archive> <member-basename> <dest-name>
  local dir="$WORK/x.$3"
  mkdir -p "$dir"
  tar -xzf "$1" -C "$dir"
  local f
  f="$(find "$dir" -type f -name "$2" | head -n1)"
  [ -n "$f" ] || { echo "$2 not found in $1" >&2; exit 1; }
  install -m 755 "$f" "$BIN/.$3.tmp.$$"
  mv -f "$BIN/.$3.tmp.$$" "$BIN/$3"
}

install_sccache() {
  local n="sccache-v$SCCACHE_VERSION-x86_64-unknown-linux-musl.tar.gz"
  local u="https://github.com/mozilla/sccache/releases/download/v$SCCACHE_VERSION/$n"
  fetch "$u" "$WORK/$n"; fetch "$u.sha256" "$WORK/$n.sha256"
  verify "$WORK/$n" "$(awk '{print $1; exit}' "$WORK/$n.sha256")"
  extract_bin "$WORK/$n" sccache sccache
}
install_mold() {
  local n="mold-$MOLD_VERSION-x86_64-linux.tar.gz"
  fetch "https://github.com/rui314/mold/releases/download/v$MOLD_VERSION/$n" "$WORK/$n"
  verify "$WORK/$n" "$MOLD_SHA256_X86_64"
  extract_bin "$WORK/$n" mold mold
  ln -sfn mold "$BIN/ld.mold" # gcc -fuse-ld=mold looks for ld.mold in PATH
}
install_nextest() {
  local n="cargo-nextest-$NEXTEST_VERSION-x86_64-unknown-linux-musl.tar.gz"
  local u="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$NEXTEST_VERSION/$n"
  fetch "$u" "$WORK/$n"; fetch "${u%.tar.gz}.sha256" "$WORK/$n.sha256"
  verify "$WORK/$n" "$(awk '{print $1; exit}' "$WORK/$n.sha256")"
  extract_bin "$WORK/$n" cargo-nextest cargo-nextest
}
install_sweep() { # built from source (no official binaries), crates.io is checksum-verified by cargo
  CARGO_TARGET_DIR="$WORK/cargo-target" RUSTC_WRAPPER= \
    cargo install --locked --root "$TOOLS" "cargo-sweep@$SWEEP_VERSION" --force >&2
}

rc=0
if [ "$(uname -m)" != x86_64 ] || [ "$(uname -s)" != Linux ]; then
  echo "scripts/tools.sh supports only linux-x86_64 (binary tools); install the tools manually." >&2
  exit 1
fi
for t in sccache mold nextest sweep; do
  have="$(installed_version "$t" || true)"
  want="$(pinned_version "$t")"
  if [ "$have" = "$want" ] && [ "$FORCE" -eq 0 ]; then
    echo "ok       $t $have"
    continue
  fi
  if [ "$CHECK" -eq 1 ]; then
    echo "MISSING  $t (installed: ${have:-none}, pinned: $want)"
    rc=1
    continue
  fi
  echo "install  $t $want (installed: ${have:-none})" >&2
  "install_$t"
  echo "ok       $t $(installed_version "$t")"
done
exit "$rc"
