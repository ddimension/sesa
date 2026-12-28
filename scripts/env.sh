#!/usr/bin/env bash
# Environment for build and cache (sourced via `source`).
# All build output lives under $SESA_RELEASE_ROOT, never in the project folder.

export SESA_RELEASE_ROOT="${SESA_RELEASE_ROOT:-/vol/release/sesa}"
export CARGO_TARGET_DIR="$SESA_RELEASE_ROOT/cache/target"
export SCCACHE_DIR="$SESA_RELEASE_ROOT/cache/sccache"
export SESA_PNPM_STORE="$SESA_RELEASE_ROOT/cache/pnpm-store"
export npm_config_store_dir="$SESA_PNPM_STORE"

# Optional build tools (scripts/tools.sh installs them); every one is used only if present.
export SESA_TOOLS_DIR="$SESA_RELEASE_ROOT/cache/tools"
case ":$PATH:" in
  *":$SESA_TOOLS_DIR/bin:"*) ;;
  *) [ -d "$SESA_TOOLS_DIR/bin" ] && export PATH="$SESA_TOOLS_DIR/bin:$PATH" ;;
esac

# sccache caches non-incremental crates (registry/git dependencies); workspace crates stay incremental.
if command -v sccache >/dev/null 2>&1; then
  export RUSTC_WRAPPER=sccache
  export SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-10G}"
fi

# mold linker for the host target (host builds only: the GUI container does not inherit this, see docs/operations.md).
# Opt out with SESA_NO_MOLD=1. A user-set RUSTFLAGS for the target is not overridden.
if [ -z "${SESA_NO_MOLD:-}" ] && command -v mold >/dev/null 2>&1 \
  && [ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}" ] \
  && [ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ]; then
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=mold"
fi

# Size bounds used by scripts/clean.sh (least recently used units go first).
export SESA_TARGET_MAX_SIZE="${SESA_TARGET_MAX_SIZE:-30G}"
export SESA_GUI_TARGET_MAX_SIZE="${SESA_GUI_TARGET_MAX_SIZE:-15G}"
export SESA_WIN_TARGET_MAX_SIZE="${SESA_WIN_TARGET_MAX_SIZE:-15G}" # Windows cross-check (scripts/check-windows.sh)

mkdir -p "$CARGO_TARGET_DIR" "$SCCACHE_DIR" "$SESA_PNPM_STORE"
