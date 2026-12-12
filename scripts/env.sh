#!/usr/bin/env bash
# Environment for build and cache (sourced via `source`).
# All build output lives under $SESA_RELEASE_ROOT, never in the project folder.

export SESA_RELEASE_ROOT="${SESA_RELEASE_ROOT:-/vol/release/sesa}"
export CARGO_TARGET_DIR="$SESA_RELEASE_ROOT/cache/target"
export SCCACHE_DIR="$SESA_RELEASE_ROOT/cache/sccache"
export SESA_PNPM_STORE="$SESA_RELEASE_ROOT/cache/pnpm-store"
export npm_config_store_dir="$SESA_PNPM_STORE"

if command -v sccache >/dev/null 2>&1; then
  export RUSTC_WRAPPER=sccache
fi

mkdir -p "$CARGO_TARGET_DIR" "$SCCACHE_DIR" "$SESA_PNPM_STORE"
