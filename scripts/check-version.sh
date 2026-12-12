#!/usr/bin/env bash
# Checks that every version declaration of the project agrees and, optionally, that a release tag matches.
# Usage: scripts/check-version.sh [TAG]     e.g. scripts/check-version.sh v0.1.0
# Declarations: workspace Cargo.toml, crates/sesa-gui/Cargo.toml, crates/sesa-gui/tauri.conf.json,
# crates/sesa-gui/ui/package.json. Prints the version on stdout; exits 1 on any mismatch.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
TAG="${1:-}"

toml_version() { # <file> <section>
  awk -v sec="[$2]" '$0 == sec {f=1; next} /^\[/ {f=0} f && /^version *=/ {gsub(/[" ]/, "", $0); sub(/^version=/, "", $0); print; exit}' "$1"
}
json_version() { # <file>
  sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$1" | head -n1
}

WS="$(toml_version Cargo.toml workspace.package)"
[ -n "$WS" ] || { echo "workspace version not found in Cargo.toml" >&2; exit 1; }
rc=0
check() { # <label> <value>
  if [ "$2" != "$WS" ]; then echo "version mismatch: $1 is '$2', workspace is '$WS'" >&2; rc=1; fi
}
check crates/sesa-gui/Cargo.toml "$(toml_version crates/sesa-gui/Cargo.toml package)"
check crates/sesa-gui/tauri.conf.json "$(json_version crates/sesa-gui/tauri.conf.json)"
check crates/sesa-gui/ui/package.json "$(json_version crates/sesa-gui/ui/package.json)"
if [ -n "$TAG" ]; then
  case "$TAG" in
    v*) check "tag $TAG" "${TAG#v}" ;;
    *) echo "tag '$TAG' does not start with 'v'" >&2; rc=1 ;;
  esac
fi
[ "$rc" -eq 0 ] || exit 1
echo "$WS"
