#!/usr/bin/env bash
# Writes latest.json (Tauri updater format, ADR 0041) for a release to stdout. Fails unless every
# MSI signature was made with the key of crates/sesa-gui/tauri.conf.json for this version:
# installed clients would refuse such an update.
# Usage: scripts/latest-json.sh VERSION X64_MSI_SIG NOTES_FILE [TAURI_CONF [ARM64_MSI_SIG]]
# An empty TAURI_CONF means the default. Without ARM64_MSI_SIG there is no windows-aarch64 entry.
set -euo pipefail

[ $# -ge 3 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
version="$1" sig_file="$2" notes_file="$3"
conf="${4:-$(dirname "$0")/../crates/sesa-gui/tauri.conf.json}"
arm64_sig_file="${5:-}"
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# Key id: bytes 2..10 of the second line of a minisign public key or signature.
key_id() { sed -n '2p' | base64 -d | head -c 10 | tail -c 8 | od -An -tx1 | tr -d ' \n'; }

pub_id="$(jq -r '.plugins.updater.pubkey' "$conf" | base64 -d | key_id)"

# checked_signature SIG_FILE: prints the signature if it fits the key and the version.
checked_signature() {
  local signature sig_id signed
  signature="$(tr -d '\r\n' <"$1")"
  sig_id="$(printf '%s' "$signature" | base64 -d | key_id)"
  [ -n "$pub_id" ] && [ "$pub_id" = "$sig_id" ] || fail "$1: the MSI is signed with another key than the one in $conf"
  signed="$(printf '%s' "$signature" | base64 -d)"
  grep -q "^trusted comment: .*version:${version//./\\.}\$" <<<"$signed" ||
    fail "$1: the signature is not bound to version $version"
  printf '%s' "$signature"
}

# platforms ARCH MSI_NAME_SUFFIX SIGNATURE: the two updater keys of one architecture.
platforms() {
  jq -n --arg arch "$1" --arg signature "$3" \
    --arg url "https://github.com/ddimension/sesa/releases/download/v$version/sesa_${version}_$2.msi" \
    '["windows-" + $arch, "windows-" + $arch + "-msi"] | map({(.): {signature: $signature, url: $url}}) | add'
}

signature="$(checked_signature "$sig_file")"
all="$(platforms x86_64 x64 "$signature")"
if [ -n "$arm64_sig_file" ]; then
  signature="$(checked_signature "$arm64_sig_file")"
  all="$(printf '%s\n%s\n' "$all" "$(platforms aarch64 arm64 "$signature")" | jq -s add)"
fi

jq -n --arg version "$version" --argjson platforms "$all" \
  --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --rawfile notes "$notes_file" \
  '{version: $version, notes: $notes[0:4000], pub_date: $date, platforms: $platforms}'
