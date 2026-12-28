#!/usr/bin/env bash
# Writes latest.json (Tauri updater format, ADR 0041) for a release to stdout. Fails unless the
# MSI signature was made with the key of crates/sesa-gui/tauri.conf.json for this version:
# installed clients would refuse such an update.
# Usage: scripts/latest-json.sh VERSION MSI_SIG NOTES_FILE [TAURI_CONF]
set -euo pipefail

[ $# -ge 3 ] || { sed -n '2,5p' "$0" >&2; exit 2; }
version="$1" sig_file="$2" notes_file="$3"
conf="${4:-$(dirname "$0")/../crates/sesa-gui/tauri.conf.json}"
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# Key id: bytes 2..10 of the second line of a minisign public key or signature.
key_id() { sed -n '2p' | base64 -d | head -c 10 | tail -c 8 | od -An -tx1 | tr -d ' \n'; }

signature="$(tr -d '\r\n' <"$sig_file")"
pub_id="$(jq -r '.plugins.updater.pubkey' "$conf" | base64 -d | key_id)"
sig_id="$(printf '%s' "$signature" | base64 -d | key_id)"
[ -n "$pub_id" ] && [ "$pub_id" = "$sig_id" ] || fail "the MSI is signed with another key than the one in $conf"
signed="$(printf '%s' "$signature" | base64 -d)"
grep -q "^trusted comment: .*version:${version//./\\.}\$" <<<"$signed" ||
  fail "the signature is not bound to version $version"

jq -n --arg version "$version" --arg signature "$signature" \
  --arg url "https://github.com/ddimension/sesa/releases/download/v$version/sesa_${version}_x64.msi" \
  --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --rawfile notes "$notes_file" \
  '{version: $version, notes: $notes[0:4000], pub_date: $date,
    platforms: (["windows-x86_64", "windows-x86_64-msi"] | map({(.): {signature: $signature, url: $url}}) | add)}'
