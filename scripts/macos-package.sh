#!/usr/bin/env bash
# Packages and signs the macOS release of one architecture (ADR 0048, docs/release.md), on macOS
# only. Nothing is compiled and none of the packaged programs is executed here: this runs with the
# signing key, on a runner that built nothing (CI and release workflow).
#
#   sesa.app/Contents/MacOS/{sesa-gui,sesad,sesa}
#   sesa.app/Contents/Resources/remote/linux-x86_64-musl/{sesa,sesad,SHA256SUMS}
#
# Usage: scripts/macos-package.sh --version V --arch arm64|x86_64 --app SESA_APP --bin DIR \
#          --musl DIR --out DIR [--identity production|test] [--require-signature]
#   --app   sesa.app as built by `tauri build --config tauri.macos.conf.json --bundles app`
#   --bin   directory with the release builds of sesa and sesad
#   --musl  directory with the static x86_64 Linux sesa and sesad (`sesa remote add`)
#   --identity  which certificate the secret must hold (default: production)
# Writes OUT/sesa_V_ARCH.dmg and OUT/sesa_V_macos_ARCH.tar.gz (CLI and daemon, headless hosts).
# Environment: MACOS_SIGNING_P12, MACOS_SIGNING_P12_PASSWORD (scripts/macos-sign.sh).
set -euo pipefail

usage() { sed -n '2,16p' "${BASH_SOURCE[0]}" >&2; exit 2; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

version="" arch="" src_app="" bin="" musl="" out="" require=0 identity=production
while [ $# -gt 0 ]; do
  case "$1" in
    --require-signature) require=1; shift; continue ;;
  esac
  [ $# -ge 2 ] || usage
  case "$1" in
    --version) version="$2" ;;
    --arch) arch="$2" ;;
    --app) src_app="$2" ;;
    --bin) bin="$2" ;;
    --musl) musl="$2" ;;
    --out) out="$2" ;;
    --identity) identity="$2" ;;
    *) usage ;;
  esac
  shift 2
done
[ -n "$version" ] && [ -n "$out" ] || usage
case "$arch" in arm64 | x86_64) ;; *) usage ;; esac
case "$identity" in production | test) ;; *) usage ;; esac
[ "$(uname -s)" = Darwin ] || fail "runs on macOS only (hdiutil, codesign)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -x "$src_app/Contents/MacOS/sesa-gui" ] || fail "$src_app is not the sesa app bundle"
for f in "$bin/sesa" "$bin/sesad" "$musl/sesa" "$musl/sesad"; do
  [ -f "$f" ] || fail "missing: $f"
done
for f in "$src_app/Contents/MacOS/sesa-gui" "$bin/sesa" "$bin/sesad"; do
  [ "$(lipo -archs "$f")" = "$arch" ] || fail "$f is not built for $arch"
done

# shellcheck source=scripts/macos-sign.sh
source "$root/scripts/macos-sign.sh"
work="$(mktemp -d)"
trap 'sesa_sign_cleanup; rm -rf "$work"' EXIT
sesa_sign_setup "$require" "$identity"

# The static Linux binaries, with the checksums `sesa remote` demands.
remote="$work/remote/linux-x86_64-musl"
mkdir -p "$remote"
cp "$musl/sesa" "$musl/sesad" "$remote/"
chmod 755 "$remote/sesa" "$remote/sesad"
if [ -f "$musl/SHA256SUMS" ]; then
  cp "$musl/SHA256SUMS" "$remote/"
  (cd "$remote" && shasum -a 256 -c SHA256SUMS)
else
  (cd "$remote" && shasum -a 256 sesa sesad >SHA256SUMS)
fi

# Inside out: first the programs, then the bundle that seals them.
mkdir -p "$work/bin" "$work/dmg"
cp "$bin/sesa" "$bin/sesad" "$work/bin/"
sesa_sign org.sesa.sesa "$work/bin/sesa"
sesa_sign org.sesa.sesad "$work/bin/sesad"

app="$work/dmg/sesa.app"
ditto "$src_app" "$app"
mkdir -p "$app/Contents/Resources"
cp "$work/bin/sesa" "$work/bin/sesad" "$app/Contents/MacOS/"
ditto "$work/remote" "$app/Contents/Resources/remote"
cp "$root/LICENSE" "$app/Contents/Resources/"
sesa_sign org.sesa.gui "$app"

for f in "$app/Contents/MacOS/sesa" "$app/Contents/MacOS/sesad" "$app"; do
  sesa_sign_verify "$f"
done
codesign --verify --deep --strict "$app"
sesa_sign_requirement "$app"

mkdir -p "$out"
dmg="$out/sesa_${version}_$arch.dmg"
ln -s /Applications "$work/dmg/Applications"
# hdiutil now and then answers "Resource busy" on the hosted runners
for attempt in 1 2 3; do
  hdiutil create -volname "sesa $version" -srcfolder "$work/dmg" -fs HFS+ -format UDZO -ov "$dmg" && break
  [ "$attempt" -lt 3 ] || fail "hdiutil could not create $dmg"
  sleep 10
done
sesa_sign org.sesa.dmg "$dmg"
sesa_sign_verify "$dmg"
hdiutil verify "$dmg"

name="sesa_${version}_macos_$arch"
mkdir -p "$work/$name"
cp "$work/bin/sesa" "$work/bin/sesad" "$root/LICENSE" "$root/README.md" "$work/$name/"
ditto "$work/remote" "$work/$name/remote"
# no AppleDouble (._*) entries in the archive
COPYFILE_DISABLE=1 tar -C "$work" -czf "$out/$name.tar.gz" "$name"
ls -l "$out"
