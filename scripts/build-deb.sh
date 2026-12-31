#!/usr/bin/env bash
# Builds the Debian package `sesa` (static sesa + sesad, polkit policy, user unit) with dpkg-deb.
# Usage: scripts/build-deb.sh [--source DIR] [--out DIR] [--ci]
#   --source DIR  directory with the static sesa, sesad and SHA256SUMS (default $SESA_RELEASE_ROOT/latest/linux-<host arch>-musl)
#   --out DIR     output directory (default $SESA_RELEASE_ROOT/<version>+<hash>/linux-<arch>-deb)
#   The package architecture (x86_64 or aarch64) follows the binaries in --source.
#   --ci          no colors; the only stdout line is the path of the .deb; no lintian
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SOURCE=""
OUT=""
CI=0
while [ $# -gt 0 ]; do
  case "$1" in
    --source) [ $# -ge 2 ] || { echo "--source needs a value" >&2; exit 2; }; SOURCE="$2"; shift ;;
    --out) [ $# -ge 2 ] || { echo "--out needs a value" >&2; exit 2; }; OUT="$2"; shift ;;
    --ci) CI=1 ;;
    -h | --help) sed -n '2,6p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

info() { [ "$CI" -eq 1 ] || printf '==> %s\n' "$*" >&2; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
command -v dpkg-deb >/dev/null || fail "dpkg-deb is required"
command -v file >/dev/null || fail "file is required"
cd "$PROJECT_DIR"

VERSION="$(awk '/^\[workspace.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$0); sub(/^version=/,"",$0); print; exit}' Cargo.toml)"
[ -n "$VERSION" ] || fail "Version not found in Cargo.toml"
if HASH="$(git rev-parse --short HEAD 2>/dev/null)"; then FULL_VERSION="$VERSION+$HASH"; else FULL_VERSION="$VERSION"; fi

R="$SESA_RELEASE_ROOT"
HOST_ARCH="$(uname -m)"
[ "$HOST_ARCH" != arm64 ] || HOST_ARCH=aarch64
SOURCE="${SOURCE:-$R/latest/linux-$HOST_ARCH-musl}"
[ -d "$SOURCE" ] || fail "Source directory missing: $SOURCE (run scripts/build-static.sh)"

# The binaries must be static and match the SHA256SUMS of the source directory.
for bin in sesa sesad; do
  [ -f "$SOURCE/$bin" ] || fail "Binary missing: $SOURCE/$bin"
  file -L "$SOURCE/$bin" | grep -Eq 'statically linked|static-pie' || fail "$SOURCE/$bin is not static"
done
[ -f "$SOURCE/SHA256SUMS" ] || fail "SHA256SUMS missing in $SOURCE"
(cd "$SOURCE" && sha256sum --check --quiet SHA256SUMS >&2) || fail "sha256 mismatch in $SOURCE"
for bin in sesa sesad; do
  grep -Eq "^[0-9a-f]{64} [ *]$bin\$" "$SOURCE/SHA256SUMS" || fail "$bin is not listed in $SOURCE/SHA256SUMS"
done

# The package architecture is the one of the binaries (not of this machine).
ARCH=""
for bin in sesa sesad; do
  case "$(file -bL "$SOURCE/$bin")" in
    *x86-64*) bin_arch=x86_64 ;;
    *"ARM aarch64"*) bin_arch=aarch64 ;;
    *) fail "unsupported architecture of $SOURCE/$bin: $(file -bL "$SOURCE/$bin")" ;;
  esac
  [ -z "$ARCH" ] || [ "$ARCH" = "$bin_arch" ] || fail "sesa and sesad in $SOURCE have different architectures"
  ARCH="$bin_arch"
done
OUT="${OUT:-$R/$FULL_VERSION/linux-$ARCH-deb}"
DEB_ARCH=amd64
[ "$ARCH" = x86_64 ] || DEB_ARCH=arm64
mkdir -p "$R/cache" "$OUT"
STAGE="$(mktemp -d "$R/cache/deb.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/pkg"
REMOTE="usr/lib/sesa/remote/linux-$ARCH-musl"
install -d -m 0755 "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/share/polkit-1/actions" "$PKG/usr/lib/systemd/user" \
  "$PKG/usr/share/doc/sesa" "$PKG/$REMOTE"

install -m 0755 "$SOURCE/sesa" "$SOURCE/sesad" "$PKG/usr/bin/"
ln -s sesa "$PKG/usr/bin/docker-credential-sesa"
ln -s sesa "$PKG/usr/bin/git-credential-sesa"
install -m 0644 assets/polkit/org.sesa.quick-unlock.policy "$PKG/usr/share/polkit-1/actions/"

# `sesa remote add|upgrade` looks here for the static binaries to copy to remote hosts.
ln -s ../../../../bin/sesa "$PKG/$REMOTE/sesa"
ln -s ../../../../bin/sesad "$PKG/$REMOTE/sesad"
{
  printf '%s  sesa\n' "$(sha256sum "$SOURCE/sesa" | cut -d' ' -f1)"
  printf '%s  sesad\n' "$(sha256sum "$SOURCE/sesad" | cut -d' ' -f1)"
} > "$PKG/$REMOTE/SHA256SUMS"
chmod 0644 "$PKG/$REMOTE/SHA256SUMS"

# User unit (not enabled by the package).
sed 's|^ExecStart=.*|ExecStart=/usr/bin/sesad --foreground|' contrib/systemd/sesad.service > "$PKG/usr/lib/systemd/user/sesad.service"
grep -q '^ExecStart=/usr/bin/sesad --foreground$' "$PKG/usr/lib/systemd/user/sesad.service" || fail "ExecStart rewrite failed"
chmod 0644 "$PKG/usr/lib/systemd/user/sesad.service"

install -m 0644 README.md "$PKG/usr/share/doc/sesa/README.md"
cat > "$PKG/usr/share/doc/sesa/copyright" <<'COPY'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: sesa
Source: https://github.com/ddimension/sesa

Files: *
Copyright: 2026 sesa project authors
License: GPL-3.0+

License: GPL-3.0+
 This program is free software: you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation, either version 3 of the License, or
 (at your option) any later version.
 .
 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 GNU General Public License for more details.
 .
 On Debian systems, the complete text of the GNU General Public
 License version 3 can be found in "/usr/share/common-licenses/GPL-3".
COPY
chmod 0644 "$PKG/usr/share/doc/sesa/copyright"
{
  printf 'sesa (%s) unstable; urgency=low\n\n  * Release %s. See https://github.com/ddimension/sesa/blob/main/CHANGELOG.md\n\n' "$VERSION" "$VERSION"
  printf ' -- sesa project <sesa@users.noreply.github.com>  %s\n' "$(LC_ALL=C date -u -R)"
} | gzip -9n > "$PKG/usr/share/doc/sesa/changelog.gz"
chmod 0644 "$PKG/usr/share/doc/sesa/changelog.gz"

# Known and accepted lintian findings (static musl binaries).
install -d -m 0755 "$PKG/usr/share/lintian/overrides"
cat > "$PKG/usr/share/lintian/overrides/sesa" <<'OVR'
sesa: embedded-library libyaml [usr/bin/sesa]
sesa: shared-library-lacks-prerequisites [usr/bin/sesa]
sesa: shared-library-lacks-prerequisites [usr/bin/sesad]
sesa: no-manual-page [usr/bin/*]
OVR
chmod 0644 "$PKG/usr/share/lintian/overrides/sesa"

# md5sums of regular files (symlinks are not listed).
(cd "$PKG" && find . -type f ! -path './DEBIAN/*' -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' md5sum > DEBIAN/md5sums)
chmod 0644 "$PKG/DEBIAN/md5sums"

SIZE_KB="$(du -sk --apparent-size --exclude=DEBIAN "$PKG" | cut -f1)"
cat > "$PKG/DEBIAN/control" <<CTRL
Package: sesa
Version: $VERSION
Architecture: $DEB_ARCH
Maintainer: sesa project <sesa@users.noreply.github.com>
Installed-Size: $SIZE_KB
Recommends: polkitd
Suggests: sesa-gui
Section: utils
Priority: optional
Homepage: https://github.com/ddimension/sesa
Description: approval-based secret access for AI agents (CLI and daemon)
 sesa gives AI agents access to individual Vaultwarden items and fields
 only after the user approved each access, similar to ssh-agent.
 .
 This package installs the command line client sesa, the daemon sesad
 (statically linked, no dependencies), the credential helpers for docker
 and git, the polkit policy for quick unlock and a systemd user unit
 (not enabled). The desktop front end is the separate package sesa-gui;
 it needs sesa-gui and sesad in the same directory (/usr/bin).
CTRL
chmod 0644 "$PKG/DEBIAN/control"

DEB="$OUT/sesa_${VERSION}_$DEB_ARCH.deb"
info "Building $DEB"
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$DEB" >&2
(cd "$OUT" && sha256sum "$(basename "$DEB")" > SHA256SUMS)

if [ "$CI" -eq 0 ] && command -v lintian >/dev/null; then
  info "lintian"
  lintian --no-tag-display-limit "$DEB" >&2 || true
fi
printf '%s\n' "$DEB"
