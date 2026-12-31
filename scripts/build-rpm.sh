#!/usr/bin/env bash
# Builds the RPM package `sesa` for AlmaLinux 10 / EL10 (static sesa + sesad, polkit policy, user unit) with
# rpmbuild inside an almalinux:10 container. Same file set as scripts/build-deb.sh.
# Usage: scripts/build-rpm.sh [--source DIR] [--out DIR] [--ci]
#   --source DIR  directory with the static sesa, sesad and SHA256SUMS (default $SESA_RELEASE_ROOT/latest/linux-<host arch>-musl)
#   --out DIR     output directory (default $SESA_RELEASE_ROOT/<version>+<hash>/linux-<arch>-rpm)
#   The package architecture (x86_64 or aarch64) follows the binaries in --source.
#   --ci          no colors; the only stdout line is the path of the .rpm
# Environment: SESA_RPM_IMAGE (default almalinux:10) selects the container image.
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
    -h | --help) sed -n '2,8p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

info() { [ "$CI" -eq 1 ] || printf '==> %s\n' "$*" >&2; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
# shellcheck source=scripts/container.sh
source "$SCRIPT_DIR/container.sh"
command -v docker >/dev/null || fail "docker or podman is required (rpmbuild runs in an almalinux container)"
command -v file >/dev/null || fail "file is required"
cd "$PROJECT_DIR"

VERSION="$(awk '/^\[workspace.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$0); sub(/^version=/,"",$0); print; exit}' Cargo.toml)"
[ -n "$VERSION" ] || fail "Version not found in Cargo.toml"
# RPM versions must not contain '-'; a pre-release suffix sorts before the release with '~' (0.2.0~rc1 < 0.2.0).
RPM_VERSION="${VERSION//-/\~}"
if HASH="$(git rev-parse --short HEAD 2>/dev/null)"; then FULL_VERSION="$VERSION+$HASH"; else FULL_VERSION="$VERSION"; fi

R="$SESA_RELEASE_ROOT"
HOST_ARCH="$(uname -m)"
[ "$HOST_ARCH" != arm64 ] || HOST_ARCH=aarch64
SOURCE="${SOURCE:-$R/latest/linux-$HOST_ARCH-musl}"
IMAGE="${SESA_RPM_IMAGE:-almalinux:10}"
[ -d "$SOURCE" ] || fail "Source directory missing: $SOURCE (run scripts/build-static.sh)"

# The binaries must be static and match the SHA256SUMS of the source directory.
for bin in sesa sesad; do
  [ -f "$SOURCE/$bin" ] || fail "Binary missing: $SOURCE/$bin"
  grep -Eq 'statically linked|static-pie' <<<"$(file -L "$SOURCE/$bin")" || fail "$SOURCE/$bin is not static"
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
OUT="${OUT:-$R/$FULL_VERSION/linux-$ARCH-rpm}"
mkdir -p "$R/cache" "$OUT"
STAGE="$(mktemp -d "$R/cache/rpm.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/root"
REMOTE="usr/lib/sesa/remote/linux-$ARCH-musl"
install -d -m 0755 "$PKG/usr/bin" "$PKG/usr/share/polkit-1/actions" "$PKG/usr/lib/systemd/user" \
  "$PKG/usr/share/doc/sesa" "$PKG/usr/share/licenses/sesa" "$PKG/$REMOTE" "$STAGE/out"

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
install -m 0644 LICENSE "$PKG/usr/share/licenses/sesa/LICENSE"

CHANGELOG_DATE="$(LC_ALL=C date -u +'%a %b %d %Y')"
cat > "$STAGE/sesa.spec" <<SPEC
# Generated by scripts/build-rpm.sh. The files are staged beforehand; no compilation happens here.
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none
%global __brp_mangle_shebangs /bin/true
AutoReqProv: no

Name:           sesa
Version:        $RPM_VERSION
Release:        1.el10
Summary:        Approval-based secret access for AI agents (CLI and daemon)
License:        GPL-3.0-or-later
URL:            https://github.com/ddimension/sesa
Recommends:     polkit
Suggests:       sesa-gui

%description
sesa gives AI agents access to individual Vaultwarden items and fields
only after the user approved each access, similar to ssh-agent.

This package installs the command line client sesa, the daemon sesad
(statically linked, no dependencies), the credential helpers for docker
and git, the polkit policy for quick unlock and a systemd user unit
(not enabled). The desktop front end is the separate package sesa-gui;
it needs sesa-gui and sesad in the same directory (/usr/bin).

%prep
%build

%install
mkdir -p %{buildroot}
cp -a /stage/root/. %{buildroot}/

%files
%dir /usr/share/licenses/sesa
%dir /usr/share/doc/sesa
%license /usr/share/licenses/sesa/LICENSE
%doc /usr/share/doc/sesa/README.md
/usr/bin/sesa
/usr/bin/sesad
/usr/bin/docker-credential-sesa
/usr/bin/git-credential-sesa
/usr/share/polkit-1/actions/org.sesa.quick-unlock.policy
/usr/lib/systemd/user/sesad.service
%dir /usr/lib/sesa
%dir /usr/lib/sesa/remote
/$REMOTE

%changelog
* $CHANGELOG_DATE sesa project <sesa@users.noreply.github.com> - $RPM_VERSION-1.el10
- Release $VERSION. See https://github.com/ddimension/sesa/blob/main/CHANGELOG.md
SPEC

info "rpmbuild in $IMAGE"
docker run --rm -e ARCH="$ARCH" -v "$STAGE:/stage" "$IMAGE" bash -euo pipefail -c '
  dnf install -y --setopt=install_weak_deps=False rpm-build >/dev/null
  # --target sets the package architecture (instead of BuildArch), so that aarch64 binaries can also be
  # packaged on an x86_64 machine (nothing is compiled)
  rpmbuild -bb --target "$ARCH" --define "_topdir /tmp/rpmbuild" --define "_rpmdir /stage/out" /stage/sesa.spec
  # The owner of /stage is the host user: its uid with docker, root with rootless podman.
  chown -R --reference=/stage /stage
' >&2

RPM_FILE="$(find "$STAGE/out" -name '*.rpm' -type f)"
[ "$(printf '%s\n' "$RPM_FILE" | wc -l)" -eq 1 ] && [ -n "$RPM_FILE" ] || fail "expected exactly one rpm in $STAGE/out"
RPM="$OUT/$(basename "$RPM_FILE")"
mv "$RPM_FILE" "$RPM"
(cd "$OUT" && sha256sum "$(basename "$RPM")" > SHA256SUMS-rpm)
printf '%s\n' "$RPM"
