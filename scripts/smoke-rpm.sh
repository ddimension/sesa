#!/usr/bin/env bash
# Smoke test of the sesa RPMs in an almalinux:10 container: EPEL, dnf install (resolves dependencies), version
# output, file checks, ldd of sesa-gui (no "not found"), removal.
# Usage: scripts/smoke-rpm.sh SESA_RPM [SESA_GUI_RPM]
# Environment: SESA_RPM_IMAGE (default almalinux:10).
set -euo pipefail

[ $# -ge 1 ] && [ $# -le 2 ] || { sed -n '2,5p' "${BASH_SOURCE[0]}" >&2; exit 2; }
# shellcheck source=scripts/container.sh
source "$(dirname "${BASH_SOURCE[0]}")/container.sh"
command -v docker >/dev/null || { echo "Error: docker or podman is required" >&2; exit 1; }
IMAGE="${SESA_RPM_IMAGE:-almalinux:10}"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
cp -- "$@" "$DIR/"
chmod 0644 "$DIR"/*.rpm
HAVE_GUI=0
[ $# -eq 2 ] && HAVE_GUI=1

docker run --rm -e HAVE_GUI="$HAVE_GUI" -v "$DIR:/rpms:ro" "$IMAGE" bash -euo pipefail -c '
  dnf install -y epel-release >/dev/null
  dnf install -y /rpms/sesa-[0-9]*.rpm
  sesa --version
  sesad --version
  test "$(readlink /usr/bin/git-credential-sesa)" = sesa
  test -f /usr/share/polkit-1/actions/org.sesa.quick-unlock.policy
  test -f /usr/lib/systemd/user/sesad.service
  (cd "/usr/lib/sesa/remote/linux-$(uname -m)-musl" && sha256sum -c SHA256SUMS)
  rpm -V sesa
  if [ "$HAVE_GUI" = 1 ]; then
    dnf install -y /rpms/sesa-gui-*.rpm
    test -x /usr/bin/sesa-gui
    if ldd /usr/bin/sesa-gui | grep "not found"; then echo "sesa-gui has unresolved libraries" >&2; exit 1; fi
    ls /usr/share/applications/sesa-gui*.desktop
    dnf remove -y sesa-gui
    test ! -e /usr/bin/sesa-gui
  fi
  dnf remove -y sesa
  test ! -e /usr/bin/sesad
  echo "rpm smoke test OK"
'
