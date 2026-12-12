#!/usr/bin/env bash
# Installs sesa, sesad and (if built, see build-gui.sh) sesa-gui from $SESA_RELEASE_ROOT/latest to ~/bin (atomic).
# Usage: scripts/install.sh [--ci] [--desktop]
#   --desktop  also installs the desktop entry (~/.local/share/applications/sesa-gui.desktop) and the
#              icon (~/.local/share/icons/hicolor/scalable/apps/sesa.svg); nothing is written there otherwise
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CI=0
DESKTOP=0
for arg in "$@"; do
  case "$arg" in
    --ci) CI=1 ;;
    --desktop) DESKTOP=1 ;;
    -h | --help) sed -n '2,5p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
SRC="$SESA_RELEASE_ROOT/latest/$PLATFORM"
DEST="$HOME/bin"
[ -d "$SRC" ] || { echo "Error: $SRC is missing, run scripts/build.sh first" >&2; exit 1; }
mkdir -p "$DEST"

for bin in sesa sesad sesa-gui; do
  # sesa-gui is optional (built with scripts/build.sh --with-gui or scripts/build-gui.sh)
  [ -f "$SRC/$bin" ] || [ "$bin" != sesa-gui ] || continue
  cp -f "$SRC/$bin" "$DEST/.$bin.tmp.$$"
  chmod 755 "$DEST/.$bin.tmp.$$"
  mv -f "$DEST/.$bin.tmp.$$" "$DEST/$bin"
  [ "$CI" -eq 1 ] || echo "installed: $DEST/$bin" >&2
done

if [ "$DESKTOP" -eq 1 ]; then
  PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
  APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
  mkdir -p "$APPS" "$ICONS"
  # Exec points to the installed binary so the entry works without ~/bin in the desktop PATH.
  sed "s|^Exec=sesa-gui|Exec=$DEST/sesa-gui|" "$PROJECT_DIR/contrib/desktop/sesa-gui.desktop" > "$APPS/.sesa-gui.desktop.tmp.$$"
  mv -f "$APPS/.sesa-gui.desktop.tmp.$$" "$APPS/sesa-gui.desktop"
  cp -f "$PROJECT_DIR/contrib/desktop/icons/sesa.svg" "$ICONS/.sesa.svg.tmp.$$"
  mv -f "$ICONS/.sesa.svg.tmp.$$" "$ICONS/sesa.svg"
  [ "$CI" -eq 1 ] || echo "installed: $APPS/sesa-gui.desktop, $ICONS/sesa.svg" >&2
fi

if pgrep -u "$USER" -x sesad >/dev/null 2>&1; then
  echo "Note: sesad is still running the old version; please restart it manually (later: systemd --user)." >&2
fi
[ "$CI" -eq 0 ] || printf '{"status":"ok","path":"%s"}\n' "$DEST"
