#!/usr/bin/env bash
# Installs sesa (plus the static server binaries for `sesa remote`, plus the docker-credential-sesa / git-credential-sesa links), sesad and (if built, see build-gui.sh) sesa-gui from $SESA_RELEASE_ROOT/latest to ~/bin (atomic).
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
ARCH="$(uname -m)"
[ "$ARCH" != arm64 ] || ARCH=aarch64
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$ARCH"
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

# Static server binaries (R1b): `sesa remote add|upgrade` copies them to remote hosts. Kept next to the user data so that
# the command works without the release root. Atomic: a temporary folder is renamed over the old one.
STATIC_SRC="$SESA_RELEASE_ROOT/latest/linux-$ARCH-musl"
if [ -d "$STATIC_SRC" ]; then
  STATIC_DEST="${XDG_DATA_HOME:-$HOME/.local/share}/sesa/remote"
  mkdir -p "$STATIC_DEST"
  rm -rf "$STATIC_DEST/.linux-$ARCH-musl.tmp.$$"
  cp -r "$STATIC_SRC" "$STATIC_DEST/.linux-$ARCH-musl.tmp.$$"
  rm -rf "$STATIC_DEST/linux-$ARCH-musl.old"
  [ ! -d "$STATIC_DEST/linux-$ARCH-musl" ] || mv "$STATIC_DEST/linux-$ARCH-musl" "$STATIC_DEST/linux-$ARCH-musl.old"
  mv "$STATIC_DEST/.linux-$ARCH-musl.tmp.$$" "$STATIC_DEST/linux-$ARCH-musl"
  rm -rf "$STATIC_DEST/linux-$ARCH-musl.old"
  [ "$CI" -eq 1 ] || echo "installed: $STATIC_DEST/linux-$ARCH-musl (static binaries for remote hosts)" >&2
fi

# Credential helpers (ADR 0017): `sesa` dispatches on its file name. Relative links, replaced atomically.
for helper in docker-credential-sesa git-credential-sesa; do
  ln -sfn sesa "$DEST/.$helper.tmp.$$"
  mv -fT "$DEST/.$helper.tmp.$$" "$DEST/$helper"
  [ "$CI" -eq 1 ] || echo "installed: $DEST/$helper -> sesa" >&2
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

# A running daemon keeps the old binary in memory. Compare versions through the installed `sesa`
# (`daemon status --json`); restart only on an interactive "y" and never with --ci.
if [ -x "$DEST/sesa" ]; then
  STATUS="$("$DEST/sesa" --json daemon status 2>/dev/null || true)"
  if printf '%s' "$STATUS" | grep -q '"running": *true' && printf '%s' "$STATUS" | grep -q '"mismatch": *true'; then
    HINT="sesad is still running the old version; restart it with: $DEST/sesa daemon restart (accounts are locked and must be unlocked again)"
    if [ "$CI" -eq 0 ] && [ -t 0 ] && [ -t 2 ]; then
      printf 'sesad is running a different version than the installed one. Restart it now? [y/N] ' >&2
      read -r ANSWER || ANSWER=""
      case "$ANSWER" in
        y | Y | yes | YES) "$DEST/sesa" daemon restart >&2 || echo "Restart failed; run: $DEST/sesa daemon restart" >&2 ;;
        *) echo "Not restarted. $HINT" >&2 ;;
      esac
    else
      echo "Note: $HINT" >&2
    fi
  fi
fi
[ "$CI" -eq 0 ] || printf '{"status":"ok","path":"%s"}\n' "$DEST"
