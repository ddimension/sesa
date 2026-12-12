#!/usr/bin/env bash
# Prints the CHANGELOG.md section of a released version (the text between its "## [VERSION]" heading and the next "## [").
# Usage: scripts/changelog-notes.sh VERSION      e.g. scripts/changelog-notes.sh 0.1.0
# Exits 1 if the section is missing or empty (the release workflow uses the output as the release notes).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:?usage: changelog-notes.sh VERSION}"
NOTES="$(awk -v v="$VERSION" '
  /^## \[/ { if (f) exit; if (index($0, "## [" v "]") == 1) { f = 1; next } }
  f { print }
' "$ROOT/CHANGELOG.md")"
if [ -z "$(printf '%s' "$NOTES" | tr -d '[:space:]')" ]; then
  echo "CHANGELOG.md has no (or an empty) section for version $VERSION" >&2
  exit 1
fi
printf '%s\n' "$NOTES"
