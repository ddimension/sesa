#!/usr/bin/env bash
# Usage: down.sh [--purge [--yes]]
set -euo pipefail
source "$(dirname "$0")/lib.sh"
PURGE=0; YES=0
for a in "$@"; do case "$a" in --purge) PURGE=1;; --yes) YES=1;; *) echo "Unknown: $a" >&2; exit 2;; esac; done
[ -f "$ENV_FILE" ] || cp "$TE_DIR/.env.example" "$ENV_FILE"
dc down
echo "sesa-testenv stopped."
if [ $PURGE = 1 ]; then
  if [ $YES = 0 ]; then read -r -p "Delete data in $DATA/{vw-data,vw-nosso-data,kc-data}? [y/N] " r; [[ $r =~ ^[yY]$ ]] || { echo "Aborted."; exit 0; }; fi
  # Container files may belong to other UIDs -> delete via a throwaway container
  docker run --rm -v "$DATA:/d" --entrypoint sh vaultwarden/server:1.37.5 -c 'rm -rf /d/vw-data /d/vw-nosso-data /d/kc-data'
  echo "Data deleted."
fi
