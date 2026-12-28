#!/usr/bin/env bash
# Sourced by the scripts that run containers: docker is the default engine, podman the alternative.
if [ -z "${SESA_CONTAINER_ENGINE:-}" ]; then
  if ! command -v docker >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then
    SESA_CONTAINER_ENGINE=podman
  else
    SESA_CONTAINER_ENGINE=docker
  fi
fi
case "$SESA_CONTAINER_ENGINE" in
  docker) ;;
  podman)
    command -v podman >/dev/null 2>&1 || { echo "Error: podman is selected but not installed" >&2; exit 1; }
    _sesa_shim="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/podman-shim"
    case ":$PATH:" in
      *":$_sesa_shim:"*) ;;
      *) PATH="$_sesa_shim:$PATH"; export PATH ;;
    esac
    unset _sesa_shim
    ;;
  *) echo "Error: SESA_CONTAINER_ENGINE must be docker or podman, not '$SESA_CONTAINER_ENGINE'" >&2; exit 2 ;;
esac
export SESA_CONTAINER_ENGINE
