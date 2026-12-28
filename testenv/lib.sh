# Shared helpers (sourced by up/down/status.sh)
TE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="$(dirname "$TE_DIR")"
DATA="$P/.testenv"
# shellcheck source=scripts/container.sh
source "$P/scripts/container.sh"
ENV_FILE="$DATA/.env"
KC_URL=http://localhost:18081
VW_URL=http://localhost:18080
VW2_URL=http://localhost:18082   # instance without SSO
# A standalone docker-compose would talk to the docker socket, not to podman.
if [ "$SESA_CONTAINER_ENGINE" != podman ] && command -v docker-compose >/dev/null 2>&1; then DC=(docker-compose); else DC=(docker compose); fi
dc() { "${DC[@]}" -p sesa-testenv --env-file "$ENV_FILE" -f "$TE_DIR/compose.yaml" "$@"; }
# curl on the host network: runs in a throwaway container because some shells (e.g. sandbox/netns)
# cannot see the host ports. A direct host curl would be equivalent.
hcurl() { docker run --rm --network host --entrypoint curl vaultwarden/server:1.38.0 "$@"; }
wait_for() { # name url timeout
  local i; for ((i=0;i<$3;i++)); do hcurl -fsS -o /dev/null "$2" 2>/dev/null && { echo "  OK   $1 ($2)"; return 0; }; sleep 2; done
  echo "  FAIL $1 unreachable: $2" >&2; return 1
}
wait_tcp() { # name host port timeout (TCP connect via bash, through a throwaway hostnet container)
  local i; for ((i=0;i<$4;i++)); do
    docker run --rm --network host --entrypoint bash vaultwarden/server:1.38.0 -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null && { echo "  OK   $1 ($2:$3)"; return 0; }; sleep 1; done
  echo "  FAIL $1 unreachable: $2:$3" >&2; return 1
}
