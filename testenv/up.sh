#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/lib.sh"
mkdir -p "$DATA/vw-data" "$DATA/vw-nosso-data" "$DATA/kc-data" "$DATA/ssh"
chmod 777 "$DATA/kc-data"   # Keycloak container runs as uid 1000
[ -f "$ENV_FILE" ] || { cp "$TE_DIR/.env.example" "$ENV_FILE"; echo "Dummy .env created: $ENV_FILE"; }
for p in 18080 18081 18082 18022; do
  # only loopback and wildcard listeners clash: the containers bind 127.0.0.1
  if ss -Hltn "sport = :$p" | awk '{print $4}' | grep -qE '^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]|\[::1\]):' && ! docker ps --format '{{.Names}}' | grep -q '^sesa-testenv-'; then
    echo "Port $p is in use (not by sesa-testenv)." >&2; exit 1; fi
done
echo "Starting sesa-testenv ..."
dc up -d --build
wait_for Keycloak "$KC_URL/realms/sesa/.well-known/openid-configuration" 60
wait_for Vaultwarden "$VW_URL/alive" 30
wait_for "Vaultwarden (no SSO)" "$VW2_URL/alive" 30
wait_tcp "SSH test server" 127.0.0.1 18022 20
echo "Ready: SSH 127.0.0.1:18022 | Vaultwarden $VW_URL | Vaultwarden (no SSO) $VW2_URL | Keycloak $KC_URL (admin console) | realm sesa"
