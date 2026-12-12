#!/usr/bin/env bash
set -uo pipefail
source "$(dirname "$0")/lib.sh"
docker ps -a --filter name=sesa-testenv- --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
chk() { if hcurl -fsS -o /dev/null "$2" 2>/dev/null; then echo "OK   $1"; else echo "DOWN $1"; fi; }
chk "Vaultwarden $VW_URL/alive" "$VW_URL/alive"
chk "Vaultwarden (no SSO) $VW2_URL/alive" "$VW2_URL/alive"
chk "Keycloak    $KC_URL/realms/sesa" "$KC_URL/realms/sesa/.well-known/openid-configuration"
hcurl -fsS "$VW_URL/api/config" 2>/dev/null | grep -o '"version":"[^"]*"' | head -1
hcurl -fsS "$VW2_URL/api/config" 2>/dev/null | grep -o '"version":"[^"]*"' | head -1
if docker run --rm --network host --entrypoint bash vaultwarden/server:1.37.5 -c 'exec 3<>/dev/tcp/127.0.0.1/18022' 2>/dev/null; then echo "OK   SSH test server 127.0.0.1:18022"; else echo "DOWN SSH test server 127.0.0.1:18022"; fi
