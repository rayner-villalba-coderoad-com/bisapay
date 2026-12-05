#!/usr/bin/env bash
# Entorno efímero + DAST autenticado (ZAP).
# Mismo script en CI y en local (baja fricción: el desarrollador reproduce el pipeline).
#
# Requiere: docker (con compose v2.24+). Las imágenes deben existir localmente.
# Variables de imagen (en CI: las mismas imágenes de las que se generó el SBOM):
#   API_GATEWAY_IMAGE PAYMENT_SERVICE_IMAGE TRANSACTION_SERVICE_IMAGE LEDGER_SERVICE_IMAGE FRONTEND_IMAGE
# Uso local tras "docker compose build":
#   security/ephemeral/run.sh --local
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
OUT="${OUT_DIR:-$ROOT/security-out}"
PROJECT="${EPHEMERAL_PROJECT:-bisapay-eph-${GITHUB_RUN_ID:-local}}"
NET="${PROJECT}_bisapay-net"

PYTHON_IMAGE="python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

if [[ "${1:-}" == "--local" ]]; then
  for svc in api-gateway payment-service transaction-service ledger-service frontend; do
    var="$(echo "$svc" | tr 'a-z-' 'A-Z_')_IMAGE"
    export "$var"="${!var:-bisapay-$svc:latest}"
  done
fi

rm -rf "$OUT/dast"
mkdir -p "$OUT/dast"
chmod 777 "$OUT/dast"   # ZAP corre sin root

COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml -f security/ephemeral/docker-compose.ephemeral.yml)
cleanup() { "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

log() { printf '\n\033[1m▶ %s\033[0m\n' "$*"; }

# ── 1. Levantar entorno aislado ───────────────────────────────────────────────
log "Levantando entorno efímero ($PROJECT)"
"${COMPOSE[@]}" up -d --wait --wait-timeout 300 --no-build --pull missing

in_net() { docker run --rm --network "$NET" "$@"; }
STATUS=0

# ── 2. DAST autenticado ───────────────────────────────────────────────────────
log "DAST (ZAP $ZAP_IMAGE)"
# Token sintético del IdP efímero (e2e_test.py sólo se usa para obtenerlo; no corre los E2E).
DAST_TOKEN="$(in_net -v "$ROOT/tests/e2e:/e2e:ro" -e E2E_TOKEN_URL=http://mock-oauth2:8080/default/token \
  "$PYTHON_IMAGE" python /e2e/e2e_test.py --print-token)"
in_net -v "$ROOT/security/dast:/zap/plan:ro" -v "$OUT/dast:/zap/wrk:rw" -e DAST_TOKEN="$DAST_TOKEN" \
  "$ZAP_IMAGE" zap.sh -cmd -silent -autorun /zap/plan/zap-plan.yaml || STATUS=1
[[ -s "$OUT/dast/zap-report.json" ]] || { echo "✖ ZAP no generó reporte" >&2; STATUS=1; }

exit $STATUS
