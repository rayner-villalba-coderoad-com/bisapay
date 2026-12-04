#!/usr/bin/env bash
# Entorno efímero + pruebas híbridas (E2E funcional, DAST autenticado, IAST por cobertura).
# Mismo script en CI y en local (baja fricción: el desarrollador reproduce el pipeline).
#
# Requiere: docker (con compose v2.24+). Las imágenes deben existir localmente.
# Variables de imagen (en CI: referencias por digest ya verificadas con cosign):
#   API_GATEWAY_IMAGE PAYMENT_SERVICE_IMAGE TRANSACTION_SERVICE_IMAGE LEDGER_SERVICE_IMAGE FRONTEND_IMAGE
# Uso local tras "docker compose build":
#   security/ephemeral/run.sh --local
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
OUT="${OUT_DIR:-$ROOT/security-out}"
PROJECT="${EPHEMERAL_PROJECT:-bisapay-eph-${GITHUB_RUN_ID:-local}}"
NET="${PROJECT}_bisapay-net"
JAVA_SERVICES=(api-gateway payment-service transaction-service ledger-service)

PYTHON_IMAGE="python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
JRE_IMAGE="eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
JACOCO_VERSION="0.8.16"
JACOCO_AGENT_SHA256="37ae2f374ad77e85c59c6e5b46565226c3ac3cb460ac19de0bcb844ac2f43e33"
JACOCO_CLI_SHA256="1f2a806225623fbd9f53d1ee0e42a6975323de0adebe01c12fc464ed147d756a"

if [[ "${1:-}" == "--local" ]]; then
  for svc in "${JAVA_SERVICES[@]}" frontend; do
    var="$(echo "$svc" | tr 'a-z-' 'A-Z_')_IMAGE"
    export "$var"="${!var:-bisapay-$svc:latest}"
  done
fi

export IAST_DIR="$OUT/iast"
rm -rf "$OUT/iast" "$OUT/dast" "$OUT/e2e"
mkdir -p "$IAST_DIR/agent" "$IAST_DIR/exec" "$IAST_DIR/classes" "$OUT/dast" "$OUT/e2e"
chmod 777 "$IAST_DIR/exec" "$OUT/dast" "$OUT/e2e"   # los contenedores corren sin root

COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml -f security/ephemeral/docker-compose.ephemeral.yml)
cleanup() { "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

log() { printf '\n\033[1m▶ %s\033[0m\n' "$*"; }

# ── 1. Agente IAST (JaCoCo) con verificación de integridad ─────────────────────
log "Descargando JaCoCo $JACOCO_VERSION (verificación SHA-256)"
fetch() {  # url destino sha256
  curl -sfL --retry 3 -o "$2" "$1"
  echo "$3  $2" | shasum -a 256 -c - >/dev/null || { echo "✖ hash inválido: $1" >&2; exit 1; }
}
MAVEN=https://repo1.maven.org/maven2/org/jacoco
fetch "$MAVEN/org.jacoco.agent/$JACOCO_VERSION/org.jacoco.agent-$JACOCO_VERSION-runtime.jar" "$IAST_DIR/agent/jacocoagent.jar" "$JACOCO_AGENT_SHA256"
fetch "$MAVEN/org.jacoco.cli/$JACOCO_VERSION/org.jacoco.cli-$JACOCO_VERSION-nodeps.jar" "$IAST_DIR/agent/jacococli.jar" "$JACOCO_CLI_SHA256"

# ── 2. Levantar entorno aislado ───────────────────────────────────────────────
log "Levantando entorno efímero ($PROJECT)"
"${COMPOSE[@]}" up -d --wait --wait-timeout 300 --no-build --pull missing

in_net() { docker run --rm --network "$NET" "$@"; }
STATUS=0

# ── 3. E2E funcional autenticado (datos sintéticos) ───────────────────────────
log "E2E funcional"
in_net -v "$ROOT/tests/e2e:/e2e:ro" -v "$OUT/e2e:/out" \
  -e E2E_BASE_URL=http://api-gateway:8080 \
  -e E2E_TOKEN_URL=http://mock-oauth2:8080/default/token \
  -e E2E_JUNIT=/out/junit-e2e.xml \
  "$PYTHON_IMAGE" python /e2e/e2e_test.py || STATUS=1

# ── 4. DAST autenticado ───────────────────────────────────────────────────────
log "DAST (ZAP $ZAP_IMAGE)"
DAST_TOKEN="$(in_net -v "$ROOT/tests/e2e:/e2e:ro" -e E2E_TOKEN_URL=http://mock-oauth2:8080/default/token \
  "$PYTHON_IMAGE" python /e2e/e2e_test.py --print-token)"
in_net -v "$ROOT/security/dast:/zap/plan:ro" -v "$OUT/dast:/zap/wrk:rw" -e DAST_TOKEN="$DAST_TOKEN" \
  "$ZAP_IMAGE" zap.sh -cmd -silent -autorun /zap/plan/zap-plan.yaml || STATUS=1
[[ -s "$OUT/dast/zap-report.json" ]] || { echo "✖ ZAP no generó reporte" >&2; STATUS=1; }

# ── 5. Volcado de cobertura en runtime (IAST) ─────────────────────────────────
log "Deteniendo servicios para volcar cobertura"
"${COMPOSE[@]}" stop -t 40 "${JAVA_SERVICES[@]}"
for svc in "${JAVA_SERVICES[@]}"; do
  var="$(echo "$svc" | tr 'a-z-' 'A-Z_')_IMAGE"
  exec_file="$IAST_DIR/exec/$svc.exec"
  [[ -s "$exec_file" ]] || { echo "AVISO: sin cobertura de $svc"; continue; }
  # Las clases se extraen del MISMO artefacto que corrió (no se recompila).
  cid="$(docker create "${!var}")"
  docker cp "$cid:/app/app.jar" "$IAST_DIR/classes/$svc.jar" >/dev/null
  docker rm "$cid" >/dev/null
  docker run --rm -v "$IAST_DIR:/iast" "$JRE_IMAGE" sh -c "
    mkdir -p /iast/classes/$svc && cd /iast/classes/$svc &&
    unzip -q -o ../$svc.jar 'BOOT-INF/classes/*' &&
    java -jar /iast/agent/jacococli.jar report /iast/exec/$svc.exec \
      --classfiles /iast/classes/$svc/BOOT-INF/classes --xml /iast/$svc-jacoco.xml --quiet"
done

# ── 6. Correlación SAST × runtime ─────────────────────────────────────────────
log "Correlación IAST"
SARIFS=$(find "$OUT/sast" -name '*.sarif' 2>/dev/null | sed "s#^$OUT#/out#" | tr '\n' ' ')
if [[ -n "$SARIFS" ]]; then
  JACOCO_ARGS=""
  for svc in "${JAVA_SERVICES[@]}"; do JACOCO_ARGS+=" $svc=/out/iast/$svc-jacoco.xml"; done
  docker run --rm -v "$OUT:/out" -v "$ROOT/security:/security:ro" ${GITHUB_STEP_SUMMARY:+-v "$GITHUB_STEP_SUMMARY:/summary.md" -e GITHUB_STEP_SUMMARY=/summary.md} \
    "$PYTHON_IMAGE" python /security/iast/correlate.py --sarif $SARIFS --jacoco $JACOCO_ARGS --out /out/iast/correlation.json
else
  echo "AVISO: no hay SARIF en $OUT/sast; se omite la correlación"
fi

exit $STATUS
