#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# run-attack-sim.sh — Demo SOC de BisaPay: 3 ataques → detección en log central
#                     (Loki/Grafana) → evidencia inmutable (WORM/hashes) →
#                     cálculo real de MTTD, MTTR, Dwell Time y FPR.
#
# Flujo:
#   1. Preflight (docker, python3, curl, shasum).
#   2. Target: gateway real (:8080) si está arriba; si no, backend mock stdlib.
#   3. Stack observabilidad: Loki + Grafana (docker compose) + edge_logger (host).
#   4. attacks.sh attack  → 3 ataques + tráfico benigno (push a Loki vía edge).
#   5. detector.py        → alerts + blocklist (contención) + snapshot Loki.
#   6. attacks.sh verify  → sondeo post-contención → 403 real (insumo MTTR/Dwell).
#   7. metrics.py         → MTTD/MTTR/Dwell/FPR.
#   8. evidence.py        → hash-chain SHA-256 + manifest + congelado WORM.
#
# Flags: --mock  fuerza backend mock | --keep-stack  no derriba Loki/Grafana (ni el clúster kind)
#        --k8s  fuerza Vector 3 en Kubernetes (kind) | --no-k8s  fuerza Vector 3 en Docker
#        --verify  solo verifica la evidencia WORM existente | -h|--help
# Vector 3: usa Kubernetes real (kind+Calico+PSA+Kyverno) si kind está instalado; si no, Docker.
# ──────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$ROOT/security-out/soc"

EDGE_PORT="${EDGE_PORT:-8079}"
SSRF_PORT="${SSRF_PORT:-8077}"
MOCK_PORT="${MOCK_PORT:-8088}"
LOKI_PORT="${LOKI_PORT:-3100}"
GRAFANA_PORT="${GRAFANA_PORT:-3001}"
GATEWAY_URL="${GATEWAY_URL:-http://localhost:8080}"
LOKI_URL="http://localhost:${LOKI_PORT}"
EDGE_URL="http://localhost:${EDGE_PORT}"
SSRF_URL="http://localhost:${SSRF_PORT}"

FORCE_MOCK=0; KEEP_STACK=0; VERIFY_ONLY=0; FORCE_K8S=0; NO_K8S=0
for arg in "$@"; do
  case "$arg" in
    --mock) FORCE_MOCK=1 ;;
    --keep-stack|--no-teardown) KEEP_STACK=1 ;;
    --verify) VERIFY_ONLY=1 ;;
    --k8s|--kubernetes) FORCE_K8S=1 ;;
    --no-k8s|--docker-v3) NO_K8S=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Flag desconocido: $arg (usa --help)"; exit 2 ;;
  esac
done

export OUT_DIR LOKI_URL
export EDGE_LOG_FILE="$OUT_DIR/events.jsonl"
export BLOCKLIST_FILE="$OUT_DIR/blocklist.json"

PY=python3
EDGE_PID=""; MOCK_PID=""; SSRF_PID=""; STARTED_STACK=0

log()  { printf '\033[1;36m[sim]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[sim]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[sim] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

wait_http() { # url timeout_s
  local url="$1" timeout="${2:-30}" i=0
  while [ "$i" -lt "$timeout" ]; do
    curl -sf -o /dev/null "$url" && return 0
    sleep 1; i=$((i+1))
  done
  return 1
}

cleanup() {
  [ -n "$EDGE_PID" ] && kill "$EDGE_PID" 2>/dev/null
  [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
  [ -n "$SSRF_PID" ] && kill "$SSRF_PID" 2>/dev/null
  if [ "$STARTED_STACK" = "1" ] && [ "$KEEP_STACK" = "0" ]; then
    log "derribando stack de observabilidad…"
    (cd "$SCRIPT_DIR" && GRAFANA_PORT="$GRAFANA_PORT" LOKI_PORT="$LOKI_PORT" \
      docker compose -f docker-compose.soc.yml down -v >/dev/null 2>&1)
  elif [ "$STARTED_STACK" = "1" ]; then
    warn "stack Loki/Grafana sigue arriba (--keep-stack). Grafana: http://localhost:${GRAFANA_PORT}"
  fi
}
trap cleanup EXIT INT TERM

# ── Modo solo-verificación ──
if [ "$VERIFY_ONLY" = "1" ]; then
  log "verificando evidencia WORM en $OUT_DIR …"
  exec "$PY" "$SCRIPT_DIR/evidence.py" --verify
fi

# ── 1. Preflight ──
command -v "$PY"  >/dev/null || die "python3 no encontrado"
command -v curl   >/dev/null || die "curl no encontrado"
command -v docker >/dev/null || die "docker no encontrado (necesario para Loki/Grafana)"
command -v shasum >/dev/null || command -v sha256sum >/dev/null || die "shasum/sha256sum no encontrado"
docker info >/dev/null 2>&1 || die "el daemon de Docker no está corriendo"

mkdir -p "$OUT_DIR"
log "limpiando salidas previas (y quitando inmutabilidad si la hubiera)…"
"$PY" "$SCRIPT_DIR/evidence.py" --unfreeze >/dev/null 2>&1 || true
rm -f "$OUT_DIR"/*.jsonl "$OUT_DIR"/*.json 2>/dev/null || true
echo '{"attacker_ids":[]}' > "$BLOCKLIST_FILE"

# ── 2. Target backend ──
if [ "$FORCE_MOCK" = "1" ]; then
  TARGET_URL="http://localhost:${MOCK_PORT}"
  log "backend: MOCK forzado (:${MOCK_PORT})"
  MOCK_PORT="$MOCK_PORT" "$PY" "$SCRIPT_DIR/mock_backend.py" & MOCK_PID=$!
  wait_http "$TARGET_URL/actuator/health" 15 || die "el mock no respondió"
elif wait_http "$GATEWAY_URL/actuator/health" 2; then
  TARGET_URL="$GATEWAY_URL"
  log "backend: gateway REAL detectado (${GATEWAY_URL})"
else
  TARGET_URL="http://localhost:${MOCK_PORT}"
  warn "gateway real no disponible → usando backend MOCK (:${MOCK_PORT})"
  MOCK_PORT="$MOCK_PORT" "$PY" "$SCRIPT_DIR/mock_backend.py" & MOCK_PID=$!
  wait_http "$TARGET_URL/actuator/health" 15 || die "el mock no respondió"
fi
export TARGET_URL

# ── 3. Stack de observabilidad + edge_logger ──
log "levantando Loki + Grafana (docker compose)…"
(cd "$SCRIPT_DIR" && GRAFANA_PORT="$GRAFANA_PORT" LOKI_PORT="$LOKI_PORT" \
  docker compose -f docker-compose.soc.yml up -d) || die "no se pudo levantar el stack"
STARTED_STACK=1
log "esperando a Loki (${LOKI_URL}/ready)…"
wait_http "$LOKI_URL/ready" 60 || warn "Loki no reportó ready; se continúa (fallback a JSONL)"

log "arrancando edge_logger (:${EDGE_PORT} → ${TARGET_URL})…"
EDGE_PORT="$EDGE_PORT" TARGET_URL="$TARGET_URL" LOKI_URL="$LOKI_URL" \
  EDGE_LOG_FILE="$EDGE_LOG_FILE" BLOCKLIST_FILE="$BLOCKLIST_FILE" \
  "$PY" "$SCRIPT_DIR/edge_logger.py" & EDGE_PID=$!
wait_http "$EDGE_URL/actuator/health" 15 || die "el edge_logger no respondió"

log "arrancando ssrf_sink sintético (:${SSRF_PORT})…"
SSRF_PORT="$SSRF_PORT" "$PY" "$SCRIPT_DIR/ssrf_sink.py" & SSRF_PID=$!
sleep 1

# ══════════════════════════════════════════════════════════════════
#  VECTOR 1 — Supply Chain / Pipeline
# ══════════════════════════════════════════════════════════════════
log "VECTOR 1 (Pipeline): secreto · CVE · imagen…"
OUT_DIR="$OUT_DIR" LOKI_URL="$LOKI_URL" bash "$SCRIPT_DIR/vectors/vector1_pipeline.sh" || warn "V1 con incidencias"

# ══════════════════════════════════════════════════════════════════
#  VECTOR 2 — Aplicación / API  (edge_logger → detección pasiva → contención)
# ══════════════════════════════════════════════════════════════════
log "VECTOR 2 (App/API): inyección · recon/auth · SSRF · volumétrico…"
EDGE_URL="$EDGE_URL" SSRF_URL="$SSRF_URL" bash "$SCRIPT_DIR/vectors/vector2_app.sh" attack
sleep 2
log "  detección sobre el log centralizado…"
OUT_DIR="$OUT_DIR" LOKI_URL="$LOKI_URL" EDGE_LOG_FILE="$EDGE_LOG_FILE" \
  "$PY" "$SCRIPT_DIR/detector.py" || die "fallo en detector.py"
log "  contención + verificación de bloqueo (403)…"
EDGE_URL="$EDGE_URL" SSRF_URL="$SSRF_URL" bash "$SCRIPT_DIR/vectors/vector2_app.sh" verify
sleep 1

# ══════════════════════════════════════════════════════════════════
#  VECTOR 3 — Cloud / Runtime / Movimiento lateral
# ══════════════════════════════════════════════════════════════════
# Autodetección de runtime V3: Kubernetes (kind) si está disponible y no se vetó;
# en su defecto, Docker. --k8s fuerza k8s; --no-k8s fuerza Docker.
V3_SCRIPT="vectors/vector3_runtime.sh"; V3_LABEL="Docker"
if [ "$NO_K8S" = "0" ] && { [ "$FORCE_K8S" = "1" ] || command -v kind >/dev/null 2>&1; }; then
  if command -v kind >/dev/null 2>&1 && command -v kubectl >/dev/null 2>&1; then
    V3_SCRIPT="vectors/vector3_k8s.sh"; V3_LABEL="Kubernetes/kind"
  elif [ "$FORCE_K8S" = "1" ]; then
    warn "--k8s pedido pero falta kind/kubectl → usando runtime Docker para V3"
  fi
fi
log "VECTOR 3 (Runtime · ${V3_LABEL}): lateral · priv-esc · drift…"
OUT_DIR="$OUT_DIR" LOKI_URL="$LOKI_URL" KEEP_K8S="$KEEP_STACK" \
  bash "$SCRIPT_DIR/$V3_SCRIPT" || warn "V3 con incidencias"

# ── 7. Métricas ──
log "calculando MTTD / MTTR / Dwell / FPR…"
OUT_DIR="$OUT_DIR" EDGE_LOG_FILE="$EDGE_LOG_FILE" \
  "$PY" "$SCRIPT_DIR/metrics.py" || die "fallo en metrics.py"

# ── 7b. Evidencia de detección/bloqueo en el log central (prueba por vector) ──
log "extrayendo del log central la prueba de detección/bloqueo por vector…"
OUT_DIR="$OUT_DIR" LOKI_URL="$LOKI_URL" \
  "$PY" "$SCRIPT_DIR/log_evidence.py" || warn "log_evidence con incidencias"

# ── 8. Evidencia inmutable (WORM) ──
log "sellando evidencia inmutable (hash-chain + manifest + WORM)…"
OUT_DIR="$OUT_DIR" "$PY" "$SCRIPT_DIR/evidence.py" || die "fallo en evidence.py"

echo
log "════════════════════════════════════════════════════════════════"
log "DEMO COMPLETA"
log "  Reporte de métricas : $OUT_DIR/metrics-report.md"
log "  Prueba en logs      : $OUT_DIR/log-evidence.md  (detección/bloqueo por vector)"
log "  Log central (JSONL) : $EDGE_LOG_FILE"
log "  Evidencia WORM      : $OUT_DIR/evidence-chain.jsonl + manifest.json"
log "  Dashboard Grafana   : http://localhost:${GRAFANA_PORT}  (dashboard: BisaPay SOC)"
log "  Verificar evidencia : bash $SCRIPT_DIR/run-attack-sim.sh --verify"
log "════════════════════════════════════════════════════════════════"
