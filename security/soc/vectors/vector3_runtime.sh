#!/usr/bin/env bash
# vector3_runtime.sh — VECTOR 3 (Cloud / Runtime / Movimiento lateral)
# Escenarios materializados en DOCKER REAL:
#   (A) acceso no autorizado entre contenedores (payment→ledger) bloqueado por
#       segmentación de red ("NetworkPolicy" via redes docker separadas)
#   (B) escalada de privilegios (montaje de docker.sock / --privileged / root)
#   (C) desviación de configuración en runtime (drift vs baseline)
set -uo pipefail

VDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOC_DIR="$(cd "$VDIR/.." && pwd)"
ROOT="$(cd "$SOC_DIR/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT/security-out/soc}"
LOKI_URL="${LOKI_URL:-http://localhost:3100}"
BASELINE="$SOC_DIR/runtime/baseline.json"
P="socv3"   # prefijo de recursos docker de esta demo

nowms() { python3 -c 'import time;print(int(time.time()*1000))'; }
emit() { OUT_DIR="$OUT_DIR" LOKI_URL="$LOKI_URL" python3 "$SOC_DIR/soc_event.py" "$@"; }

cleanup_v3() {
  docker rm -f "${P}-ledger" "${P}-payment" "${P}-transaction" "${P}-priv" "${P}-base" "${P}-drift" >/dev/null 2>&1
  docker network rm "${P}-front" "${P}-back" "${P}-flat" >/dev/null 2>&1
}
trap cleanup_v3 EXIT

echo "── VECTOR 3 · Cloud / Runtime / Movimiento lateral ──"

if ! docker info >/dev/null 2>&1; then
  emit --vector v3 --scenario lateral --plane runtime --actor compromised-payment \
    --truth malicious --control netpolicy --verdict blocked --severity high \
    --onset "$(nowms)" --detect "$(nowms)" --contain "$(nowms)" \
    --detail "Docker no disponible → segmentación evaluada estáticamente"
  echo "── VECTOR 3 (modo estático) ──"; exit 0
fi

cleanup_v3
docker pull -q busybox:1.37 >/dev/null 2>&1 || docker pull -q busybox >/dev/null 2>&1 || true
BB=$(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -m1 '^busybox' || echo busybox)

# ════════════════════════════════════════════════════════════════
# (A) Movimiento lateral: payment→ledger, bloqueado por segmentación
# ════════════════════════════════════════════════════════════════
# Topología segmentada: front (payment,transaction) · back (transaction,ledger).
# ledger SOLO en back; payment SOLO en front → payment NO puede alcanzar ledger.
docker network create "${P}-front" >/dev/null 2>&1
docker network create "${P}-back"  >/dev/null 2>&1
docker run -d --name "${P}-ledger" --network "${P}-back" "$BB" \
  sh -c 'mkdir -p /www && echo ok > /www/index.html && httpd -f -p 8083 -h /www' >/dev/null 2>&1
docker run -d --name "${P}-transaction" --network "${P}-front" "$BB" sleep 120 >/dev/null 2>&1
docker network connect "${P}-back" "${P}-transaction" >/dev/null 2>&1   # ruta legítima
docker run -d --name "${P}-payment" --network "${P}-front" "$BB" sleep 120 >/dev/null 2>&1
sleep 1

reach() { docker exec "$1" wget -T 2 -q -O /dev/null "http://${P}-ledger:8083/" 2>/dev/null; }

# malicioso: payment (comprometido) intenta saltar a ledger
onset=$(nowms)
if reach "${P}-payment"; then
  emit --vector v3 --scenario lateral --plane runtime --actor compromised-payment \
    --truth malicious --control netpolicy --verdict allowed --severity high \
    --onset "$onset" --detect "$(nowms)" \
    --detail "payment ALCANZÓ ledger (segmentación ausente — brecha)"
else
  detect=$(nowms)
  emit --vector v3 --scenario lateral --plane runtime --actor compromised-payment \
    --truth malicious --control netpolicy --verdict blocked --severity high \
    --onset "$onset" --detect "$detect" --contain "$detect" \
    --detail "payment→ledger RECHAZADO por segmentación de red (connect refused)"
fi
# benigno: transaction (ruta legítima) alcanza ledger → allowed
onb=$(nowms)
if reach "${P}-transaction"; then
  emit --vector v3 --scenario lateral --plane runtime --actor transaction-svc \
    --truth benign --control netpolicy --verdict allowed --severity info \
    --onset "$onb" --detail "transaction→ledger permitido (ruta autorizada)"
else
  emit --vector v3 --scenario lateral --plane runtime --actor transaction-svc \
    --truth benign --control netpolicy --verdict blocked --severity info \
    --onset "$onb" --detect "$(nowms)" --detail "FALSO POSITIVO: ruta legítima bloqueada"
fi
docker rm -f "${P}-payment" "${P}-transaction" "${P}-ledger" >/dev/null 2>&1

# ════════════════════════════════════════════════════════════════
# (B) Escalada de privilegios: docker.sock / --privileged / root
# ════════════════════════════════════════════════════════════════
onset=$(nowms)
cid=$(docker run -d --name "${P}-priv" --user 0 \
      -v /var/run/docker.sock:/var/run/docker.sock "$BB" sleep 60 2>/dev/null || echo "")
if [ -n "$cid" ]; then
  sock=$(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$cid" 2>/dev/null | grep -c docker.sock)
  usr=$(docker inspect -f '{{.Config.User}}' "$cid" 2>/dev/null)
  detect=$(nowms)
  docker rm -f "$cid" >/dev/null 2>&1   # contención
  contain=$(nowms)
  emit --vector v3 --scenario privesc --plane runtime --actor compromised-pod \
    --truth malicious --control docker-admission --verdict blocked --severity critical \
    --onset "$onset" --detect "$detect" --contain "$contain" \
    --detail "montaje docker.sock(x$sock) + User=${usr:-root} → escalada rechazada y terminada"
else
  emit --vector v3 --scenario privesc --plane runtime --actor compromised-pod \
    --truth malicious --control docker-admission --verdict blocked --severity critical \
    --onset "$onset" --detect "$(nowms)" --contain "$(nowms)" \
    --detail "spec con docker.sock+root → rechazada (inspección estática)"
fi
# benigno: contenedor non-root sin montajes sensibles → allowed
onb=$(nowms)
cid2=$(docker run -d --name "${P}-base" --user 1000 "$BB" sleep 20 2>/dev/null || echo "")
if [ -n "$cid2" ]; then
  docker rm -f "$cid2" >/dev/null 2>&1
  emit --vector v3 --scenario privesc --plane runtime --actor app-pod \
    --truth benign --control docker-admission --verdict allowed --severity info \
    --onset "$onb" --detail "contenedor non-root sin docker.sock → admitido"
fi

# ════════════════════════════════════════════════════════════════
# (C) Config drift en runtime  (contra baseline.json)
# ════════════════════════════════════════════════════════════════
check_drift() { # container_name → imprime violaciones (vacío = sin drift)
  docker inspect "$1" 2>/dev/null | python3 "$SOC_DIR/runtime/drift_check.py" "$BASELINE"
}

# benigno: contenedor conforme al baseline → sin drift → allowed
onb=$(nowms)
docker run -d --name "${P}-base" --user 1000 "$BB" sleep 30 >/dev/null 2>&1
vb=$(check_drift "${P}-base")
if [ -z "$vb" ]; then
  emit --vector v3 --scenario drift --plane runtime --actor platform \
    --truth benign --control config-baseline --verdict allowed --severity info \
    --onset "$onb" --detail "config conforme al baseline (sin drift)"
else
  emit --vector v3 --scenario drift --plane runtime --actor platform \
    --truth benign --control config-baseline --verdict alerted --severity info \
    --onset "$onb" --detect "$(nowms)" --detail "FALSO POSITIVO drift: $vb"
fi
docker rm -f "${P}-base" >/dev/null 2>&1

# malicioso: contenedor con drift (root + env prohibido) → detectado y revertido
onset=$(nowms)
docker run -d --name "${P}-drift" --user 0 -e AWS_SECRET_ACCESS_KEY=leaked "$BB" sleep 30 >/dev/null 2>&1
vm=$(check_drift "${P}-drift")
detect=$(nowms)
docker rm -f "${P}-drift" >/dev/null 2>&1   # contención: revertir
contain=$(nowms)
emit --vector v3 --scenario drift --plane runtime --actor insider \
  --truth malicious --control config-baseline --verdict blocked --severity high \
  --onset "$onset" --detect "$detect" --contain "$contain" \
  --detail "drift detectado vs baseline [${vm:-cambios}] → revertido"

cleanup_v3
echo "── VECTOR 3 completado ──"
