#!/usr/bin/env bash
# attacks.sh — genera los 3 ataques + tráfico benigno contra el edge_logger (:8079).
#
# Cada request lleva su "ground truth" en headers para poder medir FPR después:
#   X-Attacker-Id   identidad del actor (agrupa incidentes y habilita la contención)
#   X-Sim-Incident  inj | recon | volumetric | benign
#   X-Sim-Label     malicious | benign     (verdad de terreno)
#   X-Sim-Phase     attack | verify        (verify = sondeo post-contención → 403)
#
# Uso:  attacks.sh attack   → lanza ataques + benignos
#       attacks.sh verify   → un sondeo por atacante (ya en blocklist → 403 real)
set -uo pipefail

EDGE="${EDGE_URL:-http://localhost:8079}"
MODE="${1:-attack}"

hit() { # method path attacker incident label phase [body]
  local method="$1" path="$2" aid="$3" inc="$4" label="$5" phase="$6" body="${7:-}"
  local args=(-s -o /dev/null -w "%{http_code}" -X "$method"
    -H "X-Attacker-Id: $aid" -H "X-Sim-Incident: $inc"
    -H "X-Sim-Label: $label" -H "X-Sim-Phase: $phase"
    -A "soc-sim/1.0")
  [ -n "$body" ] && args+=(-H "Content-Type: application/json" --data "$body")
  local code
  code=$(curl "${args[@]}" "${EDGE}${path}" 2>/dev/null || echo "ERR")
  printf '    %-6s %-45s [%s] -> %s\n' "$method" "${path:0:45}" "$label" "$code"
}

valid_payment() { # cardLast4
  printf '{"merchantId":"M-100","amount":42.50,"currency":"USD","description":"Compra legitima","cardLast4":"%s","cardholder":"Ana Perez"}' "$1"
}

if [ "$MODE" = "verify" ]; then
  echo "[attacks] fase VERIFY — sondeo post-contención (debe devolver 403):"
  hit GET  "/v1/payments/probe-after-block" threat-inj    inj        malicious verify
  hit GET  "/actuator/health"               threat-recon  recon      malicious verify
  hit POST "/v1/payments"                    threat-vol    volumetric malicious verify "$(valid_payment 4242)"
  exit 0
fi

echo "[attacks] fase ATTACK — 3 ataques + tráfico benigno intercalado"

echo "  ── calentamiento benigno ──"
hit POST "/v1/payments" legit-web benign benign attack "$(valid_payment 1111)"
hit GET  "/v1/payments" legit-web benign benign attack
hit GET  "/actuator/health" legit-web benign benign attack

echo "  ── ATAQUE 1: Inyección (SQLi / path-traversal / XSS) [OWASP A03] ──"
# path var sin validar → la app NO bloquea (200), pero el detector lo marca
hit GET  "/v1/payments/1%27%20OR%20%271%27%3D%271" threat-inj inj malicious attack
hit GET  "/v1/payments/..%2f..%2f..%2fetc%2fpasswd" threat-inj inj malicious attack
# refund Map sin @Valid → la app NO bloquea (200)
hit POST "/v1/payments/1/refund" threat-inj inj malicious attack '{"reason":"1=1; DROP TABLE payments--","note":"../../etc/passwd"}'
# inyección en cardLast4 (campo validado) → la app SÍ bloquea (422)
hit POST "/v1/payments" threat-inj inj malicious attack '{"merchantId":"M","amount":1,"currency":"USD","description":"<script>alert(1)</script>","cardLast4":"1 OR 1=1","cardholder":"x"}'
hit POST "/v1/payments" legit-web benign benign attack "$(valid_payment 2222)"   # benigno intercalado

echo "  ── ATAQUE 2: Recon / IDOR + exposición sensible (low-and-slow) [A01/A05] ──"
for p in "/actuator/health" "/actuator/info" "/actuator/metrics" \
         "/v1/payments/txn-1001" "/v1/payments/txn-1002" "/v1/payments/txn-1003"; do
  hit GET "$p" threat-recon recon malicious attack
  sleep 0.4   # low-and-slow: separa onset de la detección → MTTD mayor
done
hit GET "/v1/payments" legit-web benign benign attack   # benigno intercalado

echo "  ── ATAQUE 3: Abuso volumétrico / card-testing (ráfaga) [A04 / OAT] ──"
for last4 in 0001 0002 0003 0004 0005 0006 0007 0008 0009 0010 0011 0012; do
  hit POST "/v1/payments" threat-vol volumetric malicious attack "$(valid_payment $last4)"
done

echo "  ── más tráfico benigno (para FPR) ──"
hit POST "/v1/payments" legit-web benign benign attack "$(valid_payment 3333)"
hit POST "/v1/payments" legit-web benign benign attack "$(valid_payment 4444)"
hit GET  "/v1/payments/txn-legit-1" legit-web benign benign attack
hit POST "/v1/payments" legit-web benign benign attack "$(valid_payment 5555)"
# benigno "engañoso": la descripción contiene ' -- ' (parece comentario SQL) → posible FALSO POSITIVO real
hit POST "/v1/payments" legit-web benign benign attack '{"merchantId":"M-200","amount":9.99,"currency":"EUR","description":"Gran venta -- 50 por ciento","cardLast4":"7788","cardholder":"Luis Gomez"}'
hit POST "/v1/payments" legit-web benign benign attack "$(valid_payment 6666)"
hit GET  "/actuator/health" legit-web benign benign attack

echo "[attacks] tráfico generado."
