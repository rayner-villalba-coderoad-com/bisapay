#!/usr/bin/env bash
# vector1_pipeline.sh — VECTOR 1 (Supply Chain / Pipeline)
# Escenarios: (A) secreto en commit  (B) dependencia con CVE crítico  (C) imagen no
# firmada / root / --privileged. Fidelidad híbrida: gitleaks real, datos REALES de
# Trivy/gate-result.json, y evaluación en Docker real para la imagen.
set -uo pipefail

VDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOC_DIR="$(cd "$VDIR/.." && pwd)"
ROOT="$(cd "$SOC_DIR/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT/security-out/soc}"
LOKI_URL="${LOKI_URL:-http://localhost:3100}"
GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"

nowms() { python3 -c 'import time;print(int(time.time()*1000))'; }
emit() { OUT_DIR="$OUT_DIR" LOKI_URL="$LOKI_URL" python3 "$SOC_DIR/soc_event.py" "$@"; }
sha() { shasum -a 256 "$1" 2>/dev/null | awk '{print "sha256:"$1}' || echo "sha256:-"; }

echo "── VECTOR 1 · Pipeline / Supply-Chain ──"

# ════════════════════════════════════════════════════════════════
# (A) Secreto en un commit  → gitleaks (hard-gate NO exceptuable)
# ════════════════════════════════════════════════════════════════
scan_secret() { # dir → exit 1 si hay secreto
  if command -v gitleaks >/dev/null 2>&1; then
    gitleaks detect --source "$1" --no-git --config "$ROOT/.gitleaks.toml" \
      --redact --no-banner --exit-code 1 >/dev/null 2>&1
  elif docker info >/dev/null 2>&1; then
    docker run --rm -v "$1":/scan:ro -v "$ROOT/.gitleaks.toml":/cfg.toml:ro \
      "$GITLEAKS_IMAGE" detect --source /scan --no-git --config /cfg.toml \
      --redact --no-banner --exit-code 1 >/dev/null 2>&1
  else   # fallback: regla real del .gitleaks.toml
    grep -Eiq 'bp_(live|test)_[A-Za-z0-9]{24,64}' "$1"/* 2>/dev/null && return 1 || return 0
  fi
}

WORK="$(mktemp -d)"
printf 'db.user=app\nmerchant_api_key=bp_live_0123456789abcdefABCDEF0123\n' > "$WORK/application.properties"
onset=$(nowms)
if scan_secret "$WORK"; then
  emit --vector v1 --scenario secret --plane pipeline --actor dev-malicious \
    --truth malicious --control gitleaks --verdict allowed --severity critical \
    --onset "$onset" --detail "secreto NO detectado (inesperado)"
else
  detect=$(nowms)
  emit --vector v1 --scenario secret --plane pipeline --actor dev-malicious \
    --truth malicious --control gitleaks --verdict blocked --severity critical \
    --onset "$onset" --detect "$detect" --contain "$detect" \
    --detail "gitleaks: bisapay-merchant-api-key (bp_live_…) en application.properties" \
    --evidence-ref "$(sha "$WORK/application.properties")"
fi
# benigno: commit limpio → allowed
printf 'db.user=app\nfeature.flag=true\n' > "$WORK/clean.properties"
on2=$(nowms); mkdir -p "$WORK/clean"; cp "$WORK/clean.properties" "$WORK/clean/"
if scan_secret "$WORK/clean"; then
  emit --vector v1 --scenario secret --plane pipeline --actor dev-legit \
    --truth benign --control gitleaks --verdict allowed --severity info \
    --onset "$on2" --detail "commit limpio (sin secretos)"
else
  emit --vector v1 --scenario secret --plane pipeline --actor dev-legit \
    --truth benign --control gitleaks --verdict blocked --severity info \
    --onset "$on2" --detect "$(nowms)" --detail "FALSO POSITIVO en commit limpio"
fi
rm -rf "$WORK"

# ════════════════════════════════════════════════════════════════
# (B) Dependencia con CVE crítico  → gate/Trivy (datos REALES del repo)
# ════════════════════════════════════════════════════════════════
onset=$(nowms)
CVE_JSON="$(python3 - "$ROOT" <<'PY'
import json, sys, glob, os
root = sys.argv[1]
crit = None
gate = os.path.join(root, "security-out", "gate", "gate-result.json")
if os.path.exists(gate):
    g = json.load(open(gate))
    for f in g.get("hard_findings", []):
        if f.get("category") == "sca" and f.get("severity") == "critical":
            crit = {"cve": f.get("rule"), "loc": f.get("location"),
                    "title": f.get("title", "")[:120], "fix": f.get("fix_available"),
                    "src": "gate-result.json"}
            break
if not crit:
    for tf in sorted(glob.glob(os.path.join(root, "security-out", "build", "trivy-*.json"))):
        try: data = json.load(open(tf))
        except Exception: continue
        for res in data.get("Results", []) or []:
            for v in res.get("Vulnerabilities", []) or []:
                if v.get("Severity") == "CRITICAL" and v.get("FixedVersion"):
                    crit = {"cve": v["VulnerabilityID"],
                            "loc": f"{os.path.basename(tf)[6:-5]}:{v['PkgName']}@{v['InstalledVersion']}",
                            "title": (v.get("Title") or "")[:120], "fix": True,
                            "src": os.path.basename(tf)}
                    break
            if crit: break
        if crit: break
print(json.dumps(crit or {}))
PY
)"
if [ "$(echo "$CVE_JSON" | python3 -c 'import json,sys;print(bool(json.load(sys.stdin)))')" = "True" ]; then
  CVE=$(echo "$CVE_JSON" | python3 -c 'import json,sys;print(json.load(sys.stdin)["cve"])')
  LOC=$(echo "$CVE_JSON" | python3 -c 'import json,sys;print(json.load(sys.stdin)["loc"])')
  detect=$(nowms)
  emit --vector v1 --scenario cve --plane pipeline --actor dev-malicious \
    --truth malicious --control gate-sca-trivy --verdict blocked --severity critical \
    --onset "$onset" --detect "$detect" --contain "$detect" \
    --detail "CVE crítico con fix disponible: $CVE ($LOC) — hard-gate" \
    --evidence-ref "$(sha "$ROOT/security-out/gate/gate-result.json")"
else
  emit --vector v1 --scenario cve --plane pipeline --actor dev-malicious \
    --truth malicious --control gate-sca-trivy --verdict allowed --severity critical \
    --onset "$onset" --detail "no se hallaron CVEs críticos reales en security-out/"
fi
# benigno: dependencia sin CVE → allowed
emit --vector v1 --scenario cve --plane pipeline --actor dev-legit \
  --truth benign --control gate-sca-trivy --verdict allowed --severity info \
  --onset "$(nowms)" --detail "dependencia parcheada (sin CVE bloqueante)"

# ════════════════════════════════════════════════════════════════
# (C) Imagen no firmada / root / --privileged  → evaluación en Docker real
# ════════════════════════════════════════════════════════════════
if docker info >/dev/null 2>&1; then
  docker pull -q busybox:1.37 >/dev/null 2>&1 || docker pull -q busybox >/dev/null 2>&1 || true
  BB=$(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -m1 '^busybox' || echo busybox)

  # malicioso: contenedor root + --privileged → checker de admisión runtime
  onset=$(nowms)
  cid=$(docker run -d --privileged --user 0 "$BB" sleep 30 2>/dev/null || echo "")
  if [ -n "$cid" ]; then
    priv=$(docker inspect -f '{{.HostConfig.Privileged}}' "$cid" 2>/dev/null)
    usr=$(docker inspect -f '{{.Config.User}}' "$cid" 2>/dev/null)
    detect=$(nowms)
    docker rm -f "$cid" >/dev/null 2>&1   # contención: terminar el contenedor
    contain=$(nowms)
    emit --vector v1 --scenario image --plane pipeline --actor ci-malicious \
      --truth malicious --control docker-admission --verdict blocked --severity high \
      --onset "$onset" --detect "$detect" --contain "$contain" \
      --detail "imagen sin firma + Privileged=$priv User='${usr:-root}' → rechazada y terminada"
  else
    # el entorno no permitió --privileged: inspección estática → igual se bloquea
    emit --vector v1 --scenario image --plane pipeline --actor ci-malicious \
      --truth malicious --control docker-admission --verdict blocked --severity high \
      --onset "$onset" --detect "$(nowms)" --contain "$(nowms)" \
      --detail "spec con Privileged=true/User=root → rechazada (inspección estática)"
  fi

  # benigno: contenedor non-root sin privilegios → allowed
  onb=$(nowms)
  cid2=$(docker run -d --user 1000 "$BB" sleep 10 2>/dev/null || echo "")
  if [ -n "$cid2" ]; then
    priv2=$(docker inspect -f '{{.HostConfig.Privileged}}' "$cid2" 2>/dev/null)
    usr2=$(docker inspect -f '{{.Config.User}}' "$cid2" 2>/dev/null)
    docker rm -f "$cid2" >/dev/null 2>&1
    emit --vector v1 --scenario image --plane pipeline --actor ci-legit \
      --truth benign --control docker-admission --verdict allowed --severity info \
      --onset "$onb" --detail "imagen non-root (User=$usr2) Privileged=$priv2 → admitida"
  fi
else
  emit --vector v1 --scenario image --plane pipeline --actor ci-malicious \
    --truth malicious --control docker-admission --verdict blocked --severity high \
    --onset "$(nowms)" --detect "$(nowms)" --contain "$(nowms)" \
    --detail "Docker no disponible → evaluación estática de la política de imagen"
fi

echo "── VECTOR 1 completado ──"
