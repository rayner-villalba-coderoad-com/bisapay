# BisaPay SOC — Simulación de 3 VECTORES con detección, evidencia WORM y métricas

Arnés **autocontenido** que lanza ataques en **3 vectores** del kill-chain y demuestra el
ciclo SOC: **detección/bloqueo en log centralizado**, **evidencia inmutable (WORM/hashes)**
y **cálculo real** de **MTTD, MTTR, Dwell Time y FPR** — por vector y global.

> La app bisapay hoy no tiene auth, WAF, logging centralizado ni registro de ataques en
> runtime (el DevSecOps actual es build-time: SAST/DAST/SBOM/gates). Este arnés **añade**,
> de forma **aditiva** (no toca ningún servicio Java), la capa de detección/observabilidad.

## Los 3 vectores

| Vector | Escenarios | Control que detecta/bloquea | Tipo |
|---|---|---|---|
| **V1 Pipeline** (Supply Chain) | secreto en commit · dependencia con CVE crítico · imagen no firmada / root / `--privileged` | **gitleaks** (real) · **Trivy/gate-result.json** (datos reales del repo) · **docker inspect** (firma/root/privileged) | Preventivo |
| **V2 App / API** | SQLi · XSS · path-traversal · IDOR/BOLA + **auth-bypass** · **SSRF** · abuso volumétrico | **detector pasivo** sobre el log central (firmas + anomalía) + bloqueo de la app (422) y contención (403) | Detectivo |
| **V3 Runtime** (Lateral) | acceso no autorizado entre contenedores/pods · escalada de privilegios · config drift | **Kubernetes real** (kind): **NetworkPolicy**+Calico · **Pod Security Admission** · **Kyverno** — o fallback **Docker** (segmentación de red · `docker inspect` · baseline) | Preventivo |

Cada vector emite incidentes **maliciosos y benignos** al mismo log central (Loki) con el
esquema unificado, para poder calcular FPR. V1/V3 son controles **preventivos** (bloquean al
detectar → Dwell≈0); V2 es **detectivo** (tiene Dwell real) — el contraste es parte del valor.

## Ejecutar

```bash
bash security/soc/run-attack-sim.sh          # gateway real si está arriba; si no, mock
bash security/soc/run-attack-sim.sh --mock   # fuerza backend mock para V2
bash security/soc/run-attack-sim.sh --k8s    # fuerza Vector 3 en Kubernetes (kind)
bash security/soc/run-attack-sim.sh --no-k8s # fuerza Vector 3 en Docker
bash security/soc/run-attack-sim.sh --keep-stack   # deja Loki/Grafana (y el clúster kind) arriba
bash security/soc/run-attack-sim.sh --verify # re-verifica la evidencia WORM
```

Requisitos: `docker` (Loki/Grafana + V1-imagen + V3-runtime), `python3`, `curl`,
`shasum`/`sha256sum`. Opcional: `gitleaks`, `cosign` (si faltan, se degradan con fallback);
**`kind` + `kubectl`** para la variante **Kubernetes** del Vector 3 (Calico y Kyverno se
instalan solos, con versión pineada). Si `kind` no está, V3 usa Docker automáticamente.
Salidas bajo `security-out/soc/`. Dashboard: `http://localhost:3001`.

## Arquitectura

```
V1 (pipeline)  gitleaks/trivy/docker-inspect ─┐
V3 (runtime)   k8s:netpol/PSA/kyverno │ docker ┤ soc_event.py → incidents.jsonl ─┐
                                               │                                  ├→ Loki :3100 ← Grafana
V2 (app) vectorN ─curl→ edge_logger :8079 ─────┘ events.jsonl → detector.py ──────┘      │
                        (→ gateway :8080 / mock) alerts/detections                        │
                                                                     metrics.py · evidence.py (WORM)
```

## Esquema de evento unificado

`vector · scenario · plane · actor · truth(malicious|benign) · predicted · control ·
verdict(blocked|allowed|alerted) · severity · onset_ts_ms · detect_ts_ms · contain_ts_ms ·
detail · evidence_ref`. V1/V3 lo emiten con `soc_event.py`; V2 fluye por `edge_logger.py`.

## Componentes

| Archivo | Rol |
|---|---|
| `run-attack-sim.sh` | Orquestador: preflight → V1 → V2 → V3 → métricas → evidencia |
| `vectors/vector1_pipeline.sh` | V1: gitleaks · CVE (gate/Trivy reales) · imagen (docker) |
| `vectors/vector2_app.sh` | V2: ataques web/API vía edge_logger (reemplaza `attacks.sh`) |
| `vectors/vector3_k8s.sh` | V3 (preferido): lateral · priv-esc · drift en **Kubernetes real** (kind) |
| `vectors/vector3_runtime.sh` | V3 (fallback): lateral · priv-esc · drift, en docker real |
| `k8s/` | Manifiestos del V3-k8s: `kind-cluster.yaml`, namespaces (PSA), workloads, `NetworkPolicy`, `kyverno-policies.yaml` |
| `soc_event.py` | Emisor unificado de incidentes (V1/V3) → `incidents.jsonl` + Loki |
| `edge_logger.py` | Proxy pasivo de V2; contención (403) por blocklist |
| `detector.py` | Detección pasiva de V2 (firmas SQLi/XSS/SSRF + volumétrico/recon) |
| `metrics.py` | MTTD/MTTR/Dwell/FPR por vector y global |
| `log_evidence.py` | Prueba, **desde el log central**, la detección/bloqueo por vector → `log-evidence.md` |
| `evidence.py` | Hash-chain SHA-256 + manifest + WORM + `--verify` (sella también `log-evidence.md`) |
| `ssrf_sink.py` | Sink SSRF **sintético** (prueba de explotabilidad en docker) |
| `mock_backend.py` | Backend de respaldo del API de pagos |
| `runtime/` | `docker-compose.seg.yml` (topología segmentada), `baseline.json`, `drift_check.py` |
| `policies/image-policy.json` | Política de admisión de imagen (firmada/non-root/no-privileged) |

## Métricas (reales, por vector)

`MTTD = detect − onset` · `MTTR = contain − detect` · `Dwell = contain − onset` ·
`FPR = FP/(FP+TN)`. Objetivos de referencia: MTTD ≤ 30s, MTTR ≤ 120s, FPR ≤ 0.10.
Fuentes: `incidents.jsonl` (V1/V3) + `alerts.jsonl`/`events.jsonl` (V2) + `detections.json`
(FPR app). Reporte en `metrics-report.md`.

## Evidencia inmutable (WORM)

Hash-chain SHA-256 replicando `ledger-service` (genesis = 64 ceros,
`record_hash = SHA-256(prev_hash + canonical(record))`) sobre todos los eventos/incidentes/
alertas + resumen de métricas; `manifest.json` con SHA-256 de cada archivo; congelado con
`chmod 0444` + `chflags uchg` (macOS) / `chattr +i` (Linux); firma opcional `cosign`.

```bash
bash security/soc/run-attack-sim.sh --verify   # → PASS ✅
# editar una línea de security-out/soc/evidence-chain.jsonl y repetir → TAMPER DETECTED ❌
```

## Notas y fidelidad

- **Híbrido:** herramientas reales donde ya existen (gitleaks imagen pineada, datos Trivy/gate
  REALES del repo, docker inspect/segmentación reales); fallback scripted si una falta.
- **V3 en Kubernetes real:** con `kind` instalado, el Vector 3 corre sobre un clúster efímero con
  **Calico** (NetworkPolicy que SÍ se aplica — kindnet no la aplicaría), **Pod Security Admission**
  `restricted` (rechaza Pods privileged/root/hostPath en admisión) y **Kyverno** (rechaza el `env`
  del denylist de `runtime/baseline.json` = mismo baseline que la variante Docker). Mapeo de controles:
  lateral→NetworkPolicy · priv-esc→PSA · drift→Kyverno. Sin `kind`, V3 usa Docker (misma narrativa).
- **SSRF** y el objetivo `169.254.169.254` son **sintéticos** (la app real no tiene sink SSRF).
- **V1-CVE** usa `security-out/gate/gate-result.json` / `trivy-*.json` reales (sin fabricar hallazgos).
- Se omite Promtail: el `edge_logger` y `soc_event.py` hacen push directo a Loki (más robusto,
  funciona también con el mock). Imágenes demo (busybox/loki/grafana) por tag; en prod, pin por digest.
- Si el stack real bisapay no levanta, V2 usa el mock y V3 usa contenedores ligeros → siempre corre.
