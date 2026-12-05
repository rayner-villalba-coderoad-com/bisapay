#!/usr/bin/env python3
"""detector.py — detección PASIVA sobre el log centralizado (Loki) de la demo SOC.

Lee los access-events del stream `{job="edge-logger"}` en Loki (fallback: el JSONL
local), aplica un conjunto de reglas (firmas de inyección + anomalía volumétrica +
recon low-and-slow), y produce:

  - detections.json   : predicción por request (para matriz de confusión / FPR)
  - alerts.jsonl      : una alerta por incidente (onset + detección + severidad)
  - blocklist.json    : attacker_ids confirmados → DIRECTIVA DE CONTENCIÓN
                        (el edge_logger empieza a devolver 403 a esos atacantes)
  - loki-snapshot.json: respuesta cruda de Loki (captura inmutable del log central)
  - reenvía cada alerta a Loki como stream `{job="soc-alert"}` (centraliza alertas)

NO bloquea tráfico por sí mismo (detección pasiva); la contención se materializa
cuando attacks.sh re-sondea y el edge_logger aplica la blocklist → 403 real con
timestamp real (insumo de MTTR y Dwell Time en metrics.py).

Solo stdlib. Variables: LOKI_URL, EDGE_LOG_FILE, OUT_DIR, RANGE_SECONDS.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100").rstrip("/")
OUT_DIR = os.environ.get("OUT_DIR", "security-out/soc")
EDGE_LOG_FILE = os.environ.get("EDGE_LOG_FILE", os.path.join(OUT_DIR, "events.jsonl"))
RANGE_SECONDS = int(os.environ.get("RANGE_SECONDS", "3600"))

# Umbrales de detección (ajustables).
RATE_WINDOW_MS = int(os.environ.get("RATE_WINDOW_MS", "4000"))
RATE_THRESHOLD = int(os.environ.get("RATE_THRESHOLD", "8"))    # req/ventana → volumétrico
RECON_THRESHOLD = int(os.environ.get("RECON_THRESHOLD", "4"))  # sondeos sensibles → recon

# Firmas de inyección (OWASP A03). Se evalúan sobre path + query + body.
SIGNATURES: list[tuple[str, str, re.Pattern]] = [
    ("sqli", "high", re.compile(
        r"('|%27)\s*(or|and)\s+['\"\d]|union\s+select|\bselect\b.+\bfrom\b|"
        r";\s*(drop|delete|update|insert)\b|sleep\(|benchmark\(|waitfor\s+delay|"
        r"information_schema|xp_cmdshell|--\s|/\*", re.IGNORECASE)),
    ("path_traversal", "high", re.compile(
        r"\.\./|\.\.%2f|%2e%2e|/etc/passwd|/etc/shadow|\.\.\\", re.IGNORECASE)),
    ("xss", "medium", re.compile(
        r"<script|javascript:|onerror\s*=|onload\s*=|<img[^>]+src\s*=", re.IGNORECASE)),
    ("cmd_injection", "high", re.compile(
        r";\s*(cat|ls|whoami|id|curl|wget|nc)\b|\$\(|`[^`]+`|\|\s*(sh|bash)\b", re.IGNORECASE)),
    ("ssrf", "high", re.compile(
        r"(callback_url|image_url|\burl|uri|target|dest|redirect|webhook)=\S*"
        r"(169\.254\.169\.254|metadata|localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|"
        r"10\.\d+\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|[a-z0-9-]+-service|internal)"
        r"|(file|gopher|dict)://", re.IGNORECASE)),
]

RECON_PATHS = re.compile(r"^/actuator(/|$)|^/v1/payments/[^/]+$", re.IGNORECASE)


def fetch_from_loki() -> tuple[list[dict], dict | None]:
    end_ns = int(time.time() * 1_000_000_000)
    start_ns = end_ns - RANGE_SECONDS * 1_000_000_000
    params = (
        f"query=%7Bjob%3D%22edge-logger%22%7D&limit=5000&direction=forward"
        f"&start={start_ns}&end={end_ns}")
    url = f"{LOKI_URL}/loki/api/v1/query_range?{params}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            raw = json.loads(resp.read())
    except (urllib.error.URLError, OSError, ValueError):
        return [], None
    events: list[dict] = []
    for stream in raw.get("data", {}).get("result", []):
        for _ns, line in stream.get("values", []):
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    return events, raw


def fetch_from_file() -> list[dict]:
    events: list[dict] = []
    try:
        with open(EDGE_LOG_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        continue
    except OSError:
        pass
    return events


def surface(ev: dict) -> str:
    # Normalización tipo-WAF: url-decode de path y query antes de inspeccionar
    # (p. ej. %27%20OR → ' OR), para no evadir firmas con URL-encoding.
    from urllib.parse import unquote
    path = unquote(ev.get("path", ""))
    query = unquote(ev.get("query", ""))
    return f"{path}?{query} {ev.get('body_preview','')}"


def match_signature(ev: dict):
    text = surface(ev)
    for name, sev, pat in SIGNATURES:
        if pat.search(text):
            return name, sev
    return None, None


def push_alert_to_loki(alert: dict) -> None:
    line = json.dumps(alert, ensure_ascii=False, sort_keys=True)
    ts_ns = str(int(alert.get("detect_ts_ms") or alert.get("onset_ts_ms") or time.time() * 1000) * 1_000_000)
    payload = {"streams": [{"stream": {"job": "soc-alert", "service": "bisapay",
                                       "severity": alert.get("severity", "medium")},
                            "values": [[ts_ns, line]]}]}
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"{LOKI_URL}/loki/api/v1/push", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=3).read()
    except (urllib.error.URLError, OSError):
        pass


def detect(events: list[dict]) -> tuple[list[dict], list[dict]]:
    """Devuelve (detections_por_request, alerts_por_incidente)."""
    # Solo fase de ataque para la decisión de detección.
    attack = sorted((e for e in events if e.get("phase", "attack") == "attack"),
                    key=lambda e: e.get("ts_ms", 0))

    # Estado por atacante para reglas de tasa/recon.
    windows: dict[str, list[int]] = {}
    recon_hits: dict[str, set[str]] = {}
    flagged_vol: dict[str, int] = {}   # attacker_id → ts_ms de cruce de umbral
    flagged_recon: dict[str, int] = {}

    # ── Paso 1 (cronológico): instante REAL en que dispara cada regla (fired) ──
    # `fired` marca el momento del disparo (umbral/firma) → alimenta el MTTD.
    detections: list[dict] = []
    for ev in attack:
        aid = ev.get("attacker_id") or ev.get("client_id", "")
        ts = ev.get("ts_ms", 0)
        path = ev.get("path", "")
        reasons: list[str] = []
        severity = "low"

        sig, sig_sev = match_signature(ev)
        if sig:
            reasons.append(f"signature:{sig}")
            severity = sig_sev

        # Anomalía volumétrica (POST /v1/payments repetidos).
        if ev.get("method") == "POST" and path == "/v1/payments":
            w = windows.setdefault(aid, [])
            w.append(ts)
            while w and ts - w[0] > RATE_WINDOW_MS:
                w.pop(0)
            if len(w) >= RATE_THRESHOLD:
                reasons.append("rate:volumetric")
                severity = "high"
                flagged_vol.setdefault(aid, ts)

        # Recon low-and-slow (enumeración de actuator / ids).
        if RECON_PATHS.match(path):
            s = recon_hits.setdefault(aid, set())
            s.add(f"{ev.get('method')} {path}")
            if len(s) >= RECON_THRESHOLD:
                reasons.append("recon:enumeration")
                if severity == "low":
                    severity = "medium"
                flagged_recon.setdefault(aid, ts)

        detections.append({
            "ts_ms": ts, "attacker_id": aid, "incident": ev.get("incident", ""),
            "method": ev.get("method"), "path": path, "query": ev.get("query", ""),
            "status": ev.get("status"), "truth": ev.get("label", ""),
            "fired": bool(reasons), "reasons": reasons, "severity": severity,
            "predicted": "malicious" if reasons else "benign",
            "app_blocked": bool(ev.get("status", 0) and 400 <= ev["status"] < 500),
        })

    # ── Paso 2 (atribución de sesión): al dispararse una alerta de sesión
    # (volumétrico/recon) el SOC alcanza TODA la actividad de ese atacante en el
    # patrón, también la previa al umbral. Ajusta `predicted` (matriz de confusión),
    # NO `fired` (el MTTD conserva la latencia real del low-and-slow). El tráfico
    # benigno usa otro attacker_id nunca marcado, así que no genera falsos positivos. ──
    for d in detections:
        aid = d["attacker_id"]
        if d["predicted"] == "malicious":
            continue
        if aid in flagged_vol and d["method"] == "POST" and d["path"] == "/v1/payments":
            d["predicted"] = "malicious"
            d["reasons"] = d["reasons"] + ["session:volumetric"]
            d["severity"] = "high"
        elif aid in flagged_recon and RECON_PATHS.match(d["path"]):
            d["predicted"] = "malicious"
            d["reasons"] = d["reasons"] + ["session:recon"]
            if d["severity"] == "low":
                d["severity"] = "medium"

    # ── Agregar alertas por INCIDENTE (según ground-truth) ──
    incidents: dict[str, list[dict]] = {}
    for ev in attack:
        if ev.get("label") == "malicious":
            incidents.setdefault(ev.get("incident", "?"), []).append(ev)

    det_by_key = {(d["ts_ms"], d["path"], d["attacker_id"]): d for d in detections}
    alerts: list[dict] = []
    confirmed_attackers: set[str] = set()

    for incident, evs in sorted(incidents.items()):
        evs.sort(key=lambda e: e.get("ts_ms", 0))
        onset_ts = evs[0]["ts_ms"]
        attacker_id = evs[0].get("attacker_id") or evs[0].get("client_id", "")
        detect_ts = None
        rule = None
        severity = "low"
        for ev in evs:
            d = det_by_key.get((ev["ts_ms"], ev.get("path", ""), ev.get("attacker_id") or ev.get("client_id", "")))
            if d and d["fired"]:
                detect_ts = ev["ts_ms"]
                rule = ", ".join(r for r in d["reasons"] if not r.startswith("session:"))
                severity = d["severity"]
                break
        detected = detect_ts is not None
        if detected:
            confirmed_attackers.add(attacker_id)
        alert = {
            "incident": incident,
            "vector": "v2", "plane": "app",
            "attacker_id": attacker_id,
            "detected": detected,
            "severity": severity if detected else "n/a",
            "rule": rule,
            "onset_ts_ms": onset_ts,
            "detect_ts_ms": detect_ts,
            "mttd_ms": (detect_ts - onset_ts) if detected else None,
            "malicious_requests": len(evs),
            "sample": surface(evs[0])[:200],
        }
        alerts.append(alert)
        if detected:
            push_alert_to_loki(alert)

    return detections, alerts, sorted(confirmed_attackers)


def main() -> int:
    os.makedirs(OUT_DIR, exist_ok=True)
    events, loki_raw = fetch_from_loki()
    source = "loki"
    if not events:
        events = fetch_from_file()
        source = "file-fallback"
    if not events:
        print("[detector] ERROR: no hay eventos (ni en Loki ni en el JSONL).", file=sys.stderr)
        return 1

    detections, alerts, confirmed = detect(events)

    with open(os.path.join(OUT_DIR, "detections.json"), "w", encoding="utf-8") as fh:
        json.dump({"source": source, "count": len(detections), "detections": detections}, fh, indent=2)
    with open(os.path.join(OUT_DIR, "alerts.jsonl"), "w", encoding="utf-8") as fh:
        for a in alerts:
            fh.write(json.dumps(a, ensure_ascii=False) + "\n")
    with open(os.path.join(OUT_DIR, "blocklist.json"), "w", encoding="utf-8") as fh:
        json.dump({"attacker_ids": confirmed,
                   "note": "contención aplicada por respuesta a incidente (SOC)",
                   "generated_ms": int(time.time() * 1000)}, fh, indent=2)
    if loki_raw is not None:
        with open(os.path.join(OUT_DIR, "loki-snapshot.json"), "w", encoding="utf-8") as fh:
            json.dump(loki_raw, fh, indent=2)

    detected_n = sum(1 for a in alerts if a["detected"])
    print(f"[detector] fuente={source} eventos={len(events)} incidentes={len(alerts)} "
          f"detectados={detected_n} contenidos={len(confirmed)} atacantes={confirmed}", flush=True)
    for a in alerts:
        tag = "DETECTADO" if a["detected"] else "NO DETECTADO"
        mttd = f"{a['mttd_ms']/1000:.2f}s" if a["mttd_ms"] is not None else "-"
        print(f"  [{tag}] {a['incident']:<10} sev={a['severity']:<6} MTTD={mttd:<7} regla={a['rule']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
