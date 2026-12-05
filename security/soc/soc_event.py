#!/usr/bin/env python3
"""soc_event.py — emisor UNIFICADO de incidentes SOC para los 3 vectores.

Los vectores 1 (pipeline) y 3 (runtime) no son requests HTTP, así que no pasan por
el edge_logger. Este módulo es su puente al mismo log central: escribe una línea de
incidente en `incidents.jsonl` y hace push a Loki (`{job="soc-event"}`), con el mismo
esquema que luego consume metrics.py.

Esquema de incidente (una decisión de control):
  vector (v1|v2|v3) · scenario · plane (pipeline|app|runtime) · actor
  truth (malicious|benign) · predicted (malicious|benign) · control · verdict (blocked|allowed|alerted)
  severity · onset_ts_ms · detect_ts_ms · contain_ts_ms · detail · evidence_ref · phase

Uso CLI:
  soc_event.py --vector v1 --scenario secret --plane pipeline --actor dev-x \
      --truth malicious --control gitleaks --verdict blocked --severity critical \
      --onset 1733.. --detect 1733.. --contain 1733.. --detail "..." --evidence-ref sha256:..
Si faltan timestamps se usan los actuales. `predicted` se infiere (malicious si hay detect).
También importable: append_incident(rec), push_to_loki(rec).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

OUT_DIR = os.environ.get("OUT_DIR", "security-out/soc")
LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100").rstrip("/")
INCIDENTS_FILE = os.path.join(OUT_DIR, "incidents.jsonl")


def now_ms() -> int:
    return int(time.time() * 1000)


def push_to_loki(rec: dict) -> None:
    line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
    ts = rec.get("detect_ts_ms") or rec.get("onset_ts_ms") or now_ms()
    payload = {"streams": [{
        "stream": {"job": "soc-event", "vector": rec.get("vector", "?"),
                   "plane": rec.get("plane", "?"), "verdict": rec.get("verdict", "?"),
                   "severity": rec.get("severity", "info")},
        "values": [[str(int(ts) * 1_000_000), line]]}]}
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"{LOKI_URL}/loki/api/v1/push", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=3).read()
    except (urllib.error.URLError, OSError):
        pass


def append_incident(rec: dict) -> dict:
    """Normaliza, escribe en incidents.jsonl y hace push a Loki. Devuelve el registro."""
    rec.setdefault("onset_ts_ms", now_ms())
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    # predicted: si el control detectó (detect_ts) → malicious; si no, benign.
    if "predicted" not in rec:
        rec["predicted"] = "malicious" if rec.get("detect_ts_ms") else "benign"
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(INCIDENTS_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    push_to_loki(rec)
    tag = {"blocked": "⛔", "alerted": "🚨", "allowed": "✅"}.get(rec.get("verdict"), "·")
    print(f"  {tag} [{rec['vector']}/{rec['scenario']}] {rec.get('control','')}"
          f" → {rec.get('verdict')} (truth={rec.get('truth')}, sev={rec.get('severity')})",
          flush=True)
    return rec


def _parse_ts(val, default=None):
    if val in (None, "", "now"):
        return default
    return int(val)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Emite un incidente SOC unificado.")
    p.add_argument("--vector", required=True, choices=["v1", "v2", "v3"])
    p.add_argument("--scenario", required=True)
    p.add_argument("--plane", required=True, choices=["pipeline", "app", "runtime"])
    p.add_argument("--actor", default="unknown")
    p.add_argument("--truth", default="malicious", choices=["malicious", "benign"])
    p.add_argument("--predicted", choices=["malicious", "benign"])
    p.add_argument("--control", default="")
    p.add_argument("--verdict", default="alerted", choices=["blocked", "allowed", "alerted"])
    p.add_argument("--severity", default="medium")
    p.add_argument("--onset")
    p.add_argument("--detect")
    p.add_argument("--contain")
    p.add_argument("--detail", default="")
    p.add_argument("--evidence-ref", dest="evidence_ref", default="")
    p.add_argument("--phase", default="attack")
    a = p.parse_args(argv)

    now = now_ms()
    rec = {
        "vector": a.vector, "scenario": a.scenario, "plane": a.plane, "actor": a.actor,
        "truth": a.truth, "control": a.control, "verdict": a.verdict, "severity": a.severity,
        "onset_ts_ms": _parse_ts(a.onset, now),
        "detect_ts_ms": _parse_ts(a.detect, None),
        "contain_ts_ms": _parse_ts(a.contain, None),
        "detail": a.detail, "evidence_ref": a.evidence_ref, "phase": a.phase,
    }
    if a.predicted:
        rec["predicted"] = a.predicted
    append_incident(rec)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
