#!/usr/bin/env python3
"""metrics.py — MTTD / MTTR / Dwell / FPR POR VECTOR y GLOBAL (reales).

Dos fuentes de verdad, mismo reloj (epoch-ms):
  - incidents.jsonl : incidentes de V1 (pipeline) y V3 (runtime), emitidos por
                      soc_event.py con onset/detect/contain + truth/predicted.
  - alerts.jsonl + events.jsonl : V2 (app) — onset/detect del detector y contain =
                      primer 403 de contención observado en el log del edge.
  - detections.json : V2 por-request → matriz de confusión / FPR de la app.

Fórmulas:  MTTD = media(detect−onset) · MTTR = media(contain−detect) ·
           Dwell = media(contain−onset) · FPR = FP/(FP+TN).
Narrativa esperada: V1/V3 son controles preventivos (Dwell≈0, bloqueo al detectar);
V2 es detectivo (Dwell>0). Salida: metrics-report.json + .md. Solo stdlib.
"""
from __future__ import annotations

import json
import os
import sys
import time
from statistics import mean

OUT_DIR = os.environ.get("OUT_DIR", "security-out/soc")
EDGE_LOG_FILE = os.environ.get("EDGE_LOG_FILE", os.path.join(OUT_DIR, "events.jsonl"))
TARGET_MTTD_S = float(os.environ.get("TARGET_MTTD_S", "30"))
TARGET_MTTR_S = float(os.environ.get("TARGET_MTTR_S", "120"))
TARGET_FPR = float(os.environ.get("TARGET_FPR", "0.10"))
VECTOR_NAME = {"v1": "V1 Pipeline", "v2": "V2 App/API", "v3": "V3 Runtime"}


def load_jsonl(path: str) -> list[dict]:
    out = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    except OSError:
        pass
    return out


def ms(x):
    return None if x is None else round(x / 1000.0, 3)


def build_incidents() -> list[dict]:
    """Lista unificada de incidentes (una fila por incidente) con vector y timings."""
    incidents = []

    # ── V1 / V3 desde incidents.jsonl ──
    for r in load_jsonl(os.path.join(OUT_DIR, "incidents.jsonl")):
        onset, detect, contain = r.get("onset_ts_ms"), r.get("detect_ts_ms"), r.get("contain_ts_ms")
        detected = r.get("predicted") == "malicious"
        incidents.append({
            "vector": r.get("vector"), "name": r.get("scenario"), "actor": r.get("actor"),
            "truth": r.get("truth"), "predicted": r.get("predicted"),
            "detected": detected, "severity": r.get("severity"), "control": r.get("control"),
            "verdict": r.get("verdict"), "onset": onset, "detect": detect, "contain": contain,
            "mttd": (detect - onset) if (detected and detect and onset) else None,
            "mttr": (contain - detect) if (detect and contain) else None,
            "dwell": (contain - onset) if (contain and onset) else None,
            "detail": r.get("detail", ""),
        })

    # ── V2 desde alerts.jsonl (+ contain = primer 403 en events.jsonl) ──
    events = load_jsonl(EDGE_LOG_FILE)
    contain_by_attacker = {}
    for ev in sorted(events, key=lambda e: e.get("ts_ms", 0)):
        if ev.get("blocked") and ev.get("attacker_id"):
            contain_by_attacker.setdefault(ev["attacker_id"], ev["ts_ms"])
    for a in load_jsonl(os.path.join(OUT_DIR, "alerts.jsonl")):
        onset, detect = a.get("onset_ts_ms"), a.get("detect_ts_ms")
        contain = contain_by_attacker.get(a.get("attacker_id"))
        detected = bool(a.get("detected"))
        incidents.append({
            "vector": "v2", "name": a.get("incident"), "actor": a.get("attacker_id"),
            "truth": "malicious", "predicted": "malicious" if detected else "benign",
            "detected": detected, "severity": a.get("severity"), "control": "detector",
            "verdict": "blocked" if contain else ("alerted" if detected else "allowed"),
            "onset": onset, "detect": detect, "contain": contain,
            "mttd": (detect - onset) if (detected and detect and onset) else None,
            "mttr": (contain - detect) if (detected and detect and contain) else None,
            "dwell": (contain - onset) if (contain and onset) else None,
            "detail": a.get("rule", ""),
        })
    return incidents


def confusion_from_detections() -> dict:
    """V2 por-request (tráfico app benigno vs malicioso)."""
    try:
        with open(os.path.join(OUT_DIR, "detections.json"), "r", encoding="utf-8") as fh:
            dets = json.load(fh).get("detections", [])
    except (OSError, ValueError):
        return {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "fp_samples": []}
    tp = fp = tn = fn = 0
    fp_samples = []
    for d in dets:
        t, p = d.get("truth"), d.get("predicted")
        if t not in ("malicious", "benign"):
            continue
        if t == "malicious" and p == "malicious":
            tp += 1
        elif t == "benign" and p == "malicious":
            fp += 1
            fp_samples.append(f"{d.get('method')} {d.get('path')}?{d.get('query','')}".strip())
        elif t == "benign" and p == "benign":
            tn += 1
        else:
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "fp_samples": fp_samples[:10]}


def confusion_from_incidents(rows: list[dict]) -> dict:
    tp = fp = tn = fn = 0
    fp_samples = []
    for r in rows:
        t, p = r.get("truth"), r.get("predicted")
        if t == "malicious" and p == "malicious":
            tp += 1
        elif t == "benign" and p == "malicious":
            fp += 1
            fp_samples.append(f"{r.get('name')}/{r.get('actor')}")
        elif t == "benign" and p == "benign":
            tn += 1
        elif t == "malicious":
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "fp_samples": fp_samples[:10]}


def fpr(cm):
    return round(cm["fp"] / (cm["fp"] + cm["tn"]), 4) if (cm["fp"] + cm["tn"]) else 0.0


def agg_timings(rows):
    mttd = [r["mttd"] for r in rows if r["mttd"] is not None]
    mttr = [r["mttr"] for r in rows if r["mttr"] is not None]
    dwell = [r["dwell"] for r in rows if r["dwell"] is not None]
    return (round(mean(mttd) / 1000, 3) if mttd else None,
            round(mean(mttr) / 1000, 3) if mttr else None,
            round(mean(dwell) / 1000, 3) if dwell else None)


def main() -> int:
    incidents = build_incidents()
    if not incidents:
        print("[metrics] ERROR: no hay incidentes (¿corrieron los vectores?).", file=sys.stderr)
        return 1

    per_vector = {}
    for v in ("v1", "v2", "v3"):
        rows = [r for r in incidents if r["vector"] == v]
        mal = [r for r in rows if r["truth"] == "malicious"]
        mttd, mttr, dwell = agg_timings(mal)
        cm = confusion_from_detections() if v == "v2" else confusion_from_incidents(rows)
        detected = sum(1 for r in mal if r["detected"])
        per_vector[v] = {
            "incidents": len(rows), "malicious": len(mal), "detected": detected,
            "detection_rate": round(detected / len(mal), 4) if mal else None,
            "mttd_s": mttd, "mttr_s": mttr, "dwell_s": dwell,
            "confusion": cm, "fpr": fpr(cm),
        }

    all_mal = [r for r in incidents if r["truth"] == "malicious"]
    g_mttd, g_mttr, g_dwell = agg_timings(all_mal)
    g_cm = {k: sum(per_vector[v]["confusion"].get(k, 0) for v in per_vector)
            for k in ("tp", "fp", "tn", "fn")}
    g_detected = sum(1 for r in all_mal if r["detected"])

    report = {
        "generated_ms": int(time.time() * 1000),
        "targets": {"mttd_s": TARGET_MTTD_S, "mttr_s": TARGET_MTTR_S, "fpr": TARGET_FPR},
        "global": {"incidents": len(incidents), "malicious": len(all_mal),
                   "detected": g_detected,
                   "detection_rate": round(g_detected / len(all_mal), 4) if all_mal else None,
                   "mttd_s": g_mttd, "mttr_s": g_mttr, "dwell_s": g_dwell,
                   "confusion": g_cm, "fpr": fpr(g_cm)},
        "per_vector": per_vector,
        "incidents": incidents,
    }
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "metrics-report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    def fv(x):
        return "—" if x is None else x

    g = report["global"]
    md = [
        "# 🛡️ Reporte SOC — 3 vectores (BisaPay)", "",
        f"Incidentes: **{g['incidents']}** · Maliciosos: **{g['malicious']}** · "
        f"Detectados: **{g['detected']}** · Tasa de detección: "
        f"**{(g['detection_rate'] or 0)*100:.0f}%**", "",
        "## Métricas por vector (reales, de esta corrida)", "",
        "| Vector | Detección | MTTD (s) | MTTR (s) | Dwell (s) | FPR |",
        "|---|:--:|---:|---:|---:|---:|",
    ]
    for v in ("v1", "v2", "v3"):
        pv = per_vector[v]
        dr = f"{int((pv['detection_rate'] or 0)*100)}% ({pv['detected']}/{pv['malicious']})"
        md.append(f"| {VECTOR_NAME[v]} | {dr} | {fv(pv['mttd_s'])} | {fv(pv['mttr_s'])} "
                  f"| {fv(pv['dwell_s'])} | {pv['fpr']} |")
    md.append(f"| **GLOBAL** | **{int((g['detection_rate'] or 0)*100)}% "
              f"({g['detected']}/{g['malicious']})** | **{fv(g['mttd_s'])}** "
              f"| **{fv(g['mttr_s'])}** | **{fv(g['dwell_s'])}** | **{report['global']['fpr']}** |")
    md += ["", f"> Objetivos: MTTD ≤ {TARGET_MTTD_S}s · MTTR ≤ {TARGET_MTTR_S}s · FPR ≤ {TARGET_FPR}. "
           "V1/V3 son preventivos (Dwell≈0); V2 es detectivo (Dwell>0).", ""]

    md += ["## Matriz de confusión", "",
           "| Vector | TP | FP | TN | FN | FPR |", "|---|---:|---:|---:|---:|---:|"]
    for v in ("v1", "v2", "v3"):
        c = per_vector[v]["confusion"]
        md.append(f"| {VECTOR_NAME[v]} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} | {per_vector[v]['fpr']} |")
    md.append(f"| **GLOBAL** | {g_cm['tp']} | {g_cm['fp']} | {g_cm['tn']} | {g_cm['fn']} | {report['global']['fpr']} |")

    md += ["", "## Detalle por incidente", "",
           "| Vector | Escenario | Actor | Verdad | Det | Verdict | MTTD | MTTR | Dwell |",
           "|---|---|---|:--:|:--:|---|---:|---:|---:|"]
    for r in incidents:
        md.append(f"| {r['vector']} | {r['name']} | `{r['actor']}` | {r['truth']} | "
                  f"{'✅' if r['detected'] else '❌'} | {r['verdict']} | "
                  f"{fv(ms(r['mttd']))} | {fv(ms(r['mttr']))} | {fv(ms(r['dwell']))} |")
    md += ["", "> MTTD = detección−inicio · MTTR = contención−detección · Dwell = contención−inicio · FPR = FP/(FP+TN).", ""]

    text = "\n".join(md)
    with open(os.path.join(OUT_DIR, "metrics-report.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
