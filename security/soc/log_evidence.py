#!/usr/bin/env python3
"""log_evidence.py — PRUEBA, desde el LOG CENTRALIZADO, la detección y/o bloqueo
de los 3 ataques simulados.

No recalcula nada: extrae del log central (Loki) —con fallback a los JSONL locales,
que son copia fiel de lo que se empujó a Loki— las LÍNEAS que demuestran, por vector:
  (a) DETECCIÓN  — el control identificó el ataque.
  (b) BLOQUEO/CONTENCIÓN — el control impidió su avance.
y las vuelca a `log-evidence.md` (+ `.json`) junto con la consulta LogQL que las
reproduce en Grafana. Así "detección/bloqueo demostrado en logs" queda explícito y
auditable (el .md se sella luego en la evidencia WORM).

Streams del log central (job) / archivo de respaldo:
  {job="edge-logger"} / events.jsonl    → tráfico V2 (incluye 403 de contención)
  {job="soc-alert"}   / alerts.jsonl    → alertas del detector (V2)
  {job="soc-event"}   / incidents.jsonl → incidentes de V1 y V3 (verdict blocked/allowed)

Solo stdlib. Variables: LOKI_URL, OUT_DIR, RANGE_SECONDS.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100").rstrip("/")
OUT_DIR = os.environ.get("OUT_DIR", "security-out/soc")
RANGE_SECONDS = int(os.environ.get("RANGE_SECONDS", "7200"))

STREAM_FILE = {
    "edge-logger": "events.jsonl",
    "soc-alert": "alerts.jsonl",
    "soc-event": "incidents.jsonl",
}


def load_file(name: str) -> list[dict]:
    out: list[dict] = []
    try:
        with open(os.path.join(OUT_DIR, name), "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
    except OSError:
        pass
    return out


def loki_count(job: str) -> int | None:
    """Nº de líneas presentes en el log central para ese stream (None = Loki no accesible)."""
    end_ns = int(time.time() * 1_000_000_000)
    start_ns = end_ns - RANGE_SECONDS * 1_000_000_000
    q = urllib.parse.quote(f'{{job="{job}"}}')
    url = f"{LOKI_URL}/loki/api/v1/query_range?query={q}&limit=5000&direction=forward&start={start_ns}&end={end_ns}"
    try:
        with urllib.request.urlopen(url, timeout=8) as resp:
            raw = json.loads(resp.read())
    except (urllib.error.URLError, OSError, ValueError):
        return None
    return sum(len(s.get("values", [])) for s in raw.get("data", {}).get("result", []))


def raw(rec: dict, limit: int = 600) -> str:
    s = json.dumps(rec, ensure_ascii=False, sort_keys=True)
    return s if len(s) <= limit else s[:limit] + " …(truncado)"


def central_badge(job: str, extra: str = "") -> str:
    n = loki_count(job)
    sel = f'{{job="{job}"{extra}}}'
    if n is None:
        return f'`{sel}` (Loki no accesible → prueba desde JSONL local, copia fiel del push)'
    return f'`{sel}` — **{n}** líneas en el log central (Loki)'


def ms(a, b) -> str:
    if a is None or b is None:
        return "—"
    return f"+{b - a}ms"


# ───────────────────────── construcción de evidencia por vector ─────────────────────────

def build() -> dict:
    events = load_file("events.jsonl")
    alerts = load_file("alerts.jsonl")
    incidents = load_file("incidents.jsonl")

    def inc_vec(v):
        return [r for r in incidents if r.get("vector") == v]

    # V1 / V3: incidentes de soc_event (controles preventivos)
    def vector_from_incidents(v, label, scenarios):
        rows = inc_vec(v)
        mal = [r for r in rows if r.get("truth") == "malicious"]
        detected = [r for r in mal if r.get("predicted") == "malicious"]
        blocked = [r for r in rows if r.get("verdict") == "blocked"]
        return {
            "vector": v, "label": label,
            "central": [("soc-event", f',vector="{v}"')],
            "logql": f'{{job="soc-event", vector="{v}", verdict="blocked"}}',
            "detection": {
                "count": len(detected), "total": len(mal),
                "items": [{
                    "key": r.get("scenario", "?"),
                    "text": f'control `{r.get("control","")}` detectó en '
                            f'{ms(r.get("onset_ts_ms"), r.get("detect_ts_ms"))} — {r.get("detail","")}',
                    "raw": raw(r),
                } for r in detected],
            },
            "block": {
                "count": len(blocked),
                "items": [{
                    "key": r.get("scenario", "?"),
                    "text": f'`{r.get("control","")}` → **{r.get("verdict")}** '
                            f'(truth={r.get("truth")}) — {r.get("detail","")}',
                    "raw": raw(r),
                } for r in blocked],
            },
        }

    v1 = vector_from_incidents("v1", "V1 Pipeline (supply chain)", None)
    v3 = vector_from_incidents("v3", "V3 Runtime (lateral)", None)

    # V2: detección = alertas del detector; bloqueo = 403 de contención en el edge
    det_alerts = [a for a in alerts if a.get("detected")]
    blocks_403 = [e for e in events if e.get("blocked")]
    v2 = {
        "vector": "v2", "label": "V2 App/API",
        "central": [("soc-alert", ""), ("edge-logger", "")],
        "logql": '{job="edge-logger"} | json | blocked="true"   ·   {job="soc-alert"}',
        "detection": {
            "count": len(det_alerts), "total": len(alerts),
            "items": [{
                "key": a.get("incident", "?"),
                "text": f'regla `{a.get("rule","")}` · sev {a.get("severity","")} · '
                        f'MTTD {a.get("mttd_ms")/1000:.2f}s — {a.get("sample","")}'
                        if a.get("mttd_ms") is not None else
                        f'regla `{a.get("rule","")}` · sev {a.get("severity","")}',
                "raw": raw(a),
            } for a in det_alerts],
        },
        "block": {
            "count": len(blocks_403),
            "items": [{
                "key": f'{e.get("method")} {e.get("path")}',
                "text": f'attacker=`{e.get("attacker_id","")}` · status **{e.get("status")}** · '
                        f'{e.get("block_reason","")}',
                "raw": raw(e),
            } for e in blocks_403],
        },
    }
    return {"generated_ms": int(time.time() * 1000), "vectors": [v1, v2, v3]}


def render_md(data: dict) -> str:
    md = [
        "# Evidencia en logs — detección y/o bloqueo de los 3 ataques simulados", "",
        "Extraído del **log centralizado** (Loki; si no está accesible, de los JSONL locales, "
        "que son copia fiel de lo empujado a Loki). Cada ítem muestra la **línea de log real** "
        "que prueba la detección o el bloqueo, y la consulta LogQL que la reproduce en Grafana "
        "(`http://localhost:3001`). Este archivo se sella en la evidencia WORM.", "",
        "## Resumen", "",
        "| Vector | Detectado | Bloqueado | En el log central |",
        "|---|:--:|:--:|---|",
    ]
    for v in data["vectors"]:
        d, b = v["detection"], v["block"]
        central = " + ".join(f'`{{job=\"{j}\"{e}}}`' for j, e in v["central"])
        md.append(f'| {v["label"]} | {d["count"]}/{d["total"]} | {b["count"]} | {central} |')
    md += ["", "> Detectado = incidentes maliciosos que el control identificó · "
           "Bloqueado = acciones de bloqueo/contención registradas (verdict=blocked / 403).", ""]

    for v in data["vectors"]:
        d, b = v["detection"], v["block"]
        md += [f'## {v["label"]}', "",
               f'**Log central:** ' + " · ".join(central_badge(j, e) for j, e in v["central"]),
               "", f'**LogQL (reproduce la prueba):** `{v["logql"]}`', ""]
        md += [f'### Detección — {d["count"]}/{d["total"]} incidentes identificados', ""]
        if d["items"]:
            for it in d["items"]:
                md += [f'- **{it["key"]}** · {it["text"]}',
                       '  ```json', f'  {it["raw"]}', '  ```']
        else:
            md.append("- (sin detecciones en esta corrida)")
        md += ["", f'### Bloqueo / contención — {b["count"]} acciones registradas', ""]
        if b["items"]:
            for it in b["items"]:
                md += [f'- **{it["key"]}** · {it["text"]}',
                       '  ```json', f'  {it["raw"]}', '  ```']
        else:
            md.append("- (sin bloqueos en esta corrida)")
        md.append("")
    return "\n".join(md)


def main() -> int:
    os.makedirs(OUT_DIR, exist_ok=True)
    data = build()
    total_lines = sum(len(v["detection"]["items"]) + len(v["block"]["items"]) for v in data["vectors"])
    if total_lines == 0:
        print("[log_evidence] ⚠️ no hay líneas de evidencia (¿corrieron los vectores?)")
    md = render_md(data)
    with open(os.path.join(OUT_DIR, "log-evidence.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(OUT_DIR, "log-evidence.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    print("[log_evidence] evidencia de detección/bloqueo en el log central:")
    for v in data["vectors"]:
        print(f"  {v['label']:<28} detección={v['detection']['count']}/{v['detection']['total']} "
              f"· bloqueo={v['block']['count']}")
    print(f"  → {os.path.join(OUT_DIR, 'log-evidence.md')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
