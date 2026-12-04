#!/usr/bin/env python3
"""IAST por correlación: cruza hallazgos SAST (SARIF) con la cobertura real en runtime.

Durante el entorno efímero, cada servicio Java corre con el agente JaCoCo mientras se
ejecutan las pruebas E2E y el escaneo DAST. Este script marca cada hallazgo SAST como:

  exercised        la línea vulnerable se ejecutó con tráfico real (E2E/DAST)
  method-reached   el método que la contiene se ejecutó (la línea exacta no)
  not-exercised    el código existe en el artefacto pero ningún flujo lo alcanzó
  not-instrumented el archivo no tiene clases en el artefacto (interfaz, record vacío…)
  no-runtime-data  servicio sin agente (p. ej. frontend JS)

security/gates/evaluate.py usa este estado para confirmar hallazgos de precisión media:
sólo bloquean si la ruta se ejercitó. Usa sólo la librería estándar.

Uso:
  correlate.py --sarif a.sarif b.sarif --jacoco payment-service=out/payment-service.xml ... --out correlation.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

SOURCE_ROOT = "src/main/java/"


def load_jacoco(path: Path) -> Dict[str, dict]:
    """{ 'com/bisapay/x/Foo.java': {'lines': {nr: covered}, 'methods': [(first_line, covered)]} }"""
    root = ET.parse(path).getroot()
    files: Dict[str, dict] = {}
    for pkg in root.iter("package"):
        pkg_name = pkg.get("name", "")
        for cls in pkg.findall("class"):
            source = cls.get("sourcefilename")
            if not source:
                continue
            entry = files.setdefault(f"{pkg_name}/{source}", {"lines": {}, "methods": []})
            for method in cls.findall("method"):
                if method.get("line") is None:
                    continue
                covered = any(c.get("type") == "INSTRUCTION" and int(c.get("covered", "0")) > 0
                              for c in method.findall("counter"))
                entry["methods"].append((int(method.get("line")), covered))
        for source_file in pkg.findall("sourcefile"):
            entry = files.setdefault(f"{pkg_name}/{source_file.get('name')}", {"lines": {}, "methods": []})
            for line in source_file.findall("line"):
                entry["lines"][int(line.get("nr"))] = int(line.get("ci", "0")) > 0
    for entry in files.values():
        entry["methods"].sort()
    return files


def status_for(uri: str, line: int, coverage: Dict[str, Dict[str, dict]]) -> str:
    service = uri.split("/", 1)[0]
    if service not in coverage:
        return "no-runtime-data"
    if SOURCE_ROOT not in uri:
        return "not-instrumented"
    rel = uri.split(SOURCE_ROOT, 1)[1]
    entry = coverage[service].get(rel)
    if entry is None:
        return "not-instrumented"
    if entry["lines"].get(line):
        return "exercised"
    # JaCoCo registra la primera línea ejecutable del método; se tolera 1 línea
    # para hallazgos reportados en la firma.
    enclosing = [covered for first, covered in entry["methods"] if first <= line + 1]
    if enclosing and enclosing[-1]:
        return "method-reached"
    return "not-exercised"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sarif", type=Path, nargs="+", required=True)
    ap.add_argument("--jacoco", nargs="*", default=[], help="servicio=ruta/al/jacoco.xml")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    coverage: Dict[str, Dict[str, dict]] = {}
    for spec in args.jacoco:
        service, _, xml_path = spec.partition("=")
        if Path(xml_path).exists():
            coverage[service] = load_jacoco(Path(xml_path))
        else:
            print(f"AVISO: sin cobertura para {service} ({xml_path})", file=sys.stderr)

    results: List[dict] = []
    for sarif_path in args.sarif:
        if not sarif_path.exists():
            continue
        data = json.loads(sarif_path.read_text())
        for run in data.get("runs", []):
            tool = run.get("tool", {}).get("driver", {}).get("name", "sarif")
            for res in run.get("results", []):
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                uri = loc.get("artifactLocation", {}).get("uri", "")
                line = int(loc.get("region", {}).get("startLine", 0) or 0)
                rule = res.get("ruleId") or (res.get("rule") or {}).get("id", "unknown")
                results.append({"tool": tool, "rule": rule, "uri": uri, "line": line,
                                "status": status_for(uri, line, coverage)})

    counts: Dict[str, int] = {}
    for item in results:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    covered_lines: Dict[str, Tuple[int, int]] = {}
    for service, files in coverage.items():
        lines = [c for f in files.values() for c in f["lines"].values()]
        covered_lines[service] = (sum(lines), len(lines))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "summary": counts,
        "runtime_line_coverage": {s: {"covered": c, "total": t} for s, (c, t) in covered_lines.items()},
        "findings": results,
    }, indent=2))

    md = ["## 🔬 IAST – correlación SAST × cobertura en runtime", "",
          "| Servicio | Líneas ejecutadas en E2E+DAST |", "|---|---:|"]
    for service, (c, t) in sorted(covered_lines.items()):
        md.append(f"| {service} | {c}/{t} ({(100 * c / t) if t else 0:.0f} %) |")
    md += ["", "| Estado del hallazgo SAST | Cantidad |", "|---|---:|"]
    md += [f"| {k} | {v} |" for k, v in sorted(counts.items())] or ["| (sin hallazgos SAST) | 0 |"]
    text = "\n".join(md) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
