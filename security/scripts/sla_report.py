#!/usr/bin/env python3
"""Soft gates: métricas y alertas de SLA sobre las alertas abiertas de code scanning.

Todas las herramientas (CodeQL, Semgrep, gitleaks, Trivy, ZAP) publican SARIF en code scanning,
que conserva la fecha de detección de cada alerta. Este script calcula:
  - alertas abiertas por severidad y herramienta
  - alertas que superan su SLA (security/policy.yaml → sla_days)
  - MTTR de las alertas corregidas en los últimos 90 días
Escribe security-out/sla/metrics.json + resumen en el job. No bloquea (exit 0) salvo error de uso.
Requiere GITHUB_TOKEN con security-events:read y GITHUB_REPOSITORY.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from statistics import median
from typing import Dict, List

import yaml

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low"}


def get_all(url: str, token: str) -> List[dict]:
    items: List[dict] = []
    while url:
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            items.extend(json.loads(resp.read()))
            match = re.search(r'<([^>]+)>;\s*rel="next"', resp.headers.get("Link", ""))
            url = match.group(1) if match else ""
    return items


def severity(alert: dict) -> str:
    rule = alert.get("rule", {})
    return rule.get("security_severity_level") or LEVEL_TO_SEV.get(rule.get("severity", ""), "low")


def parse_ts(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def main() -> int:
    token, repo = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_REPOSITORY")
    if not token or not repo:
        print("Uso: GITHUB_TOKEN=... GITHUB_REPOSITORY=owner/repo sla_report.py", file=sys.stderr)
        return 2
    policy = yaml.safe_load((Path(__file__).resolve().parent.parent / "policy.yaml").read_text())
    sla_days: Dict[str, int] = policy["sla_days"]
    now = dt.datetime.now(dt.timezone.utc)
    base = f"{API}/repos/{repo}/code-scanning/alerts?per_page=100"
    try:
        open_alerts = get_all(f"{base}&state=open", token)
        fixed = get_all(f"{base}&state=fixed", token)
    except urllib.error.HTTPError as err:
        print(f"::notice title=SLA::code scanning no disponible ({err.code}); ¿GHAS habilitado?")
        return 0

    by_sev: Dict[str, int] = {}
    by_tool: Dict[str, int] = {}
    breached: List[dict] = []
    for alert in open_alerts:
        sev = severity(alert)
        tool = alert.get("tool", {}).get("name", "?")
        by_sev[sev] = by_sev.get(sev, 0) + 1
        by_tool[tool] = by_tool.get(tool, 0) + 1
        age = (now - parse_ts(alert["created_at"])).days
        limit = sla_days.get(sev)
        if limit is not None and age > limit:
            breached.append({"number": alert["number"], "severity": sev, "tool": tool, "age_days": age,
                             "sla_days": limit, "rule": alert.get("rule", {}).get("id"), "url": alert.get("html_url")})

    recent = [a for a in fixed if a.get("fixed_at") and (now - parse_ts(a["fixed_at"])).days <= 90]
    mttr: Dict[str, float] = {}
    for sev in sla_days:
        durations = [(parse_ts(a["fixed_at"]) - parse_ts(a["created_at"])).days for a in recent if severity(a) == sev]
        if durations:
            mttr[sev] = median(durations)

    metrics = {"generated_at": now.isoformat(timespec="seconds"), "open_by_severity": by_sev,
               "open_by_tool": by_tool, "sla_breached": breached, "mttr_days_median_90d": mttr}
    out = Path("security-out/sla")
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2))

    md = ["## ⏱️ SLA de remediación (soft gates)", "", "| Severidad | Abiertas | SLA | MTTR 90 d (mediana) |", "|---|---:|---:|---:|"]
    for sev in ["critical", "high", "medium", "low"]:
        md.append(f"| {sev} | {by_sev.get(sev, 0)} | {sla_days.get(sev)} d | {mttr.get(sev, '–')} |")
    md += ["", f"**Fuera de SLA: {len(breached)}**", ""]
    md += [f"- [{b['severity']}] {b['tool']} `{b['rule']}` — {b['age_days']} d (SLA {b['sla_days']} d) {b['url']}"
           for b in sorted(breached, key=lambda x: -x["age_days"])[:50]]
    text = "\n".join(md) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(text)
    for b in breached[:20]:
        print(f"::warning title=SLA vencido ({b['severity']})::{b['tool']} {b['rule']} abierta hace {b['age_days']} d — {b['url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
