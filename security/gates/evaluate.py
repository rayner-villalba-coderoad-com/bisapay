#!/usr/bin/env python3
"""Evaluador de gates de seguridad de BisaPay.

Normaliza los resultados de todos los analizadores a un modelo común, aplica
security/policy.yaml y security/exceptions.yaml, y decide:

  hard     → bloquea (exit 1)
  soft     → alerta + SLA de remediación
  excepted → cubierto por una excepción vigente y válida

Entradas soportadas:
  --sarif    SARIF 2.1.0 (CodeQL, Semgrep, gitleaks; ZAP también exporta SARIF pero se usa su JSON)
  --trivy    JSON de Trivy (vulnerabilidades del SBOM de cada imagen; nombre: trivy-<servicio>.json)
  --zap      JSON "traditional-json" de ZAP
  --iast     correlation.json de security/iast/correlate.py

Fail-closed: con --expect, si falta la salida de una categoría esperada, el gate falla.
Salidas: gate-result.json (auditable, se firma como attestation), summary.md y anotaciones de GitHub.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}  # menor = más severo
ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
ZAP_CONFIDENCE = {"0": "false-positive", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}
CONFIDENCE_RANK = {"false-positive": 0, "low": 1, "medium": 2, "high": 3, "confirmed": 4}
SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


@dataclass
class Finding:
    category: str          # secrets | sast | sca | dast
    tool: str
    rule: str
    severity: str
    title: str
    location: str
    line: int = 0
    precision: str = ""
    confirmed: bool = False
    confirmation: str = ""
    fix_available: Optional[bool] = None
    count: int = 1
    decision: str = ""
    reason: str = ""
    exception_id: str = ""
    sla_days: Optional[int] = None

    def key(self) -> Tuple[str, str, str, int]:
        return (self.tool, self.rule, self.location, self.line)


# ── Utilidades ──────────────────────────────────────────────────────────────────
def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def severity_from_score(score: Any) -> Optional[str]:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0:
        return "low"
    return "info"


def today() -> dt.date:
    override = os.environ.get("GATE_TODAY")  # sólo para tests reproducibles
    return dt.date.fromisoformat(override) if override else dt.date.today()


# ── Parsers ─────────────────────────────────────────────────────────────────────
def load_iast(paths: List[Path]) -> Dict[Tuple[str, str, str, int], str]:
    index: Dict[Tuple[str, str, str, int], str] = {}
    for path in paths:
        data = json.loads(path.read_text())
        for item in data.get("findings", []):
            index[(item["tool"], item["rule"], item["uri"], int(item["line"]))] = item["status"]
    return index


def load_sarif(path: Path, iast: Dict[Tuple[str, str, str, int], str]) -> List[Finding]:
    data = json.loads(path.read_text())
    findings: List[Finding] = []
    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool = driver.get("name", "sarif")
        rules: Dict[str, dict] = {}
        for component in [driver] + run.get("tool", {}).get("extensions", []):
            for rule in component.get("rules", []) or []:
                rules[rule["id"]] = rule
        is_secret = "gitleaks" in tool.lower()
        for res in run.get("results", []):
            # Hallazgos suprimidos en código (p. ej. alertas descartadas) o ya inexistentes.
            if res.get("suppressions") or res.get("baselineState") == "absent":
                continue
            rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id", "unknown")
            rule = rules.get(rule_id, {})
            props = rule.get("properties", {}) or {}
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level", "warning")
            severity = severity_from_score(props.get("security-severity")) or SARIF_LEVEL.get(level, "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "")
            line = int(loc.get("region", {}).get("startLine", 0) or 0)
            title = (res.get("message") or {}).get("text", "") or rule.get("shortDescription", {}).get("text", "")
            finding = Finding(
                category="secrets" if is_secret else "sast",
                tool=tool,
                rule=rule_id,
                severity="critical" if is_secret else severity,
                title=title.strip().splitlines()[0][:200] if title else rule_id,
                location=uri,
                line=line,
                precision=str(props.get("precision", "")),
            )
            if is_secret:
                finding.confirmed, finding.confirmation = True, "secreto en historial"
            else:
                status = iast.get((tool, rule_id, uri, line))
                if status:
                    finding.confirmation = f"IAST: {status}"
            findings.append(finding)
    return findings


def load_trivy(path: Path) -> List[Finding]:
    data = json.loads(path.read_text())
    service = path.stem[len("trivy-"):] if path.stem.startswith("trivy-") else path.stem
    seen = set()
    findings: List[Finding] = []
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            pkg = vuln.get("PkgName", "?")
            version = vuln.get("InstalledVersion", "?")
            location = f"{service}:{pkg}@{version}"
            key = (vuln.get("VulnerabilityID"), location)
            if key in seen:
                continue
            seen.add(key)
            severity = vuln.get("Severity", "UNKNOWN").lower()
            fixed = vuln.get("FixedVersion") or ""
            findings.append(Finding(
                category="sca",
                tool="trivy",
                rule=vuln.get("VulnerabilityID", "unknown"),
                severity=severity if severity in RANK else "medium",
                title=f"{pkg} {version} → {fixed or 'sin fix'}: {vuln.get('Title', '')}"[:200],
                location=location,
                fix_available=bool(fixed),
                confirmed=True,
                confirmation="presente en el SBOM de la imagen",
            ))
    return findings


def load_zap(path: Path) -> List[Finding]:
    data = json.loads(path.read_text())
    findings: List[Finding] = []
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            confidence = ZAP_CONFIDENCE.get(str(alert.get("confidence")), "low")
            if confidence == "false-positive":
                continue
            instances = alert.get("instances", []) or []
            first = instances[0] if instances else {}
            location = f"{first.get('method', '')} {first.get('uri', site.get('@name', ''))}".strip()
            findings.append(Finding(
                category="dast",
                tool="zap",
                rule=str(alert.get("pluginid", "unknown")),
                severity=ZAP_RISK.get(str(alert.get("riskcode")), "info"),
                title=str(alert.get("name") or alert.get("alert", ""))[:200],
                location=location,
                precision=confidence,
                count=max(1, len(instances)),
            ))
    return findings


# ── Excepciones ─────────────────────────────────────────────────────────────────
def _normalize_dates(node: Any) -> Any:
    """PyYAML convierte 2026-01-01 en date; el esquema exige string ISO."""
    if isinstance(node, dict):
        return {k: _normalize_dates(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_normalize_dates(v) for v in node]
    if isinstance(node, (dt.date, dt.datetime)):
        return node.isoformat()[:10]
    return node


def _resolve_ref(root: dict, ref: str) -> dict:
    node: Any = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def validate_schema(instance: Any, schema: dict, root: dict, path: str = "$") -> List[str]:
    """Validador mínimo del subconjunto de JSON Schema usado en exceptions.schema.json."""
    if "$ref" in schema:
        schema = _resolve_ref(root, schema["$ref"])
    errors: List[str] = []
    expected = schema.get("type")
    types = {"object": dict, "array": list, "string": str, "integer": int}
    if expected:
        ok = isinstance(instance, types[expected]) and not (expected == "integer" and isinstance(instance, bool))
        if not ok:
            return [f"{path}: se esperaba {expected}"]
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: valor '{instance}' no permitido (opciones: {schema['enum']})")
    if expected == "string":
        if len(instance) < schema.get("minLength", 0):
            errors.append(f"{path}: mínimo {schema['minLength']} caracteres")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: no cumple el patrón {schema['pattern']}")
        if schema.get("format") == "date":
            try:
                dt.date.fromisoformat(instance)
            except ValueError:
                errors.append(f"{path}: fecha inválida (usa AAAA-MM-DD)")
    if expected == "object":
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in instance:
                errors.append(f"{path}: falta el campo obligatorio '{name}'")
        if schema.get("additionalProperties") is False:
            for name in instance:
                if name not in props:
                    errors.append(f"{path}: campo no permitido '{name}'")
        for name, value in instance.items():
            if name in props:
                errors.extend(validate_schema(value, props[name], root, f"{path}.{name}"))
    if expected == "array":
        for i, item in enumerate(instance):
            errors.extend(validate_schema(item, schema.get("items", {}), root, f"{path}[{i}]"))
    return errors


def load_exceptions(path: Path, schema_path: Path, policy: dict) -> Tuple[List[dict], List[str], List[str]]:
    """Devuelve (excepciones vigentes, errores bloqueantes, avisos)."""
    raw = _normalize_dates(yaml.safe_load(path.read_text()) or {})
    schema = json.loads(schema_path.read_text())
    errors = validate_schema(raw, schema, schema)
    if errors:
        return [], errors, []
    rules = policy.get("exceptions", {})
    max_days = rules.get("max_duration_days", {})
    warn_days = int(rules.get("warn_before_expiry_days", 7))
    active: List[dict] = []
    warnings: List[str] = []
    seen_ids = set()
    now = today()
    for exc in raw.get("exceptions", []):
        eid = exc["id"]
        created = dt.date.fromisoformat(exc["created"])
        expires = dt.date.fromisoformat(exc["expires"])
        if eid in seen_ids:
            errors.append(f"{eid}: id duplicado")
        seen_ids.add(eid)
        if exc["owner"].lower() == exc["approved_by"].lower():
            errors.append(f"{eid}: owner y approved_by deben ser personas distintas")
        if created > now:
            errors.append(f"{eid}: 'created' está en el futuro")
        if expires <= created:
            errors.append(f"{eid}: 'expires' debe ser posterior a 'created'")
        limit = max_days.get(exc["severity"])
        if limit is not None and (expires - created).days > int(limit):
            errors.append(f"{eid}: duración {(expires - created).days} d supera el máximo de {limit} d para {exc['severity']}")
        if expires < now:
            warnings.append(f"{eid}: CADUCADA el {expires} → ya no se aplica; elimínala o renuévala con nueva aprobación")
            continue
        if (expires - now).days <= warn_days:
            warnings.append(f"{eid}: caduca el {expires} ({(expires - now).days} d) — owner {exc['owner']}")
        active.append(exc)
    return active, errors, warnings


def find_exception(finding: Finding, exceptions: List[dict]) -> Optional[dict]:
    for exc in exceptions:
        match = exc["match"]
        if match["category"] != finding.category:
            continue
        if not fnmatch.fnmatchcase(finding.rule, match["rule"]):
            continue
        if "location" in match and not fnmatch.fnmatchcase(finding.location, match["location"]):
            continue
        # La excepción debe declararse con severidad igual o mayor (evita "rebajar" hallazgos).
        if RANK[exc["severity"]] > RANK.get(finding.severity, 4):
            continue
        return exc
    return None


# ── Decisión ────────────────────────────────────────────────────────────────────
def decide(f: Finding, policy: dict) -> Tuple[str, str]:
    gates = policy["hard_gates"]
    if f.severity == "info":
        return "info", "informativo"
    if f.category == "secrets":
        return "hard", "secreto detectado: rotar la credencial y purgar el historial"
    if f.category == "sast":
        cfg = gates["sast"]
        if f.precision in cfg["confirmed_precisions"]:
            note = f"regla de precisión {f.precision}"
            f.confirmed, f.confirmation = True, f"{note}; {f.confirmation}" if f.confirmation else note
        elif f.confirmation.replace("IAST: ", "") in cfg["confirm_with_iast"]:
            f.confirmed = True
        if f.severity in cfg["block_severities"]:
            if f.confirmed:
                return "hard", f"SAST {f.severity} confirmado ({f.confirmation})"
            return "soft", f"SAST {f.severity} sin confirmar (precisión '{f.precision or 'n/d'}', no ejercitado en runtime): requiere triage"
        return "soft", f"SAST {f.severity}"
    if f.category == "sca":
        cfg = gates["sca"]
        if f.severity in cfg["block_severities"]:
            if f.fix_available or not cfg.get("require_fix_available", True):
                return "hard", f"dependencia {f.severity} con versión corregida disponible"
            return "soft", f"dependencia {f.severity} sin fix publicado: seguimiento por SLA"
        return "soft", f"dependencia {f.severity}"
    if f.category == "dast":
        cfg = gates["dast"]
        min_conf = CONFIDENCE_RANK[cfg["min_confidence"]]
        f.confirmed = CONFIDENCE_RANK.get(f.precision, 0) >= min_conf
        f.confirmation = f"confianza ZAP: {f.precision}"
        if f.severity in cfg["block_risks"] and f.confirmed:
            return "hard", f"DAST {f.severity} con confianza {f.precision}"
        return "soft", f"DAST {f.severity} (confianza {f.precision})"
    return "soft", "categoría desconocida"


def evaluate(findings: List[Finding], policy: dict, exceptions: List[dict]) -> List[Finding]:
    allow_secret_exc = policy["hard_gates"]["secrets"].get("allow_exceptions", False)
    sla = policy.get("sla_days", {})
    for f in findings:
        f.decision, f.reason = decide(f, policy)
        if f.decision == "info":
            continue
        f.sla_days = sla.get(f.severity)
        if f.category == "secrets" and not allow_secret_exc:
            continue
        exc = find_exception(f, exceptions)
        if exc:
            f.decision, f.exception_id = "excepted", exc["id"]
            f.reason = f"excepción {exc['id']} (owner {exc['owner']}, caduca {exc['expires']})"
    return findings


# ── Salidas ─────────────────────────────────────────────────────────────────────
def esc(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(result: dict, findings: List[Finding]) -> str:
    icon = "✅" if result["result"] == "pass" else "⛔"
    lines = [f"## {icon} Security gate ({result['stage']}): **{result['result'].upper()}**", ""]
    lines += ["| Categoría | Hard (bloquea) | Soft (SLA) | Exceptuados |", "|---|---:|---:|---:|"]
    for cat in ["secrets", "sast", "sca", "dast"]:
        c = result["summary"]["by_category"].get(cat, {})
        lines.append(f"| {cat} | {c.get('hard', 0)} | {c.get('soft', 0)} | {c.get('excepted', 0)} |")
    if result["missing_inputs"]:
        lines += ["", "### ⛔ Análisis esperados sin resultados (fail-closed)", ""]
        lines += [f"- `{m}`" for m in result["missing_inputs"]]
    if result["exception_errors"]:
        lines += ["", "### ⛔ Errores en security/exceptions.yaml", ""]
        lines += [f"- {e}" for e in result["exception_errors"]]
    hard = [f for f in findings if f.decision == "hard"]
    if hard:
        lines += ["", "### Hallazgos bloqueantes", "", "| Sev | Cat | Regla | Ubicación | Motivo |", "|---|---|---|---|---|"]
        for f in sorted(hard, key=lambda x: RANK[x.severity])[:50]:
            loc = f"{f.location}:{f.line}" if f.line else f.location
            lines.append(f"| {f.severity} | {f.category} | `{esc(f.rule)}` | `{esc(loc)}` | {esc(f.reason)} |")
    soft = [f for f in findings if f.decision == "soft"]
    if soft:
        lines += ["", "<details><summary>Hallazgos no bloqueantes (SLA de remediación)</summary>", "",
                  "| Sev | SLA | Cat | Regla | Ubicación | Nota |", "|---|---|---|---|---|---|"]
        for f in sorted(soft, key=lambda x: RANK[x.severity])[:100]:
            loc = f"{f.location}:{f.line}" if f.line else f.location
            lines.append(f"| {f.severity} | {f.sla_days} d | {f.category} | `{esc(f.rule)}` | `{esc(loc)}` | {esc(f.reason)} |")
        lines += ["", "</details>"]
    excepted = [f for f in findings if f.decision == "excepted"]
    if excepted:
        lines += ["", "### Hallazgos cubiertos por excepción", ""]
        lines += [f"- `{f.rule}` en `{f.location}` → {f.reason}" for f in excepted]
    if result["exception_warnings"]:
        lines += ["", "### ⚠️ Avisos de excepciones", ""]
        lines += [f"- {w}" for w in result["exception_warnings"]]
    return "\n".join(lines) + "\n"


def emit_annotations(result: dict, findings: List[Finding]) -> None:
    if not os.environ.get("GITHUB_ACTIONS"):
        return
    for msg in result["missing_inputs"] + result["exception_errors"]:
        print(f"::error title=Security gate::{msg}")
    for f in [x for x in findings if x.decision == "hard"][:30]:
        file_part = f"file={f.location},line={f.line}," if f.category in ("sast", "secrets") and f.line else ""
        print(f"::error {file_part}title={f.category.upper()} {f.severity}: {f.rule}::{f.reason}")
    for w in result["exception_warnings"]:
        print(f"::warning title=Excepción de seguridad::{w}")


def main(argv: Optional[List[str]] = None) -> int:
    here = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", type=Path, default=here / "policy.yaml")
    ap.add_argument("--exceptions", type=Path, default=here / "exceptions.yaml")
    ap.add_argument("--schema", type=Path, default=here / "exceptions.schema.json")
    ap.add_argument("--sarif", type=Path, nargs="*", default=[])
    ap.add_argument("--trivy", type=Path, nargs="*", default=[])
    ap.add_argument("--zap", type=Path, nargs="*", default=[])
    ap.add_argument("--iast", type=Path, nargs="*", default=[])
    ap.add_argument("--expect", default="", help="categorías obligatorias, p. ej. secrets,sast,sca,dast")
    ap.add_argument("--stage", default="release", help="pr | release (sólo informativo)")
    ap.add_argument("--out", type=Path, default=Path("security-out/gate"))
    ap.add_argument("--validate-exceptions-only", action="store_true")
    args = ap.parse_args(argv)

    policy = yaml.safe_load(args.policy.read_text())
    exceptions, exc_errors, exc_warnings = load_exceptions(args.exceptions, args.schema, policy)

    if args.validate_exceptions_only:
        for w in exc_warnings:
            print(f"AVISO: {w}")
        for e in exc_errors:
            print(f"ERROR: {e}")
        print(f"{len(exceptions)} excepción(es) vigente(s); {len(exc_errors)} error(es).")
        return 1 if exc_errors else 0

    iast = load_iast([p for p in args.iast if p.exists()])
    findings: List[Finding] = []
    inputs: List[dict] = []
    present = set()
    loaders = [("sarif", args.sarif, lambda p: load_sarif(p, iast)), ("trivy", args.trivy, load_trivy), ("zap", args.zap, load_zap)]
    for kind, paths, loader in loaders:
        for path in paths:
            if not path.exists():
                continue
            parsed = loader(path)
            findings.extend(parsed)
            inputs.append({"file": str(path), "kind": kind, "sha256": sha256_file(path), "findings": len(parsed)})
            if kind == "sarif":
                text = path.read_text()
                present.add("secrets" if "gitleaks" in text[:4000].lower() else "sast")
            else:
                present.add({"trivy": "sca", "zap": "dast"}[kind])

    # Deduplicar (p. ej. el mismo hallazgo reportado en dos runs).
    unique: Dict[Tuple[str, str, str, int], Finding] = {}
    for f in findings:
        unique.setdefault(f.key(), f)
    findings = evaluate(list(unique.values()), policy, exceptions)

    expected = [c.strip() for c in args.expect.split(",") if c.strip()]
    missing = [f"{c}: no se recibió ningún resultado" for c in expected if c not in present]

    by_cat: Dict[str, Dict[str, int]] = {}
    for f in findings:
        by_cat.setdefault(f.category, {}).setdefault(f.decision, 0)
        by_cat[f.category][f.decision] += 1
    hard = [f for f in findings if f.decision == "hard"]
    passed = not hard and not exc_errors and not missing
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    result = {
        "schema": "https://bisapay.dev/attestations/security-gate/v1",
        "result": "pass" if passed else "fail",
        "stage": args.stage,
        "repository": repo,
        "commit": os.environ.get("GITHUB_SHA", ""),
        "run_url": f"{server}/{repo}/actions/runs/{run_id}" if run_id else "",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "policy_sha256": sha256_file(args.policy),
        "exceptions_sha256": sha256_file(args.exceptions),
        "inputs": inputs,
        "missing_inputs": missing,
        "exception_errors": exc_errors,
        "exception_warnings": exc_warnings,
        "summary": {
            "hard": len(hard),
            "soft": sum(1 for f in findings if f.decision == "soft"),
            "excepted": sum(1 for f in findings if f.decision == "excepted"),
            "by_category": by_cat,
        },
        "hard_findings": [asdict(f) for f in hard],
        "excepted_findings": [asdict(f) for f in findings if f.decision == "excepted"],
        "soft_findings": [asdict(f) for f in findings if f.decision == "soft"],
    }

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "gate-result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    markdown = render_markdown(result, findings)
    (args.out / "summary.md").write_text(markdown)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(markdown)
    emit_annotations(result, findings)
    print(markdown)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
