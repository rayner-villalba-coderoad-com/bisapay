"""Tests del evaluador de gates: python -m unittest discover -s security/gates -v"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

import evaluate as ev

ROOT = Path(__file__).resolve().parent.parent
POLICY = ev.yaml.safe_load((ROOT / "policy.yaml").read_text())
SCHEMA = ROOT / "exceptions.schema.json"

VALID_EXC = {
    "id": "EXC-2026-001",
    "match": {"category": "sca", "rule": "CVE-2026-0001", "location": "api-gateway:*"},
    "severity": "high",
    "owner": "@dev-owner",
    "approved_by": "@sec-reviewer",
    "justification": "La ruta vulnerable no se usa en el gateway; fix requiere migración mayor.",
    "compensating_control": "Regla WAF que bloquea el vector",
    "ticket": "SEC-1",
    "created": "2026-12-01",
    "expires": "2026-12-20",
}


def write(tmp: str, name: str, content) -> Path:
    path = Path(tmp) / name
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def sarif(tool: str, rule_id: str, level: str, precision: str = "", sev: str = "", uri: str = "svc/src/main/java/A.java", line: int = 10):
    props = {k: v for k, v in {"precision": precision, "security-severity": sev}.items() if v}
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": tool, "rules": [{"id": rule_id, "properties": props, "defaultConfiguration": {"level": level}}]}},
        "results": [{"ruleId": rule_id, "message": {"text": "msg"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]}],
    }]}


class ExceptionValidationTest(unittest.TestCase):
    def setUp(self):
        os.environ["GATE_TODAY"] = "2026-12-04"
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        os.environ.pop("GATE_TODAY", None)

    def load(self, exceptions):
        path = write(self.tmp, "exc.yaml", ev.yaml.safe_dump({"version": 1, "exceptions": exceptions}))
        return ev.load_exceptions(path, SCHEMA, POLICY)

    def test_valid_exception_is_active(self):
        active, errors, _ = self.load([VALID_EXC])
        self.assertEqual(errors, [])
        self.assertEqual(len(active), 1)

    def test_missing_compensating_control_is_rejected(self):
        exc = {k: v for k, v in VALID_EXC.items() if k != "compensating_control"}
        _, errors, _ = self.load([exc])
        self.assertTrue(any("compensating_control" in e for e in errors))

    def test_duration_over_policy_max_is_rejected(self):
        _, errors, _ = self.load([dict(VALID_EXC, expires="2027-03-01")])
        self.assertTrue(any("supera el máximo" in e for e in errors))

    def test_expired_exception_is_not_applied(self):
        active, errors, warnings = self.load([dict(VALID_EXC, created="2026-11-01", expires="2026-11-20")])
        self.assertEqual((active, errors), ([], []))
        self.assertTrue(any("CADUCADA" in w for w in warnings))

    def test_owner_must_differ_from_approver(self):
        _, errors, _ = self.load([dict(VALID_EXC, approved_by="@dev-owner")])
        self.assertTrue(any("distintas" in e for e in errors))

    def test_secrets_cannot_be_excepted(self):
        _, errors, _ = self.load([dict(VALID_EXC, match={"category": "secrets", "rule": "aws-access-token"})])
        self.assertTrue(errors)


class GateDecisionTest(unittest.TestCase):
    def setUp(self):
        os.environ["GATE_TODAY"] = "2026-12-04"
        self.tmp = tempfile.mkdtemp()
        self.exc = write(self.tmp, "exc.yaml", "version: 1\nexceptions: []\n")

    def tearDown(self):
        os.environ.pop("GATE_TODAY", None)

    def run_gate(self, *extra):
        out = Path(self.tmp) / "out"
        code = ev.main(["--exceptions", str(self.exc), "--out", str(out), *extra])
        return code, json.loads((out / "gate-result.json").read_text())

    def test_high_precision_sast_blocks(self):
        s = write(self.tmp, "s.sarif", sarif("Semgrep OSS", "r1", "error", precision="very-high"))
        code, res = self.run_gate("--sarif", str(s))
        self.assertEqual((code, res["summary"]["hard"]), (1, 1))

    def test_medium_precision_sast_is_soft_until_iast_confirms(self):
        s = write(self.tmp, "s.sarif", sarif("CodeQL", "java/x", "error", precision="medium", sev="8.1"))
        code, res = self.run_gate("--sarif", str(s))
        self.assertEqual((code, res["summary"]["soft"]), (0, 1))
        iast = write(self.tmp, "iast.json", {"findings": [
            {"tool": "CodeQL", "rule": "java/x", "uri": "svc/src/main/java/A.java", "line": 10, "status": "exercised"}]})
        code, res = self.run_gate("--sarif", str(s), "--iast", str(iast))
        self.assertEqual((code, res["summary"]["hard"]), (1, 1))

    def test_secret_always_blocks(self):
        s = write(self.tmp, "g.sarif", sarif("gitleaks", "aws-access-token", "error"))
        code, res = self.run_gate("--sarif", str(s))
        self.assertEqual(code, 1)
        self.assertEqual(res["hard_findings"][0]["category"], "secrets")

    def test_sca_without_fix_is_soft_with_fix_is_hard(self):
        vuln = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "netty", "InstalledVersion": "4.1", "Severity": "HIGH"}
        t = write(self.tmp, "trivy-api-gateway.json", {"Results": [{"Vulnerabilities": [vuln]}]})
        code, _ = self.run_gate("--trivy", str(t))
        self.assertEqual(code, 0)
        write(self.tmp, "trivy-api-gateway.json", {"Results": [{"Vulnerabilities": [dict(vuln, FixedVersion="4.2")]}]})
        code, _ = self.run_gate("--trivy", str(t))
        self.assertEqual(code, 1)

    def test_valid_exception_unblocks_and_is_recorded(self):
        vuln = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "netty", "InstalledVersion": "4.1", "Severity": "HIGH", "FixedVersion": "4.2"}
        t = write(self.tmp, "trivy-api-gateway.json", {"Results": [{"Vulnerabilities": [vuln]}]})
        write(self.tmp, "exc.yaml", ev.yaml.safe_dump({"version": 1, "exceptions": [VALID_EXC]}))
        code, res = self.run_gate("--trivy", str(t))
        self.assertEqual(code, 0)
        self.assertEqual(res["excepted_findings"][0]["exception_id"], "EXC-2026-001")

    def test_exception_cannot_downgrade_severity(self):
        vuln = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "netty", "InstalledVersion": "4.1", "Severity": "CRITICAL", "FixedVersion": "4.2"}
        t = write(self.tmp, "trivy-api-gateway.json", {"Results": [{"Vulnerabilities": [vuln]}]})
        write(self.tmp, "exc.yaml", ev.yaml.safe_dump({"version": 1, "exceptions": [VALID_EXC]}))  # declarada como high
        code, _ = self.run_gate("--trivy", str(t))
        self.assertEqual(code, 1)

    def test_zap_high_needs_minimum_confidence(self):
        def zap(conf):
            return {"site": [{"@name": "http://gw", "alerts": [{"pluginid": "40018", "name": "SQLi", "riskcode": "3",
                                                                 "confidence": conf, "instances": [{"method": "POST", "uri": "http://gw/v1/payments"}]}]}]}
        z = write(self.tmp, "zap.json", zap("1"))
        self.assertEqual(self.run_gate("--zap", str(z))[0], 0)
        write(self.tmp, "zap.json", zap("2"))
        self.assertEqual(self.run_gate("--zap", str(z))[0], 1)

    def test_missing_expected_input_fails_closed(self):
        code, res = self.run_gate("--expect", "sast,dast")
        self.assertEqual(code, 1)
        self.assertEqual(len(res["missing_inputs"]), 2)


if __name__ == "__main__":
    unittest.main()
