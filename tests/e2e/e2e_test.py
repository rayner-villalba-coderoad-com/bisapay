#!/usr/bin/env python3
"""Pruebas E2E funcionales de BisaPay contra el entorno efímero.

- Sólo datos sintéticos (comercios "synthetic-*", titulares ficticios), deterministas por semilla.
- Flujo autenticado: si E2E_TOKEN_URL está definido, obtiene un token client_credentials del
  IdP efímero (mock-oauth2) y lo envía como Bearer en todas las llamadas.
- Además de lo funcional, verifica controles de seguridad observables (sin filtración de
  topología interna, sin eco de datos del titular).
- Mientras corren, el agente JaCoCo registra qué código se ejecuta (insumo de la correlación IAST).

Sólo librería estándar. Variables: E2E_BASE_URL, E2E_TOKEN_URL, E2E_SEED, E2E_JUNIT.
Uso alternativo: e2e_test.py --print-token  (lo usa el paso DAST para autenticar a ZAP).
"""
from __future__ import annotations

import json
import os
import random
import re
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape

BASE = os.environ.get("E2E_BASE_URL", "http://localhost:8080").rstrip("/")
TOKEN_URL = os.environ.get("E2E_TOKEN_URL", "")
RNG = random.Random(int(os.environ.get("E2E_SEED", "20261204")))
FIRST = ["Ana", "Luis", "Marta", "Jorge", "Sofía", "Diego"]
LAST = ["Synthetic", "Ficticio", "Prueba", "Demo"]


def fetch_token() -> str:
    if not TOKEN_URL:
        return ""
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials", "client_id": "bisapay-e2e",
        "client_secret": "ephemeral-not-a-secret", "scope": "payments",
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=body), timeout=10) as resp:
        return json.loads(resp.read())["access_token"]


TOKEN = ""


def call(method: str, path: str, payload: Optional[dict] = None) -> Tuple[int, dict, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode()
            status = resp.status
    except urllib.error.HTTPError as err:
        raw, status = err.read().decode(), err.code
    try:
        body = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        body = {}
    return status, body, raw


def synthetic_payment(**overrides) -> dict:
    payment = {
        "merchantId": f"synthetic-merchant-{RNG.randint(1, 999):03d}",
        "amount": round(RNG.uniform(5, 900), 2),
        "currency": "BOB",
        "description": "Compra sintética E2E",
        "cardLast4": f"{RNG.randint(1000, 9999)}",
        "cardholder": f"{RNG.choice(FIRST)} {RNG.choice(LAST)}",
    }
    payment.update(overrides)
    return payment


STATE: Dict[str, str] = {}


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


# ── Casos ───────────────────────────────────────────────────────────────────────
def test_gateway_health():
    status, body, _ = call("GET", "/actuator/health")
    expect(status == 200 and body.get("status") == "UP", f"health={status} {body}")


def test_payment_approved():
    status, body, raw = call("POST", "/v1/payments", synthetic_payment(amount=150.0))
    expect(status == 201, f"esperado 201, recibido {status}: {raw[:200]}")
    expect(body["status"] == "APPROVED", f"estado {body['status']}")
    expect(re.fullmatch(r"[0-9a-f]{64}", body["ledgerHash"] or "") is not None, "ledgerHash no es SHA-256")
    expect(body["token"].startswith("TOK-"), "el pago no fue tokenizado")
    expect("cardholder" not in body and "cardLast4" not in body, "la respuesta expone datos del titular")
    STATE["approved"] = body["transactionId"]


def test_payment_declined_magic_card():
    status, body, _ = call("POST", "/v1/payments", synthetic_payment(cardLast4="0000"))
    expect(status == 201 and body["status"] == "DECLINED", f"{status} {body.get('status')}")
    expect(body["ledgerHash"] == "N/A", "un pago rechazado no debe registrarse en el ledger")
    STATE["declined"] = body["transactionId"]


def test_payment_declined_high_risk():
    status, body, _ = call("POST", "/v1/payments", synthetic_payment(amount=1900.0))
    expect(status == 201 and body["status"] == "DECLINED", f"{status} {body.get('status')}")


def test_validation_rejected_without_internal_details():
    status, _, raw = call("POST", "/v1/payments", synthetic_payment(cardLast4="12a4", amount=-1))
    expect(status == 422, f"esperado 422, recibido {status}")
    expect("Exception" not in raw and "at com." not in raw, "la respuesta de validación expone trazas")


def test_get_payment():
    status, body, _ = call("GET", f"/v1/payments/{STATE['approved']}")
    expect(status == 200 and body["transactionId"] == STATE["approved"], f"{status} {body}")


def test_unknown_payment_is_404_without_topology_leak():
    status, _, raw = call("GET", "/v1/payments/TXN-SYNTHETIC0000")
    expect(status == 404, f"esperado 404, recibido {status}")
    expect("transaction-service" not in raw and ":8082" not in raw, "la respuesta filtra la topología interna")


def test_list_payments():
    status, body, _ = call("GET", "/v1/payments")
    ids = {t["transactionId"] for t in body.get("transactions", [])}
    expect(status == 200 and {STATE["approved"], STATE["declined"]} <= ids, f"listado incompleto: {status}")


def test_refund_approved():
    status, body, _ = call("POST", f"/v1/payments/{STATE['approved']}/refund", {"reason": "Devolución sintética"})
    expect(status == 200 and body["status"] == "REFUNDED", f"{status} {body}")


def test_refund_declined_is_rejected():
    status, _, raw = call("POST", f"/v1/payments/{STATE['declined']}/refund", {"reason": "No permitido"})
    expect(status == 400, f"esperado 400, recibido {status}: {raw[:200]}")


def test_ledger_integrity():
    status, body, _ = call("GET", "/v1/ledger/verify")
    expect(status == 200 and body.get("valid") is True, f"cadena de hashes inválida: {body}")
    expect(int(body.get("entries", 0)) >= 2, "faltan asientos (pago + devolución)")


TESTS: List[Callable[[], None]] = [
    test_gateway_health, test_payment_approved, test_payment_declined_magic_card,
    test_payment_declined_high_risk, test_validation_rejected_without_internal_details,
    test_get_payment, test_unknown_payment_is_404_without_topology_leak, test_list_payments,
    test_refund_approved, test_refund_declined_is_rejected, test_ledger_integrity,
]


def write_junit(path: str, results: List[Tuple[str, float, Optional[str]]]) -> None:
    failures = sum(1 for _, _, err in results if err)
    cases = []
    for name, secs, err in results:
        inner = f'<failure message="{escape(err.splitlines()[-1], {chr(34): "&quot;"})}">{escape(err)}</failure>' if err else ""
        cases.append(f'  <testcase classname="e2e" name="{name}" time="{secs:.3f}">{inner}</testcase>')
    xml = (f'<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="bisapay-e2e" tests="{len(results)}" '
           f'failures="{failures}">\n' + "\n".join(cases) + "\n</testsuite>\n")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(xml)


def main() -> int:
    global TOKEN
    if "--print-token" in sys.argv:
        print(fetch_token())
        return 0
    TOKEN = fetch_token()
    print(f"E2E contra {BASE} ({'autenticado' if TOKEN else 'sin token'})")
    results: List[Tuple[str, float, Optional[str]]] = []
    for test in TESTS:
        start = time.time()
        try:
            test()
            err = None
            print(f"  ✔ {test.__name__}")
        except Exception:  # noqa: BLE001 — se reporta cualquier fallo del caso
            err = traceback.format_exc(limit=1)
            print(f"  ✖ {test.__name__}: {err.strip().splitlines()[-1]}")
        results.append((test.__name__, time.time() - start, err))
    if os.environ.get("E2E_JUNIT"):
        write_junit(os.environ["E2E_JUNIT"], results)
    failed = sum(1 for _, _, e in results if e)
    print(f"{len(results) - failed}/{len(results)} casos OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
