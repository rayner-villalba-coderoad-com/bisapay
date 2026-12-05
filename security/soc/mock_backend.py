#!/usr/bin/env python3
"""mock_backend.py — backend MÍNIMO de respaldo del API de pagos de BisaPay.

Se usa solo cuando el stack real (docker compose) no está disponible, para que la
demo SOC siempre sea ejecutable. Reproduce el comportamiento OBSERVABLE relevante
para la simulación (NO es la app real):

  POST /v1/payments            → Bean-Validation-like: 422 si el payload es inválido
                                 (merchantId, amount>0, currency 3 letras, cardLast4 \\d{4},
                                  cardholder, description). 201 si válido.
  GET  /v1/payments/{id}        → 200 (eco del id; path var SIN validar, como la app real)
  GET  /v1/payments             → 200 lista vacía
  POST /v1/payments/{id}/refund → 200 (body Map SIN validar, como la app real)
  GET  /actuator/health         → 200 con detalle (show-details=always, como la app real)

El punto clave para la narrativa: la validación bloquea inyección en campos validados
(→ 422, "bloqueo por la app"), pero NO en path vars ni en el refund (→ 200, gap real).
Solo stdlib. Variable: MOCK_PORT (def. 8088).
"""
from __future__ import annotations

import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MOCK_PORT = int(os.environ.get("MOCK_PORT", "8088"))
CARD_RE = re.compile(r"^\d{4}$")


def validate_payment(body: dict) -> list[str]:
    errs = []
    if not str(body.get("merchantId", "")).strip():
        errs.append("merchantId: obligatorio")
    try:
        if float(body.get("amount")) <= 0:
            errs.append("amount: debe ser positivo")
    except (TypeError, ValueError):
        errs.append("amount: numérico requerido")
    cur = str(body.get("currency", ""))
    if len(cur) != 3 or not cur.strip():
        errs.append("currency: 3 caracteres")
    if not str(body.get("description", "")).strip():
        errs.append("description: obligatorio")
    if not CARD_RE.match(str(body.get("cardLast4", ""))):
        errs.append("cardLast4: 4 dígitos")
    if not str(body.get("cardholder", "")).strip():
        errs.append("cardholder: obligatorio")
    return errs


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "bisapay-mock/1.0"

    def log_message(self, *args):
        return

    def _send(self, status: int, obj: dict):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        ctype = "application/problem+json" if status >= 400 else "application/json"
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/actuator/health":
            return self._send(200, {"status": "UP", "components": {
                "diskSpace": {"status": "UP", "details": {"free": 123456789, "path": "/app/."}},
                "ping": {"status": "UP"}}})
        if path == "/v1/payments":
            return self._send(200, {"payments": []})
        m = re.match(r"^/v1/payments/([^/]+)$", path)
        if m:
            return self._send(200, {"transactionId": m.group(1), "status": "SETTLED"})
        return self._send(404, {"title": "Not Found", "status": 404})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        raw = self._read_body()
        if path == "/v1/payments":
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                return self._send(400, {"title": "Bad Request", "status": 400,
                                        "detail": "JSON mal formado"})
            errs = validate_payment(body)
            if errs:
                return self._send(422, {"title": "Unprocessable Entity", "status": 422,
                                        "detail": "; ".join(errs)})
            return self._send(201, {"transactionId": "mock-txn-0001", "status": "SETTLED",
                                    "token": "tok_mock", "ledgerHash": "0" * 64})
        m = re.match(r"^/v1/payments/([^/]+)/refund$", path)
        if m:  # refund: Map sin validar en la app real → aquí también 200 (gap)
            return self._send(200, {"transactionId": m.group(1), "status": "REFUNDED"})
        return self._send(404, {"title": "Not Found", "status": 404})


def main() -> int:
    server = ThreadingHTTPServer(("0.0.0.0", MOCK_PORT), Handler)
    print(f"[mock_backend] escuchando :{MOCK_PORT} (backend de respaldo)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
