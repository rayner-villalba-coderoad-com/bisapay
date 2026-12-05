#!/usr/bin/env python3
"""edge_logger.py — proxy PASIVO de registro (forward-only) para la demo SOC de BisaPay.

Se sienta en :EDGE_PORT (def. 8079), reenvía CADA request a TARGET_URL sin
modificarla y emite un access-log estructurado (JSON) a tres destinos:
  - stdout                       (observabilidad inmediata)
  - EDGE_LOG_FILE (JSONL)        (evidencia local + fallback offline)
  - Loki /loki/api/v1/push       (LOG CENTRALIZADO → lo consulta detector.py)

Detección = PASIVA: por defecto NO bloquea tráfico. La CONTENCIÓN (acción de
respuesta a incidente) es explícita y tardía: si un request trae un
`X-Attacker-Id` presente en BLOCKLIST_FILE, se responde 403 y se marca
`blocked=true`. detector.py escribe ese archivo durante la fase de respuesta,
de modo que el 403 queda registrado con timestamp REAL → insumo de MTTR/Dwell.

Solo stdlib. Uso:
  TARGET_URL=http://localhost:8080 python3 edge_logger.py
Variables: EDGE_PORT, TARGET_URL, LOKI_URL, EDGE_LOG_FILE, BLOCKLIST_FILE
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EDGE_PORT = int(os.environ.get("EDGE_PORT", "8079"))
TARGET_URL = os.environ.get("TARGET_URL", "http://localhost:8080").rstrip("/")
LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100").rstrip("/")
EDGE_LOG_FILE = os.environ.get("EDGE_LOG_FILE", "security-out/soc/events.jsonl")
BLOCKLIST_FILE = os.environ.get("BLOCKLIST_FILE", "security-out/soc/blocklist.json")

_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailers", "transfer-encoding", "upgrade", "content-length", "host"}


def now_ms() -> int:
    return int(time.time() * 1000)


def load_blocklist() -> set[str]:
    try:
        with open(BLOCKLIST_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {str(x) for x in data.get("attacker_ids", [])}
    except (FileNotFoundError, ValueError, OSError):
        return set()


def push_to_loki(record: dict) -> None:
    """Best-effort: envía una línea al log centralizado (stream job=edge-logger)."""
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    payload = {
        "streams": [{
            "stream": {"job": "edge-logger", "service": "bisapay", "source": "soc-demo"},
            "values": [[str(record["ts_ms"] * 1_000_000), line]],
        }]
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"{LOKI_URL}/loki/api/v1/push", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=3).read()
    except (urllib.error.URLError, OSError):
        pass  # Loki opcional; el JSONL local siempre queda como evidencia.


def emit(record: dict) -> None:
    print(json.dumps(record, ensure_ascii=False), flush=True)
    try:
        os.makedirs(os.path.dirname(EDGE_LOG_FILE), exist_ok=True)
        with open(EDGE_LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as exc:  # noqa: BLE001
        print(f"[edge_logger] WARN no se pudo escribir {EDGE_LOG_FILE}: {exc}", file=sys.stderr)
    push_to_loki(record)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "bisapay-edge/1.0"

    def log_message(self, *args):  # silenciar el log por defecto de http.server
        return

    def _client_id(self) -> str:
        return self.headers.get("X-Attacker-Id") or self.client_address[0]

    def _handle(self):
        ts_ms = now_ms()
        t0 = time.perf_counter()
        path_full = self.path
        path, _, query = path_full.partition("?")
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        attacker_id = self.headers.get("X-Attacker-Id", "")
        client_id = self._client_id()

        record = {
            "ts_ms": ts_ms,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts_ms / 1000)) + f".{ts_ms % 1000:03d}Z",
            "method": self.command,
            "path": path,
            "query": query,
            "client_id": client_id,
            "attacker_id": attacker_id,
            "incident": self.headers.get("X-Sim-Incident", ""),
            "vector": self.headers.get("X-Sim-Vector", "v2"),
            "plane": self.headers.get("X-Sim-Plane", "app"),
            "label": self.headers.get("X-Sim-Label", ""),      # ground truth (benign|malicious)
            "phase": self.headers.get("X-Sim-Phase", "attack"),  # attack|verify|warmup
            "ua": self.headers.get("User-Agent", ""),
            "body_sha256": hashlib.sha256(body).hexdigest() if body else "",
            "body_preview": body[:512].decode("utf-8", "replace"),
            "status": 0,
            "latency_ms": 0,
            "blocked": False,
            "block_reason": None,
        }

        # ── CONTENCIÓN (acción de respuesta): bloqueo explícito del atacante ──
        if attacker_id and attacker_id in load_blocklist():
            record["blocked"] = True
            record["block_reason"] = "contained:blocklist"
            record["status"] = 403
            record["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            emit(record)
            payload = json.dumps({
                "type": "about:blank", "title": "Forbidden", "status": 403,
                "detail": "Request bloqueada por respuesta a incidente (SOC containment).",
            }).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "application/problem+json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        # ── Reenvío PASIVO al backend real ──
        fwd_headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP_BY_HOP}
        req = urllib.request.Request(f"{TARGET_URL}{path_full}", data=body or None,
                                     headers=fwd_headers, method=self.command)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                status = resp.status
                resp_body = resp.read()
                resp_headers = resp.headers
        except urllib.error.HTTPError as err:
            status = err.code
            resp_body = err.read()
            resp_headers = err.headers
        except (urllib.error.URLError, OSError) as err:
            status = 502
            resp_body = json.dumps({"title": "Bad Gateway", "status": 502,
                                    "detail": f"backend inalcanzable: {err}"}).encode("utf-8")
            resp_headers = {"Content-Type": "application/problem+json"}

        record["status"] = status
        record["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        emit(record)

        self.send_response(status)
        ctype = resp_headers.get("Content-Type", "application/json") if resp_headers else "application/json"
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp_body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle


def main() -> int:
    os.makedirs(os.path.dirname(EDGE_LOG_FILE), exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", EDGE_PORT), Handler)
    print(f"[edge_logger] escuchando :{EDGE_PORT} → forward {TARGET_URL} | Loki {LOKI_URL}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
