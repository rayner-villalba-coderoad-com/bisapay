#!/usr/bin/env python3
"""ssrf_sink.py — endpoint SSRF SINTÉTICO (vulnerable a propósito) para la demo.

La app real de BisaPay NO tiene un sink SSRF (el URL de Feign se fija en el arranque,
no desde input). Este servicio existe solo para DEMOSTRAR, dentro de la red docker, que
un parámetro controlado por el atacante que dispara un fetch server-side permite alcanzar
destinos internos (metadata cloud, servicios internos). Está claramente etiquetado como
sintético y nunca debe usarse en producción.

  GET /fetch?url=<URL>  → hace un fetch server-side de <URL> y devuelve status + preview.

La DETECCIÓN del ataque la hace detector.py sobre el log central (firma SSRF del parámetro);
este sink solo prueba la explotabilidad. Solo stdlib. Variable: SSRF_PORT (def. 8077).
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

SSRF_PORT = int(os.environ.get("SSRF_PORT", "8077"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ssrf-sink-synthetic/1.0"

    def log_message(self, *a):
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/fetch":
            return self._send(404, {"error": "usa /fetch?url=..."})
        target = (parse_qs(parsed.query).get("url") or [""])[0]
        if not target:
            return self._send(400, {"error": "falta url"})
        # SSRF sintético: fetch server-side SIN validar el destino (inseguro a propósito).
        result = {"synthetic": True, "requested": target}
        try:
            with urllib.request.urlopen(target, timeout=3) as resp:
                result["reached"] = True
                result["status"] = resp.status
                result["preview"] = resp.read(200).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            result["reached"] = True
            result["status"] = e.code
        except (urllib.error.URLError, OSError, ValueError) as e:
            result["reached"] = False
            result["error"] = str(e)[:120]
        return self._send(200, result)

    def _send(self, status, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    srv = ThreadingHTTPServer(("0.0.0.0", SSRF_PORT), Handler)
    print(f"[ssrf_sink] SINTÉTICO escuchando :{SSRF_PORT} (/fetch?url=)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
