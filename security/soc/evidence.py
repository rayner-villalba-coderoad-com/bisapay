#!/usr/bin/env python3
"""evidence.py — evidencia INMUTABLE (WORM) para la demo SOC de BisaPay.

Replica el patrón del ledger-service (hash-chain SHA-256, genesis = 64 ceros):
cada registro encadena el hash del anterior, de modo que cualquier modificación
retroactiva rompe la cadena (no repudio / tamper-evidence).

Modos:
  (sin args) / build : construye evidence-chain.jsonl (eventos+alertas+métricas),
                       escribe manifest.json (SHA-256 de cada archivo de evidencia)
                       y CONGELA todo (WORM): chmod 0444 + chflags uchg (macOS) /
                       chattr +i (Linux). Opcional: firma manifest con cosign.
  --verify           : recomputa la cadena y los hashes del manifest → PASS/TAMPER.
  --unfreeze         : quita la inmutabilidad (necesario antes de re-ejecutar).

Solo stdlib. Variable: OUT_DIR (def. security-out/soc).
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import time

OUT_DIR = os.environ.get("OUT_DIR", "security-out/soc")
GENESIS = "0" * 64
CHAIN_FILE = os.path.join(OUT_DIR, "evidence-chain.jsonl")
MANIFEST_FILE = os.path.join(OUT_DIR, "manifest.json")

# Archivos que entran en la cadena y el manifest (si existen).
EVIDENCE_FILES = ["events.jsonl", "incidents.jsonl", "alerts.jsonl", "detections.json",
                  "blocklist.json", "loki-snapshot.json",
                  "metrics-report.json", "metrics-report.md",
                  "log-evidence.md", "log-evidence.json"]


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_jsonl(path: str) -> list[dict]:
    out: list[dict] = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def chain_hash(prev: str, payload) -> str:
    return sha256_bytes((prev + canonical(payload)).encode("utf-8"))


# ── Inmutabilidad WORM (dependiente de SO) ──
def set_immutable(path: str, on: bool) -> None:
    system = platform.system()
    try:
        if system == "Darwin":
            subprocess.run(["chflags", "uchg" if on else "nouchg", path],
                           check=False, capture_output=True)
        elif system == "Linux":
            subprocess.run(["chattr", "+i" if on else "-i", path],
                           check=False, capture_output=True)
    except (OSError, FileNotFoundError):
        pass


def freeze_dir() -> list[str]:
    frozen = []
    for name in EVIDENCE_FILES + ["evidence-chain.jsonl", "manifest.json"]:
        path = os.path.join(OUT_DIR, name)
        if os.path.exists(path):
            try:
                os.chmod(path, 0o444)
            except OSError:
                pass
            set_immutable(path, True)
            frozen.append(name)
    return frozen


def unfreeze_dir() -> None:
    for name in os.listdir(OUT_DIR) if os.path.isdir(OUT_DIR) else []:
        path = os.path.join(OUT_DIR, name)
        if os.path.isfile(path):
            set_immutable(path, False)
            try:
                os.chmod(path, 0o644)
            except OSError:
                pass


def sign_manifest() -> str | None:
    """Best-effort: firma manifest.json con cosign si está disponible (espejo del repo)."""
    from shutil import which
    if not which("cosign"):
        return None
    sig = MANIFEST_FILE + ".sig"
    try:
        r = subprocess.run(["cosign", "sign-blob", "--yes", "--output-signature", sig, MANIFEST_FILE],
                           check=False, capture_output=True, text=True, timeout=60)
        return sig if r.returncode == 0 and os.path.exists(sig) else None
    except (OSError, subprocess.SubprocessError):
        return None


def build() -> int:
    if not os.path.isdir(OUT_DIR):
        print(f"[evidence] ERROR: no existe {OUT_DIR}", file=sys.stderr)
        return 1
    unfreeze_dir()  # por si hay restos congelados de una corrida previa

    # 1) Cadena de hashes sobre eventos + alertas + resumen de métricas.
    records: list[dict] = []
    for ev in sorted(load_jsonl(os.path.join(OUT_DIR, "events.jsonl")),
                     key=lambda e: e.get("ts_ms", 0)):
        records.append({"type": "event", "payload": ev})
    for inc in load_jsonl(os.path.join(OUT_DIR, "incidents.jsonl")):
        records.append({"type": "incident", "payload": inc})
    for al in load_jsonl(os.path.join(OUT_DIR, "alerts.jsonl")):
        records.append({"type": "alert", "payload": al})
    metrics_path = os.path.join(OUT_DIR, "metrics-report.json")
    if os.path.exists(metrics_path):
        with open(metrics_path, "r", encoding="utf-8") as fh:
            records.append({"type": "metrics", "payload": json.load(fh).get("summary", {})})

    prev = GENESIS
    with open(CHAIN_FILE, "w", encoding="utf-8") as fh:
        for seq, rec in enumerate(records, start=1):
            rh = chain_hash(prev, rec["payload"])
            line = {"seq": seq, "type": rec["type"], "prev_hash": prev,
                    "record_hash": rh, "payload": rec["payload"]}
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
            prev = rh
    head = prev

    # 2) Manifest: SHA-256 de cada archivo de evidencia (incl. la cadena).
    manifest = {
        "algo": "sha256",
        "generated_ms": int(time.time() * 1000),
        "chain_head": head,
        "chain_records": len(records),
        "files": {},
    }
    for name in EVIDENCE_FILES + ["evidence-chain.jsonl"]:
        path = os.path.join(OUT_DIR, name)
        if os.path.exists(path):
            manifest["files"][name] = sha256_file(path)
    with open(MANIFEST_FILE, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)

    sig = sign_manifest()

    # 3) Congelar (WORM).
    frozen = freeze_dir()

    print(f"[evidence] cadena: {len(records)} registros · head={head[:16]}…")
    print(f"[evidence] manifest: {len(manifest['files'])} archivos · {MANIFEST_FILE}")
    print(f"[evidence] cosign: {'firmado → ' + sig if sig else 'no disponible (omitido)'}")
    print(f"[evidence] WORM congelado ({platform.system()}): {len(frozen)} archivos (chmod 0444 + "
          f"{'chflags uchg' if platform.system() == 'Darwin' else 'chattr +i'})")
    return 0


def verify() -> int:
    ok = True
    # 1) Cadena.
    prev = GENESIS
    n = 0
    for line in load_jsonl(CHAIN_FILE):
        n += 1
        if line.get("prev_hash") != prev:
            print(f"[verify] ❌ ROTA en seq={line.get('seq')}: prev_hash no coincide")
            ok = False
            break
        expected = chain_hash(prev, line.get("payload"))
        if expected != line.get("record_hash"):
            print(f"[verify] ❌ TAMPER en seq={line.get('seq')}: record_hash recalculado ≠ almacenado")
            ok = False
            break
        prev = line.get("record_hash")
    if ok:
        print(f"[verify] ✅ cadena íntegra · {n} registros · head={prev[:16]}…")

    # 2) Manifest.
    try:
        with open(MANIFEST_FILE, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError):
        print("[verify] ⚠️ no hay manifest.json")
        return 0 if ok else 1
    if manifest.get("chain_head") and manifest["chain_head"] != prev:
        print("[verify] ❌ chain_head del manifest ≠ head recalculado")
        ok = False
    for name, want in manifest.get("files", {}).items():
        path = os.path.join(OUT_DIR, name)
        if not os.path.exists(path):
            print(f"[verify] ❌ falta {name}")
            ok = False
            continue
        got = sha256_file(path)
        status = "✅" if got == want else "❌ TAMPER"
        if got != want:
            ok = False
        print(f"[verify] {status} {name}")
    print("[verify] RESULTADO:", "PASS ✅" if ok else "TAMPER DETECTED ❌")
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if "--verify" in argv:
        return verify()
    if "--unfreeze" in argv:
        unfreeze_dir()
        print("[evidence] inmutabilidad retirada (unfreeze).")
        return 0
    return build()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
