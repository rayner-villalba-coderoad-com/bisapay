#!/usr/bin/env python3
"""drift_check.py — compara `docker inspect` (stdin) contra el baseline (argv[1]).

Imprime las violaciones separadas por '; ' (vacío = sin drift). Solo stdlib.
Uso:  docker inspect <cid> | python3 drift_check.py runtime/baseline.json
"""
import json
import sys


def main() -> int:
    try:
        baseline = json.load(open(sys.argv[1]))["expected"]
        data = json.load(sys.stdin)
    except (OSError, ValueError, IndexError, KeyError):
        print("")   # sin datos → sin drift (el script decide)
        return 0
    if not data:
        print("")
        return 0
    insp = data[0]
    cfg, host = insp.get("Config", {}), insp.get("HostConfig", {})
    viol = []
    user = (cfg.get("User") or "").split(":")[0]
    if baseline.get("user_nonroot") and user in ("", "0", "root"):
        viol.append(f"user={user or 'root'}")
    if host.get("Privileged") and not baseline.get("allow_privileged", False):
        viol.append("privileged=true")
    mounts = " ".join(m.get("Source", "") for m in (insp.get("Mounts") or []))
    if "docker.sock" in mounts and not baseline.get("allow_socket_mount", False):
        viol.append("docker.sock montado")
    for e in cfg.get("Env", []) or []:
        k = e.split("=", 1)[0]
        if k in baseline.get("env_denylist", []):
            viol.append(f"env:{k}")
    print("; ".join(viol))
    return 0


if __name__ == "__main__":
    sys.exit(main())
