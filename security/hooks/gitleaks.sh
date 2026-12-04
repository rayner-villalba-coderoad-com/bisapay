#!/usr/bin/env bash
# Hook de gitleaks para pre-commit (cambios staged) y pre-push (commits a publicar).
# Usa el binario local si existe; si no, la imagen Docker fijada por digest.
# Uso (lo invoca pre-commit):  security/hooks/gitleaks.sh staged|push
set -euo pipefail

MODE="${1:-staged}"
IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

run_gitleaks() {
  if command -v gitleaks >/dev/null 2>&1; then
    gitleaks "$@"
  elif command -v docker >/dev/null 2>&1; then
    docker run --rm -v "$ROOT:/repo" -w /repo \
      -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \
      "$IMAGE" "$@"
  else
    echo "✖ gitleaks no está instalado y Docker no está disponible." >&2
    echo "  Instala gitleaks (brew install gitleaks) o Docker. El CI bloqueará igualmente los secretos." >&2
    exit 1
  fi
}

COMMON=(--config .gitleaks.toml --redact --no-banner --exit-code 1)

case "$MODE" in
  staged)
    run_gitleaks git --pre-commit --staged "${COMMON[@]}" .
    ;;
  push)
    # pre-commit exporta el rango del push. Si la rama remota es nueva (ref en ceros),
    # se escanean sólo los commits que aún no existen en ningún remoto.
    FROM="${PRE_COMMIT_FROM_REF:-}"
    TO="${PRE_COMMIT_TO_REF:-HEAD}"
    if [[ -z "$FROM" || "$FROM" =~ ^0+$ ]]; then
      RANGE="$TO --not --remotes"
    else
      RANGE="$FROM..$TO"
    fi
    run_gitleaks git --log-opts="$RANGE" "${COMMON[@]}" .
    ;;
  *)
    echo "Modo desconocido: $MODE (usa staged|push)" >&2
    exit 2
    ;;
esac
