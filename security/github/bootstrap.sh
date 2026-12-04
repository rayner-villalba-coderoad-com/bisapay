#!/usr/bin/env bash
# Configuración única del repositorio en GitHub (validación en servidor). Requiere `gh` autenticado
# con rol admin. Revisa cada paso antes de ejecutarlo: modifica la configuración del repositorio.
#
#   security/github/bootstrap.sh owner/repo
set -euo pipefail
REPO="${1:?uso: bootstrap.sh owner/repo}"
cd "$(dirname "$0")"

echo "1/5 Secret scanning + push protection (bloquea el push de secretos en el servidor)"
gh api -X PATCH "repos/$REPO" --input - <<'JSON'
{ "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" } } }
JSON

echo "2/5 Alertas de Dependabot y grafo de dependencias"
gh api -X PUT "repos/$REPO/vulnerability-alerts" >/dev/null

echo "3/5 Ruleset de main (checks requeridos, code scanning, CODEOWNERS)"
gh api -X POST "repos/$REPO/rulesets" --input ruleset-main.json >/dev/null

echo "4/5 Environment 'staging' (sólo desde main; añade revisores si quieres aprobación manual)"
gh api -X PUT "repos/$REPO/environments/staging" --input - >/dev/null <<'JSON'
{ "deployment_branch_policy": { "protected_branches": true, "custom_branch_policies": false } }
JSON

echo "5/5 Variables del pipeline"
# GHAS_ENABLED=false si el repo es privado sin GitHub Advanced Security: los gates siguen
# funcionando (se basan en artefactos), sólo se omite la publicación en code scanning.
gh variable set GHAS_ENABLED --repo "$REPO" --body "true"
gh variable set FRONTEND_API_URL --repo "$REPO" --body "http://localhost:8080"

cat <<'TXT'
Listo. Pasos manuales restantes:
  - Desactivar el "CodeQL default setup" si estaba activo (este repo usa advanced setup).
  - Crear los equipos de .github/CODEOWNERS o reemplazarlos.
  - Settings → Actions → General: "Require actions to be pinned to a full-length commit SHA".
TXT
