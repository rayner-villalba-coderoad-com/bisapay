# Pipeline CI/CD seguro de BisaPay

Arquitectura de seguridad del pipeline (GitHub Actions): shift-left, cadena de suministro, análisis híbrido SAST/DAST/IAST/SCA, gates y excepciones. Todo lo descrito aquí está implementado en el repositorio; las rutas enlazan a la configuración real.

> Este pipeline es la **Etapa V (análisis de debilidades)** del modelo de amenazas de BisaPay, que sigue la metodología **PASTA**: ver [docs/modelo-amenazas-pasta.md](modelo-amenazas-pasta.md). La **Etapa VI (simulación de ataques)** y las métricas MTTD/MTTR/Dwell/FPR viven en el arnés SOC ([security/soc/](../security/soc/)).

## Supuestos

Los datos que faltaban del entorno se resolvieron con estos supuestos. Revísalos antes de activar el pipeline.

| # | Supuesto | Dónde impacta | Qué hacer si no se cumple |
|---|---|---|---|
| S1 | GitHub.com con runners hospedados por GitHub. Repo público o privado con GitHub Advanced Security (GHAS). | Publicación en code scanning, dependency review, regla `code_scanning` del ruleset. | Variable `GHAS_ENABLED=false`. Los gates siguen funcionando porque se basan en artefactos del pipeline, no en GHAS. |
| S2 | El destino de despliegue no está definido. | Job `deploy-staging` | Hoy verifica toda la evidencia y despliega por digest con un paso de ejemplo. Para Kubernetes se incluye una política Kyverno. |
| S3 | La API no tiene autenticación todavía. | DAST y E2E | Ambos ya obtienen un token OAuth2 de un IdP sintético (mock-oauth2) y lo envían como `Bearer`. Cuando el gateway valide JWT, el flujo autenticado funciona sin cambios en el pipeline. |
| S4 | Los equipos `@bisapay/appsec` y `@bisapay/platform` se crearán en una organización de GitHub. | `CODEOWNERS`, aprobación de excepciones | Reemplazarlos por usuarios. |
| S5 | Las API keys de comercio tienen el formato `bp_live_…` / `bp_test_…`. | Regla propia de gitleaks | Ajustar la regex en `.gitleaks.toml`. |
| S6 | Hay un solo entorno previo a producción (`staging`). | `release.yml` | Duplicar el job de deploy con otro environment. La verificación es idéntica. |

## 1. Arquitectura del pipeline y flujo por etapas

```mermaid
flowchart LR
  subgraph L[Local]
    H[pre-commit / pre-push<br/>gitleaks]
  end
  subgraph PR[Pull Request · pr.yml]
    S1[secrets: commits del PR]
    S2[Semgrep incremental<br/>+ reglas taint propias]
    S3[CodeQL diff-informed]
    S4[Dependency review<br/>árbol Maven resuelto]
    T[tests]
    G1{PR security gate}
  end
  subgraph R[main · release.yml]
    B[build → push por digest]
    SB[SBOM CycloneDX]
    P[procedencia SLSA]
    SG[firma cosign keyless]
    SCA[Trivy sobre el SBOM]
    E[entorno efímero aislado<br/>verify-before-run]
    E2E[E2E sintético autenticado]
    D[ZAP autenticado]
    I[JaCoCo → correlación IAST]
    G2{Release gate}
    AG[attestation del gate]
    V[verificación: firma + SLSA<br/>+ SBOM + gate]
    DEP[deploy por digest]
  end
  H --> S1
  S1 & S2 & S3 & S4 & T --> G1
  G1 -->|merge| B --> SB --> P --> SG --> SCA --> E
  E --> E2E --> D --> I --> G2 --> AG --> V --> DEP
```

El push protection de GitHub y el ruleset de `main` actúan como validación en servidor en paralelo a todo el flujo.

### Etapa 0 – Estación del desarrollador

- Un único hook, [security/hooks/gitleaks.sh](../security/hooks/gitleaks.sh), se ejecuta en `pre-commit` (cambios staged) y en `pre-push` (commits a publicar). Tarda menos de 1 s. Usa el binario `gitleaks` si existe y, si no, la imagen Docker fijada por digest.
- Usa la misma [`.gitleaks.toml`](../.gitleaks.toml) que el servidor, así que lo que pasa en local pasa en CI.
- Los hooks se pueden saltar con `--no-verify`. Por eso la barrera autoritativa está en el servidor: el push protection de GitHub rechaza el push, y el job `secrets` escanea los commits de cada PR y de cada push a `main`.

### Etapa 1 – Pull Request ([pr.yml](../.github/workflows/pr.yml)), objetivo < 10 min

| Control | Herramienta | Alcance incremental | Bloquea |
|---|---|---|---|
| Secretos | gitleaks (servidor) | Sólo `base..head` del PR | Siempre |
| SAST rápido | Semgrep, reglas oficiales y reglas propias con taint | `--baseline-commit`: sólo hallazgos nuevos | Hallazgos alto/crítico de precisión alta |
| SAST profundo | CodeQL `security-extended` (AST + CFG + dataflow interprocedural) | Análisis diff-informed en PRs | Regla `code_scanning` del ruleset: alertas nuevas `high_or_higher` |
| SCA | dependency-review, con el árbol Maven resuelto | Sólo dependencias añadidas o cambiadas | `high` o superior en scope `runtime` |
| Calidad | Maven `verify`, build del frontend, tests del evaluador | Completo (rápido) | Sí |

El job `PR security gate` usa `if: always()` y falla si algún análisis falló o se canceló. Un check requerido en estado *skipped* cuenta como verde en GitHub; con esto no puede pasar.

### Etapa 2 – Build, SBOM y firma ([_build-sign.yml](../.github/workflows/_build-sign.yml))

Es un workflow reutilizable y aislado, la única identidad autorizada a firmar. Por cada imagen:

1. Build y push a GHCR. A partir de aquí todo se refiere al **digest SHA-256**, nunca al tag.
2. SBOM CycloneDX (operativo) y SPDX 2.3 (intercambio) generados con Syft sobre `imagen@digest`, así que describen el artefacto exacto, incluidas las dependencias transitivas dentro del JAR.
3. Procedencia SLSA v1 (`attest-build-provenance`) firmada con Sigstore y publicada en el registry como referrer OCI.
4. Attestation de ambos SBOM, ligadas al mismo digest.
5. Firma cosign keyless con la identidad OIDC `…/_build-sign.yml@refs/heads/main`, verificable por admission controllers.
6. SCA con Trivy sobre el SBOM. El resultado escanea exactamente lo que se despliega.

Como la firma sale de un workflow reutilizable, la verificación exige `--signer-workflow=_build-sign.yml`. El workflow que lo invoca no puede alterar cómo se construye ni qué se firma (alineado con SLSA Build L3).

### Etapa 3 – Entorno efímero y pruebas híbridas ([security/ephemeral/run.sh](../security/ephemeral/run.sh))

- **Verify-before-run:** antes de ejecutar una imagen se verifica su firma con cosign y se descarga por digest.
- **Aislamiento:** red Docker `internal` sin salida a Internet y sin puertos publicados al host. E2E, ZAP y el IdP corren dentro de esa red, con nombres de proyecto únicos por ejecución y `down -v` al terminar ([overlay](../security/ephemeral/docker-compose.ephemeral.yml)).
- **E2E funcional** ([tests/e2e/e2e_test.py](../tests/e2e/e2e_test.py)): datos sintéticos deterministas, token OAuth2 `client_credentials` y aserciones de seguridad observables (no se devuelven datos del titular, no se filtra la topología interna, la cadena del ledger es íntegra).
- **DAST** ([security/dast/zap-plan.yaml](../security/dast/zap-plan.yaml)): ZAP Automation Framework con el token inyectado (`replacer`), semillas sintéticas (`requestor`) y escaneo activo acotado (12 min). Genera JSON para el gate, SARIF para code scanning y HTML para humanos.
- **IAST por correlación** ([security/iast/correlate.py](../security/iast/correlate.py)): los servicios Java corren con el agente JaCoCo durante E2E y DAST. Al apagarse, la cobertura se cruza con los hallazgos SAST usando las clases del mismo artefacto que corrió, sin recompilar. Cada hallazgo queda como `exercised`, `method-reached`, `not-exercised`, `not-instrumented` o `no-runtime-data`.

Desarrolladores y CI usan el mismo script. En local: `docker compose build && security/ephemeral/run.sh --local`.

### Etapa 4 – Gate, evidencia y despliegue

1. [security/gates/evaluate.py](../security/gates/evaluate.py) normaliza SARIF (CodeQL, Semgrep, gitleaks), el JSON de Trivy y el de ZAP, aplica [policy.yaml](../security/policy.yaml) y [exceptions.yaml](../security/exceptions.yaml), y falla en modo cerrado si falta la salida de alguna categoría (`--expect secrets,sast,sca,dast`).
2. `gate-result.json` (resultado, hallazgos, excepciones aplicadas, SHA-256 de política, excepciones y entradas) se firma como attestation `security-gate/v1` sobre cada digest.
3. `deploy-staging` sólo procede si cada imagen tiene las cuatro evidencias siguientes. La falta de cualquiera es un hard gate:

| Evidencia | Verificación | Firmada por |
|---|---|---|
| Firma de la imagen | `cosign verify --certificate-identity …/_build-sign.yml@refs/heads/main` | `_build-sign.yml` |
| Procedencia SLSA v1 | `gh attestation verify --predicate-type https://slsa.dev/provenance/v1` | `_build-sign.yml` |
| SBOM CycloneDX | `gh attestation verify --predicate-type https://cyclonedx.org/bom` | `_build-sign.yml` |
| Gate superado | `gh attestation verify --predicate-type …/security-gate/v1` y `result == "pass"` | `release.yml` |

Todas exigen además `--source-ref refs/heads/main` y `--deny-self-hosted-runners`.

## 2. Reducción de falsos positivos y de tiempos

### Incrementalidad

| Dónde | Mecanismo |
|---|---|
| Secretos | Hook: sólo staged o el rango del push. CI: sólo `base..head` del PR, o `before..sha` en push. Historial completo sólo nightly. |
| Semgrep | `--baseline-commit`: los hallazgos preexistentes no aparecen en el PR. |
| CodeQL | Análisis diff-informed en PR; la regla del ruleset sólo considera alertas nuevas. |
| SCA en PR | dependency-review compara el grafo base contra el del PR. |
| DAST/IAST | Sólo en `main`, nightly y manual. No penaliza la latencia del PR (ver §5). |

### Caché

- Maven (`setup-java cache`) y npm (`setup-node cache` con lockfile).
- Capas de BuildKit en la caché de GitHub Actions por servicio. Las dependencias Maven van en una capa propia (`dependency:go-offline`) que sólo se invalida si cambia un `pom.xml`.
- La base de datos de vulnerabilidades de Trivy se cachea una vez al día.

### Calibración contra falsos positivos

1. **Precisión de la regla.** Sólo bloquean los SAST alto/crítico con precisión `high` o `very-high`. Los de precisión `medium` se reportan con SLA. Las consultas `low` de CodeQL se excluyen ([codeql-config.yml](../.github/codeql/codeql-config.yml)).
2. **Confirmación en runtime (IAST).** Un SAST alto de precisión media pasa a bloquear sólo si la correlación demuestra que el código se ejecutó (`exercised` o `method-reached`). Así se separa lo explotable de lo teórico.
3. **SCA sobre el artefacto desplegado.** Se escanea el SBOM de la imagen, no el árbol de desarrollo. Caso real de este repo: `npm audit` reporta 18 vulnerabilidades altas/críticas, todas en `react-scripts` (tooling de build). `react-scripts` se movió a `devDependencies`; esas vulnerabilidades no llegan a la imagen nginx y no bloquean. Siguen visibles en dependency review (scope `development`) y Dependabot.
4. **SCA sin fix no bloquea.** Bloquear algo sin versión corregida no tiene acción posible. Queda en soft gate con SLA y, si aplica, excepción con control compensatorio.
5. **DAST con confianza mínima.** Sólo bloquea un riesgo High de ZAP con confianza `medium` o más. El `alertFilter` del plan documenta cada regla silenciada.
6. **Reglas propias probadas.** [`.semgrep/bisapay-java.yml`](../.semgrep/bisapay-java.yml) tiene casos positivos y negativos ([`bisapay-java.java`](../.semgrep/bisapay-java.java)) que corren en CI con `semgrep --test`. Una regla que empiece a generar ruido rompe su propio test. Por ejemplo, `bisapay-exception-detail-leak` sólo marca handlers genéricos; las excepciones de negocio no generan ruido.
7. **Exclusiones explícitas y revisadas.** [`.semgrepignore`](../.semgrepignore), `paths-ignore` de CodeQL y la allowlist de gitleaks están bajo CODEOWNERS de seguridad.

## 3. Configuración práctica (mapa de archivos)

| Archivo | Función |
|---|---|
| [.pre-commit-config.yaml](../.pre-commit-config.yaml), [security/hooks/gitleaks.sh](../security/hooks/gitleaks.sh) | Hooks locales pre-commit y pre-push |
| [.gitleaks.toml](../.gitleaks.toml) | Reglas de secretos, compartidas entre local y servidor |
| [.semgrep/](../.semgrep/), [.semgrepignore](../.semgrepignore) | Reglas SAST propias (taint) con tests |
| [.github/codeql/codeql-config.yml](../.github/codeql/codeql-config.yml) | Suite y calibración de CodeQL |
| [.github/workflows/pr.yml](../.github/workflows/pr.yml) | Carril rápido de PR |
| [.github/workflows/release.yml](../.github/workflows/release.yml) | Build firmado, pruebas híbridas, gate y deploy |
| [.github/workflows/_static-analysis.yml](../.github/workflows/_static-analysis.yml), [_test.yml](../.github/workflows/_test.yml), [_build-sign.yml](../.github/workflows/_build-sign.yml) | Workflows reutilizables |
| [.github/workflows/security-sla.yml](../.github/workflows/security-sla.yml), [security/scripts/sla_report.py](../security/scripts/sla_report.py) | Soft gates: métricas y SLA |
| [security/policy.yaml](../security/policy.yaml) | Política de gates y SLA |
| [security/exceptions.yaml](../security/exceptions.yaml), [exceptions.schema.json](../security/exceptions.schema.json) | Registro y esquema formal de excepciones |
| [security/gates/evaluate.py](../security/gates/evaluate.py), [test_evaluate.py](../security/gates/test_evaluate.py) | Evaluador de gates (14 tests) |
| [security/ephemeral/](../security/ephemeral/), [security/dast/zap-plan.yaml](../security/dast/zap-plan.yaml), [security/iast/correlate.py](../security/iast/correlate.py), [tests/e2e/](../tests/e2e/) | Entorno efímero, DAST, IAST y E2E |
| [security/github/ruleset-main.json](../security/github/ruleset-main.json), [bootstrap.sh](../security/github/bootstrap.sh) | Validación en servidor (push protection, ruleset, environment) |
| [security/policies/kyverno-verify-images.yaml](../security/policies/kyverno-verify-images.yaml) | Verificación en admisión (Kubernetes, fase 2) |
| [.github/dependabot.yml](../.github/dependabot.yml), [.github/CODEOWNERS](../.github/CODEOWNERS) | Mantenimiento de pines y gobierno de cambios |

Decisiones transversales:

- Todas las actions están fijadas por SHA de commit y las imágenes de herramientas y bases por digest. Dependabot las actualiza, con `cooldown` para no adoptar versiones publicadas hace pocas horas.
- `permissions: {}` por defecto y permisos mínimos por job. Ninguna credencial de larga duración: GHCR usa `GITHUB_TOKEN` y la firma usa OIDC.
- El frontend se instala con `npm ci --ignore-scripts` (ningún paquete ejecuta código al instalarse) y la imagen final corre nginx sin root.

Puesta en marcha:

```bash
pipx install pre-commit && pre-commit install          # cada desarrollador
security/github/bootstrap.sh <owner>/<repo>             # una vez, con rol admin (revisar antes)
```

## 4. Política de gates, SLA y excepciones

### Hard gates (bloquean merge, promoción o despliegue)

| Condición | Etapa | Excepción posible |
|---|---|---|
| Cualquier secreto detectado | Local, PR, release | **No.** Se rota la credencial y se purga el historial. |
| SAST crítico/alto **confirmado** (regla de precisión alta, o ruta ejercitada en runtime) | PR (Semgrep nuevo, CodeQL nuevo) y release | Sí |
| SCA crítico/alto **con versión corregida disponible** en el artefacto | PR (dependency review) y release | Sí |
| DAST High con confianza ≥ medium | Release | Sí |
| Imagen sin firma válida, sin procedencia SLSA, sin SBOM o sin gate `pass` | Ejecución en entorno efímero y deploy | No |
| Excepción inválida (esquema, duración excedida, owner = aprobador) | Todas | No (error de configuración) |
| Falta la salida de un análisis esperado (fail-closed) | PR y release | No |

### Soft gates y SLA de remediación

Todo lo demás se reporta en el resumen del job y en code scanning. El workflow semanal `security-sla.yml` mide alertas abiertas, alertas fuera de SLA y MTTR.

| Severidad | SLA | Ejemplos de soft |
|---|---:|---|
| Crítica | 7 días | SCA crítico sin fix publicado |
| Alta | 30 días | SAST alto de precisión media no ejercitado en runtime |
| Media | 90 días | Hallazgos SAST/DAST medios |
| Baja | 180 días | Hardening, informativos con riesgo |

### Excepciones

Formato formal: [exceptions.schema.json](../security/exceptions.schema.json) (JSON Schema 2020-12). El evaluador lo aplica en cada ejecución. Además valida:

- Todos los campos son obligatorios: responsable nominal (`owner`, una persona), aprobador de seguridad distinto del owner, justificación técnica (≥ 40 caracteres), control compensatorio, ticket, fecha de creación y fecha de caducidad.
- La duración máxima depende de la severidad: crítica 14 días, alta 30, media 90, baja 180. No existen excepciones permanentes.
- Una excepción caducada deja de aplicarse automáticamente y el hallazgo vuelve a bloquear. Siete días antes avisa en cada pipeline y en el reporte semanal.
- Una excepción declarada con severidad menor que la del hallazgo no lo cubre, para evitar "rebajar" hallazgos.
- Los cambios en `security/` requieren aprobación de `@bisapay/appsec` (CODEOWNERS más ruleset). El historial de git del archivo es el registro auditable. El SHA-256 del archivo queda en cada `gate-result.json` firmado.

```yaml
- id: EXC-2026-001
  match:
    category: sca                       # sast | sca | dast
    rule: CVE-2026-12345                # regla, CVE/GHSA o pluginid de ZAP (admite glob)
    location: "api-gateway:io.netty:*"  # opcional: ruta / servicio:paquete / URL
  severity: high
  owner: "@responsable-nominal"
  approved_by: "@revisor-seguridad"
  justification: >-
    La ruta vulnerable (decodificador HTTP/2) no se usa: el gateway sólo expone HTTP/1.1
    detrás del balanceador. El fix requiere Spring Cloud 2025.x (migración en curso).
  compensating_control: HTTP/2 deshabilitado en el balanceador y regla WAF para frames anómalos.
  ticket: SEC-123
  created: "2026-12-04"
  expires: "2027-01-03"
```

## 5. Riesgos operativos y trade-offs

| Riesgo | Efecto | Mitigación |
|---|---|---|
| Un CVE nuevo publicado de noche bloquea un hotfix no relacionado | Falso bloqueo operativo | Sólo bloquea si hay fix (la acción es actualizar). Si no se puede actualizar a tiempo, hay excepción de 14 a 30 días con control compensatorio, aprobable en el mismo PR. El nightly avisa antes de que haga falta desplegar. |
| Caída de Sigstore (Fulcio/Rekor) o de la API de attestations | No se puede firmar ni verificar, así que no hay deploy | Es intencional: no existe bypass de la verificación. Reintentar; Sigstore publica su estado. El rollback no depende de firmar (se re-despliega un digest ya verificado). |
| Las reglas del registro de Semgrep (`p/java`, …) cambian sin aviso | Ruido o cambios de comportamiento no versionados | La versión del motor está fijada. Fase 2: vendorizar los rulesets usados en `.semgrep/`. |
| Escaneo activo de ZAP lento o inestable | Release más lento | Tope de 12 min y 2 min por regla. Sólo corre en `main`, nightly y manual, no en PR. |
| ZAP sólo conoce los endpoints sembrados | Cobertura DAST incompleta | Hoy: semillas explícitas. Fase 2: publicar OpenAPI (springdoc) e importarlo en el plan. |
| La API no valida tokens todavía (S3) | El DAST "autenticado" no ejercita la autorización | Fase 2: resource server OAuth2 en el gateway con `issuer-uri` del IdP efímero, y casos de autorización (BOLA) en E2E. |
| La IAST por cobertura no es taint-tracking real | Confirma alcanzabilidad, no explotabilidad | Reduce ruido sin coste de licencias. Fase 2, si hace falta: agente IAST comercial (Contrast, Datadog IAST) con el mismo punto de integración. |
| Sólo hay cobertura para los servicios Java | Los hallazgos JS quedan `no-runtime-data` | No se confirman por IAST; sólo bloquean si la regla es de precisión alta. |
| `--no-verify` en hooks, o PRs desde forks | Saltan barreras locales | El push protection y el job `secrets` del servidor son autoritativos. La submission Maven se omite en forks, pero dependency review sigue corriendo. |
| Sin GHAS en un repo privado | No hay code scanning, dependency review ni regla `code_scanning` | `GHAS_ENABLED=false`. El gate de release sigue completo porque usa artefactos. En PR quedan Semgrep, gitleaks y tests; añadir Trivy `fs` en PR como sustituto. |
| CODEOWNERS con equipos inexistentes (S4) | El ruleset no puede exigir su aprobación | Crear los equipos antes de activar el ruleset. |

| `apk upgrade` en la etapa runtime de los Dockerfiles | El build depende del día en que se ejecuta (menos reproducible) | Se aceptó porque los parches del SO llegan antes que la imagen base reconstruida. La trazabilidad no se pierde: el SBOM se genera sobre el digest final y registra exactamente lo instalado. Alternativa de fase 2: bases distroless o Chainguard. |

### Estado al activar el pipeline (línea base medida en local, 2026-12-04)

| Análisis | Resultado | Gate |
|---|---|---|
| Secretos (historial completo) | 0 | pass |
| SAST Semgrep, reglas oficiales y propias | 0. La regla propia detectó una filtración CWE-209 en `payment-service`, ya corregida. | pass |
| E2E en entorno efímero | 11/11 | pass |
| DAST ZAP autenticado | 1 riesgo bajo: datos almacenados reflejados en JSON. El de `X-Content-Type-Options` se corrigió en el gateway. | soft (SLA 180 d) |
| IAST, cobertura en runtime | gateway 100 %, ledger 97 %, transaction 93 %, payment 81 % de líneas | – |
| SCA de los servicios Java | Spring Boot 3.4.0 → 3.5.16 y parches en la misma línea menor (Tomcat 10.1.62, Netty 4.1.141, Jackson 2.21.9, BouncyCastle 1.87). Pasó de unos 180 críticos/altos a **8**: CVE-2026-47884/47890/47892 de Spring Framework 6.2.19, corregidos sólo en 7.0.9 (Spring Boot 4). | **hard: bloquea** |
| SCA del frontend | 0, tras pasar a `nginx-unprivileged:mainline-alpine` (nginx 1.31.7) | pass |

El release gate fallará hasta resolver los 8 CVE de Spring Framework. Hay dos vías: migrar a Spring Boot 4.x, o registrar una excepción `critical` (máximo 14 días) con análisis de explotabilidad, control compensatorio, responsable y aprobador reales mientras se migra.

### Fuera de esta fase (por orden de valor)

1. Autenticación real en el gateway y pruebas de autorización (depende de S3).
2. OpenAPI para el DAST y vendorizado de rulesets de Semgrep.
3. VEX (OpenVEX o CycloneDX VEX) para declarar "no afectado" de forma estándar y firmada, en lugar de excepciones YAML para SCA.
4. Política de licencias (dependency review `allow-licenses`) una vez inventariado el árbol actual.
5. Migrar el frontend de Create React App (sin mantenimiento) a Vite, lo que elimina la mayoría de vulnerabilidades del tooling.
6. Kyverno en el clúster si el destino es Kubernetes, e imágenes base distroless.
