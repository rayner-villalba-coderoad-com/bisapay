# 💳 BisaPay – Payment Gateway (Microservicios)

Demo de pasarela de pagos con **microservicios Spring Boot 4 / Java 21** y frontend **React**, orquestados con Docker Compose y un pipeline CI/CD en GitHub Actions.

## Arquitectura

```
 Browser
    │
    ▼
[React Frontend :3000]
    │
    ▼  HTTP
[API Gateway :8080]  ←── Spring Cloud Gateway
    │
    ├──► [Payment Service :8081]  ──► [Transaction Service :8082]
    │                                        │
    └──► [Ledger Service :8083] ◄────────────┘
```

| Servicio | Puerto | Responsabilidad |
|---|---|---|
| **api-gateway** | 8080 | Punto de entrada único, enrutamiento, CORS |
| **payment-service** | 8081 | Valida y recibe solicitudes de pago, delega a transaction-service vía Feign |
| **transaction-service** | 8082 | Orquesta la autorización, fraud scoring, tokenización, llama al ledger |
| **ledger-service** | 8083 | Ledger append-only con cadena de hashes SHA-256 (no repudio) |
| **frontend** | 3000 | React: formulario de pago, listado y devoluciones |

## Levantar localmente

```bash
# Requisito: Docker Desktop o Docker Engine + Compose plugin
docker compose up --build

# Puertos del host configurables: GATEWAY_PORT, PAYMENT_PORT, TRANSACTION_PORT,
# LEDGER_PORT, FRONTEND_PORT (por defecto 8080-8083 y 3000)
# Ej. si 8080-8083 están ocupados: GATEWAY_PORT=18080 PAYMENT_PORT=18081 \
#   TRANSACTION_PORT=18082 LEDGER_PORT=18083 docker compose up --build

# Frontend  → http://localhost:3000
# API docs  → no hay Swagger en el gateway; prueba directo en payment-service:
#             http://localhost:8081/actuator/health
# Ledger    → http://localhost:8083/v1/ledger/verify
```

## Endpoints principales (a través del gateway en :8080)

| Método | Ruta | Descripción |
|---|---|---|
| `POST` | `/v1/payments` | Crear pago |
| `GET`  | `/v1/payments` | Listar pagos |
| `GET`  | `/v1/payments/{id}` | Consultar pago |
| `POST` | `/v1/payments/{id}/refund` | Devolución |
| `GET`  | `/v1/ledger/entries` | Ver ledger |
| `GET`  | `/v1/ledger/verify` | Verificar integridad de la cadena |

### Ejemplo de pago (curl)

```bash
curl -s -X POST http://localhost:8080/v1/payments \
  -H "Content-Type: application/json" \
  -d '{
    "merchantId":"merchant-001",
    "amount":150.00,
    "currency":"BOB",
    "description":"Compra online",
    "cardLast4":"1234",
    "cardholder":"Ana López"
  }' | jq .
```

## Tarjetas demo

| `cardLast4` | Resultado |
|---|---|
| `1234` | ✅ Aprobado (monto ≤ 1000) |
| `0000` | ❌ Siempre rechazado |
| Cualquiera con monto > 1000 | ❌ Rechazado por fraude |

## Tests

```bash
# Transaction Service (8 tests)
cd transaction-service && mvn test

# Ledger Service (4 tests)
cd ledger-service && mvn test
```

## Pipeline CI/CD seguro

Diseño completo, supuestos y política de gates: [docs/security-pipeline.md](docs/security-pipeline.md).

```
PR      → secretos (diff) · Semgrep incremental · CodeQL · dependency review · tests → PR security gate
main    → build → SBOM CycloneDX + procedencia SLSA + firma cosign (por digest) → SCA sobre SBOM
        → entorno efímero aislado: E2E sintético + ZAP autenticado + IAST (JaCoCo)
        → release gate → attestation del gate → verificación de 4 evidencias → deploy por digest
nightly → mismo flujo sobre main con la BD de CVE del día (sin deploy)
```

```bash
# Una vez por clon: hooks de secretos (pre-commit + pre-push)
pipx install pre-commit && pre-commit install

# Reproducir en local el entorno efímero (E2E + DAST + IAST)
docker compose build && security/ephemeral/run.sh --local
```
