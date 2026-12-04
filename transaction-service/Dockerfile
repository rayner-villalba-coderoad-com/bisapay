# syntax=docker/dockerfile:1
# Contexto de build = raíz del repo (el pom de cada servicio hereda de ../pom.xml).
# Imágenes base fijadas por digest (Dependabot las actualiza) → builds reproducibles y auditables.

# ── Build stage ───────────────────────────────────────────────────────────
FROM maven:3.10.0-eclipse-temurin-27-alpine@sha256:54fd3b7b7032df11882c13099c99bbd39fccd65256221d5468fc3d04f6b7d949 AS builder
WORKDIR /app
COPY pom.xml ./pom.xml
COPY transaction-service/pom.xml ./transaction-service/pom.xml
# Capa de dependencias separada: sólo se invalida si cambia algún pom.xml
RUN mvn -B -q -f transaction-service/pom.xml dependency:go-offline
COPY transaction-service/src ./transaction-service/src
RUN mvn -B -q -f transaction-service/pom.xml package -DskipTests

# ── Runtime stage ─────────────────────────────────────────────────────────
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70 AS runtime
LABEL org.opencontainers.image.description="BisaPay Transaction Service"
# Parches de seguridad del SO publicados después de la imagen base (el SBOM del digest los registra).
RUN apk upgrade --no-cache \
 && addgroup -S bisapay && adduser -S bisapay -G bisapay
WORKDIR /app
COPY --from=builder --chown=bisapay:bisapay /app/transaction-service/target/*.jar app.jar
USER bisapay
EXPOSE 8082
HEALTHCHECK --interval=15s --timeout=5s CMD wget -qO- http://localhost:8082/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
