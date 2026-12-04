# syntax=docker/dockerfile:1
# Contexto de build = raíz del repo (el pom de cada servicio hereda de ../pom.xml).
# Imágenes base fijadas por digest (Dependabot las actualiza) → builds reproducibles y auditables.

# ── Build stage ───────────────────────────────────────────────────────────
FROM maven:3.9-eclipse-temurin-21-alpine@sha256:308cba8b638ed7e4658cea3f8399066219466211c805f6d5728c3c9c7614661b AS builder
WORKDIR /app
COPY pom.xml ./pom.xml
COPY payment-service/pom.xml ./payment-service/pom.xml
# Capa de dependencias separada: sólo se invalida si cambia algún pom.xml
RUN mvn -B -q -f payment-service/pom.xml dependency:go-offline
COPY payment-service/src ./payment-service/src
RUN mvn -B -q -f payment-service/pom.xml package -DskipTests

# ── Runtime stage ─────────────────────────────────────────────────────────
FROM eclipse-temurin:25-jre-alpine@sha256:69c2a26e9894016e274c880fa542956d005b3755f84db765145185e87405bd89 AS runtime
LABEL org.opencontainers.image.description="BisaPay Payment Service"
# Parches de seguridad del SO publicados después de la imagen base (el SBOM del digest los registra).
RUN apk upgrade --no-cache \
 && addgroup -S bisapay && adduser -S bisapay -G bisapay
WORKDIR /app
COPY --from=builder --chown=bisapay:bisapay /app/payment-service/target/*.jar app.jar
USER bisapay
EXPOSE 8081
HEALTHCHECK --interval=15s --timeout=5s CMD wget -qO- http://localhost:8081/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
