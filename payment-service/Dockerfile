# ── Build stage ───────────────────────────────────────────────────────────
FROM eclipse-temurin:21-jdk-alpine AS builder
# Contexto de build = raíz del repo (el pom de cada servicio hereda de ../pom.xml)
WORKDIR /app
COPY pom.xml ./pom.xml
COPY payment-service/pom.xml ./payment-service/pom.xml
COPY payment-service/src ./payment-service/src
RUN apk add --no-cache maven && mvn -f payment-service/pom.xml package -DskipTests -q

# ── Runtime stage ─────────────────────────────────────────────────────────
FROM eclipse-temurin:21-jre-alpine AS runtime
LABEL org.opencontainers.image.description="BisaPay Payment Service"

RUN addgroup -S bisapay && adduser -S bisapay -G bisapay
WORKDIR /app

COPY --from=builder --chown=bisapay:bisapay /app/payment-service/target/*.jar app.jar

USER bisapay
EXPOSE 8081

HEALTHCHECK --interval=15s --timeout=5s \
  CMD wget -qO- http://localhost:8081/actuator/health || exit 1

ENTRYPOINT ["java", "-jar", "app.jar"]
