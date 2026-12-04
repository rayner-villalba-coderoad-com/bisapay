FROM eclipse-temurin:21-jdk-alpine AS builder
# Contexto de build = raíz del repo (el pom de cada servicio hereda de ../pom.xml)
WORKDIR /app
COPY pom.xml ./pom.xml
COPY ledger-service/pom.xml ./ledger-service/pom.xml
COPY ledger-service/src ./ledger-service/src
RUN apk add --no-cache maven && mvn -f ledger-service/pom.xml package -DskipTests -q

FROM eclipse-temurin:21-jre-alpine AS runtime
LABEL org.opencontainers.image.description="BisaPay ledger-service"
RUN addgroup -S bisapay && adduser -S bisapay -G bisapay
WORKDIR /app
COPY --from=builder --chown=bisapay:bisapay /app/ledger-service/target/*.jar app.jar
USER bisapay
EXPOSE 8083
HEALTHCHECK --interval=15s --timeout=5s CMD wget -qO- http://localhost:8083/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
