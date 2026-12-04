FROM eclipse-temurin:21-jdk-alpine AS builder
# Contexto de build = raíz del repo (el pom de cada servicio hereda de ../pom.xml)
WORKDIR /app
COPY pom.xml ./pom.xml
COPY transaction-service/pom.xml ./transaction-service/pom.xml
COPY transaction-service/src ./transaction-service/src
RUN apk add --no-cache maven && mvn -f transaction-service/pom.xml package -DskipTests -q

FROM eclipse-temurin:21-jre-alpine AS runtime
LABEL org.opencontainers.image.description="BisaPay transaction-service"
RUN addgroup -S bisapay && adduser -S bisapay -G bisapay
WORKDIR /app
COPY --from=builder --chown=bisapay:bisapay /app/transaction-service/target/*.jar app.jar
USER bisapay
EXPOSE 8082
HEALTHCHECK --interval=15s --timeout=5s CMD wget -qO- http://localhost:8082/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
