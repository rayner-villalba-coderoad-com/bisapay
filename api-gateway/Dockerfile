FROM eclipse-temurin:21-jdk-alpine AS builder
# Contexto de build = raíz del repo (el pom de cada servicio hereda de ../pom.xml)
WORKDIR /app
COPY pom.xml ./pom.xml
COPY api-gateway/pom.xml ./api-gateway/pom.xml
COPY api-gateway/src ./api-gateway/src
RUN apk add --no-cache maven && mvn -f api-gateway/pom.xml package -DskipTests -q

FROM eclipse-temurin:21-jre-alpine AS runtime
LABEL org.opencontainers.image.description="BisaPay API Gateway"
RUN addgroup -S bisapay && adduser -S bisapay -G bisapay
WORKDIR /app
COPY --from=builder --chown=bisapay:bisapay /app/api-gateway/target/*.jar app.jar
USER bisapay
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s CMD wget -qO- http://localhost:8080/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
