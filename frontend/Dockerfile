# syntax=docker/dockerfile:1
# Imágenes base fijadas por digest (Dependabot las actualiza).

# ── Build stage ───────────────────────────────────────────────────────────
FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS builder
WORKDIR /app

# npm ci + lockfile: instala exactamente el árbol auditado por el SCA.
# --ignore-scripts: ningún paquete ejecuta código en la instalación (vector típico de supply chain).
COPY package.json package-lock.json ./
RUN npm ci --legacy-peer-deps --ignore-scripts --no-audit --no-fund

COPY public/ ./public/
COPY src/    ./src/

ARG REACT_APP_API_URL=http://localhost:8080
ENV REACT_APP_API_URL=$REACT_APP_API_URL

RUN npm run build

# ── Runtime stage (nginx sin root, rama mainline: recibe los parches antes que stable) ──
# Sólo los estáticos llegan a la imagen final: react-scripts y su árbol de build no se despliegan.
FROM nginxinc/nginx-unprivileged:mainline-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e AS runtime
LABEL org.opencontainers.image.description="BisaPay Frontend"

# Parches de seguridad del SO publicados después de la imagen base + menor superficie:
# se eliminan módulos de nginx que no se usan (arrastran libxml2/libxslt/libexpat/gd).
# El SBOM se genera sobre el digest final, así que registra exactamente lo instalado aquí.
USER root
RUN apk upgrade --no-cache \
 && apk del --no-cache nginx-module-xslt nginx-module-image-filter nginx-module-geoip nginx-module-njs
USER 101

COPY --from=builder /app/build /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 3000
CMD ["nginx", "-g", "daemon off;"]
