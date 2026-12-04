# ── Build stage ───────────────────────────────────────────────────────────
FROM node:20-alpine AS builder
WORKDIR /app

COPY package.json ./
RUN npm install --legacy-peer-deps

COPY public/ ./public/
COPY src/    ./src/

ARG REACT_APP_API_URL=http://localhost:8000
ENV REACT_APP_API_URL=$REACT_APP_API_URL

RUN npm run build

# ── Runtime stage (nginx) ─────────────────────────────────────────────────
FROM nginx:1.27-alpine AS runtime
LABEL org.opencontainers.image.source="https://github.com/bisapay/payment-platform"
LABEL org.opencontainers.image.description="BisaPay Frontend – POC"

COPY --from=builder /app/build /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

RUN addgroup -S bisapay && adduser -S bisapay -G bisapay \
 && chown -R bisapay:bisapay /usr/share/nginx/html \
 && chmod -R 755 /usr/share/nginx/html

EXPOSE 3000
CMD ["nginx", "-g", "daemon off;"]
