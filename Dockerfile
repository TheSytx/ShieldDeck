# Stage 1: Build shared, server, and client bundles on native build host CPU
FROM --platform=$BUILDPLATFORM node:22-alpine AS builder

WORKDIR /app

RUN apk add --no-cache python3 make g++

COPY package.json package-lock.json tsconfig.base.json ./
COPY shared/package.json ./shared/
COPY server/package.json ./server/
COPY client/package.json ./client/

RUN npm ci

COPY shared ./shared
COPY server ./server
COPY client ./client

RUN npm run build

# Stage 2: Minimal production runtime with embedded Trivy binary
FROM node:22-alpine AS runtime

ARG APP_VERSION=1.0.3

WORKDIR /app

RUN apk add --no-cache ca-certificates tzdata python3 make g++

# Embed the official architecture-matched Trivy binary (linux/amd64 & linux/arm64)
COPY --from=aquasec/trivy:latest /usr/local/bin/trivy /usr/local/bin/trivy

COPY package.json package-lock.json ./
COPY shared/package.json ./shared/
COPY server/package.json ./server/
COPY client/package.json ./client/

RUN npm ci --omit=dev --workspace=shared --workspace=server \
  && apk del python3 make g++ \
  && npm cache clean --force

COPY --from=builder /app/shared/dist ./shared/dist
COPY --from=builder /app/server/dist ./server/dist
COPY --from=builder /app/client/dist ./client/dist

RUN addgroup -S shielddeck && adduser -S shielddeck -G shielddeck \
  && mkdir -p /app/data/trivy-cache \
  && chown -R shielddeck:shielddeck /app/data

ENV NODE_ENV=production \
    PORT=3000 \
    DATA_DIR=/app/data \
    TRIVY_CACHE_DIR=/app/data/trivy-cache \
    TRIVY_BIN=/usr/local/bin/trivy \
    APP_VERSION=${APP_VERSION}

VOLUME ["/app/data"]
EXPOSE 3000

USER shielddeck

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1

CMD ["node", "server/dist/index.js"]
