# =============================================================
# Stage 1: Build single static Go binary (zero external deps)
# =============================================================
FROM golang:1.25-bookworm AS builder

WORKDIR /src

COPY go.mod ./
COPY assets.go ./
COPY cmd ./cmd
COPY internal ./internal
COPY app/static ./app/static
COPY app/ecloud_engine/public_credentials.json ./app/ecloud_engine/public_credentials.json
COPY app/ecloud_engine/path_b/installinfo.ini ./app/ecloud_engine/path_b/installinfo.ini
COPY app/ecloud_engine/path_b/templates ./app/ecloud_engine/path_b/templates

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ctyun-dashboard ./cmd/ctyun-dashboard

# =============================================================
# Stage 2: Minimal runtime image (no Node, no Python)
# =============================================================
FROM debian:bookworm-slim

WORKDIR /app

ENV TZ=Asia/Shanghai \
    PORT=8571 \
    CTYUN_DATA_DIR=/app/data \
    ECLOUD_CRED_FILE=/app/data/ecloud_credentials.json \
    ECLOUD_SESSION_FILE=/app/data/ecloud_sessions.json \
    ECLOUD_LOGIN_RATE_LIMIT_FILE=/app/data/ecloud_login_rate_limit.json

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates tzdata && \
    ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

COPY --from=builder /out/ctyun-dashboard /app/ctyun-dashboard

EXPOSE 8571

VOLUME ["/app/data"]

CMD ["/app/ctyun-dashboard"]
