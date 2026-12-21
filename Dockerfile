# BuildKit runs the Go toolchain natively, including for a second Linux architecture.
FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS compile
WORKDIR /workspace
COPY . .
ARG TARGETARCH
RUN --network=none --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" \
    go build -buildvcs=false -trimpath -ldflags="-s -w" -o /release/ctyun-dashboard ./cmd/ctyun-dashboard
RUN mkdir /release/notices && \
    cp LICENSE /release/notices/LICENSE && \
    cp "$(go env GOROOT)/LICENSE" /release/notices/GO-LICENSE.txt && \
    cp app/ecloud_engine/LICENSE /release/notices/ECLOUD-LICENSE.txt && \
    sed 's/\r$//' app/static/qr.js | sed -n '/^MIT License · Copyright (c) 2009 Kazuhiko Arase$/,/^SOFTWARE\.$/p' > /release/notices/QR-LICENSE.txt && \
    grep -qx 'SOFTWARE\.' /release/notices/QR-LICENSE.txt

FROM debian:bookworm-slim AS dashboard
ENV CTYUN_DATA_DIR=/app/data PORT=8571 CTYUN_BIND=0.0.0.0 TZ=Asia/Shanghai
# Credentials and session files default to CTYUN_DATA_DIR in the Go clients.
WORKDIR /app
COPY --from=compile /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=compile /usr/share/zoneinfo/ /usr/share/zoneinfo/
COPY --from=compile /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
COPY --from=compile /usr/share/doc/ca-certificates/copyright /usr/share/doc/ca-certificates/copyright
COPY --from=compile /usr/share/doc/tzdata/copyright /usr/share/doc/tzdata/copyright
COPY --from=compile /release/ /app/
VOLUME /app/data
EXPOSE 8571/tcp
CMD ["/app/ctyun-dashboard"]
