# Stage 1: Build Vue 3 + TypeScript frontend
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build pure-Go single binary (zero CGO, supports linux/amd64 and linux/arm64)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS go-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/homenet-monitor ./cmd/homenet

# Stage 3: Minimal production runtime (non-root by default, minimal attack surface)
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata sqlite libcap iperf3 speedtest-cli \
    && addgroup -S homenet \
    && adduser -S -G homenet homenet \
    && mkdir -p /data /data/backups \
    && chown -R homenet:homenet /data

ENV TZ=Asia/Shanghai \
    HOMENET_LISTEN=0.0.0.0:8080 \
    HOMENET_DATA_DIR=/data

WORKDIR /app
COPY --from=go-builder /out/homenet-monitor /app/homenet-monitor
# Grant file capability cap_net_raw so non-root user homenet can use raw ICMP fallback when cap_add: [NET_RAW] is set
RUN setcap cap_net_raw+ep /app/homenet-monitor && apk del libcap

USER homenet
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/v1/health >/dev/null || exit 1

ENTRYPOINT ["/app/homenet-monitor"]
