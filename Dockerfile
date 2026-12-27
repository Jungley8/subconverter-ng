# syntax=docker/dockerfile:1

# ---- build stage ----
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
# version is baked into the binary via -ldflags; pass it with
# --build-arg VERSION=$(git describe --tags --always --dirty).
# Defaults to "dev" so plain `docker build` still works.
ARG VERSION=dev
# Module proxy for `go mod download`/`go build`. Defaults to the official Go
# proxy so GitHub Actions and overseas `docker build` runs stay fast. Developers
# behind mainland-China networks can override with
# --build-arg GOPROXY=https://goproxy.cn,direct.
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/subconverter-ng ./cmd/subconverter-ng

# ---- runtime stage ----
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 app \
    && mkdir -p /data && chown 10001:10001 /data
WORKDIR /app
USER app
COPY --from=build /out/subconverter-ng /usr/local/bin/subconverter-ng
EXPOSE 25500
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:25500/healthz || exit 1
ENTRYPOINT ["subconverter-ng", "serve", "--listen", ":25500"]
