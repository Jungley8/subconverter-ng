# syntax=docker/dockerfile:1

# ---- build stage ----
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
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
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 app
WORKDIR /app
USER app
COPY --from=build /out/subconverter-ng /usr/local/bin/subconverter-ng
EXPOSE 25500
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:25500/healthz || exit 1
ENTRYPOINT ["subconverter-ng", "serve", "--listen", ":25500"]
