# Docker Deployment

## Images

CI automatically builds multi-arch (`linux/amd64` + `linux/arm64`) images and pushes them to GHCR:

```
ghcr.io/jungley8/subconverter-ng:latest      # latest on the main branch
ghcr.io/jungley8/subconverter-ng:0.17.0      # the corresponding release (drop the v prefix)
```

Pin a release version in production instead of following `latest`.

## Minimal run

When you don't need the Cloudflare bypass and the provider is directly reachable:

```bash
docker run -d --name subconverter-ng \
  -p 25500:25500 \
  --restart unless-stopped \
  ghcr.io/jungley8/subconverter-ng:latest
```

Visit `http://<host>:25500/sub?target=clash&url=...`.

## Full deployment with FlareSolverr (recommended)

The `docker-compose.yml` at the repo root already bundles a FlareSolverr sidecar to bypass providers' Cloudflare challenges:

```bash
git clone https://github.com/Jungley8/subconverter-ng.git
cd subconverter-ng

# Export an upstream proxy first if needed (optional)
export SUBNG_PROXY=socks5://host.docker.internal:1080

docker compose up -d
```

`compose` pulls `:latest` (the main branch) by default. Pin a release in production, or use a local build:

```bash
# Pin a release image
SUBNG_IMAGE=ghcr.io/jungley8/subconverter-ng:0.17.0 docker compose up -d

# Local build (make docker produces subconverter-ng:<version>)
make docker
SUBNG_IMAGE=subconverter-ng:<version> docker compose up -d
```

`compose` brings up two services:

- `subconverter-ng` — listens on `:25500`, with `SUBNG_FLARESOLVERR_URL` injected
- `flaresolverr` — exposed on the internal network only, for the former to call

See [Bypass Cloudflare](cloudflare.md) for details.

## Default external config (skip `config=` on every request)

The server can pin one remote external INI rules config (the `custom_proxy_group` /
`ruleset` source) that `/sub` requests use when they omit `&config=`. An explicit
`&config=` param always wins.

```bash
export SUBNG_DEFAULT_CONFIG_URL=https://raw.githubusercontent.com/you/clash-rule/main/config.init
docker compose up -d
```

Or set `default_config_url` in the config file (see `config.example.yaml`).

To offer presets in the Web UI, set `config_presets` in the config file (see `config.example.yaml`) or set `SUBNG_CONFIG_PRESETS`.

Note: when the default config fetch fails, **the request errors out** instead of
silently falling back to a rules-less output — keep that URL reachable (check the
`default config:` line in the startup log; tokens are redacted).

## Environment variables

| Variable | Description | Example |
|---|---|---|
| `SUBNG_LISTEN` | Listen address | `:25500` |
| `SUBNG_PROXY` | Global upstream proxy | `socks5://127.0.0.1:1080` |
| `SUBNG_FLARESOLVERR_URL` | FlareSolverr endpoint | `http://flaresolverr:8191/v1` |
| `SUBNG_USER_AGENT` | UA used when fetching subscriptions | `clash-verge/v1.6.0` |
| `SUBNG_DEFAULT_CONFIG_URL` | Default external INI rules config (remote URL) | `https://raw.githubusercontent.com/.../config.ini` |
| `SUBNG_CONFIG_PRESETS` | Web UI external config presets (JSON array) | `[{"name":"...","url":"..."}]` |
| `SUBNG_API_ACCESS_TOKEN` | API authentication token (recommended when shortlinks are enabled) | `your-secret-token` |
| `SUBNG_SHORTLINK_ENABLED` | Enable built-in shortlink service (default `false`) | `true` |
| `SUBNG_SHORTLINK_STORE_PATH` | Shortlink JSON persistence file path (required when enabled) | `/data/shortlinks.json` |
| `SUBNG_SHORTLINK_BASE_URL` | Public base URL for generated shortlinks (optional) | `https://<your-domain>` |
| `SUBNG_SHORTLINK_PATH_PREFIX` | Shortlink resolution path prefix (default `/s/`, supports `/`) | `/s/` or `/` |
| `SUBNG_SHORTLINK_ALLOW_CUSTOM_KEY` | Allow custom shortlink aliases (default `true`) | `true` |
| `SUBNG_SHORTLINK_ALLOW_ANONYMOUS` | Allow anonymous creation when no API token is set (default `false`) | `false` |
| `SUBNG_SHORTLINK_MAX_ENTRIES` | Maximum stored shortlinks (default `1000`, max `10000`) | `1000` |
| `SUBNG_SHORTLINK_DEFAULT_TTL` | Default expiration TTL (`0s` means never expire; supports `24h` / `7d`) | `720h` |

## Built-in shortlinks and persistent volume

The container image pre-creates `/data` owned by the non-root runtime user (`uid 10001`), so a named volume can be mounted directly:

```bash
docker run -d --name subconverter-ng \
  -p 25500:25500 \
  -v subng_data:/data \
  -e SUBNG_API_ACCESS_TOKEN=replace-with-strong-token \
  -e SUBNG_SHORTLINK_ENABLED=true \
  -e SUBNG_SHORTLINK_STORE_PATH=/data/shortlinks.json \
  --restart unless-stopped \
  ghcr.io/jungley8/subconverter-ng:latest
```

- When `SUBNG_API_ACCESS_TOKEN` is unset, `SUBNG_SHORTLINK_ALLOW_ANONYMOUS=true` must be explicitly set to start with shortlinks enabled, and `PUT /short/{id}` / `DELETE /short/{id}` fail closed with `403`.
- For a dedicated short domain, set `SUBNG_SHORTLINK_BASE_URL` to your domain and `SUBNG_SHORTLINK_PATH_PREFIX=/`.

## Pulling a private image

This repository's GHCR images are **public** and can be pulled directly. GHCR packages are private by default for forks — set the image to **public** in the repo's Packages settings, or log in first:

```bash
echo $GITHUB_TOKEN | docker login ghcr.io -u <your-username> --password-stdin
docker pull ghcr.io/jungley8/subconverter-ng:latest
```

## Verifying the image signature

Release images are signed with cosign keyless. Images from 0.17.0 are signed; earlier versions are not. Install [cosign](https://docs.sigstore.dev/cosign/installation/) and verify before running:

```bash
cosign verify ghcr.io/jungley8/subconverter-ng:0.17.0 \
  --certificate-identity-regexp 'https://github.com/Jungley8/subconverter-ng/.github/workflows/docker.yml@refs/(heads/main|tags/v.*)' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Startup output

On `serve` startup the program prints the version and a **summary of the
effective config**, so you can confirm your env vars / config file were loaded
correctly. Secrets (proxy passwords, subscription tokens) are redacted, so the
output is safe to keep in logs:

```text
subconverter-ng 0.17.0
  listen:         :25500
  user-agent:     (built-in default)
  upstream proxy: socks5://user:***@127.0.0.1:1080
  flaresolverr:   http://flaresolverr:8191/v1
  fetch timeout:  30s
  fetch cache:    300s (default)
  rate limit:     30/min, burst 10
  insert urls:    1 (enabled, prepend)
    - https://air.com/***
  default config: https://raw.githubusercontent.com/you/clash-rule?token=***
listening on :25500
```

- Proxy credentials keep only the username; the password shows as `***`.
- Subscription / insert links keep only `scheme://host`; any token in the path or query is hidden as `/***`.

## Health check

```bash
curl http://127.0.0.1:25500/healthz
# ok
curl http://127.0.0.1:25500/version
# subconverter-ng 0.17.0
```
