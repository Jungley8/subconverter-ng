# Docker 部署

## 镜像

CI 会自动构建多架构（`linux/amd64` + `linux/arm64`）镜像并推送到 GHCR：

```
ghcr.io/jungley8/subconverter-ng:latest      # main 分支最新
ghcr.io/jungley8/subconverter-ng:0.17.0      # 对应 release（tag 去掉前缀 v）
```

生产环境建议固定一个 release 版本，不要跟随 `latest`。

## 最简运行

不需要过 Cloudflare、机场可直连时：

```bash
docker run -d --name subconverter-ng \
  -p 25500:25500 \
  --restart unless-stopped \
  ghcr.io/jungley8/subconverter-ng:latest
```

访问 `http://<host>:25500/sub?target=clash&url=...`。

## 带 FlareSolverr 的完整部署（推荐）

仓库根目录的 `docker-compose.yml` 已内置 FlareSolverr sidecar，用来绕过机场的 Cloudflare 盾：

```bash
git clone https://github.com/Jungley8/subconverter-ng.git
cd subconverter-ng

# 如需上游代理，先导出环境变量（可选）
export SUBNG_PROXY=socks5://host.docker.internal:1080

docker compose up -d
```

`compose` 默认拉取 `:latest`（main 分支）。生产环境固定 release，或改用本地构建：

```bash
# 固定 release 镜像
SUBNG_IMAGE=ghcr.io/jungley8/subconverter-ng:0.17.0 docker compose up -d

# 本地构建（make docker 生成 subconverter-ng:<version>）
make docker
SUBNG_IMAGE=subconverter-ng:<version> docker compose up -d
```

`compose` 会拉起两个服务：

- `subconverter-ng` —— 监听 `:25500`，已注入 `SUBNG_FLARESOLVERR_URL`
- `flaresolverr` —— 仅内网暴露，供前者调用

详见 [绕过 Cloudflare](cloudflare.md)。

## 默认外部配置（省去每次传 `config=`）

服务端可固定一套外部 INI 规则配置（`custom_proxy_group` / `ruleset` 来源，远端 URL），`/sub` 请求省略 `&config=` 时自动使用；显式传 `&config=` 时仍以请求参数为准。

```bash
export SUBNG_DEFAULT_CONFIG_URL=https://raw.githubusercontent.com/you/clash-rule/main/config.init
docker compose up -d
```

或写进配置文件（见 `config.example.yaml` 的 `default_config_url`）。

如需在 Web UI 提供多个外部配置预设，可在配置文件中设置 `config_presets`（见 `config.example.yaml`），或设置 `SUBNG_CONFIG_PRESETS`。

注意：默认配置抓取失败时**请求直接报错**，不会静默回落到无规则输出——请保证该 URL 可达（启动日志的 `default config:` 行可核对是否生效，token 已脱敏）。

## 环境变量

| 变量 | 说明 | 示例 |
|---|---|---|
| `SUBNG_LISTEN` | 监听地址 | `:25500` |
| `SUBNG_PROXY` | 全局上游代理 | `socks5://127.0.0.1:1080` |
| `SUBNG_FLARESOLVERR_URL` | FlareSolverr 端点 | `http://flaresolverr:8191/v1` |
| `SUBNG_USER_AGENT` | 抓订阅的 UA | `clash-verge/v1.6.0` |
| `SUBNG_DEFAULT_CONFIG_URL` | 默认外部 INI 规则配置（远端 URL） | `https://raw.githubusercontent.com/.../config.ini` |
| `SUBNG_CONFIG_PRESETS` | Web UI 外部配置预设列表（JSON 数组） | `[{"name":"...","url":"..."}]` |
| `SUBNG_API_ACCESS_TOKEN` | 管理与接口鉴权 Token（启用短链时推荐设置） | `your-secret-token` |
| `SUBNG_SHORTLINK_ENABLED` | 启用内置短链服务（默认 `false`） | `true` |
| `SUBNG_SHORTLINK_STORE_PATH` | 短链 JSON 持久化文件路径（启用时必填） | `/data/shortlinks.json` |
| `SUBNG_SHORTLINK_BASE_URL` | 生成短链的对外基础地址（可选） | `https://<your-domain>` |
| `SUBNG_SHORTLINK_PATH_PREFIX` | 短链访问路径前缀（默认 `/s/`，支持 `/`） | `/s/` 或 `/` |
| `SUBNG_SHORTLINK_ALLOW_CUSTOM_KEY` | 是否允许自定义短链别名（默认 `true`） | `true` |
| `SUBNG_SHORTLINK_ALLOW_ANONYMOUS` | 未设 API Token 时是否允许匿名创建短链（默认 `false`） | `false` |
| `SUBNG_SHORTLINK_MAX_ENTRIES` | 最大短链数量上限（默认 `1000`，上限 `10000`） | `1000` |
| `SUBNG_SHORTLINK_DEFAULT_TTL` | 默认过期时间（`0s` 表示永不过期，支持 `24h` / `7d`） | `720h` |

## 启用内置短链与数据持久化

容器镜像已预先创建 `/data` 目录并归属非 root 运行用户（`uid 10001`），可直接挂载命名卷持久化短链数据：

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

- 未设置 `SUBNG_API_ACCESS_TOKEN` 时，必须显式开启 `SUBNG_SHORTLINK_ALLOW_ANONYMOUS=true` 才能启动短链服务，且 `PUT /short/{id}` 与 `DELETE /short/{id}` 会强制返回 `403`（Fail-Closed）。
- 若使用独立短链域名，可将 `SUBNG_SHORTLINK_BASE_URL` 设为该域名并将 `SUBNG_SHORTLINK_PATH_PREFIX` 设为 `/`。

## 私有镜像拉取

本仓库的 GHCR 镜像已设为 **public**，可直接拉取。如果你 fork 后自建，GHCR 包默认私有——在仓库 Packages 设置里把镜像设为 **public**，或先登录：

```bash
echo $GITHUB_TOKEN | docker login ghcr.io -u <你的用户名> --password-stdin
docker pull ghcr.io/jungley8/subconverter-ng:latest
```

## 校验镜像签名

发布镜像使用 cosign keyless 签名。0.17.0 起的版本已签名；更早的版本没有签名。安装 [cosign](https://docs.sigstore.dev/cosign/installation/) 后先验证，再运行：

```bash
cosign verify ghcr.io/jungley8/subconverter-ng:0.17.0 \
  --certificate-identity-regexp 'https://github.com/Jungley8/subconverter-ng/.github/workflows/docker.yml@refs/(heads/main|tags/v.*)' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## 启动输出

`serve` 启动时会打印版本号和**当前生效的配置摘要**，便于核对环境变量 / 配置文件是否被正确加载。敏感信息（代理密码、订阅 token）会自动脱敏，可安全用于日志：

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

- 代理凭据只保留用户名，密码显示为 `***`。
- 订阅 / 插入链接只保留 `scheme://host`，路径与查询参数中的 token 一律隐藏为 `/***`。

## 健康检查

```bash
curl http://127.0.0.1:25500/healthz
# ok
curl http://127.0.0.1:25500/version
# subconverter-ng 0.17.0
```
