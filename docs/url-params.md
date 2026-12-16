# URL 参数

`GET /sub` 的查询参数，尽量与 [tindy2013/subconverter](https://github.com/tindy2013/subconverter) 保持兼容，老链接可直接替换。

## target 取值

`target` 选择输出格式，支持 `name[/version]` 语法附带目标内核版本（见下方「版本门控」）。支持的值（含常见别名）：

| target | 别名 | 输出 | Content-Type |
|---|---|---|---|
| `clash` | `clash.meta` `clashr` | Clash.Meta / mihomo YAML | `text/yaml` |
| `singbox` | `sing-box` | sing-box JSON | `application/json` |
| `surge` | | Surge `.conf`（含 `[Proxy]`/`[Proxy Group]`/`[Rule]`） | `text/plain` |
| `shadowrocket` | `shadow-rocket` | Surge 风格托管 conf（Shadowrocket 需在底部「配置」页添加；若在首页添加订阅推荐选 clash） | `text/plain` |
| `quanx` | `quantumultx` `quantumult-x` | Quantumult X 资源配置 | `text/plain` |
| `loon` | | Loon `.conf` | `text/plain` |
| `v2ray` | `mixed` `v2rayn` `ss` `ssr` `trojan` | base64 节点订阅（ss/vmess/vless/trojan/hysteria2/tuic 分享链接） | `text/plain` |
| `ssd` | `shadowsocksdroid` | SSD 订阅（`ssd://` + base64 JSON，**仅 Shadowsocks**） | `text/plain` |

`v2ray` 的别名 `ss` / `ssr` / `trojan` / `mixed` 输出同一份 base64 混合节点列表：这些客户端都接受混合列表，按类型过滤反而会丢掉节点。`surfboard` 是 `surge` 的别名，输出的 Surge 配置 Surfboard 可直接导入。

## 订阅输入格式（`url=`）

`url=` 指向的内容会按形状自动识别，不需要额外参数：

| 输入 | 说明 |
|---|---|
| base64 链接列表 | 最常见：解出后每行一个分享链接（`ss://` `ssr://` `vmess://` `vless://` `trojan://` `hysteria2://` `tuic://` `anytls://` `wireguard://` 等） |
| Clash / Clash.Meta YAML | `proxies:` 文档，直接解析 |
| sing-box JSON | 完整配置或 `outbounds` 数组 |
| Surge `.conf` 或 `[Proxy]` 节点行 | `名称 = ss, host, port, ...` |
| Quantumult X 资源 | `shadowsocks=host:port, method=..., tag=...`（也认 `[server_local]` 等分段；过滤/重写段忽略） |
| `ssd://` URI | base64 JSON，旧机场常见；单个 URI 即可，不需要能 HTTP 访问 |
| 单个分享链接 | 直接把 `vless://...` 这类链接填进 `url=`，不经过抓取 |

多条来源用 `|` 分隔。每条可以加 `tag:<组名>,` 前缀（如 `tag:主力,https://...`），供分组选择器的 `!!GROUP=` 使用。

解析不了的行会跳过并在日志/`&check=true` 里计数，不会让整份转换失败。SSD 与 QuanX 资源都是**单条内容**，直接贴在 `url=` 里即可。

!!! note "协议覆盖"
    各 target 优先输出常见协议（ss/vmess/vless/trojan/hysteria2/tuic）。某 target 无法表达的协议或传输（如
    QuanX 没有 hysteria2/tuic、Loon 没有 XHTTP）会被**跳过并在日志中列出**，不会让整份配置失败。

### 版本门控（`target=name[/version]`）

`target` 可带版本后缀，如 `target=singbox/1.3.xx`（`xx` 等非数字尾段被忽略，等价于 `1.3`）或 `target=singbox/1.13.11`（即 `1.13.11`）。版本当前仅 `singbox` 消费：按协议门控，剔除老内核不支持的协议节点并计入 `SkippedNodes` / 日志（原因 `requires sing-box >= 1.x`）。未声明版本时不门控，且按当前 sing-box（1.14）schema 输出；老内核请显式声明版本。非法版本（如 `singbox/abc`）报错；其它 target 带版本会被接受并忽略。

sing-box 协议能力表（best-effort，依据 sing-box 官方 release notes）：

| 协议 | 最低 sing-box 版本 |
|---|---|
| `ss` / `socks` / `vmess` / `vless` / `trojan` / `wireguard` | 1.0 |
| `hysteria` | 1.1 |
| `tuic` | 1.2 |
| `hysteria2` | 1.5 |
| `anytls` | 1.12 |

!!! note "已知边界"
    hysteria1（v1）暂无 sing-box 出站渲染分支——无论声明的版本如何，都会以 unsupported 跳过；anytls 已支持（需 sing-box ≥ 1.12）。

#### schema 切换

除协议门控外，声明的版本还决定 sing-box 配置 schema（依据 sing-box 官方 deprecated 文档）：

| 声明版本 | schema 行为 |
|---|---|
| ≥ 1.11 | 启用规则动作：DNS 劫持 / 拒绝类规则改写为 `action: hijack-dns` / `action: reject`，不再输出 `block` / `dns` 特殊出站（1.13 起已移除，老内核会加载失败） |
| ≥ 1.12 | 启用 `rule_set` 与新 DNS 格式：`GEOSITE` / `GEOIP` 规则迁移为远程 `.srs` 规则集引用（`route.rule_set` 数组，并补 `route.default_domain_resolver`），`geoip: private` 特例迁移为 `ip_is_private: true`；DNS server 改为 `{type, server}` 新格式（1.14 移除 legacy 格式） |
| 未声明版本 | 按当前 sing-box（1.14）schema 输出（规则动作 + 新 DNS 格式 + `route.rule_set` + `route.default_domain_resolver`）。sing-box ≤ 1.11 的老内核请显式声明版本（如 `singbox/1.11`） |

!!! note
    `direct` 出站从未弃用，所有版本均保留；`rule_set` 引用不写 `download_detour`（1.14 已弃用）。

!!! note "rule_set 映射细节"
    `GEOIP` 规则仅支持两字母国家码（SagerNet/sing-geoip 只发布国家码类目）；`GEOIP,PRIVATE/LAN` 映射为内置规则项 `ip_is_private: true`，其余非国家码类目（如 `GEOIP,TWITTER`）会被跳过并在诊断中报告，避免生成 404 的 rule_set 导致内核启动失败。`GEOSITE` 类目与 sing-geosite 仓库一一对应，上游已更名的类目自动映射（`google-cn` → `google@cn`）。规则按 `TYPE,VALUE[,FLAG]` 解析：第三个字段作为尾参（如 `no-resolve`），`AND` / `OR` / `NOT` 中逗号后的余下部分整体作为值。多于三个字段、或值为空的行无法安全渲染，会被跳过并记入诊断（例如旧式 `GEOIP,PRIVATE,policy,no-resolve`），不会截断成错误规则。

## 通用参数（对所有 target 有效）

| 参数 | 说明 | 状态 |
|---|---|---|
| `target` | 输出目标（见上表），缺省 `clash` | :material-check: |
| `url` | 订阅链接，多个用 `\|` 分隔（必填）；也支持直接粘贴节点链接（如 `vless://…`、`ss://…`），单个或多个节点可不用订阅直接转换 | :material-check: |
| `config` | 外部 INI 配置 URL（分组与规则来源）；省略时用服务端 `default_config_url`（若未配置则无分组无规则） | :material-check: |
| `include` | **节点名白名单正则**：仅保留名字匹配的节点（别名 `include_remarks`）。设置后**覆盖**外部 INI 的 `include_remarks`；留空不覆盖。正则按**单条**解析，多条件写在同一个正则里（如 `(?i)(港\|HK)`） | :material-check: |
| `exclude` | **节点名黑名单正则**：剔除名字匹配的节点（别名 `exclude_remarks`）。设置后**覆盖**外部 INI 的 `exclude_remarks`；留空不覆盖。示例：`(?i)(弃用)\|(更新)\|(到期)\|(流量)\|(套餐)\|(官网)` | :material-check: |
| `template` | 用远程 sing-box JSON 模板渲染**完整配置**：值为 http(s) URL，节点与 `NotesName` 分组自动注入；指定后 target 固定为 `singbox`（扩展参数） | :material-check: |
| `insert` | 是否合并服务端配置的 `insert_url` 节点；覆盖配置默认值（见下方说明） | :material-check: |
| `sort` | 按节点名排序 | :material-check: |
| `dedup` | 去除重复节点：连接字段（类型/地址/端口/凭据/传输）完全相同的节点只保留第一个 | :material-check: |
| `append_type` | 节点名前加 `[类型]`（如 `[SS] 香港 01`） | :material-check: |
| `tailscale` | 在规则最前置入 Tailscale 直连规则（`100.64.0.0/10` 与 `fd7a:115c:a1e0::/48` 直连且 `no-resolve`） | :material-check: |
| `exclude_protocol` | 手动排除指定协议节点（多个用逗号或竖线分隔，如 `hy2,tuic`；别名 `exclude_protocols`、`exclude_types`、`filter_type`） | :material-check: |
| `emoji` | 快捷开关：`true`=去旧 emoji 后按规则统一加旗；`false`=去除 emoji 不再加。等价于 `add_emoji=<值>` 且 `remove_emoji=true` | :material-check: |
| `add_emoji` | 是否按规则给节点名前加国旗 emoji（默认 `true`） | :material-check: |
| `remove_emoji` | 是否先移除节点名中已有的 emoji（默认 `true`） | :material-check: |
| `filename` | 设置下载文件名（`Content-Disposition`） | :material-check: |
| `interval` | 客户端订阅自动更新间隔（小时，默认 24，`Profile-Update-Interval` 头） | :material-check: |
| `proxy` | **本次请求**的上游代理，由服务端发起连接，需服务端公网可达（扩展参数） | :material-check: |
| `ua` | 按请求覆盖抓取 UA，对本次请求的全部远程抓取（订阅 / 规则 / 外部配置）生效（扩展参数；Web UI 提供 UA 预设下拉自动回填）。带 `ua` 的请求不读写共享缓存：UA 是无界键空间，缓存它会让别人把已有条目挤掉；需要缓存就在服务端配置 `user_agent` | :material-check: |
| `nocache` | `1` 时绕过本次请求的 TTL 缓存，强制重新抓取 | :material-check: |
| `flushcache` | `1` 时先清空整个共享缓存再处理本次请求（另有 `GET /flushcache` 端点） | :material-check: |
| `check` | `true` 时不返回配置，改返回本次转换的 **JSON 诊断报告**（见下） | :material-check: |

## 节点处理参数（部分 target 有效）

| 参数 | 说明 | 适用 target |
|---|---|---|
| `udp` | 强制所有节点开启 UDP | clash / surge 系 / sing-box |
| `tfo` | TCP Fast Open | clash（其余 target 暂不体现） |
| `scv` | skip-cert-verify（跳过证书校验） | clash / surge 系 / sing-box；v2ray 体现为分享链接的 `insecure` |
| `fdn` | 过滤 Clash.Meta 不支持的节点（如已废弃加密的 Shadowsocks） | 主要针对 clash |

## 仅 Clash 有效

| 参数 | 说明 | 状态 |
|---|---|---|
| `list` | 仅输出节点列表（`proxies:`），不含分组与规则 | :material-check: |
| `expand` | `true`（默认）把规则内联进配置；`false` 改为输出 `rule-providers` 引用远程规则 | :material-check: |
| `provider` | proxy-provider 模式：输出 `proxy-providers` 骨架，客户端自行拉取/更新节点（见下） | :material-check: |
| `provider_interval` | provider 更新间隔（秒），默认 86400；仅 `provider=true` 时消费。不要与 `interval`（小时，客户端订阅间隔）混用 | :material-check: |

### Provider 模式（`&provider=true`）

与原版 subconverter 的 `clash.proxy-provider` 模板思路一致：转换器不再抓取/内联节点，
而是生成含 `proxy-providers` 的 Clash.Meta 骨架，由 mihomo 客户端按 `provider_interval` 自行
拉取订阅并更新节点（分组/规则保持服务端模板编排）。

- 每个 http(s) 的 `url=` 条目 → 一个 `sub-N` provider；`ss://` 等分享链接条目仍被解析为本地内联节点
- `&ua=` → provider 的 `header.User-Agent`；`&include=` / `&exclude=` → `filter` / `exclude-filter`（对客户端新拉取的节点持续生效）；`&udp` / `&tfo` / `&scv` → `override`
- 分组：INI `custom_proxy_group` 的 `[]字面量` 保持 `proxies:` 成员；**正则选择器映射为组级 `filter` + `use:`**（mihomo 原生能力，region 分组照常工作）；无外部配置时生成「🚀 节点选择 / ♻️ 自动选择」最小分组
- **不适用**：emoji、rename、fdn、dedup 等服务端节点处理不作用于 provider 载荷（客户端看到机场原始节点）；协议版本门控同理
- 与 `template=` 或非 clash 的显式 `target=` 同用会返回 400

#### 什么时候用 provider 模式

| 你的情况 | 用哪种 | 原因 |
|---|---|---|
| 想改节点名（emoji、rename、`&include`/`&exclude` 改显示） | 普通模式 | provider 载荷由客户端直连机场，转换器看不到节点 |
| 机场节点多、经常换，希望客户端自动更新 | provider 模式 | 客户端按 `provider_interval` 拉取，不经过转换器 |
| 机场限制 UA、需要 `&ua=` | 两种都行 | 普通模式改抓取 UA；provider 模式写入 `header.User-Agent` |
| 需要 `&fdn` / `&dedup` / `&exclude_protocol` 生效 | 普通模式 | 这几项对 provider 载荷不生效 |
| 客户端不是 mihomo 内核 | 普通模式 | `proxy-providers` 是 mihomo 扩展，其它客户端读不懂 |

## 诊断报告（`&check=true`）

同一个转换，返回 JSON 报告而不是配置。用于「导入成功，但少了东西」时定位原因：

```bash
curl -s 'http://127.0.0.1:25500/sub?target=clash&url=...&config=...&check=true'
```

```json
{
  "target": "clash",
  "content_type": "text/yaml; charset=utf-8",
  "output_bytes": 18234,
  "provider": false,
  "nodes": 42,
  "skipped_lines": 3,
  "unsupported_nodes": [],
  "empty_groups": ["🇯🇵 JP"],
  "dropped_rules": ["IP-CIDR,10.0.0.0/8,no-resolve,extra,DIRECT"],
  "duplicates": 0,
  "deprecated": 0,
  "filtered_remarks": 0,
  "excluded_protocols": 0,
  "subscription_userinfo": "upload=0; download=0; total=0; expire=0"
}
```

| 字段 | 含义 |
|---|---|
| `target` | 实际使用的目标，声明了版本时带版本（如 `singbox/1.13`） |
| `nodes` | 输出节点数；`provider=true` 时只统计内联的分享链接节点 |
| `skipped_lines` | 订阅中无法解析的行数。只给数量，不回显内容：无法解析的行通常仍是含密码的分享链接 |
| `unsupported_nodes` | 目标格式无法承载、被丢弃的节点名 |
| `empty_groups` | 选择器没匹配到任何节点的分组（已填入 `DIRECT`）。通常是正则写错，或机场改了节点名 |
| `dropped_rules` | 无法安全渲染的规则，例如超过三个字段的行 |
| `duplicates` / `deprecated` / `filtered_remarks` / `excluded_protocols` | `&dedup` / `&fdn` / `&include` / `&exclude` / `&exclude_protocol` 移除的节点数 |
| `subscription_userinfo` | 机场返回的流量/到期信息（没有该响应头时省略） |

响应头带 `Cache-Control: no-store`。`check=true` 只改变响应内容，抓取、缓存、限流的处理与正常转换相同。

!!! note "其它 target 的规则处理"
    surge 系 / quanx / sing-box 统一把规则**展开为内联规则**（远程规则集会被抓取并逐条转换为目标语法）；
    例外：sing-box 声明版本 ≥ 1.12 时，`GEOIP` / `GEOSITE` 保留为远程 `rule_set` 引用，由客户端自行下载。
    目标格式不支持的规则类型（如 Surge 无 `GEOSITE`/`IP-SUFFIX`）会被丢弃并记入日志。v2ray base64 订阅**不含规则**，由客户端自行管理。

## insert_url（节点插入）

服务端可在配置里固定一组「插入节点」，每次转换时合并进结果（subconverter 的 `insert_url`）。
常用于把自己的中转/落地节点固定排在机场节点前面。

```yaml
# config.example.yaml
insert:
  urls:
    - https://example.com/my-extra-nodes
  prepend: true    # true=插到订阅节点前，false=插到后
  enabled: true    # 默认是否插入
```

- URL 参数 `insert` 覆盖 `enabled`：`&insert=false` 本次不插入，`&insert=true` 强制插入。
- 插入节点同样会经过过滤 / 去重 / emoji / 重命名等处理。
- 插入源抓取失败不影响主订阅转换（静默跳过）。
- 环境变量：`SUBNG_INSERT_URLS`（逗号分隔）、`SUBNG_INSERT_PREPEND`、`SUBNG_INSERT_ENABLED`。

## 兼容性接收但当前无效果

| 参数 | 说明 |
|---|---|
| `new_name` | subconverter 的旧/新命名开关；本项目默认即为新式命名，无需切换 |

!!! note "重命名 / 缓存 / 限流"
    - **rename**：外部配置里写 `rename=<正则>@<替换>`（支持 `\1` / `$1` 反向引用、空替换），批量改节点名。处理顺序：去 emoji → 重命名 → 加 emoji。
    - **缓存**：订阅与规则列表做内存 TTL 缓存（默认 300s），避免每次 `/sub` 都去 GitHub 拉规则列表被限流。缓存键由 UA、上游代理和 URL 三者组成：同一 URL 在不同 UA 或不同 `&proxy=` 下互不串缓存（`&proxy=` 由请求方指定，共用缓存会让一个人的出口内容被后来者读到）。`cache_ttl: -1s` 可关闭。
    - **限流**：`/sub` 按客户端 IP 限流（默认 30/min、burst 10），超限返回 `429 + Retry-After`；`/version` 与 Web 界面不受限。详见 `config.example.yaml`。
    - **Subscription-Userinfo**：机场返回的流量 / 到期头会透传给客户端。

!!! note "emoji 行为（对齐 subconverter）"
    处理顺序：**先 `remove_emoji` 去旧 → 再 `add_emoji` 按正则规则加新旗**。规则取自外部配置的
    `emoji=<正则>,<emoji>` 行；未配置时使用内置默认规则集（移植自 subconverter，95 条，已适配 Go RE2）。
    优先级：`emoji` 快捷参数 > `add_emoji`/`remove_emoji` > 外部配置 > 默认（均为 `true`）。
    想**完全保留原始名字**：`add_emoji=false&remove_emoji=false`。

!!! note "布尔参数取值"
    `true / 1 / yes / on` 为真，`false / 0 / no / off` 为假，其余按默认值处理。

## 编码提醒

`url` 和 `config` 都是完整链接，作为参数传入时**必须 URL 编码**。例如：

- 原始：`https://github.com/you/clash-rule/raw/main/config.init`
- 编码后：`https%3A%2F%2Fgithub.com%2Fyou%2Fclash-rule%2Fraw%2Fmain%2Fconfig.init`

大多数客户端会自动处理；手动拼接时记得编码。

## 内置短链接端点（`shortlink.enabled: true`）

启用内置短链后，服务端开放以下端点（未启用时除 `/short-config` 外均返回 `404`）：

| 端点 | 方法 | 鉴权与说明 |
|---|---|---|
| `/short-config` | `GET` / `HEAD` | 公开只读（`Cache-Control: no-store`），返回短链开关、自定义别名、鉴权状态、`can_manage`、`base_url` 与 `path_prefix` |
| `/short` | `POST` | 需 `Content-Type: application/json`（否则 `415`），启用 `api_access_token` 时需鉴权。接收 `{"url"\|"query", "key"?, "ttl"?}`，入库前自动剥离 `token`/`flushcache`/`nocache`/`check` 并执行与 `/sub` 一致的参数与 SSRF 校验。新建返回 `201`，幂等去重命中返回 `200`，自定义别名冲突返回 `409`，达容量上限返回 `507` |
| `/short/{id}` | `PUT` / `DELETE` | 仅配置了 `api_access_token` 时可用（匿名模式强制返回 `403`）。`PUT` 原地更新目标参数与可选 TTL（`200`），`DELETE` 删除短链（`204`），不存在或已过期返回 `404` |
| `{path_prefix}{id}` | `GET` / `HEAD` | 默认 `/s/{id}`（可配置为 `/`），免 API Token（短链即访问凭证），受限流保护，纯内存 O(1) 解析并进程内直出订阅配置；响应附 `Cache-Control: private, no-store` 与 `Referrer-Policy: no-referrer`。查询参数仅透传 `?check=true` 与 `?nocache=1`，禁止覆写 `url`/`config`/`target` 等转换参数 |
