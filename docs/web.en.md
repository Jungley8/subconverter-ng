# Web UI

`subconverter-ng` bundles a lightweight visual Web UI into the binary with `go:embed`. You need no extra service or build step.

## Open the Web UI

Start the service, then open the root URL in your browser:

```
http://127.0.0.1:25500/
```

The port depends on `--listen` or `SUBNG_LISTEN`. The default port is `25500`.

## Top Bar

The top bar provides two tabs: **Subscription Converter** and **My Subscriptions**. It also includes a theme toggle with Light, Dark, and System modes.

## Subscription Converter

The converter uses a three-step primary workflow on the left. On desktop screens, a sticky result panel stays visible on the right.

### Step 1: Subscription links

Paste subscription URLs or node links into the text box, one per line. The converter joins multiple lines with `|`.

You can also use the action buttons above the input:

- **Import from library**: Load saved entries from **My Subscriptions**.
- **Save to library**: Bookmark the current links into **My Subscriptions**.
- **Clear**: Empty the link box.

### Step 2: Target client

Pick an output client from the visual 8-card selector: `clash`, `singbox`, `surge`, `shadowrocket`, `quanx`, `loon`, `v2ray`, and `ssd`.

Contextual options appear only when you select a matching client:

- **Clash**: Enable **Provider mode** (`provider=true`, mihomo-only) and set `provider_interval` in seconds.
- **sing-box**: Pick a kernel version pill (`1.14+`, `1.12`, `1.11`) or type a custom version.
- **Shadowrocket**: A notice recommends `Clash` for home-screen subscriptions and provides a one-click switch button.
- **V2Ray / SSD**: A notice explains node-only output and offers an optional toggle for external rename configs.

### Step 3: Routing rules

Choose an external `config.ini` rule file (subconverter / ACL4SSR compatible).

The external `config.ini` controls routing rules, node filtering (`include_remarks` / `exclude_remarks` / `exclude_protocol`), renaming (`rename`), and emoji behavior (`add_emoji` / `remove_old_emoji`). Set [URL Parameters](url-params.md) when you need per-request overrides. The Web UI omits these controls to prevent silent overrides.

When the server defines `config_presets` (or `SUBNG_CONFIG_PRESETS`), a preset dropdown appears. Select a preset to fill the URL, or type a custom URL.

> **Security notice**: Anyone who reaches the server can read `config_presets` URLs. Never place private tokens in preset URLs.

### Advanced settings

The **Advanced settings** accordion starts collapsed. Its header shows live summary badges for active overrides and a one-click reset button.

Expand it to access two grouped sections:

1. **Node & connection options**:
   - Toggle `dedup`, `sort`, `fdn`, `scv`, `udp`, `tfo`, `append_type`, and `tailscale`.
   - The UI dims options that do not apply in Provider mode or node-only targets.
2. **Network fetch**:
   - Set `ua` from preset User-Agents or custom text.
   - Set an upstream `proxy` for this request only.
   - The server fetches subscriptions through `proxy`. Use an address reachable from the server, not `127.0.0.1`.

All option names match the [URL Parameters](url-params.md) reference.

### Result & Delivery Panel

Before you generate a link, the sticky panel displays a live configuration summary.

Click **Generate subscription link** to build the full `/sub?...` URL. If you change settings afterward, a banner prompts you to regenerate.

The panel includes these delivery controls:

- **Copy / Preview / Toggle**: Copy the generated link, preview converted output in a new tab, or switch between the shortlink and original long URL.
- **Built-in shortlink (optional)**: Appears when the server enables `shortlink.enabled: true`.
  - Enter an optional custom alias (when `allow_custom_key` is on) and an API token.
  - The browser keeps the token in `sessionStorage` only and sends it via `Authorization: Bearer`.
  - Generating a shortlink switches the displayed URL, preview link, and QR code to the shortlink.
  - When an alias exists and the server sets `api_access_token`, update its target in place (`PUT /short/{id}`).
- **QR code**: Scan the QR code directly. If a long URL exceeds QR capacity, the UI clears the QR code and prompts for a shortlink.

## My Subscriptions

**My Subscriptions** manages multiple providers, private nodes, and dedicated lines in a responsive card grid.

Each card stores optional metadata:

- **Name / Label**: Identify the provider, such as "Primary" or "Backup Line".
- **Subscription or node URL**: Store HTTP(S) subscriptions or single node links (`vless://`, `vmess://`, `ss://`).
- **Official website**: Open the provider portal in a new tab (`noopener noreferrer`) for renewals.
- **Expiration date**: Track remaining days with a yellow alert within 7 days and a red alert after expiration.
- **Traffic reset day**: Set a monthly reset day (1–31) or a custom reset note.
- **Cost & billing cycle**: Record amount, currency, and cycle (monthly, quarterly, semi-annual, annual, two-year, or one-time).
- **Notes**: Save account emails, plan details, or promo codes.

Key management tools:

- **Monthly cost estimation**: The top summary calculates your estimated monthly spend from recorded billing cycles.
- **Batch conversion**: Select multiple subscription cards and send them to **Subscription Converter** in one click.
- **JSON backup & restore**: Download a JSON file or copy backup text. Restore by merging (dedup by URL) or overwriting all entries.

## Privacy & Architecture

- **Current host base**: Generated links use `window.location.origin`, so local and remote deployments work identically.
- **Self-contained assets**: The page inlines all CSS and JS with no external CDN requests.
- **Local storage privacy**: The browser keeps all form settings and library items in `localStorage` only. It never uploads them to a server.
