# frontmux-relay UI Architecture & Core Integration Specification

**Project:** [https://github.com/onmux/frontmux-relay](https://github.com/onmux/frontmux-relay) (`v1.1.0`)

This document defines how a graphical UI (`frontmux_ui.py` or any future desktop/web frontend) communicates with the `frontmux-relay` Rust core without modifying the core binary.

## 1. UI Layout (Global Top Bar + 5 Tabs)

### A. Global Top Bar
Visible across all tabs:
- **Engine Selector (`relay_backend`)**: `cloudflare` | `google` | `render` | `vercel` | `netlify` | `supabase` | `custom` (presets: `google-cloud-run`, `fly-io`, `deno-deploy`, `aws-lambda`, plus user-defined custom/VPS profiles).
- **Proxy Mode (`proxy_mode`)**: `mixed` | `dual` | `http` | `socks5`
- **Active Listen Indicator**:
  - `mixed` -> `Mixed :<port>` (default `8085`)
  - `http` -> `HTTP :<port>` (default `8085`)
  - `socks5` -> `SOCKS5 :<socks_port>` (default `8086`)
  - `dual` -> `HTTP :<port> | SOCKS5 :<socks_port>`
- **Start / Stop Toggle**: Validates that the active engine has at least one real relay URL (blocking startup with guidance if empty), then spawns or terminates `frontmux-relay --config <path> --no-prompt`.
- **Browser Launcher**: `Auto`, `Chrome`, `Edge`, `Brave`, or `Custom` using an isolated `--user-data-dir=./browser_profile` and `--proxy-server=socks5://...` (in `socks5` mode) or `--proxy-server=http://...`.
- **Theme Toggle**: `Dark` / `Light` (saved in `ui_prefs.json`).

### B. Tab 1 — `Control & Console`
- **Status Bar**: Running/Stopped indicator, active engine, aggregate `Up / Down` byte counters, `Save Config`, `Copy Log`, `Save .txt`, `Clear`.
- **Live Console**: Color-coded stream of `stdout`/`stderr` from `frontmux-relay` (`error`/`failed` -> Red, `101 OK`/`[OK]` -> Green, `[cf-ws]`/`[mux]` -> Cyan, `[direct]` -> Amber).

### C. Tab 2 — `Engine Setup` (Dynamic per Active Engine)
Renders only the controls relevant to the selected `relay_backend`:
- **Relay URLs**: Multi-line vertically scrollable input (comma- or newline-separated, `0` URLs by default; ghost placeholder examples are shown in the UI only and never saved to `config.json`).
- **Auth Key & Custom SNI**: Shared `AUTH_KEY` and optional SNI override (empty = use each URL's hostname).
- **Transport & WebSocket Multiplexing (`X-Mux: 1`)**: Available on `cloudflare`, `render`, and `custom` (`websocket` | `http`). `ws_mux` defaults to `false` and is locked `false` whenever transport is `http`.
- **Clean IPs (Manual)**: Always visible and active on every engine, independent of the scanner.
- **Use Scanner Clean IPs**: `Auto` (detects each URL's CDN automatically), `Cloudflare`, `Google`, `Fastly`, or `Vercel`. Toggling ON/OFF preserves saved scanner pools.
- **TLS ClientHello Fragmentation**: `enabled`, `min_len`, `max_len`, `min_delay_ms`, `max_delay_ms`.
- **Google Apps Script Extras**: `direct_domains` list + live quota/health table (`id`, `state`, `calls_used`, `remaining_quota`, `avg_latency_ms`, `bytes_sent`, `bytes_received`).
- **MITM Root CA Card**: Shown only for HTTP/MITM engines (`google`, `vercel`, `netlify`, `supabase`, `cloudflare`/`render`/`custom` in `http` mode) with `Check CA`, `Install CA`, and `Remove CA`.

### D. Tab 3 — `IP Scanner`
- **Provider**: `Cloudflare`, `Google`, `Fastly`, or `Vercel` (writes to shared provider pools in `config.json`).
- **Scan Tier (`--scan-mode`)**: `blink` (100), `quick` (200), `standard` (500, default), `deep` (1000), `bathyal` (1500), `abyssal` (continuous 1500-IP waves).
- **Stop & Save (`Ctrl+S`)**: Stops `Bathyal`/`Abyssal` scans cleanly and saves all discovered IPs.

### E. Tab 4 — `Network & Settings`
- Core executable path, `config.json` path, `custom_browser_path`
- `bind_host` (`127.0.0.1`), `port` (`8085`), `socks_port` (`8086`)
- `log_level` (`info` default, `error`, `warn`, `debug`, `trace`)
- `clean_ip_cache` (`true` = reuse saved Clean IPs on startup; `false` = auto-scan on startup)
- `request_timeout_secs`, `batch_window_ms`, `max_batch_size`, `daily_quota_per_script`, `follow_redirects`
- Reset Network Defaults / Factory Reset

### F. Tab 5 — `Help & Guide`
- Built-in quick-start checklist, per-relay deployment summary, scanner notes, and troubleshooting tips.

## 2. Core Interaction Contracts

### A. Process & CLI Contract
- **Start Proxy:** `<exe> --config <config.json> --no-prompt`
- **Install CA (OS Store):** `<exe> --install-cert`
- **Run IP Scanner:** `<exe> --scan-cf --scan-mode <tier> --config <config.json> --save --no-prompt` (also `--scan-ip`, `--scan-fastly`, `--scan-vercel`). Reload `config.json` after exit code `0`.

### B. `config.json` Schema (Core <-> UI Contract)
```json
{
  "relay_backend": "cloudflare",
  "auth_key": "CHANGE_ME_AUTH_KEY",
  "proxy_mode": "mixed",
  "bind_host": "127.0.0.1",
  "port": 8085,
  "socks_port": 8086,
  "log_level": "info",
  "clean_ip_cache": true,
  "cf_worker_url": "",
  "cf_worker_urls": [],
  "cf_sni": "",
  "cf_clean_ips": [],
  "cf_scanned_clean_ips": [],
  "cf_transport": "websocket",
  "cf_ws_mux": false,
  "cf_fragment": { "enabled": true, "min_len": 3, "max_len": 10, "min_delay_ms": 5, "max_delay_ms": 15 },
  "render_url": "",
  "render_urls": [],
  "render_transport": "websocket",
  "render_ws_mux": false,
  "vercel_url": "",
  "vercel_urls": [],
  "netlify_url": "",
  "netlify_urls": [],
  "supabase_url": "",
  "supabase_urls": [],
  "script_ids": [],
  "clean_ips": [],
  "scanned_clean_ips": [],
  "fastly_scanned_clean_ips": [],
  "vercel_scanned_clean_ips": [],
  "custom_relays": []
}
```

### C. `ui_prefs.json` Schema (UI-Only State)
```json
{
  "theme": "dark",
  "browser": "Auto",
  "custom_browser_path": ""
}
```

### D. Live Telemetry API (`GET http://<bind_host>:<port>/__frontmux_status`)
Polled every `~2000 ms` while the core is running:
```json
{
  "backend": "cloudflare",
  "scripts": [
    {
      "short_id": "https://my-relay.pages.dev",
      "state": "healthy",
      "calls_used": 0,
      "remaining_quota": 20000,
      "avg_latency_ms": 120,
      "bytes_sent": 1024,
      "bytes_received": 4096,
      "last_error": null
    }
  ]
}
```

### E. OS Certificate Store Commands (Windows)
- **Check CA:** `certutil -user -store Root "frontmux-relay Root CA"` (exit code `0` = trusted)
- **Remove CA:** `certutil -user -delstore Root "frontmux-relay Root CA"`
