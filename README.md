# frontmux-relay v1.0.0

[![Core: Rust](https://img.shields.io/badge/Core-Rust-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20OpenWrt%20%7C%20macOS%20%7C%20Android-blue.svg)](#supported-platforms--building-from-source)

**frontmux-relay** is a lightweight (~2 MB), cross-platform local **HTTP / HTTPS / SOCKS5** proxy written in Rust. You deploy a small relay script to a cloud provider (such as Cloudflare, Render, Google Apps Script, Vercel, Netlify, or Supabase) or your own VPS, enter its URL and `AUTH_KEY` in `frontmux-relay`, and route your browser or system traffic through `127.0.0.1:8085`.

> **Disclaimer:** `frontmux-relay` is intended for education, network diagnostics, and authorized privacy or research testing.

## How It Works

When a network drops connections based on DNS poisoning or SNI inspection, `frontmux-relay` runs locally (`127.0.0.1:8085`), applies TLS ClientHello fragmentation and clean edge IP overrides when needed, and forwards traffic through a private relay you control.

```mermaid
flowchart LR
    App["Your Browser / App (127.0.0.1:8085)"] --> Core["frontmux-relay Core"]
    Core -->|"WebSocket + X-Mux / TLS Fragment"| WS["Cloudflare / Render / Cloud Run / Fly.io / Custom VPS"]
    Core -->|"HTTP/Batch JSON + Local Root CA"| HTTP["Google Script / Vercel / Netlify / Supabase / Lambda"]
    Core -->|"Direct Fronting (Clean IP + SNI)"| Google["Google Services"]
    WS --> Web(("Open Internet"))
    HTTP --> Web
    Google --> Web
```

## Supported Relays

All server-side relay templates are included in [`relays/`](https://github.com/onmux/frontmux-relay/tree/main/relays) (and packaged in [Releases](https://github.com/onmux/frontmux-relay/releases)).

| Relay | Transport | Needs Root CA? | TLS Fragment | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Cloudflare** (`relays/cloudflare`) | **WebSocket + Mux** / HTTP | **No** (WebSocket) | Yes | 100k req/day free; fastest option |
| **Google Apps Script** (`relays/google-apps-script`) | HTTP/Batch + Fronting | Yes | N/A | 20k req/day per Script ID (up to 100 IDs) |
| **Render** (`relays/render`) | **WebSocket + Mux** / HTTP | **No** (WebSocket) | Yes | 750 hrs/mo free; sleeps after 15m idle |
| **Vercel** (`relays/vercel`) | HTTP/Batch JSON | Yes | Optional | Works best with a Custom Domain |
| **Netlify** (`relays/netlify`) | HTTP/Batch JSON | Yes | Optional | Deno Edge Functions |
| **Supabase** (`relays/supabase`) | HTTP/Batch JSON | Yes | Optional | 500k runs/mo (disable JWT verification) |
| **Google Cloud Run** (`relays/google-cloud-run`) | **WebSocket + Mux** / HTTP | **No** (WebSocket) | Yes | 2M req/mo free tier |
| **Fly.io** (`relays/fly-io`) | **WebSocket + Mux** / HTTP | **No** (WebSocket) | Yes | Container deployment |
| **Deno Deploy** (`relays/deno-deploy`) | **WebSocket** / HTTP | **No** (WebSocket) | Yes | Deno Edge runtime |
| **AWS Lambda** (`relays/aws-lambda`) | HTTP/Batch JSON | Yes | Optional | Lambda Function URL |
| **Personal VPS** (`relays/vps`) | **WebSocket + Mux** / HTTP | **No** (WebSocket) | Optional | Add via `[3] Manage Custom Relays` |

## Quick Start for Beginners

1. **Download `frontmux-relay`** for your operating system from [Releases](https://github.com/onmux/frontmux-relay/releases).
2. **Deploy one relay** from [`relays/`](https://github.com/onmux/frontmux-relay/tree/main/relays) and set an environment/secret variable named `AUTH_KEY` to a password of your choice. For first-time users, **Cloudflare Pages** is the simplest choice because WebSocket mode does not require a Root CA certificate.
   - *Tip:* If your ISP blocks default shared domains (`*.pages.dev`, `*.vercel.app`, `*.netlify.app`, `*.onrender.com`), attach a custom domain in that provider's dashboard and use your custom domain instead.
3. **Configure `frontmux-relay`:** Launch the binary (no default relay URLs are bundled—you must enter your own). Open **`[2] Select Active Engine`** to pick your provider, then open **`[4] Configure Active Engine Settings`** (or **`[3] Manage Custom Relays`** for a personal VPS) to paste your relay URL and `Auth Key`.
   - Values shown in `[brackets]` are current settings—press **Enter** to keep them, type `back` to return one level, or type `00` in nested screens to jump back to the Main Menu.
4. **Install Root CA (HTTP relays only):** If you use `google_apps_script`, `vercel`, `netlify`, `supabase`, or `aws-lambda`, run **`[6] Tools -> [2] Repair/Install HTTPS Root CA`** once and restart your browser. WebSocket relays (`cloudflare`, `render`, `google-cloud-run`, `fly-io`, `deno-deploy`, and WebSocket custom/VPS relays) do **not** need a Root CA.
5. **Start & connect:** Select **`[1] Start Proxy Now`**, then set your browser or system proxy to **`127.0.0.1`** port **`8085`** (supports both HTTP/HTTPS and SOCKS5 on the same port in `mixed` mode).

## Command-Line Mode & Flags

Running `frontmux-relay` with no arguments opens the interactive console menu. Passing **`--no-prompt`** or **`--backend`** skips the menu completely and runs headless—ideal for `.bat` shortcuts, systemd services, Docker, Termux scripts, or desktop GUIs.

### Available Flags

| Flag | Description |
| :--- | :--- |
| `-c, --config <PATH>` | Path to `config.json` (default: `config.json` next to the binary) |
| `--no-prompt` | Skip the interactive menu and CA prompts (exit or fail cleanly if unconfigured) |
| `--menu` | Force the interactive menu even when other flags are passed |
| `-b, --backend <NAME>` | Engine: `cloudflare`, `google`, `render`, `vercel`, `netlify`, `supabase`, `custom` |
| `-m, --mode <MODE>` | Listener mode: `mixed`, `http`, `socks5`, or `dual` |
| `--host <IP>` | Bind address (default: `127.0.0.1`) |
| `-p, --port <PORT>` | HTTP / Mixed listen port (default: `8085`) |
| `--socks-port <PORT>` | Separate SOCKS5 port for `socks5` and `dual` modes (default: `8086`) |
| `--cf-url <URL>` | Cloudflare Worker/Pages URL |
| `--cf-sni <HOST>` | Optional Cloudflare TLS SNI override |
| `--vercel-url <URL>` | Vercel relay URL |
| `--vercel-sni <HOST>` | Optional Vercel TLS SNI override |
| `--netlify-url <URL>` | Netlify relay URL |
| `--netlify-sni <HOST>` | Optional Netlify TLS SNI override |
| `--script-id <ID>` | Google Apps Script ID or Web App URL (repeatable) |
| `--auth-key <KEY>` | Shared `AUTH_KEY` secret |
| `--fragment` | Enable TLS ClientHello fragmentation |
| `--log-level <LEVEL>` | `info` (default), `debug`, `trace`, `warn`, or `error` |
| `--install-cert` | Install/repair the local Root CA in the OS user trust store and exit |
| `--scan-cf` | Run the Clean IP scanner for Cloudflare |
| `--scan-ip` | Run the Clean IP scanner for Google |
| `--scan-fastly` | Run the Clean IP scanner for Fastly |
| `--scan-vercel` | Run the Clean IP scanner for Vercel |
| `--scan-mode <TIER>` | Scanner tier: `blink`, `quick`, `standard`, `deep`, `bathyal`, or `abyssal` |
| `--scan-count <N>` | Override number of candidate IPs to probe |
| `--scan-concurrency <N>` | Override concurrent scanner probes |
| `--save` | Save scanned Clean IPs back to `config.json` |
| `-h, --help` | Print CLI help and exit |

### Batch (`.bat`) & Shell Examples

**Launch from a saved `config.json` (works for all engines and multi-URL pools):**

```bat
@echo off
frontmux-relay.exe --config my_config.json --no-prompt
pause
```

**Launch Cloudflare directly from flags without editing `config.json`:**

```bat
@echo off
frontmux-relay.exe ^
  --backend cloudflare ^
  --cf-url https://your-relay.pages.dev ^
  --auth-key YOUR_SECRET_KEY ^
  --mode mixed ^
  --port 8085 ^
  --fragment ^
  --log-level info ^
  --no-prompt
pause
```

**Run a scheduled/scripted Clean IP scan and save results:**

```bash
./frontmux-relay --scan-cf --scan-mode standard --save --no-prompt
```

## Interactive Menu Guide

When launched without `--no-prompt` or `--backend`, `frontmux-relay` presents a numbered console menu:

- **`[1] Start Proxy Now`**: Validates that your active engine has at least one real relay URL configured (blocking startup with setup guidance if empty). If `Use Scanner Clean IPs` is enabled and cached IPs exist, asks whether to reuse the cache or run a fresh scan.
- **`[2] Select Active Engine`**: Lists the 10 built-in and preset engines (`cloudflare`, `google_apps_script`, `render`, `vercel`, `netlify`, `supabase`, `google-cloud-run`, `fly-io`, `deno-deploy`, `aws-lambda`) plus any custom relays you created in `[3]`.
- **`[3] Manage Custom Relays`**: Add, edit, or remove any custom WebSocket or HTTP relay (including personal VPS deployments using `relays/vps/server.js`).
- **`[4] Configure Active Engine Settings`**: An option-based editor—pick the exact field number you want to change:
  - **Relay URLs**: Supports multiple URLs per engine with automatic failover and 60-second per-endpoint cooldowns if a link fails. When adding or editing URLs, `frontmux-relay` automatically detects each URL's CDN (`Cloudflare`, `Google`, `Fastly`, or `Vercel`).
  - **Transport & WebSocket Mux (`X-Mux: 1`)**: `cloudflare`, `render`, and WebSocket `custom` relays support multiplexed WebSocket pooling (`2` persistent connections with `25s` keepalive pings and automatic fallback to standard WebSocket if a server doesn't advertise `X-Mux: 1`). Mux is automatically locked `OFF` in `http` mode.
  - **Clean IPs (Manual) vs. Use Scanner Clean IPs**:
    - `Clean IPs (Manual)` is always visible and active on every engine, independent of the scanner, and supports per-URL assignment when multiple URLs are configured.
    - `Use Scanner Clean IPs` supports **Auto** (recommended—routes each URL through its detected CDN pool), **Cloudflare**, **Google**, **Fastly**, or **Vercel**. Toggling it ON or OFF never deletes your saved scanner pools.
  - **TLS ClientHello Fragmentation**: Splits the TLS `ClientHello` packet into smaller chunks (`min_len`–`max_len` bytes with `min_delay_ms`–`max_delay_ms` delay) to bypass SNI inspection.
- **`[5] Network, Ports & Log Settings`**: Configure `bind_host`, `proxy_mode` (`mixed`, `http`, `socks5`, `dual`), HTTP/SOCKS5 ports, `log_level`, timeouts, batching, and the **Clean IP Cache** toggle (`[8]`: reuse saved Clean IPs when ON, or scan fresh IPs on startup when OFF).
- **`[6] Tools (IP Scanner & HTTPS CA)`**:
  - **`[1] Clean IP Scanner`**: Independently scan **Cloudflare**, **Google**, **Fastly**, or **Vercel** into shared provider pools across 6 tiers: `Blink` (100 IPs), `Quick` (200), `Standard` (500, default), `Deep` (1000), `Bathyal` (1500), and `Abyssal` (continuous 1500-IP waves). In `Bathyal` or `Abyssal`, press **`Ctrl+S`** (or `s` + Enter) anytime to stop and save all IPs found so far.
  - **`[2] Repair/Install HTTPS Root CA`**: Generates and trusts the local MITM Root CA needed by HTTP-only relays.
- **`[7] Help & Setup Guide`**: Built-in reference inside the terminal.
- **`[9] Reset Settings`**: Reset only network/port defaults or perform a full factory reset of `config.json`.

## Step-by-Step Relay Setup Guides

<details>
<summary><strong>1. Cloudflare Pages / Workers (Recommended — No Root CA Needed)</strong></summary>

1. Download `cf-relay.zip` from [Releases](https://github.com/onmux/frontmux-relay/releases) (or zip `relays/cloudflare/_worker.js`).
2. In the Cloudflare dashboard, go to **Workers & Pages -> Create -> Pages -> Upload assets** and upload the zip.
3. Open **Settings -> Variables and secrets**, add `AUTH_KEY` with your secret password, then **Save and Redeploy**.
4. In `frontmux-relay`: select `cloudflare` in `[2]`, open `[4]`, enter your URL (`https://your-relay.pages.dev` or your custom domain) and `Auth Key`. Enable **TLS Fragmentation** (`3-10` bytes, `5-15` ms) if `*.pages.dev` is filtered.

</details>

<details>
<summary><strong>2. Render Web Service (No Root CA Needed)</strong></summary>

1. Fork this repository on GitHub. In Render, click **+ New -> Web Service** and connect your fork.
2. Set **Root Directory** to `relays/render`, **Language** to `Node`, and **Start Command** to `node server.js`.
3. Add environment variable `AUTH_KEY` and deploy on the **Free** plan.
4. In `frontmux-relay`, select `render`, enter `https://your-service.onrender.com`, your `AUTH_KEY`, and set transport to `websocket`.

</details>

<details>
<summary><strong>3. Google Apps Script (Multi-Script Pool + Direct Google Fronting)</strong></summary>

1. Open `script.google.com` -> **New project**, paste `relays/google-apps-script/Code.gs`, and replace `CHANGE_ME_AUTH_KEY` with your password.
2. Click **Deploy -> New deployment -> Web app** (`Execute as: Me`, `Who has access: Anyone`) and copy the Web App URL.
3. In `frontmux-relay`, select `google_apps_script` in `[2]`, add one or more Web App URLs in `[4]`, run `[6] -> [1]` to scan Clean Google IPs, and install the Root CA via `[6] -> [2]`.

</details>

<details>
<summary><strong>4. Vercel, Netlify, or Supabase (Edge HTTP/Batch)</strong></summary>

- **Vercel:** Deploy `relays/vercel/`, set `AUTH_KEY` in **Settings -> Environment Variables**, and **Redeploy**. Use `https://your-app.vercel.app/api/relay`.
- **Netlify:** Deploy `relays/netlify/`, set `AUTH_KEY` in **Project configuration -> Environment variables**, and **Trigger deploy**. Use `https://your-site.netlify.app/api/relay`.
- **Supabase:** Create Edge Function `frontmux-relay` using `relays/supabase/supabase/functions/frontmux-relay/index.ts`, disable **Enforce JWT Verification**, set secret `AUTH_KEY`, and use `https://YOUR_REF.supabase.co/functions/v1/frontmux-relay`.
- Install the Root CA once via `[6] Tools -> [2]`.

</details>

<details>
<summary><strong>5. Google Cloud Run, Fly.io, Deno Deploy & AWS Lambda</strong></summary>

- **Google Cloud Run / Fly.io:** Deploy `relays/google-cloud-run/` or `relays/fly-io/` with `AUTH_KEY` set, then select `[7]` or `[8]` in `[2] Select Active Engine` and configure your URL in `[4]`.
- **Deno Deploy:** Deploy `relays/deno-deploy/main.ts` with `AUTH_KEY` set, then select `[9]` in `[2]`.
- **AWS Lambda:** Deploy `relays/aws-lambda/index.mjs` with a **Function URL** and `AUTH_KEY`, select `[10]` in `[2]`, and install the Root CA via `[6] -> [2]`.

</details>

<details>
<summary><strong>6. Personal VPS (Linux or Windows Server via Custom Relays)</strong></summary>

`relays/vps/server.js` has zero external npm dependencies and runs on any Linux or Windows server with **Node.js 18+**.

**Step 1 — Start the relay on your VPS:**
- **Quick test (Linux):**
  ```bash
  AUTH_KEY=your_secret PORT=8080 node relays/vps/server.js
  ```
- **Quick test (Windows CMD):**
  ```bat
  set AUTH_KEY=your_secret && set PORT=8080 && node relays\vps\server.js
  ```
- **Run as a background systemd service (Linux):**
  ```bash
  sudo mkdir -p /opt/frontmux-vps
  sudo cp relays/vps/server.js relays/vps/package.json /opt/frontmux-vps/
  sudo cp relays/vps/frontmux-vps.service /etc/systemd/system/
  # Edit /etc/systemd/system/frontmux-vps.service and replace CHANGE_ME_AUTH_KEY
  sudo systemctl daemon-reload
  sudo systemctl enable --now frontmux-vps
  ```

**Step 2 — Expose over HTTPS (port 443):**
Point a domain/subdomain to your VPS IP and put a TLS reverse proxy in front of `127.0.0.1:8080` with WebSocket support (for example, **Caddy**: `reverse_proxy localhost:8080`, or **Nginx** with `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";`), optionally behind Cloudflare proxy.

**Step 3 — Add your VPS in `frontmux-relay`:**
1. Open **`[3] Manage Custom Relays -> [1] Add Custom Relay`**.
2. Enter a name (e.g. `my-vps`), choose **`websocket`** (Zero-CA, recommended), paste your `https://vps.yourdomain.com` URL, and enter your `AUTH_KEY`.
3. Select it as the active engine in `[2]` (or automatically upon creation), then use **`[4] Configure Active Engine Settings`** if you want to enable `X-Mux: 1`, `Clean IPs`, or `TLS Fragmentation`.

</details>

## Wire Protocols & App Embedding

`frontmux-relay` exposes two server relay protocols and a clean headless CLI for embedding into desktop UIs, routers, or Android VPN apps:

- **WebSocket Raw TCP Tunnel (`websocket`)**: Opens a TLS connection (with optional fragmentation and clean IP override) and sends an HTTP Upgrade with `X-Auth-Key`, `X-Target-Host`, and `X-Target-Port` (or query parameters `?k=...&host=...&port=...`). Binary WebSocket frames (`opcode = 0x2`) carry raw TCP bytes end-to-end without MITM. When `ws_mux` is enabled, the client sends `X-Mux: 1` and multiplexes concurrent streams (`OPEN`, `DATA`, `CLOSE`, `MUX_PING`, `MUX_PONG`) over pooled WebSocket connections, falling back to single-stream WebSocket automatically if the server does not echo `X-Mux: 1`.
- **HTTP / Batch JSON Relay (`http`)**: Terminates local HTTPS with `frontmux-relay Root CA` and sends `POST` JSON payloads (`{"k": "...", "action": "ping"}`, single requests, or batched `{"k": "...", "q": [...]}`). Invalid auth keys return a decoy `200 OK` HTML page.
- **Embedding on Android (`jniLibs`)**: Cross-compile with `cargo ndk` (`arm64-v8a`, `armeabi-v7a`, `x86_64`), package the binary as `libfrontmux-relay.so` with `useLegacyPackaging = true`, launch it via `ProcessBuilder` with `--config <path> --mode socks5 --socks-port 8086 --no-prompt`, and point a TUN-to-SOCKS5 forwarder (such as `libhev-socks5-tunnel.so`) to `127.0.0.1:8086`.

## Troubleshooting

- **Configured correctly, but connections still time out or reset:**
  1. Enable **TLS Fragmentation** (`3-10` bytes, `5-15` ms) in `[4]`.
  2. Attach a **Custom Domain** to your Cloudflare, Vercel, Netlify, or Render service instead of using shared `.pages.dev` / `.vercel.app` / `.onrender.com` hostnames.
  3. Add **Clean Edge IPs** in `[4]` (or run `[6] -> [1]` to populate shared scanner pools) to bypass poisoned ISP DNS.
- **`CertificateUnknown` in browser:** Run **`[6] Tools -> [2] Repair/Install HTTPS Root CA`** and restart your browser.
- **`Returned HTML instead of JSON` or `Unauthorized`:** Your `Auth Key` does not match the server's `AUTH_KEY`, or the relay was not redeployed after setting `AUTH_KEY`.
- **Resetting configuration:** Use **`[9] Reset Settings`** on the Main Menu to reset network defaults or perform a full factory reset.

## Supported Platforms & Building from Source

- **Windows:** `x86_64`, `x86` (32-bit), `arm64`
- **Linux & OpenWrt:** `x86_64`, `arm64`, plus static `musl` builds (`x86_64-musl`, `arm64-musl`, `armv7-musl`)
- **macOS:** `x86_64` (Intel), `arm64` (Apple Silicon)
- **Android / Termux:** `arm64-v8a`, `armeabi-v7a`, `x86_64`

To build from source (requires Rust 2021 edition):

```bash
git clone https://github.com/onmux/frontmux-relay.git
cd frontmux-relay
cargo build --release
```

On **Android (Termux)**:

```bash
pkg update && pkg upgrade -y
pkg install rust clang git -y
git clone https://github.com/onmux/frontmux-relay.git
cd frontmux-relay
cargo build --release
termux-wake-lock
./target/release/frontmux-relay
```
