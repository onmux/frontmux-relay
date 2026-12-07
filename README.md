# frontmux-relay

`frontmux-relay` is a small (~2 MB), zero-OpenSSL local HTTP, HTTPS, and SOCKS5 proxy written in Rust (`tokio` + `rustls` / `ring`). It runs on your machine (`127.0.0.1:8085`), applies TLS ClientHello fragmentation and per-endpoint Clean IP overrides when needed, and forwards traffic through cloud or self-hosted relays that you control.

NOTE: `frontmux-relay` is a local proxy, not a system-wide TUN/VPN driver. Starting the proxy alone does not capture traffic automatically—you must point your browser, system proxy settings, or (on Android) a TUN-to-SOCKS5 app such as NekoBox or v2rayNG to `127.0.0.1:8085`. WebSocket relays require no local Root CA; HTTP-only relays require installing the generated Root CA once on the client.

## Installing

### One-line install (Android Termux, Linux, macOS)

The `frontmux.sh` script detects your OS, libc (`glibc` or `musl`), and CPU architecture, downloads the matching release archive, verifies its SHA-256 checksum, and installs `frontmux-relay` into your `PATH`:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/frontmux-relay/main/frontmux.sh -o frontmux.sh && chmod +x frontmux.sh && ./frontmux.sh install
```

After installation, run `frontmux-relay` from any directory. On Termux, run `termux-wake-lock` before starting the proxy so Android does not suspend the process in the background. To update or remove later:

```bash
./frontmux.sh update
./frontmux.sh uninstall
```

### Prebuilt binaries

Archives for Windows (`x86_64`, `x86`, `arm64`, including `run-frontmux.bat`), Linux (`glibc` and static `musl` for OpenWrt/Alpine), macOS (`x86_64`, `arm64`), Android (`jniLibs` `libfrontmux-relay.so`), and server relay templates are published on the [Releases](https://github.com/onmux/frontmux-relay/releases) page with matching `.sha256` checksums.

On macOS, clear the quarantine attribute if Gatekeeper blocks an unsigned binary:

```bash
xattr -d com.apple.quarantine frontmux-relay
```

## Building

Requires Rust (`2021` edition). No system `OpenSSL` development headers are needed.

```bash
git clone https://github.com/onmux/frontmux-relay.git
cd frontmux-relay
cargo build --release
```

The binary is written to `target/release/frontmux-relay` (or `frontmux-relay.exe` on Windows).

On Android (Termux), install `rust` and `clang` first (`clang` is needed to compile `ring`):

```bash
pkg update && pkg upgrade -y
pkg install rust clang git -y
git clone https://github.com/onmux/frontmux-relay.git
cd frontmux-relay
cargo build --release
```

With Docker:

```bash
docker compose up -d --build
```

## Usage (Command-Line Mode)

Running `frontmux-relay` with no arguments opens the interactive console menu. Passing `--no-prompt` or `--backend` skips the menu and starts immediately—useful for `.bat` shortcuts, systemd units, Docker, Termux scripts, and GUI wrappers.

```text
-c, --config <PATH>        Config file path (default: config.json next to binary)
    --no-prompt            Skip interactive menu and CA prompts
    --menu                 Force interactive menu even when flags are passed
-b, --backend <NAME>       cloudflare | google | render | vercel | netlify | supabase | custom
-m, --mode <MODE>          mixed (default) | http | socks5 | dual
    --host <IP>            Bind address (default: 127.0.0.1)
-p, --port <PORT>          HTTP / Mixed listen port (default: 8085)
    --socks-port <PORT>    Separate SOCKS5 port for socks5/dual modes (default: 8086)
    --cf-url <URL>         Cloudflare Worker/Pages URL
    --cf-sni <HOST>        Cloudflare TLS SNI override
    --vercel-url <URL>     Vercel relay URL
    --vercel-sni <HOST>    Vercel TLS SNI override
    --netlify-url <URL>    Netlify relay URL
    --netlify-sni <HOST>   Netlify TLS SNI override
    --script-id <ID>       Google Apps Script ID or Web App URL (repeatable)
    --auth-key <KEY>       Shared AUTH_KEY secret
    --fragment             Enable TLS ClientHello fragmentation
    --log-level <LEVEL>    error | warn | info (default) | debug | trace
    --install-cert         Install/repair local Root CA and exit
    --scan-cf              Scan Cloudflare Clean IPs
    --scan-ip              Scan Google Clean IPs
    --scan-fastly          Scan Fastly Clean IPs
    --scan-vercel          Scan Vercel Clean IPs
    --scan-mode <TIER>     blink | quick | standard | deep | bathyal | abyssal
    --scan-count <N>       Override candidate IP count
    --scan-concurrency <N> Override concurrent scanner probes
    --save                 Save scanned Clean IPs back to config.json
-h, --help                 Print help and exit
```

### Examples

Start from a saved configuration file (works for all engines and multi-URL pools):

```bat
@echo off
frontmux-relay.exe --config my_config.json --no-prompt
pause
```

Start Cloudflare directly from flags without editing `config.json`:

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

Run a Clean IP scan and save the results:

```bash
frontmux-relay --scan-cf --scan-mode standard --save --no-prompt
```

## Interactive Menu

When launched without `--no-prompt` or `--backend`, `frontmux-relay` starts with `0` pre-filled relay URLs and shows the main menu:

- `[1] Start Proxy Now` — Validates that the active engine has at least one real relay URL (refusing to start with setup guidance if empty). If `Use Scanner Clean IPs` is enabled and cached IPs exist, asks whether to reuse the cache or scan fresh IPs.
- `[2] Select Active Engine` — Lists the 10 built-in/preset engines (`cloudflare`, `google_apps_script`, `render`, `vercel`, `netlify`, `supabase`, `google-cloud-run`, `fly-io`, `deno-deploy`, `aws-lambda`) plus custom relays created in `[3]`.
- `[3] Manage Custom Relays` — Add, edit, or delete custom WebSocket or HTTP relays (including personal VPS servers running `relays/vps/server.js`).
- `[4] Configure Active Engine Settings` — Option-based editor for URLs, Transport (`websocket` / `http`), `WebSocket Multiplexing (X-Mux: 1)` (defaults to `OFF`, locked `OFF` in `http` mode), `Auth Key`, `Custom SNI`, `Clean IPs (Manual)`, `Use Scanner Clean IPs`, and TLS Fragmentation.
- `[5] Network, Ports & Log Settings` — Configure `bind_host`, `proxy_mode`, ports, `log_level`, timeouts, batching, and the `Clean IP Cache` toggle (`[8]`).
- `[6] Tools (IP Scanner & HTTPS CA)` — `[1]` runs the 4-provider Clean IP scanner (`Cloudflare`, `Google`, `Fastly`, `Vercel`) across 6 tiers (`Blink` 100 to `Abyssal` continuous 1500-IP waves, `Ctrl+S` to stop and save); `[2]` installs or repairs the local MITM Root CA.
- `[7] Help & Setup Guide` — Built-in setup and troubleshooting summary.
- `[9] Reset Settings` — Reset network defaults or factory-reset `config.json`.

In sub-menus, values in `[brackets]` are current defaults (press Enter to keep), `back` moves up one level, and `00` returns to the Main Menu.

## Quick Start for Beginners

1. Download `frontmux-relay` for your device (or run `./frontmux.sh install`).
2. Deploy one server template from [`relays/`](https://github.com/onmux/frontmux-relay/tree/main/relays) and set `AUTH_KEY` to a secret password. **Cloudflare Pages** is the easiest starting point because WebSocket mode needs no Root CA certificate.
   - If your ISP blocks shared provider domains (`*.pages.dev`, `*.vercel.app`, `*.netlify.app`, `*.onrender.com`), attach a custom domain in that provider's dashboard.
3. Run `frontmux-relay`, choose your engine in `[2]`, and enter your relay URL and `Auth Key` in `[4]` (or `[3]` for a personal VPS).
4. If using an HTTP-only relay (`google_apps_script`, `vercel`, `netlify`, `supabase`, `aws-lambda`), run `[6] Tools -> [2] Repair/Install HTTPS Root CA` once and restart your browser.
5. Select `[1] Start Proxy Now`, then configure your browser or system proxy to `127.0.0.1` port `8085` (HTTP/HTTPS and SOCKS5 work on the same port in `mixed` mode).

## Supported Relays

Server templates live in [`relays/`](https://github.com/onmux/frontmux-relay/tree/main/relays) and are also zipped individually in [Releases](https://github.com/onmux/frontmux-relay/releases).

| Relay | Template Path | Transport | Root CA | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Cloudflare | `relays/cloudflare` | WebSocket + Mux / HTTP | No (WS) | 100k req/day free |
| Google Apps Script | `relays/google-apps-script` | HTTP/Batch + Fronting | Yes | Up to 100 Script IDs |
| Render | `relays/render` | WebSocket + Mux / HTTP | No (WS) | Sleeps after 15m idle on free tier |
| Vercel | `relays/vercel` | HTTP/Batch JSON | Yes | Best with a custom domain |
| Netlify | `relays/netlify` | HTTP/Batch JSON | Yes | Deno Edge runtime |
| Supabase | `relays/supabase` | HTTP/Batch JSON | Yes | Disable JWT verification |
| Google Cloud Run | `relays/google-cloud-run` | WebSocket + Mux / HTTP | No (WS) | Container Web Service |
| Fly.io | `relays/fly-io` | WebSocket + Mux / HTTP | No (WS) | Container deployment |
| Deno Deploy | `relays/deno-deploy` | WebSocket / HTTP | No (WS) | Deno Edge runtime |
| AWS Lambda | `relays/aws-lambda` | HTTP/Batch JSON | Yes | Requires Function URL |
| Personal VPS | `relays/vps` | WebSocket + Mux / HTTP | No (WS) | Add via `[3] Manage Custom Relays` |

<details>
<summary><strong>Relay Deployment Details (Cloudflare, Render, Google, Edge, Personal VPS)</strong></summary>

- **Cloudflare Pages / Workers:** Upload `cf-relay.zip` (`relays/cloudflare/_worker.js`) via **Workers & Pages -> Create -> Pages -> Upload assets**, add `AUTH_KEY` under **Settings -> Variables and secrets**, then **Save and Redeploy**.
- **Render:** Connect a fork with Root Directory `relays/render`, Language `Node`, Start Command `node server.js`, and env var `AUTH_KEY`.
- **Google Apps Script:** Paste `relays/google-apps-script/Code.gs` at `script.google.com`, replace `CHANGE_ME_AUTH_KEY`, deploy as **Web app** (`Execute as: Me`, `Who has access: Anyone`), add one or more URLs in `[4]`, scan Google Clean IPs (`[6] -> [1]`), and install the Root CA (`[6] -> [2]`).
- **Vercel / Netlify / Supabase:** Deploy the matching folder, set `AUTH_KEY` and redeploy (on Supabase, turn off *Enforce JWT Verification*), and install the Root CA once (`[6] -> [2]`).
- **Personal VPS (`relays/vps`):** Zero npm dependencies; requires Node.js 18+.
  - Quick run (Linux): `AUTH_KEY=your_secret PORT=8080 node relays/vps/server.js`
  - Quick run (Windows): `set AUTH_KEY=your_secret && set PORT=8080 && node relays\vps\server.js`
  - Background Linux service: copy `server.js` and `package.json` to `/opt/frontmux-vps/`, edit `CHANGE_ME_AUTH_KEY` in `relays/vps/frontmux-vps.service`, copy it to `/etc/systemd/system/`, and run `sudo systemctl enable --now frontmux-vps`.
  - Put Caddy (`reverse_proxy localhost:8080`) or Nginx (with `Upgrade` / `Connection "upgrade"` headers) in front over HTTPS, then add the `https://...` URL under `[3] Manage Custom Relays -> [1] Add` with protocol `websocket`.

</details>

## Design Notes

- **Per-URL Isolation & Failover:** Clean IPs and SNI overrides are mapped per endpoint (`host|path`), preventing cross-CDN TLS handshake mismatches when mixing providers in one engine. Failing endpoints enter a 60-second cooldown while healthy endpoints keep serving traffic.
- **WebSocket Multiplexing (`X-Mux: 1`):** When enabled on WebSocket engines, `frontmux-relay` maintains pooled persistent WebSocket connections (`MUX_POOL_SIZE = 2`, `25s` keepalive pings, `0-RTT` stream framing) and falls back automatically to standard single-stream WebSocket if the server does not echo `X-Mux: 1`.
- **Clean IP Pools:** `Clean IPs (Manual)` is always active on every engine. `Use Scanner Clean IPs` supports `Auto` (detects each URL's CDN automatically) or an explicit provider (`Cloudflare`, `Google`, `Fastly`, `Vercel`), reading from shared pools without erasing saved IPs when toggled.
- **Android App Embedding (`jniLibs`):** `frontmux-relay-android-jniLibs.zip` packages `libfrontmux-relay.so` for `arm64-v8a`, `armeabi-v7a`, and `x86_64`. Launch via `ProcessBuilder` with `--config <path> --mode socks5 --socks-port 8086 --no-prompt` and point a TUN-to-SOCKS5 forwarder (such as `libhev-socks5-tunnel.so`) to `127.0.0.1:8086`.

## Troubleshooting

- **Timeouts, resets, or SNI blocks:** Enable **TLS Fragmentation** (`3-10` bytes, `5-15` ms) in `[4]`, attach a custom domain to your relay, or populate Clean Edge IPs via `[6] -> [1]` to bypass poisoned ISP DNS.
- **`CertificateUnknown` in browser:** Run `[6] Tools -> [2] Repair/Install HTTPS Root CA` and restart your browser.
- **`Returned HTML instead of JSON` or `Unauthorized`:** `Auth Key` does not match the relay's `AUTH_KEY`, or the relay was not redeployed after setting `AUTH_KEY`.
- **Android 7+ HTTP limitation:** User-installed Root CAs are ignored by many native Android apps; prefer WebSocket relays (`cloudflare`, `render`, `vps`) on Android.

## Contact

For bug reports, questions, or feedback: `on.mux@yahoo.com` or [GitHub Issues](https://github.com/onmux/frontmux-relay/issues).

## License

Copyright (c) 2026 frontmux-relay Contributors

Licensed under the **MIT License**. See [LICENSE](LICENSE) for the full text.
