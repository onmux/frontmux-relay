# frontmux-relay (v2.0.0 — Pure C11)

Lightweight local **Domain-Fronting / WebSocket & HTTP Relay Proxy** (`127.0.0.1:8085`).

- **Repository:** https://github.com/onmux/frontmux-relay
- **License:** [Apache License 2.0](LICENSE) (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for bundled dependencies)
- **Contact:** `sysmux@gmail.com`

---

## Why v2.0.0 Moved from Rust to Pure C11

Releases prior to **v2.0.0** (`<= v1.1.0`) were written in **Rust**. Starting with **v2.0.0**, the entire proxy core, Clean IP scanner, Root CA generator, interactive console menu, and HTTP/WebSocket relay engines have been rewritten in **pure C11** (`-std=c11 -O2 -Wall -Wextra -Werror`) for the following reasons:

1. **Tiny, Fast Binaries:** ~167 KB on Linux x86_64 (~220 KB on Windows) with minimal RAM overhead and instant startup.
2. **Minimal, Predictable Dependencies:** Only **OpenSSL** (`libssl`/`libcrypto` for TLS/SNI/Root CA) and two bundled files for **`cJSON`** (`third_party/cjson/`). HTTP/1.1, WebSocket framing, Base64, SOCKS5, and the Clean IP scanner are zero-dependency C.
3. **Easier Compilation Everywhere:** Builds in ~2 seconds with standard `gcc`/`clang` + `make` on Linux, Windows (MinGW-w64 / MSYS2), Termux/Android, and macOS — no heavy async runtime or toolchain bloat.
4. **Fine-Grained Control Over Sockets & TLS:** Non-blocking fragmented `ClientHello` flushing, custom TLS Session Resumption cache (1-RTT reconnects), 1 MB socket buffers, word-aligned WebSocket XOR masking, and a reusable per-tunnel `xorshift64*` PRNG eliminate packet-level stalls.

*(The previous Rust v1.1.0 codebase is preserved on the `rust-legacy` branch for reference.)*

---

## Interactive Console Menu (`--menu`)

By default, running `frontmux-relay` with **no flags** starts the proxy directly using `config.json` (ideal for scripts, services, and shortcuts).

To configure relays, scan Clean IPs, toggle TLS fragmentation, install the HTTPS Root CA, or manage network/port settings interactively, pass **`--menu`**:

```bash
frontmux-relay --menu
```

```text
  ==============================================
   frontmux-relay v2.0.0 (C11) - Proxy Console
  ==============================================
  [1] Start Proxy Now
  [2] Select Active Engine (CF / Google / Render / Vercel / Netlify / Supabase / Custom)
  [3] Manage Custom Relays (Add / Edit / Select / Delete — e.g. personal VPS)
  [4] Configure Active Engine Settings (URL, Auth Key, SNI, Clean IPs, Fragment, Transport)
  [5] Network, Ports & Log Settings
  [6] Tools (Clean IP Scanner & HTTPS Root CA Install/Export)
  [7] Help & Setup Guide
  [8] About frontmux-relay
  [9] Reset Settings (Network / Factory)
  [0] Close
```

---

## Quick Install

### Auto-Installer (`frontmux.sh` — Linux / Termux / macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/frontmux-relay/main/frontmux.sh | bash
```

To build from a cloned local repository:

```bash
chmod +x frontmux.sh
./frontmux.sh
```

To uninstall:

```bash
./frontmux.sh --uninstall
```

### Manual Build — Linux (Debian / Ubuntu / Fedora / Arch)

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y gcc make libssl-dev

# Build
git clone https://github.com/onmux/frontmux-relay.git
cd frontmux-relay
make
./frontmux-relay --menu
```

### Manual Build — Termux (Android)

```bash
pkg update && pkg install -y clang make openssl git
git clone https://github.com/onmux/frontmux-relay.git
cd frontmux-relay
make
./frontmux-relay --menu
```

### Manual Build — Windows (PowerShell + MinGW-w64 / MSYS2)

```powershell
$env:PATH = "C:\msys64\mingw64\bin;C:\mingw64\bin;" + $env:PATH
gcc -std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections `
  -Iinclude -Ithird_party/cjson -I"C:\msys64\mingw64\include" `
  src/core/base.c src/core/config.c src/core/menu.c `
  src/net/socket.c src/net/scanner.c `
  src/crypto/ca.c `
  src/tunnel/ws_relay.c src/tunnel/http_relay.c `
  src/proxy/proxy.c `
  src/app/main.c third_party/cjson/cJSON.c `
  -o frontmux-relay.exe -s "-Wl,--gc-sections" `
  -L"C:\msys64\mingw64\lib" -lssl -lcrypto -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -pthread
.\frontmux-relay.exe --menu
```

---

## Supported Backends & Relay Deployment

Ready-to-deploy relay scripts are included inside `relays/`:
- **WebSocket & HTTP Dual-Mode:** `cloudflare` (`_worker.js`), `render`, and **`custom`** (any personal VPS / Node.js / WS relay).
  - All WebSocket backends (Cloudflare, Render, and custom/VPS) share the exact same optimized C11 engine (`64 KB`/`128 KB` reusable buffers, `1 MB` socket buffers, `xorshift64*` masking, sticky `101` IP selection, and TLS Session Resumption).
- **HTTP Relay Mode (Requires Local Root CA):** `google` (Apps Script `Code.gs`), `vercel`, `netlify`, `supabase`, plus HTTP mode on `cloudflare`, `render`, and `custom`.
  - Uses the short-key JSON protocol (`k`/`m`/`u`/`h`/`b`/`r` → `s`/`h`/`b`/`e`) with automatic fallback to long keys (`status`/`body_b64`/`headers`).
  - **Tip:** When using HTTP relay mode, point your browser/app to the **HTTP proxy address** (`http://127.0.0.1:8085`) rather than `socks5://` for best reliability and lower overhead.

---

## CLI Flags

| Flag | Description |
| :--- | :--- |
| `-c, --config <FILE>` | Config file path (default: `config.json`) |
| `-b, --backend <NAME>` | Active backend: `cloudflare\|google\|render\|vercel\|netlify\|supabase\|custom` |
| `--cf-url <URL>` / `--cf-sni <HOST>` | Cloudflare Worker/Pages URL and custom TLS SNI |
| `--vercel-url <URL>` / `--vercel-sni <HOST>` | Vercel Relay URL and custom TLS SNI |
| `--netlify-url <URL>` / `--netlify-sni <HOST>` | Netlify Edge URL and custom TLS SNI |
| `--render-url <URL>` / `--render-sni <HOST>` | Render Relay URL and custom TLS SNI |
| `--supabase-url <URL>` / `--supabase-sni <H>` | Supabase Edge URL and custom TLS SNI |
| `--script-id <ID>` | Google Apps Script ID or `/exec` URL |
| `--auth-key <KEY>` | Override active backend `AUTH_KEY` |
| `--fragment` | Enable TLS `ClientHello` fragmentation |
| `-m, --mode <MODE>` | Listen mode: `mixed \| http \| socks5 \| dual` |
| `--host <IP>` / `-p, --port <PORT>` | Bind IP (default `127.0.0.1`) and port (default `8085`) |
| `--socks-port <PORT>` | Separate SOCKS5 port for `dual` mode (default `8086`) |
| `--menu` | Open interactive console menu (`[0]-[9]`) |
| `--no-prompt` | Skip interactive CA prompts |
| `--install-cert` | Install/export local Root CA and exit |
| `--scan-cf` / `--scan-ip` / `--scan-fastly` / `--scan-vercel` | Run Clean IP scanner |
| `--scan-mode <MODE>` | Depth: `blink\|quick\|standard\|deep\|bathyal\|abyssal` |
| `--scan-count <N>` / `--scan-concurrency <N>` | Override IP count / worker threads (max 60) |
| `--save` | Save top scanned Clean IPs to `config.json` |
| `--log-level <LVL>` | `error\|warn\|info\|debug\|trace` |
| `-V, --version` / `-h, --help` | Print version or help and exit |

---

## Structured Log Format

```text
2026-12-21T15:16:15.916Z | INF | app | [ws/tls|UP] frontmux-relay v2.0.0 | mixed 127.0.0.1:8087 (backend=cloudflare)
2026-12-21T15:16:17.204Z | DBG | ws | [ws/tls|UP] tunnel connected example.com:443 via 103.21.244.238:443 (status=101, sni=cfrelay.example.com)
```

---

## License & Third-Party Notices

`frontmux-relay` is released under the **Apache License 2.0**. See [LICENSE](LICENSE).

Third-party libraries included or linked by this project:
- **cJSON** (`third_party/cjson/`) — **MIT License**, © Dave Gamble and cJSON contributors.
- **OpenSSL** (`libssl` / `libcrypto`) — **Apache License 2.0**, © The OpenSSL Project Authors.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full details.
