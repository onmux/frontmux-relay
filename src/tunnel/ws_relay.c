#define _POSIX_C_SOURCE 200809L
#include "frontmux/tunnel.h"

#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

#ifdef _WIN32
#  define FM_SHUT_BOTH SD_BOTH
#else
#  define FM_SHUT_BOTH SHUT_RDWR
#endif

static const uint8_t WS_OP_CONT  = 0x0;
static const uint8_t WS_OP_BIN   = 0x2;
static const uint8_t WS_OP_CLOSE = 0x8;
static const uint8_t WS_OP_PING  = 0x9;
static const uint8_t WS_OP_PONG  = 0xA;

/* X-Mux binary frame types (matches relays/cloudflare/_worker.js) */
static const uint8_t MUX_OPEN    = 0x01;
static const uint8_t MUX_OPEN_OK = 0x02;
static const uint8_t MUX_DATA    = 0x03;
static const uint8_t MUX_CLOSE   = 0x04;
static const uint8_t MUX_PING    = 0x05;
static const uint8_t MUX_PONG    = 0x06;

#define FM_MUX_MAX_TUNNELS 8
#define FM_MUX_MAX_STREAMS 32

/* Fast per-tunnel xorshift64* PRNG for WebSocket frame masking.
 * Avoids calling BCryptGenRandom / getrandom syscall on every single packet. */
typedef struct {
    uint64_t state;
} ws_rng_t;

static void ws_rng_seed(ws_rng_t *r) {
    uint64_t s = 0;
    fm_random_bytes((uint8_t *)&s, sizeof(s));
    r->state = s ? s : (fm_now_ms() ^ 0x9E3779B97F4A7C15ULL);
}

static uint32_t ws_rng_u32(ws_rng_t *r) {
    uint64_t x = r->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->state = x;
    return (uint32_t)((x * 2685821657736338717ULL) >> 32);
}

/* Word-at-a-time XOR masking/unmasking for high-throughput WS frames */
static void ws_xor_mask(uint8_t *dst, const uint8_t *src, size_t len, const uint8_t mask[4]) {
    uint32_t m32;
    memcpy(&m32, mask, 4);
    size_t i = 0;
    while (i + 4 <= len) {
        uint32_t w;
        memcpy(&w, src + i, 4);
        w ^= m32;
        memcpy(dst + i, &w, 4);
        i += 4;
    }
    while (i < len) {
        dst[i] = (uint8_t)(src[i] ^ mask[i & 3]);
        i++;
    }
}

static int ws_send_frame_fast(fm_tls_conn_t *c, uint8_t opcode, const uint8_t *payload, size_t len,
                              ws_rng_t *rng, uint8_t *scratch, size_t scratch_cap) {
    size_t hdr_len = 2 + 4;
    if (len >= 126 && len <= 65535) hdr_len += 2;
    else if (len > 65535) hdr_len += 8;

    size_t total = hdr_len + len;
    bool use_heap = (scratch == NULL || total > scratch_cap);
    uint8_t *frame = use_heap ? malloc(total) : scratch;
    if (!frame) return -1;

    frame[0] = (uint8_t)(0x80 | (opcode & 0x0F));
    size_t pos = 2;
    if (len < 126) {
        frame[1] = (uint8_t)(0x80 | len);
    } else if (len <= 65535) {
        frame[1] = (uint8_t)(0x80 | 126);
        frame[pos++] = (uint8_t)((len >> 8) & 0xFF);
        frame[pos++] = (uint8_t)(len & 0xFF);
    } else {
        frame[1] = (uint8_t)(0x80 | 127);
        for (int i = 7; i >= 0; i--) {
            frame[pos++] = (uint8_t)((len >> (i * 8)) & 0xFF);
        }
    }

    uint32_t m = rng ? ws_rng_u32(rng) : 0;
    uint8_t mask[4];
    if (rng) memcpy(mask, &m, 4);
    else fm_random_bytes(mask, 4);
    memcpy(frame + pos, mask, 4);
    pos += 4;
    if (len > 0) ws_xor_mask(frame + pos, payload, len, mask);

    int rc = fm_tls_write_all(c, frame, pos + len);
    if (use_heap) free(frame);
    return rc;
}

int fm_ws_send_frame(fm_tls_conn_t *c, uint8_t opcode, const uint8_t *payload, size_t len) {
    return ws_send_frame_fast(c, opcode, payload, len, NULL, NULL, 0);
}

static int tls_read_exact(fm_tls_conn_t *c, uint8_t *buf, size_t len, int timeout_ms) {
    size_t got = 0;
    while (got < len) {
        int r = fm_tls_read_some(c, buf + got, len - got, timeout_ms);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int ws_recv_frame_fast(fm_tls_conn_t *c, uint8_t *opcode_out,
                              uint8_t *rx_buf, size_t rx_cap,
                              uint8_t **payload_out, size_t *len_out, int timeout_ms) {
    uint8_t h[2];
    if (tls_read_exact(c, h, 2, timeout_ms) != 0) return -1;
    uint8_t op = (uint8_t)(h[0] & 0x0F);
    bool masked = (h[1] & 0x80) != 0;
    uint64_t plen = (uint64_t)(h[1] & 0x7F);
    if (plen == 126) {
        uint8_t ext[2];
        if (tls_read_exact(c, ext, 2, timeout_ms) != 0) return -1;
        plen = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
    } else if (plen == 127) {
        uint8_t ext[8];
        if (tls_read_exact(c, ext, 8, timeout_ms) != 0) return -1;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
    }
    if (plen > 16U * 1024U * 1024U) return -1;

    uint8_t mask[4] = {0};
    if (masked && tls_read_exact(c, mask, 4, timeout_ms) != 0) return -1;

    uint8_t *data = NULL;
    bool using_rx = false;
    if (plen > 0) {
        if (rx_buf && (size_t)plen <= rx_cap) {
            data = rx_buf;
            using_rx = true;
        } else {
            data = malloc((size_t)plen + 1);
            if (!data) return -1;
        }
        if (tls_read_exact(c, data, (size_t)plen, timeout_ms) != 0) {
            if (!using_rx) free(data);
            return -1;
        }
        if (masked) ws_xor_mask(data, data, (size_t)plen, mask);
        if (!using_rx) data[plen] = '\0';
    }
    if (opcode_out) *opcode_out = op;
    if (payload_out) *payload_out = data;
    else if (!using_rx) free(data);
    if (len_out) *len_out = (size_t)plen;
    return 0;
}

int fm_ws_recv_frame(fm_tls_conn_t *c, uint8_t *opcode_out, uint8_t **payload_out,
                     size_t *len_out, int timeout_ms) {
    return ws_recv_frame_fast(c, opcode_out, NULL, 0, payload_out, len_out, timeout_ms);
}

static bool get_ws_backend_params(const fm_config_t *cfg,
                                  const char **url_out, const char **sni_out,
                                  const char **auth_out, const fm_frag_cfg_t **frag_out,
                                  const fm_str_list_t **manual_ips, const fm_str_list_t **scan_ips,
                                  bool *mux_out, uint32_t *mux_cap_out) {
    static const fm_str_list_t empty_list = {0};
    switch (cfg->relay_backend) {
        case FM_BACKEND_CLOUDFLARE:
            *url_out = cfg->cf_worker_urls.count ? cfg->cf_worker_urls.items[0] : cfg->cf_worker_url;
            *sni_out = cfg->cf_sni;
            *auth_out = cfg->cf_auth_key;
            *frag_out = &cfg->cf_fragment;
            *manual_ips = &cfg->cf_clean_ips;
            *scan_ips = cfg->cf_clean_ip_enabled ? &cfg->cf_scanned_clean_ips : &empty_list;
            if (mux_out) *mux_out = cfg->cf_ws_mux;
            if (mux_cap_out) *mux_cap_out = cfg->mux_max_streams > 0 ? cfg->mux_max_streams : 5;
            return (*url_out && (*url_out)[0]);
        case FM_BACKEND_RENDER:
            *url_out = cfg->render_urls.count ? cfg->render_urls.items[0] : cfg->render_url;
            *sni_out = cfg->render_sni;
            *auth_out = cfg->render_auth_key;
            *frag_out = &cfg->render_fragment;
            *manual_ips = &cfg->render_clean_ips;
            *scan_ips = cfg->render_clean_ip_enabled ? &cfg->cf_scanned_clean_ips : &empty_list;
            if (mux_out) *mux_out = cfg->render_ws_mux;
            if (mux_cap_out) *mux_cap_out = cfg->mux_max_streams > 0 ? cfg->mux_max_streams : 16;
            return (*url_out && (*url_out)[0]);
        case FM_BACKEND_CUSTOM: {
            const fm_custom_relay_t *cr = fm_config_active_custom(cfg);
            if (!cr || cr->protocol != FM_TRANSPORT_WS) return false;
            *url_out = cr->urls.count ? cr->urls.items[0] : cr->url;
            *sni_out = cr->sni;
            *auth_out = cr->auth_key;
            *frag_out = &cr->fragment;
            *manual_ips = &cr->clean_ips;
            *scan_ips = cr->clean_ip_enabled ? &cr->scanned_clean_ips : &empty_list;
            if (mux_out) *mux_out = cr->ws_mux;
            if (mux_cap_out) *mux_cap_out = cfg->mux_max_streams > 0 ? cfg->mux_max_streams : 16;
            return (*url_out && (*url_out)[0]);
        }
        default:
            return false;
    }
}

static volatile bool g_server_no_mux = false;
static fm_mutex_t g_last_ws_mu;
static bool g_last_ws_init = false;
static char g_last_good_ws_ip[FM_MAX_HOST_LEN];

static void remember_good_ws_ip(const char *ip) {
    if (!ip || !ip[0]) return;
    if (!g_last_ws_init) { fm_mutex_init(&g_last_ws_mu); g_last_ws_init = true; }
    fm_mutex_lock(&g_last_ws_mu);
    fm_str_copy(g_last_good_ws_ip, sizeof(g_last_good_ws_ip), ip);
    fm_mutex_unlock(&g_last_ws_mu);
}

static void get_good_ws_ip(char *out, size_t out_sz) {
    out[0] = '\0';
    if (!g_last_ws_init) return;
    fm_mutex_lock(&g_last_ws_mu);
    fm_str_copy(out, out_sz, g_last_good_ws_ip);
    fm_mutex_unlock(&g_last_ws_mu);
}

/* Open either an X-Mux: 1 persistent WS tunnel (use_mux=true) or a single-stream WS tunnel */
static bool open_ws_conn(fm_runtime_t *rt, bool use_mux,
                         const char *target_host, uint16_t target_port,
                         fm_tls_conn_t *ws_out, bool *server_mux_ok) {
    const char *url = NULL, *sni = NULL, *auth = NULL;
    const fm_frag_cfg_t *frag = NULL;
    const fm_str_list_t *manual_ips = NULL, *scan_ips = NULL;
    if (server_mux_ok) *server_mux_ok = false;
    if (!get_ws_backend_params(rt->cfg, &url, &sni, &auth, &frag, &manual_ips, &scan_ips, NULL, NULL)) {
        return false;
    }

    bool is_https = true;
    char host[FM_MAX_HOST_LEN], path[FM_MAX_URL_LEN];
    uint16_t port = 443;
    if (fm_parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        FM_LOGE("ws", "[ws/tls|ERR] invalid relay URL: %s", url);
        return false;
    }
    const char *eff_sni = (sni && sni[0]) ? sni : host;

    /* Candidate dial order: sticky 101 IP -> Manual Clean IPs -> Scanned Clean IPs -> hostname */
    fm_str_list_t cands;
    memset(&cands, 0, sizeof(cands));
    char sticky[FM_MAX_HOST_LEN];
    get_good_ws_ip(sticky, sizeof(sticky));
    if (sticky[0] && !fm_ip_health_is_blocked(rt->health, sticky)) {
        fm_str_list_add_unique(&cands, sticky);
    }
    for (size_t i = 0; i < manual_ips->count; i++) fm_str_list_add_unique(&cands, manual_ips->items[i]);
    for (size_t i = 0; i < scan_ips->count; i++)   fm_str_list_add_unique(&cands, scan_ips->items[i]);
    if (cands.count == 0) fm_str_list_add_unique(&cands, host);

    for (size_t i = 0; i < cands.count; i++) {
        const char *dial = cands.items[i];
        if (cands.count > 1 && fm_ip_health_is_blocked(rt->health, dial)) continue;

        uint8_t nonce[16];
        fm_random_bytes(nonce, sizeof(nonce));
        char *ws_key = fm_base64_encode(nonce, sizeof(nonce), NULL);
        if (!ws_key) return false;

        if (!fm_tls_connect(ws_out, dial, port, eff_sni, false, frag,
                            rt->cfg->request_timeout_secs * 1000U)) {
            fm_ip_health_record_fail(rt->health, dial, "TLS connect failed");
            free(ws_key);
            continue;
        }

        char req[2048];
        int rlen;
        if (use_mux) {
            rlen = snprintf(
                req, sizeof(req),
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: %s\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "X-Auth-Key: %s\r\n"
                "X-Mux: 1\r\n\r\n",
                path, host, ws_key, auth ? auth : "");
        } else {
            rlen = snprintf(
                req, sizeof(req),
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: %s\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "X-Auth-Key: %s\r\n"
                "X-Target-Host: %s\r\n"
                "X-Target-Port: %u\r\n\r\n",
                path, host, ws_key, auth ? auth : "", target_host, (unsigned)target_port);
        }
        free(ws_key);

        if (rlen <= 0 || fm_tls_write_all(ws_out, (const uint8_t *)req, (size_t)rlen) != 0) {
            fm_ip_health_record_fail(rt->health, dial, "WS upgrade write failed");
            fm_tls_close(ws_out);
            continue;
        }

        char resp[2048];
        size_t got = 0;
        while (got < sizeof(resp) - 1) {
            int n = fm_tls_read_some(ws_out, (uint8_t *)resp + got, sizeof(resp) - 1 - got, 10000);
            if (n <= 0) break;
            got += (size_t)n;
            resp[got] = '\0';
            if (strstr(resp, "\r\n\r\n")) break;
        }

        int http_status = 0;
        if (sscanf(resp, "HTTP/%*s %d", &http_status) != 1) http_status = 0;

        if (http_status == 101) {
            fm_ip_health_record_success(rt->health, dial);
            remember_good_ws_ip(dial);
            if (use_mux) {
                bool has_mux = (strstr(resp, "X-Mux: 1") != NULL || strstr(resp, "x-mux: 1") != NULL);
                if (server_mux_ok) *server_mux_ok = has_mux;
                FM_LOGI("mux", "[ws/mux|UP] persistent X-Mux tunnel connected %s:443 (status=101, sni=%s, mux=%s)",
                        dial, eff_sni, has_mux ? "yes" : "no");
            } else {
                FM_LOGD("ws", "[ws/tls|UP] tunnel connected %s:%u via %s:443 (status=101, sni=%s)",
                        target_host, (unsigned)target_port, dial, eff_sni);
            }
            return true;
        }

        if (http_status == 502) {
            char err_detail[128] = "upstream connect failed";
            const char *eh = strstr(resp, "X-Relay-Error: ");
            if (!eh) eh = strstr(resp, "x-relay-error: ");
            if (eh) {
                eh += 15;
                size_t k = 0;
                while (eh[k] && eh[k] != '\r' && eh[k] != '\n' && k < sizeof(err_detail) - 1) {
                    err_detail[k] = eh[k];
                    k++;
                }
                err_detail[k] = '\0';
            }
            fm_ip_health_record_success(rt->health, dial);
            FM_LOGW("ws", "[ws/tls|DEGRADED] worker 502 for %s:%u via %s:443 (status=502, sni=%s, ip_kept=yes, reason=%s)",
                    target_host, (unsigned)target_port, dial, eff_sni, err_detail);
            fm_tls_close(ws_out);
            return false;
        }

        if (use_mux && http_status == 400) {
            g_server_no_mux = true;
            FM_LOGW("mux", "[ws/mux|FALLBACK] server returned HTTP 400 for X-Mux via %s:443 (sni=%s) — disabling mux and falling back to single-stream WS",
                    dial, eff_sni);
            fm_tls_close(ws_out);
            return false;
        }

        if (http_status == 403 || http_status == 429) {
            char rsn[48];
            snprintf(rsn, sizeof(rsn), "edge http %d", http_status);
            FM_LOGW("ws", "[ws/tls|REJECT] edge rejected upgrade via %s:443 (status=%d, sni=%s)",
                    dial, http_status, eff_sni);
            fm_ip_health_record_fail(rt->health, dial, rsn);
        } else {
            FM_LOGD("ws", "[ws/tls|FAIL] handshake failed via %s:443 (status=%d, sni=%s)",
                    dial, http_status, eff_sni);
            fm_ip_health_record_fail(rt->health, dial, "WS handshake failed");
        }
        fm_tls_close(ws_out);
    }
    return false;
}

/* ── Persistent X-Mux Tunnel Pool ────────────────────────────────────────── */

typedef struct {
    uint32_t      id;
    fm_sock_t     client;
    volatile bool closed;
    bool          in_use;
} fm_mux_stream_t;

typedef struct fm_mux_tunnel {
    fm_tls_conn_t    ws;
    fm_mutex_t       ssl_mu;
    fm_mutex_t       write_mu;
    fm_mutex_t       streams_mu;
    ws_rng_t         rng;
    uint8_t         *tx_buf;
    size_t           tx_cap;
    fm_mux_stream_t  streams[FM_MUX_MAX_STREAMS];
    uint32_t         active_streams;
    uint32_t         max_streams;
    uint32_t         next_stream_id;
    int              refcount;
    volatile bool    dead;
    bool             in_pool;
    uint64_t         opened_ms;
    uint64_t         last_rx_ms;
    uint64_t         bytes_rx;
    int              last_ssl_err;
    fm_ip_health_t  *health;
} fm_mux_tunnel_t;

static fm_mutex_t g_pool_mu;
static fm_mutex_t g_mux_open_mu;
static bool g_pool_init = false;
static fm_mux_tunnel_t *g_pool[FM_MUX_MAX_TUNNELS];

static void mux_pool_ensure_init(void) {
    if (!g_pool_init) {
        fm_mutex_init(&g_pool_mu);
        fm_mutex_init(&g_mux_open_mu);
        memset(g_pool, 0, sizeof(g_pool));
        g_pool_init = true;
    }
}

/* Thread-safe non-blocking OpenSSL helpers for full-duplex X-Mux tunnels.
 * OpenSSL SSL* objects must never run SSL_read() and SSL_write() concurrently
 * without mutual exclusion. */
static int mux_ssl_write_all(fm_mux_tunnel_t *t, const uint8_t *buf, size_t len, int timeout_ms) {
    if (!t || !t->ws.ssl) return -1;
    uint64_t deadline = fm_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 15000);
    size_t sent = 0;
    while (sent < len) {
        if (t->dead) return -1;
        uint64_t now = fm_now_ms();
        if (now >= deadline) return -1;
        int rem = (int)(deadline - now);
        if (rem > 50) rem = 50;

        fm_mutex_lock(&t->ssl_mu);
        int n = SSL_write(t->ws.ssl, buf + sent, (int)(len - sent));
        int se = (n <= 0) ? SSL_get_error(t->ws.ssl, n) : SSL_ERROR_NONE;
        fm_mutex_unlock(&t->ssl_mu);

        if (n > 0) {
            sent += (size_t)n;
        } else if (se == SSL_ERROR_WANT_WRITE) {
            if (fm_sock_wait_rw(t->ws.sock, true, rem) < 0) return -1;
        } else if (se == SSL_ERROR_WANT_READ) {
            if (fm_sock_wait_rw(t->ws.sock, false, rem) < 0) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int mux_ssl_read_exact(fm_mux_tunnel_t *t, uint8_t *buf, size_t len, int timeout_ms) {
    if (!t || !t->ws.ssl) return -1;
    uint64_t deadline = fm_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 25000);
    size_t got = 0;
    while (got < len) {
        if (t->dead) { t->last_ssl_err = -99; return -1; }
        uint64_t now = fm_now_ms();
        if (now >= deadline) return (got == 0) ? -2 : -1;
        int rem = (int)(deadline - now);
        if (rem > 50) rem = 50;

        fm_mutex_lock(&t->ssl_mu);
        int pend = SSL_pending(t->ws.ssl);
        fm_mutex_unlock(&t->ssl_mu);

        if (pend <= 0) {
            int wr = fm_sock_wait_rw(t->ws.sock, false, rem);
            if (wr < 0) { t->last_ssl_err = -98; return -1; }
            if (wr == 0) continue;
        }

        fm_mutex_lock(&t->ssl_mu);
        int n = SSL_read(t->ws.ssl, buf + got, (int)(len - got));
        int se = (n <= 0) ? SSL_get_error(t->ws.ssl, n) : SSL_ERROR_NONE;
        fm_mutex_unlock(&t->ssl_mu);

        if (n > 0) {
            got += (size_t)n;
            t->last_rx_ms = fm_now_ms();
            t->bytes_rx += (uint64_t)n;
        } else if (se == SSL_ERROR_WANT_READ) {
            if (fm_sock_wait_rw(t->ws.sock, false, rem) < 0) { t->last_ssl_err = -97; return -1; }
        } else if (se == SSL_ERROR_WANT_WRITE) {
            if (fm_sock_wait_rw(t->ws.sock, true, rem) < 0) { t->last_ssl_err = -96; return -1; }
        } else {
            t->last_ssl_err = se;
            return -1;
        }
    }
    return 0;
}

static int mux_ws_send_frame(fm_mux_tunnel_t *t, uint8_t opcode,
                             const uint8_t *payload, size_t len) {
    uint8_t hdr[16];
    size_t hlen = 0;
    hdr[hlen++] = (uint8_t)(0x80 | (opcode & 0x0F));
    if (len <= 125) {
        hdr[hlen++] = (uint8_t)(0x80 | len);
    } else if (len <= 65535) {
        hdr[hlen++] = (uint8_t)(0x80 | 126);
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xFF);
        hdr[hlen++] = (uint8_t)(len & 0xFF);
    } else {
        hdr[hlen++] = (uint8_t)(0x80 | 127);
        for (int i = 7; i >= 0; i--) hdr[hlen++] = (uint8_t)((len >> (i * 8)) & 0xFF);
    }
    uint8_t mask[4];
    uint32_t mv = ws_rng_u32(&t->rng); memcpy(mask, &mv, 4);
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;

    size_t total = hlen + len;
    if (t->tx_buf && total <= t->tx_cap) {
        memcpy(t->tx_buf, hdr, hlen);
        if (len > 0 && payload) ws_xor_mask(t->tx_buf + hlen, payload, len, mask);
        return mux_ssl_write_all(t, t->tx_buf, total, 15000);
    }
    uint8_t *tmp = malloc(total);
    if (!tmp) return -1;
    memcpy(tmp, hdr, hlen);
    if (len > 0 && payload) ws_xor_mask(tmp + hlen, payload, len, mask);
    int rc = mux_ssl_write_all(t, tmp, total, 15000);
    free(tmp);
    return rc;
}

static int mux_ws_recv_frame(fm_mux_tunnel_t *t, uint8_t *opcode_out,
                             uint8_t *rx_buf, size_t rx_cap,
                             uint8_t **payload_out, size_t *len_out, int timeout_ms) {
    uint8_t h[2];
    int hrc = mux_ssl_read_exact(t, h, 2, timeout_ms);
    if (hrc != 0) return hrc;
    uint8_t op = (uint8_t)(h[0] & 0x0F);
    bool masked = (h[1] & 0x80) != 0;
    uint64_t plen = (uint64_t)(h[1] & 0x7F);
    if (plen == 126) {
        uint8_t ext[2];
        if (mux_ssl_read_exact(t, ext, 2, timeout_ms) != 0) return -1;
        plen = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
    } else if (plen == 127) {
        uint8_t ext[8];
        if (mux_ssl_read_exact(t, ext, 8, timeout_ms) != 0) return -1;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
    }
    if (plen > 16U * 1024U * 1024U) return -1;
    uint8_t mask[4] = {0};
    if (masked && mux_ssl_read_exact(t, mask, 4, timeout_ms) != 0) return -1;

    uint8_t *data = NULL;
    bool using_rx = false;
    if (plen > 0) {
        if (rx_buf && (size_t)plen <= rx_cap) {
            data = rx_buf;
            using_rx = true;
        } else {
            data = malloc((size_t)plen + 1);
            if (!data) return -1;
        }
        if (mux_ssl_read_exact(t, data, (size_t)plen, timeout_ms) != 0) {
            if (!using_rx) free(data);
            return -1;
        }
        if (masked) ws_xor_mask(data, data, (size_t)plen, mask);
        if (!using_rx) data[plen] = '\0';
    }
    if (opcode_out) *opcode_out = op;
    if (payload_out) *payload_out = data;
    else if (!using_rx) free(data);
    if (len_out) *len_out = (size_t)plen;
    return 0;
}

static void mux_tunnel_unref(fm_mux_tunnel_t *t) {
    if (!t) return;
    bool do_free = false;
    fm_mutex_lock(&g_pool_mu);
    t->refcount--;
    if (t->refcount <= 0) do_free = true;
    fm_mutex_unlock(&g_pool_mu);
    if (!do_free) return;

    fm_tls_close(&t->ws);
    free(t->tx_buf);
    fm_mutex_destroy(&t->ssl_mu);
    fm_mutex_destroy(&t->write_mu);
    fm_mutex_destroy(&t->streams_mu);
    free(t);
}

static int mux_send_packet(fm_mux_tunnel_t *t, uint8_t type, uint32_t sid,
                           const uint8_t *payload, size_t plen) {
    size_t total = 5 + plen;
    uint8_t stack_buf[2048];
    bool heap = (total > sizeof(stack_buf));
    uint8_t *pkt = heap ? malloc(total) : stack_buf;
    if (!pkt) return -1;

    pkt[0] = type;
    pkt[1] = (uint8_t)((sid >> 24) & 0xFF);
    pkt[2] = (uint8_t)((sid >> 16) & 0xFF);
    pkt[3] = (uint8_t)((sid >> 8) & 0xFF);
    pkt[4] = (uint8_t)(sid & 0xFF);
    if (plen > 0 && payload) memcpy(pkt + 5, payload, plen);

    fm_mutex_lock(&t->write_mu);
    int rc = t->dead ? -1 : mux_ws_send_frame(t, WS_OP_BIN, pkt, total);
    fm_mutex_unlock(&t->write_mu);
    if (heap) free(pkt);
    return rc;
}

static void mux_mark_dead(fm_mux_tunnel_t *t) {
    t->dead = true;
    fm_mutex_lock(&g_pool_mu);
    if (t->in_pool) {
        for (int i = 0; i < FM_MUX_MAX_TUNNELS; i++) {
            if (g_pool[i] == t) {
                g_pool[i] = NULL;
                t->in_pool = false;
                t->refcount--; /* pool drops its ref */
                break;
            }
        }
    }
    fm_mutex_unlock(&g_pool_mu);

    fm_mutex_lock(&t->streams_mu);
    for (int i = 0; i < FM_MUX_MAX_STREAMS; i++) {
        if (t->streams[i].in_use) {
            t->streams[i].closed = true;
            if (t->streams[i].client != FM_INVALID_SOCK) {
                shutdown(t->streams[i].client, FM_SHUT_BOTH);
            }
        }
    }
    fm_mutex_unlock(&t->streams_mu);
}

#ifdef _WIN32
static DWORD WINAPI mux_reader_thread(LPVOID arg)
#else
static void *mux_reader_thread(void *arg)
#endif
{
    fm_mux_tunnel_t *t = (fm_mux_tunnel_t *)arg;
    const size_t rx_cap = 131072;
    uint8_t *rx_buf = malloc(rx_cap);
    if (!rx_buf) {
        mux_mark_dead(t);
        mux_tunnel_unref(t);
        return 0;
    }

    char close_reason[128] = "unknown";
    int close_code = 0;
    while (!t->dead) {
        uint8_t op = 0;
        uint8_t *payload = NULL;
        size_t plen = 0;
        int frc = mux_ws_recv_frame(t, &op, rx_buf, rx_cap, &payload, &plen, 25000);
        if (frc == -2) {
            /* Idle for 25s: send WS Ping to stay under CF/Render 100s idle timeout */
            uint64_t idle_ms = fm_now_ms() - t->last_rx_ms;
            if (idle_ms >= 95000ULL) {
                snprintf(close_reason, sizeof(close_reason), "idle_timeout_%llums", (unsigned long long)idle_ms);
                break;
            }
            fm_mutex_lock(&t->write_mu);
            int prc = t->dead ? -1 : mux_ws_send_frame(t, WS_OP_PING, (const uint8_t *)"fm", 2);
            fm_mutex_unlock(&t->write_mu);
            if (prc != 0) {
                snprintf(close_reason, sizeof(close_reason), "ping_send_fail");
                break;
            }
            continue;
        }
        if (frc != 0) {
            snprintf(close_reason, sizeof(close_reason), "read_err_ssl=%d", t->last_ssl_err);
            break;
        }
        if (op == WS_OP_PING) {
            fm_mutex_lock(&t->write_mu);
            mux_ws_send_frame(t, WS_OP_PONG, payload ? payload : (const uint8_t *)"", plen);
            fm_mutex_unlock(&t->write_mu);
        } else if (op == WS_OP_PONG) {
            /* keepalive pong acknowledged */
        } else if (op == WS_OP_CLOSE) {
            if (payload && plen >= 2) {
                close_code = ((int)payload[0] << 8) | (int)payload[1];
                size_t rlen = plen - 2;
                if (rlen > sizeof(close_reason) - 24) rlen = sizeof(close_reason) - 24;
                char txt[104] = {0};
                if (rlen > 0) memcpy(txt, payload + 2, rlen);
                snprintf(close_reason, sizeof(close_reason), "ws_close_%d(%s)", close_code, txt);
            } else {
                snprintf(close_reason, sizeof(close_reason), "ws_close_empty");
            }
            fm_mutex_lock(&t->write_mu);
            if (!t->dead) {
                uint8_t cf[2] = { 0x03, 0xE8 };
                mux_ws_send_frame(t, WS_OP_CLOSE, cf, 2);
            }
            fm_mutex_unlock(&t->write_mu);
            if (payload && payload != rx_buf) free(payload);
            break;
        } else if ((op == WS_OP_BIN || op == WS_OP_CONT) && plen >= 5 && payload) {
            uint8_t ftype = payload[0];
            uint32_t sid = ((uint32_t)payload[1] << 24) |
                           ((uint32_t)payload[2] << 16) |
                           ((uint32_t)payload[3] << 8)  |
                           ((uint32_t)payload[4]);
            const uint8_t *data = payload + 5;
            size_t dlen = plen - 5;

            if (ftype == MUX_DATA && dlen > 0) {
                fm_sock_t cli = FM_INVALID_SOCK;
                int slot = -1;
                fm_mutex_lock(&t->streams_mu);
                for (int i = 0; i < FM_MUX_MAX_STREAMS; i++) {
                    if (t->streams[i].in_use && t->streams[i].id == sid && !t->streams[i].closed) {
                        cli = t->streams[i].client;
                        slot = i;
                        break;
                    }
                }
                fm_mutex_unlock(&t->streams_mu);
                if (cli != FM_INVALID_SOCK) {
                    if (fm_sock_send_all(cli, data, dlen, 3000) != 0) {
                        fm_mutex_lock(&t->streams_mu);
                        if (slot >= 0 && t->streams[slot].in_use && t->streams[slot].id == sid) {
                            t->streams[slot].closed = true;
                        }
                        fm_mutex_unlock(&t->streams_mu);
                        mux_send_packet(t, MUX_CLOSE, sid, NULL, 0);
                    }
                }
            } else if (ftype == MUX_CLOSE) {
                fm_mutex_lock(&t->streams_mu);
                for (int i = 0; i < FM_MUX_MAX_STREAMS; i++) {
                    if (t->streams[i].in_use && t->streams[i].id == sid) {
                        t->streams[i].closed = true;
                        if (t->streams[i].client != FM_INVALID_SOCK) {
                            shutdown(t->streams[i].client, FM_SHUT_BOTH);
                        }
                        break;
                    }
                }
                fm_mutex_unlock(&t->streams_mu);
            } else if (ftype == MUX_PING) {
                mux_send_packet(t, MUX_PONG, sid, NULL, 0);
            } else if (ftype == MUX_OPEN_OK) {
                FM_LOGD("mux", "[ws/mux|UP] stream=%u open ok on %s:443", sid, t->ws.peer_ip);
            }
        }
        if (payload && payload != rx_buf) free(payload);
    }

    free(rx_buf);
    FM_LOGD("mux", "[ws/mux|CLOSED] tunnel %s:443 closed (reason=%s, age=%llums, rx=%lluB, streams=%u)", t->ws.peer_ip, close_reason, (unsigned long long)(fm_now_ms() - t->opened_ms), (unsigned long long)t->bytes_rx, (unsigned)t->active_streams);
    mux_mark_dead(t);
    mux_tunnel_unref(t);
    return 0;
}

static fm_mux_tunnel_t *mux_acquire_stream(fm_runtime_t *rt, uint32_t max_streams,
                                           fm_sock_t client, uint32_t *sid_out, int *slot_out) {
    mux_pool_ensure_init();
    if (max_streams == 0) max_streams = 5;
    if (max_streams > FM_MUX_MAX_STREAMS) max_streams = FM_MUX_MAX_STREAMS;

    /* 1. Try existing alive tunnel with available stream slot */
    fm_mutex_lock(&g_pool_mu);
    for (int i = 0; i < FM_MUX_MAX_TUNNELS; i++) {
        fm_mux_tunnel_t *t = g_pool[i];
        if (!t || t->dead) continue;
        fm_mutex_lock(&t->streams_mu);
        if (t->active_streams < t->max_streams) {
            for (int s = 0; s < FM_MUX_MAX_STREAMS; s++) {
                if (!t->streams[s].in_use) {
                    uint32_t sid = ++t->next_stream_id;
                    if (sid == 0) sid = ++t->next_stream_id;
                    t->streams[s].id = sid;
                    t->streams[s].client = client;
                    t->streams[s].closed = false;
                    t->streams[s].in_use = true;
                    t->active_streams++;
                    t->refcount++;
                    *sid_out = sid;
                    *slot_out = s;
                    fm_mutex_unlock(&t->streams_mu);
                    fm_mutex_unlock(&g_pool_mu);
                    return t;
                }
            }
        }
        fm_mutex_unlock(&t->streams_mu);
    }
    fm_mutex_unlock(&g_pool_mu);

    if (g_server_no_mux) return NULL;

    /* Serialize X-Mux tunnel opening/probing so concurrent browser requests
     * reuse the newly opened tunnel instead of stampeding or spamming FALLBACK. */
    fm_mutex_lock(&g_mux_open_mu);
    if (g_server_no_mux) {
        fm_mutex_unlock(&g_mux_open_mu);
        return NULL;
    }
    fm_mutex_lock(&g_pool_mu);
    for (int i = 0; i < FM_MUX_MAX_TUNNELS; i++) {
        fm_mux_tunnel_t *t = g_pool[i];
        if (!t || t->dead) continue;
        fm_mutex_lock(&t->streams_mu);
        if (t->active_streams < t->max_streams) {
            for (int s = 0; s < FM_MUX_MAX_STREAMS; s++) {
                if (!t->streams[s].in_use) {
                    uint32_t sid = ++t->next_stream_id;
                    if (sid == 0) sid = ++t->next_stream_id;
                    t->streams[s].id = sid;
                    t->streams[s].client = client;
                    t->streams[s].closed = false;
                    t->streams[s].in_use = true;
                    t->active_streams++;
                    t->refcount++;
                    *sid_out = sid;
                    *slot_out = s;
                    fm_mutex_unlock(&t->streams_mu);
                    fm_mutex_unlock(&g_pool_mu);
                    fm_mutex_unlock(&g_mux_open_mu);
                    return t;
                }
            }
        }
        fm_mutex_unlock(&t->streams_mu);
    }
    fm_mutex_unlock(&g_pool_mu);

    /* 2. Open a new persistent X-Mux tunnel */
    fm_tls_conn_t ws;
    bool server_mux = false;
    if (!open_ws_conn(rt, true, "", 0, &ws, &server_mux)) {
        fm_mutex_unlock(&g_mux_open_mu);
        return NULL;
    }
    if (!server_mux) {
        g_server_no_mux = true;
        fm_tls_close(&ws);
        fm_mutex_unlock(&g_mux_open_mu);
        return NULL;
    }

    fm_sock_set_nonblock(ws.sock, true);
    fm_mux_tunnel_t *t = calloc(1, sizeof(*t));
    if (!t) { fm_tls_close(&ws); fm_mutex_unlock(&g_mux_open_mu); return NULL; }
    t->ws = ws;
    fm_mutex_init(&t->ssl_mu);
    fm_mutex_init(&t->write_mu);
    fm_mutex_init(&t->streams_mu);
    ws_rng_seed(&t->rng);
    t->tx_cap = 65536 + 64;
    t->tx_buf = malloc(t->tx_cap);
    if (!t->tx_buf) {
        fm_mutex_destroy(&t->ssl_mu);
        fm_mutex_destroy(&t->write_mu);
        fm_mutex_destroy(&t->streams_mu);
        fm_tls_close(&t->ws);
        free(t);
        fm_mutex_unlock(&g_mux_open_mu);
        return NULL;
    }
    t->max_streams = max_streams;
    t->next_stream_id = 1;
    t->streams[0].id = 1;
    t->streams[0].client = client;
    t->streams[0].closed = false;
    t->streams[0].in_use = true;
    t->active_streams = 1;
    t->opened_ms = fm_now_ms();
    t->last_rx_ms = t->opened_ms;
    t->bytes_rx = 0;
    t->last_ssl_err = 0;
    t->health = rt->health;
    t->refcount = 2; /* reader thread + caller stream */
    *sid_out = 1;
    *slot_out = 0;

    fm_mutex_lock(&g_pool_mu);
    for (int i = 0; i < FM_MUX_MAX_TUNNELS; i++) {
        if (!g_pool[i]) {
            g_pool[i] = t;
            t->in_pool = true;
            t->refcount++; /* pool ref */
            break;
        }
    }
    fm_mutex_unlock(&g_pool_mu);

#ifdef _WIN32
    HANDLE th = CreateThread(NULL, 0, mux_reader_thread, t, 0, NULL);
    if (th) CloseHandle(th);
    else { mux_mark_dead(t); mux_tunnel_unref(t); mux_tunnel_unref(t); fm_mutex_unlock(&g_mux_open_mu); return NULL; }
#else
    pthread_t th;
    if (pthread_create(&th, NULL, mux_reader_thread, t) == 0) pthread_detach(th);
    else { mux_mark_dead(t); mux_tunnel_unref(t); mux_tunnel_unref(t); fm_mutex_unlock(&g_mux_open_mu); return NULL; }
#endif
    fm_mutex_unlock(&g_mux_open_mu);
    return t;
}

static int run_mux_stream(fm_runtime_t *rt, fm_sock_t client, uint32_t max_streams,
                          const char *target_host, uint16_t target_port) {
    uint32_t sid = 0;
    int slot = -1;
    fm_mux_tunnel_t *t = mux_acquire_stream(rt, max_streams, client, &sid, &slot);
    if (!t) return -1;

    /* Send MUX_OPEN: [0x01, sid(4BE), port(2BE), host...] */
    size_t hlen = strlen(target_host);
    uint8_t open_payload[FM_MAX_HOST_LEN + 4];
    if (hlen > FM_MAX_HOST_LEN) hlen = FM_MAX_HOST_LEN;
    open_payload[0] = (uint8_t)((target_port >> 8) & 0xFF);
    open_payload[1] = (uint8_t)(target_port & 0xFF);
    memcpy(open_payload + 2, target_host, hlen);

    if (mux_send_packet(t, MUX_OPEN, sid, open_payload, 2 + hlen) == 0) {
        uint8_t buf[65500];
        while (!t->dead && !t->streams[slot].closed) {
            struct pollfd pfd;
            pfd.fd = client;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int r = FM_POLL(&pfd, 1, 250);
            if (r < 0) break;
            if (r == 0) continue;
            if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t n = recv(client, (char *)buf, (int)sizeof(buf), 0);
                if (n <= 0) break;
                if (mux_send_packet(t, MUX_DATA, sid, buf, (size_t)n) != 0) break;
            }
        }
        mux_send_packet(t, MUX_CLOSE, sid, NULL, 0);
    }

    fm_mutex_lock(&t->streams_mu);
    if (t->streams[slot].in_use && t->streams[slot].id == sid) {
        t->streams[slot].in_use = false;
        t->streams[slot].closed = true;
        t->streams[slot].client = FM_INVALID_SOCK;
        if (t->active_streams > 0) t->active_streams--;
    }
    fm_mutex_unlock(&t->streams_mu);
    mux_tunnel_unref(t);
    return 0;
}

/* ── Main Entry Point ────────────────────────────────────────────────────── */

int fm_tunnel_connect_stream(fm_runtime_t *rt, fm_sock_t client,
                             const char *target_host, uint16_t target_port) {
    if (fm_config_is_passthrough_host(rt->cfg, target_host)) {
        FM_LOGD("passthrough", "[direct|UP] %s:%u -> direct TCP", target_host, (unsigned)target_port);
        return fm_tunnel_passthrough(client, target_host, target_port,
                                     &rt->cfg->passthrough_fragment, 15000);
    }

    const char *url = NULL, *sni = NULL, *auth = NULL;
    const fm_frag_cfg_t *frag = NULL;
    const fm_str_list_t *manual_ips = NULL, *scan_ips = NULL;
    bool use_mux = false;
    uint32_t mux_cap = 5;
    if (get_ws_backend_params(rt->cfg, &url, &sni, &auth, &frag, &manual_ips, &scan_ips,
                              &use_mux, &mux_cap)) {
        if (use_mux && !g_server_no_mux) {
            if (run_mux_stream(rt, client, mux_cap, target_host, target_port) == 0) {
                return 0;
            }
            /* Fall through to single-stream WS if server did not negotiate X-Mux: 1 */
        }
    }

    fm_tls_conn_t ws;
    if (!open_ws_conn(rt, false, target_host, target_port, &ws, NULL)) {
        return -1;
    }

    const size_t io_cap = 65536;
    const size_t tx_cap = io_cap + 16;
    const size_t rx_cap = 131072;
    uint8_t *io_buf = malloc(io_cap);
    uint8_t *tx_buf = malloc(tx_cap);
    uint8_t *rx_buf = malloc(rx_cap);
    if (!io_buf || !tx_buf || !rx_buf) {
        free(io_buf); free(tx_buf); free(rx_buf);
        fm_tls_close(&ws);
        return -1;
    }

    ws_rng_t rng;
    ws_rng_seed(&rng);

    bool cli_eof = false;
    uint64_t eof_deadline = 0;
    bool got_any_down = false;

    while (true) {
        if (cli_eof && fm_now_ms() >= eof_deadline) break;

        struct pollfd pfds[2];
        fm_nfds_t nfds = 0;
        if (!cli_eof) {
            pfds[nfds].fd = client; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        int ws_idx = (int)nfds;
        pfds[nfds].fd = ws.sock; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;

        if (SSL_pending(ws.ssl) <= 0) {
            int wait_ms = cli_eof ? 250 : 60000;
            int r = FM_POLL(pfds, nfds, wait_ms);
            if (r < 0) break;
            if (r == 0) {
                if (cli_eof) continue;
                break;
            }
        }

        if (!cli_eof && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(client, (char *)io_buf, (int)io_cap, 0);
            if (n <= 0) {
                cli_eof = true;
                eof_deadline = fm_now_ms() + 3000ULL;
            } else {
                if (ws_send_frame_fast(&ws, WS_OP_BIN, io_buf, (size_t)n, &rng, tx_buf, tx_cap) != 0) {
                    if (!got_any_down) fm_ip_health_record_fail(rt->health, ws.peer_ip, "mid-session WS send fail");
                    break;
                }
            }
        }

        if (SSL_pending(ws.ssl) > 0 || (pfds[ws_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            bool stop = false;
            do {
                uint8_t op = 0;
                uint8_t *payload = NULL;
                size_t plen = 0;
                if (ws_recv_frame_fast(&ws, &op, rx_buf, rx_cap, &payload, &plen, 5000) != 0) {
                    stop = true;
                    break;
                }
                if (op == WS_OP_PING) {
                    ws_send_frame_fast(&ws, WS_OP_PONG, payload ? payload : (const uint8_t *)"",
                                       plen, &rng, tx_buf, tx_cap);
                } else if (op == WS_OP_CLOSE) {
                    if (payload && payload != rx_buf) free(payload);
                    stop = true;
                    break;
                } else if ((op == WS_OP_BIN || op == WS_OP_CONT) && plen > 0) {
                    got_any_down = true;
                    if (fm_sock_send_all(client, payload, plen, 15000) != 0) {
                        if (payload && payload != rx_buf) free(payload);
                        stop = true;
                        break;
                    }
                }
                if (payload && payload != rx_buf) free(payload);
            } while (SSL_pending(ws.ssl) > 0);
            if (stop) break;
        }
    }

    ws_send_frame_fast(&ws, WS_OP_CLOSE, (const uint8_t *)"", 0, &rng, tx_buf, tx_cap);
    free(io_buf);
    free(tx_buf);
    free(rx_buf);
    fm_tls_close(&ws);
    return 0;
}
