#define _POSIX_C_SOURCE 200809L
#include "frontmux/scanner.h"
#include "frontmux/net.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <conio.h>
#else
#  include <termios.h>
#  include <sys/select.h>
#endif

static volatile bool g_scan_stop = false;

typedef struct {
    const char *cidr;
    uint32_t    net;
    uint32_t    mask;
} fm_cidr_t;

/* Exact official Cloudflare Anycast IPv4 CIDRs (matching Rust scanner.rs) */
static const char *CF_CIDRS[] = {
    "104.16.0.0/13",   "104.24.0.0/14",   "172.64.0.0/13",   "162.158.0.0/15",
    "162.159.0.0/16",  "188.114.96.0/20", "141.101.64.0/18", "198.41.128.0/17",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "131.0.72.0/22",   "190.93.240.0/20", "197.234.240.0/22","108.162.192.0/18"
};

static const char *GOOGLE_CIDRS[] = {
    "142.250.0.0/15", "142.251.0.0/16", "172.217.0.0/16",
    "216.58.192.0/19","173.194.0.0/16", "74.125.0.0/16"
};

/* Exact official Fastly CIDRs (matching Rust scanner.rs) */
static const char *FASTLY_CIDRS[] = {
    "23.235.32.0/20",  "43.249.72.0/22",  "103.244.50.0/24", "103.245.222.0/23",
    "103.245.224.0/24","104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
    "146.75.0.0/17",   "151.101.0.0/16",  "157.52.64.0/18",  "167.82.0.0/17",
    "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
    "185.31.16.0/22",  "199.27.72.0/21",  "199.232.0.0/16"
};

/* Exact Vercel CIDRs (matching Rust scanner.rs) */
static const char *VERCEL_CIDRS[] = {
    "76.76.21.0/24",   "66.33.60.0/24",   "64.29.17.0/24",   "198.169.1.0/24",
    "198.169.2.0/24",  "216.150.1.0/24",  "216.150.16.0/24", "216.198.79.0/24",
    "216.230.84.0/24", "216.230.86.0/24", "64.239.109.0/24", "64.239.123.0/24",
    "143.13.0.0/16",   "155.121.0.0/16"
};

static const char *CF_SNI_POOL[] = {
    "speed.cloudflare.com", "cdnjs.cloudflare.com", "developers.cloudflare.com",
    "blog.cloudflare.com",  "one.one.one.one",      "www.cloudflare.com"
};
static const char *GOOGLE_SNI_POOL[] = {
    "www.google.com", "fonts.googleapis.com", "ajax.googleapis.com",
    "maps.googleapis.com", "accounts.google.com", "drive.google.com"
};
static const char *FASTLY_SNI_POOL[] = {
    "www.fastly.com", "api.fastly.com", "pypi.org", "rubygems.org", "cdn.jsdelivr.net"
};
static const char *VERCEL_SNI_POOL[] = {
    "vercel.com", "nextjs.org", "tailwindcss.com", "svelte.dev", "astro.build"
};

const char *fm_scan_provider_name(fm_scan_provider_t p) {
    switch (p) {
        case FM_SCAN_CLOUDFLARE: return "cloudflare";
        case FM_SCAN_GOOGLE:     return "google";
        case FM_SCAN_FASTLY:     return "fastly";
        case FM_SCAN_VERCEL:     return "vercel";
    }
    return "cloudflare";
}

uint32_t fm_scan_mode_default_count(const char *mode) {
    if (!mode || !mode[0]) return 500;
    if (fm_str_ieq(mode, "blink"))    return 100;
    if (fm_str_ieq(mode, "quick"))    return 200;
    if (fm_str_ieq(mode, "standard")) return 500;
    if (fm_str_ieq(mode, "deep"))     return 1000;
    if (fm_str_ieq(mode, "bathyal"))  return 1500;
    if (fm_str_ieq(mode, "abyssal"))  return 2000;
    return 500;
}

static bool poll_stop_key(void) {
#ifdef _WIN32
    while (_kbhit()) {
        int ch = _getch();
        if (ch == 's' || ch == 'S' || ch == 'q' || ch == 'Q' || ch == 19 /* Ctrl+S */ || ch == 3)
            return true;
    }
    return false;
#else
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(0, &fds);
    struct timeval tv = {0, 0};
    if (select(1, &fds, NULL, NULL, &tv) > 0) {
        char ch = 0;
        if (read(0, &ch, 1) == 1) {
            if (ch == 's' || ch == 'S' || ch == 'q' || ch == 'Q' || ch == 19 /* Ctrl+S */ || ch == 3)
                return true;
        }
    }
    return false;
#endif
}

static bool parse_cidr(const char *cidr, uint32_t *base_out, uint32_t *host_mask_out) {
    unsigned a = 0, b = 0, c = 0, d = 0, prefix = 24;
    if (sscanf(cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &prefix) != 5 || prefix > 32) return false;
    uint32_t ip = (a << 24) | (b << 16) | (c << 8) | d;
    uint32_t mask = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32U - prefix));
    *base_out = ip & mask;
    *host_mask_out = ~mask;
    return true;
}

static void generate_candidate_ip(fm_scan_provider_t p, char *out, size_t out_sz) {
    const char **cidrs = CF_CIDRS;
    uint32_t n = (uint32_t)(sizeof(CF_CIDRS) / sizeof(CF_CIDRS[0]));
    if (p == FM_SCAN_GOOGLE) {
        cidrs = GOOGLE_CIDRS;
        n = (uint32_t)(sizeof(GOOGLE_CIDRS) / sizeof(GOOGLE_CIDRS[0]));
    } else if (p == FM_SCAN_FASTLY) {
        cidrs = FASTLY_CIDRS;
        n = (uint32_t)(sizeof(FASTLY_CIDRS) / sizeof(FASTLY_CIDRS[0]));
    } else if (p == FM_SCAN_VERCEL) {
        cidrs = VERCEL_CIDRS;
        n = (uint32_t)(sizeof(VERCEL_CIDRS) / sizeof(VERCEL_CIDRS[0]));
    }
    uint32_t base = 0, hmask = 0;
    if (!parse_cidr(cidrs[fm_rand_range(0, n - 1)], &base, &hmask)) {
        fm_str_copy(out, out_sz, "172.67.1.1");
        return;
    }
    uint32_t r = 0;
    fm_random_bytes((uint8_t *)&r, sizeof(r));
    uint32_t host = (hmask > 2) ? (1U + (r % (hmask - 1U))) : 1U;
    uint32_t ip = base | (host & hmask);
    snprintf(out, out_sz, "%u.%u.%u.%u",
             (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
}

static const char *pick_sni(fm_scan_provider_t p, const char *override_sni, uint32_t idx) {
    if (override_sni && override_sni[0]) return override_sni;
    if (p == FM_SCAN_GOOGLE) return GOOGLE_SNI_POOL[idx % (sizeof(GOOGLE_SNI_POOL)/sizeof(GOOGLE_SNI_POOL[0]))];
    if (p == FM_SCAN_FASTLY) return FASTLY_SNI_POOL[idx % (sizeof(FASTLY_SNI_POOL)/sizeof(FASTLY_SNI_POOL[0]))];
    if (p == FM_SCAN_VERCEL) return VERCEL_SNI_POOL[idx % (sizeof(VERCEL_SNI_POOL)/sizeof(VERCEL_SNI_POOL[0]))];
    return CF_SNI_POOL[idx % (sizeof(CF_SNI_POOL)/sizeof(CF_SNI_POOL[0]))];
}

static int parse_http_status(const char *resp) {
    if (!resp || strncmp(resp, "HTTP/", 5) != 0) return -1;
    const char *sp = strchr(resp, ' ');
    if (!sp) return -1;
    while (*sp == ' ') sp++;
    int code = atoi(sp);
    return (code >= 100 && code <= 599) ? code : -1;
}

typedef struct {
    fm_scan_provider_t provider;
    const char        *override_sni;
    fm_frag_cfg_t      frag;
    fm_mutex_t         mu;
    uint32_t           total;
    uint32_t           next_idx;
    uint32_t           done_count;
    uint32_t           found;
    uint32_t           tls_ok;
    uint32_t           http_ok;
    fm_scan_result_t   results[256];
} scan_ctx_t;

static bool probe_once(const char *ip, const char *sni, const fm_frag_cfg_t *frag,
                       fm_scan_provider_t provider, uint32_t *rtt_ms_out,
                       char *colo_out, size_t colo_sz, bool *tls_ok_out, bool *http_ok_out) {
    uint64_t t0 = fm_now_ms();
    fm_tls_conn_t c;
    if (!fm_tls_connect(&c, ip, 443, sni, false, frag, 1500)) return false;
    if (tls_ok_out) *tls_ok_out = true;

    char req[384];
    int rlen = 0;
    if (provider == FM_SCAN_GOOGLE) {
        rlen = snprintf(req, sizeof(req),
                        "HEAD / HTTP/1.1\r\nHost: script.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n");
    } else if (provider == FM_SCAN_CLOUDFLARE) {
        rlen = snprintf(req, sizeof(req),
                        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
                        sni);
    } else {
        rlen = snprintf(req, sizeof(req),
                        "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
                        sni);
    }

    if (rlen <= 0 || fm_tls_write_all(&c, (const uint8_t *)req, (size_t)rlen) != 0) {
        fm_tls_close(&c);
        return false;
    }

    char buf[4096];
    size_t got = 0;
    while (got < sizeof(buf) - 1) {
        int n = fm_tls_read_some(&c, (uint8_t *)buf + got, sizeof(buf) - 1 - got, 1500);
        if (n <= 0) break;
        got += (size_t)n;
        buf[got] = '\0';
        if (provider == FM_SCAN_CLOUDFLARE && strstr(buf, "colo=")) break;
        if (provider != FM_SCAN_CLOUDFLARE && strstr(buf, "\r\n\r\n")) break;
    }
    fm_tls_close(&c);
    if (got == 0) return false;
    if (http_ok_out) *http_ok_out = true;

    int status = parse_http_status(buf);
    if (status < 0) return false;

    if (provider == FM_SCAN_CLOUDFLARE) {
        if (status != 200) return false;
        const char *colo = strstr(buf, "colo=");
        if (!colo) return false;
        if (colo_out && colo_sz > 0) {
            colo += 5;
            size_t k = 0;
            while (colo[k] && colo[k] != '\n' && colo[k] != '\r' && k + 1 < colo_sz) {
                colo_out[k] = colo[k];
                k++;
            }
            colo_out[k] = '\0';
        }
    } else if (provider == FM_SCAN_GOOGLE) {
        if (status != 200 && status != 301 && status != 302) return false;
        if (colo_out && colo_sz > 0) fm_str_copy(colo_out, colo_sz, "GFE");
    } else {
        if (status < 200 || status >= 500 || status == 403 || status == 407 || status == 429 || status == 451)
            return false;
        if (colo_out && colo_sz > 0) fm_str_copy(colo_out, colo_sz, "OK");
    }

    if (rtt_ms_out) *rtt_ms_out = (uint32_t)(fm_now_ms() - t0);
    return true;
}

static bool probe_one_ip(const char *ip, const char *sni, const fm_frag_cfg_t *frag,
                         fm_scan_provider_t provider, fm_scan_result_t *res,
                         bool *tls_ok, bool *http_ok) {
    uint32_t r1 = 0, r2 = 0;
    char colo[16] = {0};
    if (!probe_once(ip, sni, frag, provider, &r1, colo, sizeof(colo), tls_ok, http_ok)) return false;
    if (!probe_once(ip, sni, frag, provider, &r2, colo, sizeof(colo), NULL, NULL)) {
        /* Keep pass-1 survivor with 0 jitter if 2nd probe momentarily timed out */
        r2 = r1;
    }

    fm_str_copy(res->ip, sizeof(res->ip), ip);
    res->avg_ms = (r1 + r2) / 2U;
    res->jitter_ms = (r1 > r2) ? (r1 - r2) : (r2 - r1);
    fm_str_copy(res->colo, sizeof(res->colo), colo[0] ? colo : "OK");
    return true;
}

static int cmp_scan_res(const void *a, const void *b) {
    const fm_scan_result_t *x = (const fm_scan_result_t *)a;
    const fm_scan_result_t *y = (const fm_scan_result_t *)b;
    if (x->avg_ms != y->avg_ms) return x->avg_ms < y->avg_ms ? -1 : 1;
    return x->jitter_ms < y->jitter_ms ? -1 : (x->jitter_ms > y->jitter_ms ? 1 : 0);
}

#ifdef _WIN32
static DWORD WINAPI scan_worker(LPVOID arg)
#else
static void *scan_worker(void *arg)
#endif
{
    scan_ctx_t *ctx = (scan_ctx_t *)arg;
    while (!g_scan_stop) {
        fm_mutex_lock(&ctx->mu);
        uint32_t idx = ctx->next_idx++;
        fm_mutex_unlock(&ctx->mu);
        if (idx >= ctx->total) break;

        char ip[64];
        generate_candidate_ip(ctx->provider, ip, sizeof(ip));
        const char *sni = pick_sni(ctx->provider, ctx->override_sni, idx);
        fm_scan_result_t res;
        bool tls_ok = false, http_ok = false;
        bool ok = probe_one_ip(ip, sni, &ctx->frag, ctx->provider, &res, &tls_ok, &http_ok);

        fm_mutex_lock(&ctx->mu);
        ctx->done_count++;
        if (tls_ok) ctx->tls_ok++;
        if (http_ok) ctx->http_ok++;
        if (ok && ctx->found < 256) {
            ctx->results[ctx->found++] = res;
        }
        if ((ctx->done_count % 25U) == 0U || ctx->done_count == ctx->total) {
            printf("  [Scan] Progress: %u/%u (found: %u, tls: %u) [Ctrl+S / 's': stop & save]\n",
                   ctx->done_count, ctx->total, ctx->found, ctx->tls_ok);
            fflush(stdout);
        }
        fm_mutex_unlock(&ctx->mu);
    }
    return 0;
}

int fm_scanner_run(fm_config_t *cfg, fm_scan_provider_t provider, const char *mode,
                   uint32_t count_override, uint32_t concurrency_override,
                   bool save_to_cfg, const char *cfg_path) {
    g_scan_stop = false;
    scan_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return 1;
    fm_mutex_init(&ctx->mu);
    ctx->provider = provider;
    ctx->total = count_override > 0 ? count_override : fm_scan_mode_default_count(mode);
    ctx->frag = cfg->cf_fragment;
    ctx->override_sni = (provider == FM_SCAN_CLOUDFLARE && cfg->cf_sni[0]) ? cfg->cf_sni : NULL;

    uint32_t workers = concurrency_override > 0 ? concurrency_override : 48;
    if (workers > 60) workers = 60;

    printf("  [Scan] Target: %s (%u IPs, %u workers, frag: %s)\n",
           fm_scan_provider_name(provider), ctx->total, workers,
           ctx->frag.enabled ? "ON" : "OFF");
    fflush(stdout);

#ifndef _WIN32
    struct termios old_t, raw_t;
    bool have_tty = (tcgetattr(0, &old_t) == 0);
    if (have_tty) {
        raw_t = old_t;
        raw_t.c_lflag &= (tcflag_t)~(ICANON | ECHO);
        raw_t.c_iflag &= (tcflag_t)~IXON;
        tcsetattr(0, TCSANOW, &raw_t);
    }
#endif

#ifdef _WIN32
    HANDLE ths[60] = {0};
    for (uint32_t i = 0; i < workers; i++) {
        ths[i] = CreateThread(NULL, 0, scan_worker, ctx, 0, NULL);
    }
    while (!g_scan_stop) {
        if (poll_stop_key()) { g_scan_stop = true; break; }
        fm_mutex_lock(&ctx->mu);
        bool done = ctx->done_count >= ctx->total;
        fm_mutex_unlock(&ctx->mu);
        if (done) break;
        fm_sleep_ms(100);
    }
    for (uint32_t i = 0; i < workers; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 3000); CloseHandle(ths[i]); }
    }
#else
    pthread_t ths[60];
    uint32_t started = 0;
    for (uint32_t i = 0; i < workers; i++) {
        if (pthread_create(&ths[started], NULL, scan_worker, ctx) == 0) started++;
    }
    while (!g_scan_stop) {
        if (poll_stop_key()) { g_scan_stop = true; break; }
        fm_mutex_lock(&ctx->mu);
        bool done = ctx->done_count >= ctx->total;
        fm_mutex_unlock(&ctx->mu);
        if (done) break;
        fm_sleep_ms(100);
    }
    for (uint32_t i = 0; i < started; i++) {
        pthread_join(ths[i], NULL);
    }
    if (have_tty) tcsetattr(0, TCSANOW, &old_t);
#endif

    int rc = 1;
    if (ctx->found > 0) {
        qsort(ctx->results, ctx->found, sizeof(fm_scan_result_t), cmp_scan_res);
        uint32_t limit = cfg->clean_ip_count > 0 ? cfg->clean_ip_count : 5;
        if (limit > ctx->found) limit = ctx->found;
        printf("\n  Top %u Clean IPs (%s):\n", limit, fm_scan_provider_name(provider));
        for (uint32_t i = 0; i < limit; i++) {
            printf("    #%u %-16s | Colo: %-4s | Avg: %ums | Jitter: %ums\n",
                   i + 1, ctx->results[i].ip, ctx->results[i].colo,
                   ctx->results[i].avg_ms, ctx->results[i].jitter_ms);
        }
        if (save_to_cfg) {
            fm_str_list_t *dst = &cfg->cf_scanned_clean_ips;
            if (provider == FM_SCAN_GOOGLE) dst = &cfg->scanned_clean_ips;
            else if (provider == FM_SCAN_FASTLY) dst = &cfg->fastly_scanned_clean_ips;
            else if (provider == FM_SCAN_VERCEL) dst = &cfg->vercel_scanned_clean_ips;
            dst->count = 0;
            for (uint32_t i = 0; i < limit; i++) fm_str_list_add_unique(dst, ctx->results[i].ip);
            if (cfg_path && fm_config_save(cfg, cfg_path)) {
                printf("  [OK] Saved %u Clean IPs to %s\n", limit, cfg_path);
            }
        }
        rc = 0;
    } else {
        printf("  [!] No Clean IPs found (tls_ok=%u, http_ok=%u).\n", ctx->tls_ok, ctx->http_ok);
    }

    fm_mutex_destroy(&ctx->mu);
    free(ctx);
    return rc;
}
