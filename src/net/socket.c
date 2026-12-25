#define _POSIX_C_SOURCE 200809L
#include "frontmux/net.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>

static SSL_CTX *g_tls_verify_ctx = NULL;
static SSL_CTX *g_tls_insecure_ctx = NULL;

void fm_ip_health_init(fm_ip_health_t *h, bool enabled, uint32_t threshold) {
    memset(h, 0, sizeof(*h));
    fm_mutex_init(&h->mu);
    h->enabled = enabled;
    h->threshold = threshold > 0 ? threshold : 3;
}

void fm_ip_health_destroy(fm_ip_health_t *h) {
    fm_mutex_destroy(&h->mu);
}

static fm_ip_health_entry_t *find_or_add_ip(fm_ip_health_t *h, const char *ip) {
    for (size_t i = 0; i < h->count; i++) {
        if (strcmp(h->entries[i].ip, ip) == 0) return &h->entries[i];
    }
    if (h->count < 128) {
        fm_ip_health_entry_t *e = &h->entries[h->count++];
        memset(e, 0, sizeof(*e));
        fm_str_copy(e->ip, sizeof(e->ip), ip);
        return e;
    }
    return &h->entries[0];
}

bool fm_ip_health_is_blocked(fm_ip_health_t *h, const char *ip) {
    if (!h || !h->enabled || !ip || !ip[0]) return false;
    bool blocked = false;
    uint64_t now = fm_now_ms();
    fm_mutex_lock(&h->mu);
    for (size_t i = 0; i < h->count; i++) {
        if (strcmp(h->entries[i].ip, ip) == 0) {
            blocked = h->entries[i].session_blocked || (h->entries[i].blocked_until_ms > now);
            break;
        }
    }
    fm_mutex_unlock(&h->mu);
    return blocked;
}

void fm_ip_health_record_success(fm_ip_health_t *h, const char *ip) {
    if (!h || !ip || !ip[0]) return;
    fm_mutex_lock(&h->mu);
    for (size_t i = 0; i < h->count; i++) {
        if (strcmp(h->entries[i].ip, ip) == 0) {
            h->entries[i].fails = 0;
            h->entries[i].blocked_until_ms = 0;
            break;
        }
    }
    fm_mutex_unlock(&h->mu);
}

void fm_ip_health_record_fail(fm_ip_health_t *h, const char *ip, const char *reason) {
    if (!h || !h->enabled || !ip || !ip[0]) return;
    fm_mutex_lock(&h->mu);
    fm_ip_health_entry_t *e = find_or_add_ip(h, ip);
    e->fails++;
    if (e->fails >= h->threshold) {
        if (!e->session_blocked) {
            e->session_blocked = true;
            FM_LOGW("health", "[health|BLOCKED] blocked bad IP %s for session (fails=%u, reason=%s)",
                    ip, e->fails, reason ? reason : "error");
        }
    } else {
        e->blocked_until_ms = fm_now_ms() + 2000ULL;
        FM_LOGD("health", "[health|COOLDOWN] cooldown IP %s for 2s (fail=%u/%u, reason=%s)",
                ip, e->fails, h->threshold, reason ? reason : "error");
    }
    fm_mutex_unlock(&h->mu);
}

/* Shared reusable SSL_CTX (fixes per-connection SSL_CTX allocation overhead) */
static SSL_CTX *make_shared_ctx(bool verify_peer) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    if (verify_peer) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_default_verify_paths(ctx);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
    return ctx;
}


/* Lightweight thread-safe TLS session resumption cache (1-RTT reconnects) */
#define FM_TLS_SESS_SLOTS 32
typedef struct {
    char key[FM_MAX_HOST_LEN + 80];
    SSL_SESSION *sess;
} fm_tls_sess_slot_t;

static fm_tls_sess_slot_t g_sess_cache[FM_TLS_SESS_SLOTS];
static size_t g_sess_next = 0;
static fm_mutex_t g_sess_mu;
static bool g_sess_mu_init = false;

static void sess_cache_init(void) {
    if (!g_sess_mu_init) {
        fm_mutex_init(&g_sess_mu);
        memset(g_sess_cache, 0, sizeof(g_sess_cache));
        g_sess_mu_init = true;
    }
}

static void sess_cache_clear(void) {
    if (!g_sess_mu_init) return;
    fm_mutex_lock(&g_sess_mu);
    for (int i = 0; i < FM_TLS_SESS_SLOTS; i++) {
        if (g_sess_cache[i].sess) {
            SSL_SESSION_free(g_sess_cache[i].sess);
            g_sess_cache[i].sess = NULL;
        }
        g_sess_cache[i].key[0] = '\0';
    }
    fm_mutex_unlock(&g_sess_mu);
}

static SSL_SESSION *sess_cache_get(const char *key) {
    if (!g_sess_mu_init || !key || !key[0]) return NULL;
    SSL_SESSION *ret = NULL;
    fm_mutex_lock(&g_sess_mu);
    for (int i = 0; i < FM_TLS_SESS_SLOTS; i++) {
        if (g_sess_cache[i].sess && strcmp(g_sess_cache[i].key, key) == 0) {
            ret = g_sess_cache[i].sess;
            SSL_SESSION_up_ref(ret);
            break;
        }
    }
    fm_mutex_unlock(&g_sess_mu);
    return ret;
}

static void sess_cache_put(const char *key, SSL_SESSION *sess) {
    if (!g_sess_mu_init || !key || !key[0] || !sess) return;
    fm_mutex_lock(&g_sess_mu);
    int idx = -1;
    for (int i = 0; i < FM_TLS_SESS_SLOTS; i++) {
        if (g_sess_cache[i].sess && strcmp(g_sess_cache[i].key, key) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        idx = (int)(g_sess_next % FM_TLS_SESS_SLOTS);
        g_sess_next++;
    }
    if (g_sess_cache[idx].sess) SSL_SESSION_free(g_sess_cache[idx].sess);
    SSL_SESSION_up_ref(sess);
    g_sess_cache[idx].sess = sess;
    fm_str_copy(g_sess_cache[idx].key, sizeof(g_sess_cache[idx].key), key);
    fm_mutex_unlock(&g_sess_mu);
}

bool fm_tls_global_init(void) {
    sess_cache_init();
    if (!g_tls_verify_ctx)   g_tls_verify_ctx   = make_shared_ctx(true);
    if (!g_tls_insecure_ctx) g_tls_insecure_ctx = make_shared_ctx(false);
    return g_tls_verify_ctx != NULL && g_tls_insecure_ctx != NULL;
}

void fm_tls_global_cleanup(void) {
    if (g_tls_verify_ctx)   { SSL_CTX_free(g_tls_verify_ctx);   g_tls_verify_ctx = NULL; }
    if (g_tls_insecure_ctx) { SSL_CTX_free(g_tls_insecure_ctx); g_tls_insecure_ctx = NULL; }
    sess_cache_clear();
}

SSL_CTX *fm_tls_client_ctx(bool verify_peer) {
    return verify_peer ? g_tls_verify_ctx : g_tls_insecure_ctx;
}

void fm_net_startup(void) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    fm_tls_global_init();
}

void fm_net_cleanup(void) {
    fm_tls_global_cleanup();
#ifdef _WIN32
    WSACleanup();
#endif
}

void fm_sock_close(fm_sock_t s) {
    if (s == FM_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

int fm_sock_set_nodelay(fm_sock_t s) {
    int yes = 1;
    int buf_sz = 1048576;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, sizeof(buf_sz));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_sz, sizeof(buf_sz));
    return setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&yes, sizeof(yes));
}

int fm_sock_set_nonblock(fm_sock_t s, bool nb) {
#ifdef _WIN32
    u_long mode = nb ? 1 : 0;
    return ioctlsocket(s, FIONBIO, &mode);
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nb) flags |= O_NONBLOCK;
    else    flags &= ~O_NONBLOCK;
    return fcntl(s, F_SETFL, flags);
#endif
}

int fm_sock_wait_rw(fm_sock_t s, bool want_write, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = s;
    pfd.events = want_write ? POLLOUT : POLLIN;
    pfd.revents = 0;
    int r = FM_POLL(&pfd, 1, timeout_ms);
    if (r <= 0) return r;
    if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
    return 1;
}

fm_sock_t fm_tcp_connect(const char *host, uint16_t port, uint32_t timeout_ms) {
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL, *it;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    if (getaddrinfo(host, pbuf, &hints, &res) != 0 || !res) {
        return FM_INVALID_SOCK;
    }

    fm_sock_t sock = FM_INVALID_SOCK;
    for (it = res; it; it = it->ai_next) {
        fm_sock_t s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == FM_INVALID_SOCK) continue;
        fm_sock_set_nodelay(s);
        fm_sock_set_nonblock(s, true);

        int rc = connect(s, it->ai_addr, (int)it->ai_addrlen);
        if (rc == 0) {
            fm_sock_set_nonblock(s, false);
            sock = s;
            break;
        }
#ifdef _WIN32
        int err = WSAGetLastError();
        bool inprog = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
        bool inprog = (errno == EINPROGRESS);
#endif
        if (inprog) {
            if (fm_sock_wait_rw(s, true, (int)(timeout_ms > 0 ? timeout_ms : 10000)) > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) == 0 && so_err == 0) {
                    fm_sock_set_nonblock(s, false);
                    sock = s;
                    break;
                }
            }
        }
        fm_sock_close(s);
    }
    freeaddrinfo(res);
    return sock;
}

int fm_sock_send_all(fm_sock_t s, const uint8_t *buf, size_t len, int timeout_ms) {
    size_t sent = 0;
    while (sent < len) {
        int wr = fm_sock_wait_rw(s, true, timeout_ms > 0 ? timeout_ms : 15000);
        if (wr <= 0) return -1;
        ssize_t n = send(s, (const char *)(buf + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

int fm_sock_recv_some(fm_sock_t s, uint8_t *buf, size_t len, int timeout_ms) {
    int rd = fm_sock_wait_rw(s, false, timeout_ms > 0 ? timeout_ms : 15000);
    if (rd <= 0) return rd;
    ssize_t n = recv(s, (char *)buf, (int)len, 0);
    return (int)n;
}

int fm_write_fragmented(fm_sock_t s, const uint8_t *data, size_t len,
                        const fm_frag_cfg_t *frag, int timeout_ms) {
    if (!frag || !frag->enabled || len <= 5 || data[0] != 0x16) {
        return fm_sock_send_all(s, data, len, timeout_ms);
    }
    uint32_t min_l = frag->min_len > 0 ? frag->min_len : 3;
    uint32_t max_l = frag->max_len >= min_l ? frag->max_len : min_l;
    uint32_t min_d = frag->min_delay_ms;
    uint32_t max_d = frag->max_delay_ms >= min_d ? frag->max_delay_ms : min_d;

    size_t rec_len = 5 + (((size_t)data[3] << 8) | (size_t)data[4]);
    if (rec_len > len) rec_len = len;

    size_t off = 0;
    uint32_t slept_chunks = 0;
    while (off < rec_len) {
        size_t chunk = (size_t)fm_rand_range(min_l, max_l);
        if (off + chunk > rec_len) chunk = rec_len - off;
        if (fm_sock_send_all(s, data + off, chunk, timeout_ms) != 0) return -1;
        off += chunk;
        /* Limit per-handshake sleeps so Windows 15.6ms timer granularity does not exceed deadline */
        if (off < rec_len && max_d > 0 && slept_chunks < 16) {
            fm_sleep_ms(fm_rand_range(min_d, max_d));
            slept_chunks++;
        }
    }
    if (off < len) {
        return fm_sock_send_all(s, data + off, len - off, timeout_ms);
    }
    return 0;
}

bool fm_tls_connect(fm_tls_conn_t *out, const char *dial_host, uint16_t port,
                    const char *sni_host, bool verify_peer,
                    const fm_frag_cfg_t *frag, uint32_t timeout_ms) {
    memset(out, 0, sizeof(*out));
    out->sock = FM_INVALID_SOCK;
    SSL_CTX *ctx = fm_tls_client_ctx(verify_peer);
    if (!ctx) return false;

    fm_sock_t s = fm_tcp_connect(dial_host, port, timeout_ms);
    if (s == FM_INVALID_SOCK) return false;
    fm_str_copy(out->peer_ip, sizeof(out->peer_ip), dial_host);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) { fm_sock_close(s); return false; }

    if (sni_host && sni_host[0]) {
        SSL_set_tlsext_host_name(ssl, sni_host);
    }
    if (verify_peer && sni_host && sni_host[0]) {
        X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), sni_host, 0);
    }

    char sess_key[FM_MAX_HOST_LEN + 80];
    snprintf(sess_key, sizeof(sess_key), "%s:%u:%s",
             dial_host ? dial_host : "", (unsigned)port, sni_host ? sni_host : "");
    SSL_SESSION *cached = sess_cache_get(sess_key);
    if (cached) {
        SSL_set_session(ssl, cached);
        SSL_SESSION_free(cached);
    }

    /* Always perform non-blocking TLS handshake with strict deadline so
     * fragmented ClientHello is flushed BEFORE waiting on ServerHello and
     * dead IPs never stall in blocking recv(). */
    fm_sock_set_nonblock(s, true);
    uint64_t tmo = (timeout_ms > 0 ? (uint64_t)timeout_ms : 15000ULL);
    if (frag && frag->enabled && tmo < 4000ULL) tmo = 4000ULL;
    uint64_t deadline = fm_now_ms() + tmo;

    if (frag && frag->enabled) {
        BIO *rbio = BIO_new_socket((int)s, BIO_NOCLOSE);
        BIO *wbio = BIO_new(BIO_s_mem());
        SSL_set_bio(ssl, rbio, wbio);
        SSL_set_connect_state(ssl);

        bool first_flight = true;
        int done = 0;
        while (!done) {
            uint64_t now = fm_now_ms();
            if (now >= deadline) break;
            int rem = (int)(deadline - now);

            int r = SSL_do_handshake(ssl);

            /* Flush any pending ClientHello / handshake bytes BEFORE polling read */
            char wbuf[4096];
            int pending;
            while ((pending = BIO_read(wbio, wbuf, sizeof(wbuf))) > 0) {
                if (first_flight && (uint8_t)wbuf[0] == 0x16) {
                    if (fm_write_fragmented(s, (const uint8_t *)wbuf, (size_t)pending, frag, rem) != 0) {
                        SSL_free(ssl); fm_sock_close(s); return false;
                    }
                    first_flight = false;
                } else {
                    if (fm_sock_send_all(s, (const uint8_t *)wbuf, (size_t)pending, rem) != 0) {
                        SSL_free(ssl); fm_sock_close(s); return false;
                    }
                }
            }
            if (r == 1) { done = 1; break; }
            int se = SSL_get_error(ssl, r);
            if (se == SSL_ERROR_WANT_READ) {
                if (fm_sock_wait_rw(s, false, rem) <= 0) break;
            } else if (se == SSL_ERROR_WANT_WRITE) {
                if (fm_sock_wait_rw(s, true, rem) <= 0) break;
            } else {
                break;
            }
        }
        if (!done) { SSL_free(ssl); fm_sock_close(s); return false; }
        /* Switch write BIO directly to socket for full-speed data plane */
        BIO *new_wbio = BIO_new_socket((int)s, BIO_NOCLOSE);
        SSL_set0_wbio(ssl, new_wbio);
    } else {
        SSL_set_fd(ssl, (int)s);
        int done = 0;
        while (!done) {
            uint64_t now = fm_now_ms();
            if (now >= deadline) break;
            int rem = (int)(deadline - now);
            int r = SSL_connect(ssl);
            if (r == 1) { done = 1; break; }
            int se = SSL_get_error(ssl, r);
            if (se == SSL_ERROR_WANT_READ) {
                if (fm_sock_wait_rw(s, false, rem) <= 0) break;
            } else if (se == SSL_ERROR_WANT_WRITE) {
                if (fm_sock_wait_rw(s, true, rem) <= 0) break;
            } else {
                break;
            }
        }
        if (!done) { SSL_free(ssl); fm_sock_close(s); return false; }
    }

    fm_sock_set_nonblock(s, false);

    SSL_SESSION *new_sess = SSL_get1_session(ssl);
    if (new_sess) {
        sess_cache_put(sess_key, new_sess);
        SSL_SESSION_free(new_sess);
    }

    out->sock = s;
    out->ssl = ssl;
    return true;
}

int fm_tls_write_all(fm_tls_conn_t *c, const uint8_t *buf, size_t len) {
    if (!c || !c->ssl) return -1;
    size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(c->ssl, buf + sent, (int)(len - sent));
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

int fm_tls_read_some(fm_tls_conn_t *c, uint8_t *buf, size_t len, int timeout_ms) {
    if (!c || !c->ssl) return -1;
    if (SSL_pending(c->ssl) <= 0) {
        int wr = fm_sock_wait_rw(c->sock, false, timeout_ms > 0 ? timeout_ms : 15000);
        if (wr <= 0) return wr;
    }
    return SSL_read(c->ssl, buf, (int)len);
}

void fm_tls_close(fm_tls_conn_t *c) {
    if (!c) return;
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->sock != FM_INVALID_SOCK) {
        fm_sock_close(c->sock);
        c->sock = FM_INVALID_SOCK;
    }
}

void fm_bridge_tcp_pair(fm_sock_t a, fm_sock_t b, uint32_t idle_timeout_ms) {
    struct pollfd pfds[2];
    uint8_t buf[32768];
    bool a_open = true, b_open = true;
    int tmo = (int)(idle_timeout_ms > 0 ? idle_timeout_ms : 60000);

    while (a_open && b_open) {
        pfds[0].fd = a; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = b; pfds[1].events = POLLIN; pfds[1].revents = 0;
        int r = FM_POLL(pfds, 2, tmo);
        if (r <= 0) break;

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(a, (char *)buf, sizeof(buf), 0);
            if (n <= 0) { a_open = false; break; }
            if (fm_sock_send_all(b, buf, (size_t)n, 15000) != 0) break;
        }
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(b, (char *)buf, sizeof(buf), 0);
            if (n <= 0) { b_open = false; break; }
            if (fm_sock_send_all(a, buf, (size_t)n, 15000) != 0) break;
        }
    }
}

int fm_tunnel_passthrough(fm_sock_t client, const char *host, uint16_t port,
                          const fm_frag_cfg_t *frag, uint32_t timeout_ms) {
    fm_sock_t up = fm_tcp_connect(host, port, timeout_ms);
    if (up == FM_INVALID_SOCK) return -1;
    if (frag && frag->enabled) {
        uint8_t first[4096];
        int n = fm_sock_recv_some(client, first, sizeof(first), 10000);
        if (n > 0) {
            if (fm_write_fragmented(up, first, (size_t)n, frag, 10000) != 0) {
                fm_sock_close(up);
                return -1;
            }
        }
    }
    fm_bridge_tcp_pair(client, up, 60000);
    fm_sock_close(up);
    return 0;
}
