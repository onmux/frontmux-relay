#define _POSIX_C_SOURCE 200809L
#include "frontmux/tunnel.h"

#include <stdlib.h>
#include <string.h>
#include <ctype.h>
typedef struct {
    fm_runtime_t *rt;
    fm_sock_t     client;
    bool          socks_only;
} client_job_t;

static bool starts_with_ci(const char *s, const char *pfx) {
    while (*pfx) {
        if (!*s || tolower((unsigned char)*s) != tolower((unsigned char)*pfx)) return false;
        s++; pfx++;
    }
    return true;
}

static bool recv_exact_sock(fm_sock_t c, uint8_t *buf, size_t len, int timeout_ms) {
    size_t got = 0;
    while (got < len) {
        int r = fm_sock_recv_some(c, buf + got, len - got, timeout_ms);
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

static size_t parse_content_length(const char *headers) {
    const char *p = headers;
    while ((p = strstr(p, "\r\n")) != NULL) {
        p += 2;
        if (p[0] == '\r' && p[1] == '\n') break;
        if (starts_with_ci(p, "Content-Length:")) {
            p += 15;
            while (*p == ' ' || *p == '\t') p++;
            long v = strtol(p, NULL, 10);
            return (v > 0) ? (size_t)v : 0;
        }
    }
    return 0;
}

static void handle_socks5(fm_runtime_t *rt, fm_sock_t c, uint8_t first_byte) {
    uint8_t h[2];
    h[0] = first_byte;
    if (!recv_exact_sock(c, h + 1, 1, 5000)) return;
    uint8_t nmethods = h[1];
    uint8_t methods[256];
    if (nmethods > 0 && !recv_exact_sock(c, methods, nmethods, 5000)) return;

    const uint8_t choice[2] = {0x05, 0x00};
    if (fm_sock_send_all(c, choice, 2, 5000) != 0) return;

    uint8_t req[4];
    if (!recv_exact_sock(c, req, 4, 5000) || req[0] != 0x05 || req[1] != 0x01) return;

    char host[FM_MAX_HOST_LEN] = {0};
    uint8_t atyp = req[3];
    if (atyp == 0x01) {
        uint8_t ip4[4];
        if (!recv_exact_sock(c, ip4, 4, 5000)) return;
        snprintf(host, sizeof(host), "%u.%u.%u.%u", ip4[0], ip4[1], ip4[2], ip4[3]);
    } else if (atyp == 0x03) {
        uint8_t dlen = 0;
        if (!recv_exact_sock(c, &dlen, 1, 5000)) return;
        if (!recv_exact_sock(c, (uint8_t *)host, dlen, 5000)) return;
        host[dlen] = '\0';
    } else if (atyp == 0x04) {
        uint8_t ip6[16];
        if (!recv_exact_sock(c, ip6, 16, 5000)) return;
        inet_ntop(AF_INET6, ip6, host, sizeof(host));
    } else {
        return;
    }

    uint8_t pbuf[2];
    if (!recv_exact_sock(c, pbuf, 2, 5000)) return;
    uint16_t port = (uint16_t)(((uint16_t)pbuf[0] << 8) | pbuf[1]);

    const uint8_t ok_reply[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    if (fm_sock_send_all(c, ok_reply, 10, 5000) != 0) return;

    if (fm_config_needs_mitm_ca(rt->cfg)) {
        fm_relay_https_mitm(rt, c, host, port);
    } else {
        fm_tunnel_connect_stream(rt, c, host, port);
    }
}

static void handle_http(fm_runtime_t *rt, fm_sock_t c, uint8_t first_byte) {
    size_t cap = 32768;
    char *buf = malloc(cap);
    if (!buf) return;
    buf[0] = (char)first_byte;
    size_t got = 1;
    char *hdr_end = NULL;

    /* Loop until full HTTP headers (\r\n\r\n) are received */
    while (got < cap - 1) {
        int r = fm_sock_recv_some(c, (uint8_t *)buf + got, cap - 1 - got, 10000);
        if (r <= 0) break;
        got += (size_t)r;
        buf[got] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) { free(buf); return; }

    char method[16] = {0}, target[1024] = {0};
    if (sscanf(buf, "%15s %1023s", method, target) != 2) { free(buf); return; }

    if (fm_str_ieq(method, "CONNECT")) {
        char host[FM_MAX_HOST_LEN] = {0};
        uint16_t port = 443;
        char *col = strrchr(target, ':');
        if (col) {
            *col = '\0';
            port = (uint16_t)atoi(col + 1);
        }
        fm_str_copy(host, sizeof(host), target);
        free(buf);
        const char *est = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (fm_sock_send_all(c, (const uint8_t *)est, strlen(est), 5000) != 0) return;

        if (fm_config_needs_mitm_ca(rt->cfg)) {
            fm_relay_https_mitm(rt, c, host, port);
        } else {
            fm_tunnel_connect_stream(rt, c, host, port);
        }
    } else {
        size_t hdr_bytes = (size_t)((hdr_end + 4) - buf);
        size_t clen = parse_content_length(buf);
        size_t max_body = 4U * 1024U * 1024U;
        if (clen > max_body) clen = max_body;

        if (hdr_bytes + clen + 1 > cap) {
            cap = hdr_bytes + clen + 1;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); return; }
            buf = nb;
            hdr_end = buf + hdr_bytes - 4;
        }
        while (got < hdr_bytes + clen) {
            int r = fm_sock_recv_some(c, (uint8_t *)buf + got, (hdr_bytes + clen) - got, 10000);
            if (r <= 0) break;
            got += (size_t)r;
        }
        size_t body_len = (got > hdr_bytes) ? (got - hdr_bytes) : 0;
        const uint8_t *body = (const uint8_t *)(buf + hdr_bytes);
        *hdr_end = '\0';

        fm_relay_http_request(rt, c, NULL, method, target, buf, body, body_len);
        free(buf);
    }
}

#ifdef _WIN32
static DWORD WINAPI client_thread(LPVOID arg)
#else
static void *client_thread(void *arg)
#endif
{
    client_job_t *job = (client_job_t *)arg;
    fm_sock_set_nodelay(job->client);
    uint8_t first = 0;
    if (fm_sock_recv_some(job->client, &first, 1, 10000) == 1) {
        if (job->socks_only || first == 0x05) {
            if (first == 0x05) handle_socks5(job->rt, job->client, first);
        } else {
            handle_http(job->rt, job->client, first);
        }
    }
    fm_sock_close(job->client);
    free(job);
    return 0;
}

static fm_sock_t bind_listener(const char *host, uint16_t port) {
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host, pbuf, &hints, &res) != 0 || !res) return FM_INVALID_SOCK;

    fm_sock_t s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s != FM_INVALID_SOCK) {
        int yes = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));
        if (bind(s, res->ai_addr, (int)res->ai_addrlen) != 0 || listen(s, 128) != 0) {
            fm_sock_close(s);
            s = FM_INVALID_SOCK;
        }
    }
    freeaddrinfo(res);
    return s;
}

int fm_proxy_run(fm_runtime_t *rt) {
    fm_sock_t main_s = bind_listener(rt->cfg->bind_host, rt->cfg->port);
    if (main_s == FM_INVALID_SOCK) {
        FM_LOGE("proxy", "Failed to bind %s:%u", rt->cfg->bind_host, (unsigned)rt->cfg->port);
        return 1;
    }

    fm_sock_t socks_s = FM_INVALID_SOCK;
    if (rt->cfg->proxy_mode == FM_MODE_DUAL && rt->cfg->socks_port != rt->cfg->port) {
        socks_s = bind_listener(rt->cfg->bind_host, rt->cfg->socks_port);
    }

    FM_LOGI("app", "[ws/tls|UP] frontmux-relay v%s | %s %s:%u (backend=%s)",
            FM_VERSION, fm_proxy_mode_name(rt->cfg->proxy_mode),
            rt->cfg->bind_host, (unsigned)rt->cfg->port,
            fm_backend_name(rt->cfg->relay_backend));

    while (!(*rt->stop_flag)) {
        struct pollfd pfds[2];
        fm_nfds_t nfds = 0;
        pfds[nfds].fd = main_s; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        if (socks_s != FM_INVALID_SOCK) {
            pfds[nfds].fd = socks_s; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        int r = FM_POLL(pfds, nfds, 500);
        if (r <= 0) continue;

        for (fm_nfds_t i = 0; i < nfds; i++) {
            if (!(pfds[i].revents & POLLIN)) continue;
            fm_sock_t cli = accept(pfds[i].fd, NULL, NULL);
            if (cli == FM_INVALID_SOCK) continue;
            client_job_t *job = malloc(sizeof(*job));
            if (!job) { fm_sock_close(cli); continue; }
            job->rt = rt;
            job->client = cli;
            job->socks_only = (pfds[i].fd == socks_s) || (rt->cfg->proxy_mode == FM_MODE_SOCKS5);
#ifdef _WIN32
            HANDLE th = CreateThread(NULL, 0, client_thread, job, 0, NULL);
            if (th) CloseHandle(th);
            else { fm_sock_close(cli); free(job); }
#else
            pthread_t th;
            if (pthread_create(&th, NULL, client_thread, job) == 0) pthread_detach(th);
            else { fm_sock_close(cli); free(job); }
#endif
        }
    }

    fm_sock_close(main_s);
    fm_sock_close(socks_s);
    return 0;
}
