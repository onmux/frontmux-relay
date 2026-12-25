#define _POSIX_C_SOURCE 200809L
#include "frontmux/tunnel.h"
#include "cJSON.h"

#include <stdlib.h>
#include <string.h>
#include <ctype.h>
static bool starts_with_ci(const char *s, const char *pfx) {
    while (*pfx) {
        if (!*s || tolower((unsigned char)*s) != tolower((unsigned char)*pfx)) return false;
        s++; pfx++;
    }
    return true;
}

static int send_to_client(fm_sock_t client, SSL *client_ssl, const uint8_t *data, size_t len, int timeout_ms) {
    if (client_ssl) {
        size_t sent = 0;
        while (sent < len) {
            int n = SSL_write(client_ssl, data + sent, (int)(len - sent));
            if (n <= 0) return -1;
            sent += (size_t)n;
        }
        return 0;
    }
    return fm_sock_send_all(client, data, len, timeout_ms);
}

static bool get_http_relay_endpoint(const fm_config_t *cfg, char *url_out, size_t url_sz,
                                    const char **sni_out, const char **auth_out,
                                    const fm_frag_cfg_t **frag_out,
                                    const fm_str_list_t **clean_ips_out,
                                    const fm_str_list_t **scan_ips_out) {
    static const fm_str_list_t empty = {0};
    *scan_ips_out = &empty;
    switch (cfg->relay_backend) {
        case FM_BACKEND_GOOGLE:
            if (cfg->script_ids.count == 0) return false;
            snprintf(url_out, url_sz, "https://script.google.com/macros/s/%s/exec",
                     cfg->script_ids.items[0]);
            *sni_out = cfg->sni_pool.count ? cfg->sni_pool.items[0] : "www.google.com";
            *auth_out = cfg->google_auth_key;
            *frag_out = &cfg->cf_fragment;
            *clean_ips_out = &cfg->clean_ips;
            *scan_ips_out = cfg->google_clean_ip_enabled ? &cfg->clean_ips : &empty;
            return true;
        case FM_BACKEND_VERCEL:
            fm_str_copy(url_out, url_sz, cfg->vercel_urls.count ? cfg->vercel_urls.items[0] : cfg->vercel_url);
            *sni_out = cfg->vercel_sni;
            *auth_out = cfg->vercel_auth_key;
            *frag_out = &cfg->vercel_fragment;
            *clean_ips_out = &cfg->vercel_clean_ips;
            *scan_ips_out = cfg->vercel_clean_ip_enabled ? &cfg->vercel_scanned_clean_ips : &empty;
            return url_out[0] != '\0';
        case FM_BACKEND_NETLIFY:
            fm_str_copy(url_out, url_sz, cfg->netlify_urls.count ? cfg->netlify_urls.items[0] : cfg->netlify_url);
            *sni_out = cfg->netlify_sni;
            *auth_out = cfg->netlify_auth_key;
            *frag_out = &cfg->netlify_fragment;
            *clean_ips_out = &cfg->netlify_clean_ips;
            return url_out[0] != '\0';
        case FM_BACKEND_SUPABASE:
            fm_str_copy(url_out, url_sz, cfg->supabase_urls.count ? cfg->supabase_urls.items[0] : cfg->supabase_url);
            *sni_out = cfg->supabase_sni;
            *auth_out = cfg->supabase_auth_key;
            *frag_out = &cfg->supabase_fragment;
            *clean_ips_out = &cfg->supabase_clean_ips;
            return url_out[0] != '\0';
        case FM_BACKEND_CLOUDFLARE:
            fm_str_copy(url_out, url_sz, cfg->cf_worker_urls.count ? cfg->cf_worker_urls.items[0] : cfg->cf_worker_url);
            *sni_out = cfg->cf_sni;
            *auth_out = cfg->cf_auth_key;
            *frag_out = &cfg->cf_fragment;
            *clean_ips_out = &cfg->cf_clean_ips;
            *scan_ips_out = cfg->cf_clean_ip_enabled ? &cfg->cf_scanned_clean_ips : &empty;
            return url_out[0] != '\0';
        case FM_BACKEND_RENDER:
            fm_str_copy(url_out, url_sz, cfg->render_urls.count ? cfg->render_urls.items[0] : cfg->render_url);
            *sni_out = cfg->render_sni;
            *auth_out = cfg->render_auth_key;
            *frag_out = &cfg->render_fragment;
            *clean_ips_out = &cfg->render_clean_ips;
            *scan_ips_out = cfg->render_clean_ip_enabled ? &cfg->cf_scanned_clean_ips : &empty;
            return url_out[0] != '\0';
        case FM_BACKEND_CUSTOM: {
            const fm_custom_relay_t *cr = fm_config_active_custom(cfg);
            if (!cr) return false;
            fm_str_copy(url_out, url_sz, cr->urls.count ? cr->urls.items[0] : cr->url);
            *sni_out = cr->sni;
            *auth_out = cr->auth_key;
            *frag_out = &cr->fragment;
            *clean_ips_out = &cr->clean_ips;
            *scan_ips_out = cr->clean_ip_enabled ? &cr->scanned_clean_ips : &empty;
            return url_out[0] != '\0';
        }
    }
    return false;
}

static const char *active_auth_key(const fm_config_t *cfg) {
    switch (cfg->relay_backend) {
        case FM_BACKEND_GOOGLE:   return cfg->google_auth_key;
        case FM_BACKEND_VERCEL:   return cfg->vercel_auth_key;
        case FM_BACKEND_NETLIFY:  return cfg->netlify_auth_key;
        case FM_BACKEND_RENDER:   return cfg->render_auth_key;
        case FM_BACKEND_SUPABASE: return cfg->supabase_auth_key;
        case FM_BACKEND_CUSTOM: {
            const fm_custom_relay_t *cr = fm_config_active_custom(cfg);
            return cr ? cr->auth_key : "";
        }
        default: return cfg->cf_auth_key;
    }
}

static bool is_hop_header(const char *name) {
    return fm_str_ieq(name, "Connection") ||
           fm_str_ieq(name, "Proxy-Connection") ||
           fm_str_ieq(name, "Keep-Alive") ||
           fm_str_ieq(name, "Transfer-Encoding") ||
           fm_str_ieq(name, "Upgrade") ||
           fm_str_ieq(name, "Content-Length");
}

static void add_request_headers(cJSON *req, const char *headers_raw) {
    if (!headers_raw || !headers_raw[0]) return;
    cJSON *hdrs = cJSON_CreateObject();
    if (!hdrs) return;

    const char *line = strstr(headers_raw, "\r\n");
    while (line) {
        line += 2;
        if (line[0] == '\0' || (line[0] == '\r' && line[1] == '\n')) break;
        const char *eol = strstr(line, "\r\n");
        size_t llen = eol ? (size_t)(eol - line) : strlen(line);
        const char *col = memchr(line, ':', llen);
        if (col && col > line) {
            size_t klen = (size_t)(col - line);
            if (klen < 128) {
                char key[128];
                memcpy(key, line, klen);
                key[klen] = '\0';
                fm_str_trim(key);
                if (key[0] && !is_hop_header(key)) {
                    size_t vlen = llen - klen - 1;
                    if (vlen < 4096) {
                        char val[4096];
                        memcpy(val, col + 1, vlen);
                        val[vlen] = '\0';
                        fm_str_trim(val);
                        cJSON_AddStringToObject(hdrs, key, val);
                    }
                }
            }
        }
        line = eol;
    }
    cJSON_AddItemToObject(req, "h", hdrs);
}

static char *post_relay_json(fm_runtime_t *rt, const char *json_body, size_t body_len, size_t *resp_len) {
    char url[FM_MAX_URL_LEN + 64];
    const char *sni = NULL, *auth = NULL;
    const fm_frag_cfg_t *frag = NULL;
    const fm_str_list_t *clean_ips = NULL, *scan_ips = NULL;
    if (!get_http_relay_endpoint(rt->cfg, url, sizeof(url), &sni, &auth, &frag, &clean_ips, &scan_ips)) {
        return NULL;
    }

    bool is_https = true;
    char host[FM_MAX_HOST_LEN], path[FM_MAX_URL_LEN];
    uint16_t port = 443;
    if (fm_parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        return NULL;
    }
    const char *eff_sni = (sni && sni[0]) ? sni : host;

    fm_str_list_t cands;
    memset(&cands, 0, sizeof(cands));
    for (size_t i = 0; i < clean_ips->count; i++) fm_str_list_add_unique(&cands, clean_ips->items[i]);
    for (size_t i = 0; i < scan_ips->count; i++)  fm_str_list_add_unique(&cands, scan_ips->items[i]);
    if (cands.count == 0) fm_str_list_add_unique(&cands, host);

    for (size_t i = 0; i < cands.count; i++) {
        const char *dial = cands.items[i];
        if (cands.count > 1 && fm_ip_health_is_blocked(rt->health, dial)) continue;

        fm_tls_conn_t conn;
        if (!fm_tls_connect(&conn, dial, port, eff_sni, false, frag,
                            rt->cfg->request_timeout_secs * 1000U)) {
            fm_ip_health_record_fail(rt->health, dial, "HTTP relay TLS fail");
            continue;
        }

        char hdr[1536];
        int hlen = snprintf(
            hdr, sizeof(hdr),
            "POST %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %zu\r\n"
            "X-Auth-Key: %s\r\n"
            "Connection: close\r\n\r\n",
            path, host, body_len, auth ? auth : "");

        if (hlen <= 0 ||
            fm_tls_write_all(&conn, (const uint8_t *)hdr, (size_t)hlen) != 0 ||
            fm_tls_write_all(&conn, (const uint8_t *)json_body, body_len) != 0) {
            fm_ip_health_record_fail(rt->health, dial, "HTTP relay write fail");
            fm_tls_close(&conn);
            continue;
        }

        size_t cap = 65536, len = 0;
        char *buf = malloc(cap);
        if (!buf) { fm_tls_close(&conn); return NULL; }
        while (true) {
            if (len + 4096 >= cap) {
                cap *= 2;
                char *nb = realloc(buf, cap);
                if (!nb) { free(buf); fm_tls_close(&conn); return NULL; }
                buf = nb;
            }
            int r = fm_tls_read_some(&conn, (uint8_t *)buf + len, cap - len - 1, 15000);
            if (r <= 0) break;
            len += (size_t)r;
        }
        buf[len] = '\0';
        fm_tls_close(&conn);

        if (strstr(buf, " 403 ") || strstr(buf, " 429 ") || strstr(buf, " 500 ") || strstr(buf, " 503 ")) {
            fm_ip_health_record_fail(rt->health, dial, "HTTP relay edge reject");
            free(buf);
            continue;
        }

        fm_ip_health_record_success(rt->health, dial);
        char *body = strstr(buf, "\r\n\r\n");
        if (!body) { free(buf); continue; }
        body += 4;
        /* Exact byte length avoids truncating binary responses containing NUL bytes */
        size_t hdr_bytes = (size_t)(body - buf);
        size_t blen = (len > hdr_bytes) ? (len - hdr_bytes) : 0;
        char *ret = malloc(blen + 1);
        if (ret) {
            if (blen > 0) memcpy(ret, body, blen);
            ret[blen] = '\0';
        }
        free(buf);
        if (resp_len) *resp_len = blen;
        return ret;
    }
    return NULL;
}

int fm_relay_http_request(fm_runtime_t *rt, fm_sock_t client, SSL *client_ssl,
                          const char *method, const char *full_url,
                          const char *headers_raw, const uint8_t *body, size_t body_len) {
    cJSON *req = cJSON_CreateObject();
    const char *akey = active_auth_key(rt->cfg);
    cJSON_AddStringToObject(req, "k", akey ? akey : "");
    cJSON_AddStringToObject(req, "m", method);
    cJSON_AddStringToObject(req, "u", full_url);
    cJSON_AddBoolToObject(req, "r", rt->cfg->follow_redirects);
    add_request_headers(req, headers_raw);
    if (body && body_len > 0) {
        char *b64 = fm_base64_encode(body, body_len, NULL);
        if (b64) {
            cJSON_AddStringToObject(req, "b", b64);
            free(b64);
        }
    }
    char *json_str = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    if (!json_str) return -1;

    size_t rlen = 0;
    char *resp_json = post_relay_json(rt, json_str, strlen(json_str), &rlen);
    free(json_str);
    if (!resp_json) {
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nRelay Error";
        send_to_client(client, client_ssl, (const uint8_t *)err, strlen(err), 5000);
        return -1;
    }

    cJSON *jr = cJSON_Parse(resp_json);
    free(resp_json);
    if (!jr) {
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 16\r\nConnection: close\r\n\r\nBad Relay JSON\r\n";
        send_to_client(client, client_ssl, (const uint8_t *)err, strlen(err), 5000);
        return -1;
    }

    cJSON *je = cJSON_GetObjectItemCaseSensitive(jr, "e");
    if (cJSON_IsString(je) && je->valuestring && je->valuestring[0]) {
        FM_LOGW("http", "[http|ERR] relay error for %s: %s", full_url, je->valuestring);
    }

    int status = 200;
    cJSON *js = cJSON_GetObjectItemCaseSensitive(jr, "s");
    if (!cJSON_IsNumber(js)) js = cJSON_GetObjectItemCaseSensitive(jr, "status");
    if (cJSON_IsNumber(js)) status = (int)js->valuedouble;

    uint8_t *rbody = NULL;
    size_t rbody_len = 0;
    cJSON *jb64 = cJSON_GetObjectItemCaseSensitive(jr, "b");
    if (!cJSON_IsString(jb64)) jb64 = cJSON_GetObjectItemCaseSensitive(jr, "body_b64");
    if (cJSON_IsString(jb64) && jb64->valuestring) {
        rbody = fm_base64_decode(jb64->valuestring, strlen(jb64->valuestring), &rbody_len);
    } else {
        cJSON *jb = cJSON_GetObjectItemCaseSensitive(jr, "body");
        if (cJSON_IsString(jb) && jb->valuestring) {
            rbody_len = strlen(jb->valuestring);
            rbody = malloc(rbody_len + 1);
            if (rbody) memcpy(rbody, jb->valuestring, rbody_len + 1);
        }
    }

    /* Preserve upstream Content-Type if returned by relay */
    char ctype[256] = {0};
    cJSON *jhdrs = cJSON_GetObjectItemCaseSensitive(jr, "h");
    if (!jhdrs) jhdrs = cJSON_GetObjectItemCaseSensitive(jr, "headers");
    if (jhdrs && jhdrs->child) {
        for (cJSON *el = jhdrs->child; el; el = el->next) {
            if (el->string && cJSON_IsString(el) && el->valuestring &&
                fm_str_ieq(el->string, "content-type")) {
                fm_str_copy(ctype, sizeof(ctype), el->valuestring);
                break;
            }
        }
    }
    cJSON_Delete(jr);

    char hdr[512];
    int hlen;
    if (ctype[0]) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d OK\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                        status, ctype, rbody_len);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                        status, rbody_len);
    }
    send_to_client(client, client_ssl, (const uint8_t *)hdr, (size_t)hlen, 5000);
    if (rbody && rbody_len > 0) send_to_client(client, client_ssl, rbody, rbody_len, 15000);
    free(rbody);
    return 0;
}

static size_t mitm_content_length(const char *headers) {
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

int fm_relay_https_mitm(fm_runtime_t *rt, fm_sock_t client,
                        const char *target_host, uint16_t target_port) {
    SSL_CTX *lctx = fm_ca_create_leaf_ctx(rt->ca, target_host);
    if (!lctx) return -1;
    SSL *ssl = SSL_new(lctx);
    SSL_set_fd(ssl, (int)client);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(lctx);
        return -1;
    }

    size_t cap = 32768, got = 0;
    char *req = malloc(cap);
    if (req) {
        char *hdr_end = NULL;
        while (got < cap - 1) {
            int n = SSL_read(ssl, req + got, (int)(cap - 1 - got));
            if (n <= 0) break;
            got += (size_t)n;
            req[got] = '\0';
            hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) break;
        }
        if (hdr_end) {
            size_t hdr_bytes = (size_t)((hdr_end + 4) - req);
            size_t clen = mitm_content_length(req);
            if (clen > 4U * 1024U * 1024U) clen = 4U * 1024U * 1024U;
            if (hdr_bytes + clen + 1 > cap) {
                cap = hdr_bytes + clen + 1;
                char *nb = realloc(req, cap);
                if (nb) { req = nb; hdr_end = req + hdr_bytes - 4; }
            }
            while (got < hdr_bytes + clen) {
                int n = SSL_read(ssl, req + got, (int)((hdr_bytes + clen) - got));
                if (n <= 0) break;
                got += (size_t)n;
            }
            size_t body_len = (got > hdr_bytes) ? (got - hdr_bytes) : 0;
            const uint8_t *body = (const uint8_t *)(req + hdr_bytes);
            *hdr_end = '\0';

            char method[16] = "GET", path[1024] = "/";
            sscanf(req, "%15s %1023s", method, path);
            char url[1400];
            if (target_port == 443)
                snprintf(url, sizeof(url), "https://%s%s", target_host, path);
            else
                snprintf(url, sizeof(url), "https://%s:%u%s", target_host, (unsigned)target_port, path);
            FM_LOGD("http-mitm", "%s %s", method, url);
            (void)fm_relay_http_request(rt, client, ssl, method, url, req, body, body_len);
        }
        free(req);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(lctx);
    return 0;
}
