#define _POSIX_C_SOURCE 200809L
#include "frontmux/config.h"
#include "cJSON.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static fm_frag_cfg_t default_frag(bool enabled) {
    fm_frag_cfg_t f;
    f.enabled = enabled;
    f.min_len = 10;
    f.max_len = 30;
    f.min_delay_ms = 1;
    f.max_delay_ms = 4;
    return f;
}

void fm_str_list_add_unique(fm_str_list_t *list, const char *val) {
    if (!list || !val) return;
    char tmp[FM_MAX_URL_LEN];
    fm_str_copy(tmp, sizeof(tmp), val);
    fm_str_trim(tmp);
    if (!tmp[0]) return;
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i], tmp) == 0) return;
    }
    if (list->count < FM_MAX_LIST_ITEMS) {
        fm_str_copy(list->items[list->count++], FM_MAX_URL_LEN, tmp);
    }
}

void fm_extract_script_ids(const char *input, fm_str_list_t *out) {
    if (!input || !out) return;
    out->count = 0;
    char *dup = malloc(strlen(input) + 1);
    if (!dup) return;
    strcpy(dup, input);

    char *tok = strtok(dup, ",;\r\n\t ");
    while (tok) {
        const char *macros = strstr(tok, "/macros/");
        if (macros) {
            const char *s = strstr(macros, "/s/");
            if (s) {
                s += 3;
                char id[FM_MAX_URL_LEN];
                size_t k = 0;
                while (*s && *s != '/' && *s != '?' && *s != '#' && k < sizeof(id) - 1) {
                    id[k++] = *s++;
                }
                id[k] = '\0';
                if (k >= 10) {
                    fm_str_list_add_unique(out, id);
                    tok = strtok(NULL, ",;\r\n\t ");
                    continue;
                }
            }
        }
        if (strlen(tok) >= 10 &&
            !strstr(tok, "script.google.com") &&
            !fm_str_starts_with_ci(tok, "http")) {
            fm_str_list_add_unique(out, tok);
        }
        tok = strtok(NULL, ",;\r\n\t ");
    }
    free(dup);
}

const char *fm_backend_name(fm_backend_t b) {
    switch (b) {
        case FM_BACKEND_CLOUDFLARE: return "cloudflare";
        case FM_BACKEND_GOOGLE:     return "google";
        case FM_BACKEND_VERCEL:     return "vercel";
        case FM_BACKEND_NETLIFY:    return "netlify";
        case FM_BACKEND_RENDER:     return "render";
        case FM_BACKEND_SUPABASE:   return "supabase";
        case FM_BACKEND_CUSTOM:     return "custom";
    }
    return "cloudflare";
}

fm_backend_t fm_backend_parse(const char *s) {
    if (!s) return FM_BACKEND_CLOUDFLARE;
    if (fm_str_ieq(s, "google") || fm_str_ieq(s, "google_apps_script") || fm_str_ieq(s, "gas"))
        return FM_BACKEND_GOOGLE;
    if (fm_str_ieq(s, "vercel"))   return FM_BACKEND_VERCEL;
    if (fm_str_ieq(s, "netlify"))  return FM_BACKEND_NETLIFY;
    if (fm_str_ieq(s, "render"))   return FM_BACKEND_RENDER;
    if (fm_str_ieq(s, "supabase")) return FM_BACKEND_SUPABASE;
    if (fm_str_ieq(s, "custom"))   return FM_BACKEND_CUSTOM;
    return FM_BACKEND_CLOUDFLARE;
}

const char *fm_proxy_mode_name(fm_proxy_mode_t m) {
    switch (m) {
        case FM_MODE_MIXED:  return "mixed";
        case FM_MODE_HTTP:   return "http";
        case FM_MODE_SOCKS5: return "socks5";
        case FM_MODE_DUAL:   return "dual";
    }
    return "mixed";
}

fm_proxy_mode_t fm_proxy_mode_parse(const char *s) {
    if (!s) return FM_MODE_MIXED;
    if (fm_str_ieq(s, "http"))   return FM_MODE_HTTP;
    if (fm_str_ieq(s, "socks5")) return FM_MODE_SOCKS5;
    if (fm_str_ieq(s, "dual"))   return FM_MODE_DUAL;
    return FM_MODE_MIXED;
}

const char *fm_transport_name(fm_transport_t t) {
    return t == FM_TRANSPORT_HTTP ? "http" : "websocket";
}

fm_transport_t fm_transport_parse(const char *s) {
    return (s && fm_str_ieq(s, "http")) ? FM_TRANSPORT_HTTP : FM_TRANSPORT_WS;
}

void fm_config_reset_network(fm_config_t *cfg) {
    cfg->proxy_mode = FM_MODE_MIXED;
    fm_str_copy(cfg->bind_host, sizeof(cfg->bind_host), "127.0.0.1");
    cfg->port = 8085;
    cfg->socks_port = 8086;
    cfg->request_timeout_secs = 30;
    cfg->follow_redirects = true;
    cfg->log_level = FM_LOG_INFO;
    cfg->clean_ip_cache = true;
    cfg->clean_ip_count = 5;
    cfg->auto_block_bad_ips = true;
    cfg->bad_ip_fail_threshold = 3;
    cfg->mux_max_streams = 0;
}

void fm_config_init_defaults(fm_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->relay_backend = FM_BACKEND_CLOUDFLARE;
    fm_config_reset_network(cfg);

    fm_str_copy(cfg->google_auth_key,   sizeof(cfg->google_auth_key),   "CHANGE_ME_AUTH_KEY");
    fm_str_copy(cfg->cf_auth_key,       sizeof(cfg->cf_auth_key),       "CHANGE_ME_AUTH_KEY");
    fm_str_copy(cfg->vercel_auth_key,   sizeof(cfg->vercel_auth_key),   "CHANGE_ME_AUTH_KEY");
    fm_str_copy(cfg->netlify_auth_key,  sizeof(cfg->netlify_auth_key),  "CHANGE_ME_AUTH_KEY");
    fm_str_copy(cfg->render_auth_key,   sizeof(cfg->render_auth_key),   "CHANGE_ME_AUTH_KEY");
    fm_str_copy(cfg->supabase_auth_key, sizeof(cfg->supabase_auth_key), "CHANGE_ME_AUTH_KEY");

    cfg->cf_transport = FM_TRANSPORT_WS;
    cfg->cf_ws_mux = false;
    cfg->cf_clean_ip_enabled = true;
    cfg->cf_fragment = default_frag(true);

    cfg->google_clean_ip_enabled = true;
    cfg->batch_window_ms = 20;
    cfg->max_batch_size = 12;
    cfg->daily_quota_per_script = 20000;

    cfg->vercel_clean_ip_enabled = true;
    cfg->vercel_fragment = default_frag(false);
    cfg->netlify_clean_ip_enabled = true;
    cfg->netlify_fragment = default_frag(false);
    cfg->render_transport = FM_TRANSPORT_WS;
    cfg->render_clean_ip_enabled = true;
    cfg->render_fragment = default_frag(false);
    cfg->supabase_clean_ip_enabled = true;
    cfg->supabase_fragment = default_frag(false);

    cfg->passthrough_fragment.enabled = true;
    cfg->passthrough_fragment.min_len = 10;
    cfg->passthrough_fragment.max_len = 30;
    cfg->passthrough_fragment.min_delay_ms = 2;
    cfg->passthrough_fragment.max_delay_ms = 6;

    fm_str_copy(cfg->ca_dir, sizeof(cfg->ca_dir), "ca");

    static const char *default_sni[] = {
        "www.google.com", "dl.google.com", "fonts.googleapis.com",
        "ajax.googleapis.com", "www.gstatic.com"
    };
    for (size_t i = 0; i < sizeof(default_sni)/sizeof(default_sni[0]); i++)
        fm_str_list_add_unique(&cfg->sni_pool, default_sni[i]);

    static const char *default_direct[] = {
        "google.com", "youtube.com", "youtu.be", "ytimg.com",
        "gstatic.com", "googleapis.com", "googleusercontent.com",
        "ggpht.com", "gmail.com"
    };
    for (size_t i = 0; i < sizeof(default_direct)/sizeof(default_direct[0]); i++)
        fm_str_list_add_unique(&cfg->direct_domains, default_direct[i]);
}

static void json_get_str(cJSON *obj, const char *key, char *dst, size_t dst_sz) {
    cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsString(it) && it->valuestring) fm_str_copy(dst, dst_sz, it->valuestring);
}

static void json_get_bool(cJSON *obj, const char *key, bool *dst) {
    cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsBool(it)) *dst = cJSON_IsTrue(it);
}

static void json_get_u32(cJSON *obj, const char *key, uint32_t *dst) {
    cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsNumber(it) && it->valuedouble >= 0) *dst = (uint32_t)it->valuedouble;
}

static void json_get_list(cJSON *obj, const char *key, fm_str_list_t *dst) {
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!cJSON_IsArray(arr)) return;
    dst->count = 0;
    cJSON *el = NULL;
    for (el = arr->child; el != NULL; el = el->next) {
        if (cJSON_IsString(el) && el->valuestring) fm_str_list_add_unique(dst, el->valuestring);
    }
}

static void json_get_frag(cJSON *obj, const char *key, fm_frag_cfg_t *f) {
    cJSON *sub = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!cJSON_IsObject(sub)) return;
    json_get_bool(sub, "enabled", &f->enabled);
    json_get_u32(sub, "min_len", &f->min_len);
    json_get_u32(sub, "max_len", &f->max_len);
    json_get_u32(sub, "min_delay_ms", &f->min_delay_ms);
    json_get_u32(sub, "max_delay_ms", &f->max_delay_ms);
}

bool fm_config_load(fm_config_t *cfg, const char *path) {
    char *raw = fm_read_file_alloc(path, NULL);
    if (!raw) return false;
    const char *json_src = raw;
    /* Strip UTF-8 BOM written by Windows Notepad / PowerShell 5.1 */
    if ((unsigned char)json_src[0] == 0xEF &&
        (unsigned char)json_src[1] == 0xBB &&
        (unsigned char)json_src[2] == 0xBF) {
        json_src += 3;
    }
    cJSON *root = cJSON_Parse(json_src);
    free(raw);
    if (!root || !cJSON_IsObject(root)) {
        FM_LOGW("config", "[cfg|ERR] failed to parse JSON config: %s", path);
        if (root) cJSON_Delete(root);
        return false;
    }

    char tmp[FM_MAX_URL_LEN];
    tmp[0] = '\0';
    json_get_str(root, "relay_backend", tmp, sizeof(tmp));
    if (tmp[0]) cfg->relay_backend = fm_backend_parse(tmp);

    tmp[0] = '\0';
    json_get_str(root, "proxy_mode", tmp, sizeof(tmp));
    if (tmp[0]) cfg->proxy_mode = fm_proxy_mode_parse(tmp);

    json_get_str(root, "bind_host", cfg->bind_host, sizeof(cfg->bind_host));
    uint32_t port = cfg->port, sport = cfg->socks_port;
    json_get_u32(root, "port", &port);
    json_get_u32(root, "socks_port", &sport);
    cfg->port = (uint16_t)(port > 0 && port <= 65535 ? port : 8085);
    cfg->socks_port = (uint16_t)(sport > 0 && sport <= 65535 ? sport : 8086);

    json_get_u32(root, "request_timeout_secs", &cfg->request_timeout_secs);
    json_get_bool(root, "follow_redirects", &cfg->follow_redirects);
    tmp[0] = '\0';
    json_get_str(root, "log_level", tmp, sizeof(tmp));
    if (tmp[0]) cfg->log_level = fm_log_parse_level(tmp);
    json_get_bool(root, "clean_ip_cache", &cfg->clean_ip_cache);
    json_get_u32(root, "clean_ip_count", &cfg->clean_ip_count);
    if (cfg->clean_ip_count == 0) cfg->clean_ip_count = 5;
    json_get_bool(root, "auto_block_bad_ips", &cfg->auto_block_bad_ips);
    json_get_u32(root, "bad_ip_fail_threshold", &cfg->bad_ip_fail_threshold);
    if (cfg->bad_ip_fail_threshold == 0) cfg->bad_ip_fail_threshold = 3;
    json_get_u32(root, "mux_max_streams", &cfg->mux_max_streams);
    if (cfg->mux_max_streams > 128) cfg->mux_max_streams = 128;

    json_get_str(root, "google_auth_key",   cfg->google_auth_key,   sizeof(cfg->google_auth_key));
    json_get_str(root, "cf_auth_key",       cfg->cf_auth_key,       sizeof(cfg->cf_auth_key));
    json_get_str(root, "vercel_auth_key",   cfg->vercel_auth_key,   sizeof(cfg->vercel_auth_key));
    json_get_str(root, "netlify_auth_key",  cfg->netlify_auth_key,  sizeof(cfg->netlify_auth_key));
    json_get_str(root, "render_auth_key",   cfg->render_auth_key,   sizeof(cfg->render_auth_key));
    json_get_str(root, "supabase_auth_key", cfg->supabase_auth_key, sizeof(cfg->supabase_auth_key));

    /* Cloudflare */
    json_get_str(root, "cf_worker_url", cfg->cf_worker_url, sizeof(cfg->cf_worker_url));
    json_get_list(root, "cf_worker_urls", &cfg->cf_worker_urls);
    if (cfg->cf_worker_urls.count == 0 && cfg->cf_worker_url[0])
        fm_str_list_add_unique(&cfg->cf_worker_urls, cfg->cf_worker_url);
    json_get_str(root, "cf_sni", cfg->cf_sni, sizeof(cfg->cf_sni));
    tmp[0] = '\0';
    json_get_str(root, "cf_transport", tmp, sizeof(tmp));
    if (tmp[0]) cfg->cf_transport = fm_transport_parse(tmp);
    json_get_bool(root, "cf_ws_mux", &cfg->cf_ws_mux);
    json_get_bool(root, "cf_clean_ip_enabled", &cfg->cf_clean_ip_enabled);
    json_get_list(root, "cf_clean_ips", &cfg->cf_clean_ips);
    json_get_frag(root, "cf_fragment", &cfg->cf_fragment);

    /* Google */
    json_get_list(root, "script_ids", &cfg->script_ids);
    json_get_bool(root, "google_clean_ip_enabled", &cfg->google_clean_ip_enabled);
    json_get_list(root, "clean_ips", &cfg->clean_ips);
    json_get_list(root, "sni_pool", &cfg->sni_pool);
    json_get_u32(root, "batch_window_ms", &cfg->batch_window_ms);
    json_get_u32(root, "max_batch_size", &cfg->max_batch_size);
    json_get_u32(root, "daily_quota_per_script", &cfg->daily_quota_per_script);

    /* Vercel */
    json_get_str(root, "vercel_url", cfg->vercel_url, sizeof(cfg->vercel_url));
    json_get_list(root, "vercel_urls", &cfg->vercel_urls);
    if (cfg->vercel_urls.count == 0 && cfg->vercel_url[0])
        fm_str_list_add_unique(&cfg->vercel_urls, cfg->vercel_url);
    json_get_str(root, "vercel_sni", cfg->vercel_sni, sizeof(cfg->vercel_sni));
    json_get_bool(root, "vercel_clean_ip_enabled", &cfg->vercel_clean_ip_enabled);
    json_get_list(root, "vercel_clean_ips", &cfg->vercel_clean_ips);
    json_get_frag(root, "vercel_fragment", &cfg->vercel_fragment);

    /* Netlify */
    json_get_str(root, "netlify_url", cfg->netlify_url, sizeof(cfg->netlify_url));
    json_get_list(root, "netlify_urls", &cfg->netlify_urls);
    if (cfg->netlify_urls.count == 0 && cfg->netlify_url[0])
        fm_str_list_add_unique(&cfg->netlify_urls, cfg->netlify_url);
    json_get_str(root, "netlify_sni", cfg->netlify_sni, sizeof(cfg->netlify_sni));
    json_get_bool(root, "netlify_clean_ip_enabled", &cfg->netlify_clean_ip_enabled);
    json_get_list(root, "netlify_clean_ips", &cfg->netlify_clean_ips);
    json_get_frag(root, "netlify_fragment", &cfg->netlify_fragment);

    /* Render */
    json_get_str(root, "render_url", cfg->render_url, sizeof(cfg->render_url));
    json_get_list(root, "render_urls", &cfg->render_urls);
    if (cfg->render_urls.count == 0 && cfg->render_url[0])
        fm_str_list_add_unique(&cfg->render_urls, cfg->render_url);
    json_get_str(root, "render_sni", cfg->render_sni, sizeof(cfg->render_sni));
    tmp[0] = '\0';
    json_get_str(root, "render_transport", tmp, sizeof(tmp));
    if (tmp[0]) cfg->render_transport = fm_transport_parse(tmp);
    json_get_bool(root, "render_ws_mux", &cfg->render_ws_mux);
    json_get_bool(root, "render_clean_ip_enabled", &cfg->render_clean_ip_enabled);
    json_get_list(root, "render_clean_ips", &cfg->render_clean_ips);
    json_get_frag(root, "render_fragment", &cfg->render_fragment);

    /* Supabase */
    json_get_str(root, "supabase_url", cfg->supabase_url, sizeof(cfg->supabase_url));
    json_get_list(root, "supabase_urls", &cfg->supabase_urls);
    if (cfg->supabase_urls.count == 0 && cfg->supabase_url[0])
        fm_str_list_add_unique(&cfg->supabase_urls, cfg->supabase_url);
    json_get_str(root, "supabase_sni", cfg->supabase_sni, sizeof(cfg->supabase_sni));
    json_get_bool(root, "supabase_clean_ip_enabled", &cfg->supabase_clean_ip_enabled);
    json_get_list(root, "supabase_clean_ips", &cfg->supabase_clean_ips);
    json_get_frag(root, "supabase_fragment", &cfg->supabase_fragment);

    /* Scanned clean IP pools */
    json_get_list(root, "scanned_clean_ips", &cfg->scanned_clean_ips);
    json_get_list(root, "cf_scanned_clean_ips", &cfg->cf_scanned_clean_ips);
    json_get_list(root, "fastly_scanned_clean_ips", &cfg->fastly_scanned_clean_ips);
    json_get_list(root, "vercel_scanned_clean_ips", &cfg->vercel_scanned_clean_ips);

    /* Routing */
    json_get_list(root, "direct_domains", &cfg->direct_domains);
    json_get_list(root, "passthrough_hosts", &cfg->passthrough_hosts);
    json_get_frag(root, "passthrough_fragment", &cfg->passthrough_fragment);
    json_get_str(root, "ca_dir", cfg->ca_dir, sizeof(cfg->ca_dir));

    /* Custom relays */
    json_get_str(root, "active_custom_relay", cfg->active_custom_relay, sizeof(cfg->active_custom_relay));
    cJSON *crelays = cJSON_GetObjectItemCaseSensitive(root, "custom_relays");
    if (cJSON_IsArray(crelays)) {
        cfg->custom_relay_count = 0;
        cJSON *el = NULL;
        for (el = crelays->child; el != NULL; el = el->next) {
            if (!cJSON_IsObject(el) || cfg->custom_relay_count >= FM_MAX_CUSTOM_RELAYS) continue;
            fm_custom_relay_t *cr = &cfg->custom_relays[cfg->custom_relay_count++];
            memset(cr, 0, sizeof(*cr));
            cr->fragment = default_frag(false);
            json_get_str(el, "name", cr->name, sizeof(cr->name));
            tmp[0] = '\0';
            json_get_str(el, "protocol", tmp, sizeof(tmp));
            cr->protocol = fm_transport_parse(tmp);
            json_get_bool(el, "ws_mux", &cr->ws_mux);
            json_get_str(el, "url", cr->url, sizeof(cr->url));
            json_get_list(el, "urls", &cr->urls);
            if (cr->urls.count == 0 && cr->url[0]) fm_str_list_add_unique(&cr->urls, cr->url);
            json_get_str(el, "sni", cr->sni, sizeof(cr->sni));
            json_get_str(el, "auth_key", cr->auth_key, sizeof(cr->auth_key));
            json_get_bool(el, "clean_ip_enabled", &cr->clean_ip_enabled);
            json_get_str(el, "scanner_provider", cr->scanner_provider, sizeof(cr->scanner_provider));
            json_get_list(el, "clean_ips", &cr->clean_ips);
            json_get_list(el, "scanned_clean_ips", &cr->scanned_clean_ips);
            json_get_frag(el, "fragment", &cr->fragment);
        }
    }

    cJSON_Delete(root);
    return true;
}

static cJSON *str_list_to_json(const fm_str_list_t *list) {
    cJSON *arr = cJSON_CreateArray();
    for (size_t i = 0; i < list->count; i++) {
        cJSON_AddItemToArray(arr, cJSON_CreateString(list->items[i]));
    }
    return arr;
}

static cJSON *frag_to_json(const fm_frag_cfg_t *f) {
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddBoolToObject(obj, "enabled", f->enabled);
    cJSON_AddNumberToObject(obj, "min_len", f->min_len);
    cJSON_AddNumberToObject(obj, "max_len", f->max_len);
    cJSON_AddNumberToObject(obj, "min_delay_ms", f->min_delay_ms);
    cJSON_AddNumberToObject(obj, "max_delay_ms", f->max_delay_ms);
    return obj;
}

static char *pretty_print_json(const char *src) {
    size_t n = strlen(src);
    size_t cap = n * 2 + 64;
    char *out = malloc(cap);
    if (!out) return NULL;
    size_t pos = 0;
    int indent = 0;
    bool in_str = false;
    bool esc = false;
    for (size_t i = 0; i < n; i++) {
        char c = src[i];
        if (pos + (size_t)indent * 2 + 8 >= cap) {
            cap = cap * 2 + 128;
            char *nptr = realloc(out, cap);
            if (!nptr) { free(out); return NULL; }
            out = nptr;
        }
        if (in_str) {
            out[pos++] = c;
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            in_str = true;
            out[pos++] = c;
        } else if (c == '{' || c == '[') {
            out[pos++] = c;
            if (i + 1 < n && src[i + 1] != '}' && src[i + 1] != ']') {
                indent++;
                out[pos++] = '\n';
                for (int k = 0; k < indent * 2; k++) out[pos++] = ' ';
            }
        } else if (c == '}' || c == ']') {
            if (i > 0 && src[i - 1] != '{' && src[i - 1] != '[') {
                if (indent > 0) indent--;
                out[pos++] = '\n';
                for (int k = 0; k < indent * 2; k++) out[pos++] = ' ';
            }
            out[pos++] = c;
        } else if (c == ',') {
            out[pos++] = ',';
            out[pos++] = '\n';
            for (int k = 0; k < indent * 2; k++) out[pos++] = ' ';
        } else if (c == ':') {
            out[pos++] = ':';
            out[pos++] = ' ';
        } else {
            out[pos++] = c;
        }
    }
    out[pos++] = '\n';
    out[pos] = '\0';
    return out;
}

bool fm_config_save(const fm_config_t *cfg, const char *path) {
    cJSON *r = cJSON_CreateObject();
    if (!r) return false;

    cJSON_AddStringToObject(r, "relay_backend", fm_backend_name(cfg->relay_backend));
    cJSON_AddItemToObject(r, "script_ids", str_list_to_json(&cfg->script_ids));
    cJSON_AddStringToObject(r, "google_auth_key", cfg->google_auth_key);
    cJSON_AddStringToObject(r, "cf_auth_key", cfg->cf_auth_key);
    cJSON_AddStringToObject(r, "vercel_auth_key", cfg->vercel_auth_key);
    cJSON_AddStringToObject(r, "netlify_auth_key", cfg->netlify_auth_key);
    cJSON_AddStringToObject(r, "render_auth_key", cfg->render_auth_key);
    cJSON_AddStringToObject(r, "supabase_auth_key", cfg->supabase_auth_key);

    cJSON_AddStringToObject(r, "cf_worker_url", cfg->cf_worker_urls.count ? cfg->cf_worker_urls.items[0] : cfg->cf_worker_url);
    cJSON_AddItemToObject(r, "cf_worker_urls", str_list_to_json(&cfg->cf_worker_urls));
    cJSON_AddStringToObject(r, "cf_sni", cfg->cf_sni);
    cJSON_AddItemToObject(r, "cf_clean_ips", str_list_to_json(&cfg->cf_clean_ips));
    cJSON_AddStringToObject(r, "cf_transport", fm_transport_name(cfg->cf_transport));
    cJSON_AddBoolToObject(r, "cf_ws_mux", cfg->cf_ws_mux);
    cJSON_AddBoolToObject(r, "cf_clean_ip_enabled", cfg->cf_clean_ip_enabled);
    cJSON_AddItemToObject(r, "cf_fragment", frag_to_json(&cfg->cf_fragment));

    cJSON_AddStringToObject(r, "vercel_url", cfg->vercel_urls.count ? cfg->vercel_urls.items[0] : cfg->vercel_url);
    cJSON_AddItemToObject(r, "vercel_urls", str_list_to_json(&cfg->vercel_urls));
    cJSON_AddStringToObject(r, "vercel_sni", cfg->vercel_sni);
    cJSON_AddItemToObject(r, "vercel_clean_ips", str_list_to_json(&cfg->vercel_clean_ips));
    cJSON_AddBoolToObject(r, "vercel_clean_ip_enabled", cfg->vercel_clean_ip_enabled);
    cJSON_AddItemToObject(r, "vercel_fragment", frag_to_json(&cfg->vercel_fragment));

    cJSON_AddStringToObject(r, "netlify_url", cfg->netlify_urls.count ? cfg->netlify_urls.items[0] : cfg->netlify_url);
    cJSON_AddItemToObject(r, "netlify_urls", str_list_to_json(&cfg->netlify_urls));
    cJSON_AddStringToObject(r, "netlify_sni", cfg->netlify_sni);
    cJSON_AddItemToObject(r, "netlify_clean_ips", str_list_to_json(&cfg->netlify_clean_ips));
    cJSON_AddBoolToObject(r, "netlify_clean_ip_enabled", cfg->netlify_clean_ip_enabled);
    cJSON_AddItemToObject(r, "netlify_fragment", frag_to_json(&cfg->netlify_fragment));

    cJSON_AddStringToObject(r, "render_url", cfg->render_urls.count ? cfg->render_urls.items[0] : cfg->render_url);
    cJSON_AddItemToObject(r, "render_urls", str_list_to_json(&cfg->render_urls));
    cJSON_AddStringToObject(r, "render_sni", cfg->render_sni);
    cJSON_AddStringToObject(r, "render_transport", fm_transport_name(cfg->render_transport));
    cJSON_AddBoolToObject(r, "render_ws_mux", cfg->render_ws_mux);
    cJSON_AddItemToObject(r, "render_clean_ips", str_list_to_json(&cfg->render_clean_ips));
    cJSON_AddBoolToObject(r, "render_clean_ip_enabled", cfg->render_clean_ip_enabled);
    cJSON_AddItemToObject(r, "render_fragment", frag_to_json(&cfg->render_fragment));

    cJSON_AddStringToObject(r, "supabase_url", cfg->supabase_urls.count ? cfg->supabase_urls.items[0] : cfg->supabase_url);
    cJSON_AddItemToObject(r, "supabase_urls", str_list_to_json(&cfg->supabase_urls));
    cJSON_AddStringToObject(r, "supabase_sni", cfg->supabase_sni);
    cJSON_AddItemToObject(r, "supabase_clean_ips", str_list_to_json(&cfg->supabase_clean_ips));
    cJSON_AddBoolToObject(r, "supabase_clean_ip_enabled", cfg->supabase_clean_ip_enabled);
    cJSON_AddItemToObject(r, "supabase_fragment", frag_to_json(&cfg->supabase_fragment));

    cJSON_AddItemToObject(r, "scanned_clean_ips", str_list_to_json(&cfg->scanned_clean_ips));
    cJSON_AddItemToObject(r, "cf_scanned_clean_ips", str_list_to_json(&cfg->cf_scanned_clean_ips));
    cJSON_AddItemToObject(r, "fastly_scanned_clean_ips", str_list_to_json(&cfg->fastly_scanned_clean_ips));
    cJSON_AddItemToObject(r, "vercel_scanned_clean_ips", str_list_to_json(&cfg->vercel_scanned_clean_ips));

    cJSON_AddStringToObject(r, "proxy_mode", fm_proxy_mode_name(cfg->proxy_mode));
    cJSON_AddStringToObject(r, "bind_host", cfg->bind_host);
    cJSON_AddNumberToObject(r, "port", cfg->port);
    cJSON_AddNumberToObject(r, "socks_port", cfg->socks_port);
    cJSON_AddItemToObject(r, "clean_ips", str_list_to_json(&cfg->clean_ips));
    cJSON_AddItemToObject(r, "sni_pool", str_list_to_json(&cfg->sni_pool));
    cJSON_AddItemToObject(r, "direct_domains", str_list_to_json(&cfg->direct_domains));
    cJSON_AddItemToObject(r, "passthrough_hosts", str_list_to_json(&cfg->passthrough_hosts));
    cJSON_AddItemToObject(r, "passthrough_fragment", frag_to_json(&cfg->passthrough_fragment));
    cJSON_AddStringToObject(r, "ca_dir", cfg->ca_dir);
    cJSON_AddNumberToObject(r, "batch_window_ms", cfg->batch_window_ms);
    cJSON_AddNumberToObject(r, "max_batch_size", cfg->max_batch_size);
    cJSON_AddNumberToObject(r, "request_timeout_secs", cfg->request_timeout_secs);
    cJSON_AddNumberToObject(r, "daily_quota_per_script", cfg->daily_quota_per_script);
    cJSON_AddBoolToObject(r, "follow_redirects", cfg->follow_redirects);
    cJSON_AddStringToObject(r, "log_level", fm_log_level_name(cfg->log_level));
    cJSON_AddBoolToObject(r, "clean_ip_cache", cfg->clean_ip_cache);
    cJSON_AddNumberToObject(r, "clean_ip_count", cfg->clean_ip_count);
    cJSON_AddBoolToObject(r, "auto_block_bad_ips", cfg->auto_block_bad_ips);
    cJSON_AddNumberToObject(r, "bad_ip_fail_threshold", cfg->bad_ip_fail_threshold);
    cJSON_AddNumberToObject(r, "mux_max_streams", cfg->mux_max_streams);
    cJSON_AddBoolToObject(r, "google_clean_ip_enabled", cfg->google_clean_ip_enabled);

    cJSON_AddStringToObject(r, "active_custom_relay", cfg->active_custom_relay);
    cJSON *crelays = cJSON_CreateArray();
    for (size_t i = 0; i < cfg->custom_relay_count; i++) {
        const fm_custom_relay_t *cr = &cfg->custom_relays[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "name", cr->name);
        cJSON_AddStringToObject(o, "protocol", fm_transport_name(cr->protocol));
        cJSON_AddBoolToObject(o, "ws_mux", cr->ws_mux);
        cJSON_AddStringToObject(o, "url", cr->url);
        cJSON_AddItemToObject(o, "urls", str_list_to_json(&cr->urls));
        cJSON_AddStringToObject(o, "sni", cr->sni);
        cJSON_AddStringToObject(o, "auth_key", cr->auth_key);
        cJSON_AddBoolToObject(o, "clean_ip_enabled", cr->clean_ip_enabled);
        cJSON_AddStringToObject(o, "scanner_provider", cr->scanner_provider);
        cJSON_AddItemToObject(o, "clean_ips", str_list_to_json(&cr->clean_ips));
        cJSON_AddItemToObject(o, "scanned_clean_ips", str_list_to_json(&cr->scanned_clean_ips));
        cJSON_AddItemToObject(o, "fragment", frag_to_json(&cr->fragment));
        cJSON_AddItemToArray(crelays, o);
    }
    cJSON_AddItemToObject(r, "custom_relays", crelays);

    char *raw = cJSON_PrintUnformatted(r);
    cJSON_Delete(r);
    if (!raw) return false;
    char *pretty = pretty_print_json(raw);
    const char *buf = pretty ? pretty : raw;
    bool ok = fm_write_file_all(path, buf, strlen(buf));
    free(pretty);
    free(raw);
    if (!ok) {
        FM_LOGE("config", "[cfg|ERR] failed to write config file: %s", path);
    }
    return ok;
}

uint32_t fm_config_effective_mux_streams(const fm_config_t *cfg, fm_backend_t b) {
    if (cfg->mux_max_streams > 0) {
        return cfg->mux_max_streams > 128 ? 128 : cfg->mux_max_streams;
    }
    switch (b) {
        case FM_BACKEND_RENDER:
        case FM_BACKEND_CUSTOM:
            return 16;
        default:
            return 5;
    }
}

const fm_custom_relay_t *fm_config_active_custom(const fm_config_t *cfg) {
    if (cfg->custom_relay_count == 0) return NULL;
    if (cfg->active_custom_relay[0]) {
        for (size_t i = 0; i < cfg->custom_relay_count; i++) {
            if (fm_str_ieq(cfg->custom_relays[i].name, cfg->active_custom_relay))
                return &cfg->custom_relays[i];
        }
    }
    return &cfg->custom_relays[0];
}

bool fm_config_needs_mitm_ca(const fm_config_t *cfg) {
    switch (cfg->relay_backend) {
        case FM_BACKEND_CLOUDFLARE: return cfg->cf_transport == FM_TRANSPORT_HTTP;
        case FM_BACKEND_RENDER:     return cfg->render_transport == FM_TRANSPORT_HTTP;
        case FM_BACKEND_CUSTOM: {
            const fm_custom_relay_t *cr = fm_config_active_custom(cfg);
            return cr && cr->protocol == FM_TRANSPORT_HTTP;
        }
        default: return true;
    }
}

static bool host_matches_list(const fm_str_list_t *list, const char *host) {
    if (!host || !host[0]) return false;
    char h[FM_MAX_HOST_LEN];
    fm_str_copy(h, sizeof(h), host);
    char *col = strchr(h, ':');
    if (col) *col = '\0';
    fm_str_trim(h);
    fm_str_lower(h);
    size_t hlen = strlen(h);
    for (size_t i = 0; i < list->count; i++) {
        const char *pat = list->items[i];
        if (pat[0] == '*' && pat[1] == '.') pat += 2;
        char p[FM_MAX_HOST_LEN];
        fm_str_copy(p, sizeof(p), pat);
        fm_str_lower(p);
        size_t plen = strlen(p);
        if (plen == 0) continue;
        if (strcmp(h, p) == 0) return true;
        if (hlen > plen && h[hlen - plen - 1] == '.' && strcmp(h + hlen - plen, p) == 0)
            return true;
    }
    return false;
}

bool fm_config_is_direct_host(const fm_config_t *cfg, const char *host) {
    return host_matches_list(&cfg->direct_domains, host);
}

bool fm_config_is_passthrough_host(const fm_config_t *cfg, const char *host) {
    return host_matches_list(&cfg->passthrough_hosts, host);
}
