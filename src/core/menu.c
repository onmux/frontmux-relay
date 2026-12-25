#define _POSIX_C_SOURCE 200809L
#include "frontmux/menu.h"
#include "frontmux/scanner.h"

#include <stdlib.h>
#include <string.h>

static void save_cfg_checked(const fm_config_t *cfg, const char *cfg_path) {
    if (!fm_config_save(cfg, cfg_path)) {
        printf("  [ERR] Could not save config to '%s' (check permissions / file lock).\n", cfg_path);
    }
}

static void read_line(char *buf, size_t sz) {
    if (!fgets(buf, (int)sz, stdin)) { buf[0] = '\0'; return; }
    fm_str_trim(buf);
}

static void pause_enter(void) {
    printf("\n  Press Enter to continue...");
    fflush(stdout);
    char tmp[16];
    read_line(tmp, sizeof(tmp));
}

static void mask_key(const char *key, char *out, size_t out_sz) {
    if (!key || !key[0] || strcmp(key, "CHANGE_ME_AUTH_KEY") == 0) {
        fm_str_copy(out, out_sz, "(not set)");
        return;
    }
    size_t len = strlen(key);
    if (len <= 6) {
        fm_str_copy(out, out_sz, "***");
        return;
    }
    snprintf(out, out_sz, "%.3s...%.2s", key, key + len - 2);
}

static void edit_frag(fm_frag_cfg_t *f) {
    char line[64];
    f->enabled = !f->enabled;
    printf("  TLS Fragmentation is now: %s\n", f->enabled ? "ON" : "OFF");
    if (f->enabled) {
        printf("  Edit fragment lengths/delays? [y/N]: "); fflush(stdout);
        read_line(line, sizeof(line));
        if (fm_str_ieq(line, "y") || fm_str_ieq(line, "yes")) {
            printf("  min_len [%u]: ", f->min_len); fflush(stdout);
            read_line(line, sizeof(line));
            if (line[0]) f->min_len = (uint32_t)atoi(line);
            printf("  max_len [%u]: ", f->max_len); fflush(stdout);
            read_line(line, sizeof(line));
            if (line[0]) f->max_len = (uint32_t)atoi(line);
            printf("  min_delay_ms [%u]: ", f->min_delay_ms); fflush(stdout);
            read_line(line, sizeof(line));
            if (line[0]) f->min_delay_ms = (uint32_t)atoi(line);
            printf("  max_delay_ms [%u]: ", f->max_delay_ms); fflush(stdout);
            read_line(line, sizeof(line));
            if (line[0]) f->max_delay_ms = (uint32_t)atoi(line);
        }
    }
}

static void edit_str_list(const char *title, fm_str_list_t *list) {
    char line[1024];
    printf("\n  --- %s (%zu saved) ---\n", title, list->count);
    for (size_t i = 0; i < list->count; i++) {
        printf("    %zu) %s\n", i + 1, list->items[i]);
    }
    printf("  [A] Add  [C] Clear  [0] Back (or paste directly): ");
    fflush(stdout);
    read_line(line, sizeof(line));
    if (!line[0] || strcmp(line, "0") == 0) {
        return;
    } else if (fm_str_ieq(line, "c")) {
        list->count = 0;
        printf("  [OK] Cleared.\n");
    } else if (fm_str_ieq(line, "a")) {
        printf("  Enter value(s) (comma-separated): "); fflush(stdout);
        read_line(line, sizeof(line));
        char *tok = strtok(line, ",;");
        while (tok) {
            fm_str_list_add_unique(list, tok);
            tok = strtok(NULL, ",;");
        }
        printf("  [OK] Total saved: %zu\n", list->count);
    } else {
        char *tok = strtok(line, ",;");
        while (tok) {
            fm_str_list_add_unique(list, tok);
            tok = strtok(NULL, ",;");
        }
        printf("  [OK] Added. Total saved: %zu\n", list->count);
    }
}

static void menu_log_level(fm_config_t *cfg) {
    char line[32];
    printf("\n  --- Select Log Level ---\n");
    printf("  [1] error\n  [2] warn\n  [3] info\n  [4] debug\n  [5] trace\n  [0] Back\n");
    printf("  Select [0-5]: "); fflush(stdout);
    read_line(line, sizeof(line));
    if (strcmp(line, "1") == 0) cfg->log_level = FM_LOG_ERROR;
    else if (strcmp(line, "2") == 0) cfg->log_level = FM_LOG_WARN;
    else if (strcmp(line, "3") == 0) cfg->log_level = FM_LOG_INFO;
    else if (strcmp(line, "4") == 0) cfg->log_level = FM_LOG_DEBUG;
    else if (strcmp(line, "5") == 0) cfg->log_level = FM_LOG_TRACE;
    fm_log_set_level(cfg->log_level);
}

static void menu_mux_cap(fm_config_t *cfg) {
    char line[32];
    printf("\n  --- Mux Streams / Tunnel ---\n");
    printf("  [1] Auto (CF: 5, Render/VPS: 16)\n");
    printf("  [2] 2   [3] 3   [4] 4   [5] 5\n");
    printf("  [6] Custom Cap (6-128 for VPS)\n");
    printf("  [0] Back\n  Select [0-6]: "); fflush(stdout);
    read_line(line, sizeof(line));
    if (strcmp(line, "1") == 0) cfg->mux_max_streams = 0;
    else if (strcmp(line, "2") == 0) cfg->mux_max_streams = 2;
    else if (strcmp(line, "3") == 0) cfg->mux_max_streams = 3;
    else if (strcmp(line, "4") == 0) cfg->mux_max_streams = 4;
    else if (strcmp(line, "5") == 0) cfg->mux_max_streams = 5;
    else if (strcmp(line, "6") == 0) {
        printf("  Enter cap (6-128): "); fflush(stdout);
        read_line(line, sizeof(line));
        int v = atoi(line);
        if (v >= 6 && v <= 128) cfg->mux_max_streams = (uint32_t)v;
    }
}

static void menu_backend_select(fm_config_t *cfg, const char *cfg_path) {
    char line[32];
    printf("\n  --- Select Active Engine ---\n");
    printf("  [1] Cloudflare         (WS/HTTP, Zero-CA)\n");
    printf("  [2] Google Apps Script (HTTP, MITM CA)\n");
    printf("  [3] Render             (WS/HTTP, Zero-CA)\n");
    printf("  [4] Vercel             (HTTP, MITM CA)\n");
    printf("  [5] Netlify            (HTTP, MITM CA)\n");
    printf("  [6] Supabase           (HTTP, MITM CA)\n");
    printf("  [7] Custom Relay       (VPS/Cloud Run/Fly/Deno)\n");
    printf("  [0] Back\n  Select [0-7]: "); fflush(stdout);
    read_line(line, sizeof(line));
    if (strcmp(line, "1") == 0) cfg->relay_backend = FM_BACKEND_CLOUDFLARE;
    else if (strcmp(line, "2") == 0) cfg->relay_backend = FM_BACKEND_GOOGLE;
    else if (strcmp(line, "3") == 0) cfg->relay_backend = FM_BACKEND_RENDER;
    else if (strcmp(line, "4") == 0) cfg->relay_backend = FM_BACKEND_VERCEL;
    else if (strcmp(line, "5") == 0) cfg->relay_backend = FM_BACKEND_NETLIFY;
    else if (strcmp(line, "6") == 0) cfg->relay_backend = FM_BACKEND_SUPABASE;
    else if (strcmp(line, "7") == 0) cfg->relay_backend = FM_BACKEND_CUSTOM;
    save_cfg_checked(cfg, cfg_path);
}

static void menu_custom_relays(fm_config_t *cfg, const char *cfg_path) {
    char line[256];
    while (1) {
        printf("\n  ==============================================\n");
        printf("  Manage Custom Relays (%zu saved)\n", cfg->custom_relay_count);
        printf("  Active: %s\n", cfg->active_custom_relay[0] ? cfg->active_custom_relay : "(none)");
        printf("  ----------------------------------------------\n");
        for (size_t i = 0; i < cfg->custom_relay_count; i++) {
            fm_custom_relay_t *cr = &cfg->custom_relays[i];
            printf("  [%zu] %-14s %-9s %s\n", i + 1, cr->name,
                   fm_transport_name(cr->protocol),
                   cr->urls.count ? cr->urls.items[0] : cr->url);
        }
        printf("  ----------------------------------------------\n");
        printf("  [A] Add New Relay   [S] Select Active\n");
        printf("  [D] Delete Relay    [0] Back to Main Menu\n");
        printf("  Select: "); fflush(stdout);
        read_line(line, sizeof(line));
        if (strcmp(line, "0") == 0) { save_cfg_checked(cfg, cfg_path); return; }
        else if (fm_str_ieq(line, "a")) {
            if (cfg->custom_relay_count >= FM_MAX_CUSTOM_RELAYS) {
                printf("  [!] Maximum custom relays reached.\n");
                continue;
            }
            fm_custom_relay_t *cr = &cfg->custom_relays[cfg->custom_relay_count++];
            memset(cr, 0, sizeof(*cr));
            cr->protocol = FM_TRANSPORT_WS;
            cr->fragment.min_len = 3; cr->fragment.max_len = 10;
            cr->fragment.min_delay_ms = 5; cr->fragment.max_delay_ms = 15;
            fm_str_copy(cr->auth_key, sizeof(cr->auth_key), "CHANGE_ME_AUTH_KEY");
            fm_str_copy(cr->scanner_provider, sizeof(cr->scanner_provider), "auto");

            printf("  Profile Name (e.g. my-vps): "); fflush(stdout);
            read_line(cr->name, sizeof(cr->name));
            if (!cr->name[0]) { cfg->custom_relay_count--; continue; }
            printf("  Relay URL: "); fflush(stdout);
            read_line(cr->url, sizeof(cr->url));
            if (cr->url[0]) fm_str_list_add_unique(&cr->urls, cr->url);
            printf("  Protocol [1=websocket, 2=http]: "); fflush(stdout);
            read_line(line, sizeof(line));
            cr->protocol = (strcmp(line, "2") == 0) ? FM_TRANSPORT_HTTP : FM_TRANSPORT_WS;
            printf("  Auth Key: "); fflush(stdout);
            read_line(line, sizeof(line));
            if (line[0]) fm_str_copy(cr->auth_key, sizeof(cr->auth_key), line);
            printf("  Custom SNI (Enter for auto): "); fflush(stdout);
            read_line(cr->sni, sizeof(cr->sni));
            fm_str_copy(cfg->active_custom_relay, sizeof(cfg->active_custom_relay), cr->name);
            cfg->relay_backend = FM_BACKEND_CUSTOM;
            save_cfg_checked(cfg, cfg_path);
            printf("  [OK] Saved '%s' and set active.\n", cr->name);
        } else if (fm_str_ieq(line, "s") && cfg->custom_relay_count > 0) {
            printf("  Enter number (1-%zu): ", cfg->custom_relay_count); fflush(stdout);
            read_line(line, sizeof(line));
            int idx = atoi(line);
            if (idx >= 1 && (size_t)idx <= cfg->custom_relay_count) {
                fm_str_copy(cfg->active_custom_relay, sizeof(cfg->active_custom_relay),
                            cfg->custom_relays[idx - 1].name);
                cfg->relay_backend = FM_BACKEND_CUSTOM;
                save_cfg_checked(cfg, cfg_path);
            }
        } else if (fm_str_ieq(line, "d") && cfg->custom_relay_count > 0) {
            printf("  Delete number (1-%zu): ", cfg->custom_relay_count); fflush(stdout);
            read_line(line, sizeof(line));
            int idx = atoi(line);
            if (idx >= 1 && (size_t)idx <= cfg->custom_relay_count) {
                for (size_t k = (size_t)idx - 1; k + 1 < cfg->custom_relay_count; k++)
                    cfg->custom_relays[k] = cfg->custom_relays[k + 1];
                cfg->custom_relay_count--;
                save_cfg_checked(cfg, cfg_path);
            }
        }
    }
}

static void menu_active_engine_settings(fm_config_t *cfg, const char *cfg_path) {
    char line[1024], masked[64];
    while (1) {
        fm_backend_t b = cfg->relay_backend;
        if (b == FM_BACKEND_GOOGLE) {
            mask_key(cfg->google_auth_key, masked, sizeof(masked));
            printf("\n  === Google Apps Script Settings ===\n");
            printf("  [1] Script IDs / URLs      : %zu saved\n", cfg->script_ids.count);
            printf("  [2] Auth Key               : %s\n", masked);
            printf("  [3] Use Scanner Clean IPs  : %s\n", cfg->google_clean_ip_enabled ? "ON" : "OFF");
            printf("  [4] Clean IPs (Manual)     : %zu IP(s)\n", cfg->clean_ips.count);
            printf("  [5] Scanned Clean IPs      : %zu IP(s)\n", cfg->scanned_clean_ips.count);
            printf("  [0] Back to Main Menu\n  Select [0-5]: "); fflush(stdout);
            read_line(line, sizeof(line));
            if (strcmp(line, "0") == 0) { save_cfg_checked(cfg, cfg_path); return; }
            else if (strcmp(line, "1") == 0) {
                printf("  Paste Script ID(s) or /macros/s/.../exec URL(s): "); fflush(stdout);
                read_line(line, sizeof(line));
                if (line[0]) fm_extract_script_ids(line, &cfg->script_ids);
            } else if (strcmp(line, "2") == 0) {
                printf("  New Auth Key: "); fflush(stdout); read_line(line, sizeof(line));
                if (line[0]) fm_str_copy(cfg->google_auth_key, sizeof(cfg->google_auth_key), line);
            } else if (strcmp(line, "3") == 0) cfg->google_clean_ip_enabled = !cfg->google_clean_ip_enabled;
            else if (strcmp(line, "4") == 0) edit_str_list("Google Manual Clean IPs", &cfg->clean_ips);
            else if (strcmp(line, "5") == 0) edit_str_list("Google Scanned Clean IPs", &cfg->scanned_clean_ips);
            save_cfg_checked(cfg, cfg_path);
            continue;
        }

        fm_str_list_t *urls = NULL, *clean_ips = NULL, *scan_ips = &cfg->cf_scanned_clean_ips;
        char *single_url = NULL, *sni = NULL, *auth = NULL;
        fm_transport_t *trans = NULL;
        bool *ws_mux = NULL, *scan_en = NULL;
        fm_frag_cfg_t *frag = NULL;

        if (b == FM_BACKEND_CLOUDFLARE) {
            urls = &cfg->cf_worker_urls; single_url = cfg->cf_worker_url; sni = cfg->cf_sni;
            auth = cfg->cf_auth_key; trans = &cfg->cf_transport; ws_mux = &cfg->cf_ws_mux;
            scan_en = &cfg->cf_clean_ip_enabled; clean_ips = &cfg->cf_clean_ips;
            frag = &cfg->cf_fragment;
        } else if (b == FM_BACKEND_RENDER) {
            urls = &cfg->render_urls; single_url = cfg->render_url; sni = cfg->render_sni;
            auth = cfg->render_auth_key; trans = &cfg->render_transport; ws_mux = &cfg->render_ws_mux;
            scan_en = &cfg->render_clean_ip_enabled; clean_ips = &cfg->render_clean_ips;
            frag = &cfg->render_fragment;
        } else if (b == FM_BACKEND_VERCEL) {
            urls = &cfg->vercel_urls; single_url = cfg->vercel_url; sni = cfg->vercel_sni;
            auth = cfg->vercel_auth_key; scan_en = &cfg->vercel_clean_ip_enabled;
            clean_ips = &cfg->vercel_clean_ips; scan_ips = &cfg->vercel_scanned_clean_ips;
            frag = &cfg->vercel_fragment;
        } else if (b == FM_BACKEND_NETLIFY) {
            urls = &cfg->netlify_urls; single_url = cfg->netlify_url; sni = cfg->netlify_sni;
            auth = cfg->netlify_auth_key; scan_en = &cfg->netlify_clean_ip_enabled;
            clean_ips = &cfg->netlify_clean_ips; frag = &cfg->netlify_fragment;
        } else if (b == FM_BACKEND_SUPABASE) {
            urls = &cfg->supabase_urls; single_url = cfg->supabase_url; sni = cfg->supabase_sni;
            auth = cfg->supabase_auth_key; scan_en = &cfg->supabase_clean_ip_enabled;
            clean_ips = &cfg->supabase_clean_ips; frag = &cfg->supabase_fragment;
        } else {
            const fm_custom_relay_t *act = fm_config_active_custom(cfg);
            if (!act) { menu_custom_relays(cfg, cfg_path); return; }
            fm_custom_relay_t *cr = (fm_custom_relay_t *)act;
            urls = &cr->urls; single_url = cr->url; sni = cr->sni;
            auth = cr->auth_key; trans = &cr->protocol; ws_mux = &cr->ws_mux;
            scan_en = &cr->clean_ip_enabled; clean_ips = &cr->clean_ips;
            scan_ips = &cr->scanned_clean_ips; frag = &cr->fragment;
        }

        mask_key(auth, masked, sizeof(masked));
        printf("\n  === Configure %s Settings ===\n", fm_backend_name(b));
        printf("  [1] Endpoint URLs            : %zu URL(s)\n", urls->count);
        printf("  [2] Auth Key                 : %s\n", masked);
        printf("  [3] Custom SNI               : %s\n", sni[0] ? sni : "(auto)");
        printf("  [4] Use Scanner Clean IPs    : %s\n", *scan_en ? "ON" : "OFF");
        printf("  [5] Clean IPs (Manual)       : %zu IP(s)\n", clean_ips->count);
        printf("  [6] Scanned Clean IPs        : %zu IP(s)\n", scan_ips->count);
        printf("  [7] TLS Fragmentation        : %s\n", frag->enabled ? "ON" : "OFF");
        if (trans) {
            printf("  [8] Transport Mode           : %s\n", fm_transport_name(*trans));
            printf("  [9] WebSocket Multiplexing   : %s\n", (ws_mux && *ws_mux) ? "ON" : "OFF");
            if (ws_mux && *ws_mux) {
                if (cfg->mux_max_streams == 0)
                    printf("  [10] Mux Streams / Tunnel    : Auto (CF:5, VPS:16)\n");
                else
                    printf("  [10] Mux Streams / Tunnel    : %u\n", (unsigned)cfg->mux_max_streams);
            }
        }
        printf("  [0] Back to Main Menu\n  Select: "); fflush(stdout);
        read_line(line, sizeof(line));
        if (strcmp(line, "0") == 0) { save_cfg_checked(cfg, cfg_path); return; }
        else if (strcmp(line, "1") == 0) {
            edit_str_list("Endpoint URLs", urls);
            if (urls->count > 0) fm_str_copy(single_url, FM_MAX_URL_LEN, urls->items[0]);
            else single_url[0] = '\0';
        } else if (strcmp(line, "2") == 0) {
            printf("  New Auth Key: "); fflush(stdout); read_line(line, sizeof(line));
            if (line[0]) fm_str_copy(auth, FM_MAX_KEY_LEN, line);
        } else if (strcmp(line, "3") == 0) {
            printf("  Custom SNI (Enter to clear): "); fflush(stdout); read_line(line, sizeof(line));
            fm_str_copy(sni, FM_MAX_HOST_LEN, line);
        } else if (strcmp(line, "4") == 0) *scan_en = !(*scan_en);
        else if (strcmp(line, "5") == 0) edit_str_list("Manual Clean IPs", clean_ips);
        else if (strcmp(line, "6") == 0) edit_str_list("Scanned Clean IPs", scan_ips);
        else if (strcmp(line, "7") == 0) edit_frag(frag);
        else if (trans && strcmp(line, "8") == 0) {
            *trans = (*trans == FM_TRANSPORT_WS) ? FM_TRANSPORT_HTTP : FM_TRANSPORT_WS;
        } else if (trans && ws_mux && strcmp(line, "9") == 0) {
            *ws_mux = !(*ws_mux);
        } else if (trans && ws_mux && *ws_mux && strcmp(line, "10") == 0) {
            menu_mux_cap(cfg);
        }
        save_cfg_checked(cfg, cfg_path);
    }
}

static void menu_network(fm_config_t *cfg, const char *cfg_path) {
    char line[128];
    while (1) {
        printf("\n  ==============================================\n");
        printf("  Network, Ports & Log Settings\n");
        printf("  ==============================================\n");
        printf("  [1] Listen Host           : %s\n", cfg->bind_host);
        printf("  [2] Mixed / HTTP Port     : %u\n", (unsigned)cfg->port);
        printf("  [3] SOCKS5 Port           : %u\n", (unsigned)cfg->socks_port);
        printf("  [4] Proxy Mode            : %s\n", fm_proxy_mode_name(cfg->proxy_mode));
        printf("  [5] Log Level             : %s\n", fm_log_level_name(cfg->log_level));
        printf("  [6] Request Timeout (sec) : %u\n", (unsigned)cfg->request_timeout_secs);
        printf("  [7] Follow Redirects      : %s\n", cfg->follow_redirects ? "ON" : "OFF");
        printf("  [8] Clean IP Cache        : %s\n", cfg->clean_ip_cache ? "ON" : "OFF");
        printf("  [9] Saved Clean IP Count  : %u\n", (unsigned)cfg->clean_ip_count);
        printf("  [10] Auto-Block Bad IPs   : %s\n", cfg->auto_block_bad_ips ? "ON" : "OFF");
        printf("  [11] Bad IP Fail Threshold: %u\n", (unsigned)cfg->bad_ip_fail_threshold);
        if (cfg->mux_max_streams == 0)
            printf("  [12] Mux Streams / Tunnel : Auto (CF:5, VPS:16)\n");
        else
            printf("  [12] Mux Streams / Tunnel : %u\n", (unsigned)cfg->mux_max_streams);
        printf("  [0] Back to Main Menu\n  Select [0-12]: "); fflush(stdout);
        read_line(line, sizeof(line));
        if (strcmp(line, "0") == 0) { save_cfg_checked(cfg, cfg_path); return; }
        else if (strcmp(line, "1") == 0) {
            printf("  New Host: "); fflush(stdout); read_line(line, sizeof(line));
            if (line[0]) fm_str_copy(cfg->bind_host, sizeof(cfg->bind_host), line);
        } else if (strcmp(line, "2") == 0) {
            printf("  New Port: "); fflush(stdout); read_line(line, sizeof(line));
            int p = atoi(line); if (p > 0 && p <= 65535) cfg->port = (uint16_t)p;
        } else if (strcmp(line, "3") == 0) {
            printf("  New SOCKS5 Port: "); fflush(stdout); read_line(line, sizeof(line));
            int p = atoi(line); if (p > 0 && p <= 65535) cfg->socks_port = (uint16_t)p;
        } else if (strcmp(line, "4") == 0) {
            cfg->proxy_mode = (fm_proxy_mode_t)((cfg->proxy_mode + 1) % 4);
        } else if (strcmp(line, "5") == 0) {
            menu_log_level(cfg);
        } else if (strcmp(line, "6") == 0) {
            printf("  Timeout (sec): "); fflush(stdout); read_line(line, sizeof(line));
            int t = atoi(line); if (t > 0 && t <= 300) cfg->request_timeout_secs = (uint32_t)t;
        } else if (strcmp(line, "7") == 0) cfg->follow_redirects = !cfg->follow_redirects;
        else if (strcmp(line, "8") == 0) cfg->clean_ip_cache = !cfg->clean_ip_cache;
        else if (strcmp(line, "9") == 0) {
            printf("  Count (1-50): "); fflush(stdout); read_line(line, sizeof(line));
            int c = atoi(line); if (c >= 1 && c <= 50) cfg->clean_ip_count = (uint32_t)c;
        } else if (strcmp(line, "10") == 0) cfg->auto_block_bad_ips = !cfg->auto_block_bad_ips;
        else if (strcmp(line, "11") == 0) {
            printf("  Threshold (1-20): "); fflush(stdout); read_line(line, sizeof(line));
            int t = atoi(line); if (t >= 1 && t <= 20) cfg->bad_ip_fail_threshold = (uint32_t)t;
        } else if (strcmp(line, "12") == 0) {
            menu_mux_cap(cfg);
        }
        save_cfg_checked(cfg, cfg_path);
    }
}

static void menu_tools(fm_config_t *cfg, fm_ca_t *ca, const char *cfg_path) {
    char line[64];
    while (1) {
        printf("\n  ==============================================\n");
        printf("  Tools (IP Scanner & HTTPS Root CA)\n");
        printf("  ==============================================\n");
        printf("  [1] Scan Cloudflare Clean IPs\n");
        printf("  [2] Scan Google Clean IPs\n");
        printf("  [3] Scan Fastly Clean IPs\n");
        printf("  [4] Scan Vercel Clean IPs\n");
        printf("  [5] Check / Install / Export HTTPS Root CA\n");
        printf("  [0] Back to Main Menu\n  Select [0-5]: "); fflush(stdout);
        read_line(line, sizeof(line));
        if (strcmp(line, "0") == 0) return;
        if (strcmp(line, "5") == 0) {
            printf("\n  CA File  : %s\n", ca->crt_path);
            bool trusted = fm_ca_is_trusted_by_os(ca) || fm_ca_is_exported_downloads();
            printf("  OS Trust : %s\n", trusted ? "[OK] Already Trusted / Exported" : "[!] Not Trusted Yet");
            bool ok = fm_ca_install_to_os(ca);
            if (!ok) {
                printf("  [!] CA install was not completed automatically.\n");
            }
            pause_enter();
            continue;
        }
        int sel = atoi(line);
        if (sel >= 1 && sel <= 4) {
            fm_scan_provider_t prov = (sel == 1) ? FM_SCAN_CLOUDFLARE :
                                      (sel == 2) ? FM_SCAN_GOOGLE :
                                      (sel == 3) ? FM_SCAN_FASTLY : FM_SCAN_VERCEL;
            printf("  Depth: [1] blink (100) [2] quick (200)\n");
            printf("         [3] standard (500) [4] deep (1000)\n");
            printf("         [5] bathyal (1500) [6] abyssal (2000)\n");
            printf("  Select [1-6, default 3]: "); fflush(stdout);
            read_line(line, sizeof(line));
            const char *mode = "standard";
            if (strcmp(line, "1") == 0) mode = "blink";
            else if (strcmp(line, "2") == 0) mode = "quick";
            else if (strcmp(line, "4") == 0) mode = "deep";
            else if (strcmp(line, "5") == 0) mode = "bathyal";
            else if (strcmp(line, "6") == 0) mode = "abyssal";
            fm_scanner_run(cfg, prov, mode, 0, 0, true, cfg_path);
            pause_enter();
        }
    }
}

static void menu_help(void) {
    printf("\n  ==============================================\n");
    printf("  Help & Setup Guide (v%s C11)\n", FM_VERSION);
    printf("  ==============================================\n");
    printf("  1. Starting the Proxy vs Console Menu:\n");
    printf("     - Default (no flag): starts proxy directly\n");
    printf("       using config.json (ideal for scripts).\n");
    printf("     - Interactive menu : run with --menu flag.\n\n");
    printf("  2. Quick Setup:\n");
    printf("     - Deploy a relay from relays/ (CF, Render,\n");
    printf("       VPS, Google Apps Script, Vercel, etc.).\n");
    printf("     - Select engine in [2] and configure URL,\n");
    printf("       Auth Key, SNI, and Clean IPs in [4].\n\n");
    printf("  3. Clean IP Scanner:\n");
    printf("     - Open [6] Tools or use --scan-cf / --save.\n");
    printf("     - Press Ctrl+S, s, or q to stop & save.\n\n");
    printf("  4. Android / Termux:\n");
    printf("     - Enable FakeDNS in NekoBox/v2rayNG/Hiddify\n");
    printf("       and add Termux to VPN Bypass list.\n");
    pause_enter();
}

static void menu_about(void) {
    printf("\n  ==============================================\n");
    printf("  About frontmux-relay v%s (Pure C11)\n", FM_VERSION);
    printf("  ==============================================\n");
    printf("  Lightweight local HTTP/HTTPS/SOCKS5 relay\n");
    printf("  proxy with Clean IP scanning, TLS fragment,\n");
    printf("  and smart bad-IP cooldown tracking.\n\n");
    printf("  Why v2.0.0 migrated from Rust to pure C11:\n");
    printf("  - Much smaller binary (~150-211 KB)\n");
    printf("  - Minimal deps: OpenSSL + bundled cJSON only\n");
    printf("  - Unified codebase with sibling C tools\n");
    printf("  - Direct proxy launch (menu via --menu)\n\n");
    printf("  Repo   : https://github.com/onmux/frontmux-relay\n");
    printf("  Contact: sysmux@gmail.com | Apache-2.0 License\n");
    pause_enter();
}

static void menu_reset(fm_config_t *cfg, const char *cfg_path) {
    char line[32];
    printf("\n  --- Reset Settings ---\n");
    printf("  [1] Reset Network, Ports & Log (keep relays)\n");
    printf("  [2] Factory Reset (erase ALL settings)\n");
    printf("  [0] Back\n  Select [0-2]: "); fflush(stdout);
    read_line(line, sizeof(line));
    if (strcmp(line, "1") == 0) {
        fm_config_reset_network(cfg);
        save_cfg_checked(cfg, cfg_path);
        printf("  [OK] Network settings reset to defaults.\n");
    } else if (strcmp(line, "2") == 0) {
        printf("  Confirm Factory Reset? [y/N]: "); fflush(stdout);
        read_line(line, sizeof(line));
        if (fm_str_ieq(line, "y") || fm_str_ieq(line, "yes")) {
            fm_config_init_defaults(cfg);
            save_cfg_checked(cfg, cfg_path);
            printf("  [OK] Factory reset complete.\n");
        }
    }
}

static void prompt_scan_modes(fm_config_t *cfg, fm_scan_provider_t prov, const char *cfg_path) {
    char line[32];
    printf("  Modes: [1] blink (100) [2] quick (200)\n");
    printf("         [3] standard (500) [4] deep (1000)\n");
    printf("         [5] bathyal (1500) [6] abyssal (2000)\n");
    printf("  Select [1-6, default 3]: "); fflush(stdout);
    read_line(line, sizeof(line));
    const char *mode = "standard";
    if (strcmp(line, "1") == 0) mode = "blink";
    else if (strcmp(line, "2") == 0) mode = "quick";
    else if (strcmp(line, "4") == 0) mode = "deep";
    else if (strcmp(line, "5") == 0) mode = "bathyal";
    else if (strcmp(line, "6") == 0) mode = "abyssal";
    fm_scanner_run(cfg, prov, mode, 0, 0, true, cfg_path);
}

static void maybe_scan_before_start(fm_config_t *cfg, const char *cfg_path) {
    bool scan_en = false;
    fm_scan_provider_t prov = FM_SCAN_CLOUDFLARE;
    const fm_str_list_t *list = &cfg->cf_scanned_clean_ips;

    switch (cfg->relay_backend) {
        case FM_BACKEND_CLOUDFLARE:
            scan_en = cfg->cf_clean_ip_enabled;
            prov = FM_SCAN_CLOUDFLARE;
            list = &cfg->cf_scanned_clean_ips;
            break;
        case FM_BACKEND_RENDER:
            scan_en = cfg->render_clean_ip_enabled;
            prov = FM_SCAN_CLOUDFLARE;
            list = &cfg->cf_scanned_clean_ips;
            break;
        case FM_BACKEND_NETLIFY:
            scan_en = cfg->netlify_clean_ip_enabled;
            prov = FM_SCAN_CLOUDFLARE;
            list = &cfg->cf_scanned_clean_ips;
            break;
        case FM_BACKEND_SUPABASE:
            scan_en = cfg->supabase_clean_ip_enabled;
            prov = FM_SCAN_CLOUDFLARE;
            list = &cfg->cf_scanned_clean_ips;
            break;
        case FM_BACKEND_VERCEL:
            scan_en = cfg->vercel_clean_ip_enabled;
            prov = FM_SCAN_VERCEL;
            list = &cfg->vercel_scanned_clean_ips;
            break;
        case FM_BACKEND_GOOGLE:
            scan_en = cfg->google_clean_ip_enabled;
            prov = FM_SCAN_GOOGLE;
            list = &cfg->scanned_clean_ips;
            break;
        case FM_BACKEND_CUSTOM: {
            const fm_custom_relay_t *cr = fm_config_active_custom(cfg);
            if (cr) {
                scan_en = cr->clean_ip_enabled;
                list = &cr->scanned_clean_ips;
                if (fm_str_ieq(cr->scanner_provider, "vercel")) prov = FM_SCAN_VERCEL;
                else if (fm_str_ieq(cr->scanner_provider, "fastly")) prov = FM_SCAN_FASTLY;
                else if (fm_str_ieq(cr->scanner_provider, "google")) prov = FM_SCAN_GOOGLE;
                else prov = FM_SCAN_CLOUDFLARE;
            }
            break;
        }
    }

    if (!scan_en) return;

    if (list->count == 0) {
        printf("\n  [!] No scanned clean IPs saved yet for '%s'.\n", fm_backend_name(cfg->relay_backend));
        printf("  [*] Starting Clean IP Scanner:\n");
        prompt_scan_modes(cfg, prov, cfg_path);
    } else {
        char ans[32];
        printf("\n  [*] Use cached scanned clean IPs (%zu saved)? [Y/n]: ", list->count);
        fflush(stdout);
        read_line(ans, sizeof(ans));
        if (fm_str_ieq(ans, "n") || fm_str_ieq(ans, "no")) {
            prompt_scan_modes(cfg, prov, cfg_path);
        }
    }
}

bool fm_menu_run(fm_config_t *cfg, fm_ca_t *ca, const char *cfg_path) {
    char line[64];
    while (1) {
        printf("\n  ==============================================\n");
        printf("   frontmux-relay v%s (C11) - Proxy Console\n", FM_VERSION);
        printf("  ==============================================\n");
        printf("  Config File   : %s\n", cfg_path);
        printf("  Active Engine : %s\n", fm_backend_name(cfg->relay_backend));
        printf("  Listen Mode   : %s %s:%u\n", fm_proxy_mode_name(cfg->proxy_mode),
               cfg->bind_host, (unsigned)cfg->port);
        printf("  Log Level     : %s\n", fm_log_level_name(cfg->log_level));
        printf("  Custom Relays : %zu saved\n", cfg->custom_relay_count);
        printf("  [OK] Ready. Press [1] to Start or [7] for Help.\n");
        printf("  ----------------------------------------------\n");
        printf("  [1] Start Proxy Now\n");
        printf("  [2] Select Active Engine\n");
        printf("  [3] Manage Custom Relays (Add/Edit/Del)\n");
        printf("  [4] Configure Active Engine Settings\n");
        printf("  [5] Network, Ports & Log Settings\n");
        printf("  [6] Tools (IP Scanner & HTTPS CA)\n");
        printf("  [7] Help & Setup Guide\n");
        printf("  [8] About frontmux-relay\n");
        printf("  [9] Reset Settings (Network / Factory)\n");
        printf("  [0] Close\n");
        printf("  Select an option [0-9]: "); fflush(stdout);

        read_line(line, sizeof(line));
        if (strcmp(line, "1") == 0) { maybe_scan_before_start(cfg, cfg_path); save_cfg_checked(cfg, cfg_path); return true; }
        else if (strcmp(line, "2") == 0) menu_backend_select(cfg, cfg_path);
        else if (strcmp(line, "3") == 0) menu_custom_relays(cfg, cfg_path);
        else if (strcmp(line, "4") == 0) menu_active_engine_settings(cfg, cfg_path);
        else if (strcmp(line, "5") == 0) menu_network(cfg, cfg_path);
        else if (strcmp(line, "6") == 0) menu_tools(cfg, ca, cfg_path);
        else if (strcmp(line, "7") == 0) menu_help();
        else if (strcmp(line, "8") == 0) menu_about();
        else if (strcmp(line, "9") == 0) menu_reset(cfg, cfg_path);
        else if (strcmp(line, "0") == 0) return false;
    }
}
