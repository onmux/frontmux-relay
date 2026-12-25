#ifndef FRONTMUX_CONFIG_H
#define FRONTMUX_CONFIG_H

#include "frontmux/core.h"

typedef enum {
    FM_BACKEND_CLOUDFLARE = 0,
    FM_BACKEND_GOOGLE     = 1,
    FM_BACKEND_VERCEL     = 2,
    FM_BACKEND_NETLIFY    = 3,
    FM_BACKEND_RENDER     = 4,
    FM_BACKEND_SUPABASE   = 5,
    FM_BACKEND_CUSTOM     = 6
} fm_backend_t;

typedef enum {
    FM_MODE_MIXED  = 0,
    FM_MODE_HTTP   = 1,
    FM_MODE_SOCKS5 = 2,
    FM_MODE_DUAL   = 3
} fm_proxy_mode_t;

typedef enum {
    FM_TRANSPORT_WS   = 0,
    FM_TRANSPORT_HTTP = 1
} fm_transport_t;

typedef struct {
    bool     enabled;
    uint32_t min_len;
    uint32_t max_len;
    uint32_t min_delay_ms;
    uint32_t max_delay_ms;
} fm_frag_cfg_t;

typedef struct {
    size_t count;
    char   items[FM_MAX_LIST_ITEMS][FM_MAX_URL_LEN];
} fm_str_list_t;

typedef struct {
    char           name[64];
    fm_transport_t protocol;
    bool           ws_mux;
    char           url[FM_MAX_URL_LEN];
    fm_str_list_t  urls;
    char           sni[FM_MAX_HOST_LEN];
    char           auth_key[FM_MAX_KEY_LEN];
    bool           clean_ip_enabled;
    char           scanner_provider[32];
    fm_str_list_t  clean_ips;
    fm_str_list_t  scanned_clean_ips;
    fm_frag_cfg_t  fragment;
} fm_custom_relay_t;

typedef struct {
    fm_backend_t    relay_backend;
    fm_proxy_mode_t proxy_mode;
    char            bind_host[FM_MAX_HOST_LEN];
    uint16_t        port;
    uint16_t        socks_port;
    uint32_t        request_timeout_secs;
    bool            follow_redirects;
    fm_log_level_t  log_level;
    bool            clean_ip_cache;
    uint32_t        clean_ip_count;
    bool            auto_block_bad_ips;
    uint32_t        bad_ip_fail_threshold;
    uint32_t        mux_max_streams; /* 0 = Auto (CF: 5, Render/VPS: 16); 1..128 = custom */

    /* Auth keys */
    char google_auth_key[FM_MAX_KEY_LEN];
    char cf_auth_key[FM_MAX_KEY_LEN];
    char vercel_auth_key[FM_MAX_KEY_LEN];
    char netlify_auth_key[FM_MAX_KEY_LEN];
    char render_auth_key[FM_MAX_KEY_LEN];
    char supabase_auth_key[FM_MAX_KEY_LEN];

    /* Cloudflare */
    char           cf_worker_url[FM_MAX_URL_LEN];
    fm_str_list_t  cf_worker_urls;
    char           cf_sni[FM_MAX_HOST_LEN];
    fm_transport_t cf_transport;
    bool           cf_ws_mux;
    bool           cf_clean_ip_enabled;
    fm_str_list_t  cf_clean_ips;
    fm_frag_cfg_t  cf_fragment;

    /* Google Apps Script */
    fm_str_list_t  script_ids;
    bool           google_clean_ip_enabled;
    fm_str_list_t  clean_ips;
    fm_str_list_t  sni_pool;
    uint32_t       batch_window_ms;
    uint32_t       max_batch_size;
    uint32_t       daily_quota_per_script;

    /* Vercel */
    char           vercel_url[FM_MAX_URL_LEN];
    fm_str_list_t  vercel_urls;
    char           vercel_sni[FM_MAX_HOST_LEN];
    bool           vercel_clean_ip_enabled;
    fm_str_list_t  vercel_clean_ips;
    fm_frag_cfg_t  vercel_fragment;

    /* Netlify */
    char           netlify_url[FM_MAX_URL_LEN];
    fm_str_list_t  netlify_urls;
    char           netlify_sni[FM_MAX_HOST_LEN];
    bool           netlify_clean_ip_enabled;
    fm_str_list_t  netlify_clean_ips;
    fm_frag_cfg_t  netlify_fragment;

    /* Render */
    char           render_url[FM_MAX_URL_LEN];
    fm_str_list_t  render_urls;
    char           render_sni[FM_MAX_HOST_LEN];
    fm_transport_t render_transport;
    bool           render_ws_mux;
    bool           render_clean_ip_enabled;
    fm_str_list_t  render_clean_ips;
    fm_frag_cfg_t  render_fragment;

    /* Supabase */
    char           supabase_url[FM_MAX_URL_LEN];
    fm_str_list_t  supabase_urls;
    char           supabase_sni[FM_MAX_HOST_LEN];
    bool           supabase_clean_ip_enabled;
    fm_str_list_t  supabase_clean_ips;
    fm_frag_cfg_t  supabase_fragment;

    /* Shared scanned clean IP pools */
    fm_str_list_t  scanned_clean_ips;        /* Google */
    fm_str_list_t  cf_scanned_clean_ips;     /* Cloudflare */
    fm_str_list_t  fastly_scanned_clean_ips; /* Fastly */
    fm_str_list_t  vercel_scanned_clean_ips; /* Vercel */

    /* Routing */
    fm_str_list_t  direct_domains;
    fm_str_list_t  passthrough_hosts;
    fm_frag_cfg_t  passthrough_fragment;

    /* Custom relays */
    char              active_custom_relay[64];
    size_t            custom_relay_count;
    fm_custom_relay_t custom_relays[FM_MAX_CUSTOM_RELAYS];

    /* CA directory */
    char ca_dir[FM_MAX_URL_LEN];
} fm_config_t;

void fm_config_init_defaults(fm_config_t *cfg);
void fm_config_reset_network(fm_config_t *cfg);
bool fm_config_load(fm_config_t *cfg, const char *path);
bool fm_config_save(const fm_config_t *cfg, const char *path);

const char *fm_backend_name(fm_backend_t b);
fm_backend_t fm_backend_parse(const char *s);
const char *fm_proxy_mode_name(fm_proxy_mode_t m);
fm_proxy_mode_t fm_proxy_mode_parse(const char *s);
const char *fm_transport_name(fm_transport_t t);
fm_transport_t fm_transport_parse(const char *s);

uint32_t fm_config_effective_mux_streams(const fm_config_t *cfg, fm_backend_t b);
bool fm_config_needs_mitm_ca(const fm_config_t *cfg);
bool fm_config_is_direct_host(const fm_config_t *cfg, const char *host);
bool fm_config_is_passthrough_host(const fm_config_t *cfg, const char *host);
void fm_str_list_add_unique(fm_str_list_t *list, const char *val);
void fm_extract_script_ids(const char *input, fm_str_list_t *out);
const fm_custom_relay_t *fm_config_active_custom(const fm_config_t *cfg);

#endif /* FRONTMUX_CONFIG_H */
