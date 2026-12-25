#define _POSIX_C_SOURCE 200809L
#include "frontmux/ca.h"
#include "frontmux/config.h"
#include "frontmux/menu.h"
#include "frontmux/net.h"
#include "frontmux/scanner.h"
#include "frontmux/tunnel.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>

static volatile bool g_stop = false;

static void on_sigint(int sig) {
    (void)sig;
    g_stop = true;
}

static void print_help(void) {
    printf("  frontmux-relay v%s (pure C11) - %s\n", FM_VERSION, FM_REPO_URL);
    printf("  ----------------------------------------------\n");
    printf("  USAGE: frontmux-relay [OPTIONS]\n");
    printf("  Starts the proxy directly using config.json.\n");
    printf("  Pass --menu to open the interactive console UI.\n\n");
    printf("  OPTIONS:\n");
    printf("  -c, --config <FILE>      Config path (default: config.json)\n");
    printf("  -b, --backend <NAME>     cloudflare|google|render|vercel|netlify|supabase|custom\n");
    printf("      --cf-url <URL>       Cloudflare Worker/Pages URL\n");
    printf("      --cf-sni <HOST>      Custom TLS SNI for Cloudflare\n");
    printf("      --vercel-url <URL>   Vercel Serverless Relay URL\n");
    printf("      --vercel-sni <HOST>  Custom TLS SNI for Vercel\n");
    printf("      --netlify-url <URL>  Netlify Edge Function URL\n");
    printf("      --netlify-sni <HOST> Custom TLS SNI for Netlify\n");
    printf("      --render-url <URL>   Render WebSocket/HTTP Relay URL\n");
    printf("      --render-sni <HOST>  Custom TLS SNI for Render\n");
    printf("      --supabase-url <URL> Supabase Edge Relay URL\n");
    printf("      --supabase-sni <H>   Custom TLS SNI for Supabase\n");
    printf("      --script-id <ID>     Google Apps Script ID or /exec URL\n");
    printf("      --auth-key <KEY>     Override active backend AUTH_KEY\n");
    printf("      --fragment           Enable TLS ClientHello fragmentation\n");
    printf("  -m, --mode <MODE>        mixed | http | socks5 | dual\n");
    printf("      --host <IP>          Bind IP (default: 127.0.0.1)\n");
    printf("  -p, --port <PORT>        Main proxy port (default: 8085)\n");
    printf("      --socks-port <PORT>  SOCKS5 port for dual mode (default: 8086)\n");
    printf("      --menu               Open interactive console menu ([0]-[9])\n");
    printf("      --no-prompt          Skip CA & interactive prompts\n");
    printf("      --install-cert       Install/export local Root CA and exit\n");
    printf("      --scan-cf            Scan Cloudflare Clean IPs\n");
    printf("      --scan-ip            Scan Google Clean IPs\n");
    printf("      --scan-fastly        Scan Fastly Clean IPs\n");
    printf("      --scan-vercel        Scan Vercel Clean IPs\n");
    printf("      --scan-mode <MODE>   blink|quick|standard|deep|bathyal|abyssal\n");
    printf("      --scan-count <N>     Candidate IP count override\n");
    printf("      --scan-concurrency <N> Parallel scan workers (max 60)\n");
    printf("      --save               Save top Clean IPs to config.json\n");
    printf("      --log-level <LVL>    error|warn|info|debug|trace\n");
    printf("  -V, --version            Show version and exit\n");
    printf("  -h, --help               Show this help message\n");
}

int main(int argc, char **argv) {
    const char *cfg_path = "config.json";
    const char *backend_ovr = NULL, *mode_ovr = NULL, *host_ovr = NULL;
    const char *cf_url_ovr = NULL, *cf_sni_ovr = NULL;
    const char *vercel_url_ovr = NULL, *vercel_sni_ovr = NULL;
    const char *netlify_url_ovr = NULL, *netlify_sni_ovr = NULL;
    const char *render_url_ovr = NULL, *render_sni_ovr = NULL;
    const char *supabase_url_ovr = NULL, *supabase_sni_ovr = NULL;
    const char *script_id_ovr = NULL, *auth_ovr = NULL;
    const char *log_ovr = NULL, *scan_mode = "standard";
    uint16_t port_ovr = 0, socks_port_ovr = 0;
    uint32_t scan_count = 0, scan_conc = 0;
    bool open_menu = false, no_prompt = false, install_cert = false;
    bool do_scan = false, scan_save = false, frag_ovr = false;
    fm_scan_provider_t scan_prov = FM_SCAN_CLOUDFLARE;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if ((strcmp(a, "-h") == 0) || (strcmp(a, "--help") == 0)) { print_help(); return 0; }
        if ((strcmp(a, "-V") == 0) || (strcmp(a, "--version") == 0)) { printf("frontmux-relay %s\n", FM_VERSION); return 0; }
        if (strcmp(a, "--menu") == 0) open_menu = true;
        else if (strcmp(a, "--no-prompt") == 0) no_prompt = true;
        else if (strcmp(a, "--install-cert") == 0) install_cert = true;
        else if (strcmp(a, "--fragment") == 0) frag_ovr = true;
        else if (strcmp(a, "--save") == 0) scan_save = true;
        else if (strcmp(a, "--scan-cf") == 0)     { do_scan = true; scan_prov = FM_SCAN_CLOUDFLARE; }
        else if (strcmp(a, "--scan-ip") == 0)     { do_scan = true; scan_prov = FM_SCAN_GOOGLE; }
        else if (strcmp(a, "--scan-fastly") == 0) { do_scan = true; scan_prov = FM_SCAN_FASTLY; }
        else if (strcmp(a, "--scan-vercel") == 0) { do_scan = true; scan_prov = FM_SCAN_VERCEL; }
        else if ((strcmp(a, "-c") == 0 || strcmp(a, "--config") == 0) && i + 1 < argc) cfg_path = argv[++i];
        else if ((strcmp(a, "-b") == 0 || strcmp(a, "--backend") == 0) && i + 1 < argc) backend_ovr = argv[++i];
        else if ((strcmp(a, "-m") == 0 || strcmp(a, "--mode") == 0) && i + 1 < argc) mode_ovr = argv[++i];
        else if (strcmp(a, "--host") == 0 && i + 1 < argc) host_ovr = argv[++i];
        else if ((strcmp(a, "--port") == 0 || strcmp(a, "-p") == 0) && i + 1 < argc) port_ovr = (uint16_t)atoi(argv[++i]);
        else if (strcmp(a, "--socks-port") == 0 && i + 1 < argc) socks_port_ovr = (uint16_t)atoi(argv[++i]);
        else if (strcmp(a, "--cf-url") == 0 && i + 1 < argc) cf_url_ovr = argv[++i];
        else if (strcmp(a, "--cf-sni") == 0 && i + 1 < argc) cf_sni_ovr = argv[++i];
        else if (strcmp(a, "--vercel-url") == 0 && i + 1 < argc) vercel_url_ovr = argv[++i];
        else if (strcmp(a, "--vercel-sni") == 0 && i + 1 < argc) vercel_sni_ovr = argv[++i];
        else if (strcmp(a, "--netlify-url") == 0 && i + 1 < argc) netlify_url_ovr = argv[++i];
        else if (strcmp(a, "--netlify-sni") == 0 && i + 1 < argc) netlify_sni_ovr = argv[++i];
        else if (strcmp(a, "--render-url") == 0 && i + 1 < argc) render_url_ovr = argv[++i];
        else if (strcmp(a, "--render-sni") == 0 && i + 1 < argc) render_sni_ovr = argv[++i];
        else if (strcmp(a, "--supabase-url") == 0 && i + 1 < argc) supabase_url_ovr = argv[++i];
        else if (strcmp(a, "--supabase-sni") == 0 && i + 1 < argc) supabase_sni_ovr = argv[++i];
        else if (strcmp(a, "--script-id") == 0 && i + 1 < argc) script_id_ovr = argv[++i];
        else if (strcmp(a, "--auth-key") == 0 && i + 1 < argc) auth_ovr = argv[++i];
        else if (strcmp(a, "--log-level") == 0 && i + 1 < argc) log_ovr = argv[++i];
        else if (strcmp(a, "--scan-mode") == 0 && i + 1 < argc) scan_mode = argv[++i];
        else if (strcmp(a, "--scan-count") == 0 && i + 1 < argc) scan_count = (uint32_t)atoi(argv[++i]);
        else if (strcmp(a, "--scan-concurrency") == 0 && i + 1 < argc) scan_conc = (uint32_t)atoi(argv[++i]);
    }

    fm_net_startup();
    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    /* Allocate fm_config_t on heap so Windows main-thread stack stays minimal */
    fm_config_t *cfg = calloc(1, sizeof(*cfg));
    if (!cfg) { fprintf(stderr, "Out of memory\n"); return 1; }
    fm_config_init_defaults(cfg);
    if (!fm_config_load(cfg, cfg_path)) {
        FM_LOGI("config", "Using defaults (%s not found yet).", cfg_path);
    }

    if (backend_ovr) cfg->relay_backend = fm_backend_parse(backend_ovr);
    if (mode_ovr)    cfg->proxy_mode = fm_proxy_mode_parse(mode_ovr);
    if (host_ovr)    fm_str_copy(cfg->bind_host, sizeof(cfg->bind_host), host_ovr);
    if (port_ovr)    cfg->port = port_ovr;
    if (socks_port_ovr) cfg->socks_port = socks_port_ovr;

    if (cf_url_ovr)       { fm_str_copy(cfg->cf_worker_url, sizeof(cfg->cf_worker_url), cf_url_ovr); fm_str_list_add_unique(&cfg->cf_worker_urls, cf_url_ovr); }
    if (cf_sni_ovr)       fm_str_copy(cfg->cf_sni, sizeof(cfg->cf_sni), cf_sni_ovr);
    if (vercel_url_ovr)   { fm_str_copy(cfg->vercel_url, sizeof(cfg->vercel_url), vercel_url_ovr); fm_str_list_add_unique(&cfg->vercel_urls, vercel_url_ovr); }
    if (vercel_sni_ovr)   fm_str_copy(cfg->vercel_sni, sizeof(cfg->vercel_sni), vercel_sni_ovr);
    if (netlify_url_ovr)  { fm_str_copy(cfg->netlify_url, sizeof(cfg->netlify_url), netlify_url_ovr); fm_str_list_add_unique(&cfg->netlify_urls, netlify_url_ovr); }
    if (netlify_sni_ovr)  fm_str_copy(cfg->netlify_sni, sizeof(cfg->netlify_sni), netlify_sni_ovr);
    if (render_url_ovr)   { fm_str_copy(cfg->render_url, sizeof(cfg->render_url), render_url_ovr); fm_str_list_add_unique(&cfg->render_urls, render_url_ovr); }
    if (render_sni_ovr)   fm_str_copy(cfg->render_sni, sizeof(cfg->render_sni), render_sni_ovr);
    if (supabase_url_ovr) { fm_str_copy(cfg->supabase_url, sizeof(cfg->supabase_url), supabase_url_ovr); fm_str_list_add_unique(&cfg->supabase_urls, supabase_url_ovr); }
    if (supabase_sni_ovr) fm_str_copy(cfg->supabase_sni, sizeof(cfg->supabase_sni), supabase_sni_ovr);
    if (script_id_ovr)    fm_extract_script_ids(script_id_ovr, &cfg->script_ids);

    if (auth_ovr) {
        switch (cfg->relay_backend) {
            case FM_BACKEND_GOOGLE:     fm_str_copy(cfg->google_auth_key,   sizeof(cfg->google_auth_key),   auth_ovr); break;
            case FM_BACKEND_VERCEL:     fm_str_copy(cfg->vercel_auth_key,   sizeof(cfg->vercel_auth_key),   auth_ovr); break;
            case FM_BACKEND_NETLIFY:    fm_str_copy(cfg->netlify_auth_key,  sizeof(cfg->netlify_auth_key),  auth_ovr); break;
            case FM_BACKEND_RENDER:     fm_str_copy(cfg->render_auth_key,   sizeof(cfg->render_auth_key),   auth_ovr); break;
            case FM_BACKEND_SUPABASE:   fm_str_copy(cfg->supabase_auth_key, sizeof(cfg->supabase_auth_key), auth_ovr); break;
            default:                    fm_str_copy(cfg->cf_auth_key,       sizeof(cfg->cf_auth_key),       auth_ovr); break;
        }
    }
    if (frag_ovr) cfg->cf_fragment.enabled = true;
    if (log_ovr)  cfg->log_level = fm_log_parse_level(log_ovr);
    fm_log_set_level(cfg->log_level);

    fm_ca_t ca;
    fm_ca_init(&ca, cfg->ca_dir);

    if (install_cert) {
        bool ok = fm_ca_install_to_os(&ca);
        fm_ca_free(&ca);
        fm_net_cleanup();
        free(cfg);
        return ok ? 0 : 1;
    }

    if (do_scan) {
        int rc = fm_scanner_run(cfg, scan_prov, scan_mode, scan_count, scan_conc, scan_save, cfg_path);
        fm_ca_free(&ca);
        fm_net_cleanup();
        free(cfg);
        return rc;
    }

    if (open_menu) {
        if (!fm_menu_run(cfg, &ca, cfg_path)) {
            fm_ca_free(&ca);
            fm_net_cleanup();
            free(cfg);
            return 0;
        }
    }

    if (!no_prompt && fm_config_needs_mitm_ca(cfg)) {
        if (fm_ca_is_trusted_by_os(&ca) || fm_ca_is_exported_downloads()) {
            printf("[OK] Local HTTPS certificate (%s) is already installed.\n", FM_CA_COMMON_NAME);
            printf("Do you want to reinstall this local certificate? [y/N]: "); fflush(stdout);
            char ans[16];
            if (fgets(ans, sizeof(ans), stdin)) {
                fm_str_trim(ans);
                if (fm_str_ieq(ans, "y") || fm_str_ieq(ans, "yes")) fm_ca_install_to_os(&ca);
            }
        } else {
            printf("[!] HTTP relay mode requires installing %s.\n", FM_CA_COMMON_NAME);
            printf("Install / export now? [Y/n]: "); fflush(stdout);
            char ans[16];
            if (fgets(ans, sizeof(ans), stdin)) {
                fm_str_trim(ans);
                if (!fm_str_ieq(ans, "n") && !fm_str_ieq(ans, "no")) fm_ca_install_to_os(&ca);
            }
        }
    }

    fm_ip_health_t health;
    fm_ip_health_init(&health, cfg->auto_block_bad_ips, cfg->bad_ip_fail_threshold);

    fm_runtime_t rt = {
        .cfg = cfg,
        .health = &health,
        .ca = &ca,
        .stop_flag = &g_stop
    };
    int rc = fm_proxy_run(&rt);

    fm_ip_health_destroy(&health);
    fm_ca_free(&ca);
    fm_net_cleanup();
    free(cfg);
    return rc;
}
