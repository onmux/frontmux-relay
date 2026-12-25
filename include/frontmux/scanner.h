#ifndef FRONTMUX_SCANNER_H
#define FRONTMUX_SCANNER_H

#include "frontmux/config.h"

typedef enum {
    FM_SCAN_CLOUDFLARE = 0,
    FM_SCAN_GOOGLE     = 1,
    FM_SCAN_FASTLY     = 2,
    FM_SCAN_VERCEL     = 3
} fm_scan_provider_t;

typedef struct {
    char     ip[64];
    uint32_t avg_ms;
    uint32_t jitter_ms;
    char     colo[16];
} fm_scan_result_t;

const char *fm_scan_provider_name(fm_scan_provider_t p);
uint32_t fm_scan_mode_default_count(const char *mode);
int fm_scanner_run(fm_config_t *cfg, fm_scan_provider_t provider, const char *mode,
                   uint32_t count_override, uint32_t concurrency_override,
                   bool save_to_cfg, const char *cfg_path);

#endif /* FRONTMUX_SCANNER_H */
