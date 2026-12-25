#ifndef FRONTMUX_MENU_H
#define FRONTMUX_MENU_H

#include "frontmux/ca.h"
#include "frontmux/config.h"

/* Run the 56-column mobile/Termux-friendly interactive menu (invoked only via --menu) */
bool fm_menu_run(fm_config_t *cfg, fm_ca_t *ca, const char *cfg_path);

#endif /* FRONTMUX_MENU_H */
