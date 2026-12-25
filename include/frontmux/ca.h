#ifndef FRONTMUX_CA_H
#define FRONTMUX_CA_H

#include "frontmux/core.h"
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define FM_CA_COMMON_NAME "frontmux-relay Local CA"

typedef struct {
    char      ca_dir[FM_MAX_URL_LEN];
    char      crt_path[FM_MAX_URL_LEN + 32];
    char      key_path[FM_MAX_URL_LEN + 32];
    X509     *ca_cert;
    EVP_PKEY *ca_key;
    fm_mutex_t mu;
} fm_ca_t;

bool fm_ca_init(fm_ca_t *ca, const char *dir_override);
void fm_ca_free(fm_ca_t *ca);
bool fm_ca_is_trusted_by_os(const fm_ca_t *ca);
bool fm_ca_is_exported_downloads(void);
bool fm_ca_install_to_os(const fm_ca_t *ca);
bool fm_ca_export_android_downloads(const fm_ca_t *ca, char *out_path, size_t out_sz);
void fm_ca_print_android_guide(const fm_ca_t *ca, const char *exported_path);

/* Build an SSL_CTX for MITM leaf certificate signed by CA (365d, ServerAuth, full chain) */
SSL_CTX *fm_ca_create_leaf_ctx(fm_ca_t *ca, const char *hostname);

#endif /* FRONTMUX_CA_H */
