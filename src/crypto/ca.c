#define _POSIX_C_SOURCE 200809L
#include "frontmux/ca.h"

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

static void resolve_ca_dir(const char *override_dir, char *out, size_t out_sz) {
    if (override_dir && override_dir[0] && strcmp(override_dir, "ca") != 0) {
        fm_str_copy(out, out_sz, override_dir);
        return;
    }
#ifdef _WIN32
    const char *local = getenv("LOCALAPPDATA");
    if (local && local[0]) {
        snprintf(out, out_sz, "%s\\frontmux-relay\\ca", local);
        return;
    }
#else
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, out_sz, "%s/.local/share/frontmux-relay/ca", home);
        return;
    }
#endif
    fm_str_copy(out, out_sz, "ca");
}

static EVP_PKEY *gen_ec_key(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) return NULL;
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) > 0) {
        EVP_PKEY_keygen(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void add_ext(X509 *cert, X509 *issuer, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, val);
    if (ext) {
        X509_add_ext(cert, ext, -1);
        X509_EXTENSION_free(ext);
    }
}

static bool generate_root_ca(fm_ca_t *ca) {
    EVP_PKEY *pkey = gen_ec_key();
    if (!pkey) return false;

    X509 *x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), (long)fm_rand_range(1000, 99999999));
    X509_gmtime_adj(X509_get_notBefore(x), -86400);
    X509_gmtime_adj(X509_get_notAfter(x), 3650L * 86400L);

    X509_NAME *name = X509_NAME_new();
    if (!name) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)FM_CA_COMMON_NAME, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O",  MBSTRING_ASC, (const unsigned char *)FM_CA_COMMON_NAME, -1, -1, 0);
    X509_set_subject_name(x, name);
    X509_set_issuer_name(x, name);
    X509_NAME_free(name);
    X509_set_pubkey(x, pkey);

    add_ext(x, x, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_ext(x, x, NID_key_usage, "critical,digitalSignature,keyCertSign,cRLSign");
    add_ext(x, x, NID_subject_key_identifier, "hash");

    if (X509_sign(x, pkey, EVP_sha256()) <= 0) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }

    FILE *fc = fopen(ca->crt_path, "wb");
    if (fc) { PEM_write_X509(fc, x); fclose(fc); }
    FILE *fk = fopen(ca->key_path, "wb");
    if (fk) { PEM_write_PrivateKey(fk, pkey, NULL, NULL, 0, NULL, NULL); fclose(fk); }

    ca->ca_cert = x;
    ca->ca_key = pkey;
    return true;
}

bool fm_ca_init(fm_ca_t *ca, const char *dir_override) {
    memset(ca, 0, sizeof(*ca));
    fm_mutex_init(&ca->mu);
    resolve_ca_dir(dir_override, ca->ca_dir, sizeof(ca->ca_dir));
    fm_mkdir_p(ca->ca_dir);
#ifdef _WIN32
    snprintf(ca->crt_path, sizeof(ca->crt_path), "%s\\ca.crt", ca->ca_dir);
    snprintf(ca->key_path, sizeof(ca->key_path), "%s\\ca.key", ca->ca_dir);
#else
    snprintf(ca->crt_path, sizeof(ca->crt_path), "%s/ca.crt", ca->ca_dir);
    snprintf(ca->key_path, sizeof(ca->key_path), "%s/ca.key", ca->ca_dir);
#endif

    if (fm_file_exists(ca->crt_path) && fm_file_exists(ca->key_path)) {
        FILE *fc = fopen(ca->crt_path, "rb");
        FILE *fk = fopen(ca->key_path, "rb");
        if (fc && fk) {
            ca->ca_cert = PEM_read_X509(fc, NULL, NULL, NULL);
            ca->ca_key  = PEM_read_PrivateKey(fk, NULL, NULL, NULL);
        }
        if (fc) fclose(fc);
        if (fk) fclose(fk);
        if (ca->ca_cert && ca->ca_key) return true;
        if (ca->ca_cert) { X509_free(ca->ca_cert); ca->ca_cert = NULL; }
        if (ca->ca_key)  { EVP_PKEY_free(ca->ca_key); ca->ca_key = NULL; }
    }
    return generate_root_ca(ca);
}

void fm_ca_free(fm_ca_t *ca) {
    if (!ca) return;
    if (ca->ca_cert) { X509_free(ca->ca_cert); ca->ca_cert = NULL; }
    if (ca->ca_key)  { EVP_PKEY_free(ca->ca_key); ca->ca_key = NULL; }
    fm_mutex_destroy(&ca->mu);
}

bool fm_ca_is_exported_downloads(void) {
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char p[FM_MAX_URL_LEN];
        snprintf(p, sizeof(p), "%s/storage/downloads/frontmux-relay.crt", home);
        if (fm_file_exists(p)) return true;
    }
    return fm_file_exists("/sdcard/Download/frontmux-relay.crt");
}

bool fm_ca_is_trusted_by_os(const fm_ca_t *ca) {
#ifdef _WIN32
    (void)ca;
    /* Check Current User Root store first (matches certutil -addstore -user Root), then Local Machine */
    if (system("certutil -verifystore -user Root \"" FM_CA_COMMON_NAME "\" >nul 2>&1") == 0)
        return true;
    return system("certutil -verifystore Root \"" FM_CA_COMMON_NAME "\" >nul 2>&1") == 0;
#elif defined(__APPLE__)
    (void)ca;
    return system("security find-certificate -c \"" FM_CA_COMMON_NAME "\" >/dev/null 2>&1") == 0;
#else
    const char *candidates[2] = {
        "/usr/local/share/ca-certificates/frontmux-relay.crt",
        "/etc/pki/ca-trust/source/anchors/frontmux-relay.crt"
    };
    size_t lb = 0;
    char *b = fm_read_file_alloc(ca->crt_path, &lb);
    if (!b) return false;
    fm_str_trim(b);
    bool same = false;
    for (int i = 0; i < 2 && !same; i++) {
        size_t la = 0;
        char *a = fm_read_file_alloc(candidates[i], &la);
        if (a) {
            fm_str_trim(a);
            same = (strcmp(a, b) == 0);
            free(a);
        }
    }
    free(b);
    return same;
#endif
}

bool fm_ca_export_android_downloads(const fm_ca_t *ca, char *out_path, size_t out_sz) {
    size_t len = 0;
    char *data = fm_read_file_alloc(ca->crt_path, &len);
    if (!data) return false;
    const char *candidates[2] = { "/sdcard/Download/frontmux-relay.crt", NULL };
    char home_buf[FM_MAX_URL_LEN];
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(home_buf, sizeof(home_buf), "%s/storage/downloads/frontmux-relay.crt", home);
        candidates[1] = home_buf;
    }
    bool ok = false;
    for (int i = 0; i < 2; i++) {
        if (!candidates[i]) continue;
        if (fm_write_file_all(candidates[i], data, len)) {
            if (out_path && out_sz > 0) fm_str_copy(out_path, out_sz, candidates[i]);
            ok = true;
            break;
        }
    }
    free(data);
    return ok;
}

void fm_ca_print_android_guide(const fm_ca_t *ca, const char *exported_path) {
    printf("\n  ----------------------------------------------\n");
    printf("  Android / Termux CA Certificate Guide\n");
    printf("  ----------------------------------------------\n");
    printf("  CA File: %s\n", ca->crt_path);
    if (exported_path && exported_path[0])
        printf("  [OK] Copied to: %s\n", exported_path);
    else {
        printf("  Run: termux-setup-storage\n");
        printf("       cp \"%s\" ~/storage/downloads/frontmux-relay.crt\n", ca->crt_path);
    }
    printf("  Settings -> Security -> Install a certificate\n");
    printf("  -> CA certificate -> pick frontmux-relay.crt\n");
    printf("  ----------------------------------------------\n");
}

bool fm_ca_install_to_os(const fm_ca_t *ca) {
    if (!ca || !fm_file_exists(ca->crt_path)) {
        printf("  [ERR] CA certificate file not found: %s\n", ca ? ca->crt_path : "(null)");
        return false;
    }
#ifdef _WIN32
    char cmd[FM_MAX_URL_LEN + 160];
    printf("  Installing CA to Current User Trusted Root store...\n");
    printf("  CA File: %s\n", ca->crt_path);
    snprintf(cmd, sizeof(cmd), "certutil -addstore -user -f Root \"%s\"", ca->crt_path);
    int rc = system(cmd);
    if (rc == 0) {
        printf("  [OK] Installed successfully to Windows User Root store.\n");
        return true;
    }
    printf("  [!] User store failed (code %d). Try running PowerShell as Administrator:\n", rc);
    printf("      certutil -addstore -f Root \"%s\"\n", ca->crt_path);
    return false;
#elif defined(__ANDROID__)
    char exp[FM_MAX_URL_LEN] = {0};
    bool ok = fm_ca_export_android_downloads(ca, exp, sizeof(exp));
    fm_ca_print_android_guide(ca, ok ? exp : NULL);
    return ok;
#elif defined(__APPLE__)
    char cmd[FM_MAX_URL_LEN + 256];
    snprintf(cmd, sizeof(cmd),
             "security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"%s\"",
             ca->crt_path);
    if (system(cmd) == 0) {
        printf("  [OK] Installed CA to macOS System Keychain.\n");
        return true;
    }
    snprintf(cmd, sizeof(cmd),
             "security add-trusted-cert -d -r trustRoot -k \"$HOME/Library/Keychains/login.keychain-db\" \"%s\"",
             ca->crt_path);
    if (system(cmd) == 0) {
        printf("  [OK] Installed CA to macOS Login Keychain.\n");
        return true;
    }
    printf("  [ERR] Failed to install CA. Run manually with sudo:\n");
    printf("        sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"%s\"\n",
           ca->crt_path);
    return false;
#elif defined(__linux__)
    char cmd[FM_MAX_URL_LEN + 256];
    bool is_root = (geteuid() == 0);
    const char *pfx = is_root ? "" : "sudo ";
    if (fm_file_exists("/usr/sbin/update-ca-certificates") || fm_file_exists("/usr/bin/update-ca-certificates")) {
        snprintf(cmd, sizeof(cmd),
                 "%scp \"%s\" /usr/local/share/ca-certificates/frontmux-relay.crt && %supdate-ca-certificates",
                 pfx, ca->crt_path, pfx);
    } else if (fm_file_exists("/usr/bin/update-ca-trust")) {
        snprintf(cmd, sizeof(cmd),
                 "%scp \"%s\" /etc/pki/ca-trust/source/anchors/frontmux-relay.crt && %supdate-ca-trust extract",
                 pfx, ca->crt_path, pfx);
    } else {
        printf("  [!] Could not find update-ca-certificates or update-ca-trust.\n");
        printf("      Install CA manually from: %s\n", ca->crt_path);
        return false;
    }
    if (system(cmd) == 0) {
        printf("  [OK] CA certificate installed to Linux trust store.\n");
        return true;
    }
    printf("  [ERR] Permission denied or command failed. Run manually:\n");
    printf("        %s\n", cmd);
    return false;
#else
    printf("  Install CA manually from: %s\n", ca->crt_path);
    return false;
#endif
}

SSL_CTX *fm_ca_create_leaf_ctx(fm_ca_t *ca, const char *hostname) {
    if (!ca || !ca->ca_cert || !ca->ca_key || !hostname || !hostname[0]) return NULL;
    fm_mutex_lock(&ca->mu);

    EVP_PKEY *pkey = gen_ec_key();
    X509 *leaf = X509_new();
    if (!pkey || !leaf) {
        if (pkey) EVP_PKEY_free(pkey);
        if (leaf) X509_free(leaf);
        fm_mutex_unlock(&ca->mu);
        return NULL;
    }

    X509_set_version(leaf, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(leaf), (long)fm_rand_range(1000, 99999999));
    X509_gmtime_adj(X509_get_notBefore(leaf), -86400);
    X509_gmtime_adj(X509_get_notAfter(leaf), 365L * 86400L);

    X509_NAME *subj = X509_NAME_new();
    if (!subj) {
        X509_free(leaf);
        EVP_PKEY_free(pkey);
        fm_mutex_unlock(&ca->mu);
        return NULL;
    }
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, (const unsigned char *)hostname, -1, -1, 0);
    X509_set_subject_name(leaf, subj);
    X509_NAME_free(subj);
    X509_set_issuer_name(leaf, X509_get_subject_name(ca->ca_cert));
    X509_set_pubkey(leaf, pkey);

    char san[FM_MAX_HOST_LEN + 32];
    snprintf(san, sizeof(san), "DNS:%s", hostname);
    add_ext(leaf, ca->ca_cert, NID_basic_constraints, "critical,CA:FALSE");
    add_ext(leaf, ca->ca_cert, NID_key_usage, "critical,digitalSignature,keyEncipherment");
    add_ext(leaf, ca->ca_cert, NID_ext_key_usage, "serverAuth");
    add_ext(leaf, ca->ca_cert, NID_subject_alt_name, san);
    add_ext(leaf, ca->ca_cert, NID_authority_key_identifier, "keyid:always");

    if (X509_sign(leaf, ca->ca_key, EVP_sha256()) <= 0) {
        X509_free(leaf);
        EVP_PKEY_free(pkey);
        fm_mutex_unlock(&ca->mu);
        return NULL;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx) {
        SSL_CTX_use_certificate(ctx, leaf);
        SSL_CTX_use_PrivateKey(ctx, pkey);
        X509_up_ref(ca->ca_cert);
        SSL_CTX_add_extra_chain_cert(ctx, ca->ca_cert);
    }

    X509_free(leaf);
    EVP_PKEY_free(pkey);
    fm_mutex_unlock(&ca->mu);
    return ctx;
}
