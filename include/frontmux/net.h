#ifndef FRONTMUX_NET_H
#define FRONTMUX_NET_H

#include "frontmux/config.h"
#include <openssl/ssl.h>

typedef struct {
    char     ip[64];
    uint32_t fails;
    uint64_t blocked_until_ms;
    bool     session_blocked;
} fm_ip_health_entry_t;

typedef struct {
    fm_mutex_t           mu;
    bool                 enabled;
    uint32_t             threshold;
    size_t               count;
    fm_ip_health_entry_t entries[128];
} fm_ip_health_t;

void fm_ip_health_init(fm_ip_health_t *h, bool enabled, uint32_t threshold);
void fm_ip_health_destroy(fm_ip_health_t *h);
bool fm_ip_health_is_blocked(fm_ip_health_t *h, const char *ip);
void fm_ip_health_record_success(fm_ip_health_t *h, const char *ip);
void fm_ip_health_record_fail(fm_ip_health_t *h, const char *ip, const char *reason);

/* Global shared SSL_CTX with TLS session resumption cache */
bool fm_tls_global_init(void);
void fm_tls_global_cleanup(void);
SSL_CTX *fm_tls_client_ctx(bool verify_peer);

/* Socket utilities */
void fm_net_startup(void);
void fm_net_cleanup(void);
void fm_sock_close(fm_sock_t s);
int fm_sock_set_nodelay(fm_sock_t s);
int fm_sock_set_nonblock(fm_sock_t s, bool nb);
fm_sock_t fm_tcp_connect(const char *host, uint16_t port, uint32_t timeout_ms);
int fm_sock_wait_rw(fm_sock_t s, bool want_write, int timeout_ms);
int fm_sock_send_all(fm_sock_t s, const uint8_t *buf, size_t len, int timeout_ms);
int fm_sock_recv_some(fm_sock_t s, uint8_t *buf, size_t len, int timeout_ms);

/* TLS ClientHello fragmentation */
int fm_write_fragmented(fm_sock_t s, const uint8_t *data, size_t len,
                        const fm_frag_cfg_t *frag, int timeout_ms);

/* TLS connection wrapper (supports optional TLS fragmentation on ClientHello) */
typedef struct {
    fm_sock_t sock;
    SSL      *ssl;
    char      peer_ip[64];
} fm_tls_conn_t;

bool fm_tls_connect(fm_tls_conn_t *out, const char *dial_host, uint16_t port,
                    const char *sni_host, bool verify_peer,
                    const fm_frag_cfg_t *frag, uint32_t timeout_ms);
int fm_tls_write_all(fm_tls_conn_t *c, const uint8_t *buf, size_t len);
int fm_tls_read_some(fm_tls_conn_t *c, uint8_t *buf, size_t len, int timeout_ms);
void fm_tls_close(fm_tls_conn_t *c);

/* Bidirectional plain TCP relay */
void fm_bridge_tcp_pair(fm_sock_t a, fm_sock_t b, uint32_t idle_timeout_ms);
int fm_tunnel_passthrough(fm_sock_t client, const char *host, uint16_t port,
                          const fm_frag_cfg_t *frag, uint32_t timeout_ms);

#endif /* FRONTMUX_NET_H */
