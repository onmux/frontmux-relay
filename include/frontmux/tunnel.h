#ifndef FRONTMUX_TUNNEL_H
#define FRONTMUX_TUNNEL_H

#include "frontmux/ca.h"
#include "frontmux/config.h"
#include "frontmux/net.h"

/* Relay tunnel runtime context */
typedef struct {
    fm_config_t    *cfg;
    fm_ip_health_t *health;
    fm_ca_t        *ca;
    volatile bool  *stop_flag;
} fm_runtime_t;

/* Tunnel raw TCP (e.g. from SOCKS5 or HTTP CONNECT) over active WebSocket or passthrough backend */
int fm_tunnel_connect_stream(fm_runtime_t *rt, fm_sock_t client,
                             const char *target_host, uint16_t target_port);

/* Handle plain HTTP or HTTPS MITM request over active HTTP relay backend.
 * When client_ssl != NULL, response bytes are written via SSL_write instead of raw TCP. */
int fm_relay_http_request(fm_runtime_t *rt, fm_sock_t client, SSL *client_ssl,
                          const char *method, const char *full_url,
                          const char *headers_raw, const uint8_t *body, size_t body_len);

/* Handle HTTPS CONNECT over MITM CA + HTTP relay backend */
int fm_relay_https_mitm(fm_runtime_t *rt, fm_sock_t client,
                        const char *target_host, uint16_t target_port);

/* WebSocket framing helpers */
int fm_ws_send_frame(fm_tls_conn_t *c, uint8_t opcode, const uint8_t *payload, size_t len);
int fm_ws_recv_frame(fm_tls_conn_t *c, uint8_t *opcode_out, uint8_t **payload_out,
                     size_t *len_out, int timeout_ms);

/* Local proxy server entry point */
int fm_proxy_run(fm_runtime_t *rt);

#endif /* FRONTMUX_TUNNEL_H */
