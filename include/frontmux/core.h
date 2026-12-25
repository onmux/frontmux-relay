#ifndef FRONTMUX_CORE_H
#define FRONTMUX_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define FM_VERSION "2.0.0"
#define FM_REPO_URL "https://github.com/onmux/frontmux-relay"
#define FM_MAX_URL_LEN 512
#define FM_MAX_HOST_LEN 256
#define FM_MAX_KEY_LEN 256
#define FM_MAX_LIST_ITEMS 64
#define FM_MAX_CUSTOM_RELAYS 32

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
typedef SOCKET fm_sock_t;
#  define FM_INVALID_SOCK INVALID_SOCKET
#  define FM_POLL WSAPoll
typedef ULONG fm_nfds_t;
typedef CRITICAL_SECTION fm_mutex_t;
#  define fm_mutex_init(m) InitializeCriticalSection(m)
#  define fm_mutex_lock(m) EnterCriticalSection(m)
#  define fm_mutex_unlock(m) LeaveCriticalSection(m)
#  define fm_mutex_destroy(m) DeleteCriticalSection(m)
#else
#  include <arpa/inet.h>
#  include <netdb.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <poll.h>
#  include <pthread.h>
#  include <sys/socket.h>
#  include <sys/types.h>
#  include <unistd.h>
typedef int fm_sock_t;
#  define FM_INVALID_SOCK (-1)
#  define FM_POLL poll
typedef nfds_t fm_nfds_t;
typedef pthread_mutex_t fm_mutex_t;
#  define fm_mutex_init(m) pthread_mutex_init(m, NULL)
#  define fm_mutex_lock(m) pthread_mutex_lock(m)
#  define fm_mutex_unlock(m) pthread_mutex_unlock(m)
#  define fm_mutex_destroy(m) pthread_mutex_destroy(m)
#endif

typedef enum {
    FM_LOG_ERROR = 0,
    FM_LOG_WARN  = 1,
    FM_LOG_INFO  = 2,
    FM_LOG_DEBUG = 3,
    FM_LOG_TRACE = 4
} fm_log_level_t;

void fm_log_set_level(fm_log_level_t lvl);
fm_log_level_t fm_log_get_level(void);
fm_log_level_t fm_log_parse_level(const char *s);
const char *fm_log_level_name(fm_log_level_t lvl);
void fm_log_msg(fm_log_level_t lvl, const char *tag, const char *fmt, ...);

#define FM_LOGE(tag, ...) fm_log_msg(FM_LOG_ERROR, tag, __VA_ARGS__)
#define FM_LOGW(tag, ...) fm_log_msg(FM_LOG_WARN,  tag, __VA_ARGS__)
#define FM_LOGI(tag, ...) fm_log_msg(FM_LOG_INFO,  tag, __VA_ARGS__)
#define FM_LOGD(tag, ...) fm_log_msg(FM_LOG_DEBUG, tag, __VA_ARGS__)
#define FM_LOGT(tag, ...) fm_log_msg(FM_LOG_TRACE, tag, __VA_ARGS__)

uint64_t fm_now_ms(void);
void fm_sleep_ms(uint32_t ms);
void fm_str_copy(char *dst, size_t dst_sz, const char *src);
void fm_str_trim(char *s);
void fm_str_lower(char *s);
bool fm_str_ieq(const char *a, const char *b);
bool fm_str_starts_with_ci(const char *s, const char *prefix);

char *fm_base64_encode(const uint8_t *src, size_t len, size_t *out_len);
uint8_t *fm_base64_decode(const char *src, size_t len, size_t *out_len);
void fm_random_bytes(uint8_t *out, size_t len);
uint32_t fm_rand_range(uint32_t min_v, uint32_t max_v);

int fm_parse_url(const char *url, bool *is_https, char *host, size_t host_sz,
                 uint16_t *port, char *path, size_t path_sz);

char *fm_read_file_alloc(const char *path, size_t *out_len);
bool fm_write_file_all(const char *path, const void *data, size_t len);
bool fm_file_exists(const char *path);
bool fm_mkdir_p(const char *path);

#endif /* FRONTMUX_CORE_H */
