#define _POSIX_C_SOURCE 200809L
#include "frontmux/core.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#  include <direct.h>
#  include <bcrypt.h>
#else
#  include <fcntl.h>
#endif

static fm_log_level_t g_log_level = FM_LOG_INFO;

void fm_log_set_level(fm_log_level_t lvl) { g_log_level = lvl; }
fm_log_level_t fm_log_get_level(void) { return g_log_level; }

fm_log_level_t fm_log_parse_level(const char *s) {
    if (!s || !s[0]) return FM_LOG_INFO;
    if (fm_str_ieq(s, "error")) return FM_LOG_ERROR;
    if (fm_str_ieq(s, "warn") || fm_str_ieq(s, "warning")) return FM_LOG_WARN;
    if (fm_str_ieq(s, "info") || fm_str_ieq(s, "human")) return FM_LOG_INFO;
    if (fm_str_ieq(s, "debug")) return FM_LOG_DEBUG;
    if (fm_str_ieq(s, "trace")) return FM_LOG_TRACE;
    return FM_LOG_INFO;
}

const char *fm_log_level_name(fm_log_level_t lvl) {
    switch (lvl) {
        case FM_LOG_ERROR: return "error";
        case FM_LOG_WARN:  return "warn";
        case FM_LOG_INFO:  return "info";
        case FM_LOG_DEBUG: return "debug";
        case FM_LOG_TRACE: return "trace";
    }
    return "info";
}

void fm_log_msg(fm_log_level_t lvl, const char *tag, const char *fmt, ...) {
    if (lvl > g_log_level) return;
    const char *label = "INF";
    switch (lvl) {
        case FM_LOG_ERROR: label = "ERR"; break;
        case FM_LOG_WARN:  label = "WRN"; break;
        case FM_LOG_INFO:  label = "INF"; break;
        case FM_LOG_DEBUG: label = "DBG"; break;
        case FM_LOG_TRACE: label = "TRC"; break;
    }
    char ts[64];
#ifdef _WIN32
    SYSTEMTIME st;
    GetSystemTime(&st);
    snprintf(ts, sizeof(ts), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
             (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
             (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
             (unsigned)st.wMilliseconds);
#else
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct tm gmt;
    gmtime_r(&now.tv_sec, &gmt);
    snprintf(ts, sizeof(ts), "%04d-%02d-%02dT%02d:%02d:%02d.%03uZ",
             gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec,
             (unsigned)((now.tv_nsec / 1000000L) % 1000L));
#endif
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    const char *comp = (tag && tag[0]) ? tag : "app";
    if (buf[0] == '[') {
        fprintf(stderr, "%s | %s | %s | %s\n", ts, label, comp, buf);
    } else {
        const char *state = (lvl == FM_LOG_ERROR) ? "ERR" :
                            (lvl == FM_LOG_WARN)  ? "DEGRADED" : "UP";
        fprintf(stderr, "%s | %s | %s | [relay|%s] %s\n", ts, label, comp, state, buf);
    }
    fflush(stderr);
}

uint64_t fm_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

void fm_sleep_ms(uint32_t ms) {
    if (ms == 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

void fm_str_copy(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= dst_sz) n = dst_sz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void fm_str_trim(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    size_t start = 0;
    while (start < len && isspace((unsigned char)s[start])) start++;
    while (len > start && isspace((unsigned char)s[len - 1])) len--;
    if (start > 0) memmove(s, s + start, len - start);
    s[len - start] = '\0';
}

void fm_str_lower(char *s) {
    if (!s) return;
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

bool fm_str_ieq(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++; b++;
    }
    return *a == *b;
}

bool fm_str_starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (!*s) return false;
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return false;
        s++; prefix++;
    }
    return true;
}

static const char B64_ENC[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *fm_base64_encode(const uint8_t *src, size_t len, size_t *out_len) {
    size_t elen = ((len + 2) / 3) * 4;
    char *out = malloc(elen + 1);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    while (i < len) {
        uint32_t a = src[i++];
        uint32_t b = (i < len) ? src[i++] : 0;
        uint32_t c = (i < len) ? src[i++] : 0;
        uint32_t t = (a << 16) | (b << 8) | c;
        out[j++] = B64_ENC[(t >> 18) & 0x3F];
        out[j++] = B64_ENC[(t >> 12) & 0x3F];
        out[j++] = (i > len + 1) ? '=' : B64_ENC[(t >> 6) & 0x3F];
        out[j++] = (i > len)     ? '=' : B64_ENC[t & 0x3F];
    }
    if (len % 3 == 1) {
        out[elen - 1] = '=';
        out[elen - 2] = '=';
    } else if (len % 3 == 2) {
        out[elen - 1] = '=';
    }
    out[elen] = '\0';
    if (out_len) *out_len = elen;
    return out;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

uint8_t *fm_base64_decode(const char *src, size_t len, size_t *out_len) {
    uint8_t *out = malloc((len * 3) / 4 + 4);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    int vals[4];
    int vcnt = 0;
    while (i < len) {
        unsigned char c = (unsigned char)src[i++];
        if (c == '=') {
            vals[vcnt++] = -2;
        } else {
            int v = b64_val(c);
            if (v < 0) continue;
            vals[vcnt++] = v;
        }
        if (vcnt == 4) {
            if (vals[0] >= 0 && vals[1] >= 0) {
                out[j++] = (uint8_t)((vals[0] << 2) | (vals[1] >> 4));
                if (vals[2] >= 0) {
                    out[j++] = (uint8_t)(((vals[1] & 0x0F) << 4) | (vals[2] >> 2));
                    if (vals[3] >= 0) {
                        out[j++] = (uint8_t)(((vals[2] & 0x03) << 6) | vals[3]);
                    }
                }
            }
            vcnt = 0;
        }
    }
    if (out_len) *out_len = j;
    return out;
}

void fm_random_bytes(uint8_t *out, size_t len) {
    if (!out || len == 0) return;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) return;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < len) {
            ssize_t r = read(fd, out + got, len - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == len) return;
    }
#endif
    uint64_t seed = fm_now_ms() ^ ((uint64_t)(uintptr_t)out);
    for (size_t i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = (uint8_t)(seed >> 33);
    }
}

uint32_t fm_rand_range(uint32_t min_v, uint32_t max_v) {
    if (min_v >= max_v) return min_v;
    uint32_t r = 0;
    fm_random_bytes((uint8_t *)&r, sizeof(r));
    return min_v + (r % (max_v - min_v + 1U));
}

int fm_parse_url(const char *url, bool *is_https, char *host, size_t host_sz,
                 uint16_t *port, char *path, size_t path_sz) {
    if (!url || !url[0]) return -1;
    const char *p = url;
    bool tls = true;
    if (fm_str_starts_with_ci(p, "https://") || fm_str_starts_with_ci(p, "wss://")) {
        tls = true;
        p = strchr(p, ':') + 3;
    } else if (fm_str_starts_with_ci(p, "http://") || fm_str_starts_with_ci(p, "ws://")) {
        tls = false;
        p = strchr(p, ':') + 3;
    }
    const char *slash = strchr(p, '/');
    const char *q = strchr(p, '?');
    const char *end_auth = slash;
    if (q && (!end_auth || q < end_auth)) end_auth = q;
    size_t alen = end_auth ? (size_t)(end_auth - p) : strlen(p);
    if (alen == 0 || alen >= host_sz) return -1;

    char auth[FM_MAX_HOST_LEN];
    fm_str_copy(auth, sizeof(auth), p);
    if (alen < sizeof(auth)) auth[alen] = '\0';

    uint16_t prt = tls ? 443 : 80;
    if (auth[0] == '[') {
        char *rb = strchr(auth, ']');
        if (!rb) return -1;
        *rb = '\0';
        fm_str_copy(host, host_sz, auth + 1);
        if (rb[1] == ':') prt = (uint16_t)atoi(rb + 2);
    } else {
        char *col = strrchr(auth, ':');
        if (col) {
            *col = '\0';
            prt = (uint16_t)atoi(col + 1);
        }
        fm_str_copy(host, host_sz, auth);
    }
    if (is_https) *is_https = tls;
    if (port) *port = prt > 0 ? prt : (tls ? 443 : 80);
    if (path && path_sz > 0) {
        if (end_auth && *end_auth == '/') fm_str_copy(path, path_sz, end_auth);
        else if (end_auth && *end_auth == '?') snprintf(path, path_sz, "/%s", end_auth);
        else fm_str_copy(path, path_sz, "/");
    }
    return 0;
}

char *fm_read_file_alloc(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

bool fm_write_file_all(const char *path, const void *data, size_t len) {
    if (!path || !path[0]) return false;
    char tmp[FM_MAX_URL_LEN];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) {
        /* Fallback to direct write if temp file cannot be created */
        f = fopen(path, "wb");
        if (!f) return false;
        size_t w = fwrite(data, 1, len, f);
        int ok = (w == len && fflush(f) == 0);
        if (fclose(f) != 0) ok = 0;
        return ok != 0;
    }
    size_t w = fwrite(data, 1, len, f);
    int ok = (w == len && fflush(f) == 0);
    if (fclose(f) != 0) ok = 0;
    if (!ok) {
        remove(tmp);
        return false;
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        remove(tmp);
        return false;
    }
    return true;
#else
    if (rename(tmp, path) != 0) {
        remove(tmp);
        return false;
    }
    return true;
#endif
}

bool fm_file_exists(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0;
}

bool fm_mkdir_p(const char *path) {
    if (!path || !path[0]) return false;
    char tmp[FM_MAX_URL_LEN];
    fm_str_copy(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    for (size_t i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\' || tmp[i] == '\0') {
            char ch = tmp[i];
            if (i == 0) continue;
            if (ch == '\\' && i == 2 && tmp[1] == ':') continue;
            tmp[i] = '\0';
#ifdef _WIN32
            if (_mkdir(tmp) != 0 && errno != EEXIST) {
                /* ignore if drive root */
            }
#else
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                /* continue to verify final stat */
            }
#endif
            tmp[i] = ch;
        }
    }
    return fm_file_exists(path);
}
