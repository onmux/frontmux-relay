#include "cJSON.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *wm_strdup(const char *s) {
    if (s == NULL) return NULL;
    size_t len = strlen(s);
    char *copy = malloc(len + 1);
    if (copy != NULL) memcpy(copy, s, len + 1);
    return copy;
}

static cJSON *cJSON_New_Item(void) {
    return calloc(1, sizeof(cJSON));
}

void cJSON_Delete(cJSON *item) {
    while (item != NULL) {
        cJSON *next = item->next;
        if (item->child != NULL) cJSON_Delete(item->child);
        if (item->valuestring != NULL) free(item->valuestring);
        if (item->string != NULL) free(item->string);
        free(item);
        item = next;
    }
}

/* ---- Parser ---- */
static const char *skip_ws(const char *p) {
    while (p != NULL && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) {
        p++;
    }
    return p;
}

static const char *parse_value(cJSON *item, const char *p);

static const char *parse_string_raw(const char *p, char **out) {
    if (*p != '\"') return NULL;
    p++;
    size_t cap = 64;
    size_t len = 0;
    char *buf = malloc(cap);
    if (buf == NULL) return NULL;

    while (*p != '\0' && *p != '\"') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20) {
            free(buf);
            return NULL;
        }
        if (c == '\\') {
            p++;
            switch (*p) {
                case '\"': c = '\"'; break;
                case '\\': c = '\\'; break;
                case '/':  c = '/';  break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                case 'u': {
                    unsigned int cp = 0;
                    for (int i = 0; i < 4; i++) {
                        p++;
                        if (!isxdigit((unsigned char)*p)) { free(buf); return NULL; }
                        cp <<= 4;
                        if (*p >= '0' && *p <= '9') cp |= (unsigned int)(*p - '0');
                        else if (*p >= 'a' && *p <= 'f') cp |= (unsigned int)(*p - 'a' + 10);
                        else cp |= (unsigned int)(*p - 'A' + 10);
                    }
                    c = (unsigned char)(cp & 0xFF);
                    break;
                }
                default:
                    free(buf);
                    return NULL;
            }
        }
        if (len + 2 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (nb == NULL) { free(buf); return NULL; }
            buf = nb;
        }
        buf[len++] = (char)c;
        p++;
    }
    if (*p != '\"') {
        free(buf);
        return NULL;
    }
    buf[len] = '\0';
    *out = buf;
    return p + 1;
}

static const char *parse_number(cJSON *item, const char *p) {
    char *end = NULL;
    double d = strtod(p, &end);
    if (end == p) return NULL;
    item->type = cJSON_Number;
    item->valuedouble = d;
    if (d >= (double)(-2147483647 - 1) && d <= 2147483647.0) {
        item->valueint = (int)d;
    }
    return end;
}

static const char *parse_array(cJSON *item, const char *p) {
    p = skip_ws(p + 1);
    item->type = cJSON_Array;
    if (*p == ']') return p + 1;

    cJSON *head = NULL;
    cJSON *tail = NULL;
    while (*p != '\0') {
        cJSON *elem = cJSON_New_Item();
        if (elem == NULL) return NULL;
        p = skip_ws(parse_value(elem, skip_ws(p)));
        if (p == NULL) { cJSON_Delete(elem); return NULL; }
        if (head == NULL) {
            head = tail = elem;
        } else {
            tail->next = elem;
            elem->prev = tail;
            tail = elem;
        }
        if (*p == ',') {
            p = skip_ws(p + 1);
        } else if (*p == ']') {
            item->child = head;
            return p + 1;
        } else {
            item->child = head;
            return NULL;
        }
    }
    item->child = head;
    return NULL;
}

static const char *parse_object(cJSON *item, const char *p) {
    p = skip_ws(p + 1);
    item->type = cJSON_Object;
    if (*p == '}') return p + 1;

    cJSON *head = NULL;
    cJSON *tail = NULL;
    while (*p != '\0') {
        char *key = NULL;
        p = parse_string_raw(skip_ws(p), &key);
        if (p == NULL) return NULL;
        p = skip_ws(p);
        if (*p != ':') { free(key); return NULL; }
        p = skip_ws(p + 1);

        cJSON *val = cJSON_New_Item();
        if (val == NULL) { free(key); return NULL; }
        val->string = key;
        p = parse_value(val, p);
        if (p == NULL) { cJSON_Delete(val); return NULL; }
        p = skip_ws(p);

        if (head == NULL) {
            head = tail = val;
        } else {
            tail->next = val;
            val->prev = tail;
            tail = val;
        }
        if (*p == ',') {
            p = skip_ws(p + 1);
        } else if (*p == '}') {
            item->child = head;
            return p + 1;
        } else {
            item->child = head;
            return NULL;
        }
    }
    item->child = head;
    return NULL;
}

static const char *parse_value(cJSON *item, const char *p) {
    if (p == NULL) return NULL;
    p = skip_ws(p);
    if (strncmp(p, "null", 4) == 0) { item->type = cJSON_NULL; return p + 4; }
    if (strncmp(p, "false", 5) == 0) { item->type = cJSON_False; return p + 5; }
    if (strncmp(p, "true", 4) == 0) { item->type = cJSON_True; item->valueint = 1; return p + 4; }
    if (*p == '\"') {
        item->type = cJSON_String;
        return parse_string_raw(p, &item->valuestring);
    }
    if (*p == '-' || (*p >= '0' && *p <= '9')) return parse_number(item, p);
    if (*p == '[') return parse_array(item, p);
    if (*p == '{') return parse_object(item, p);
    return NULL;
}

cJSON *cJSON_Parse(const char *value) {
    if (value == NULL) return NULL;
    cJSON *root = cJSON_New_Item();
    if (root == NULL) return NULL;
    const char *end = parse_value(root, value);
    if (end == NULL) {
        cJSON_Delete(root);
        return NULL;
    }
    return root;
}

/* ---- Serializer ---- */
typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} strbuf_t;

static bool sb_append(strbuf_t *sb, const char *s, size_t n) {
    if (sb->len + n + 1 > sb->cap) {
        size_t ncap = sb->cap == 0 ? 128 : sb->cap * 2;
        while (ncap < sb->len + n + 1) ncap *= 2;
        char *nb = realloc(sb->buf, ncap);
        if (nb == NULL) return false;
        sb->buf = nb;
        sb->cap = ncap;
    }
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
    return true;
}

static bool sb_append_cstr(strbuf_t *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static bool sb_append_json_str(strbuf_t *sb, const char *s) {
    if (!sb_append(sb, "\"", 1)) return false;
    for (const char *p = s ? s : ""; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
            case '\"': if (!sb_append_cstr(sb, "\\\"")) return false; break;
            case '\\': if (!sb_append_cstr(sb, "\\\\")) return false; break;
            case '\b': if (!sb_append_cstr(sb, "\\b")) return false; break;
            case '\f': if (!sb_append_cstr(sb, "\\f")) return false; break;
            case '\n': if (!sb_append_cstr(sb, "\\n")) return false; break;
            case '\r': if (!sb_append_cstr(sb, "\\r")) return false; break;
            case '\t': if (!sb_append_cstr(sb, "\\t")) return false; break;
            default:
                if (c < 0x20) {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                    if (!sb_append_cstr(sb, esc)) return false;
                } else {
                    if (!sb_append(sb, (const char *)&c, 1)) return false;
                }
                break;
        }
    }
    return sb_append(sb, "\"", 1);
}

static bool print_value(const cJSON *item, strbuf_t *sb) {
    if (item == NULL) return false;
    switch (item->type & 0xFF) {
        case cJSON_NULL:  return sb_append_cstr(sb, "null");
        case cJSON_False: return sb_append_cstr(sb, "false");
        case cJSON_True:  return sb_append_cstr(sb, "true");
        case cJSON_Number: {
            char num[64];
            double d = item->valuedouble;
            if (isnan(d) || isinf(d)) return sb_append_cstr(sb, "null");
            if (fabs(d - (double)(long long)d) < 1e-12 && fabs(d) < 1e15) {
                snprintf(num, sizeof(num), "%lld", (long long)d);
            } else {
                snprintf(num, sizeof(num), "%.15g", d);
            }
            return sb_append_cstr(sb, num);
        }
        case cJSON_String:
            return sb_append_json_str(sb, item->valuestring);
        case cJSON_Array: {
            if (!sb_append(sb, "[", 1)) return false;
            for (const cJSON *c = item->child; c != NULL; c = c->next) {
                if (c != item->child && !sb_append(sb, ",", 1)) return false;
                if (!print_value(c, sb)) return false;
            }
            return sb_append(sb, "]", 1);
        }
        case cJSON_Object: {
            if (!sb_append(sb, "{", 1)) return false;
            for (const cJSON *c = item->child; c != NULL; c = c->next) {
                if (c != item->child && !sb_append(sb, ",", 1)) return false;
                if (!sb_append_json_str(sb, c->string)) return false;
                if (!sb_append(sb, ":", 1)) return false;
                if (!print_value(c, sb)) return false;
            }
            return sb_append(sb, "}", 1);
        }
        default:
            return false;
    }
}

char *cJSON_PrintUnformatted(const cJSON *item) {
    strbuf_t sb = { NULL, 0, 0 };
    if (!print_value(item, &sb)) {
        free(sb.buf);
        return NULL;
    }
    return sb.buf;
}

/* ---- Builders & Accessors ---- */
cJSON *cJSON_CreateNull(void) {
    cJSON *it = cJSON_New_Item();
    if (it != NULL) it->type = cJSON_NULL;
    return it;
}

cJSON *cJSON_CreateBool(bool boolean) {
    cJSON *it = cJSON_New_Item();
    if (it != NULL) {
        it->type = boolean ? cJSON_True : cJSON_False;
        it->valueint = boolean ? 1 : 0;
    }
    return it;
}

cJSON *cJSON_CreateNumber(double num) {
    cJSON *it = cJSON_New_Item();
    if (it != NULL) {
        it->type = cJSON_Number;
        it->valuedouble = num;
        it->valueint = (int)num;
    }
    return it;
}

cJSON *cJSON_CreateString(const char *string) {
    cJSON *it = cJSON_New_Item();
    if (it != NULL) {
        it->type = cJSON_String;
        it->valuestring = wm_strdup(string ? string : "");
        if (it->valuestring == NULL) { free(it); return NULL; }
    }
    return it;
}

cJSON *cJSON_CreateArray(void) {
    cJSON *it = cJSON_New_Item();
    if (it != NULL) it->type = cJSON_Array;
    return it;
}

cJSON *cJSON_CreateObject(void) {
    cJSON *it = cJSON_New_Item();
    if (it != NULL) it->type = cJSON_Object;
    return it;
}

static bool add_item(cJSON *parent, cJSON *item) {
    if (parent == NULL || item == NULL) return false;
    if (parent->child == NULL) {
        parent->child = item;
    } else {
        cJSON *tail = parent->child;
        while (tail->next != NULL) tail = tail->next;
        tail->next = item;
        item->prev = tail;
    }
    return true;
}

bool cJSON_AddItemToArray(cJSON *array, cJSON *item) {
    return add_item(array, item);
}

bool cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item) {
    if (object == NULL || string == NULL || item == NULL) return false;
    if (item->string != NULL) free(item->string);
    item->string = wm_strdup(string);
    if (item->string == NULL) return false;
    return add_item(object, item);
}

cJSON *cJSON_AddStringToObject(cJSON *object, const char *name, const char *string) {
    cJSON *it = cJSON_CreateString(string);
    if (!cJSON_AddItemToObject(object, name, it)) { cJSON_Delete(it); return NULL; }
    return it;
}

cJSON *cJSON_AddNumberToObject(cJSON *object, const char *name, double number) {
    cJSON *it = cJSON_CreateNumber(number);
    if (!cJSON_AddItemToObject(object, name, it)) { cJSON_Delete(it); return NULL; }
    return it;
}

cJSON *cJSON_AddBoolToObject(cJSON *object, const char *name, bool boolean) {
    cJSON *it = cJSON_CreateBool(boolean);
    if (!cJSON_AddItemToObject(object, name, it)) { cJSON_Delete(it); return NULL; }
    return it;
}

int cJSON_GetArraySize(const cJSON *array) {
    int n = 0;
    if (array == NULL) return 0;
    for (const cJSON *c = array->child; c != NULL; c = c->next) n++;
    return n;
}

cJSON *cJSON_GetArrayItem(const cJSON *array, int index) {
    if (array == NULL || index < 0) return NULL;
    cJSON *c = array->child;
    for (int i = 0; c != NULL && i < index; i++) c = c->next;
    return c;
}

cJSON *cJSON_GetObjectItemCaseSensitive(const cJSON *object, const char *string) {
    if (object == NULL || string == NULL) return NULL;
    for (cJSON *c = object->child; c != NULL; c = c->next) {
        if (c->string != NULL && strcmp(c->string, string) == 0) return c;
    }
    return NULL;
}

bool cJSON_IsBool(const cJSON *item)   { return item != NULL && (item->type == cJSON_True || item->type == cJSON_False); }
bool cJSON_IsTrue(const cJSON *item)   { return item != NULL && item->type == cJSON_True; }
bool cJSON_IsNull(const cJSON *item)   { return item != NULL && item->type == cJSON_NULL; }
bool cJSON_IsNumber(const cJSON *item) { return item != NULL && item->type == cJSON_Number; }
bool cJSON_IsString(const cJSON *item) { return item != NULL && item->type == cJSON_String && item->valuestring != NULL; }
bool cJSON_IsArray(const cJSON *item)  { return item != NULL && item->type == cJSON_Array; }
bool cJSON_IsObject(const cJSON *item) { return item != NULL && item->type == cJSON_Object; }
