#ifndef WM_CJSON_H
#define WM_CJSON_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    cJSON_Invalid = 0,
    cJSON_False   = 1 << 0,
    cJSON_True    = 1 << 1,
    cJSON_NULL    = 1 << 2,
    cJSON_Number  = 1 << 3,
    cJSON_String  = 1 << 4,
    cJSON_Array   = 1 << 5,
    cJSON_Object  = 1 << 6
} cJSON_Type;

typedef struct cJSON {
    struct cJSON *next;
    struct cJSON *prev;
    struct cJSON *child;
    int           type;
    char         *valuestring;
    int           valueint;
    double        valuedouble;
    char         *string;
} cJSON;

cJSON *cJSON_Parse(const char *value);
void   cJSON_Delete(cJSON *item);
char  *cJSON_PrintUnformatted(const cJSON *item);

cJSON *cJSON_CreateNull(void);
cJSON *cJSON_CreateBool(bool boolean);
cJSON *cJSON_CreateNumber(double num);
cJSON *cJSON_CreateString(const char *string);
cJSON *cJSON_CreateArray(void);
cJSON *cJSON_CreateObject(void);

bool   cJSON_AddItemToArray(cJSON *array, cJSON *item);
bool   cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item);
cJSON *cJSON_AddStringToObject(cJSON *object, const char *name, const char *string);
cJSON *cJSON_AddNumberToObject(cJSON *object, const char *name, double number);
cJSON *cJSON_AddBoolToObject(cJSON *object, const char *name, bool boolean);

int    cJSON_GetArraySize(const cJSON *array);
cJSON *cJSON_GetArrayItem(const cJSON *array, int index);
cJSON *cJSON_GetObjectItemCaseSensitive(const cJSON *object, const char *string);

bool   cJSON_IsBool(const cJSON *item);
bool   cJSON_IsTrue(const cJSON *item);
bool   cJSON_IsNull(const cJSON *item);
bool   cJSON_IsNumber(const cJSON *item);
bool   cJSON_IsString(const cJSON *item);
bool   cJSON_IsArray(const cJSON *item);
bool   cJSON_IsObject(const cJSON *item);

#ifdef __cplusplus
}
#endif

#endif /* WM_CJSON_H */
