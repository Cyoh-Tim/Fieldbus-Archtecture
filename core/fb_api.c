#define _GNU_SOURCE

#include "fb_api.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <cJSON.h>

#include "adapter_registry.h"
#include "config_loader.h"
#include "logger.h"
#include "protocol_adapter.h"

#define FB_MAX_POINTS 256
#define FB_WIRE_CAP 1024
#define FB_PATH_MAX 4096
#define FB_WAIT_FDS_MAX 32
/* fb_run(stop_flag) 이벤트 모드에서 stop_flag 를 확인하는 최대 간격 */
#define FB_RUN_STOP_CHECK_MS 100

typedef enum {
    FB_KIND_BOOL = 0,
    FB_KIND_U8,
    FB_KIND_I8,
    FB_KIND_U16,
    FB_KIND_I16,
    FB_KIND_U32,
    FB_KIND_I32,
    FB_KIND_U64,
    FB_KIND_I64,
    FB_KIND_F32,
    FB_KIND_F64,
    FB_KIND_STRING,
    FB_KIND_BYTES,
    FB_KIND_BCD16,
    FB_KIND_BCD32
} fb_kind_t;

typedef struct {
    char name[FB_POINT_NAME_MAX];
    char data_type[FB_POINT_TYPE_MAX];
    fb_access_t access;
    fb_kind_t kind;
    int scaled;
    size_t native_size;
} fb_point_meta_t;

typedef struct {
    daemon_config_t cfg;
    protocol_adapter_t *adapter;
    fb_point_meta_t points[FB_MAX_POINTS];
    int point_count;
} fb_session_t;

struct fb_runtime {
    pthread_mutex_t mu;
    fb_session_t session;
    uint32_t generation;
    int have_session;
    _Atomic int thread_on;
    pthread_t thread;
    _Atomic int thread_stop; /* 사이클 스레드가 락 없이 읽음 */
    int wake_fd[2]; /* 이벤트 대기 중인 사이클 스레드 깨우기 (stop/reload) */
    /* reload 동안 사이클 스레드를 poll() 밖에 붙잡아 둔다. poll() 중인 fd 는
     * close 해도 커널이 소켓을 놓지 않아 같은 포트 재bind 가 실패하기 때문. */
    pthread_cond_t cv;
    int in_wait; /* 사이클 스레드가 어댑터 fd 로 poll() 중 */
    int paused;  /* reload 진행 중 — 새 대기 진입 금지 */
    /* 공정한 FIFO 잠금 (A20261228-5): 앱과 사이클 스레드가 순서대로 진입하여 상호 기아 방지 */
    pthread_mutex_t tm;
    pthread_cond_t tcv;
    uint64_t t_next;
    uint64_t t_serving;
    char last_error[FB_ERROR_MSG_MAX];
    char config_path[FB_PATH_MAX];
    /* 사이클 루프가 누적. fb_health 가 reserved[] 로 복사한다. */
    uint32_t max_elapsed_us;
    uint32_t max_wake_us;
    uint32_t max_delay_us;
    uint64_t sum_elapsed_us;
    uint64_t sum_wake_us;
    uint64_t cycle_samples;
    uint32_t overrun_count;
    /* 지터 요약은 사이클 스레드만 갱신한다. 1초 창. */
    struct timespec jitter_window_start;
    int jitter_window_on;
    uint32_t jitter_window_count;
    int64_t jitter_window_max_dev;
    int jitter_window_warn_us;
    /* tests/test_fb_api.c 전용. 측정된 기상 지연에 더한다. */
    uint32_t test_extra_wake_us;
};

static void rt_lock(fb_runtime_t *rt)
{
    pthread_mutex_lock(&rt->tm);
    uint64_t my = rt->t_next++;
    while (my != rt->t_serving) {
        pthread_cond_wait(&rt->tcv, &rt->tm);
    }
    pthread_mutex_unlock(&rt->tm);
    pthread_mutex_lock(&rt->mu);
}

static void rt_unlock(fb_runtime_t *rt)
{
    pthread_mutex_unlock(&rt->mu);
    pthread_mutex_lock(&rt->tm);
    rt->t_serving++;
    if (rt->t_serving != rt->t_next) {
        pthread_cond_broadcast(&rt->tcv);
    }
    pthread_mutex_unlock(&rt->tm);
}

static int eqi(const char *a, const char *b)
{
    if (!a || !b) {
        return 0;
    }
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (unsigned char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (unsigned char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void set_err(char *buf, size_t buflen, const char *msg)
{
    if (!buf || buflen == 0) {
        return;
    }
    snprintf(buf, buflen, "%s", msg ? msg : "");
}

static void rt_set_err(fb_runtime_t *rt, const char *msg)
{
    if (rt) {
        set_err(rt->last_error, sizeof(rt->last_error), msg);
    }
}

static int map_errno(int rc)
{
    if (rc >= 0) {
        return FB_OK;
    }
    switch (rc) {
    case -ENOENT:
        return FB_ERR_NOENT;
    case -EINVAL:
        return FB_ERR_INVAL;
    case -ENOMEM:
        return FB_ERR_NOMEM;
    case -ENOSPC:
    case -ENOBUFS:
        return FB_ERR_NOSPC;
    case -EPERM:
    case -EACCES:
        return FB_ERR_PERM;
    case -ENOSYS:
    case -ENOTSUP:
        return FB_ERR_UNSUPPORTED;
    case -EBUSY:
        return FB_ERR_BUSY;
    default:
        return FB_ERR_IO;
    }
}

static fb_kind_t parse_kind(const char *s)
{
    if (!s || !s[0]) {
        return FB_KIND_U16;
    }
    if (eqi(s, "uint8") || eqi(s, "u8") || eqi(s, "byte")) {
        return FB_KIND_U8;
    }
    if (eqi(s, "int8") || eqi(s, "i8") || eqi(s, "sbyte")) {
        return FB_KIND_I8;
    }
    if (eqi(s, "uint16") || eqi(s, "u16") || eqi(s, "word") ||
        eqi(s, "ushort")) {
        return FB_KIND_U16;
    }
    if (eqi(s, "int16") || eqi(s, "i16") || eqi(s, "short")) {
        return FB_KIND_I16;
    }
    if (eqi(s, "uint32") || eqi(s, "u32") || eqi(s, "dword") ||
        eqi(s, "uint")) {
        return FB_KIND_U32;
    }
    if (eqi(s, "int32") || eqi(s, "i32") || eqi(s, "int") || eqi(s, "long")) {
        return FB_KIND_I32;
    }
    if (eqi(s, "uint64") || eqi(s, "u64") || eqi(s, "qword")) {
        return FB_KIND_U64;
    }
    if (eqi(s, "int64") || eqi(s, "i64")) {
        return FB_KIND_I64;
    }
    if (eqi(s, "float32") || eqi(s, "float") || eqi(s, "real") ||
        eqi(s, "single")) {
        return FB_KIND_F32;
    }
    if (eqi(s, "float64") || eqi(s, "double")) {
        return FB_KIND_F64;
    }
    if (eqi(s, "bool") || eqi(s, "boolean") || eqi(s, "bit")) {
        return FB_KIND_BOOL;
    }
    if (eqi(s, "string") || eqi(s, "ascii") || eqi(s, "str")) {
        return FB_KIND_STRING;
    }
    if (eqi(s, "raw") || eqi(s, "bytes") || eqi(s, "blob")) {
        return FB_KIND_BYTES;
    }
    if (eqi(s, "bcd16") || eqi(s, "bcd")) {
        return FB_KIND_BCD16;
    }
    if (eqi(s, "bcd32")) {
        return FB_KIND_BCD32;
    }
    return FB_KIND_U16;
}

static size_t kind_native_size(fb_kind_t k, int length)
{
    switch (k) {
    case FB_KIND_BOOL:
    case FB_KIND_U8:
    case FB_KIND_I8:
        return 1;
    case FB_KIND_U16:
    case FB_KIND_I16:
    case FB_KIND_BCD16:
        return 2;
    case FB_KIND_U32:
    case FB_KIND_I32:
    case FB_KIND_F32:
    case FB_KIND_BCD32:
        return 4;
    case FB_KIND_U64:
    case FB_KIND_I64:
    case FB_KIND_F64:
        return 8;
    case FB_KIND_STRING:
    case FB_KIND_BYTES:
        return length > 0 ? (size_t)length : 0;
    }
    return 0;
}

static fb_type_t native_type_of(const fb_point_meta_t *m)
{
    if (!m) {
        return FB_TYPE_BYTES;
    }
    if (m->kind == FB_KIND_STRING) {
        return FB_TYPE_STRING;
    }
    if (m->kind == FB_KIND_BYTES) {
        return FB_TYPE_BYTES;
    }
    if (m->kind == FB_KIND_BOOL) {
        return FB_TYPE_BOOL;
    }
    if (m->scaled || m->kind == FB_KIND_F32) {
        return FB_TYPE_F32;
    }
    if (m->kind == FB_KIND_F64) {
        return FB_TYPE_F64;
    }
    if (m->kind == FB_KIND_I8 || m->kind == FB_KIND_I16 ||
        m->kind == FB_KIND_I32) {
        return FB_TYPE_I32;
    }
    if (m->kind == FB_KIND_I64) {
        return FB_TYPE_I64;
    }
    if (m->kind == FB_KIND_U64) {
        return FB_TYPE_U64;
    }
    return FB_TYPE_U32;
}

static int app_may_write(fb_access_t a)
{
    return a == FB_ACCESS_PLC_READ || a == FB_ACCESS_READWRITE ||
           a == FB_ACCESS_UNKNOWN;
}

static fb_access_t parse_access(const char *s)
{
    if (!s || !s[0] || eqi(s, "read") || eqi(s, "r")) {
        return FB_ACCESS_PLC_READ;
    }
    if (eqi(s, "write") || eqi(s, "w")) {
        return FB_ACCESS_PLC_WRITE;
    }
    if (eqi(s, "readwrite") || eqi(s, "rw") || eqi(s, "read_write")) {
        return FB_ACCESS_READWRITE;
    }
    return FB_ACCESS_PLC_READ;
}

static const fb_point_meta_t *find_meta(const fb_session_t *s, const char *name)
{
    if (!s || !name) {
        return NULL;
    }
    for (int i = 0; i < s->point_count; i++) {
        if (strcmp(s->points[i].name, name) == 0) {
            return &s->points[i];
        }
    }
    return NULL;
}

static void fill_point_info(const fb_point_meta_t *m, fb_point_info_t *out)
{
    memset(out, 0, sizeof(*out));
    snprintf(out->name, sizeof(out->name), "%s", m->name);
    snprintf(out->data_type, sizeof(out->data_type), "%s", m->data_type);
    out->access = m->access;
    out->native_type = native_type_of(m);
    out->flags = m->scaled ? FB_POINT_F_SCALED : 0;
    out->wire_size = m->scaled && m->kind != FB_KIND_STRING &&
                             m->kind != FB_KIND_BYTES
                         ? 4
                         : m->native_size;
}

static int parse_points_meta(fb_session_t *s, const char *points_json)
{
    s->point_count = 0;
    if (!points_json) {
        return 0;
    }
    cJSON *arr = cJSON_Parse(points_json);
    if (!arr || !cJSON_IsArray(arr)) {
        cJSON_Delete(arr);
        return 0;
    }
    const cJSON *p;
    cJSON_ArrayForEach(p, arr)
    {
        if (!cJSON_IsObject(p) || s->point_count >= FB_MAX_POINTS) {
            continue;
        }
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(p, "name");
        if (!cJSON_IsString(name) || !name->valuestring ||
            !name->valuestring[0]) {
            continue;
        }
        fb_point_meta_t *m = &s->points[s->point_count];
        memset(m, 0, sizeof(*m));
        snprintf(m->name, sizeof(m->name), "%s", name->valuestring);
        const cJSON *access = cJSON_GetObjectItemCaseSensitive(p, "access");
        m->access = parse_access(
            cJSON_IsString(access) ? access->valuestring : NULL);
        const cJSON *dt = cJSON_GetObjectItemCaseSensitive(p, "data_type");
        if (!cJSON_IsString(dt)) {
            dt = cJSON_GetObjectItemCaseSensitive(p, "datatype");
        }
        snprintf(m->data_type, sizeof(m->data_type), "%s",
                 cJSON_IsString(dt) && dt->valuestring ? dt->valuestring
                                                       : "uint16");
        m->kind = parse_kind(m->data_type);
        int length = 0;
        const cJSON *len = cJSON_GetObjectItemCaseSensitive(p, "length");
        if (cJSON_IsNumber(len)) {
            length = len->valueint;
        }
        m->native_size = kind_native_size(m->kind, length);
        double scale = 1.0;
        double offset = 0.0;
        const cJSON *sc = cJSON_GetObjectItemCaseSensitive(p, "scale");
        if (!cJSON_IsNumber(sc)) {
            sc = cJSON_GetObjectItemCaseSensitive(p, "gain");
        }
        if (cJSON_IsNumber(sc)) {
            scale = sc->valuedouble;
        }
        const cJSON *off = cJSON_GetObjectItemCaseSensitive(p, "offset");
        if (cJSON_IsNumber(off)) {
            offset = off->valuedouble;
        }
        m->scaled = (m->kind != FB_KIND_STRING && m->kind != FB_KIND_BYTES &&
                     m->kind != FB_KIND_BOOL) &&
                    (fabs(scale - 1.0) > 1e-12 || fabs(offset) > 1e-12);
        s->point_count++;
    }
    cJSON_Delete(arr);
    return 0;
}

static void session_clear(fb_session_t *s)
{
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
}

static void session_teardown(fb_session_t *s, int do_disconnect)
{
    if (!s) {
        return;
    }
    if (s->adapter) {
        if (do_disconnect && s->adapter->disconnect) {
            s->adapter->disconnect(s->adapter);
        }
        if (s->adapter->destroy) {
            s->adapter->destroy(s->adapter);
        }
        s->adapter = NULL;
    }
    config_free(&s->cfg);
    session_clear(s);
}

static int session_build(const char *path, fb_session_t *s, char *err,
                         size_t errlen)
{
    memset(s, 0, sizeof(*s));
    if (config_load(path, &s->cfg) != 0) {
        set_err(err, errlen, "config_load failed");
        session_clear(s);
        return FB_ERR_CONFIG;
    }
    adapter_ctor_fn ctor = adapter_registry_lookup(s->cfg.protocol);
    if (!ctor) {
        set_err(err, errlen, "unknown protocol");
        config_free(&s->cfg);
        session_clear(s);
        return FB_ERR_CONFIG;
    }
    s->adapter = ctor();
    if (!s->adapter) {
        set_err(err, errlen, "adapter create failed");
        config_free(&s->cfg);
        session_clear(s);
        return FB_ERR_NOMEM;
    }
    if (s->adapter->set_cycle_ms) {
        int cycle_ms = s->cfg.cycle_ms < 1 ? 8 : s->cfg.cycle_ms;
        s->adapter->set_cycle_ms(s->adapter, cycle_ms);
    }
    int rc = s->adapter->init(s->adapter, s->cfg.protocol_params_json,
                              s->cfg.points_json);
    if (rc != 0) {
        set_err(err, errlen, "adapter init failed");
        int mapped = map_errno(rc);
        if (mapped == FB_ERR_INVAL) {
            mapped = FB_ERR_CONFIG;
        }
        session_teardown(s, 0);
        return mapped;
    }
    parse_points_meta(s, s->cfg.points_json);
    return FB_OK;
}

static int session_connect(fb_session_t *s, char *err, size_t errlen)
{
    if (!s || !s->adapter || !s->adapter->connect) {
        set_err(err, errlen, "no adapter");
        return FB_ERR_STATE;
    }
    int rc = s->adapter->connect(s->adapter);
    if (rc != 0) {
        set_err(err, errlen, "adapter connect failed");
        return map_errno(rc) == FB_ERR_INVAL ? FB_ERR_IO : map_errno(rc);
    }
    return FB_OK;
}

static uint32_t be_load_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be_load_uint(const uint8_t *p, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void be_store_uint(uint8_t *p, size_t n, uint64_t v)
{
    for (size_t i = 0; i < n; i++) {
        p[n - 1 - i] = (uint8_t)(v >> (8 * i));
    }
}

static float be_load_f32(const uint8_t *p)
{
    uint32_t u = be_load_u32(p);
    float f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static void be_store_f32(uint8_t *p, float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof(u));
    p[0] = (uint8_t)(u >> 24);
    p[1] = (uint8_t)(u >> 16);
    p[2] = (uint8_t)(u >> 8);
    p[3] = (uint8_t)u;
}

static double be_load_f64(const uint8_t *p)
{
    uint64_t u = be_load_uint(p, 8);
    double d;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static void be_store_f64(uint8_t *p, double d)
{
    uint64_t u;
    memcpy(&u, &d, sizeof(u));
    be_store_uint(p, 8, u);
}

static int64_t sign_extend(uint64_t v, size_t nbytes)
{
    if (nbytes >= 8) {
        return (int64_t)v;
    }
    size_t bits = nbytes * 8;
    uint64_t sign = 1ull << (bits - 1);
    if (v & sign) {
        v |= ~((1ull << bits) - 1);
    }
    return (int64_t)v;
}

static int adapter_read_copy(protocol_adapter_t *a, const char *name,
                             uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    uint8_t scratch[FB_WIRE_CAP];
    point_value_t pv;
    memset(&pv, 0, sizeof(pv));
    pv.data = scratch;
    pv.len = sizeof(scratch);
    int rc = a->read_point(a, name, &pv);
    if (rc != 0) {
        return rc;
    }
    uint8_t *src = pv.data ? pv.data : scratch;
    size_t n = pv.len;
    if (n > dst_cap) {
        n = dst_cap;
    }
    if (n > 0 && src) {
        memcpy(dst, src, n);
    }
    *out_len = n;
    if (pv.data && pv.data != scratch) {
        free(pv.data);
    }
    return 0;
}

static int adapter_write_bytes(protocol_adapter_t *a, const char *name,
                               const uint8_t *data, size_t len)
{
    point_value_t pv;
    pv.data = (uint8_t *)(uintptr_t)data;
    pv.len = len;
    return a->write_point(a, name, &pv);
}

static int is_signed_kind(fb_kind_t k)
{
    return k == FB_KIND_I8 || k == FB_KIND_I16 || k == FB_KIND_I32 ||
           k == FB_KIND_I64;
}

static int is_unsigned_int_kind(fb_kind_t k)
{
    return k == FB_KIND_BOOL || k == FB_KIND_U8 || k == FB_KIND_U16 ||
           k == FB_KIND_U32 || k == FB_KIND_U64 || k == FB_KIND_BCD16 ||
           k == FB_KIND_BCD32;
}

static int is_integer_kind(fb_kind_t k)
{
    return is_signed_kind(k) || is_unsigned_int_kind(k);
}

static int is_integer_type(fb_type_t t)
{
    return t == FB_TYPE_BOOL || t == FB_TYPE_I32 || t == FB_TYPE_U32 ||
           t == FB_TYPE_I64 || t == FB_TYPE_U64;
}

static int decode_numeric(const fb_point_meta_t *m, const uint8_t *raw,
                          size_t n, double *out)
{
    if (!raw || n == 0) {
        *out = 0;
        return FB_OK;
    }
    /* Adapter-applied scale: 4-byte payload is BE float32, any native size. */
    if (m->scaled && n == 4) {
        *out = (double)be_load_f32(raw);
        return FB_OK;
    }
    switch (m->kind) {
    case FB_KIND_BOOL:
        *out = raw[0] ? 1.0 : 0.0;
        return FB_OK;
    case FB_KIND_F32:
        if (n < 4) {
            return FB_ERR_TYPE;
        }
        *out = (double)be_load_f32(raw);
        return FB_OK;
    case FB_KIND_F64:
        if (n < 8) {
            return FB_ERR_TYPE;
        }
        *out = be_load_f64(raw);
        return FB_OK;
    case FB_KIND_STRING:
    case FB_KIND_BYTES:
        return FB_ERR_TYPE;
    default:
        break;
    }
    size_t use = n;
    if (m->native_size > 0 && use > m->native_size) {
        use = m->native_size;
    }
    if (use > 8) {
        use = 8;
    }
    uint64_t u = be_load_uint(raw, use);
    if (is_signed_kind(m->kind)) {
        *out = (double)sign_extend(u, use);
    } else {
        *out = (double)u;
    }
    return FB_OK;
}

static int encode_numeric(const fb_point_meta_t *m, double eng, uint8_t *out,
                          size_t *out_len)
{
    if (m->kind == FB_KIND_STRING || m->kind == FB_KIND_BYTES) {
        return FB_ERR_TYPE;
    }
    if (m->scaled) {
        be_store_f32(out, (float)eng);
        *out_len = 4;
        return FB_OK;
    }
    if (m->kind == FB_KIND_BOOL) {
        out[0] = eng != 0.0 ? 1 : 0;
        *out_len = 1;
        return FB_OK;
    }
    if (m->kind == FB_KIND_F32) {
        be_store_f32(out, (float)eng);
        *out_len = 4;
        return FB_OK;
    }
    if (m->kind == FB_KIND_F64) {
        be_store_f64(out, eng);
        *out_len = 8;
        return FB_OK;
    }
    size_t n = m->native_size ? m->native_size : 2;
    if (n > 8) {
        n = 8;
    }
    if (is_signed_kind(m->kind)) {
        int64_t v;
        if (isnan(eng)) {
            v = 0;
        } else if (eng >= 9223372036854775807.0) {
            v = INT64_MAX;
        } else if (eng <= -9223372036854775808.0) {
            v = INT64_MIN;
        } else {
            v = (int64_t)llround(eng);
        }
        be_store_uint(out, n, (uint64_t)v);
    } else {
        uint64_t v;
        if (isnan(eng) || eng <= 0.0) {
            v = 0;
        } else if (eng >= 18446744073709551615.0) {
            v = UINT64_MAX;
        } else if (eng >= 9223372036854775808.0) {
            v = (uint64_t)round(eng);
        } else {
            v = (uint64_t)llround(eng);
        }
        be_store_uint(out, n, v);
    }
    *out_len = n;
    return FB_OK;
}

static int value_as_double(const fb_value_t *v, double *out)
{
    switch (v->type) {
    case FB_TYPE_BOOL:
        *out = v->v.b ? 1.0 : 0.0;
        return FB_OK;
    case FB_TYPE_I32:
        *out = (double)v->v.i32;
        return FB_OK;
    case FB_TYPE_U32:
        *out = (double)v->v.u32;
        return FB_OK;
    case FB_TYPE_I64:
        *out = (double)v->v.i64;
        return FB_OK;
    case FB_TYPE_U64:
        *out = (double)v->v.u64;
        return FB_OK;
    case FB_TYPE_F32:
        *out = (double)v->v.f32;
        return FB_OK;
    case FB_TYPE_F64:
        *out = v->v.f64;
        return FB_OK;
    default:
        return FB_ERR_TYPE;
    }
}

static int store_numeric(fb_value_t *v, fb_type_t want, double x)
{
    switch (want) {
    case FB_TYPE_BOOL:
        v->type = FB_TYPE_BOOL;
        v->v.b = (x != 0.0);
        return FB_OK;
    case FB_TYPE_I32:
        v->type = FB_TYPE_I32;
        v->v.i32 = (int32_t)llround(x);
        return FB_OK;
    case FB_TYPE_U32:
        if (x < 0) {
            return FB_ERR_TYPE;
        }
        v->type = FB_TYPE_U32;
        v->v.u32 = (uint32_t)llround(x);
        return FB_OK;
    case FB_TYPE_I64:
        v->type = FB_TYPE_I64;
        if (isnan(x)) {
            return FB_ERR_TYPE;
        }
        if (x >= 9223372036854775807.0) {
            v->v.i64 = INT64_MAX;
        } else if (x <= -9223372036854775808.0) {
            v->v.i64 = INT64_MIN;
        } else {
            v->v.i64 = (int64_t)llround(x);
        }
        return FB_OK;
    case FB_TYPE_U64:
        if (isnan(x) || x < 0) {
            return FB_ERR_TYPE;
        }
        v->type = FB_TYPE_U64;
        if (x >= 18446744073709551615.0) {
            v->v.u64 = UINT64_MAX;
        } else if (x >= 9223372036854775808.0) {
            v->v.u64 = (uint64_t)round(x);
        } else {
            v->v.u64 = (uint64_t)llround(x);
        }
        return FB_OK;
    case FB_TYPE_F32:
        v->type = FB_TYPE_F32;
        v->v.f32 = (float)x;
        return FB_OK;
    case FB_TYPE_F64:
        v->type = FB_TYPE_F64;
        v->v.f64 = x;
        return FB_OK;
    default:
        return FB_ERR_TYPE;
    }
}

/* a - b in microseconds. Truncates toward zero (sub-µs is dropped). */
static int64_t timespec_diff_us(const struct timespec *a, const struct timespec *b)
{
    int64_t sec = (int64_t)a->tv_sec - (int64_t)b->tv_sec;
    int64_t nsec = (int64_t)a->tv_nsec - (int64_t)b->tv_nsec;
    return (sec * 1000000000LL + nsec) / 1000;
}

static int timespec_cmp(const struct timespec *a, const struct timespec *b)
{
    if (a->tv_sec != b->tv_sec) {
        return (a->tv_sec > b->tv_sec) ? 1 : -1;
    }
    if (a->tv_nsec != b->tv_nsec) {
        return (a->tv_nsec > b->tv_nsec) ? 1 : -1;
    }
    return 0;
}

static uint32_t u32_from_us(int64_t us)
{
    if (us <= 0) {
        return 0;
    }
    if (us >= (int64_t)UINT32_MAX) {
        return UINT32_MAX;
    }
    return (uint32_t)us;
}

static void bump_max_u32(uint32_t *slot, uint32_t sample)
{
    if (sample > *slot) {
        *slot = sample;
    }
}

static uint32_t avg_u32(uint64_t sum, uint64_t n)
{
    if (n == 0) {
        return 0;
    }
    uint64_t v = sum / n;
    if (v > UINT32_MAX) {
        return UINT32_MAX;
    }
    return (uint32_t)v;
}

/* tests/test_fb_api.c 전용. 앱 API 가 아니다. */
void fb_test_set_extra_wake_us(fb_runtime_t *rt, uint32_t us)
{
    if (!rt) {
        return;
    }
    rt_lock(rt);
    rt->test_extra_wake_us = us;
    rt_unlock(rt);
}

/* 호출 시 rt->mu 를 잡지 않는다. */
static void note_cycle_sample(fb_runtime_t *rt, int64_t elapsed_us,
                              int64_t wake_us, int64_t deviation_us, int overrun)
{
    uint32_t elapsed = u32_from_us(elapsed_us);
    uint32_t wake = u32_from_us(wake_us);
    uint32_t delay = u32_from_us(deviation_us);
    pthread_mutex_lock(&rt->mu);
    bump_max_u32(&rt->max_elapsed_us, elapsed);
    bump_max_u32(&rt->max_wake_us, wake);
    bump_max_u32(&rt->max_delay_us, delay);
    rt->sum_elapsed_us += elapsed;
    rt->sum_wake_us += wake;
    if (rt->cycle_samples < UINT64_MAX) {
        rt->cycle_samples++;
    }
    if (overrun && rt->overrun_count < UINT32_MAX) {
        rt->overrun_count++;
    }
    pthread_mutex_unlock(&rt->mu);
}

/* 지터 초과를 1초 창에 모았다가, 초과가 있을 때만 한 줄로 남긴다.
 * 사이클 스레드만 호출한다. */
static void note_jitter_window(fb_runtime_t *rt, const struct timespec *now,
                               int64_t deviation_us, int overrun, int warn_us)
{
    if (!rt->jitter_window_on) {
        rt->jitter_window_start = *now;
        rt->jitter_window_on = 1;
    }
    if (overrun) {
        if (rt->jitter_window_count == 0) {
            rt->jitter_window_warn_us = warn_us;
        }
        if (rt->jitter_window_count < UINT32_MAX) {
            rt->jitter_window_count++;
        }
        if (deviation_us > rt->jitter_window_max_dev) {
            rt->jitter_window_max_dev = deviation_us;
        }
    }
    int64_t window_us = timespec_diff_us(now, &rt->jitter_window_start);
    if (window_us < 1000000) {
        return;
    }
    if (rt->jitter_window_count > 0) {
        LOG_WARN("fb_api", "지터 요약: 최근 1초 %u회 > %dus, 최대 %lldus",
                 rt->jitter_window_count, rt->jitter_window_warn_us,
                 (long long)rt->jitter_window_max_dev);
    }
    rt->jitter_window_start = *now;
    rt->jitter_window_count = 0;
    rt->jitter_window_max_dev = 0;
    rt->jitter_window_warn_us = warn_us;
}

static void timespec_add_ms(struct timespec *t, long ms)
{
    t->tv_sec += ms / 1000;
    t->tv_nsec += (ms % 1000) * 1000000L;
    if (t->tv_nsec >= 1000000000L) {
        t->tv_nsec -= 1000000000L;
        t->tv_sec += 1;
    }
}

static int poll_locked(fb_runtime_t *rt)
{
    protocol_adapter_t *a = rt->session.adapter;
    if (!a || !a->poll_cycle) {
        return FB_ERR_STATE;
    }
    a->poll_cycle(a);
    return FB_OK;
}

static void wake_cycle_thread(fb_runtime_t *rt)
{
    if (rt->wake_fd[1] >= 0) {
        char c = 1;
        (void)!write(rt->wake_fd[1], &c, 1);
    }
}

static void drain_wake(fb_runtime_t *rt)
{
    char buf[64];
    while (read(rt->wake_fd[0], buf, sizeof(buf)) > 0) {
    }
}

static inline int stop_requested(fb_runtime_t *rt, volatile int *stop_flag)
{
    if (stop_flag) {
#if defined(__GNUC__) || defined(__clang__)
        if (__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
            return 1;
        }
#else
        if (*stop_flag) {
            return 1;
        }
#endif
    }
    return atomic_load(&rt->thread_stop);
}

/*
 * 이벤트 모드 한 번: 어댑터가 준 fd + 깨우기 파이프를 poll() 로 기다렸다가
 * poll_cycle 을 부른다. 어댑터가 이벤트 모드를 쓰지 않으면 1 을 반환해
 * 호출자가 고정 주기 모드로 처리하게 한다.
 */
static int event_step(fb_runtime_t *rt, volatile int *stop_flag)
{
    struct pollfd fds[1 + FB_WAIT_FDS_MAX];
    int timeout_ms = -1;
    int nfd = -1;
    pthread_mutex_lock(&rt->mu);
    while (rt->paused && !atomic_load(&rt->thread_stop)) {
        pthread_cond_wait(&rt->cv, &rt->mu);
    }
    protocol_adapter_t *a = rt->session.adapter;
    if (a && a->wait_fds) {
        nfd = a->wait_fds(a, fds + 1, FB_WAIT_FDS_MAX, &timeout_ms);
    }
    if (nfd >= 0) {
        rt->in_wait = 1;
    }
    pthread_mutex_unlock(&rt->mu);
    if (nfd < 0) {
        return 1;
    }
    if (nfd > FB_WAIT_FDS_MAX) {
        nfd = FB_WAIT_FDS_MAX;
    }
    fds[0].fd = rt->wake_fd[0];
    fds[0].events = POLLIN;
    fds[0].revents = 0;
    if (stop_flag &&
        (timeout_ms < 0 || timeout_ms > FB_RUN_STOP_CHECK_MS)) {
        timeout_ms = FB_RUN_STOP_CHECK_MS;
    }
    int rc = poll(fds, (nfds_t)(nfd + 1), timeout_ms);
    int perr = errno;
    pthread_mutex_lock(&rt->mu);
    rt->in_wait = 0;
    pthread_cond_broadcast(&rt->cv);
    pthread_mutex_unlock(&rt->mu);
    if (rc < 0 && perr != EINTR) {
        errno = perr;
        LOG_ERROR("fb_api", "poll 실패: %s", strerror(errno));
        struct timespec ts = {0, 10 * 1000000L};
        nanosleep(&ts, NULL);
        return 0;
    }
    if (fds[0].revents) {
        drain_wake(rt);
    }
    if (stop_requested(rt, stop_flag)) {
        return 0;
    }
    rt_lock(rt);
    int prc = poll_locked(rt);
    rt_unlock(rt);
    return prc == FB_OK ? 0 : prc;
}

/* rt->mu 를 잡은 상태에서 호출. 사이클 스레드가 poll() 에서 나올 때까지 기다리고
 * 다시 들어가지 못하게 한다. */
static void quiesce_locked(fb_runtime_t *rt)
{
    rt->paused = 1;
    while (rt->in_wait && !atomic_load(&rt->thread_stop)) {
        wake_cycle_thread(rt);
        pthread_cond_wait(&rt->cv, &rt->mu);
    }
}

static void resume_locked(fb_runtime_t *rt)
{
    rt->paused = 0;
    pthread_cond_broadcast(&rt->cv);
}

static int run_cycle_loop(fb_runtime_t *rt, volatile int *stop_flag)
{
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    while (1) {
        if (stop_requested(rt, stop_flag)) {
            break;
        }
        /* 요청-응답형 어댑터: 주기 없이 소켓 이벤트로 구동.
         * wait_fds 가 없으면 1 이 돌아오고, 아래 주기 경로를 그대로 탄다. */
        int erc = event_step(rt, stop_flag);
        if (erc == 0) {
            clock_gettime(CLOCK_MONOTONIC, &next); /* 주기 모드 전환 대비 */
            continue;
        }
        if (erc < 0) {
            return erc;
        }

        /* 주기형 어댑터 (EtherNet/IP, PROFINET 의 cyclic I/O, 클라이언트 폴링) */
        int cycle_ms;
        int warn_us;
        uint32_t extra_wake_us;
        struct timespec before;
        clock_gettime(CLOCK_MONOTONIC, &before);
        /* 기상 지연: 이번 사이클을 시작한 시각 − 직전 루프가 잡아 둔 목표 시각. */
        int64_t wake_us = timespec_diff_us(&before, &next);
        if (wake_us < 0) {
            wake_us = 0;
        }
        rt_lock(rt);
        if (stop_requested(rt, stop_flag)) {
            rt_unlock(rt);
            break;
        }
        cycle_ms = rt->session.cfg.cycle_ms;
        if (cycle_ms <= 0) {
            cycle_ms = 8;
        }
        warn_us = rt->session.cfg.cycle_warn_us;
        if (warn_us < 0) {
            warn_us = 0;
        }
        extra_wake_us = rt->test_extra_wake_us;
        int prc = poll_locked(rt);
        rt_unlock(rt);
        if (prc != FB_OK) {
            return prc;
        }
        if (extra_wake_us > 0 &&
            wake_us < INT64_MAX - (int64_t)extra_wake_us) {
            wake_us += (int64_t)extra_wake_us;
        }

        struct timespec after;
        clock_gettime(CLOCK_MONOTONIC, &after);
        int64_t elapsed_us = timespec_diff_us(&after, &before);
        if (elapsed_us < 0) {
            elapsed_us = 0;
        }
        int64_t cycle_us = (int64_t)cycle_ms * 1000;
        /* 마감 놓침은 기준값과 무관하다. 사이클마다 한 줄. */
        int deadline_miss = elapsed_us > cycle_us ||
                            wake_us > cycle_us - elapsed_us;
        if (deadline_miss) {
            LOG_WARN("fb_api",
                     "사이클 마감 놓침: wake=%lldus elapsed=%lldus > cycle=%lldus",
                     (long long)wake_us, (long long)elapsed_us,
                     (long long)cycle_us);
        }
        int64_t over_us = elapsed_us - cycle_us;
        if (over_us < 0) {
            over_us = 0;
        }
        int64_t deviation_us = over_us > wake_us ? over_us : wake_us;
        int overrun = deviation_us > (int64_t)warn_us;
        note_cycle_sample(rt, elapsed_us, wake_us, deviation_us, overrun);
        note_jitter_window(rt, &after, deviation_us, overrun, warn_us);

        timespec_add_ms(&next, cycle_ms);
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        /* ms 로 자르면 1ms 미만이 남아도 잠을 건너뛴다. 목표 시각과 ns 로 비교한다. */
        if (timespec_cmp(&now, &next) < 0) {
            struct timespec rem;
            int rc;
            do {
                rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next,
                                     &rem);
            } while (rc == EINTR);
        } else {
            next = now;
        }
    }
    return FB_OK;
}

static void *cycle_thread_main(void *arg)
{
    fb_runtime_t *rt = arg;
    (void)run_cycle_loop(rt, NULL);
    return NULL;
}

static int stop_thread_unlocked_prep(fb_runtime_t *rt)
{
    if (!atomic_load(&rt->thread_on)) {
        return 0;
    }
    atomic_store(&rt->thread_stop, 1);
    wake_cycle_thread(rt);
    return 1;
}

static void join_thread(fb_runtime_t *rt)
{
    if (!atomic_load(&rt->thread_on)) {
        return;
    }
    pthread_join(rt->thread, NULL);
    atomic_store(&rt->thread_on, 0);
    atomic_store(&rt->thread_stop, 0);
}

uint32_t fb_api_version(void)
{
    return FB_API_VERSION;
}

const char *fb_strerror(int err)
{
    switch (err) {
    case FB_OK:
        return "ok";
    case FB_ERR_INVAL:
        return "invalid argument";
    case FB_ERR_NOENT:
        return "point not found";
    case FB_ERR_IO:
        return "i/o error";
    case FB_ERR_TYPE:
        return "type mismatch";
    case FB_ERR_PERM:
        return "permission denied";
    case FB_ERR_STATE:
        return "bad state";
    case FB_ERR_NOMEM:
        return "out of memory";
    case FB_ERR_NOSPC:
        return "buffer too small";
    case FB_ERR_CONFIG:
        return "config error";
    case FB_ERR_UNSUPPORTED:
        return "not supported";
    case FB_ERR_BUSY:
        return "busy";
    default:
        return "unknown error";
    }
}

int fb_open(const char *config_path, fb_runtime_t **out)
{
    if (out) {
        *out = NULL;
    }
    if (!config_path || !config_path[0] || !out) {
        return FB_ERR_INVAL;
    }
    if (strlen(config_path) >= FB_PATH_MAX) {
        return FB_ERR_INVAL;
    }

    fb_runtime_t *rt = calloc(1, sizeof(*rt));
    if (!rt) {
        return FB_ERR_NOMEM;
    }
    if (pthread_mutex_init(&rt->mu, NULL) != 0) {
        free(rt);
        return FB_ERR_NOMEM;
    }
    if (pthread_cond_init(&rt->cv, NULL) != 0) {
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        return FB_ERR_NOMEM;
    }
    if (pthread_mutex_init(&rt->tm, NULL) != 0) {
        pthread_cond_destroy(&rt->cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        return FB_ERR_NOMEM;
    }
    if (pthread_cond_init(&rt->tcv, NULL) != 0) {
        pthread_mutex_destroy(&rt->tm);
        pthread_cond_destroy(&rt->cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        return FB_ERR_NOMEM;
    }
    rt->t_next = 0;
    rt->t_serving = 0;
    atomic_init(&rt->thread_on, 0);
    atomic_init(&rt->thread_stop, 0);
    rt->wake_fd[0] = -1;
    rt->wake_fd[1] = -1;
    if (pipe2(rt->wake_fd, O_NONBLOCK | O_CLOEXEC) != 0) {
        pthread_cond_destroy(&rt->tcv);
        pthread_mutex_destroy(&rt->tm);
        pthread_cond_destroy(&rt->cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        return FB_ERR_NOMEM;
    }
    snprintf(rt->config_path, sizeof(rt->config_path), "%s", config_path);

    fb_session_t sess;
    int rc = session_build(config_path, &sess, rt->last_error,
                           sizeof(rt->last_error));
    if (rc != FB_OK) {
        pthread_cond_destroy(&rt->tcv);
        pthread_mutex_destroy(&rt->tm);
        pthread_cond_destroy(&rt->cv);
        pthread_mutex_destroy(&rt->mu);
        close(rt->wake_fd[0]);
        close(rt->wake_fd[1]);
        free(rt);
        return rc;
    }
    rc = session_connect(&sess, rt->last_error, sizeof(rt->last_error));
    if (rc != FB_OK) {
        session_teardown(&sess, 0);
        pthread_cond_destroy(&rt->tcv);
        pthread_mutex_destroy(&rt->tm);
        pthread_cond_destroy(&rt->cv);
        pthread_mutex_destroy(&rt->mu);
        close(rt->wake_fd[0]);
        close(rt->wake_fd[1]);
        free(rt);
        return rc;
    }

    rt->session = sess;
    rt->have_session = 1;
    rt->generation = 1;
    LOG_INFO("fb_api", "open device=%s protocol=%s cycle_ms=%d points=%d",
             rt->session.cfg.device_name, rt->session.cfg.protocol,
             rt->session.cfg.cycle_ms, rt->session.point_count);
    *out = rt;
    return FB_OK;
}

int fb_close(fb_runtime_t *rt)
{
    if (!rt) {
        return FB_OK;
    }
    if (atomic_load(&rt->thread_on)) {
        atomic_store(&rt->thread_stop, 1);
        wake_cycle_thread(rt);
        pthread_join(rt->thread, NULL);
        atomic_store(&rt->thread_on, 0);
        atomic_store(&rt->thread_stop, 0);
    }
    rt_lock(rt);
    if (rt->have_session) {
        session_teardown(&rt->session, 1);
        rt->have_session = 0;
    }
    rt_unlock(rt);
    pthread_cond_destroy(&rt->tcv);
    pthread_mutex_destroy(&rt->tm);
    pthread_cond_destroy(&rt->cv);
    pthread_mutex_destroy(&rt->mu);
    close(rt->wake_fd[0]);
    close(rt->wake_fd[1]);
    free(rt);
    return FB_OK;
}

int fb_reload(fb_runtime_t *rt, const char *config_path)
{
    if (!rt || !config_path || !config_path[0]) {
        return FB_ERR_INVAL;
    }
    if (strlen(config_path) >= FB_PATH_MAX) {
        return FB_ERR_INVAL;
    }

    char err[FB_ERROR_MSG_MAX];
    err[0] = '\0';
    fb_session_t neu;
    int rc = session_build(config_path, &neu, err, sizeof(err));
    if (rc != FB_OK) {
        rt_lock(rt);
        rt_set_err(rt, err[0] ? err : "reload validate failed");
        rt_unlock(rt);
        LOG_ERROR("fb_api", "reload aborted (old session kept): %s",
                  err[0] ? err : fb_strerror(rc));
        return rc;
    }

    rt_lock(rt);
    if (!rt->have_session || !rt->session.adapter) {
        rt_unlock(rt);
        session_teardown(&neu, 0);
        return FB_ERR_STATE;
    }
    quiesce_locked(rt);

    if (rt->session.adapter->disconnect) {
        rt->session.adapter->disconnect(rt->session.adapter);
    }
    rc = session_connect(&neu, err, sizeof(err));
    if (rc != FB_OK) {
        char rec_err[FB_ERROR_MSG_MAX];
        rec_err[0] = '\0';
        int rec = session_connect(&rt->session, rec_err, sizeof(rec_err));
        rt_set_err(rt, err[0] ? err : "reload connect failed");
        resume_locked(rt);
        rt_unlock(rt);
        session_teardown(&neu, 0);
        LOG_ERROR("fb_api",
                  "reload connect failed (attempted restore old): %s restore=%d",
                  err[0] ? err : fb_strerror(rc), rec);
        return rc;
    }

    fb_session_t old = rt->session;
    rt->session = neu;
    rt->generation++;
    snprintf(rt->config_path, sizeof(rt->config_path), "%s", config_path);
    rt->last_error[0] = '\0';
    resume_locked(rt); /* 사이클 스레드는 새 어댑터의 fd 로 다시 대기 */
    rt_unlock(rt);

    session_teardown(&old, 0);
    LOG_INFO("fb_api", "reload ok generation=%u protocol=%s points=%d",
             rt->generation, rt->session.cfg.protocol, rt->session.point_count);
    return FB_OK;
}

int fb_read_point(fb_runtime_t *rt, const char *name, fb_value_t *value)
{
    if (!rt || !name || !name[0] || !value) {
        return FB_ERR_INVAL;
    }
    if (strlen(name) >= FB_POINT_NAME_MAX) {
        return FB_ERR_INVAL;
    }

    rt_lock(rt);
    if (!rt->have_session || !rt->session.adapter ||
        !rt->session.adapter->read_point) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    const fb_point_meta_t *m = find_meta(&rt->session, name);
    if (!m) {
        rt_unlock(rt);
        return FB_ERR_NOENT;
    }

    uint8_t raw[FB_WIRE_CAP];
    size_t n = 0;
    int arc = adapter_read_copy(rt->session.adapter, name, raw, sizeof(raw), &n);
    if (arc != 0) {
        int mapped = map_errno(arc);
        rt_set_err(rt, mapped == FB_ERR_NOENT ? "point not found"
                                              : "read_point failed");
        rt_unlock(rt);
        return mapped == FB_ERR_INVAL ? FB_ERR_NOENT : mapped;
    }

    fb_type_t want = value->type == FB_TYPE_AUTO ? native_type_of(m)
                                                 : value->type;
    int rc = FB_OK;
    if (want == FB_TYPE_BYTES) {
        if (!value->buf || value->cap == 0) {
            rc = FB_ERR_INVAL;
        } else if (n > value->cap) {
            rc = FB_ERR_NOSPC;
        } else {
            memcpy(value->buf, raw, n);
            value->len = n;
            value->type = FB_TYPE_BYTES;
        }
    } else if (want == FB_TYPE_STRING || m->kind == FB_KIND_STRING) {
        if (want != FB_TYPE_STRING && want != FB_TYPE_AUTO) {
            rc = FB_ERR_TYPE;
        } else if (!value->buf || value->cap == 0) {
            rc = FB_ERR_INVAL;
        } else {
            size_t copy = n;
            if (copy + 1 > value->cap) {
                rc = FB_ERR_NOSPC;
            } else {
                memcpy(value->buf, raw, copy);
                ((char *)value->buf)[copy] = '\0';
                /* trim trailing NULs already in payload */
                value->len = strlen((char *)value->buf);
                value->type = FB_TYPE_STRING;
            }
        }
    } else if (!m->scaled && is_integer_kind(m->kind) && is_integer_type(want)) {
        size_t use = n;
        if (m->native_size > 0 && use > m->native_size) {
            use = m->native_size;
        }
        if (use > 8) {
            use = 8;
        }
        uint64_t u = use > 0 ? be_load_uint(raw, use) : 0;
        if (m->kind == FB_KIND_BOOL) {
            u = u ? 1u : 0u;
        }
        int64_t s = is_signed_kind(m->kind) ? sign_extend(u, use) : (int64_t)u;

        switch (want) {
        case FB_TYPE_BOOL:
            value->type = FB_TYPE_BOOL;
            value->v.b = (u != 0) ? 1 : 0;
            break;
        case FB_TYPE_I32:
            value->type = FB_TYPE_I32;
            value->v.i32 = is_signed_kind(m->kind) ? (int32_t)s : (int32_t)u;
            break;
        case FB_TYPE_U32:
            if (is_signed_kind(m->kind) && s < 0) {
                rc = FB_ERR_TYPE;
            } else {
                value->type = FB_TYPE_U32;
                value->v.u32 = is_signed_kind(m->kind) ? (uint32_t)s : (uint32_t)u;
            }
            break;
        case FB_TYPE_I64:
            value->type = FB_TYPE_I64;
            value->v.i64 = is_signed_kind(m->kind) ? s : (int64_t)u;
            break;
        case FB_TYPE_U64:
            if (is_signed_kind(m->kind) && s < 0) {
                rc = FB_ERR_TYPE;
            } else {
                value->type = FB_TYPE_U64;
                value->v.u64 = is_signed_kind(m->kind) ? (uint64_t)s : u;
            }
            break;
        default:
            rc = FB_ERR_TYPE;
            break;
        }
    } else {
        double x;
        rc = decode_numeric(m, raw, n, &x);
        if (rc == FB_OK) {
            rc = store_numeric(value, want, x);
        }
    }
    rt_unlock(rt);
    return rc;
}

int fb_write_point(fb_runtime_t *rt, const char *name, const fb_value_t *value)
{
    if (!rt || !name || !name[0] || !value) {
        return FB_ERR_INVAL;
    }
    if (strlen(name) >= FB_POINT_NAME_MAX) {
        return FB_ERR_INVAL;
    }

    rt_lock(rt);
    if (!rt->have_session || !rt->session.adapter ||
        !rt->session.adapter->write_point) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    const fb_point_meta_t *m = find_meta(&rt->session, name);
    if (!m) {
        rt_unlock(rt);
        return FB_ERR_NOENT;
    }
    if (!app_may_write(m->access)) {
        rt_unlock(rt);
        return FB_ERR_PERM;
    }

    uint8_t wire[FB_WIRE_CAP];
    size_t wlen = 0;
    int rc = FB_OK;
    if (value->type == FB_TYPE_BYTES) {
        if (!value->buf) {
            rc = FB_ERR_INVAL;
        } else if (value->len > sizeof(wire)) {
            rc = FB_ERR_NOSPC;
        } else {
            memcpy(wire, value->buf, value->len);
            wlen = value->len;
        }
    } else if (value->type == FB_TYPE_STRING) {
        if (m->kind != FB_KIND_STRING && m->kind != FB_KIND_BYTES) {
            rc = FB_ERR_TYPE;
        } else if (!value->buf) {
            rc = FB_ERR_INVAL;
        } else {
            size_t slen = value->len;
            if (slen == 0) {
                size_t bound = value->cap ? value->cap : FB_WIRE_CAP;
                slen = strnlen((const char *)value->buf, bound);
            }
            if (slen > sizeof(wire)) {
                rc = FB_ERR_NOSPC;
            } else {
                memcpy(wire, value->buf, slen);
                wlen = slen;
            }
        }
    } else if (!m->scaled && is_integer_kind(m->kind) && is_integer_type(value->type)) {
        size_t n = m->native_size ? m->native_size : 2;
        if (n > 8) {
            n = 8;
        }
        if (m->kind == FB_KIND_BOOL) {
            int b = 0;
            switch (value->type) {
            case FB_TYPE_BOOL: b = (value->v.b != 0); break;
            case FB_TYPE_I32:  b = (value->v.i32 != 0); break;
            case FB_TYPE_U32:  b = (value->v.u32 != 0); break;
            case FB_TYPE_I64:  b = (value->v.i64 != 0); break;
            case FB_TYPE_U64:  b = (value->v.u64 != 0); break;
            default: break;
            }
            wire[0] = b ? 1 : 0;
            wlen = 1;
        } else if (is_signed_kind(m->kind)) {
            int64_t s = 0;
            switch (value->type) {
            case FB_TYPE_BOOL: s = value->v.b ? 1 : 0; break;
            case FB_TYPE_I32:  s = value->v.i32; break;
            case FB_TYPE_U32:  s = (int64_t)value->v.u32; break;
            case FB_TYPE_I64:  s = value->v.i64; break;
            case FB_TYPE_U64:  s = (int64_t)value->v.u64; break;
            default: break;
            }
            be_store_uint(wire, n, (uint64_t)s);
            wlen = n;
        } else {
            uint64_t u = 0;
            switch (value->type) {
            case FB_TYPE_BOOL: u = value->v.b ? 1 : 0; break;
            case FB_TYPE_I32:  u = value->v.i32 < 0 ? 0 : (uint64_t)value->v.i32; break;
            case FB_TYPE_U32:  u = (uint64_t)value->v.u32; break;
            case FB_TYPE_I64:  u = value->v.i64 < 0 ? 0 : (uint64_t)value->v.i64; break;
            case FB_TYPE_U64:  u = value->v.u64; break;
            default: break;
            }
            be_store_uint(wire, n, u);
            wlen = n;
        }
    } else {
        double x;
        rc = value_as_double(value, &x);
        if (rc == FB_OK) {
            rc = encode_numeric(m, x, wire, &wlen);
        }
    }

    if (rc == FB_OK) {
        int arc = adapter_write_bytes(rt->session.adapter, name, wire, wlen);
        if (arc != 0) {
            rc = map_errno(arc);
            if (rc == FB_ERR_INVAL) {
                rc = FB_ERR_IO;
            }
            rt_set_err(rt, "write_point failed");
        }
    }
    rt_unlock(rt);
    return rc;
}

int fb_read_bool(fb_runtime_t *rt, const char *name, int *out)
{
    if (!out) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_BOOL;
    int rc = fb_read_point(rt, name, &v);
    if (rc == FB_OK) {
        *out = v.v.b;
    }
    return rc;
}

int fb_write_bool(fb_runtime_t *rt, const char *name, int v)
{
    fb_value_t val;
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_BOOL;
    val.v.b = v ? 1 : 0;
    return fb_write_point(rt, name, &val);
}

int fb_read_i32(fb_runtime_t *rt, const char *name, int32_t *out)
{
    if (!out) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_I32;
    int rc = fb_read_point(rt, name, &v);
    if (rc == FB_OK) {
        *out = v.v.i32;
    }
    return rc;
}

int fb_write_i32(fb_runtime_t *rt, const char *name, int32_t v)
{
    fb_value_t val;
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_I32;
    val.v.i32 = v;
    return fb_write_point(rt, name, &val);
}

int fb_read_u32(fb_runtime_t *rt, const char *name, uint32_t *out)
{
    if (!out) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_U32;
    int rc = fb_read_point(rt, name, &v);
    if (rc == FB_OK) {
        *out = v.v.u32;
    }
    return rc;
}

int fb_write_u32(fb_runtime_t *rt, const char *name, uint32_t v)
{
    fb_value_t val;
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_U32;
    val.v.u32 = v;
    return fb_write_point(rt, name, &val);
}

int fb_read_f32(fb_runtime_t *rt, const char *name, float *out)
{
    if (!out) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_F32;
    int rc = fb_read_point(rt, name, &v);
    if (rc == FB_OK) {
        *out = v.v.f32;
    }
    return rc;
}

int fb_write_f32(fb_runtime_t *rt, const char *name, float v)
{
    fb_value_t val;
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_F32;
    val.v.f32 = v;
    return fb_write_point(rt, name, &val);
}

int fb_read_string(fb_runtime_t *rt, const char *name, char *buf, size_t cap)
{
    if (!buf || cap == 0) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_STRING;
    v.buf = buf;
    v.cap = cap;
    return fb_read_point(rt, name, &v);
}

int fb_write_string(fb_runtime_t *rt, const char *name, const char *s)
{
    if (!s) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_STRING;
    v.buf = (void *)(uintptr_t)s;
    v.len = strlen(s);
    v.cap = v.len;
    return fb_write_point(rt, name, &v);
}

int fb_read_bytes(fb_runtime_t *rt, const char *name, void *buf, size_t cap,
                  size_t *out_len)
{
    if (!buf || cap == 0) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_BYTES;
    v.buf = buf;
    v.cap = cap;
    int rc = fb_read_point(rt, name, &v);
    if (rc == FB_OK && out_len) {
        *out_len = v.len;
    }
    return rc;
}

int fb_write_bytes(fb_runtime_t *rt, const char *name, const void *buf,
                   size_t len)
{
    if (!buf && len > 0) {
        return FB_ERR_INVAL;
    }
    fb_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = FB_TYPE_BYTES;
    v.buf = (void *)(uintptr_t)buf;
    v.len = len;
    v.cap = len;
    return fb_write_point(rt, name, &v);
}

int fb_list_points(fb_runtime_t *rt, fb_point_info_t *out, size_t cap,
                   size_t *out_count)
{
    if (!rt || !out_count) {
        return FB_ERR_INVAL;
    }
    if (out && cap == 0) {
        /* allowed: treat as count-only if out is ignored; keep simple */
    }
    rt_lock(rt);
    if (!rt->have_session) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    *out_count = (size_t)rt->session.point_count;
    size_t n = *out_count;
    if (out && cap < n) {
        n = cap;
    }
    if (out) {
        for (size_t i = 0; i < n; i++) {
            fill_point_info(&rt->session.points[i], &out[i]);
        }
    }
    rt_unlock(rt);
    return FB_OK;
}

int fb_point_info(fb_runtime_t *rt, const char *name, fb_point_info_t *out)
{
    if (!rt || !name || !name[0] || !out) {
        return FB_ERR_INVAL;
    }
    rt_lock(rt);
    const fb_point_meta_t *m = find_meta(&rt->session, name);
    if (!m) {
        rt_unlock(rt);
        return FB_ERR_NOENT;
    }
    fill_point_info(m, out);
    rt_unlock(rt);
    return FB_OK;
}

int fb_health(fb_runtime_t *rt, fb_health_t *out)
{
    if (!rt || !out) {
        return FB_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    rt_lock(rt);
    if (!rt->have_session || !rt->session.adapter) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    out->cycle_ms = rt->session.cfg.cycle_ms;
    out->generation = rt->generation;
    snprintf(out->protocol, sizeof(out->protocol), "%s",
             rt->session.cfg.protocol);
    snprintf(out->device_name, sizeof(out->device_name), "%s",
             rt->session.cfg.device_name);
    snprintf(out->last_error, sizeof(out->last_error), "%s", rt->last_error);
    int connected = 0;
    char errbuf[FB_ERROR_MSG_MAX];
    errbuf[0] = '\0';
    if (rt->session.adapter->health) {
        (void)rt->session.adapter->health(rt->session.adapter, &connected,
                                          errbuf, sizeof(errbuf));
    }
    out->connected = connected ? 1 : 0;
    if (errbuf[0] && !out->last_error[0]) {
        snprintf(out->last_error, sizeof(out->last_error), "%s", errbuf);
    }
    out->reserved[FB_HEALTH_MAX_ELAPSED_US] = rt->max_elapsed_us;
    out->reserved[FB_HEALTH_AVG_ELAPSED_US] =
        avg_u32(rt->sum_elapsed_us, rt->cycle_samples);
    out->reserved[FB_HEALTH_MAX_WAKE_US] = rt->max_wake_us;
    out->reserved[FB_HEALTH_AVG_WAKE_US] =
        avg_u32(rt->sum_wake_us, rt->cycle_samples);
    out->reserved[FB_HEALTH_OVERRUN_COUNT] = rt->overrun_count;
    {
        int warn = rt->session.cfg.cycle_warn_us;
        if (warn < 0) {
            warn = 0;
        }
        out->reserved[FB_HEALTH_WARN_US] = (uint32_t)warn;
    }
    out->reserved[FB_HEALTH_MAX_DELAY_US] = rt->max_delay_us;
    rt_unlock(rt);
    return FB_OK;
}

int fb_poll(fb_runtime_t *rt)
{
    if (!rt) {
        return FB_ERR_INVAL;
    }
    rt_lock(rt);
    if (!rt->have_session) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    int rc = poll_locked(rt);
    rt_unlock(rt);
    return rc;
}

int fb_run(fb_runtime_t *rt, volatile int *stop_flag)
{
    if (!rt || !stop_flag) {
        return FB_ERR_INVAL;
    }
    if (atomic_load(&rt->thread_on)) {
        return FB_ERR_STATE;
    }
    return run_cycle_loop(rt, stop_flag);
}

int fb_start(fb_runtime_t *rt)
{
    if (!rt) {
        return FB_ERR_INVAL;
    }
    rt_lock(rt);
    if (!rt->have_session) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    if (atomic_load(&rt->thread_on)) {
        rt_unlock(rt);
        return FB_ERR_STATE;
    }
    atomic_store(&rt->thread_stop, 0);
    if (pthread_create(&rt->thread, NULL, cycle_thread_main, rt) != 0) {
        rt_unlock(rt);
        return FB_ERR_NOMEM;
    }
    atomic_store(&rt->thread_on, 1);
    rt_unlock(rt);
    return FB_OK;
}

int fb_stop(fb_runtime_t *rt)
{
    if (!rt) {
        return FB_ERR_INVAL;
    }
    if (atomic_load(&rt->thread_on)) {
        atomic_store(&rt->thread_stop, 1);
        wake_cycle_thread(rt);
    }
    int need_join = 0;
    rt_lock(rt);
    need_join = stop_thread_unlocked_prep(rt);
    rt_unlock(rt);
    if (need_join) {
        join_thread(rt);
    }
    return FB_OK;
}
