#include "eip_endian.h"
#include "eip_stack.h"
#include "ethernetip_adapter.h"
#include "fb_api.h"

#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static int write_file(const char *path, const char *body)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        return -1;
    }
    if (fputs(body, f) == EOF) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

/* eip_ctx_t in ethernetip_adapter.c keeps the stack pointer first. */
typedef struct {
    eip_stack_t *stack;
} eip_ctx_peek_t;

static int open_cfg(const char *json, fb_runtime_t **rt)
{
    char path[] = "/tmp/eip-t1-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return -1;
    }
    close(fd);
    if (write_file(path, json) != 0) {
        unlink(path);
        return -1;
    }
    int rc = fb_open(path, rt);
    unlink(path);
    return rc;
}

static void expect_bytes(const uint8_t *got, size_t n, const uint8_t *exp,
                         size_t en, const char *msg)
{
    if (n != en || memcmp(got, exp, en) != 0) {
        fprintf(stderr, "FAIL: %s got", msg);
        for (size_t i = 0; i < n && i < 8; i++) {
            fprintf(stderr, " %02X", got[i]);
        }
        fprintf(stderr, " (n=%zu)\n", n);
        g_fail = 1;
    }
}

/*
 * Prefix of struct fb_runtime / fb_session_t in core/fb_api.c so a test that
 * opened a session with fb_open can read the CIP image through the stack.
 * Checked at runtime: adapter->name must be "ethernetip".
 */
typedef struct {
    char protocol[64];
    char device_name[128];
    char role[32];
    int cycle_ms;
    char *protocol_params_json;
    char *points_json;
    protocol_adapter_t *adapter;
} fb_session_head_t;

typedef struct {
    pthread_mutex_t mu;
    fb_session_head_t session;
} fb_rt_peek_t;

static eip_stack_t *stack_of(fb_runtime_t *rt)
{
    if (!rt) {
        return NULL;
    }
    fb_rt_peek_t *p = (fb_rt_peek_t *)rt;
    protocol_adapter_t *a = p->session.adapter;
    if (!a || !a->name || strcmp(a->name, "ethernetip") != 0 || !a->ctx) {
        return NULL;
    }
    return ((eip_ctx_peek_t *)a->ctx)->stack;
}

static void expect_input_le(fb_runtime_t *rt, size_t off, const uint8_t *exp,
                            size_t n, const char *msg)
{
    eip_stack_t *s = stack_of(rt);
    expect(s != NULL, "runtime stack");
    if (!s) {
        return;
    }
    uint8_t got[8];
    memset(got, 0, sizeof got);
    int rc = eip_stack_read_input(s, off, got, n);
    if (rc != (int)n) {
        fprintf(stderr, "FAIL: %s stack read rc=%d\n", msg, rc);
        g_fail = 1;
        return;
    }
    expect_bytes(got, (size_t)rc, exp, n, msg);
}

/*
 * Issue harness: config/example.ethernetip.json status_word = 300.
 * fb_read_bytes returns canonical big-endian. CIP wire is little-endian,
 * checked with eip_stack_read_input (status_word byte_offset 32).
 */
static const char *example_cfg(void)
{
    static const char *cands[] = {
        "config/example.ethernetip.json",
        "../config/example.ethernetip.json",
        "../../config/example.ethernetip.json",
    };
    for (size_t i = 0; i < sizeof cands / sizeof cands[0]; i++) {
        if (access(cands[i], R_OK) == 0) {
            return cands[i];
        }
    }
    return cands[0];
}

static void test_repro_status_word(void)
{
    fb_runtime_t *rt = NULL;
    const char *cfg = example_cfg();
    int rc = fb_open(cfg, &rt);
    expect(rc == FB_OK, "fb_open example.ethernetip.json");
    if (rc != FB_OK) {
        fprintf(stderr, "fb_open: %s\n", fb_strerror(rc));
        return;
    }
    expect(fb_write_u32(rt, "status_word", 300) == FB_OK, "write status_word");
    unsigned char b[8] = {0};
    size_t n = 0;
    expect(fb_read_bytes(rt, "status_word", b, sizeof b, &n) == FB_OK,
           "read status_word bytes");
    {
        const uint8_t canon[] = {0x01, 0x2C};
        expect_bytes(b, n, canon, 2, "status_word canonical BE");
    }

    uint8_t wire[2] = {0};
    eip_stack_t *stack = stack_of(rt);
    expect(stack != NULL, "status_word stack");
    if (stack) {
        expect(eip_stack_read_input(stack, 32, wire, 2) == 2,
               "status_word assembly read");
    }
    printf("%02X %02X -> CIP UINT %u\n", wire[0], wire[1],
           (unsigned)(wire[0] | (wire[1] << 8)));
    fflush(stdout);
    expect(wire[0] == 0x2C && wire[1] == 0x01, "status_word wire 2C 01");
    expect((wire[0] | (wire[1] << 8)) == 300, "CIP UINT 300");

    uint32_t back = 0;
    expect(fb_read_u32(rt, "status_word", &back) == FB_OK, "read status_word u32");
    expect(back == 300, "status_word numeric roundtrip");
    fb_close(rt);
}

static const char *k_roundtrip =
    "{\n"
    "  \"protocol\": \"ethernetip\",\n"
    "  \"device\": {\"name\": \"eip_t1\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"mock\": true, \"security_class\": 0,\n"
    "    \"input_assembly\": 150, \"output_assembly\": 101,\n"
    "    \"input_size\": 64, \"output_size\": 16\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"u16\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
    "     \"length\": 2, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 0, \"length\": 2}}},\n"
    "    {\"name\": \"i16\", \"access\": \"read\", \"data_type\": \"int16\",\n"
    "     \"length\": 2, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 2, \"length\": 2}}},\n"
    "    {\"name\": \"u32\", \"access\": \"read\", \"data_type\": \"uint32\",\n"
    "     \"length\": 4, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 4, \"length\": 4}}},\n"
    "    {\"name\": \"i32\", \"access\": \"read\", \"data_type\": \"int32\",\n"
    "     \"length\": 4, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 8, \"length\": 4}}},\n"
    "    {\"name\": \"f32\", \"access\": \"read\", \"data_type\": \"float\",\n"
    "     \"length\": 4, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 12, \"length\": 4}}},\n"
    "    {\"name\": \"f64\", \"access\": \"read\", \"data_type\": \"double\",\n"
    "     \"length\": 8, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 16, \"length\": 8}}},\n"
    "    {\"name\": \"flag\", \"access\": \"read\", \"data_type\": \"bool\",\n"
    "     \"length\": 1, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 24, \"length\": 1}}},\n"
    "    {\"name\": \"text\", \"access\": \"read\", \"data_type\": \"string\",\n"
    "     \"length\": 8, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 32, \"length\": 8}}},\n"
    "    {\"name\": \"blob\", \"access\": \"read\", \"data_type\": \"bytes\",\n"
    "     \"length\": 4, \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 40, \"length\": 4}}}\n"
    "  ]\n"
    "}\n";

static void test_numeric_roundtrip(void)
{
    fb_runtime_t *rt = NULL;
    expect(open_cfg(k_roundtrip, &rt) == FB_OK, "open roundtrip cfg");
    if (!rt) {
        return;
    }

    expect(fb_write_u32(rt, "u16", 0x1234) == FB_OK, "write u16");
    unsigned char b[8] = {0};
    size_t n = 0;
    expect(fb_read_bytes(rt, "u16", b, sizeof b, &n) == FB_OK, "read u16 bytes");
    {
        const uint8_t canon[] = {0x12, 0x34};
        expect_bytes(b, n, canon, 2, "u16 canonical BE");
    }
    {
        const uint8_t wire[] = {0x34, 0x12};
        expect_input_le(rt, 0, wire, 2, "u16 wire LE");
    }
    uint32_t u = 0;
    expect(fb_read_u32(rt, "u16", &u) == FB_OK && u == 0x1234, "u16 value");

    expect(fb_write_i32(rt, "i16", -2) == FB_OK, "write i16");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "i16", b, sizeof b, &n) == FB_OK, "read i16 bytes");
    {
        const uint8_t canon[] = {0xFF, 0xFE};
        expect_bytes(b, n, canon, 2, "i16 canonical BE");
    }
    {
        const uint8_t wire[] = {0xFE, 0xFF};
        expect_input_le(rt, 2, wire, 2, "i16 wire LE");
    }
    int32_t s = 0;
    expect(fb_read_i32(rt, "i16", &s) == FB_OK && s == -2, "i16 value");

    expect(fb_write_u32(rt, "u32", 0x01020304u) == FB_OK, "write u32");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "u32", b, sizeof b, &n) == FB_OK, "read u32 bytes");
    {
        const uint8_t canon[] = {0x01, 0x02, 0x03, 0x04};
        expect_bytes(b, n, canon, 4, "u32 canonical BE");
    }
    {
        const uint8_t wire[] = {0x04, 0x03, 0x02, 0x01};
        expect_input_le(rt, 4, wire, 4, "u32 wire LE");
    }
    u = 0;
    expect(fb_read_u32(rt, "u32", &u) == FB_OK && u == 0x01020304u, "u32 value");

    expect(fb_write_i32(rt, "i32", -123456) == FB_OK, "write i32");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "i32", b, sizeof b, &n) == FB_OK, "read i32 bytes");
    {
        const uint8_t canon[] = {0xFF, 0xFE, 0x1D, 0xC0};
        expect_bytes(b, n, canon, 4, "i32 canonical BE");
    }
    {
        const uint8_t wire[] = {0xC0, 0x1D, 0xFE, 0xFF};
        expect_input_le(rt, 8, wire, 4, "i32 wire LE");
    }
    s = 0;
    expect(fb_read_i32(rt, "i32", &s) == FB_OK && s == -123456, "i32 value");

    expect(fb_write_f32(rt, "f32", 12.5f) == FB_OK, "write f32");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "f32", b, sizeof b, &n) == FB_OK, "read f32 bytes");
    {
        const uint8_t canon[] = {0x41, 0x48, 0x00, 0x00};
        expect_bytes(b, n, canon, 4, "f32 canonical BE");
    }
    {
        const uint8_t wire[] = {0x00, 0x00, 0x48, 0x41};
        expect_input_le(rt, 12, wire, 4, "f32 wire LE");
    }
    float f = 0;
    expect(fb_read_f32(rt, "f32", &f) == FB_OK && f == 12.5f, "f32 value");

    fb_value_t dv;
    memset(&dv, 0, sizeof dv);
    dv.type = FB_TYPE_F64;
    dv.v.f64 = 1.5;
    expect(fb_write_point(rt, "f64", &dv) == FB_OK, "write f64");
    unsigned char d[8] = {0};
    n = 0;
    expect(fb_read_bytes(rt, "f64", d, sizeof d, &n) == FB_OK, "read f64 bytes");
    {
        const uint8_t canon[] = {0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        expect_bytes(d, n, canon, 8, "f64 canonical BE");
    }
    {
        const uint8_t wire[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x3F};
        expect_input_le(rt, 16, wire, 8, "f64 wire LE");
    }
    fb_value_t dr;
    memset(&dr, 0, sizeof dr);
    dr.type = FB_TYPE_F64;
    expect(fb_read_point(rt, "f64", &dr) == FB_OK && dr.v.f64 == 1.5, "f64 value");

    fb_close(rt);
}

static void test_string_bool_bytes_unchanged(void)
{
    fb_runtime_t *rt = NULL;
    expect(open_cfg(k_roundtrip, &rt) == FB_OK, "open passthrough cfg");
    if (!rt) {
        return;
    }
    expect(fb_write_bool(rt, "flag", 1) == FB_OK, "write bool");
    unsigned char b[8] = {0};
    size_t n = 0;
    expect(fb_read_bytes(rt, "flag", b, sizeof b, &n) == FB_OK, "read bool bytes");
    expect(n == 1 && b[0] == 0x01, "bool not swapped");
    int flag = 0;
    expect(fb_read_bool(rt, "flag", &flag) == FB_OK && flag == 1, "bool value");

    expect(fb_write_string(rt, "text", "ABC") == FB_OK, "write string");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "text", b, sizeof b, &n) == FB_OK, "read string bytes");
    expect(n >= 3 && b[0] == 'A' && b[1] == 'B' && b[2] == 'C',
           "string not reversed");
    char sbuf[16];
    expect(fb_read_string(rt, "text", sbuf, sizeof sbuf) == FB_OK, "read string");
    expect(strcmp(sbuf, "ABC") == 0, "string value");

    const uint8_t blob[] = {0x11, 0x22, 0x33, 0x44};
    expect(fb_write_bytes(rt, "blob", blob, sizeof blob) == FB_OK, "write bytes");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "blob", b, sizeof b, &n) == FB_OK, "read bytes");
    expect_bytes(b, n, blob, 4, "bytes not swapped");
    fb_close(rt);
}

static const char *k_originator =
    "{\n"
    "  \"protocol\": \"ethernetip\",\n"
    "  \"device\": {\"name\": \"eip_t1_orig\", \"role\": \"client\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"client\", \"mock\": true, \"security_class\": 0,\n"
    "    \"ip\": \"127.0.0.1\", \"port\": 44818,\n"
    "    \"input_assembly\": 150, \"output_assembly\": 101,\n"
    "    \"input_size\": 32, \"output_size\": 8\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"tag_u16\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
    "     \"length\": 2, \"address\": {\"ethernetip\": {\"tag\": \"N16\"}}},\n"
    "    {\"name\": \"tag_raw\", \"access\": \"read\", \"data_type\": \"bytes\",\n"
    "     \"length\": 2, \"address\": {\"ethernetip\": {\"tag\": \"N16\"}}},\n"
    "    {\"name\": \"cip_i32\", \"access\": \"read\", \"data_type\": \"int32\",\n"
    "     \"length\": 4, \"address\": {\"ethernetip\": {\"class_id\": 4,\n"
    "     \"instance\": 150, \"attribute\": 3, \"length\": 4}}},\n"
    "    {\"name\": \"cip_raw\", \"access\": \"read\", \"data_type\": \"bytes\",\n"
    "     \"length\": 4, \"address\": {\"ethernetip\": {\"class_id\": 4,\n"
    "     \"instance\": 150, \"attribute\": 3, \"length\": 4}}}\n"
    "  ]\n"
    "}\n";

static void test_originator_paths(void)
{
    fb_runtime_t *rt = NULL;
    int rc = open_cfg(k_originator, &rt);
    expect(rc == FB_OK, "open originator cfg");
    if (rc != FB_OK) {
        fprintf(stderr, "originator open: %s\n", fb_strerror(rc));
        return;
    }

    expect(fb_write_u32(rt, "tag_u16", 300) == FB_OK, "tag write");
    unsigned char b[8] = {0};
    size_t n = 0;
    expect(fb_read_bytes(rt, "tag_u16", b, sizeof b, &n) == FB_OK, "tag numeric bytes");
    {
        const uint8_t canon[] = {0x01, 0x2C};
        expect_bytes(b, n, canon, 2, "tag canonical BE");
    }
    /* bytes point: passthrough of the CIP image, not a numeric conversion. */
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "tag_raw", b, sizeof b, &n) == FB_OK, "tag raw read");
    {
        const uint8_t exp[] = {0x2C, 0x01};
        expect_bytes(b, n, exp, 2, "tag bytes passthrough");
    }
    eip_stack_t *stack = stack_of(rt);
    expect(stack != NULL, "originator stack");
    if (stack) {
        uint8_t wire[8] = {0};
        size_t wn = sizeof wire;
        expect(eip_stack_tag_read(stack, "N16", wire, &wn) == 0, "tag stack read");
        {
            const uint8_t exp[] = {0x2C, 0x01};
            expect_bytes(wire, wn >= 2 ? 2 : wn, exp, 2, "tag wire LE");
        }
    }
    uint32_t u = 0;
    expect(fb_read_u32(rt, "tag_u16", &u) == FB_OK && u == 300, "tag numeric");

    expect(fb_write_i32(rt, "cip_i32", -2) == FB_OK, "cip write");
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "cip_i32", b, sizeof b, &n) == FB_OK, "cip numeric bytes");
    {
        const uint8_t canon[] = {0xFF, 0xFF, 0xFF, 0xFE};
        expect_bytes(b, n, canon, 4, "cip canonical BE");
    }
    memset(b, 0, sizeof b);
    n = 0;
    expect(fb_read_bytes(rt, "cip_raw", b, sizeof b, &n) == FB_OK, "cip raw read");
    {
        /* int32 -2 = 0xFFFFFFFE stored little-endian; bytes point is passthrough. */
        const uint8_t exp[] = {0xFE, 0xFF, 0xFF, 0xFF};
        expect_bytes(b, n, exp, 4, "cip bytes passthrough");
    }
    if (stack) {
        uint8_t wire[8] = {0};
        size_t wn = sizeof wire;
        expect(eip_stack_explicit_get(stack, 4, 150, 3, wire, &wn) == 0,
               "cip stack read");
        {
            const uint8_t exp[] = {0xFE, 0xFF, 0xFF, 0xFF};
            expect_bytes(wire, wn >= 4 ? 4 : wn, exp, 4, "cip wire LE");
        }
    }
    int32_t s = 0;
    expect(fb_read_i32(rt, "cip_i32", &s) == FB_OK && s == -2, "cip numeric");
    fb_close(rt);
}

static void test_assembly_directions(void)
{
    const char *params =
        "{\"role\":\"server\",\"mock\":true,\"security_class\":0,"
        "\"input_assembly\":150,\"output_assembly\":101,"
        "\"input_size\":16,\"output_size\":8}";
    const char *points =
        "["
        "{\"name\":\"to_plc\",\"access\":\"read\",\"data_type\":\"uint16\","
        "\"length\":2,\"address\":{\"ethernetip\":{\"assembly\":150,"
        "\"byte_offset\":4,\"length\":2}}},"
        "{\"name\":\"from_plc\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"length\":2,\"address\":{\"ethernetip\":{\"assembly\":101,"
        "\"byte_offset\":0,\"length\":2}}}"
        "]";
    protocol_adapter_t *a = ethernetip_adapter_create();
    expect(a != NULL, "adapter create");
    if (!a) {
        return;
    }
    expect(a->init(a, params, points) == 0, "adapter init");
    expect(a->connect(a) == 0, "adapter connect");
    eip_ctx_peek_t *ctx = a->ctx;
    expect(ctx && ctx->stack, "stack");
    if (!ctx || !ctx->stack) {
        a->destroy(a);
        return;
    }

    uint8_t be[2] = {0x01, 0x2C};
    point_value_t w = {.data = be, .len = 2};
    expect(a->write_point(a, "to_plc", &w) == 0, "write input");
    uint8_t raw[2] = {0};
    expect(eip_stack_read_input(ctx->stack, 4, raw, 2) == 2, "read assembly");
    expect(raw[0] == 0x2C && raw[1] == 0x01, "input assembly LE");

    uint8_t canon[2] = {0};
    point_value_t r = {.data = canon, .len = sizeof canon};
    expect(a->read_point(a, "to_plc", &r) == 0, "read input canonical");
    expect(canon[0] == 0x01 && canon[1] == 0x2C, "input read LE->BE");

    uint8_t ple[2] = {0x34, 0x12}; /* scanner UINT 0x1234 */
    expect(eip_stack_write_output(ctx->stack, 0, ple, 2) == 2, "seed output");
    uint8_t got[2] = {0};
    point_value_t pr = {.data = got, .len = sizeof got};
    expect(a->read_point(a, "from_plc", &pr) == 0, "read output");
    expect(got[0] == 0x12 && got[1] == 0x34, "output read LE->BE");

    a->disconnect(a);
    a->destroy(a);
}

/*
 * T2 (EIP): scale/offset 는 어댑터 책임 (T0 A안).
 * uint16, scale 0.1 에 fb_write_u32(..., 300) 이면 Assembly 는
 * 원시값 3000 의 리틀 엔디안 B8 0B 이고, 읽기 왕복은 300.0 이다.
 * status_word_io 는 같은 오프셋의 bytes 포인트라 변환 없이 wire 를 읽는다.
 */
static const char *k_scale =
    "{\n"
    "  \"protocol\": \"ethernetip\",\n"
    "  \"device\": {\"name\": \"eip_t2\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"mock\": true, \"security_class\": 0,\n"
    "    \"input_assembly\": 150, \"output_assembly\": 101,\n"
    "    \"input_size\": 16, \"output_size\": 8\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"status_word\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint16\", \"length\": 2, \"scale\": 0.1,\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 0, \"length\": 2}}},\n"
    "    {\"name\": \"status_word_io\", \"access\": \"read\",\n"
    "     \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 0, \"length\": 2}}},\n"
    "    {\"name\": \"biased\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint16\", \"length\": 2,\n"
    "     \"scale\": 0.1, \"offset\": 10.0,\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 2, \"length\": 2}}},\n"
    "    {\"name\": \"biased_io\", \"access\": \"read\",\n"
    "     \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150,\n"
    "     \"byte_offset\": 2, \"length\": 2}}},\n"
    "    {\"name\": \"setpoint_scaled\", \"access\": \"write\",\n"
    "     \"data_type\": \"uint16\", \"length\": 2, \"scale\": 0.1,\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 101,\n"
    "     \"byte_offset\": 2, \"length\": 2}}}\n"
    "  ]\n"
    "}\n";

static void test_repro_scale(void)
{
    fb_runtime_t *rt = NULL;
    int rc = open_cfg(k_scale, &rt);
    expect(rc == FB_OK, "open scale cfg");
    if (rc != FB_OK) {
        fprintf(stderr, "scale open: %s\n", fb_strerror(rc));
        return;
    }

    rc = fb_write_u32(rt, "status_word", 300);
    expect(rc == FB_OK, "fb_write_u32 status_word 300");
    if (rc != FB_OK) {
        fprintf(stderr, "write: %s\n", fb_strerror(rc));
    }

    unsigned char io[8] = {0};
    size_t n = 0;
    expect(fb_read_bytes(rt, "status_word_io", io, sizeof io, &n) == FB_OK,
           "read status_word_io");
    printf("%02X %02X -> CIP UINT %u\n", io[0], io[1],
           (unsigned)(io[0] | (io[1] << 8)));
    fflush(stdout);
    expect(n == 2 && io[0] == 0xB8 && io[1] == 0x0B, "status_word wire B8 0B");
    expect((io[0] | (io[1] << 8)) == 3000, "CIP UINT 3000");

    float eng = 0.0f;
    rc = fb_read_f32(rt, "status_word", &eng);
    expect(rc == FB_OK, "fb_read_f32 status_word");
    if (!(rc == FB_OK && fabsf(eng - 300.0f) < 1e-3f)) {
        fprintf(stderr, "FAIL: read roundtrip %.4f, expected 300.0\n",
                (double)eng);
        g_fail = 1;
    }

    /* offset: eng 310, scale 0.1, offset 10 → raw (310-10)/0.1 = 3000 */
    rc = fb_write_u32(rt, "biased", 310);
    expect(rc == FB_OK, "fb_write_u32 biased 310");
    memset(io, 0, sizeof io);
    n = 0;
    expect(fb_read_bytes(rt, "biased_io", io, sizeof io, &n) == FB_OK,
           "read biased_io");
    expect(n == 2 && io[0] == 0xB8 && io[1] == 0x0B, "biased wire B8 0B");
    eng = 0.0f;
    rc = fb_read_f32(rt, "biased", &eng);
    if (!(rc == FB_OK && fabsf(eng - 310.0f) < 1e-3f)) {
        fprintf(stderr, "FAIL: offset read roundtrip %.4f, expected 310.0\n",
                (double)eng);
        g_fail = 1;
    }

    /* 스캐너가 output assembly 에 원시 UINT 3000 (B8 0B) 을 쓴 경우. */
    eip_stack_t *stack = stack_of(rt);
    expect(stack != NULL, "scale stack");
    if (stack) {
        uint8_t raw[2] = {0xB8, 0x0B};
        expect(eip_stack_write_output(stack, 2, raw, 2) == 2, "seed setpoint");
    }
    eng = 0.0f;
    rc = fb_read_f32(rt, "setpoint_scaled", &eng);
    if (!(rc == FB_OK && fabsf(eng - 300.0f) < 1e-3f)) {
        fprintf(stderr, "FAIL: setpoint read %.4f, expected 300.0 (rc=%d)\n",
                (double)eng, rc);
        g_fail = 1;
    }

    fb_close(rt);
}

static uint32_t eip_test_register(eip_stack_t *s)
{
    uint8_t req[EIP_ENCAP_HDR_SIZE + 4];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req + 0, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(req + 2, 4);
    eip_wr_le16(req + 24, 1);
    uint8_t resp[64];
    size_t n = 0;
    if (eip_stack_handle_encap(s, req, sizeof(req), resp, sizeof(resp), &n) !=
            0 ||
        n < 8) {
        return 0;
    }
    return eip_rd_le32(resp + 4);
}

static size_t eip_test_forward_open(eip_stack_t *s, uint32_t sess,
                                    uint16_t serial, uint32_t req_rpi_us,
                                    uint8_t *cip_out, size_t cip_cap)
{
    uint8_t fo[96];
    size_t off = 0;
    fo[off++] = 0x0A;
    fo[off++] = 0x05;
    eip_wr_le32(fo + off, 0);
    off += 4;
    eip_wr_le32(fo + off, 0);
    off += 4;
    eip_wr_le16(fo + off, serial);
    off += 2;
    eip_wr_le16(fo + off, 0x1337);
    off += 2;
    eip_wr_le32(fo + off, 0xCAFEBABEu);
    off += 4;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    eip_wr_le32(fo + off, req_rpi_us);
    off += 4;
    eip_wr_le16(fo + off, (uint16_t)(0x4000u | 6u)); /* output 4 + 2B seq (P2P) */
    off += 2;
    eip_wr_le32(fo + off, req_rpi_us);
    off += 4;
    eip_wr_le16(fo + off, (uint16_t)(0x4000u | 10u)); /* input 8 + 2B seq (P2P) */
    off += 2;
    fo[off++] = 0x01;
    fo[off++] = 4;
    fo[off++] = 0x20;
    fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24;
    fo[off++] = 100;
    fo[off++] = 0x2C;
    fo[off++] = 101;
    fo[off++] = 0x2C;
    fo[off++] = 150;

    uint8_t cip[128];
    cip[0] = CIP_SVC_FORWARD_OPEN;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    memcpy(cip + 6, fo, off);

    uint8_t body[256];
    size_t boff = 0;
    eip_wr_le32(body + boff, 0);
    boff += 4;
    eip_wr_le16(body + boff, 0);
    boff += 2;
    eip_wr_le16(body + boff, 2);
    boff += 2;
    eip_wr_le16(body + boff, EIP_ITEM_NULL_ADDR);
    boff += 2;
    eip_wr_le16(body + boff, 0);
    boff += 2;
    eip_wr_le16(body + boff, EIP_ITEM_UNCONNECTED_DATA);
    boff += 2;
    eip_wr_le16(body + boff, (uint16_t)(6 + off));
    boff += 2;
    memcpy(body + boff, cip, 6 + off);
    boff += 6 + off;

    uint8_t req[EIP_ENCAP_HDR_SIZE + 256];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)boff);
    eip_wr_le32(req + 4, sess);
    memcpy(req + EIP_ENCAP_HDR_SIZE, body, boff);

    uint8_t resp[512];
    size_t resp_len = 0;
    if (eip_stack_handle_encap(s, req, EIP_ENCAP_HDR_SIZE + boff, resp,
                               sizeof(resp), &resp_len) != 0 ||
        resp_len < EIP_ENCAP_HDR_SIZE + 8) {
        return 0;
    }
    const uint8_t *b = resp + EIP_ENCAP_HDR_SIZE;
    size_t bl = resp_len - EIP_ENCAP_HDR_SIZE;
    size_t roff = 6;
    uint16_t items = eip_rd_le16(b + roff);
    roff += 2;
    for (uint16_t i = 0; i < items; i++) {
        if (roff + 4 > bl) {
            return 0;
        }
        uint16_t type = eip_rd_le16(b + roff);
        uint16_t len = eip_rd_le16(b + roff + 2);
        roff += 4;
        if (roff + len > bl) {
            return 0;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA && len <= cip_cap) {
            memcpy(cip_out, b + roff, len);
            return len;
        }
        roff += len;
    }
    return 0;
}

static void check_min_rpi_case(int cycle_ms, int has_rpi_us, int rpi_us,
                               uint32_t req_rpi_us, uint32_t want_min_us,
                               uint16_t serial, const char *label)
{
    char json[512];
    if (has_rpi_us) {
        snprintf(json, sizeof(json),
                 "{\n"
                 "  \"protocol\": \"ethernetip\",\n"
                 "  \"device\": {\"name\": \"eip_min_rpi\", \"role\": \"server\"},\n"
                 "  \"cycle_ms\": %d,\n"
                 "  \"protocol_params\": {\n"
                 "    \"role\": \"server\", \"mock\": true, \"security_class\": 0,\n"
                 "    \"input_assembly\": 150, \"output_assembly\": 101,\n"
                 "    \"input_size\": 8, \"output_size\": 4, \"rpi_us\": %d\n"
                 "  },\n"
                 "  \"points\": []\n"
                 "}\n",
                 cycle_ms, rpi_us);
    } else {
        snprintf(json, sizeof(json),
                 "{\n"
                 "  \"protocol\": \"ethernetip\",\n"
                 "  \"device\": {\"name\": \"eip_min_rpi\", \"role\": \"server\"},\n"
                 "  \"cycle_ms\": %d,\n"
                 "  \"protocol_params\": {\n"
                 "    \"role\": \"server\", \"mock\": true, \"security_class\": 0,\n"
                 "    \"input_assembly\": 150, \"output_assembly\": 101,\n"
                 "    \"input_size\": 8, \"output_size\": 4\n"
                 "  },\n"
                 "  \"points\": []\n"
                 "}\n",
                 cycle_ms);
    }
    fb_runtime_t *rt = NULL;
    int rc = open_cfg(json, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: %s fb_open rc=%d (%s)\n", label, rc,
                fb_strerror(rc));
        g_fail = 1;
        return;
    }
    eip_stack_t *s = stack_of(rt);
    expect(s != NULL, "min_rpi stack");
    if (s) {
        const eip_cfg_t *cfg = eip_stack_cfg(s);
        if (!cfg || cfg->rpi_us != want_min_us) {
            fprintf(stderr, "FAIL: %s cfg.rpi_us=%u want=%u\n", label,
                    cfg ? cfg->rpi_us : 0u, want_min_us);
            g_fail = 1;
        }
        uint32_t sess = eip_test_register(s);
        expect(sess != 0, "min_rpi register session");
        if (sess != 0) {
            uint8_t cip[64];
            size_t cn = eip_test_forward_open(s, sess, serial, req_rpi_us, cip,
                                              sizeof(cip));
            if (cn < 16 || cip[0] != 0xD4 || cip[2] != 0x01 ||
                eip_rd_le16(cip + 4) != 0x0112 || cip[6] != 2 || cip[7] != 2 ||
                eip_rd_le32(cip + 8) != want_min_us ||
                eip_rd_le32(cip + 12) != want_min_us) {
                fprintf(stderr,
                        "FAIL: %s FO req=%u want reject 0x01/0x0112 min=%u "
                        "(len=%zu svc=0x%02x status=0x%02x ext=0x%04x "
                        "o2t=%u t2o=%u)\n",
                        label, req_rpi_us, want_min_us, cn,
                        cn > 0 ? cip[0] : 0, cn > 2 ? cip[2] : 0,
                        cn >= 6 ? eip_rd_le16(cip + 4) : 0,
                        cn >= 12 ? eip_rd_le32(cip + 8) : 0,
                        cn >= 16 ? eip_rd_le32(cip + 12) : 0);
                g_fail = 1;
            }
        }
    }
    fb_close(rt);
}

static void test_min_rpi_follows_cycle_ms(void)
{
    /* A20261017-1: cycle_ms=16 with rpi_us omitted must enforce 16000 us. */
    check_min_rpi_case(16, 0, 0, 8000, 16000, 1, "cycle_ms=16 no rpi_us");
    /* rpi_us smaller than cycle_ms*1000 must clamp up with LOG_WARN. */
    check_min_rpi_case(16, 1, 8000, 8000, 16000, 2, "cycle_ms=16 rpi_us=8000");
    /* rpi_us larger than cycle_ms*1000 is preserved. */
    check_min_rpi_case(16, 1, 24000, 16000, 24000, 3, "cycle_ms=16 rpi_us=24000");
    /* Negative rpi_us must not wrap to a huge uint32_t. */
    check_min_rpi_case(16, 1, -100, 8000, 16000, 4, "cycle_ms=16 rpi_us=-100");
    /* cycle_ms=0 normalizes to 8 ms (8000 us). */
    check_min_rpi_case(0, 0, 0, 4000, 8000, 5, "cycle_ms=0 no rpi_us");
    /* Control case: cycle_ms=8 with explicit rpi_us=16000. */
    check_min_rpi_case(8, 1, 16000, 8000, 16000, 6, "cycle_ms=8 rpi_us=16000");

    /* Direct adapter init without set_cycle_ms keeps default 8000 us. */
    protocol_adapter_t *a = ethernetip_adapter_create();
    expect(a != NULL, "direct adapter create");
    if (a) {
        const char *params =
            "{\"role\":\"server\",\"mock\":true,\"security_class\":0,"
            "\"input_size\":8,\"output_size\":4}";
        expect(a->init(a, params, "[]") == 0, "direct adapter init");
        eip_ctx_peek_t *ctx = a->ctx;
        const eip_cfg_t *cfg = (ctx && ctx->stack) ? eip_stack_cfg(ctx->stack)
                                                   : NULL;
        expect(cfg && cfg->rpi_us == 8000u, "direct init default rpi_us=8000");
        a->destroy(a);
    }
}

static const char *k_a20261025_4_cfg =
    "{\n"
    "  \"protocol\": \"ethernetip\",\n"
    "  \"device\": {\"name\": \"eip_a20261025_4\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"mock\": true, \"security_class\": 0,\n"
    "    \"input_assembly\": 150, \"output_assembly\": 101,\n"
    "    \"input_size\": 64, \"output_size\": 16\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"u16_nolen\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150, \"byte_offset\": 48}}},\n"
    "    {\"name\": \"i32_nolen\", \"access\": \"read\", \"data_type\": \"int32\",\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150, \"byte_offset\": 52}}},\n"
    "    {\"name\": \"nodt\", \"access\": \"read\", \"length\": 2,\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150, \"byte_offset\": 56, \"length\": 2}}},\n"
    "    {\"name\": \"cmd_nolen\", \"access\": \"write\", \"data_type\": \"uint16\",\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 101, \"byte_offset\": 4}}},\n"
    "    {\"name\": \"nodt_nolen\", \"access\": \"read\",\n"
    "     \"address\": {\"ethernetip\": {\"assembly\": 150, \"byte_offset\": 60}}}\n"
    "  ]\n"
    "}\n";

static void test_numeric_defaults_a20261025_4(void)
{
    fb_runtime_t *rt = NULL;
    expect(open_cfg(k_a20261025_4_cfg, &rt) == FB_OK, "open a20261025_4 cfg");
    if (!rt) {
        return;
    }
    eip_stack_t *s = stack_of(rt);
    expect(s != NULL, "a20261025_4 stack");

    /* 1. uint16 with omitted length: 300 -> wire 2C 01 */
    expect(fb_write_u32(rt, "u16_nolen", 300) == FB_OK, "write u16_nolen");
    const uint8_t exp_u16[] = {0x2C, 0x01};
    expect_input_le(rt, 48, exp_u16, 2, "u16_nolen wire 2C 01");
    uint32_t val_u16 = 0;
    expect(fb_read_u32(rt, "u16_nolen", &val_u16) == FB_OK && val_u16 == 300,
           "read u16_nolen 300");

    /* 2. int32 with omitted length: -2 -> wire FE FF FF FF */
    expect(fb_write_i32(rt, "i32_nolen", -2) == FB_OK, "write i32_nolen");
    const uint8_t exp_i32[] = {0xFE, 0xFF, 0xFF, 0xFF};
    expect_input_le(rt, 52, exp_i32, 4, "i32_nolen wire FE FF FF FF");
    int32_t val_i32 = 0;
    expect(fb_read_i32(rt, "i32_nolen", &val_i32) == FB_OK && val_i32 == -2,
           "read i32_nolen -2");

    /* 3. omitted data_type with length 2: defaults to uint16 (LE swap) -> wire 2C 01 */
    expect(fb_write_u32(rt, "nodt", 300) == FB_OK, "write nodt");
    expect_input_le(rt, 56, exp_u16, 2, "nodt wire 2C 01");
    uint32_t val_nodt = 0;
    expect(fb_read_u32(rt, "nodt", &val_nodt) == FB_OK && val_nodt == 300,
           "read nodt 300");

    /* 4. output point with omitted length read from scanner: wire 2C 01 -> read 300 */
    if (s) {
        expect(eip_stack_write_output(s, 4, exp_u16, 2) == 2,
               "stack write output cmd_nolen");
    }
    uint32_t val_cmd = 0;
    expect(fb_read_u32(rt, "cmd_nolen", &val_cmd) == FB_OK, "read cmd_nolen rc");
    if (val_cmd != 300) {
        fprintf(stderr, "FAIL: cmd_nolen got %u want 300\n", val_cmd);
        g_fail = 1;
    }

    /* 5. both omitted data_type and length: defaults to uint16 (2 bytes, LE) */
    expect(fb_write_u32(rt, "nodt_nolen", 300) == FB_OK, "write nodt_nolen");
    expect_input_le(rt, 60, exp_u16, 2, "nodt_nolen wire 2C 01");
    uint32_t val_nodt_nolen = 0;
    expect(fb_read_u32(rt, "nodt_nolen", &val_nodt_nolen) == FB_OK &&
               val_nodt_nolen == 300,
           "read nodt_nolen 300");

    fb_close(rt);
}

int main(void)
{
    test_repro_status_word();
    test_numeric_roundtrip();
    test_string_bool_bytes_unchanged();
    test_originator_paths();
    test_assembly_directions();
    test_repro_scale();
    test_min_rpi_follows_cycle_ms();
    test_numeric_defaults_a20261025_4();
    if (g_fail) {
        fprintf(stderr, "test_eip_adapter: FAILED\n");
        return 1;
    }
    printf("test_eip_adapter: OK\n");
    return 0;
}
