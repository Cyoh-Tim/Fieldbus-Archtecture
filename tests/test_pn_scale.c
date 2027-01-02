/*
 * T2 (PN): scale/offset 는 어댑터 책임 (T0 A안).
 * uint16, scale 0.1 포인트에 fb_write_u32(..., 300) 이면
 * IO 데이터는 원시값 3000 의 빅 엔디안 0B B8 이고, 읽기 왕복은 300.0 이다.
 */
#include "fb_api.h"
#include "protocol_adapter.h"
#include "../stacks/profinet/include/pn_stack.h"
#include "../stacks/profinet/include/pn_internal.h"

#include <errno.h>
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

static void hex2(char *dst, size_t dst_len, const uint8_t *b, size_t n)
{
    size_t used = 0;
    dst[0] = '\0';
    for (size_t i = 0; i < n && used + 4 < dst_len; i++) {
        int k = snprintf(dst + used, dst_len - used, "%s%02X", i ? " " : "",
                         b[i]);
        if (k < 0) {
            return;
        }
        used += (size_t)k;
    }
}

/* 스케일 없는 bytes 포인트가 같은 byte_offset 의 입력 이미지를 그대로 읽는다. */
static const char *k_cfg =
    "{\n"
    "  \"protocol\": \"profinet\",\n"
    "  \"device\": {\"name\": \"pn_scale\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"iface\": \"mock\",\n"
    "    \"device_name\": \"sensor-line1\",\n"
    "    \"vendor_id\": 43981,\n"
    "    \"device_id\": 1,\n"
    "    \"ip\": \"192.168.0.10\",\n"
    "    \"netmask\": \"255.255.255.0\",\n"
    "    \"gateway\": \"192.168.0.1\",\n"
    "    \"security_class\": 0,\n"
    "    \"input_len\": 32,\n"
    "    \"output_len\": 8,\n"
    "    \"cycle_us\": 8000\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"status_word\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint16\", \"length\": 2, \"scale\": 0.1,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1,\n"
    "       \"index\": 1, \"byte_offset\": 0, \"length\": 2}}},\n"
    "    {\"name\": \"status_word_io\", \"access\": \"read\",\n"
    "     \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1,\n"
    "       \"index\": 1, \"byte_offset\": 0, \"length\": 2}}},\n"
    "    {\"name\": \"biased\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint16\", \"length\": 2,\n"
    "     \"scale\": 0.1, \"offset\": 10.0,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1,\n"
    "       \"index\": 1, \"byte_offset\": 2, \"length\": 2}}},\n"
    "    {\"name\": \"biased_io\", \"access\": \"read\",\n"
    "     \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1,\n"
    "       \"index\": 1, \"byte_offset\": 2, \"length\": 2}}}\n"
    "  ]\n"
    "}\n";

static int read_io_bytes(fb_runtime_t *rt, const char *name, uint8_t *out, size_t exp_len)
{
    size_t n = 0;
    memset(out, 0, exp_len);
    int rc = fb_read_bytes(rt, name, out, exp_len, &n);
    if (rc != FB_OK || n != exp_len) {
        fprintf(stderr, "FAIL: read %s rc=%d len=%zu (exp %zu)\n", name, rc, n, exp_len);
        g_fail = 1;
        return -1;
    }
    return 0;
}

static int read_io(fb_runtime_t *rt, const char *name, uint8_t out[2])
{
    return read_io_bytes(rt, name, out, 2);
}

typedef struct {
    pn_stack_t *stack;
} pn_ctx_peek_t;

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

static pn_stack_t *stack_of(fb_runtime_t *rt)
{
    if (!rt) {
        return NULL;
    }
    fb_rt_peek_t *p = (fb_rt_peek_t *)rt;
    protocol_adapter_t *a = p->session.adapter;
    if (!a || !a->name || strcmp(a->name, "profinet") != 0 || !a->ctx) {
        return NULL;
    }
    return ((pn_ctx_peek_t *)a->ctx)->stack;
}

static const char *k_a20261230_1_cfg =
    "{\n"
    "  \"protocol\": \"profinet\",\n"
    "  \"device\": {\"name\": \"pn_a20261230_1\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"iface\": \"mock\",\n"
    "    \"device_name\": \"sensor-line1\",\n"
    "    \"vendor_id\": 43981,\n"
    "    \"device_id\": 1,\n"
    "    \"ip\": \"192.168.0.10\",\n"
    "    \"netmask\": \"255.255.255.0\",\n"
    "    \"gateway\": \"192.168.0.1\",\n"
    "    \"security_class\": 0,\n"
    "    \"input_len\": 32,\n"
    "    \"output_len\": 8,\n"
    "    \"cycle_us\": 8000\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"u16_nolen\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 0}}},\n"
    "    {\"name\": \"u16_nolen_raw\", \"access\": \"read\", \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 0}}},\n"
    "    {\"name\": \"u32_nolen\", \"access\": \"read\", \"data_type\": \"uint32\",\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 2}}},\n"
    "    {\"name\": \"u32_nolen_raw\", \"access\": \"read\", \"data_type\": \"bytes\", \"length\": 4,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 2}}},\n"
    "    {\"name\": \"nodt_nolen\", \"access\": \"read\",\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 6}}},\n"
    "    {\"name\": \"nodt_nolen_raw\", \"access\": \"read\", \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 6}}},\n"
    "    {\"name\": \"u64_nolen\", \"access\": \"read\", \"data_type\": \"uint64\",\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 8}}},\n"
    "    {\"name\": \"u64_nolen_raw\", \"access\": \"read\", \"data_type\": \"bytes\", \"length\": 8,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 8}}},\n"
    "    {\"name\": \"u16_len0\", \"access\": \"read\", \"data_type\": \"uint16\", \"length\": 0,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 16}}},\n"
    "    {\"name\": \"u16_len0_raw\", \"access\": \"read\", \"data_type\": \"bytes\", \"length\": 2,\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 16}}},\n"
    "    {\"name\": \"cmd_u16_nolen\", \"access\": \"write\", \"data_type\": \"uint16\",\n"
    "     \"address\": {\"profinet\": {\"slot\": 1, \"subslot\": 1, \"byte_offset\": 0}}}\n"
    "  ]\n"
    "}\n";

static void test_numeric_defaults_a20261230_1(void)
{
    char dir[] = "/tmp/pn_def_XXXXXX";
    if (!mkdtemp(dir)) {
        fprintf(stderr, "mkdtemp: %s\n", strerror(errno));
        g_fail = 1;
        return;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s/pn.json", dir);
    expect(write_file(path, k_a20261230_1_cfg) == 0, "write a20261230_1 cfg");

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "fb_open a20261230_1");
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "open: %s\n", fb_strerror(rc));
        return;
    }
    pn_stack_t *s = stack_of(rt);
    expect(s != NULL, "a20261230_1 stack");

    /* 1. uint16 with omitted length: 300 -> wire 01 2C */
    expect(fb_write_u32(rt, "u16_nolen", 300) == FB_OK, "write u16_nolen");
    uint8_t io2[2];
    if (read_io_bytes(rt, "u16_nolen_raw", io2, 2) == 0) {
        if (!(io2[0] == 0x01 && io2[1] == 0x2C)) {
            char got[16];
            hex2(got, sizeof(got), io2, 2);
            fprintf(stderr, "FAIL: u16_nolen wire got %s, expected 01 2C\n", got);
            g_fail = 1;
        }
    }
    uint32_t val_u16 = 0;
    rc = fb_read_u32(rt, "u16_nolen", &val_u16);
    expect(rc == FB_OK, "read u16_nolen rc");
    if (val_u16 != 300) {
        fprintf(stderr, "FAIL: read u16_nolen got %u want 300\n", val_u16);
        g_fail = 1;
    }

    /* 2. uint32 with omitted length: 70000 -> wire 00 01 11 70 */
    expect(fb_write_u32(rt, "u32_nolen", 70000) == FB_OK, "write u32_nolen");
    uint8_t io4[4];
    if (read_io_bytes(rt, "u32_nolen_raw", io4, 4) == 0) {
        if (!(io4[0] == 0x00 && io4[1] == 0x01 && io4[2] == 0x11 && io4[3] == 0x70)) {
            char got[32];
            hex2(got, sizeof(got), io4, 4);
            fprintf(stderr, "FAIL: u32_nolen wire got %s, expected 00 01 11 70\n", got);
            g_fail = 1;
        }
    }
    uint32_t val_u32 = 0;
    rc = fb_read_u32(rt, "u32_nolen", &val_u32);
    expect(rc == FB_OK, "read u32_nolen rc");
    if (val_u32 != 70000) {
        fprintf(stderr, "FAIL: read u32_nolen got %u want 70000\n", val_u32);
        g_fail = 1;
    }

    /* 3. no data_type and no length (default uint16): 5 -> wire 00 05 */
    expect(fb_write_u32(rt, "nodt_nolen", 5) == FB_OK, "write nodt_nolen");
    if (read_io_bytes(rt, "nodt_nolen_raw", io2, 2) == 0) {
        if (!(io2[0] == 0x00 && io2[1] == 0x05)) {
            char got[16];
            hex2(got, sizeof(got), io2, 2);
            fprintf(stderr, "FAIL: nodt_nolen wire got %s, expected 00 05\n", got);
            g_fail = 1;
        }
    }
    uint32_t val_nodt = 0;
    rc = fb_read_u32(rt, "nodt_nolen", &val_nodt);
    expect(rc == FB_OK, "read nodt_nolen rc");
    if (val_nodt != 5) {
        fprintf(stderr, "FAIL: read nodt_nolen got %u want 5\n", val_nodt);
        g_fail = 1;
    }

    /* 4. uint64 (8-byte type) with omitted length: 0x0102030405060708ULL */
    fb_value_t v64;
    memset(&v64, 0, sizeof(v64));
    v64.type = FB_TYPE_U64;
    v64.v.u64 = 0x0102030405060708ULL;
    expect(fb_write_point(rt, "u64_nolen", &v64) == FB_OK, "write u64_nolen");
    uint8_t io8[8];
    if (read_io_bytes(rt, "u64_nolen_raw", io8, 8) == 0) {
        const uint8_t exp64[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        if (memcmp(io8, exp64, 8) != 0) {
            char got[32];
            hex2(got, sizeof(got), io8, 8);
            fprintf(stderr, "FAIL: u64_nolen wire got %s, expected 01 02 03 04 05 06 07 08\n", got);
            g_fail = 1;
        }
    }
    fb_value_t rv64;
    memset(&rv64, 0, sizeof(rv64));
    rv64.type = FB_TYPE_U64;
    rc = fb_read_point(rt, "u64_nolen", &rv64);
    expect(rc == FB_OK, "read u64_nolen rc");
    if (rv64.v.u64 != 0x0102030405060708ULL) {
        fprintf(stderr, "FAIL: read u64_nolen got 0x%lx want 0x0102030405060708\n", (unsigned long)rv64.v.u64);
        g_fail = 1;
    }

    /* 5. uint16 with length: 0 -> defaults to type size 2 */
    expect(fb_write_u32(rt, "u16_len0", 300) == FB_OK, "write u16_len0");
    if (read_io_bytes(rt, "u16_len0_raw", io2, 2) == 0) {
        if (!(io2[0] == 0x01 && io2[1] == 0x2C)) {
            char got[16];
            hex2(got, sizeof(got), io2, 2);
            fprintf(stderr, "FAIL: u16_len0 wire got %s, expected 01 2C\n", got);
            g_fail = 1;
        }
    }
    uint32_t val_len0 = 0;
    rc = fb_read_u32(rt, "u16_len0", &val_len0);
    expect(rc == FB_OK, "read u16_len0 rc");
    if (val_len0 != 300) {
        fprintf(stderr, "FAIL: read u16_len0 got %u want 300\n", val_len0);
        g_fail = 1;
    }

    /* 6. output point with omitted length read from controller: wire 01 2C -> read 300 */
    if (s) {
        s->output_image[0] = 0x01;
        s->output_image[1] = 0x2C;
    }
    uint32_t val_cmd = 0;
    rc = fb_read_u32(rt, "cmd_u16_nolen", &val_cmd);
    expect(rc == FB_OK, "read cmd_u16_nolen rc");
    if (val_cmd != 300) {
        fprintf(stderr, "FAIL: cmd_u16_nolen got %u want 300\n", val_cmd);
        g_fail = 1;
    }

    fb_close(rt);
}

int main(void)
{
    char dir[] = "/tmp/pn_scale_XXXXXX";
    if (!mkdtemp(dir)) {
        fprintf(stderr, "mkdtemp: %s\n", strerror(errno));
        return 1;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s/pn.json", dir);

    expect(write_file(path, k_cfg) == 0, "write cfg");

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "fb_open");
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "open: %s\n", fb_strerror(rc));
        return 1;
    }

    rc = fb_write_u32(rt, "status_word", 300);
    expect(rc == FB_OK, "fb_write_u32 status_word 300");
    if (rc != FB_OK) {
        fprintf(stderr, "write: %s\n", fb_strerror(rc));
    }

    uint8_t io[2];
    if (read_io(rt, "status_word_io", io) == 0) {
        char got[16];
        hex2(got, sizeof(got), io, 2);
        if (!(io[0] == 0x0B && io[1] == 0xB8)) {
            fprintf(stderr, "IO data bytes: %s (expected 0B B8)\n", got);
            fprintf(stderr, "FAIL: IO data bytes %s, expected 0B B8\n", got);
            g_fail = 1;
        }
    }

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
    if (read_io(rt, "biased_io", io) == 0) {
        char got[16];
        hex2(got, sizeof(got), io, 2);
        if (!(io[0] == 0x0B && io[1] == 0xB8)) {
            fprintf(stderr, "FAIL: offset IO data bytes %s, expected 0B B8\n",
                    got);
            g_fail = 1;
        }
    }
    eng = 0.0f;
    rc = fb_read_f32(rt, "biased", &eng);
    if (!(rc == FB_OK && fabsf(eng - 310.0f) < 1e-3f)) {
        fprintf(stderr, "FAIL: offset read roundtrip %.4f, expected 310.0\n",
                (double)eng);
        g_fail = 1;
    }

    fb_close(rt);

    test_numeric_defaults_a20261230_1();

    if (g_fail) {
        fprintf(stderr, "test_pn_scale: FAILED\n");
        return 1;
    }
    printf("test_pn_scale: OK\n");
    return 0;
}
