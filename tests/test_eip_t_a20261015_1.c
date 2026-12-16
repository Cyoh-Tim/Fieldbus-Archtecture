/*
 * A20261015-1: eip_cm_forward_open() must verify resp_cap >= 30 for both
 * standard Forward Open (0x54) and Large Forward Open (0x5B).
 *
 * Both replies write 30 bytes (header 4 + O->T/T->O IDs 8 + triad 8 +
 * O->T/T->O APIs 8 + app_reply_size/reserved 2). Previously `need` was
 * `large ? 30 : 26`, allowing a standard Forward Open with resp_cap 26..29
 * to pass the check and overflow the response buffer by up to 4 bytes.
 *
 * When resp_cap < 30, the connection slot and multicast sockaddr reply flag
 * must be rolled back (and config data left untouched), returning 0x01/0x0301
 * via cm_err() (16 bytes, or 0 bytes when resp_cap < 16).
 */
#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_stack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ORIG_VENDOR 0x1337u
#define ORIG_SERIAL 0xCAFEBABEu

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static eip_stack_t *make_stack(void)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    cfg.mock = 1;
    cfg.vendor_id = 0xABCDu;
    cfg.device_type = 12u;
    cfg.product_code = 7u;
    cfg.major_rev = 1u;
    cfg.minor_rev = 1u;
    cfg.input_size = 8u;
    cfg.output_size = 4u;
    cfg.config_size = 4u;
    cfg.input_assembly = 150u;
    cfg.output_assembly = 101u;
    cfg.config_assembly = 100u;
    cfg.rpi_us = 20000u;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s || eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    return s;
}

static size_t build_fo_body(uint8_t *fo, int large, uint16_t serial,
                            uint32_t o2t_ncp, uint32_t t2o_ncp,
                            uint16_t cons_cp, const uint8_t *cfg_bytes,
                            size_t cfg_len)
{
    size_t off = 0;
    fo[off++] = 0x0Au;
    fo[off++] = 0x05u;
    eip_wr_le32(fo + off, 0u);
    off += 4;
    eip_wr_le32(fo + off, 0x44332211u);
    off += 4;
    eip_wr_le16(fo + off, serial);
    off += 2;
    eip_wr_le16(fo + off, ORIG_VENDOR);
    off += 2;
    eip_wr_le32(fo + off, ORIG_SERIAL);
    off += 4;
    fo[off++] = 0u; /* timeout multiplier */
    fo[off++] = 0u;
    fo[off++] = 0u;
    fo[off++] = 0u;
    eip_wr_le32(fo + off, 20000u);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, o2t_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)o2t_ncp);
        off += 2;
    }
    eip_wr_le32(fo + off, 20000u);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, t2o_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)t2o_ncp);
        off += 2;
    }
    fo[off++] = 0x01u; /* Class 1 cyclic */

    size_t path_bytes = 8u + (cfg_bytes ? (2u + cfg_len) : 0u);
    fo[off++] = (uint8_t)(path_bytes / 2u);
    fo[off++] = 0x20u;
    fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24u;
    fo[off++] = 100u;
    if (cfg_bytes) {
        fo[off++] = 0x80u;
        fo[off++] = (uint8_t)(cfg_len / 2u);
        memcpy(fo + off, cfg_bytes, cfg_len);
        off += cfg_len;
    }
    fo[off++] = 0x2Cu;
    fo[off++] = (uint8_t)cons_cp;
    fo[off++] = 0x2Cu;
    fo[off++] = 150u;
    return off;
}

static void check_no_buffer_reply(const uint8_t *resp, size_t resp_len,
                                  int large, uint16_t serial, const char *label)
{
    uint8_t want_svc =
        (uint8_t)((large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN) |
                  CIP_SVC_REPLY);
    expect(resp_len == 16u, label);
    if (resp_len != 16u) {
        return;
    }
    expect(resp[0] == want_svc, "reply service");
    expect(resp[1] == 0x00u, "reserved byte");
    expect(resp[2] == CIP_STATUS_CONN_FAILURE, "general status 0x01");
    expect(resp[3] == 1u, "additional status word count");
    expect(eip_rd_le16(resp + 4) == CIP_EXT_NO_BUFFER,
           "extended status 0x0301");
    expect(eip_rd_le16(resp + 6) == serial, "conn serial echoed");
    expect(eip_rd_le16(resp + 8) == ORIG_VENDOR, "orig vendor echoed");
    expect(eip_rd_le32(resp + 10) == ORIG_SERIAL, "orig serial echoed");
    expect(resp[14] == 0x00u && resp[15] == 0x00u,
           "remaining path size and reserved");
}

static void check_success_reply(const uint8_t *resp, size_t resp_len, int large,
                                uint16_t serial, const char *label)
{
    uint8_t want_svc =
        (uint8_t)((large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN) |
                  CIP_SVC_REPLY);
    expect(resp_len == 30u, label);
    if (resp_len != 30u) {
        return;
    }
    expect(resp[0] == want_svc, "success reply service");
    expect(resp[1] == 0x00u, "success reserved");
    expect(resp[2] == CIP_STATUS_SUCCESS, "success status");
    expect(resp[3] == 0x00u, "success additional status size");
    expect(eip_rd_le32(resp + 4) != 0u, "allocated O->T ID");
    expect(eip_rd_le16(resp + 12) == serial, "success serial echoed");
    expect(eip_rd_le16(resp + 14) == ORIG_VENDOR, "success vendor echoed");
    expect(eip_rd_le32(resp + 16) == ORIG_SERIAL, "success orig serial echoed");
    expect(eip_rd_le32(resp + 20) == 20000u, "O->T API");
    expect(eip_rd_le32(resp + 24) == 20000u, "T->O API");
    expect(resp[28] == 0x00u && resp[29] == 0x00u,
           "app reply size and reserved");
}

static void test_exact_heap_caps(int large)
{
    static const size_t short_caps[] = {26u, 27u, 28u, 29u, 16u};
    uint32_t o2t_ncp = large ? ((0x2u << 29) | (0x2u << 26) | 6u)
                             : ((0x2u << 13) | (0x2u << 10) | 6u);
    uint32_t t2o_ncp = large ? ((0x2u << 29) | (0x2u << 26) | 10u)
                             : ((0x2u << 13) | (0x2u << 10) | 10u);
    const uint8_t cfg_val[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
    const uint8_t zero_cfg[4] = {0u, 0u, 0u, 0u};

    for (size_t i = 0; i < sizeof(short_caps) / sizeof(short_caps[0]); i++) {
        size_t cap = short_caps[i];
        eip_stack_t *s = make_stack();
        expect(s != NULL, "stack create for short cap");
        if (!s) {
            return;
        }

        uint16_t serial = (uint16_t)(0x1000u + (uint16_t)i);
        uint8_t fo[128];
        size_t fo_len = build_fo_body(fo, large, serial, o2t_ncp, t2o_ncp,
                                      101u, cfg_val, sizeof(cfg_val));

        /* Exact-size heap allocation so ASan detects any 1-byte overflow. */
        uint8_t *resp = (uint8_t *)malloc(cap);
        expect(resp != NULL, "malloc exact short resp");
        if (!resp) {
            eip_stack_destroy(s);
            return;
        }
        memset(resp, 0x5Au, cap);

        size_t resp_len = 999u;
        int rc = eip_cm_forward_open(s, fo, fo_len, large, resp, cap, &resp_len);
        expect(rc == 0, "short cap rc == 0");
        check_no_buffer_reply(resp, resp_len, large, serial,
                              "short cap returns 16-byte 0x01/0x0301");
        expect(eip_stack_class1_up(s) == 0,
               "no connection installed on short cap");
        expect((eip_identity_status(s) & 0x0001u) == 0u,
               "identity not Owned on short cap");
        expect(s->rr_reply_t2o_sockaddr == 0,
               "rr_reply_t2o_sockaddr cleared on short cap");
        expect(memcmp(s->config_data, zero_cfg, sizeof(zero_cfg)) == 0,
               "config_data untouched when Forward Open fails on resp_cap");
        free(resp);

        /* Same triad must succeed once resp_cap is >= 30 (slot was rolled back). */
        uint8_t *ok_resp = (uint8_t *)malloc(30u);
        expect(ok_resp != NULL, "malloc exact 30-byte resp");
        if (ok_resp) {
            memset(ok_resp, 0x5Au, 30u);
            size_t ok_len = 0;
            rc = eip_cm_forward_open(s, fo, fo_len, large, ok_resp, 30u,
                                     &ok_len);
            expect(rc == 0, "cap=30 rc == 0");
            check_success_reply(ok_resp, ok_len, large, serial,
                                "cap=30 succeeds with 30-byte reply");
            expect(eip_stack_class1_up(s) == 1,
                   "connection installed on cap=30");
            expect((eip_identity_status(s) & 0x0001u) != 0u,
                   "identity Owned on cap=30");
            expect(memcmp(s->config_data, cfg_val, sizeof(cfg_val)) == 0,
                   "config_data applied on cap=30");
            free(ok_resp);
        }
        eip_stack_destroy(s);
    }
}

static void test_tiny_and_null_caps(int large)
{
    static const size_t tiny_caps[] = {15u, 4u, 1u};
    uint32_t o2t_ncp = large ? ((0x2u << 29) | (0x2u << 26) | 6u)
                             : ((0x2u << 13) | (0x2u << 10) | 6u);
    uint32_t t2o_ncp = large ? ((0x2u << 29) | (0x2u << 26) | 10u)
                             : ((0x2u << 13) | (0x2u << 10) | 10u);

    eip_stack_t *s = make_stack();
    expect(s != NULL, "stack create for tiny cap");
    if (!s) {
        return;
    }
    uint8_t fo[128];
    size_t fo_len = build_fo_body(fo, large, 0x2001u, o2t_ncp, t2o_ncp, 101u,
                                  NULL, 0u);

    for (size_t i = 0; i < sizeof(tiny_caps) / sizeof(tiny_caps[0]); i++) {
        size_t cap = tiny_caps[i];
        uint8_t *resp = (uint8_t *)malloc(cap);
        expect(resp != NULL, "malloc tiny resp");
        if (!resp) {
            eip_stack_destroy(s);
            return;
        }
        memset(resp, 0x5Au, cap);
        size_t resp_len = 999u;
        int rc = eip_cm_forward_open(s, fo, fo_len, large, resp, cap, &resp_len);
        expect(rc == 0, "tiny cap rc == 0");
        expect(resp_len == 0u, "tiny cap (<16) returns empty cm_err");
        expect(eip_stack_class1_up(s) == 0, "no connection on tiny cap");
        free(resp);
    }

    size_t zero_len = 999u;
    uint8_t one = 0x5Au;
    expect(eip_cm_forward_open(s, fo, fo_len, large, &one, 0u, &zero_len) == 0,
           "cap=0 rc == 0");
    expect(zero_len == 0u, "cap=0 returns empty reply");
    expect(one == 0x5Au, "cap=0 does not write resp");
    expect(eip_stack_class1_up(s) == 0, "no connection on cap=0");

    zero_len = 999u;
    expect(eip_cm_forward_open(s, fo, fo_len, large, NULL, 30u, &zero_len) == 0,
           "NULL resp rc == 0");
    expect(zero_len == 0u, "NULL resp returns empty reply");
    expect(eip_stack_class1_up(s) == 0, "no connection on NULL resp");

    eip_stack_destroy(s);
}

static void test_multicast_rollback_and_existing_conn_intact(void)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "stack create for mcast rollback");
    if (!s) {
        return;
    }

    uint32_t o2t_ncp = (0x2u << 13) | (0x2u << 10) | 6u;
    uint32_t t2o_mcast_ncp = (0x1u << 13) | (0x2u << 10) | 10u;
    uint8_t fo[128];
    size_t fo_len = build_fo_body(fo, 0, 0x3001u, o2t_ncp, t2o_mcast_ncp, 101u,
                                  NULL, 0u);

    /* Multicast T->O sets rr_reply_t2o_sockaddr=1 before checking resp_cap. */
    uint8_t *short_resp = (uint8_t *)malloc(28u);
    expect(short_resp != NULL, "malloc 28-byte resp for mcast");
    if (!short_resp) {
        eip_stack_destroy(s);
        return;
    }
    size_t resp_len = 0;
    int rc = eip_cm_forward_open(s, fo, fo_len, 0, short_resp, 28u, &resp_len);
    expect(rc == 0, "mcast cap=28 rc == 0");
    check_no_buffer_reply(short_resp, resp_len, 0, 0x3001u,
                          "mcast cap=28 returns 0x01/0x0301");
    expect(s->rr_reply_t2o_sockaddr == 0,
           "mcast cap=28 clears rr_reply_t2o_sockaddr");
    expect(eip_stack_class1_up(s) == 0,
           "mcast cap=28 installs no connection");
    free(short_resp);

    /* Same multicast triad succeeds at cap=30 and becomes the producer. */
    uint8_t *ok_resp = (uint8_t *)malloc(30u);
    expect(ok_resp != NULL, "malloc 30-byte resp for mcast");
    if (ok_resp) {
        size_t ok_len = 0;
        rc = eip_cm_forward_open(s, fo, fo_len, 0, ok_resp, 30u, &ok_len);
        expect(rc == 0, "mcast cap=30 rc == 0");
        check_success_reply(ok_resp, ok_len, 0, 0x3001u,
                            "mcast cap=30 succeeds");
        expect(s->rr_reply_t2o_sockaddr == 1,
               "mcast cap=30 sets rr_reply_t2o_sockaddr");
        expect(eip_stack_class1_up(s) == 1, "mcast connection up");
        free(ok_resp);
    }

    /* Second (Input Only) FO with cap=29 must fail without harming slot 0. */
    uint32_t io_o2t_ncp = (0x2u << 13) | (0x2u << 10) | 2u;
    size_t io_len = build_fo_body(fo, 0, 0x3002u, io_o2t_ncp, t2o_mcast_ncp,
                                  EIP_HB_INPUT_ONLY, NULL, 0u);
    uint8_t *io_resp = (uint8_t *)malloc(29u);
    expect(io_resp != NULL, "malloc 29-byte resp for input-only");
    if (io_resp) {
        s->rr_reply_t2o_sockaddr = 0;
        size_t io_resp_len = 0;
        rc = eip_cm_forward_open(s, fo, io_len, 0, io_resp, 29u, &io_resp_len);
        expect(rc == 0, "input-only cap=29 rc == 0");
        check_no_buffer_reply(io_resp, io_resp_len, 0, 0x3002u,
                              "input-only cap=29 returns 0x01/0x0301");
        expect(s->rr_reply_t2o_sockaddr == 0,
               "input-only cap=29 clears rr_reply_t2o_sockaddr");
        int used = 0;
        for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
            if (s->class1[i].in_use) {
                used++;
            }
        }
        expect(used == 1, "existing EO connection intact, second slot free");
        free(io_resp);
    }

    eip_stack_destroy(s);
}

static void test_larger_cap_succeeds(void)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "stack create for cap=64");
    if (!s) {
        return;
    }
    uint8_t fo[128];
    size_t fo_len = build_fo_body(
        fo, 0, 0x4001u, (0x2u << 13) | (0x2u << 10) | 6u,
        (0x2u << 13) | (0x2u << 10) | 10u, 101u, NULL, 0u);
    uint8_t *resp = (uint8_t *)malloc(64u);
    expect(resp != NULL, "malloc 64-byte resp");
    if (resp) {
        size_t resp_len = 0;
        int rc = eip_cm_forward_open(s, fo, fo_len, 0, resp, 64u, &resp_len);
        expect(rc == 0, "cap=64 rc == 0");
        check_success_reply(resp, resp_len, 0, 0x4001u,
                            "cap=64 succeeds with 30-byte reply");
        expect(eip_stack_class1_up(s) == 1, "connection up on cap=64");
        free(resp);
    }
    eip_stack_destroy(s);
}

int main(void)
{
    test_exact_heap_caps(0);
    test_exact_heap_caps(1);
    test_tiny_and_null_caps(0);
    test_tiny_and_null_caps(1);
    test_multicast_rollback_and_existing_conn_intact();
    test_larger_cap_succeeds();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261015_1: FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261015_1: PASS\n");
    return 0;
}
