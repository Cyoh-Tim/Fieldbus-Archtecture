/*
 * A20261018-6: Null Forward Open (both O->T and T->O NCP connection types are
 * Null) must be rejected with 0x01/0x0132 (Null Forward Open Not Supported),
 * and must not occupy an Exclusive Owner connection slot.
 *
 * Before the fix:
 *   - Both NCP connection types being Null (0) was accepted as a normal
 *     Exclusive Owner Class 1 connection.
 *   - Subsequent normal Point-to-Point Forward Open requests were blocked
 *     with 0x01/0x0106 (Ownership Conflict) until watchdog timeout.
 *
 * Fix:
 *   - When both o2t_type == 0 and t2o_type == 0, reject with 0x01 / 0x0132.
 *   - Forward Open senders (CTT, unit tests, sw_master) specify Point-to-point
 *     connection type (16-bit 0x4000, Large 0x40000000).
 */
#include "eip_endian.h"
#include "eip_stack.h"

#include <stdio.h>
#include <string.h>

#define VENDOR 0x1337u
#define ORIG_SERIAL 0xCAFEBABEu
#define EXT_OWNERSHIP_CONFLICT 0x0106u

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    } else {
        printf("PASS: %s\n", msg);
    }
}

static eip_stack_t *make_stack(void)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    cfg.mock = 1;
    cfg.input_size = 8;
    cfg.output_size = 4;
    cfg.input_assembly = 150;
    cfg.output_assembly = 101;
    cfg.config_assembly = 100;
    cfg.rpi_us = 20000;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s || eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    return s;
}

static uint32_t test_register(eip_stack_t *s)
{
    uint8_t req[EIP_ENCAP_HDR_SIZE + 4];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req + 0, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(req + 2, 4);
    eip_wr_le16(req + 24, 1);
    uint8_t resp[64];
    size_t n = 0;
    if (eip_stack_handle_encap(s, req, sizeof(req), resp, sizeof(resp), &n) != 0 ||
        n < EIP_ENCAP_HDR_SIZE) {
        return 0;
    }
    return eip_rd_le32(resp + 4);
}

static size_t send_fo(eip_stack_t *s, uint32_t sess, int large, uint16_t serial,
                      uint16_t vendor, uint32_t orig_serial,
                      uint32_t o2t_ncp, uint32_t t2o_ncp,
                      uint8_t *cip_reply, size_t reply_cap)
{
    uint8_t fo[80];
    size_t off = 0;
    fo[off++] = 0x0A;
    fo[off++] = 0x05;
    eip_wr_le32(fo + off, 0);
    off += 4;
    eip_wr_le32(fo + off, 0x44332211u);
    off += 4;
    eip_wr_le16(fo + off, serial);
    off += 2;
    eip_wr_le16(fo + off, vendor);
    off += 2;
    eip_wr_le32(fo + off, orig_serial);
    off += 4;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    eip_wr_le32(fo + off, 20000);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, o2t_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)o2t_ncp);
        off += 2;
    }
    eip_wr_le32(fo + off, 20000);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, t2o_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)t2o_ncp);
        off += 2;
    }
    fo[off++] = 0x01; /* Class 1 cyclic */
    fo[off++] = 4;    /* words */
    fo[off++] = 0x20;
    fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24;
    fo[off++] = 100;
    fo[off++] = 0x2C;
    fo[off++] = 101;
    fo[off++] = 0x2C;
    fo[off++] = 150;

    uint8_t cip[128];
    cip[0] = large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    memcpy(cip + 6, fo, off);
    size_t cip_len = 6 + off;

    uint8_t body[192];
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
    eip_wr_le16(body + boff, (uint16_t)cip_len);
    boff += 2;
    memcpy(body + boff, cip, cip_len);
    boff += cip_len;

    uint8_t req[EIP_ENCAP_HDR_SIZE + 192];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)boff);
    eip_wr_le32(req + 4, sess);
    memcpy(req + EIP_ENCAP_HDR_SIZE, body, boff);

    uint8_t resp[512];
    size_t resp_len = 0;
    if (eip_stack_handle_encap(s, req, EIP_ENCAP_HDR_SIZE + boff, resp,
                               sizeof(resp), &resp_len) != 0 ||
        resp_len < EIP_ENCAP_HDR_SIZE + 16) {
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
        uint16_t length = eip_rd_le16(b + roff + 2);
        roff += 4;
        if (roff + length > bl) {
            return 0;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA) {
            size_t copy_len = length < reply_cap ? length : reply_cap;
            memcpy(cip_reply, b + roff, copy_len);
            return copy_len;
        }
        roff += length;
    }
    return 0;
}

static void test_null_forward_open_standard(void)
{
    printf("=== Test: Standard Null Forward Open rejected with 0x01/0x0132 ===\n");
    eip_stack_t *s = make_stack();
    expect(s != NULL, "create stack");
    if (!s) return;
    uint32_t sess = test_register(s);
    expect(sess != 0, "register session");

    /* Null Forward Open: size 6 and 10, connection type bits 13-14 are 0 (Null) */
    uint8_t reply[64];
    size_t n = send_fo(s, sess, 0, 0x1001, VENDOR, ORIG_SERIAL, 6u, 10u,
                       reply, sizeof(reply));
    expect(n >= 6, "received CIP reply to Null FO");
    if (n >= 6) {
        expect(reply[0] == 0xD4, "reply service is 0xD4 (Forward Open reply)");
        expect(reply[2] == 0x01, "general status is 0x01 (Connection failure)");
        uint16_t ext = eip_rd_le16(reply + 4);
        expect(ext == CIP_EXT_NULL_FO_NOT_SUPPORTED,
               "extended status is 0x0132 (Null Forward Open not supported)");
    }
    expect(eip_stack_class1_up(s) == 0, "Null FO did not bring Class 1 up");

    /* Subsequent normal Point-to-Point FO from different triad must SUCCEED */
    uint32_t p2p_o2t = 0x4000u | 6u;
    uint32_t p2p_t2o = 0x4000u | 10u;
    n = send_fo(s, sess, 0, 0x1002, VENDOR, 0x11112222u, p2p_o2t, p2p_t2o,
                reply, sizeof(reply));
    expect(n >= 4, "received CIP reply to normal P2P FO");
    if (n >= 4) {
        expect(reply[0] == 0xD4, "reply service is 0xD4");
        expect(reply[2] == 0x00, "normal P2P FO succeeded (not blocked by Null FO)");
    }
    expect(eip_stack_class1_up(s) == 1, "Class 1 is now up for P2P connection");

    eip_stack_destroy(s);
}

static void test_null_forward_open_large(void)
{
    printf("=== Test: Large Null Forward Open rejected with 0x01/0x0132 ===\n");
    eip_stack_t *s = make_stack();
    expect(s != NULL, "create stack");
    if (!s) return;
    uint32_t sess = test_register(s);
    expect(sess != 0, "register session");

    /* Large Null Forward Open: bits 29-30 are 0 (Null) */
    uint8_t reply[64];
    size_t n = send_fo(s, sess, 1, 0x2001, VENDOR, ORIG_SERIAL, 6u, 10u,
                       reply, sizeof(reply));
    expect(n >= 6, "received CIP reply to Large Null FO");
    if (n >= 6) {
        expect(reply[0] == 0xDB, "reply service is 0xDB (Large Forward Open reply)");
        expect(reply[2] == 0x01, "general status is 0x01 (Connection failure)");
        uint16_t ext = eip_rd_le16(reply + 4);
        expect(ext == CIP_EXT_NULL_FO_NOT_SUPPORTED,
               "extended status is 0x0132 (Null Forward Open not supported)");
    }
    expect(eip_stack_class1_up(s) == 0, "Large Null FO did not bring Class 1 up");

    /* Subsequent normal Large Point-to-Point FO must SUCCEED */
    uint32_t p2p_o2t = 0x40000000u | 6u;
    uint32_t p2p_t2o = 0x40000000u | 10u;
    n = send_fo(s, sess, 1, 0x2002, VENDOR, 0x11112222u, p2p_o2t, p2p_t2o,
                reply, sizeof(reply));
    expect(n >= 4, "received CIP reply to Large P2P FO");
    if (n >= 4) {
        expect(reply[0] == 0xDB, "reply service is 0xDB");
        expect(reply[2] == 0x00, "normal Large P2P FO succeeded");
    }
    expect(eip_stack_class1_up(s) == 1, "Class 1 is now up for Large P2P connection");

    eip_stack_destroy(s);
}

int main(void)
{
    test_null_forward_open_standard();
    test_null_forward_open_large();
    if (g_fail) {
        fprintf(stderr, "\n--- OVERALL RESULT: FAILED ---\n");
        return 1;
    }
    printf("\n--- OVERALL RESULT: PASSED ---\n");
    return 0;
}
