/*
 * A20261018-1: Class 1 O->T length mismatch must drop the packet and leave
 * the output assembly untouched.
 *
 * Fixed-size Class 1 connections carry:
 *   - 2-byte CIP sequence count
 *   - optional 4-byte 32-bit Run/Idle header (when negotiated as asm+6)
 *   - exact output_size bytes of output assembly data
 *
 * Before the fix eip_io_handle_udp() stripped 2 bytes (and 4 bytes when
 * Run/Idle) and copied min(remaining, output_size) bytes into output_data,
 * mixing partial short frames into the output image and truncating long
 * frames instead of dropping them.
 *
 * This file uses only public stack headers (registered via fb_add_item_tests).
 */
#include "eip_endian.h"
#include "eip_stack.h"

#include <stdio.h>
#include <string.h>

#define VENDOR 0x1337u
#define ORIG_SERIAL 0xCAFEBABEu

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void expect_output(eip_stack_t *s, const uint8_t want[4],
                          const char *msg)
{
    uint8_t got[4] = {0};
    int n = eip_stack_read_output(s, 0, got, sizeof(got));
    if (n != 4 || memcmp(got, want, 4) != 0) {
        fprintf(stderr,
                "FAIL: %s (got %d bytes %02X %02X %02X %02X, "
                "want %02X %02X %02X %02X)\n",
                msg, n, got[0], got[1], got[2], got[3], want[0], want[1],
                want[2], want[3]);
        g_fail = 1;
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
    if (eip_stack_handle_encap(s, req, sizeof(req), resp, sizeof(resp), &n) !=
            0 ||
        n < 8) {
        return 0;
    }
    return eip_rd_le32(resp + 4);
}

static uint32_t open_o2t(eip_stack_t *s, uint32_t sess, uint16_t serial,
                         uint16_t o2t_size)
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
    eip_wr_le16(fo + off, VENDOR);
    off += 2;
    eip_wr_le32(fo + off, ORIG_SERIAL);
    off += 4;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    eip_wr_le32(fo + off, 20000);
    off += 4;
    eip_wr_le16(fo + off, (uint16_t)((0x2u << 13) | (0x2u << 10) | o2t_size));
    off += 2;
    eip_wr_le32(fo + off, 20000);
    off += 4;
    eip_wr_le16(fo + off, (uint16_t)((0x2u << 13) | (0x2u << 10) | 10u));
    off += 2;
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
    cip[0] = CIP_SVC_FORWARD_OPEN;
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
        if (type == EIP_ITEM_UNCONNECTED_DATA && length >= 12 &&
            b[roff] == (CIP_SVC_FORWARD_OPEN | CIP_SVC_REPLY) &&
            b[roff + 2] == 0x00) {
            return eip_rd_le32(b + roff + 4);
        }
        roff += length;
    }
    return 0;
}

static size_t build_raw_o2t(uint8_t *io, uint32_t o2t, uint32_t encap_seq,
                            const uint8_t *connected_data, uint16_t cd_len)
{
    size_t ioff = 0;
    eip_wr_le16(io + ioff, 2);
    ioff += 2;
    eip_wr_le16(io + ioff, EIP_ITEM_SEQ_ADDR);
    ioff += 2;
    eip_wr_le16(io + ioff, 8);
    ioff += 2;
    eip_wr_le32(io + ioff, o2t);
    ioff += 4;
    eip_wr_le32(io + ioff, encap_seq);
    ioff += 4;
    eip_wr_le16(io + ioff, EIP_ITEM_CONNECTED_DATA);
    ioff += 2;
    eip_wr_le16(io + ioff, cd_len);
    ioff += 2;
    if (cd_len > 0 && connected_data) {
        memcpy(io + ioff, connected_data, cd_len);
        ioff += cd_len;
    }
    return ioff;
}

static size_t build_modeless_o2t(uint8_t *io, uint32_t o2t, uint32_t encap_seq,
                                 uint16_t cip_seq, const uint8_t *data,
                                 uint16_t dlen)
{
    uint8_t cd[64];
    eip_wr_le16(cd, cip_seq);
    if (dlen > 0 && data) {
        memcpy(cd + 2, data, dlen);
    }
    return build_raw_o2t(io, o2t, encap_seq, cd, (uint16_t)(2u + dlen));
}

static size_t build_run_idle_o2t(uint8_t *io, uint32_t o2t, uint32_t encap_seq,
                                 uint16_t cip_seq, int run, const uint8_t *data,
                                 uint16_t dlen)
{
    uint8_t cd[64];
    eip_wr_le16(cd, cip_seq);
    eip_wr_le32(cd + 2, run ? 0x00000001u : 0x00000000u);
    if (dlen > 0 && data) {
        memcpy(cd + 6, data, dlen);
    }
    return build_raw_o2t(io, o2t, encap_seq, cd, (uint16_t)(6u + dlen));
}

static void test_modeless_lengths(void)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "modeless stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    expect(sess != 0, "modeless session");
    uint32_t o2t = open_o2t(s, sess, 0x4101, 6); /* output 4 + seq 2 */
    expect(o2t != 0, "modeless FO o2t_size=6");
    if (o2t == 0) {
        eip_stack_destroy(s);
        return;
    }

    uint8_t io[96];
    const uint8_t good[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t short2[2] = {0x11, 0x22};
    const uint8_t long8[8] = {0x55, 0x55, 0x55, 0x55, 0x66, 0x66, 0x66, 0x66};
    const uint8_t next_good[4] = {0xDE, 0xAD, 0xBE, 0xEF};

    /* 1. Exact length (2 + 4 = 6 bytes). */
    size_t n = build_modeless_o2t(io, o2t, 1, 1, good, sizeof(good));
    expect(eip_stack_handle_io(s, io, n) == 0, "exact modeless O->T");
    expect_output(s, good, "exact modeless O->T updates output");

    /* 2. Short length (2 + 2 = 4 bytes) must not overwrite first bytes. */
    n = build_modeless_o2t(io, o2t, 2, 2, short2, sizeof(short2));
    expect(eip_stack_handle_io(s, io, n) == 0, "short modeless O->T handled");
    expect_output(s, good, "short modeless O->T leaves output unchanged");

    /* 3. Long length (2 + 8 = 10 bytes) must not truncate and apply. */
    n = build_modeless_o2t(io, o2t, 3, 3, long8, sizeof(long8));
    expect(eip_stack_handle_io(s, io, n) == 0, "long modeless O->T handled");
    expect_output(s, good, "long modeless O->T leaves output unchanged");

    /* 4. Missing/truncated CIP sequence (< 2 bytes) must be dropped too. */
    uint8_t one = 0x77;
    n = build_raw_o2t(io, o2t, 4, &one, 1);
    expect(eip_stack_handle_io(s, io, n) == 0, "1B connected data handled");
    expect_output(s, good, "1B connected data leaves output unchanged");

    /* 5. Rejected packets must not poison encap or CIP sequence state. */
    n = build_modeless_o2t(io, o2t, 2, 2, next_good, sizeof(next_good));
    expect(eip_stack_handle_io(s, io, n) == 0,
           "exact modeless O->T at seq=2 after dropped mismatches");
    expect_output(s, next_good,
                  "valid seq=2 applies after mismatched lengths at seq 2..4");

    eip_stack_destroy(s);
}

static void test_run_idle_lengths(void)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "run/idle stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    expect(sess != 0, "run/idle session");
    uint32_t o2t = open_o2t(s, sess, 0x4201, 10); /* output 4 + seq 2 + hdr 4 */
    expect(o2t != 0, "run/idle FO o2t_size=10");
    if (o2t == 0) {
        eip_stack_destroy(s);
        return;
    }

    uint8_t io[96];
    const uint8_t good[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t short2[2] = {0x11, 0x22};
    const uint8_t long6[6] = {0x99, 0x99, 0x99, 0x99, 0x88, 0x88};
    const uint8_t next_good[4] = {0x12, 0x34, 0x56, 0x78};
    const uint8_t zeros[4] = {0x00, 0x00, 0x00, 0x00};

    /* 1. Exact Run/Idle length (2 + 4 + 4 = 10 bytes). */
    size_t n = build_run_idle_o2t(io, o2t, 1, 1, 1, good, sizeof(good));
    expect(eip_stack_handle_io(s, io, n) == 0, "exact run/idle O->T");
    expect_output(s, good, "exact run/idle O->T updates output");

    /* 2. Short Run packet (2 + 4 + 2 = 8 bytes != 10) must be dropped. */
    n = build_run_idle_o2t(io, o2t, 2, 2, 1, short2, sizeof(short2));
    expect(eip_stack_handle_io(s, io, n) == 0, "short run/idle Run handled");
    expect_output(s, good, "short run/idle Run leaves output unchanged");

    /* 3. Short Idle packet (8 bytes != 10) must not clear output. */
    n = build_run_idle_o2t(io, o2t, 3, 3, 0, short2, sizeof(short2));
    expect(eip_stack_handle_io(s, io, n) == 0, "short run/idle Idle handled");
    expect_output(s, good, "short run/idle Idle leaves output unchanged");

    /* 4. Header-only (6 bytes != 10) or modeless-shaped 4B data (6 bytes) dropped. */
    n = build_run_idle_o2t(io, o2t, 4, 4, 1, NULL, 0);
    expect(eip_stack_handle_io(s, io, n) == 0, "header-only run/idle handled");
    expect_output(s, good, "header-only run/idle leaves output unchanged");

    /* 5. Truncated Run/Idle header (4 bytes != 10) dropped. */
    uint8_t trunc[4] = {0x05, 0x00, 0x01, 0x00};
    n = build_raw_o2t(io, o2t, 5, trunc, sizeof(trunc));
    expect(eip_stack_handle_io(s, io, n) == 0, "short header run/idle handled");
    expect_output(s, good, "short header run/idle leaves output unchanged");

    /* 6. Long Run/Idle packet (2 + 4 + 6 = 12 bytes != 10) dropped. */
    n = build_run_idle_o2t(io, o2t, 6, 6, 1, long6, sizeof(long6));
    expect(eip_stack_handle_io(s, io, n) == 0, "long run/idle handled");
    expect_output(s, good, "long run/idle leaves output unchanged");

    /* 7. Exact Run packet with seq=2 works (bad packets did not advance seq). */
    n = build_run_idle_o2t(io, o2t, 2, 2, 1, next_good, sizeof(next_good));
    expect(eip_stack_handle_io(s, io, n) == 0,
           "exact run/idle at seq=2 after dropped mismatches");
    expect_output(s, next_good, "valid seq=2 run/idle updates output");

    /* 8. Exact Idle packet clears output as expected. */
    n = build_run_idle_o2t(io, o2t, 3, 3, 0, good, sizeof(good));
    expect(eip_stack_handle_io(s, io, n) == 0, "exact idle packet");
    expect_output(s, zeros, "exact idle packet clears output");

    eip_stack_destroy(s);
}

static void test_legacy_o2t_size_compat(void)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "legacy stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    expect(sess != 0, "legacy session");
    /* Pre-A20261018-2 CTT/test_eip_stack FO negotiates o2t_size=output_size
     * while sending 2 + output_size on the wire. */
    uint32_t o2t = open_o2t(s, sess, 0x4301, 4);
    expect(o2t != 0, "legacy FO o2t_size=4");
    if (o2t == 0) {
        eip_stack_destroy(s);
        return;
    }

    uint8_t io[96];
    const uint8_t good[4] = {0x31, 0x32, 0x33, 0x34};
    const uint8_t short2[2] = {0x99, 0x88};

    size_t n = build_modeless_o2t(io, o2t, 1, 1, good, sizeof(good));
    expect(eip_stack_handle_io(s, io, n) == 0, "legacy 2+4 O->T");
    expect_output(s, good, "legacy 2+4 O->T updates output");

    n = build_modeless_o2t(io, o2t, 2, 2, short2, sizeof(short2));
    expect(eip_stack_handle_io(s, io, n) == 0, "legacy short O->T handled");
    expect_output(s, good, "legacy short O->T leaves output unchanged");

    eip_stack_destroy(s);
}

int main(void)
{
    test_modeless_lengths();
    test_run_idle_lengths();
    test_legacy_o2t_size_compat();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261018_1: FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261018_1: ok\n");
    return 0;
}
