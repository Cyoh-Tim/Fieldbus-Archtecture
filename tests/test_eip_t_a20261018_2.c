/*
 * A20261018-2: Class 1 Forward Open sizes must include the 2-byte CIP
 * sequence count (and 4-byte Run/Idle header for O->T when negotiated).
 *
 * A bare assembly size (o2t_size == output_size or t2o_size == input_size)
 * omits the 16-bit sequence count and represents an assembly two bytes
 * smaller than the device's configured assembly, so it must be rejected.
 * Accepted connections produce T->O Connected Data whose byte length matches
 * the negotiated t2o_size (2 + input_size) and consume O->T Connected Data
 * matching o2t_size (2 [+ 4] + output_size).
 *
 * Before the fix, o2t_size_ok() and t2o_size_ok() accept bare asm_sz
 * (output_size=4 / input_size=8), causing Forward Open to succeed and T->O
 * to emit 10 bytes on a connection negotiated for 8 bytes.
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

typedef struct {
    int count;
    uint8_t last_frame[256];
    size_t last_len;
} udp_cap_t;

static int capture_udp(void *ctx, const uint8_t *data, size_t len,
                       uint32_t dst_ip_be, uint16_t dst_port)
{
    (void)dst_ip_be;
    (void)dst_port;
    udp_cap_t *cap = (udp_cap_t *)ctx;
    cap->count++;
    if (len <= sizeof(cap->last_frame)) {
        memcpy(cap->last_frame, data, len);
        cap->last_len = len;
    }
    return 0;
}

static eip_stack_t *make_stack(udp_cap_t *cap)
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
    cfg.rpi_us = 8000;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s) {
        return NULL;
    }
    if (cap) {
        eip_transport_ops_t ops;
        memset(&ops, 0, sizeof(ops));
        ops.udp_send = capture_udp;
        ops.ctx = cap;
        eip_stack_set_transport_ops(s, ops);
    }
    if (eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    uint8_t in[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    eip_stack_write_input(s, 0, in, sizeof(in));
    return s;
}

static uint16_t ncp16(unsigned type, uint16_t size)
{
    return (uint16_t)(((type & 3u) << 13) | (0x2u << 10) | (size & 0x1ffu));
}

static uint32_t ncp32(unsigned type, uint16_t size)
{
    return ((uint32_t)(type & 3u) << 29) | (0x2u << 26) | (uint32_t)size;
}

static size_t send_cip(eip_stack_t *s, uint32_t sess, const uint8_t *cip,
                       size_t cip_len, uint8_t *cip_out, size_t cip_cap)
{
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
        uint16_t length = eip_rd_le16(b + roff + 2);
        roff += 4;
        if (roff + length > bl) {
            return 0;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA && length <= cip_cap) {
            memcpy(cip_out, b + roff, length);
            return length;
        }
        roff += length;
    }
    return 0;
}

static size_t send_fo(eip_stack_t *s, uint32_t sess, int large, uint16_t serial,
                      uint32_t o2t_ncp, uint32_t t2o_ncp, uint16_t cons_cp,
                      uint8_t *cip_out, size_t cip_cap)
{
    uint8_t fo[80];
    size_t off = 0;
    unsigned t2o_type = (unsigned)((t2o_ncp >> (large ? 29 : 13)) & 3u);
    fo[off++] = 0x0A;
    fo[off++] = 0x05;
    eip_wr_le32(fo + off, 0);
    off += 4;
    eip_wr_le32(fo + off, t2o_type == 1u ? 0u : 0x44332211u);
    off += 4;
    eip_wr_le16(fo + off, serial);
    off += 2;
    eip_wr_le16(fo + off, VENDOR);
    off += 2;
    eip_wr_le32(fo + off, ORIG_SERIAL);
    off += 4;
    fo[off++] = 5;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    eip_wr_le32(fo + off, 8000);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, o2t_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)o2t_ncp);
        off += 2;
    }
    eip_wr_le32(fo + off, 8000);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, t2o_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)t2o_ncp);
        off += 2;
    }
    fo[off++] = 0x01; /* Class 1 cyclic */
    fo[off++] = 4;    /* path words */
    fo[off++] = 0x20;
    fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24;
    fo[off++] = 100;
    fo[off++] = 0x2C;
    fo[off++] = (uint8_t)cons_cp;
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
    return send_cip(s, sess, cip, 6 + off, cip_out, cip_cap);
}

static void forward_close(eip_stack_t *s, uint32_t sess, uint16_t serial)
{
    uint8_t cip[18];
    cip[0] = CIP_SVC_FORWARD_CLOSE;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    cip[6] = 0x0A;
    cip[7] = 0x05;
    eip_wr_le16(cip + 8, serial);
    eip_wr_le16(cip + 10, VENDOR);
    eip_wr_le32(cip + 12, ORIG_SERIAL);
    cip[16] = 0;
    cip[17] = 0;
    uint8_t reply[64];
    (void)send_cip(s, sess, cip, sizeof(cip), reply, sizeof(reply));
}

static void expect_size_rejected(const uint8_t *cip, size_t n, int large,
                                 uint16_t serial, uint16_t alt_ext,
                                 const char *msg)
{
    uint8_t want_svc =
        (uint8_t)((large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN) |
                  CIP_SVC_REPLY);
    uint16_t ext = (n >= 6 && cip[3] >= 1) ? eip_rd_le16(cip + 4) : 0xFFFFu;
    int ok = (n == 16 && cip[0] == want_svc && cip[2] == CIP_STATUS_CONN_FAILURE &&
              cip[3] == 1 && (ext == CIP_EXT_CONN_SIZE || ext == alt_ext) &&
              eip_rd_le16(cip + 6) == serial &&
              eip_rd_le16(cip + 8) == VENDOR &&
              eip_rd_le32(cip + 10) == ORIG_SERIAL && cip[14] == 0 &&
              cip[15] == 0);
    if (!ok) {
        fprintf(stderr,
                "FAIL: %s (len=%zu svc=0x%02x status=0x%02x ext=0x%04x)\n",
                msg, n, n > 0 ? cip[0] : 0, n > 2 ? cip[2] : 0, ext);
        g_fail = 1;
    }
}

static size_t send_o2t(eip_stack_t *s, uint32_t o2t, uint32_t seq,
                       int run_idle, const uint8_t *data, uint16_t dlen)
{
    uint8_t io[64];
    size_t ioff = 0;
    uint16_t hdr = run_idle >= 0 ? 4u : 0u;
    eip_wr_le16(io + ioff, 2);
    ioff += 2;
    eip_wr_le16(io + ioff, EIP_ITEM_SEQ_ADDR);
    ioff += 2;
    eip_wr_le16(io + ioff, 8);
    ioff += 2;
    eip_wr_le32(io + ioff, o2t);
    ioff += 4;
    eip_wr_le32(io + ioff, seq);
    ioff += 4;
    eip_wr_le16(io + ioff, EIP_ITEM_CONNECTED_DATA);
    ioff += 2;
    eip_wr_le16(io + ioff, (uint16_t)(2u + hdr + dlen));
    ioff += 2;
    eip_wr_le16(io + ioff, (uint16_t)(seq & 0xffffu));
    ioff += 2;
    if (run_idle >= 0) {
        eip_wr_le32(io + ioff, run_idle ? 1u : 0u);
        ioff += 4;
    }
    if (dlen > 0 && data) {
        memcpy(io + ioff, data, dlen);
        ioff += dlen;
    }
    return (size_t)eip_stack_handle_io(s, io, ioff);
}

static uint16_t t2o_connected_data_len(const uint8_t *frame, size_t len)
{
    if (len < 20 || eip_rd_le16(frame) != 2 ||
        eip_rd_le16(frame + 2) != EIP_ITEM_SEQ_ADDR ||
        eip_rd_le16(frame + 14) != EIP_ITEM_CONNECTED_DATA) {
        return 0;
    }
    return eip_rd_le16(frame + 16);
}

static void test_bare_assembly_size_rejected(int large)
{
    eip_stack_t *s = make_stack(NULL);
    expect(s != NULL, "bare size stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    expect(sess != 0, "bare size session");

    uint8_t cip[64];
    uint32_t o2t_bare = large ? ncp32(2, 4) : ncp16(2, 4);
    uint32_t o2t_ok = large ? ncp32(2, 6) : ncp16(2, 6);
    uint32_t t2o_bare = large ? ncp32(2, 8) : ncp16(2, 8);
    uint32_t t2o_ok = large ? ncp32(2, 10) : ncp16(2, 10);

    size_t n = send_fo(s, sess, large, 0x2001, o2t_bare, t2o_ok, 101, cip,
                       sizeof(cip));
    expect_size_rejected(
        cip, n, large, 0x2001, CIP_EXT_INVALID_O2T_SIZE,
        large ? "Large FO O->T=asm(4) without 2B seq rejected"
              : "Standard FO O->T=asm(4) without 2B seq rejected");
    expect(eip_stack_class1_up(s) == 0, "O->T bare size leaves class1 down");
    if (n >= 4 && cip[2] == 0x00) {
        forward_close(s, sess, 0x2001);
    }

    n = send_fo(s, sess, large, 0x2002, o2t_ok, t2o_bare, 101, cip, sizeof(cip));
    expect_size_rejected(
        cip, n, large, 0x2002, CIP_EXT_INVALID_T2O_SIZE,
        large ? "Large FO T->O=asm(8) without 2B seq rejected"
              : "Standard FO T->O=asm(8) without 2B seq rejected");
    expect(eip_stack_class1_up(s) == 0, "T->O bare size leaves class1 down");
    if (n >= 4 && cip[2] == 0x00) {
        forward_close(s, sess, 0x2002);
    }

    n = send_fo(s, sess, large, 0x2003, o2t_bare, t2o_bare, 101, cip,
                sizeof(cip));
    expect_size_rejected(cip, n, large, 0x2003, CIP_EXT_INVALID_O2T_SIZE,
                         large ? "Large FO both bare sizes rejected"
                               : "Standard FO both bare sizes rejected");
    expect(eip_stack_class1_up(s) == 0, "both bare sizes leave class1 down");
    if (n >= 4 && cip[2] == 0x00) {
        forward_close(s, sess, 0x2003);
    }

    /* Size-only (type=0) bare assembly size must also be rejected. */
    n = send_fo(s, sess, large, 0x2004, 4u, t2o_ok, 101, cip, sizeof(cip));
    expect_size_rejected(cip, n, large, 0x2004, CIP_EXT_INVALID_O2T_SIZE,
                         "size-only O->T=asm(4) rejected");
    if (n >= 4 && cip[2] == 0x00) {
        forward_close(s, sess, 0x2004);
    }
    n = send_fo(s, sess, large, 0x2005, o2t_ok, 8u, 101, cip, sizeof(cip));
    expect_size_rejected(cip, n, large, 0x2005, CIP_EXT_INVALID_T2O_SIZE,
                         "size-only T->O=asm(8) rejected");
    if (n >= 4 && cip[2] == 0x00) {
        forward_close(s, sess, 0x2005);
    }

    /* Intermediate and Run/Idle-on-T->O sizes are also invalid. */
    n = send_fo(s, sess, large, 0x2006, large ? ncp32(2, 8) : ncp16(2, 8),
                t2o_ok, 101, cip, sizeof(cip));
    expect_size_rejected(cip, n, large, 0x2006, CIP_EXT_INVALID_O2T_SIZE,
                         "O->T=asm+4 rejected (must be +2 or +6)");
    n = send_fo(s, sess, large, 0x2007, o2t_ok,
                large ? ncp32(2, 14) : ncp16(2, 14), 101, cip, sizeof(cip));
    expect_size_rejected(cip, n, large, 0x2007, CIP_EXT_INVALID_T2O_SIZE,
                         "T->O=asm+6 rejected (T->O is modeless asm+2)");

    eip_stack_destroy(s);
}

static void test_heartbeat_bare_t2o_rejected(void)
{
    eip_stack_t *s = make_stack(NULL);
    expect(s != NULL, "hb stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t cip[64];

    /* Input Only: O->T heartbeat is 2, T->O bare asm(8) must be rejected. */
    size_t n = send_fo(s, sess, 0, 0x2101, ncp16(2, 2), ncp16(2, 8),
                       EIP_HB_INPUT_ONLY, cip, sizeof(cip));
    expect_size_rejected(cip, n, 0, 0x2101, CIP_EXT_INVALID_T2O_SIZE,
                         "Input Only T->O=asm(8) without 2B seq rejected");
    expect(eip_stack_class1_up(s) == 0, "Input Only bare T->O leaves down");
    if (n >= 4 && cip[2] == 0x00) {
        forward_close(s, sess, 0x2101);
    }

    /* Control: Input Only with T->O=asm+2 (10) succeeds. */
    n = send_fo(s, sess, 0, 0x2102, ncp16(2, 2), ncp16(2, 10),
                EIP_HB_INPUT_ONLY, cip, sizeof(cip));
    expect(n >= 26 && cip[0] == 0xD4 && cip[2] == 0x00,
           "Input Only O->T=2 T->O=asm+2(10) accepted");
    forward_close(s, sess, 0x2102);

    /* Multicast EO producer + Listen Only with bare T->O=asm(8) rejected. */
    n = send_fo(s, sess, 0, 0x2103, ncp16(2, 6), ncp16(1, 10), 101, cip,
                sizeof(cip));
    expect(n >= 26 && cip[0] == 0xD4 && cip[2] == 0x00,
           "multicast EO producer opens");
    n = send_fo(s, sess, 0, 0x2104, ncp16(2, 2), ncp16(1, 8),
                EIP_HB_LISTEN_ONLY, cip, sizeof(cip));
    expect_size_rejected(cip, n, 0, 0x2104, CIP_EXT_INVALID_T2O_SIZE,
                         "Listen Only T->O=asm(8) without 2B seq rejected");

    eip_stack_destroy(s);
}

static void test_accepted_wire_sizes_match_negotiated(int large)
{
    udp_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    eip_stack_t *s = make_stack(&cap);
    expect(s != NULL, "wire stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t cip[64];

    /* 1. Modeless: O->T = 4+2 = 6, T->O = 8+2 = 10. */
    uint32_t o2t_ncp = large ? ncp32(2, 6) : ncp16(2, 6);
    uint32_t t2o_ncp = large ? ncp32(2, 10) : ncp16(2, 10);
    size_t n = send_fo(s, sess, large, 0x2201, o2t_ncp, t2o_ncp, 101, cip,
                       sizeof(cip));
    uint8_t want_svc =
        (uint8_t)((large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN) |
                  CIP_SVC_REPLY);
    expect(n >= 30 && cip[0] == want_svc && cip[2] == 0x00,
           large ? "Large FO modeless asm+2 accepted"
                 : "Standard FO modeless asm+2 accepted");
    uint32_t o2t_id = (n >= 8) ? eip_rd_le32(cip + 4) : 0;
    expect(o2t_id != 0, "o2t conn id assigned");

    const uint8_t pat[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    expect(send_o2t(s, o2t_id, 1, -1, pat, sizeof(pat)) == 0,
           "send 6B O->T modeless");
    uint8_t out[4] = {0};
    expect(eip_stack_read_output(s, 0, out, sizeof(out)) == 4 &&
               memcmp(out, pat, 4) == 0,
           "4B output applied from 6B O->T");

    cap.count = 0;
    eip_stack_poll(s);
    expect(cap.count >= 1, "T->O frame produced");
    expect(t2o_connected_data_len(cap.last_frame, cap.last_len) == 10u,
           "T->O Connected Data length matches negotiated t2o_size=10");

    forward_close(s, sess, 0x2201);

    /* 2. Run/Idle O->T: O->T = 4+6 = 10, T->O = 8+2 = 10. */
    o2t_ncp = large ? ncp32(2, 10) : ncp16(2, 10);
    n = send_fo(s, sess, large, 0x2202, o2t_ncp, t2o_ncp, 101, cip,
                sizeof(cip));
    expect(n >= 30 && cip[0] == want_svc && cip[2] == 0x00,
           large ? "Large FO Run/Idle asm+6 accepted"
                 : "Standard FO Run/Idle asm+6 accepted");
    o2t_id = (n >= 8) ? eip_rd_le32(cip + 4) : 0;
    const uint8_t run_pat[4] = {0x11, 0x22, 0x33, 0x44};
    expect(send_o2t(s, o2t_id, 1, 1, run_pat, sizeof(run_pat)) == 0,
           "send 10B O->T Run");
    expect(eip_stack_read_output(s, 0, out, sizeof(out)) == 4 &&
               memcmp(out, run_pat, 4) == 0,
           "4B output applied from 10B Run/Idle O->T");

    cap.count = 0;
    eip_stack_poll(s);
    expect(cap.count >= 1 &&
               t2o_connected_data_len(cap.last_frame, cap.last_len) == 10u,
           "T->O Connected Data length matches 10 under Run/Idle O->T");

    eip_stack_destroy(s);
}

int main(void)
{
    test_bare_assembly_size_rejected(0);
    test_bare_assembly_size_rejected(1);
    test_heartbeat_bare_t2o_rejected();
    test_accepted_wire_sizes_match_negotiated(0);
    test_accepted_wire_sizes_match_negotiated(1);
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261018_2: FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261018_2: ok\n");
    return 0;
}
