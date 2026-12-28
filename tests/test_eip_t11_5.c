/*
 * T11-5: Exclusive Owner ownership, and NCP connection type.
 *
 * A second Exclusive Owner Forward Open for the same output assembly, from
 * a different connection triad, must be rejected with General Status 0x01
 * and extended status 0x0106 (ownership conflict). The unsuccessful reply
 * uses the T11-3 Connection Manager shape: extended status, triad, Remaining
 * Path Size. The first owner stays up and keeps the output image. The same
 * triad is still 0x0100 (duplicate), not 0x0106. After Forward Close of the
 * owner, a new triad may open.
 *
 * Network connection type 1 (Multicast) and 3 (Reserved) are rejected:
 * T->O with 0x0124, O->T with 0x0123, same reply shape. Type 0 (Null) and
 * 2 (Point-to-point) are accepted. 16-bit NCP uses bits 13-14. Large
 * Forward Open uses 32-bit NCP bits 29-30. The EDS Connection1 dword
 * advertises T->O point-to-point only.
 *
 * Wire values are the CIP Vol 1 Connection Manager codes named in
 * docs/protocols/ethernetip.md (6.3, 6.6, C.2). This file does not include
 * the stack's private headers.
 */
#include "eip_endian.h"
#include "eip_stack.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define EXT_CONN_IN_USE 0x0100
#define EXT_OWNERSHIP_CONFLICT 0x0106
#define EXT_CONN_NOT_FOUND 0x0107
#define EXT_INVALID_O2T_TYPE 0x0123
#define EXT_INVALID_T2O_TYPE 0x0124
#define EXT_NULL_FO_NOT_SUPPORTED 0x0132

#ifndef T11_5_EDS_PATH
#define T11_5_EDS_PATH "stacks/ethernetip/eds/FieldbusSensor.eds"
#endif

#define VENDOR 0x1337
#define ORIG_SERIAL 0xCAFEBABEu

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void dump_cip(const char *msg, const uint8_t *cip, size_t n)
{
    fprintf(stderr, "FAIL: %s (len=%zu cip", msg, n);
    for (size_t i = 0; i < n && i < 40; i++) {
        fprintf(stderr, " %02X", cip[i]);
    }
    fprintf(stderr, ")\n");
    g_fail = 1;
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
        0) {
        return 0;
    }
    if (n < 8) {
        return 0;
    }
    return eip_rd_le32(resp + 4);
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

/* Exclusive-owner path: Assembly class, config 100, O→T 101, T→O 150. */
static size_t append_path(uint8_t *fo, size_t off)
{
    fo[off++] = 4; /* words */
    fo[off++] = 0x20;
    fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24;
    fo[off++] = 100;
    fo[off++] = 0x2C;
    fo[off++] = 101;
    fo[off++] = 0x2C;
    fo[off++] = 150;
    return off;
}

static size_t build_fo(uint8_t *fo, int large, uint16_t serial, uint32_t orig,
                       uint32_t o2t_ncp, uint32_t t2o_ncp)
{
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
    eip_wr_le32(fo + off, orig);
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
    fo[off++] = 0x01; /* class 1 cyclic */
    return append_path(fo, off);
}

static size_t send_cip(eip_stack_t *s, uint32_t sess, const uint8_t *cip,
                       size_t cip_len, uint8_t *cip_out, size_t cip_cap)
{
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
    eip_wr_le16(body + boff, (uint16_t)cip_len);
    boff += 2;
    memcpy(body + boff, cip, cip_len);
    boff += cip_len;

    uint8_t req[EIP_ENCAP_HDR_SIZE + 256];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)boff);
    eip_wr_le32(req + 4, sess);
    memcpy(req + EIP_ENCAP_HDR_SIZE, body, boff);

    uint8_t resp[512];
    size_t resp_len = 0;
    if (eip_stack_handle_encap(s, req, EIP_ENCAP_HDR_SIZE + boff, resp,
                               sizeof(resp), &resp_len) != 0) {
        return 0;
    }
    if (resp_len < EIP_ENCAP_HDR_SIZE + 8) {
        return 0;
    }
    const uint8_t *b = resp + EIP_ENCAP_HDR_SIZE;
    size_t bl = resp_len - EIP_ENCAP_HDR_SIZE;
    size_t off = 6;
    uint16_t items = eip_rd_le16(b + off);
    off += 2;
    for (uint16_t i = 0; i < items; i++) {
        if (off + 4 > bl) {
            return 0;
        }
        uint16_t type = eip_rd_le16(b + off);
        uint16_t length = eip_rd_le16(b + off + 2);
        off += 4;
        if (off + length > bl) {
            return 0;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA && length <= cip_cap) {
            memcpy(cip_out, b + off, length);
            return length;
        }
        off += length;
    }
    return 0;
}

static size_t forward_open(eip_stack_t *s, uint32_t sess, int large,
                           uint16_t serial, uint32_t orig, uint32_t o2t_ncp,
                           uint32_t t2o_ncp, uint8_t *cip_out, size_t cip_cap)
{
    uint8_t fo[96];
    size_t fo_len = build_fo(fo, large, serial, orig, o2t_ncp, t2o_ncp);
    uint8_t cip[128];
    cip[0] = large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    memcpy(cip + 6, fo, fo_len);
    return send_cip(s, sess, cip, 6 + fo_len, cip_out, cip_cap);
}

static size_t forward_close(eip_stack_t *s, uint32_t sess, uint16_t serial,
                            uint32_t orig, uint8_t *cip_out, size_t cip_cap)
{
    uint8_t fc[12];
    fc[0] = 0x0A;
    fc[1] = 0x05;
    eip_wr_le16(fc + 2, serial);
    eip_wr_le16(fc + 4, VENDOR);
    eip_wr_le32(fc + 6, orig);
    fc[10] = 0;
    fc[11] = 0;
    uint8_t cip[32];
    cip[0] = CIP_SVC_FORWARD_CLOSE;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    memcpy(cip + 6, fc, sizeof(fc));
    return send_cip(s, sess, cip, 6 + sizeof(fc), cip_out, cip_cap);
}

/* 16-bit NCP: type P2P (10), priority scheduled (10), size in the low 9 bits.
 * Same layout as the oracle encoder (tests/oracle/test_eip_oracle.py ncp()).
 */
static uint16_t ncp_p2p(uint16_t size)
{
    return (uint16_t)((0x2u << 13) | (0x2u << 10) | (size & 0x1ffu));
}

static void expect_cm_fail(const uint8_t *cip, size_t n, uint8_t reply,
                           uint16_t ext, uint16_t serial, uint32_t orig,
                           const char *msg)
{
    if (n == 16 && cip[0] == reply && cip[1] == 0 && cip[2] == 0x01 &&
        cip[3] == 1 && eip_rd_le16(cip + 4) == ext &&
        eip_rd_le16(cip + 6) == serial && eip_rd_le16(cip + 8) == VENDOR &&
        eip_rd_le32(cip + 10) == orig && cip[14] == 0 && cip[15] == 0) {
        return;
    }
    dump_cip(msg, cip, n);
}

static int write_output(eip_stack_t *s, uint32_t o2t, uint8_t byte)
{
    uint8_t io[64];
    size_t ioff = 0;
    eip_wr_le16(io + ioff, 2);
    ioff += 2;
    eip_wr_le16(io + ioff, EIP_ITEM_SEQ_ADDR);
    ioff += 2;
    eip_wr_le16(io + ioff, 8);
    ioff += 2;
    eip_wr_le32(io + ioff, o2t);
    ioff += 4;
    eip_wr_le32(io + ioff, 1);
    ioff += 4;
    eip_wr_le16(io + ioff, EIP_ITEM_CONNECTED_DATA);
    ioff += 2;
    eip_wr_le16(io + ioff, 2 + 4);
    ioff += 2;
    eip_wr_le16(io + ioff, 1);
    ioff += 2;
    memset(io + ioff, byte, 4);
    ioff += 4;
    return eip_stack_handle_io(s, io, ioff);
}

static void test_second_owner_rejected(int large)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "owner stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    expect(sess != 0, "owner session");
    /* O→T = output + seq = 6, T→O = input + seq = 10. P2P, as the oracle. */
    uint32_t o2t_ncp = large ? (uint32_t)ncp_p2p(6) : ncp_p2p(6);
    uint32_t t2o_ncp = large ? (uint32_t)ncp_p2p(10) : ncp_p2p(10);
    /* Large Forward Open connection type is bits 29-30 (P2P = 2). */
    if (large) {
        o2t_ncp = (0x2u << 29) | (0x2u << 20) | (0x2u << 17) | 6u;
        t2o_ncp = (0x2u << 29) | (0x2u << 20) | (0x2u << 17) | 10u;
    }
    uint8_t cip[64];
    size_t n = forward_open(s, sess, large, 0x1001, ORIG_SERIAL, o2t_ncp,
                            t2o_ncp, cip, sizeof(cip));
    expect(n >= 12 && cip[0] == (uint8_t)((large ? 0x5B : 0x54) | 0x80) &&
               cip[2] == 0x00,
           large ? "large first EO succeeds" : "first EO succeeds");
    uint32_t o2t = (n >= 8) ? eip_rd_le32(cip + 4) : 0;
    expect(o2t != 0, "first EO returns an O->T id");
    expect(eip_stack_class1_up(s) == 1, "class1 up after first EO");
    expect(write_output(s, o2t, 0xA5) == 0, "owner O->T applied");
    uint8_t outb[4];
    expect(eip_stack_read_output(s, 0, outb, 4) == 4, "read output");
    expect(outb[0] == 0xA5 && outb[3] == 0xA5, "output image is owner's");

    n = forward_open(s, sess, large, 0x1002, ORIG_SERIAL, o2t_ncp, t2o_ncp,
                     cip, sizeof(cip));
    expect_cm_fail(cip, n, (uint8_t)((large ? 0x5B : 0x54) | 0x80),
                   EXT_OWNERSHIP_CONFLICT, 0x1002, ORIG_SERIAL,
                   large ? "large second EO is 0x01/0x0106"
                         : "second EO is 0x01/0x0106");
    expect(eip_stack_class1_up(s) == 1, "rejected EO leaves the owner up");
    expect(eip_stack_read_output(s, 0, outb, 4) == 4, "output still readable");
    expect(outb[0] == 0xA5 && outb[3] == 0xA5,
           "rejected EO did not change the output image");

    /* The rejected triad was not installed. */
    n = forward_close(s, sess, 0x1002, ORIG_SERIAL, cip, sizeof(cip));
    expect_cm_fail(cip, n, 0xCE, EXT_CONN_NOT_FOUND, 0x1002, ORIG_SERIAL,
                   "close of rejected triad is 0x01/0x0107");
    expect(eip_stack_class1_up(s) == 1, "missing close leaves the owner up");

    /* Same triad as the owner is duplicate (0x0100), checked before ownership. */
    n = forward_open(s, sess, large, 0x1001, ORIG_SERIAL, o2t_ncp, t2o_ncp,
                     cip, sizeof(cip));
    expect_cm_fail(cip, n, (uint8_t)((large ? 0x5B : 0x54) | 0x80),
                   EXT_CONN_IN_USE, 0x1001, ORIG_SERIAL,
                   "duplicate triad is 0x01/0x0100");

    /* Different originator serial is still a second owner. */
    n = forward_open(s, sess, large, 0x1001, 0x11111111u, o2t_ncp, t2o_ncp,
                     cip, sizeof(cip));
    expect_cm_fail(cip, n, (uint8_t)((large ? 0x5B : 0x54) | 0x80),
                   EXT_OWNERSHIP_CONFLICT, 0x1001, 0x11111111u,
                   "different originator serial is 0x01/0x0106");

    n = forward_close(s, sess, 0x1001, ORIG_SERIAL, cip, sizeof(cip));
    expect(n >= 4 && cip[2] == 0x00, "close of the owner succeeds");
    expect(eip_stack_class1_up(s) == 0, "class1 down after the owner closes");

    n = forward_open(s, sess, large, 0x1003, ORIG_SERIAL, o2t_ncp, t2o_ncp,
                     cip, sizeof(cip));
    expect(n >= 4 && cip[2] == 0x00, "new EO succeeds after the owner closes");
    expect(eip_stack_class1_up(s) == 1, "class1 up for the new owner");
    eip_stack_destroy(s);
}

/* Size-only (Null connection type) FO is rejected with 0x01/0x0132 and does not occupy an EO slot. */
static void test_size_only_ncp_second_owner(void)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, "size-only stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t cip[64];
    size_t n = forward_open(s, sess, 0, 0x2001, ORIG_SERIAL, 6, 10, cip,
                            sizeof(cip));
    expect_cm_fail(cip, n, 0xD4, EXT_NULL_FO_NOT_SUPPORTED, 0x2001, ORIG_SERIAL,
                   "size-only FO is 0x01/0x0132");
    expect(eip_stack_class1_up(s) == 0, "size-only reject leaves class1 down");
    n = forward_open(s, sess, 0, 0x2002, ORIG_SERIAL, ncp_p2p(6), ncp_p2p(10),
                     cip, sizeof(cip));
    expect(n >= 4 && cip[2] == 0x00, "normal EO succeeds after rejected size-only FO");
    expect(eip_stack_class1_up(s) == 1, "class1 up after normal EO");
    eip_stack_destroy(s);
}

/* type: 0 Null, 1 Multicast, 2 P2P, 3 Reserved. Size stays in the low bits. */
static uint32_t ncp_type(int large, unsigned type, uint16_t size)
{
    if (large) {
        return ((uint32_t)(type & 3u) << 29) | (uint32_t)size;
    }
    return ((uint32_t)(type & 3u) << 13) | (uint32_t)(size & 0x1ffu);
}

static void test_connection_type(int large)
{
    eip_stack_t *s = make_stack();
    expect(s != NULL, large ? "type stack large" : "type stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    expect(sess != 0, large ? "type session large" : "type session");
    uint8_t reply = (uint8_t)((large ? CIP_SVC_LARGE_FORWARD_OPEN
                                     : CIP_SVC_FORWARD_OPEN) |
                              0x80);
    const char *kind = large ? "large" : "standard";
    struct {
        unsigned o2t;
        unsigned t2o;
        uint16_t ext;
        const char *what;
    } cases[] = {
        {2, 1, 0, "T->O multicast is accepted"},
        {2, 3, EXT_INVALID_T2O_TYPE, "T->O reserved is 0x01/0x0124"},
        {1, 2, EXT_INVALID_O2T_TYPE, "O->T multicast is 0x01/0x0123"},
        {3, 2, EXT_INVALID_O2T_TYPE, "O->T reserved is 0x01/0x0123"},
        {0, 0, EXT_NULL_FO_NOT_SUPPORTED, "Null connection type is rejected with 0x0132"},
        {2, 2, 0, "P2P connection type is accepted"},
    };
    uint8_t cip[64];
    uint16_t serial = 0x3100;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        serial++;
        char msg[96];
        snprintf(msg, sizeof(msg), "%s %s", kind, cases[i].what);
        size_t n = forward_open(s, sess, large, serial, ORIG_SERIAL,
                                ncp_type(large, cases[i].o2t, 6),
                                ncp_type(large, cases[i].t2o, 10), cip,
                                sizeof(cip));
        if (cases[i].ext == 0) {
            expect(n >= 4 && cip[2] == 0x00, msg);
            expect(eip_stack_class1_up(s) == 1, "accepted type brings class1 up");
            n = forward_close(s, sess, serial, ORIG_SERIAL, cip, sizeof(cip));
            expect(n >= 4 && cip[2] == 0x00, "close after accepted type");
            expect(eip_stack_class1_up(s) == 0, "class1 down after accepted close");
        } else {
            expect_cm_fail(cip, n, reply, cases[i].ext, serial, ORIG_SERIAL, msg);
            expect(eip_stack_class1_up(s) == 0,
                   "rejected type leaves class1 down");
        }
    }
    eip_stack_destroy(s);
}

/* EDS advertises Exclusive Owner (multicast/P2P), Input Only, and Listen Only. */
static void test_eds_t2o_p2p_only(void)
{
    FILE *f = fopen(T11_5_EDS_PATH, "rb");
    expect(f != NULL, "open FieldbusSensor.eds");
    if (!f) {
        return;
    }
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    int extra = fgetc(f);
    fclose(f);
    buf[n] = '\0';
    expect(extra == EOF, "EDS fits in the test buffer");
    expect(strstr(buf, "Connection1") != NULL, "EDS has Connection1");
    expect(strstr(buf, "0x44640405") != NULL, "Connection1 dword is 0x44640405");
    expect(strstr(buf, "0x44440405") == NULL, "Old P2P-only dword replaced");
    expect(strstr(buf, "Connection2") != NULL, "EDS has Connection2 (Input Only)");
    expect(strstr(buf, "0x02010002") != NULL, "Connection2 trigger is 0x02010002");
    expect(strstr(buf, "0x44640305") != NULL, "Connection2 dword is 0x44640305");
    expect(strstr(buf, "Connection3") != NULL, "EDS has Connection3 (Listen Only)");
    expect(strstr(buf, "0x01010002") != NULL, "Connection3 trigger is 0x01010002");
    expect(strstr(buf, "0x44240305") != NULL, "Connection3 dword is 0x44240305");
}

#define HB_INPUT_ONLY            152u
#define HB_LISTEN_ONLY           153u
#define EXT_RPI_MISMATCH         0x0112u
#define EXT_INVALID_APP_PATH     0x0117u
#define EXT_NO_NON_LO            0x0119u
#define EXT_INVALID_O2T_SIZE     0x0127u
#define EXT_INVALID_T2O_SIZE     0x0128u
#define EXT_INCONSISTENT_APP     0x012Fu
#define EXT_MCAST_FV             0x0135u
#define EXT_MCAST_PRIO           0x0136u
#define EXT_INVALID_SEGMENT      0x0315u

static void fu_sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    nanosleep(&ts, NULL);
}

static uint32_t fu_be_ip_host(uint32_t ip_be)
{
    uint8_t b[4];
    memcpy(b, &ip_be, 4);
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static eip_stack_t *fu_make_stack(const char *bind_ip, int udp_io_port)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    cfg.mock = 1;
    if (bind_ip) {
        snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "%s", bind_ip);
    }
    cfg.udp_io_port = udp_io_port;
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

static uint16_t fu_ncp16(unsigned type, unsigned prio, unsigned fv,
                         uint16_t size)
{
    return (uint16_t)(((type & 3u) << 13) | ((prio & 3u) << 10) |
                      ((fv & 1u) << 9) | (size & 0x1ffu));
}

static uint32_t fu_ncp32(unsigned type, unsigned prio, unsigned fv,
                         uint16_t size)
{
    return ((uint32_t)(type & 3u) << 29) | ((uint32_t)(prio & 3u) << 26) |
           ((uint32_t)(fv & 1u) << 25) | (uint32_t)size;
}

typedef struct {
    int has_0x8001;
    uint16_t sa_family;
    uint16_t sa_port;
    uint32_t sa_addr;
} fu_cpf_info_t;

static size_t fu_send_cip(eip_stack_t *s, uint32_t sess, const uint8_t *cip,
                          size_t cip_len, uint8_t *cip_out, size_t cip_cap,
                          fu_cpf_info_t *info)
{
    uint8_t body[256];
    size_t boff = 0;
    if (info) {
        memset(info, 0, sizeof(*info));
    }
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
    size_t off = 6;
    uint16_t items = eip_rd_le16(b + off);
    off += 2;
    size_t out_len = 0;
    for (uint16_t i = 0; i < items; i++) {
        if (off + 4 > bl) {
            return 0;
        }
        uint16_t type = eip_rd_le16(b + off);
        uint16_t length = eip_rd_le16(b + off + 2);
        off += 4;
        if (off + length > bl) {
            return 0;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA && length <= cip_cap) {
            memcpy(cip_out, b + off, length);
            out_len = length;
        } else if (type == EIP_ITEM_SOCKADDR_TO && length >= 16 && info) {
            info->has_0x8001 = 1;
            info->sa_family = (uint16_t)(((uint16_t)b[off] << 8) | b[off + 1]);
            info->sa_port =
                (uint16_t)(((uint16_t)b[off + 2] << 8) | b[off + 3]);
            info->sa_addr = ((uint32_t)b[off + 4] << 24) |
                            ((uint32_t)b[off + 5] << 16) |
                            ((uint32_t)b[off + 6] << 8) | (uint32_t)b[off + 7];
        }
        off += length;
    }
    return out_len;
}

static size_t fu_forward_open(eip_stack_t *s, uint32_t sess, int large,
                              uint16_t serial, uint32_t orig, uint32_t o2t_rpi,
                              uint32_t o2t_ncp, uint32_t t2o_rpi,
                              uint32_t t2o_ncp, const uint8_t *path,
                              size_t path_len, uint8_t *cip_out, size_t cip_cap,
                              fu_cpf_info_t *info)
{
    uint8_t fo[128];
    size_t off = 0;
    fo[off++] = 0x0A;
    fo[off++] = 0x0E;
    eip_wr_le32(fo + off, 0);
    off += 4;
    eip_wr_le32(fo + off, 0x44332211u);
    off += 4;
    eip_wr_le16(fo + off, serial);
    off += 2;
    eip_wr_le16(fo + off, VENDOR);
    off += 2;
    eip_wr_le32(fo + off, orig);
    off += 4;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    eip_wr_le32(fo + off, o2t_rpi);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, o2t_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)o2t_ncp);
        off += 2;
    }
    eip_wr_le32(fo + off, t2o_rpi);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, t2o_ncp);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)t2o_ncp);
        off += 2;
    }
    fo[off++] = 0x01;
    fo[off++] = (uint8_t)(path_len / 2u);
    memcpy(fo + off, path, path_len);
    off += path_len;

    uint8_t cip[160];
    cip[0] = large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    memcpy(cip + 6, fo, off);
    return fu_send_cip(s, sess, cip, 6 + off, cip_out, cip_cap, info);
}

static size_t fu_build_path(uint8_t *p, uint8_t cls, uint8_t cfg, uint8_t cons,
                            uint8_t prod)
{
    p[0] = 0x20;
    p[1] = cls;
    p[2] = 0x24;
    p[3] = cfg;
    p[4] = 0x2C;
    p[5] = cons;
    p[6] = 0x2C;
    p[7] = prod;
    return 8;
}

static uint16_t fu_cip_ext(const uint8_t *cip, size_t n)
{
    if (n < 6 || cip[3] == 0) {
        return 0xFFFFu;
    }
    return eip_rd_le16(cip + 4);
}

static int fu_get_attr(eip_stack_t *s, uint32_t sess, uint16_t cls,
                       uint16_t inst, uint16_t attr, uint8_t *out,
                       size_t *out_len)
{
    uint8_t req[8] = {CIP_SVC_GET_ATTR_SINGLE, 3,    0x20, (uint8_t)cls,
                      0x24, (uint8_t)inst,     0x30, (uint8_t)attr};
    uint8_t cip[64];
    size_t n = fu_send_cip(s, sess, req, sizeof(req), cip, sizeof(cip), NULL);
    if (n < 4 || cip[2] != 0) {
        return -1;
    }
    size_t dlen = n - 4;
    if (dlen > *out_len) {
        dlen = *out_len;
    }
    memcpy(out, cip + 4, dlen);
    *out_len = dlen;
    return 0;
}

static int fu_send_o2t(eip_stack_t *s, uint32_t o2t, uint32_t encap_seq,
                       uint16_t cip_seq, const uint8_t *data, size_t dlen)
{
    uint8_t io[64];
    size_t off = 0;
    eip_wr_le16(io + off, 2);
    off += 2;
    eip_wr_le16(io + off, EIP_ITEM_SEQ_ADDR);
    off += 2;
    eip_wr_le16(io + off, 8);
    off += 2;
    eip_wr_le32(io + off, o2t);
    off += 4;
    eip_wr_le32(io + off, encap_seq);
    off += 4;
    eip_wr_le16(io + off, EIP_ITEM_CONNECTED_DATA);
    off += 2;
    eip_wr_le16(io + off, (uint16_t)(2u + dlen));
    off += 2;
    eip_wr_le16(io + off, cip_seq);
    off += 2;
    if (dlen > 0 && data) {
        memcpy(io + off, data, dlen);
        off += dlen;
    }
    return eip_stack_handle_io(s, io, off);
}

typedef struct {
    uint32_t dst_ip_host;
    uint16_t dst_port;
    uint32_t conn_id;
    uint32_t seq;
} fu_udp_pkt_t;

typedef struct {
    int count;
    uint32_t last_dst_ip_host;
    uint16_t last_dst_port;
    uint32_t last_conn_id;
    uint32_t last_seq;
    fu_udp_pkt_t pkts[8];
} fu_udp_cap_t;

static int fu_cap_udp_send(void *ctx, const uint8_t *data, size_t len,
                           uint32_t dst_ip_be, uint16_t dst_port)
{
    fu_udp_cap_t *c = (fu_udp_cap_t *)ctx;
    uint32_t ip = fu_be_ip_host(dst_ip_be);
    uint32_t cid = (len >= 20) ? eip_rd_le32(data + 6) : 0;
    uint32_t seq = (len >= 20) ? eip_rd_le32(data + 10) : 0;
    if (c->count < 8) {
        c->pkts[c->count].dst_ip_host = ip;
        c->pkts[c->count].dst_port = dst_port;
        c->pkts[c->count].conn_id = cid;
        c->pkts[c->count].seq = seq;
    }
    c->count++;
    c->last_dst_ip_host = ip;
    c->last_dst_port = dst_port;
    if (len >= 20) {
        c->last_conn_id = cid;
        c->last_seq = seq;
    }
    return 0;
}

static void test_heartbeat_collision_rejected_at_create(void)
{
    uint16_t bad_pts[2] = {HB_INPUT_ONLY, HB_LISTEN_ONLY};
    for (size_t i = 0; i < 2; i++) {
        for (int which = 0; which < 3; which++) {
            eip_cfg_t cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.role = EIP_ROLE_ADAPTER;
            cfg.mock = 1;
            cfg.input_size = 8;
            cfg.output_size = 4;
            cfg.input_assembly = (which == 0) ? bad_pts[i] : 150;
            cfg.output_assembly = (which == 1) ? bad_pts[i] : 101;
            cfg.config_assembly = (which == 2) ? bad_pts[i] : 100;
            eip_stack_t *s = eip_stack_create(&cfg);
            expect(s == NULL,
                   "eip_stack_create rejects assembly colliding with 152/153");
            eip_stack_destroy(s);
        }
    }
}

static void test_a20261018_3_path_positions(void)
{
    eip_stack_t *s = fu_make_stack(NULL, 0);
    expect(s != NULL, "path pos stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t path[16], cip[64];
    uint16_t o2t_ncp = fu_ncp16(2, 2, 0, 6);
    uint16_t t2o_ncp = fu_ncp16(2, 2, 0, 10);

    size_t plen = fu_build_path(path, CIP_CLASS_ASSEMBLY, 100, 150, 101);
    size_t n = fu_forward_open(s, sess, 0, 0x7001, ORIG_SERIAL, 20000, o2t_ncp,
                               20000, t2o_ncp, path, plen, cip, sizeof(cip),
                               NULL);
    uint16_t ext = fu_cip_ext(cip, n);
    expect(n >= 16 && cip[2] == 0x01 &&
               (ext == EXT_INVALID_APP_PATH || ext == EXT_INCONSISTENT_APP),
           "swapped O->T and T->O path rejected");
    expect(eip_stack_class1_up(s) == 0, "swapped path leaves class1 down");

    plen = fu_build_path(path, CIP_CLASS_ASSEMBLY, 99, 101, 150);
    n = fu_forward_open(s, sess, 0, 0x7002, ORIG_SERIAL, 20000, o2t_ncp, 20000,
                        t2o_ncp, path, plen, cip, sizeof(cip), NULL);
    ext = fu_cip_ext(cip, n);
    expect(n >= 16 && cip[2] == 0x01 &&
               (ext == EXT_INVALID_SEGMENT || ext == EXT_INCONSISTENT_APP),
           "unknown config instance rejected");

    plen = fu_build_path(path, CIP_CLASS_IDENTITY, 100, 101, 150);
    n = fu_forward_open(s, sess, 0, 0x7003, ORIG_SERIAL, 20000, o2t_ncp, 20000,
                        t2o_ncp, path, plen, cip, sizeof(cip), NULL);
    ext = fu_cip_ext(cip, n);
    expect(n >= 16 && cip[2] == 0x01 &&
               (ext == EXT_INVALID_SEGMENT || ext == EXT_INCONSISTENT_APP),
           "Identity class in FO path rejected");

    uint8_t ooo[8] = {0x20, CIP_CLASS_ASSEMBLY, 0x2C, 101, 0x2C, 150, 0x24, 100};
    n = fu_forward_open(s, sess, 0, 0x7004, ORIG_SERIAL, 20000, o2t_ncp, 20000,
                        t2o_ncp, ooo, sizeof(ooo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01, "out-of-order config rejected");

    plen = fu_build_path(path, CIP_CLASS_ASSEMBLY, 100, 198, 150);
    n = fu_forward_open(s, sess, 0, 0x7005, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, t2o_ncp, path, plen, cip,
                        sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01, "unknown heartbeat 198 rejected");
    eip_stack_destroy(s);
}

static void test_input_only_and_identity_owned(void)
{
    eip_stack_t *s = fu_make_stack(NULL, 0);
    expect(s != NULL, "io stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t path[8], cip[64];
    uint8_t seed[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    eip_stack_write_output(s, 0, seed, sizeof(seed));

    fu_build_path(path, CIP_CLASS_ASSEMBLY, 100, HB_INPUT_ONLY, 150);
    size_t n = fu_forward_open(s, sess, 0, 0x7101, ORIG_SERIAL, 20000,
                               fu_ncp16(2, 2, 0, 0), 20000,
                               fu_ncp16(2, 2, 0, 10), path, sizeof(path), cip,
                               sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_INVALID_O2T_SIZE,
           "Input Only O->T size 0 -> 0x0127");

    n = fu_forward_open(s, sess, 0, 0x7102, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 6), 20000, fu_ncp16(2, 2, 0, 10),
                        path, sizeof(path), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_INVALID_O2T_SIZE,
           "Input Only O->T size 6 -> 0x0127");

    n = fu_forward_open(s, sess, 0, 0x7103, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(2, 2, 0, 10),
                        path, sizeof(path), cip, sizeof(cip), NULL);
    expect(n >= 26 && cip[2] == 0x00, "Input Only size 2 accepted");
    uint32_t io_o2t = (n >= 8) ? eip_rd_le32(cip + 4) : 0;

    n = fu_forward_open(s, sess, 1, 0x7104, ORIG_SERIAL, 20000,
                        fu_ncp32(2, 2, 0, 2), 20000, fu_ncp32(2, 2, 0, 10),
                        path, sizeof(path), cip, sizeof(cip), NULL);
    expect(n >= 30 && cip[2] == 0x00, "Large Input Only size 2 accepted");

    uint8_t st[4] = {0};
    size_t stlen = sizeof(st);
    expect(fu_get_attr(s, sess, CIP_CLASS_IDENTITY, 1, 5, st, &stlen) == 0 &&
               (eip_rd_le16(st) & 0x0001u) == 0u,
           "Identity Owned bit 0 is 0 without Exclusive Owner");

    expect(fu_send_o2t(s, io_o2t, 1, 1, NULL, 0) == 0,
           "send Input Only heartbeat");
    uint8_t wrong_out[4] = {0x11, 0x22, 0x33, 0x44};
    (void)fu_send_o2t(s, io_o2t, 2, 2, wrong_out, sizeof(wrong_out));
    uint8_t got_out[4] = {0};
    expect(eip_stack_read_output(s, 0, got_out, sizeof(got_out)) == 4 &&
               memcmp(got_out, seed, 4) == 0,
           "Input Only O->T never modifies output image");

    fu_build_path(path, CIP_CLASS_ASSEMBLY, 100, 101, 150);
    n = fu_forward_open(s, sess, 0, 0x7105, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 6), 20000, fu_ncp16(2, 2, 0, 10),
                        path, sizeof(path), cip, sizeof(cip), NULL);
    expect(n >= 26 && cip[2] == 0x00, "EO opens alongside Input Only");
    stlen = sizeof(st);
    expect(fu_get_attr(s, sess, CIP_CLASS_IDENTITY, 1, 5, st, &stlen) == 0 &&
               (eip_rd_le16(st) & 0x0001u) == 1u,
           "Identity Owned bit 0 becomes 1 with EO");

    forward_close(s, sess, 0x7105, ORIG_SERIAL, cip, sizeof(cip));
    stlen = sizeof(st);
    expect(fu_get_attr(s, sess, CIP_CLASS_IDENTITY, 1, 5, st, &stlen) == 0 &&
               (eip_rd_le16(st) & 0x0001u) == 0u,
           "Identity Owned bit 0 returns to 0 after EO closes");
    expect(eip_stack_class1_up(s) == 1, "Input Only still up after EO closes");
    eip_stack_destroy(s);
}

static void test_tcpip_attr8_attr9_and_multicast_group(void)
{
    /* Use custom udp_io_port=12345 to verify 0x8001 always reports UDP 2222. */
    eip_stack_t *s = fu_make_stack("192.168.1.5", 12345);
    expect(s != NULL, "tcpip mcast stack");
    if (!s) {
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t data[16];
    size_t n = sizeof(data);
    expect(fu_get_attr(s, sess, CIP_CLASS_TCPIP, 1, 8, data, &n) == 0 &&
               n == 1 && data[0] == 1,
           "TCP/IP attr 8 (TTL Value) == 1");

    n = sizeof(data);
    expect(fu_get_attr(s, sess, CIP_CLASS_TCPIP, 1, 9, data, &n) == 0 && n == 8,
           "TCP/IP attr 9 (Mcast Config) is 8 bytes");
    if (n == 8) {
        expect(data[0] == 0 && eip_rd_le16(data + 2) == 1 &&
                   eip_rd_le32(data + 4) == 0xEFC00180u,
               "attr 9 alloc=0, num=1, start=239.192.1.128");
    }

    uint8_t path[8], cip[64];
    fu_cpf_info_t info;
    fu_build_path(path, CIP_CLASS_ASSEMBLY, 100, 101, 150);
    size_t rlen = fu_forward_open(
        s, sess, 0, 0x7201, ORIG_SERIAL, 20000, fu_ncp16(2, 2, 0, 6), 20000,
        fu_ncp16(1, 2, 0, 10), path, sizeof(path), cip, sizeof(cip), &info);
    expect(rlen >= 26 && cip[2] == 0x00, "multicast EO FO succeeds");
    expect(info.has_0x8001 && info.sa_family == 2 && info.sa_port == 2222 &&
               info.sa_addr == 0xEFC00180u,
           "multicast EO FO CPF 0x8001 has AF_INET, 2222, 239.192.1.128");
    eip_stack_destroy(s);
}

static void test_listen_only_sharing_mismatch_handover_cascade(void)
{
    eip_stack_t *s = fu_make_stack("127.0.0.1", 0);
    expect(s != NULL, "lo stack");
    if (!s) {
        return;
    }
    fu_udp_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    eip_transport_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.udp_send = fu_cap_udp_send;
    ops.ctx = &cap;
    eip_stack_set_transport_ops(s, ops);

    uint32_t sess = test_register(s);
    uint8_t path_eo[8], path_io[8], path_lo[8], cip[64];
    fu_cpf_info_t info_eo, info_io, info_lo;
    fu_build_path(path_eo, CIP_CLASS_ASSEMBLY, 100, 101, 150);
    fu_build_path(path_io, CIP_CLASS_ASSEMBLY, 100, HB_INPUT_ONLY, 150);
    fu_build_path(path_lo, CIP_CLASS_ASSEMBLY, 100, HB_LISTEN_ONLY, 150);

    size_t n = fu_forward_open(
        s, sess, 0, 0x7301, ORIG_SERIAL, 20000, fu_ncp16(2, 2, 0, 2), 20000,
        fu_ncp16(1, 2, 0, 10), path_lo, sizeof(path_lo), cip, sizeof(cip),
        NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_NO_NON_LO,
           "Listen Only without producer -> 0x0119");

    n = fu_forward_open(s, sess, 0, 0x7302, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 6), 20000, fu_ncp16(2, 2, 0, 10),
                        path_eo, sizeof(path_eo), cip, sizeof(cip), NULL);
    expect(n >= 26 && cip[2] == 0x00, "P2P EO opens");
    n = fu_forward_open(s, sess, 0, 0x7303, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_NO_NON_LO,
           "Listen Only with only P2P producer -> 0x0119");
    forward_close(s, sess, 0x7302, ORIG_SERIAL, cip, sizeof(cip));

    n = fu_forward_open(s, sess, 0, 0x7304, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 6), 20000, fu_ncp16(1, 2, 0, 10),
                        path_eo, sizeof(path_eo), cip, sizeof(cip), &info_eo);
    expect(n >= 26 && cip[2] == 0x00, "Multicast EO opens");
    uint32_t eo_t2o = (n >= 12) ? eip_rd_le32(cip + 8) : 0;
    expect(eo_t2o != 0 && info_eo.has_0x8001, "Multicast EO assigns ID + 0x8001");

    /* P2P Input Only accepted alongside multicast producer with own T->O ID */
    fu_cpf_info_t info_p2p_io;
    n = fu_forward_open(s, sess, 0, 0x730C, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 40000, fu_ncp16(2, 2, 0, 10),
                        path_io, sizeof(path_io), cip, sizeof(cip),
                        &info_p2p_io);
    expect(n >= 26 && cip[2] == 0x00 && !info_p2p_io.has_0x8001 &&
               eip_rd_le32(cip + 8) != eo_t2o,
           "P2P Input Only accepted alongside multicast producer");
    if (n >= 26 && cip[2] == 0x00) {
        forward_close(s, sess, 0x730C, ORIG_SERIAL, cip, sizeof(cip));
    }

    n = fu_forward_open(s, sess, 0, 0x7305, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 40000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_RPI_MISMATCH,
           "Listen Only RPI mismatch -> 0x0112");

    n = fu_forward_open(s, sess, 0, 0x7306, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 1, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_MCAST_FV,
           "Listen Only Fixed/Var mismatch -> 0x0135");

    n = fu_forward_open(s, sess, 0, 0x7307, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 1, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_MCAST_PRIO,
           "Listen Only Priority mismatch -> 0x0136");

    n = fu_forward_open(s, sess, 0, 0x7308, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 8),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 &&
               fu_cip_ext(cip, n) == EXT_INVALID_T2O_SIZE,
           "Listen Only T->O size mismatch -> 0x0128");

    n = fu_forward_open(s, sess, 0, 0x7309, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(2, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 &&
               fu_cip_ext(cip, n) == EXT_INVALID_T2O_TYPE,
           "Listen Only P2P type rejected -> 0x0124");

    n = fu_forward_open(s, sess, 0, 0x730A, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_io, sizeof(path_io), cip, sizeof(cip), &info_io);
    expect(n >= 26 && cip[2] == 0x00 && eip_rd_le32(cip + 8) == eo_t2o &&
               info_io.has_0x8001 && info_io.sa_addr == info_eo.sa_addr &&
               info_io.sa_port == 2222,
           "Multicast Input Only shares t2o_conn_id and 0x8001");

    n = fu_forward_open(s, sess, 0, 0x730B, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), &info_lo);
    expect(n >= 26 && cip[2] == 0x00 && eip_rd_le32(cip + 8) == eo_t2o &&
               info_lo.has_0x8001 && info_lo.sa_addr == info_eo.sa_addr &&
               info_lo.sa_port == 2222,
           "Listen Only shares t2o_conn_id and 0x8001");
    uint32_t lo_o2t = (n >= 8) ? eip_rd_le32(cip + 4) : 0;

    cap.count = 0;
    eip_stack_poll(s);
    expect(cap.count == 1 && cap.last_dst_ip_host == 0xEFC00100u &&
               cap.last_dst_port == 2222 && cap.last_conn_id == eo_t2o &&
               cap.last_seq == 1,
           "shared multicast emits 1 packet/cycle on 239.192.1.0:2222 seq 1");
    expect(fu_send_o2t(s, lo_o2t, 1, 1, NULL, 0) == 0,
           "Listen Only heartbeat accepted");

    fu_sleep_ms(25);
    forward_close(s, sess, 0x7304, ORIG_SERIAL, cip, sizeof(cip));
    cap.count = 0;
    eip_stack_poll(s);
    expect(cap.count == 1 && cap.last_conn_id == eo_t2o && cap.last_seq == 2,
           "Input Only takes over production monotonically (seq 2)");

    n = fu_forward_open(s, sess, 0, 0x730B, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_CONN_IN_USE,
           "Listen Only alive while Input Only producer lives");

    forward_close(s, sess, 0x730A, ORIG_SERIAL, cip, sizeof(cip));
    expect(eip_stack_class1_up(s) == 0,
           "Listen Only cascade-closed when last non-LO producer closes");
    n = fu_forward_open(s, sess, 0, 0x730B, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_NO_NON_LO,
           "Listen Only triad gone after cascade close (0x0119)");
    eip_stack_destroy(s);
}

static void test_watchdog_cascade_close(void)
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
    cfg.rpi_us = 1000;
    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL && eip_stack_start(s) == 0, "wd cascade stack");
    if (!s) {
        eip_stack_destroy(s);
        return;
    }
    uint32_t sess = test_register(s);
    uint8_t path_eo[8], path_lo[8], cip[64];
    fu_build_path(path_eo, CIP_CLASS_ASSEMBLY, 100, 101, 150);
    fu_build_path(path_lo, CIP_CLASS_ASSEMBLY, 100, HB_LISTEN_ONLY, 150);

    size_t n = fu_forward_open(s, sess, 0, 0x7401, ORIG_SERIAL, 1000,
                               fu_ncp16(2, 2, 0, 6), 1000,
                               fu_ncp16(1, 2, 0, 10), path_eo, sizeof(path_eo),
                               cip, sizeof(cip), NULL);
    expect(n >= 26 && cip[2] == 0x00, "wd multicast EO opens");
    uint32_t eo_o2t = (n >= 8) ? eip_rd_le32(cip + 4) : 0;

    n = fu_forward_open(s, sess, 0, 0x7402, ORIG_SERIAL, 1000,
                        fu_ncp16(2, 2, 0, 2), 1000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 26 && cip[2] == 0x00, "wd multicast LO opens");
    uint32_t lo_o2t = (n >= 8) ? eip_rd_le32(cip + 4) : 0;

    uint8_t out_data[4] = {1, 2, 3, 4};
    expect(fu_send_o2t(s, eo_o2t, 1, 1, out_data, sizeof(out_data)) == 0,
           "arm EO watchdog");
    expect(fu_send_o2t(s, lo_o2t, 1, 1, NULL, 0) == 0, "arm LO watchdog");
    fu_sleep_ms(12);
    expect(fu_send_o2t(s, lo_o2t, 2, 2, NULL, 0) == 0, "refresh LO");
    eip_stack_poll(s);
    expect(eip_stack_class1_up(s) == 0,
           "EO watchdog expiry cascade-closes active Listen Only");
    eip_stack_destroy(s);
}

static void test_p2p_eo_with_multicast_input_only(void)
{
    eip_stack_t *s = fu_make_stack("127.0.0.1", 0);
    expect(s != NULL, "p2p with mcast io stack");
    if (!s) {
        return;
    }
    fu_udp_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    eip_transport_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.udp_send = fu_cap_udp_send;
    ops.ctx = &cap;
    eip_stack_set_transport_ops(s, ops);

    uint32_t sess = test_register(s);
    uint8_t path_io[8], path_lo[8], path_eo[8], cip[64];
    fu_cpf_info_t info_io, info_eo;
    fu_build_path(path_io, CIP_CLASS_ASSEMBLY, 100, HB_INPUT_ONLY, 150);
    fu_build_path(path_lo, CIP_CLASS_ASSEMBLY, 100, HB_LISTEN_ONLY, 150);
    fu_build_path(path_eo, CIP_CLASS_ASSEMBLY, 100, 101, 150);

    size_t n = fu_forward_open(s, sess, 0, 0x7501, ORIG_SERIAL, 20000,
                               fu_ncp16(2, 2, 0, 2), 20000,
                               fu_ncp16(1, 2, 0, 10), path_io, sizeof(path_io),
                               cip, sizeof(cip), &info_io);
    expect(n >= 26 && cip[2] == 0x00 && info_io.has_0x8001,
           "multicast Input Only opens");
    uint32_t mcast_t2o = (n >= 12) ? eip_rd_le32(cip + 8) : 0;

    n = fu_forward_open(s, sess, 0, 0x7502, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 26 && cip[2] == 0x00, "Listen Only shares multicast IO");

    /* P2P Exclusive Owner with a different T->O RPI opens alongside multicast IO */
    n = fu_forward_open(s, sess, 0, 0x7503, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 6), 40000, fu_ncp16(2, 2, 0, 10),
                        path_eo, sizeof(path_eo), cip, sizeof(cip), &info_eo);
    expect(n >= 26 && cip[2] == 0x00 && !info_eo.has_0x8001,
           "P2P EO accepted alongside multicast Input Only");
    uint32_t p2p_o2t = (n >= 8) ? eip_rd_le32(cip + 4) : 0;
    uint32_t p2p_t2o = (n >= 12) ? eip_rd_le32(cip + 8) : 0;
    expect(p2p_t2o != 0 && p2p_t2o != mcast_t2o,
           "P2P EO gets independent T->O connection ID");

    uint8_t out_data[4] = {0x11, 0x22, 0x33, 0x44};
    if (p2p_o2t != 0) {
        expect(fu_send_o2t(s, p2p_o2t, 1, 1, out_data, sizeof(out_data)) == 0,
               "P2P EO O->T sets unicast peer");
    }

    cap.count = 0;
    eip_stack_poll(s);
    int saw_mcast = 0;
    int saw_p2p = 0;
    for (int i = 0; i < cap.count && i < 8; i++) {
        if (cap.pkts[i].conn_id == mcast_t2o &&
            cap.pkts[i].dst_ip_host == 0xEFC00100u &&
            cap.pkts[i].dst_port == 2222) {
            saw_mcast = 1;
        }
        if (p2p_t2o != 0 && cap.pkts[i].conn_id == p2p_t2o &&
            cap.pkts[i].dst_ip_host == 0x7F000001u &&
            cap.pkts[i].dst_port == 2222) {
            saw_p2p = 1;
        }
    }
    expect(cap.count == 2 && saw_mcast && saw_p2p,
           "both multicast IO and P2P EO produce independently");

    /* Closing multicast IO cascade-closes Listen Only, leaving P2P EO up */
    forward_close(s, sess, 0x7501, ORIG_SERIAL, cip, sizeof(cip));
    n = fu_forward_open(s, sess, 0, 0x7502, ORIG_SERIAL, 20000,
                        fu_ncp16(2, 2, 0, 2), 20000, fu_ncp16(1, 2, 0, 10),
                        path_lo, sizeof(path_lo), cip, sizeof(cip), NULL);
    expect(n >= 16 && cip[2] == 0x01 && fu_cip_ext(cip, n) == EXT_NO_NON_LO,
           "Listen Only cascade-closed while P2P EO remains open");
    expect(eip_stack_class1_up(s) == 1, "P2P EO still active");

    if (p2p_o2t != 0) {
        forward_close(s, sess, 0x7503, ORIG_SERIAL, cip, sizeof(cip));
    }
    expect(eip_stack_class1_up(s) == 0, "class1 down after P2P EO closes");
    eip_stack_destroy(s);
}

int main(void)
{
    test_second_owner_rejected(0);
    test_second_owner_rejected(1);
    test_size_only_ncp_second_owner();
    test_connection_type(0);
    test_connection_type(1);
    test_eds_t2o_p2p_only();
    test_heartbeat_collision_rejected_at_create();
    test_a20261018_3_path_positions();
    test_input_only_and_identity_owned();
    test_tcpip_attr8_attr9_and_multicast_group();
    test_listen_only_sharing_mismatch_handover_cascade();
    test_watchdog_cascade_close();
    test_p2p_eo_with_multicast_input_only();
    if (g_fail) {
        fprintf(stderr, "test_eip_t11_5: FAILED\n");
        return 1;
    }
    printf("test_eip_t11_5: ok\n");
    return 0;
}
