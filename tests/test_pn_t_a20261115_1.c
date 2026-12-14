/*
 * A20261115-1: PROFINET O→T RTC1 수신 시 APDUStatus 의 CycleCounter 와
 * DataStatus.DataValid / Backup 을 검사해야 한다.
 *
 * - CycleCounter 는 AR 시작 뒤 첫 프레임은 무조건 수락하고, 이후에는
 *   (uint16_t)(now - prev) 가 1..61440 범위일 때만 새 프레임으로 본다
 *   (0xFFFF → 0x0000 넘김 포함, 중복/역전/범위 밖은 무시).
 * - DataValid (bit 2, 0x04) == 0 이면 출력 이미지를 갱신하지 않는다.
 * - data-hold 리로드(saw_rt / last_rt_rx_ns) 는 DataValid || Backup
 *   (bit 0 == 0) 일 때만 수행한다. Primary(bit 0 == 1) + DataValid=0 은
 *   리로드도 하지 않아 data-hold 만료로 AR 이 끊긴다.
 * - IODataObject 레이아웃 경로와 비-레이아웃 경로 모두에 적용된다.
 */
#include "pn_endian.h"
#include "pn_internal.h"
#include "pn_stack.h"

#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static uint8_t g_tx[16][PN_FRAME_MAX];
static size_t g_txlen[16];
static int g_ntx;

static int cap_send(void *ctx, const uint8_t *frame, size_t len)
{
    (void)ctx;
    if (g_ntx < 16 && len <= sizeof(g_tx[0])) {
        memcpy(g_tx[g_ntx], frame, len);
        g_txlen[g_ntx] = len;
        g_ntx++;
    }
    return 0;
}

static void tx_reset(void)
{
    g_ntx = 0;
    memset(g_txlen, 0, sizeof(g_txlen));
}

static int saw_err_rta_dht(void)
{
    for (int i = 0; i < g_ntx; i++) {
        const uint8_t *pay = NULL;
        const uint8_t *dst = NULL;
        const uint8_t *src = NULL;
        size_t plen = 0;
        uint16_t et = 0;
        if (pn_eth_parse(g_tx[i], g_txlen[i], &pay, &plen, &et, &dst, &src) !=
                0 ||
            et != PN_ETHTYPE_PN || plen < 18) {
            continue;
        }
        uint16_t fid = pn_rd_be16(pay);
        if ((fid == PN_FRAMEID_ALARM_LOW || fid == PN_FRAMEID_ALARM_HIGH) &&
            pay[6] == 0x14u && pay[14] == 0xCFu && pay[15] == 0x81u &&
            pay[16] == 0xFDu && pay[17] == 0x05u) {
            return 1;
        }
    }
    return 0;
}

static void fill_aruuid(uint8_t *dst)
{
    for (int i = 0; i < 16; i++) {
        dst[i] = (uint8_t)(0xA0 + i);
    }
}

static size_t wr_block(uint8_t *p, uint16_t type, const uint8_t *body,
                       uint16_t body_len)
{
    uint16_t blen = (uint16_t)(2 + body_len);
    pn_wr_be16(p, type);
    pn_wr_be16(p + 2, blen);
    p[4] = 1;
    p[5] = 0;
    memcpy(p + 6, body, body_len);
    size_t n = 4u + blen;
    if (n & 1u) {
        p[n++] = 0;
    }
    return n;
}

static size_t ndr_wrap(uint8_t *out, const uint8_t *blocks, size_t n)
{
    pn_wr_le32(out, (uint32_t)n);
    pn_wr_le32(out + 4, (uint32_t)n);
    pn_wr_le32(out + 8, (uint32_t)n);
    pn_wr_le32(out + 12, 0);
    pn_wr_le32(out + 16, (uint32_t)n);
    memcpy(out + 20, blocks, n);
    return 20 + n;
}

static size_t wrap_rpc(uint8_t *out, uint16_t op, const uint8_t *stub,
                       size_t slen)
{
    memset(out, 0, 80);
    out[0] = 4;
    out[1] = 0;
    out[4] = 0x10;
    static const uint8_t obj[16] = {
        0x00, 0x00, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11,
        0x82, 0x71, 0x00, 0x01, 0x00, 0x01, 0xab, 0xcd};
    static const uint8_t iface[16] = {
        0x01, 0x00, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11,
        0x82, 0x71, 0x00, 0xa0, 0x24, 0x42, 0xdf, 0x7d};
    memcpy(out + 8, obj, 16);
    memcpy(out + 24, iface, 16);
    pn_wr_le16(out + 68, op);
    pn_wr_le16(out + 74, (uint16_t)slen);
    memcpy(out + 80, stub, slen);
    return 80 + slen;
}

/* Layout-based Connect (same IOCR/ExpectedSubmodule shape as oracle). */
static const uint8_t k_iocr_out_layout[] = {
    0x01, 0x02, 0x00, 0x50, 0x01, 0x00, 0x00, 0x02, 0x00, 0x02, 0x88, 0x92,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x28, 0x80, 0x00, 0x00, 0x20, 0x00, 0x10,
    0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x0a, 0x00, 0x0a,
    0xc0, 0x00, 0x01, 0x0e, 0xcf, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x21, 0x00, 0x00, 0x80, 0x00, 0x00, 0x22,
    0x00, 0x00, 0x80, 0x01, 0x00, 0x23, 0x00, 0x01, 0x00, 0x01, 0x00, 0x24};

static const uint8_t k_exp_match[] = {
    0x01, 0x04, 0x00, 0x42, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x11, 0x00, 0x03, 0x00, 0x01,
    0x00, 0x20, 0x01, 0x01, 0x00, 0x02, 0x00, 0x20, 0x01, 0x01};

static pn_stack_t *make_stack(void)
{
    pn_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.iface, sizeof(cfg.iface), "mock");
    snprintf(cfg.station_name, sizeof(cfg.station_name), "ot-check");
    cfg.security_class = 0;
    cfg.input_len = 32;
    cfg.output_len = 8;
    cfg.cycle_us = 8000;
    pn_stack_t *s = pn_stack_create(&cfg);
    if (!s) {
        return NULL;
    }
    pn_eth_ops_t ops = {.send = cap_send, .recv = NULL, .ctx = NULL};
    pn_stack_set_eth_ops(s, ops);
    return s;
}

static int connect_layout(pn_stack_t *s)
{
    uint8_t blocks[512];
    size_t bn = 0;
    uint8_t ar[26];
    memset(ar, 0, sizeof(ar));
    pn_wr_be16(ar, 0x0001);
    fill_aruuid(ar + 2);
    pn_wr_be16(ar + 18, 1);
    ar[20] = 0x00;
    ar[21] = 0x11;
    ar[22] = 0x22;
    ar[23] = 0x33;
    ar[24] = 0x44;
    ar[25] = 0x55;
    bn += wr_block(blocks + bn, PN_BLOCK_AR_REQ, ar, sizeof(ar));
    memcpy(blocks + bn, k_iocr_out_layout, sizeof(k_iocr_out_layout));
    bn += sizeof(k_iocr_out_layout);
    memcpy(blocks + bn, k_exp_match, sizeof(k_exp_match));
    bn += sizeof(k_exp_match);

    uint8_t alarm[14];
    memset(alarm, 0, sizeof(alarm));
    pn_wr_be16(alarm, 1);
    pn_wr_be16(alarm + 8, 1);
    pn_wr_be16(alarm + 10, 3);
    pn_wr_be16(alarm + 12, 7);
    bn += wr_block(blocks + bn, PN_BLOCK_ALARMCR_REQ, alarm, sizeof(alarm));

    uint8_t stub[640];
    size_t sn = ndr_wrap(stub, blocks, bn);
    uint8_t pdu[768];
    size_t plen = wrap_rpc(pdu, 0, stub, sn);
    uint8_t resp[512];
    size_t rlen = 0;
    if (pn_rpc_handle(s, pdu, plen, resp, sizeof(resp), &rlen, 0x0a000001) !=
        0) {
        return -1;
    }
    s->ar.prm_end = 1;
    s->ar.app_ready = 1;
    return pn_stack_ar_up(s) ? 0 : -1;
}

static int connect_nolayout(pn_stack_t *s, int with_out_iocr)
{
    uint8_t blocks[256];
    size_t bn = 0;
    uint8_t ar[26];
    memset(ar, 0, sizeof(ar));
    pn_wr_be16(ar, 0x0001);
    fill_aruuid(ar + 2);
    pn_wr_be16(ar + 18, 1);
    ar[20] = 0x00;
    ar[21] = 0x11;
    ar[22] = 0x22;
    ar[23] = 0x33;
    ar[24] = 0x44;
    ar[25] = 0x55;
    bn += wr_block(blocks + bn, PN_BLOCK_AR_REQ, ar, sizeof(ar));

    if (with_out_iocr) {
        uint8_t outb[30];
        memset(outb, 0, sizeof(outb));
        pn_wr_be16(outb, PN_IOCR_OUTPUT);
        pn_wr_be16(outb + 10, 9);
        pn_wr_be16(outb + 12, 0x8002);
        pn_wr_be16(outb + 14, 32);
        pn_wr_be16(outb + 16, 16);
        pn_wr_be16(outb + 26, 10);
        pn_wr_be16(outb + 28, 10);
        bn += wr_block(blocks + bn, PN_BLOCK_IOCR_REQ, outb, sizeof(outb));
    }

    uint8_t alarm[14];
    memset(alarm, 0, sizeof(alarm));
    pn_wr_be16(alarm, 1);
    pn_wr_be16(alarm + 8, 1);
    pn_wr_be16(alarm + 10, 3);
    pn_wr_be16(alarm + 12, 7);
    bn += wr_block(blocks + bn, PN_BLOCK_ALARMCR_REQ, alarm, sizeof(alarm));

    uint8_t stub[384];
    size_t sn = ndr_wrap(stub, blocks, bn);
    uint8_t pdu[512];
    size_t plen = wrap_rpc(pdu, 0, stub, sn);
    uint8_t resp[512];
    size_t rlen = 0;
    if (pn_rpc_handle(s, pdu, plen, resp, sizeof(resp), &rlen, 0x0a000001) !=
        0) {
        return -1;
    }
    s->ar.prm_end = 1;
    s->ar.app_ready = 1;
    return pn_stack_ar_up(s) ? 0 : -1;
}

static void inject_oto_layout(pn_stack_t *s, uint16_t cycle, uint8_t ds,
                              uint8_t fill)
{
    uint8_t pay[2 + 40 + 4];
    memset(pay, 0, sizeof(pay));
    pn_wr_be16(pay, 0x8000);
    memset(pay + 2, fill, 8);
    pay[2 + 32] = PN_IOPS_GOOD;
    memset(pay + 2 + 33, PN_IOPS_GOOD, 4);
    pn_wr_be16(pay + 2 + 40, cycle);
    pay[2 + 40 + 2] = ds;
    pay[2 + 40 + 3] = 0;
    uint8_t frame[PN_FRAME_MAX];
    static const uint8_t ctl[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    size_t flen = pn_eth_build_vlan(frame, sizeof(frame), s->cfg.mac, ctl,
                                    PN_VLAN_TCI_RTC1, PN_ETHTYPE_PN, pay,
                                    sizeof(pay));
    expect(flen > 0 && pn_stack_handle_eth(s, frame, flen) == 0,
           "inject layout frame");
}

static void inject_oto_nolayout(pn_stack_t *s, uint16_t cycle, uint8_t ds,
                                uint8_t fill)
{
    uint8_t pay[2 + 8 + 1 + 4];
    memset(pay, 0, sizeof(pay));
    pn_wr_be16(pay, 0x8002);
    memset(pay + 2, fill, 8);
    pay[2 + 8] = PN_IOPS_GOOD;
    pn_wr_be16(pay + 2 + 9, cycle);
    pay[2 + 9 + 2] = ds;
    pay[2 + 9 + 3] = 0;
    uint8_t frame[PN_FRAME_MAX];
    static const uint8_t ctl[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    size_t flen = pn_eth_build(frame, sizeof(frame), s->cfg.mac, ctl,
                               PN_ETHTYPE_PN, pay, sizeof(pay));
    expect(flen > 0 && pn_stack_handle_eth(s, frame, flen) == 0,
           "inject nolayout frame");
}

static void check_output_fill(pn_stack_t *s, uint8_t want, const char *what)
{
    uint8_t got[8];
    memset(got, 0xEE, sizeof(got));
    expect(pn_stack_read_output(s, 0, got, sizeof(got)) == 0, what);
    for (int i = 0; i < 8; i++) {
        if (got[i] != want) {
            fprintf(stderr, "FAIL: %s byte[%d]=0x%02x want 0x%02x\n", what, i,
                    got[i], want);
            g_fail = 1;
            break;
        }
    }
}

static uint64_t ar_hold_ns(const pn_stack_t *s)
{
    if (s->ar.send_clock_factor == 0 || s->ar.reduction_ratio == 0) {
        return PN_CMI_ACTIVITY_TIMEOUT_NS;
    }
    unsigned factor = s->ar.data_hold_factor ? s->ar.data_hold_factor
                                             : (unsigned)PN_AR_DATA_HOLD_CYCLES;
    return (uint64_t)s->ar.send_clock_factor * (uint64_t)s->ar.reduction_ratio *
           PN_SEND_CLOCK_BASE_NS * (uint64_t)factor;
}

static void run_suite(int mode)
{
    const char *tag = mode == 0 ? "layout"
                                : (mode == 1 ? "nolayout-iocr" : "nolayout-cmi");
    pn_stack_t *s = make_stack();
    expect(s != NULL, tag);
    if (!s) {
        return;
    }
    int rc = (mode == 0) ? connect_layout(s)
                         : connect_nolayout(s, mode == 1 ? 1 : 0);
    expect(rc == 0, tag);
    tx_reset();

    uint8_t ds_valid = (uint8_t)(PN_DATASTATUS_PRIMARY | PN_DATASTATUS_VALID |
                                 PN_DATASTATUS_RUN | PN_DATASTATUS_NO_PROBLEM);
    uint8_t ds_invalid = (uint8_t)(PN_DATASTATUS_PRIMARY | PN_DATASTATUS_RUN |
                                   PN_DATASTATUS_NO_PROBLEM); /* 0x31 */
    uint8_t ds_backup_invalid =
        (uint8_t)(PN_DATASTATUS_RUN | PN_DATASTATUS_NO_PROBLEM); /* 0x30 */

    /* 1. First frame with DataValid=0 & Primary=1 must neither write output
     * nor set saw_rt. */
    if (mode == 0) {
        inject_oto_layout(s, 0x0100, ds_invalid, 0xAA);
    } else {
        inject_oto_nolayout(s, 0x0100, ds_invalid, 0xAA);
    }
    check_output_fill(s, 0x00, "first frame DataValid=0 does not write output");
    expect(s->ar.saw_rt == 0, "first frame DataValid=0 Primary=1 keeps saw_rt=0");

    /* 2. Advancing valid frame writes output and arms saw_rt. */
    if (mode == 0) {
        inject_oto_layout(s, 0x0200, ds_valid, 0x12);
    } else {
        inject_oto_nolayout(s, 0x0200, ds_valid, 0x12);
    }
    check_output_fill(s, 0x12, "valid O->T updates output");
    expect(s->ar.saw_rt == 1, "valid O->T sets saw_rt=1");

    /* 3. Stale (equal, backward, >61440 ahead) frames do not update output or
     * reload last_rt_rx_ns. */
    uint64_t stale_ts = pn_now_ns() - 50000000ull;
    s->ar.last_rt_rx_ns = stale_ts;
    uint16_t bad_cycles[3] = {0x0200u, 0x01FFu, (uint16_t)(0x0200u + 61441u)};
    for (int i = 0; i < 3; i++) {
        if (mode == 0) {
            inject_oto_layout(s, bad_cycles[i], ds_valid, 0x34);
        } else {
            inject_oto_nolayout(s, bad_cycles[i], ds_valid, 0x34);
        }
        check_output_fill(s, 0x12, "stale/backward/far CycleCounter ignored");
        expect(s->ar.last_rt_rx_ns == stale_ts,
               "stale CycleCounter does not reload last_rt_rx_ns");
    }

    /* 4. DataValid=0 + Primary=1 with advancing cycle does not write output and
     * does not reload last_rt_rx_ns. */
    if (mode == 0) {
        inject_oto_layout(s, 0x0300, ds_invalid, 0x45);
    } else {
        inject_oto_nolayout(s, 0x0300, ds_invalid, 0x45);
    }
    check_output_fill(s, 0x12, "DataValid=0 does not write output");
    expect(s->ar.last_rt_rx_ns == stale_ts,
           "DataValid=0 Primary=1 does not reload last_rt_rx_ns");

    /* 5. CycleCounter wraparound 0xFFFF -> 0x0000 (and diff=61440) accepted. */
    if (mode == 0) {
        inject_oto_layout(s, 0x9000, ds_valid, 0x51);
        inject_oto_layout(s, 0xFFFF, ds_valid, 0x55);
    } else {
        inject_oto_nolayout(s, 0x9000, ds_valid, 0x51);
        inject_oto_nolayout(s, 0xFFFF, ds_valid, 0x55);
    }
    check_output_fill(s, 0x55, "CycleCounter reaches 0xFFFF");
    if (mode == 0) {
        inject_oto_layout(s, 0x0000, ds_valid, 0x66);
    } else {
        inject_oto_nolayout(s, 0x0000, ds_valid, 0x66);
    }
    check_output_fill(s, 0x66, "CycleCounter 0xFFFF->0x0000 wrap accepted");
    if (mode == 0) {
        inject_oto_layout(s, 61440u, ds_valid, 0x77);
    } else {
        inject_oto_nolayout(s, 61440u, ds_valid, 0x77);
    }
    check_output_fill(s, 0x77, "CycleCounter diff=61440 boundary accepted");

    /* 6. Backup (bit 0=0) + DataValid=0 reloads DHT without updating output. */
    uint64_t hold = ar_hold_ns(s);
    uint64_t expired_ts = pn_now_ns() - (hold + 1000000ull);
    s->ar.last_cmi_ns = expired_ts;
    s->ar.last_rt_rx_ns = expired_ts;
    if (mode == 0) {
        inject_oto_layout(s, 61441u, ds_backup_invalid, 0x88);
    } else {
        inject_oto_nolayout(s, 61441u, ds_backup_invalid, 0x88);
    }
    check_output_fill(s, 0x77, "Backup+DataValid=0 does not update output");
    expect(s->ar.last_rt_rx_ns > expired_ts,
           "Backup+DataValid=0 reloads last_rt_rx_ns");
    pn_ar_watchdog(s);
    expect(pn_stack_ar_up(s) == 1, "Backup+DataValid=0 keeps AR alive");

    /* 7. Primary + DataValid=0 after expired timestamp does not reload DHT, so
     * watchdog aborts the AR and zeroes output. */
    tx_reset();
    expired_ts = pn_now_ns() - (hold + 1000000ull);
    s->ar.last_cmi_ns = expired_ts;
    s->ar.last_rt_rx_ns = expired_ts;
    if (mode == 0) {
        inject_oto_layout(s, 61442u, ds_invalid, 0x99);
    } else {
        inject_oto_nolayout(s, 61442u, ds_invalid, 0x99);
    }
    check_output_fill(s, 0x77, "Primary+DataValid=0 does not update output");
    expect(s->ar.last_rt_rx_ns == expired_ts,
           "Primary+DataValid=0 does not reload last_rt_rx_ns");
    pn_ar_watchdog(s);
    expect(pn_stack_ar_up(s) == 0,
           "Primary+DataValid=0 lets data-hold expire AR");
    check_output_fill(s, 0x00, "AR abort zeroes substitute output");
    if (mode != 2) {
        expect(saw_err_rta_dht(), "DHT expiry emits ERR-RTA CF 81 FD 05");
    }

    pn_stack_destroy(s);
}

int main(void)
{
    run_suite(0);
    run_suite(1);
    run_suite(2);
    if (g_fail) {
        return 1;
    }
    printf("PASS: test_pn_t_a20261115_1\n");
    return 0;
}
