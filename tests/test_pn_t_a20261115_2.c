/*
 * A20261115-2: PROFINET O→T RTC1 송신 MAC·TransferStatus·길이 검사
 *
 * - 송신 MAC: AR 의 CMInitiatorMacAdd 와 일치할 때만 수락.
 *   다른 스테이션의 프레임은 버리고 출력을 갱신하지 않으며 DHT 리로드도 없다.
 * - TransferStatus: TransferStatus != 0 인 프레임은 사양상 무시(ignore).
 *   출력을 갱신하지 않으며 DHT 리로드도 없다.
 * - 길이: C_SDU 가 IOCR DataLength 보다 짧으면 버린다.
 *   출력을 갱신하지 않으며 DHT 리로드도 없다.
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

/* Layout-based Connect: IOCR output DataLength=40. */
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

static const uint8_t k_ctrl_mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t k_other_mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x66};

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
    memcpy(ar + 20, k_ctrl_mac, 6);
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
    memcpy(ar + 20, k_ctrl_mac, 6);
    bn += wr_block(blocks + bn, PN_BLOCK_AR_REQ, ar, sizeof(ar));

    if (with_out_iocr) {
        uint8_t outb[30];
        memset(outb, 0, sizeof(outb));
        pn_wr_be16(outb, PN_IOCR_OUTPUT);
        pn_wr_be16(outb + 10, 9); /* DataLength = 8 data + 1 IOPS */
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

static void inject_oto_layout_ex(pn_stack_t *s, const uint8_t *src_mac,
                                 size_t csdu_len, uint16_t cycle, uint8_t ds,
                                 uint8_t ts, uint8_t fill)
{
    uint8_t pay[PN_FRAME_MAX];
    memset(pay, 0, sizeof(pay));
    pn_wr_be16(pay, 0x8000);
    size_t data_fill = csdu_len < 8 ? csdu_len : 8;
    memset(pay + 2, fill, data_fill);
    if (csdu_len >= 37) {
        pay[2 + 32] = PN_IOPS_GOOD;
        memset(pay + 2 + 33, PN_IOPS_GOOD, 4);
    }
    pn_wr_be16(pay + 2 + csdu_len, cycle);
    pay[2 + csdu_len + 2] = ds;
    pay[2 + csdu_len + 3] = ts;
    size_t pay_len = 2u + csdu_len + 4u;
    uint8_t frame[PN_FRAME_MAX];
    size_t flen = pn_eth_build_vlan(frame, sizeof(frame), s->cfg.mac, src_mac,
                                    PN_VLAN_TCI_RTC1, PN_ETHTYPE_PN, pay,
                                    pay_len);
    expect(flen > 0 && pn_stack_handle_eth(s, frame, flen) == 0,
           "inject layout frame ex");
}

static void inject_oto_nolayout_ex(pn_stack_t *s, const uint8_t *src_mac,
                                   size_t csdu_len, uint16_t cycle, uint8_t ds,
                                   uint8_t ts, uint8_t fill)
{
    uint8_t pay[PN_FRAME_MAX];
    memset(pay, 0, sizeof(pay));
    pn_wr_be16(pay, 0x8002);
    size_t data_fill = csdu_len < 8 ? csdu_len : 8;
    memset(pay + 2, fill, data_fill);
    if (csdu_len >= 9) {
        pay[2 + 8] = PN_IOPS_GOOD;
    }
    pn_wr_be16(pay + 2 + csdu_len, cycle);
    pay[2 + csdu_len + 2] = ds;
    pay[2 + csdu_len + 3] = ts;
    size_t pay_len = 2u + csdu_len + 4u;
    uint8_t frame[PN_FRAME_MAX];
    size_t flen = pn_eth_build(frame, sizeof(frame), s->cfg.mac, src_mac,
                               PN_ETHTYPE_PN, pay, pay_len);
    expect(flen > 0 && pn_stack_handle_eth(s, frame, flen) == 0,
           "inject nolayout frame ex");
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
    size_t normal_csdu_len = (mode == 0) ? 40 : 9;

    /* 1. Normal good frame: updates output to 0x12, sets saw_rt=1. */
    if (mode == 0) {
        inject_oto_layout_ex(s, k_ctrl_mac, normal_csdu_len, 0x0100, ds_valid,
                             0, 0x12);
    } else {
        inject_oto_nolayout_ex(s, k_ctrl_mac, normal_csdu_len, 0x0100, ds_valid,
                               0, 0x12);
    }
    check_output_fill(s, 0x12, "initial good frame updates output");
    expect(s->ar.saw_rt == 1, "initial good frame arms saw_rt");
    uint64_t valid_ts = s->ar.last_rt_rx_ns;
    uint64_t stale_ts = valid_ts - 50000000ull;
    s->ar.last_rt_rx_ns = stale_ts;

    /* 2. Defect 1: Other source MAC must NOT update output or reload DHT. */
    if (mode == 0) {
        inject_oto_layout_ex(s, k_other_mac, normal_csdu_len, 0x0200, ds_valid,
                             0, 0x34);
    } else {
        inject_oto_nolayout_ex(s, k_other_mac, normal_csdu_len, 0x0200, ds_valid,
                               0, 0x34);
    }
    check_output_fill(s, 0x12, "other source MAC does not update output");
    expect(s->ar.last_rt_rx_ns == stale_ts,
           "other source MAC does not reload last_rt_rx_ns");

    /* 3. Defect 2: TransferStatus != 0 must NOT update output or reload DHT. */
    if (mode == 0) {
        inject_oto_layout_ex(s, k_ctrl_mac, normal_csdu_len, 0x0300, ds_valid,
                             0x01, 0x56);
    } else {
        inject_oto_nolayout_ex(s, k_ctrl_mac, normal_csdu_len, 0x0300, ds_valid,
                               0x01, 0x56);
    }
    check_output_fill(s, 0x12, "TransferStatus!=0 does not update output");
    expect(s->ar.last_rt_rx_ns == stale_ts,
           "TransferStatus!=0 does not reload last_rt_rx_ns");

    /* 4. Defect 3: Short C_SDU must NOT update output or reload DHT. */
    size_t short_csdu_len = (mode == 0) ? 20 : 4;
    if (mode == 0) {
        inject_oto_layout_ex(s, k_ctrl_mac, short_csdu_len, 0x0400, ds_valid, 0,
                             0x78);
    } else {
        inject_oto_nolayout_ex(s, k_ctrl_mac, short_csdu_len, 0x0400, ds_valid,
                               0, 0x78);
    }
    check_output_fill(s, 0x12, "short C_SDU does not update output");
    expect(s->ar.last_rt_rx_ns == stale_ts,
           "short C_SDU does not reload last_rt_rx_ns");

    /* 5. Combined: Bad frames do not prevent DHT timeout. */
    uint64_t hold = ar_hold_ns(s);
    uint64_t expired_ts = pn_now_ns() - (hold + 1000000ull);
    s->ar.last_cmi_ns = expired_ts;
    s->ar.last_rt_rx_ns = expired_ts;

    /* Inject bad frames while expired */
    if (mode == 0) {
        inject_oto_layout_ex(s, k_other_mac, normal_csdu_len, 0x0500, ds_valid,
                             0, 0x99);
        inject_oto_layout_ex(s, k_ctrl_mac, normal_csdu_len, 0x0600, ds_valid,
                             0x02, 0x99);
        inject_oto_layout_ex(s, k_ctrl_mac, short_csdu_len, 0x0700, ds_valid, 0,
                             0x99);
    } else {
        inject_oto_nolayout_ex(s, k_other_mac, normal_csdu_len, 0x0500, ds_valid,
                               0, 0x99);
        inject_oto_nolayout_ex(s, k_ctrl_mac, normal_csdu_len, 0x0600, ds_valid,
                               0x02, 0x99);
        inject_oto_nolayout_ex(s, k_ctrl_mac, short_csdu_len, 0x0700, ds_valid,
                               0, 0x99);
    }
    expect(s->ar.last_rt_rx_ns == expired_ts,
           "bad frames do not reload last_rt_rx_ns when expired");
    pn_ar_watchdog(s);
    expect(pn_stack_ar_up(s) == 0,
           "bad frames do not keep AR alive (DHT expires)");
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
    printf("PASS: test_pn_t_a20261115_2\n");
    return 0;
}
