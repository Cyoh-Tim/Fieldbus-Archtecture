/*
 * A20261007-2: PROFINET 장치가 실제 인터페이스를 열 때 고정 기본값
 * 02:FB:00:00:00:01 대신 그 인터페이스의 MAC 을 써야 한다.
 *
 * pn_stack_create() 가 cfg.mac_set == 0 일 때 기본 MAC 을 채우면서
 * mac_set = 1 을 먼저 켜 두어, 뒤이어 불리는 pn_eth_open() 의
 * SIOCGIFHWADDR 분기에 도달하지 못하던 결함을 검증한다.
 *
 * - 사용자가 MAC 을 지정하지 않고(cfg.mac_set == 0) 실제 인터페이스를
 *   열면 인터페이스 MAC(SIOCGIFHWADDR) 을 쓰고, DCP·LLDP·Connect.res·RTC1
 *   모두 그 MAC 을 쓴다.
 * - mock 경로("mock" / "" / use_eth_ops)는 기본 MAC 02:FB:00:00:00:01 을
 *   유지한다.
 * - 사용자가 MAC 을 직접 지정한 경우(cfg.mac_set == 1)는 인터페이스 MAC
 *   보다 우선한다.
 * - SIOCGIFHWADDR 실패 또는 비-Ethernet(예: loopback) 인 경우 기본 MAC 으로
 *   폴백한다.
 */
#include "pn_endian.h"
#include "pn_internal.h"
#include "pn_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;

static const uint8_t k_default_mac[6] = {0x02, 0xFB, 0x00, 0x00, 0x00, 0x01};
static const uint8_t k_ctl_mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t k_dcp_mc[6] = {0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00};

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void fmt_mac(const uint8_t m[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void expect_mac(const uint8_t got[6], const uint8_t want[6],
                       const char *what)
{
    if (memcmp(got, want, 6) != 0) {
        char sg[18], sw[18];
        fmt_mac(got, sg);
        fmt_mac(want, sw);
        fprintf(stderr, "FAIL: %s mac got %s want %s\n", what, sg, sw);
        g_fail = 1;
    }
}

/* ---- mock Ethernet frame capture ---- */

static uint8_t g_tx[16][PN_FRAME_MAX];
static size_t g_txlen[16];
static int g_ntx;

static int capture_send(void *ctx, const uint8_t *frame, size_t len)
{
    (void)ctx;
    if (g_ntx < 16 && len <= PN_FRAME_MAX) {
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

static const uint8_t *find_tx_ethertype(uint16_t want_et, size_t *out_len)
{
    for (int i = 0; i < g_ntx; i++) {
        const uint8_t *pay = NULL;
        const uint8_t *dst = NULL;
        const uint8_t *src = NULL;
        size_t plen = 0;
        uint16_t et = 0;
        if (pn_eth_parse(g_tx[i], g_txlen[i], &pay, &plen, &et, &dst, &src) ==
                0 &&
            et == want_et) {
            *out_len = g_txlen[i];
            return g_tx[i];
        }
    }
    return NULL;
}

static const uint8_t *find_tx_pn_fid(uint16_t want_fid, size_t *out_len)
{
    for (int i = 0; i < g_ntx; i++) {
        const uint8_t *pay = NULL;
        const uint8_t *dst = NULL;
        const uint8_t *src = NULL;
        size_t plen = 0;
        uint16_t et = 0;
        if (pn_eth_parse(g_tx[i], g_txlen[i], &pay, &plen, &et, &dst, &src) ==
                0 &&
            et == PN_ETHTYPE_PN && plen >= 2 &&
            pn_rd_be16(pay) == want_fid) {
            *out_len = g_txlen[i];
            return g_tx[i];
        }
    }
    return NULL;
}

/* ---- frame / RPC builders ---- */

static size_t build_dcp_ident_all(uint8_t *out)
{
    uint8_t pay[16];
    pn_wr_be16(pay, PN_FRAMEID_DCP_ID_REQ);
    pay[2] = PN_DCP_IDENTIFY;
    pay[3] = PN_DCP_REQ;
    pn_wr_be32(pay + 4, 0x11223344u);
    pn_wr_be16(pay + 8, 0);
    pn_wr_be16(pay + 10, 4);
    pay[12] = PN_DCP_OPT_ALL;
    pay[13] = 0xFF;
    pn_wr_be16(pay + 14, 0);
    return pn_eth_build(out, PN_FRAME_MAX, k_dcp_mc, k_ctl_mac, PN_ETHTYPE_PN,
                        pay, sizeof(pay));
}

static size_t build_dcp_set_name(uint8_t *out, const uint8_t dst[6],
                                 const char *name)
{
    size_t nlen = strlen(name);
    uint8_t blocks[128];
    size_t bn = 0;
    blocks[bn++] = PN_DCP_OPT_DEV;
    blocks[bn++] = PN_DCP_SUB_DEV_NAME;
    pn_wr_be16(blocks + bn, (uint16_t)(2u + nlen));
    bn += 2;
    pn_wr_be16(blocks + bn, 0);
    bn += 2;
    memcpy(blocks + bn, name, nlen);
    bn += nlen;
    if ((2u + nlen) & 1u) {
        blocks[bn++] = 0;
    }
    uint8_t pay[256];
    pn_wr_be16(pay, PN_FRAMEID_DCP_GETSET);
    pay[2] = PN_DCP_SET;
    pay[3] = PN_DCP_REQ;
    pn_wr_be32(pay + 4, 0x55667788u);
    pn_wr_be16(pay + 8, 0);
    pn_wr_be16(pay + 10, (uint16_t)bn);
    memcpy(pay + 12, blocks, bn);
    return pn_eth_build(out, PN_FRAME_MAX, dst, k_ctl_mac, PN_ETHTYPE_PN, pay,
                        12u + bn);
}

static size_t wr_pn_block(uint8_t *p, uint16_t type, const uint8_t *body,
                          uint16_t body_len)
{
    uint16_t blen = (uint16_t)(2u + body_len);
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

static size_t build_connect_pdu(uint8_t *out)
{
    uint8_t ar[2 + 16 + 2 + 6];
    memset(ar, 0, sizeof(ar));
    pn_wr_be16(ar, 0x0001);
    for (int i = 0; i < 16; i++) {
        ar[2 + i] = (uint8_t)(0xA0 + i);
    }
    pn_wr_be16(ar + 18, 1);
    memcpy(ar + 20, k_ctl_mac, 6);

    uint8_t blocks[64];
    size_t bn = wr_pn_block(blocks, PN_BLOCK_AR_REQ, ar, sizeof(ar));
    uint8_t stub[128];
    pn_wr_le32(stub, (uint32_t)bn);
    pn_wr_le32(stub + 4, (uint32_t)bn);
    pn_wr_le32(stub + 8, (uint32_t)bn);
    pn_wr_le32(stub + 12, 0);
    pn_wr_le32(stub + 16, (uint32_t)bn);
    memcpy(stub + 20, blocks, bn);
    size_t sn = 20u + bn;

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
    pn_wr_le16(out + 68, 0);
    pn_wr_le16(out + 74, (uint16_t)sn);
    memcpy(out + 80, stub, sn);
    return 80u + sn;
}

static int find_dcp_ip_mac(const uint8_t *frame, size_t len, uint8_t out_mac[6])
{
    const uint8_t *pay = NULL;
    const uint8_t *dst = NULL;
    const uint8_t *src = NULL;
    size_t plen = 0;
    uint16_t et = 0;
    if (pn_eth_parse(frame, len, &pay, &plen, &et, &dst, &src) != 0 ||
        et != PN_ETHTYPE_PN || plen < 12) {
        return -1;
    }
    uint16_t dlen = pn_rd_be16(pay + 10);
    if (12u + dlen > plen) {
        return -1;
    }
    const uint8_t *b = pay + 12;
    size_t off = 0;
    while (off + 4 <= dlen) {
        uint8_t opt = b[off];
        uint8_t sub = b[off + 1];
        uint16_t bl = pn_rd_be16(b + off + 2);
        size_t tot = 4u + bl + (bl & 1u);
        if (off + tot > dlen) {
            return -1;
        }
        if (opt == PN_DCP_OPT_IP && sub == PN_DCP_SUB_IP_MAC && bl == 8) {
            memcpy(out_mac, b + off + 6, 6);
            return 0;
        }
        off += tot;
    }
    return -1;
}

static int find_lldp_chassis_mac(const uint8_t *frame, size_t len,
                                 uint8_t out_mac[6])
{
    const uint8_t *pdu = NULL;
    const uint8_t *dst = NULL;
    const uint8_t *src = NULL;
    size_t plen = 0;
    uint16_t et = 0;
    if (pn_eth_parse(frame, len, &pdu, &plen, &et, &dst, &src) != 0 ||
        et != PN_ETHTYPE_LLDP) {
        return -1;
    }
    static const uint8_t pno_oui[3] = {0x00, 0x0E, 0xCF};
    size_t off = 0;
    while (off + 2 <= plen) {
        uint16_t hdr = pn_rd_be16(pdu + off);
        uint8_t t = (uint8_t)(hdr >> 9);
        uint16_t l = (uint16_t)(hdr & 0x1FFu);
        off += 2;
        if (off + l > plen) {
            return -1;
        }
        if (t == 127 && l == 10 && memcmp(pdu + off, pno_oui, 3) == 0 &&
            pdu[off + 3] == 5) {
            memcpy(out_mac, pdu + off + 4, 6);
            return 0;
        }
        if (t == 0) {
            break;
        }
        off += l;
    }
    return -1;
}

static int find_connect_ar_mac(const uint8_t *resp, size_t rlen,
                               uint8_t out_mac[6])
{
    if (rlen < 100) {
        return -1;
    }
    const uint8_t *stub = resp + 80;
    uint32_t args_len = pn_rd_le32(stub + 4);
    if (20u + args_len > rlen - 80u) {
        return -1;
    }
    const uint8_t *blocks = stub + 20;
    size_t off = 0;
    while (off + 4 <= args_len) {
        uint16_t bt = pn_rd_be16(blocks + off);
        uint16_t bl = pn_rd_be16(blocks + off + 2);
        if (bl < 2 || off + 4u + bl > args_len) {
            return -1;
        }
        if (bt == PN_BLOCK_AR_RES && bl >= 28) {
            memcpy(out_mac, blocks + off + 26, 6);
            return 0;
        }
        off += 4u + bl + (bl & 1u);
    }
    return -1;
}

/* Verify every protocol frame carrying the device MAC reports want_mac. */
static void verify_stack_uses_mac(pn_stack_t *s, const uint8_t want_mac[6],
                                  const char *label)
{
    pn_eth_ops_t ops = {.send = capture_send, .recv = NULL, .ctx = NULL};
    pn_stack_set_eth_ops(s, ops);
    tx_reset();
    expect(pn_stack_start(s) == 0, "start with capture ops");

    size_t flen = 0;
    const uint8_t *lldp = find_tx_ethertype(PN_ETHTYPE_LLDP, &flen);
    expect(lldp != NULL, "startup LLDP emitted");
    if (lldp) {
        expect_mac(lldp + 6, want_mac, label);
        uint8_t cmac[6] = {0};
        expect(find_lldp_chassis_mac(lldp, flen, cmac) == 0,
               "LLDP Chassis MAC TLV present");
        expect_mac(cmac, want_mac, "LLDP Chassis MAC TLV");
    }

    tx_reset();
    uint8_t req[PN_FRAME_MAX];
    size_t rlen = build_dcp_ident_all(req);
    expect(pn_stack_handle_eth(s, req, rlen) == 0, "DCP Identify handled");
    const uint8_t *id_res = find_tx_pn_fid(PN_FRAMEID_DCP_ID_RES, &flen);
    expect(id_res != NULL, "DCP Identify.Res emitted");
    if (id_res) {
        expect_mac(id_res + 6, want_mac, "DCP Identify.Res src MAC");
        uint8_t ipmac[6] = {0};
        expect(find_dcp_ip_mac(id_res, flen, ipmac) == 0,
               "DCP IP/MAC suboption present");
        expect_mac(ipmac, want_mac, "DCP IP/MAC suboption");
    }

    if (memcmp(want_mac, k_default_mac, 6) != 0) {
        tx_reset();
        rlen = build_dcp_set_name(req, k_default_mac, "wrong-mac-name");
        expect(pn_stack_handle_eth(s, req, rlen) == 0, "DCP Set wrong dst");
        expect(strcmp(pn_stack_cfg(s)->station_name, "wrong-mac-name") != 0,
               "old default MAC dst ignored after iface MAC resolved");
    }

    tx_reset();
    rlen = build_dcp_set_name(req, want_mac, "line-mac-ok");
    expect(pn_stack_handle_eth(s, req, rlen) == 0, "DCP Set want_mac dst");
    expect(strcmp(pn_stack_cfg(s)->station_name, "line-mac-ok") == 0,
           "DCP Set to device MAC accepted");
    const uint8_t *set_res = find_tx_pn_fid(PN_FRAMEID_DCP_GETSET, &flen);
    expect(set_res != NULL, "DCP Set.Res emitted");
    if (set_res) {
        expect_mac(set_res + 6, want_mac, "DCP Set.Res src MAC");
    }

    uint8_t pdu[512];
    uint8_t rpc_resp[1024];
    size_t rpc_rlen = 0;
    size_t plen = build_connect_pdu(pdu);
    expect(pn_stack_handle_rpc(s, pdu, plen, rpc_resp, sizeof(rpc_resp),
                               &rpc_rlen) == 0,
           "Connect RPC ok");
    uint8_t ar_mac[6] = {0};
    expect(find_connect_ar_mac(rpc_resp, rpc_rlen, ar_mac) == 0,
           "ARBlockRes found");
    expect_mac(ar_mac, want_mac, "CMResponderMacAdd");

    tx_reset();
    pn_rt_send_if_due(s);
    const uint8_t *rtc1 = find_tx_pn_fid(s->ar.in_frame_id, &flen);
    expect(rtc1 != NULL, "RTC1 frame emitted");
    if (rtc1) {
        expect_mac(rtc1 + 6, want_mac, "RTC1 src MAC");
    }
}

static int find_real_ether_iface(char *ifname, size_t cap, uint8_t out_mac[6])
{
    struct if_nameindex *ifs = if_nameindex();
    if (!ifs) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        if_freenameindex(ifs);
        return -1;
    }
    static const uint8_t k_zero[6] = {0};
    int found = -1;
    for (size_t i = 0; ifs[i].if_name != NULL; i++) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifs[i].if_name);
        if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0 &&
            ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
            memcmp(ifr.ifr_hwaddr.sa_data, k_zero, 6) != 0) {
            snprintf(ifname, cap, "%s", ifs[i].if_name);
            memcpy(out_mac, ifr.ifr_hwaddr.sa_data, 6);
            found = 0;
            break;
        }
    }
    close(fd);
    if_freenameindex(ifs);
    return found;
}

static void init_cfg(pn_cfg_t *cfg, const char *iface)
{
    memset(cfg, 0, sizeof(*cfg));
    if (iface) {
        snprintf(cfg->iface, sizeof(cfg->iface), "%s", iface);
    }
    snprintf(cfg->station_name, sizeof(cfg->station_name), "pn-a20261007-2");
    cfg->vendor_id = 0xABCD;
    cfg->device_id = 0x0001;
    cfg->ip = 0xC0A80032u;
    cfg->netmask = 0xFFFFFF00u;
    cfg->input_len = 32;
    cfg->output_len = 8;
    cfg->cycle_us = 8000;
}

/*
 * Unconditional test: compiles against unmodified main as well as PR head.
 * Before the fix, pn_stack_create() forces mac_set=1 even when cfg.mac_set==0
 * and cfg.iface is a real interface, making pn_eth_open()'s SIOCGIFHWADDR
 * branch unreachable.
 */
static void test_create_leaves_mac_unset_for_real_iface(void)
{
    pn_cfg_t cfg;
    init_cfg(&cfg, "eth0");
    cfg.mac_set = 0;

    pn_stack_t *s = pn_stack_create(&cfg);
    expect(s != NULL, "create real iface stack");
    if (!s) {
        return;
    }
    const pn_cfg_t *got = pn_stack_cfg(s);
    if (got->mac_set != 0) {
        fprintf(stderr,
                "FAIL: pn_stack_create(iface=%s, mac_set=0) forced mac_set=%d "
                "(blocks SIOCGIFHWADDR in pn_eth_open)\n",
                got->iface, got->mac_set);
        g_fail = 1;
    }
    expect_mac(got->mac, k_default_mac, "fallback MAC before pn_eth_open");
    pn_stack_destroy(s);
}

static void test_mock_path_keeps_default_mac(void)
{
    const char *ifaces[2] = {"mock", ""};
    for (int i = 0; i < 2; i++) {
        pn_cfg_t cfg;
        init_cfg(&cfg, ifaces[i]);
        cfg.mac_set = 0;
        pn_stack_t *s = pn_stack_create(&cfg);
        expect(s != NULL, "create mock stack");
        if (!s) {
            continue;
        }
        verify_stack_uses_mac(s, k_default_mac, "mock default MAC");
        pn_stack_destroy(s);
    }
}

static void test_explicit_mac_preserved(void)
{
    static const uint8_t custom[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    pn_cfg_t cfg;
    init_cfg(&cfg, "eth0");
    cfg.mac_set = 1;
    memcpy(cfg.mac, custom, 6);

    pn_stack_t *s = pn_stack_create(&cfg);
    expect(s != NULL, "create explicit MAC stack");
    if (!s) {
        return;
    }
    expect(pn_stack_cfg(s)->mac_set == 1, "explicit mac_set kept");
    expect_mac(pn_stack_cfg(s)->mac, custom, "explicit MAC kept");
    verify_stack_uses_mac(s, custom, "explicit MAC frames");
    pn_stack_destroy(s);
}

static void test_live_af_packet_if_permitted(void)
{
    int raw = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (raw < 0) {
        return; /* No CAP_NET_RAW in unprivileged CI. */
    }
    close(raw);

    char ifname[IF_NAMESIZE];
    uint8_t real_mac[6];
    if (find_real_ether_iface(ifname, sizeof(ifname), real_mac) != 0) {
        return;
    }
    pn_cfg_t cfg;
    init_cfg(&cfg, ifname);
    cfg.mac_set = 0;
    pn_stack_t *s = pn_stack_create(&cfg);
    expect(s != NULL, "create live stack");
    if (!s) {
        return;
    }
    expect(pn_eth_open(s) == 0, "live pn_eth_open");
    expect_mac(pn_stack_cfg(s)->mac, real_mac, "live AF_PACKET iface MAC");
    expect(pn_stack_cfg(s)->mac_set == 1, "live mac_set after open");
    pn_stack_destroy(s);
}

#ifdef PN_HAVE_ETH_OPEN_WITH
typedef struct {
    int open_calls;
    int ifindex_calls;
    int hwaddr_calls;
    int bind_calls;
    int close_calls;
    int fake_ifindex;
    int hwaddr_rc;
    uint16_t hwaddr_family;
    uint8_t hwaddr_mac[6];
    int use_real_siocgifhwaddr;
    int bind_rc;
} fake_eth_sys_ctx_t;

static int fake_open_raw(void *ctx)
{
    fake_eth_sys_ctx_t *f = ctx;
    f->open_calls++;
    /* Real fd so close() / fcntl() succeed without EBADF or leaks. */
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    return fd < 0 ? -errno : fd;
}

static int fake_get_ifindex(void *ctx, int fd, const char *iface, int *ifindex)
{
    (void)fd;
    (void)iface;
    fake_eth_sys_ctx_t *f = ctx;
    f->ifindex_calls++;
    *ifindex = f->fake_ifindex;
    return 0;
}

static int fake_get_hwaddr(void *ctx, int fd, const char *iface,
                           uint16_t *sa_family, uint8_t mac[6])
{
    fake_eth_sys_ctx_t *f = ctx;
    f->hwaddr_calls++;
    if (f->use_real_siocgifhwaddr) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
        if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
            return -errno;
        }
        *sa_family = (uint16_t)ifr.ifr_hwaddr.sa_family;
        memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
        return 0;
    }
    if (f->hwaddr_rc != 0) {
        return f->hwaddr_rc;
    }
    *sa_family = f->hwaddr_family;
    memcpy(mac, f->hwaddr_mac, 6);
    return 0;
}

static int fake_bind_raw(void *ctx, int fd, int ifindex)
{
    (void)fd;
    (void)ifindex;
    fake_eth_sys_ctx_t *f = ctx;
    f->bind_calls++;
    return f->bind_rc;
}

static int fake_set_nonblock(void *ctx, int fd)
{
    (void)ctx;
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -errno : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void fake_close_fd(void *ctx, int fd)
{
    fake_eth_sys_ctx_t *f = ctx;
    f->close_calls++;
    close(fd);
}

static pn_eth_sys_t make_fake_sys(fake_eth_sys_ctx_t *ctx)
{
    pn_eth_sys_t sys = {
        .open_raw = fake_open_raw,
        .get_ifindex = fake_get_ifindex,
        .get_hwaddr = fake_get_hwaddr,
        .bind_raw = fake_bind_raw,
        .set_nonblock = fake_set_nonblock,
        .close_fd = fake_close_fd,
        .ctx = ctx,
    };
    return sys;
}

static void test_eth_open_uses_iface_mac_and_frames(void)
{
    static const uint8_t iface_mac[6] = {0x2e, 0x7a, 0xcf, 0x47, 0xdc, 0x41};
    fake_eth_sys_ctx_t f;
    memset(&f, 0, sizeof(f));
    f.fake_ifindex = 7;
    f.hwaddr_family = ARPHRD_ETHER;
    memcpy(f.hwaddr_mac, iface_mac, 6);
    pn_eth_sys_t sys = make_fake_sys(&f);

    pn_cfg_t cfg;
    init_cfg(&cfg, "veth0");
    cfg.mac_set = 0;
    pn_stack_t *s = pn_stack_create(&cfg);
    expect(s != NULL, "create real iface stack");
    if (!s) {
        return;
    }

    int rc = pn_eth_open_with(s, &sys);
    expect(rc == 0, "pn_eth_open_with succeeds");
    if (f.hwaddr_calls != 1) {
        fprintf(stderr,
                "FAIL: pn_eth_open_with called get_hwaddr %d times (want 1)\n",
                f.hwaddr_calls);
        g_fail = 1;
    }
    expect(s->ifindex == 7, "ifindex stored");
    expect(pn_stack_cfg(s)->mac_set == 1, "mac_set becomes 1 after open");
    expect_mac(pn_stack_cfg(s)->mac, iface_mac, "stack MAC == iface MAC");

    pn_eth_close(s);
    verify_stack_uses_mac(s, iface_mac, "iface MAC wire frames");
    pn_stack_destroy(s);

    /* Real host Ethernet interface MAC via unprivileged AF_INET SIOCGIFHWADDR. */
    char real_if[IF_NAMESIZE];
    uint8_t real_mac[6];
    if (find_real_ether_iface(real_if, sizeof(real_if), real_mac) == 0) {
        memset(&f, 0, sizeof(f));
        f.fake_ifindex = 3;
        f.use_real_siocgifhwaddr = 1;
        sys = make_fake_sys(&f);
        init_cfg(&cfg, real_if);
        cfg.mac_set = 0;
        s = pn_stack_create(&cfg);
        expect(s != NULL, "create host iface stack");
        if (s) {
            expect(pn_eth_open_with(s, &sys) == 0, "host iface open");
            expect(f.hwaddr_calls == 1, "host iface get_hwaddr called");
            expect_mac(pn_stack_cfg(s)->mac, real_mac, "host iface MAC");
            pn_stack_destroy(s);
        }
    }

    /* User-specified MAC overrides interface MAC (get_hwaddr not called). */
    static const uint8_t user_mac[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
    memset(&f, 0, sizeof(f));
    f.fake_ifindex = 7;
    f.hwaddr_family = ARPHRD_ETHER;
    memcpy(f.hwaddr_mac, iface_mac, 6);
    sys = make_fake_sys(&f);
    init_cfg(&cfg, "veth0");
    cfg.mac_set = 1;
    memcpy(cfg.mac, user_mac, 6);
    s = pn_stack_create(&cfg);
    expect(s != NULL, "create user MAC stack");
    if (s) {
        expect(pn_eth_open_with(s, &sys) == 0, "user MAC open");
        expect(f.hwaddr_calls == 0, "user MAC skips SIOCGIFHWADDR");
        expect_mac(pn_stack_cfg(s)->mac, user_mac, "user MAC preserved");
        pn_stack_destroy(s);
    }

    /* Mock iface never opens raw socket and keeps default MAC. */
    memset(&f, 0, sizeof(f));
    sys = make_fake_sys(&f);
    init_cfg(&cfg, "mock");
    cfg.mac_set = 0;
    s = pn_stack_create(&cfg);
    expect(s != NULL, "create mock stack for open_with");
    if (s) {
        expect(pn_eth_open_with(s, &sys) == 0, "mock open_with");
        expect(f.open_calls == 0 && f.hwaddr_calls == 0,
               "mock skips raw socket and SIOCGIFHWADDR");
        expect_mac(pn_stack_cfg(s)->mac, k_default_mac, "mock keeps default");
        pn_stack_destroy(s);
    }

    /* SIOCGIFHWADDR failure keeps fallback default MAC. */
    memset(&f, 0, sizeof(f));
    f.fake_ifindex = 7;
    f.hwaddr_rc = -EOPNOTSUPP;
    sys = make_fake_sys(&f);
    init_cfg(&cfg, "veth0");
    cfg.mac_set = 0;
    s = pn_stack_create(&cfg);
    expect(s != NULL, "create fallback stack");
    if (s) {
        expect(pn_eth_open_with(s, &sys) == 0, "fallback open succeeds");
        expect(f.hwaddr_calls == 1, "fallback tried SIOCGIFHWADDR");
        expect(pn_stack_cfg(s)->mac_set == 0, "fallback leaves mac_set=0");
        expect_mac(pn_stack_cfg(s)->mac, k_default_mac,
                   "SIOCGIFHWADDR failure keeps default MAC");
        pn_stack_destroy(s);
    }

    /* Non-Ethernet (loopback all-zero MAC) keeps fallback default MAC. */
    memset(&f, 0, sizeof(f));
    f.fake_ifindex = 1;
    f.hwaddr_family = ARPHRD_LOOPBACK;
    memset(f.hwaddr_mac, 0, 6);
    sys = make_fake_sys(&f);
    init_cfg(&cfg, "lo");
    cfg.mac_set = 0;
    s = pn_stack_create(&cfg);
    expect(s != NULL, "create loopback stack");
    if (s) {
        expect(pn_eth_open_with(s, &sys) == 0, "loopback open succeeds");
        expect(pn_stack_cfg(s)->mac_set == 0, "loopback leaves mac_set=0");
        expect_mac(pn_stack_cfg(s)->mac, k_default_mac,
                   "non-Ethernet keeps default MAC");
        pn_stack_destroy(s);
    }

    /* bind failure closes fd and does not overwrite cfg.mac. */
    memset(&f, 0, sizeof(f));
    f.fake_ifindex = 7;
    f.hwaddr_family = ARPHRD_ETHER;
    memcpy(f.hwaddr_mac, iface_mac, 6);
    f.bind_rc = -EACCES;
    sys = make_fake_sys(&f);
    init_cfg(&cfg, "veth0");
    cfg.mac_set = 0;
    s = pn_stack_create(&cfg);
    expect(s != NULL, "create bind-fail stack");
    if (s) {
        expect(pn_eth_open_with(s, &sys) == -EACCES, "bind failure propagated");
        expect(f.close_calls == 1, "bind failure closes fd");
        expect(pn_stack_cfg(s)->mac_set == 0, "bind failure keeps mac_set=0");
        expect_mac(pn_stack_cfg(s)->mac, k_default_mac,
                   "bind failure keeps default MAC");
        pn_stack_destroy(s);
    }
}
#endif

int main(void)
{
    test_create_leaves_mac_unset_for_real_iface();
    test_mock_path_keeps_default_mac();
    test_explicit_mac_preserved();
    test_live_af_packet_if_permitted();
#ifdef PN_HAVE_ETH_OPEN_WITH
    test_eth_open_uses_iface_mac_and_frames();
#endif
    if (g_fail) {
        fprintf(stderr, "test_pn_t_a20261007_2: FAILED\n");
        return 1;
    }
    printf("test_pn_t_a20261007_2: OK\n");
    return 0;
}
