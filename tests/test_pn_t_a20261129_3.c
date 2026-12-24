/*
 * A20261129-3: PN RPC 소유자 IP 검사가 출발지 0.0.0.0 을 검사 생략으로 받음
 *
 * 1. 출발지 10.0.0.1 로 Connect 한 뒤 실제 UDP 진입점에 출발지 0.0.0.0 으로
 *    Release/Write/Control -> AR 유지, 처리 안 됨.
 * 2. 실제 UDP 경로의 출발지 0.0.0.0 Connect 는 AR 을 만들지 않는다.
 * 3. 기존 mock pn_stack_handle_rpc 테스트는 그대로 통과.
 */
#include "logger.h"
#include "pn_endian.h"
#include "pn_internal.h"
#include "pn_stack.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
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

static void stamp_cl_req(uint8_t *out)
{
    static const uint8_t obj[16] = {
        0x00, 0x00, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11,
        0x82, 0x71, 0x00, 0x01, 0x00, 0x01, 0xab, 0xcd};
    static const uint8_t iface[16] = {
        0x01, 0x00, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11,
        0x82, 0x71, 0x00, 0xa0, 0x24, 0x42, 0xdf, 0x7d};
    out[0] = 4;
    out[4] = 0x10;
    memcpy(out + 8, obj, 16);
    memcpy(out + 24, iface, 16);
}

static size_t wrap_rpc(uint8_t *out, uint16_t op, const uint8_t *stub,
                       size_t slen)
{
    memset(out, 0, 80);
    out[1] = 0;
    stamp_cl_req(out);
    pn_wr_le16(out + 68, op);
    pn_wr_le16(out + 74, (uint16_t)slen);
    memcpy(out + 80, stub, slen);
    return 80 + slen;
}

static size_t build_connect(uint8_t *pdu)
{
    uint8_t ar[2 + 16 + 2 + 6];
    memset(ar, 0, sizeof(ar));
    pn_wr_be16(ar, 0x0001);
    fill_aruuid(ar + 2);
    pn_wr_be16(ar + 18, 1);
    uint8_t blocks[64];
    size_t bn = wr_block(blocks, PN_BLOCK_AR_REQ, ar, sizeof(ar));
    uint8_t stub[128];
    size_t sn = ndr_wrap(stub, blocks, bn);
    return wrap_rpc(pdu, 0, stub, sn);
}

static size_t build_control(uint8_t *pdu)
{
    uint8_t cbody[26];
    memset(cbody, 0, sizeof(cbody));
    fill_aruuid(cbody + 2);
    pn_wr_be16(cbody + 18, 1);
    pn_wr_be16(cbody + 22, PN_CONTROL_PRM_END);
    uint8_t blocks[64];
    size_t bn = wr_block(blocks, PN_BLOCK_CONTROL_REQ, cbody, sizeof(cbody));
    uint8_t stub[128];
    size_t sn = ndr_wrap(stub, blocks, bn);
    return wrap_rpc(pdu, 4, stub, sn);
}

static size_t build_write(uint8_t *pdu)
{
    uint8_t wbody[58];
    memset(wbody, 0, sizeof(wbody));
    pn_wr_be16(wbody, 1);
    fill_aruuid(wbody + 2);
    pn_wr_be16(wbody + 22, 0);
    pn_wr_be16(wbody + 24, 1);
    pn_wr_be16(wbody + 28, PN_INDEX_IM1);
    pn_wr_be32(wbody + 30, 6);
    uint8_t wblocks[80];
    size_t bn = wr_block(wblocks, PN_BLOCK_IOD_WRITE_REQ, wbody, sizeof(wbody));
    memcpy(wblocks + bn, "line-A", 6);
    bn += 6;
    uint8_t stub[128];
    size_t sn = ndr_wrap(stub, wblocks, bn);
    return wrap_rpc(pdu, 3, stub, sn);
}

static size_t build_release(uint8_t *pdu)
{
    uint8_t rel[18];
    memset(rel, 0, sizeof(rel));
    fill_aruuid(rel + 2);
    uint8_t blocks[64];
    size_t bn = wr_block(blocks, PN_BLOCK_AR_REQ, rel, sizeof(rel));
    uint8_t stub[128];
    size_t sn = ndr_wrap(stub, blocks, bn);
    return wrap_rpc(pdu, 1, stub, sn);
}

static pn_stack_t *make_stack(void)
{
    pn_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.iface, sizeof(cfg.iface), "mock");
    snprintf(cfg.station_name, sizeof(cfg.station_name), "sec-test");
    cfg.security_class = 0;
    cfg.input_len = 32;
    cfg.output_len = 8;
    cfg.cycle_us = 8000;
    return pn_stack_create(&cfg);
}

/*
 * Test 1: Direct pn_rpc_handle with src_ip = 0 (0.0.0.0)
 * When AR is established from 10.0.0.1, Release/Control/Write with src_ip = 0
 * must be rejected with -EPERM, NOT bypass ownership check.
 * Connect with src_ip = 0 must NOT establish an AR.
 */
static void test_direct_rpc_source_ip_zero(void)
{
    pn_stack_t *s = make_stack();
    expect(s != NULL, "make_stack");

    uint8_t pdu[512];
    uint8_t resp[1024];
    size_t rlen = 0;

    /* 1a. Connect with src_ip = 0 must be rejected */
    size_t conn_len = build_connect(pdu);
    int rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0);
    expect(rc != 0, "direct connect with src_ip 0 must be rejected");
    expect(pn_stack_ar_up(s) == 0, "direct connect with src_ip 0 must not establish AR");

    /* Connect with multicast / broadcast src_ip must also be rejected */
    rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0xE0000001);
    expect(rc != 0, "direct connect with multicast src_ip must be rejected");
    rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0xFFFFFFFF);
    expect(rc != 0, "direct connect with broadcast src_ip must be rejected");

    /* Establish valid AR from 10.0.0.1 */
    rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0x0a000001);
    expect(rc == 0, "connect from 10.0.0.1 ok");
    expect(pn_stack_ar_up(s) == 1, "ar up from 10.0.0.1");
    expect(s->ar.owner_ip == 0x0a000001, "owner_ip is 10.0.0.1");

    /* 1b. Control from src_ip = 0 must be rejected with -EPERM */
    uint8_t ctrl_pdu[512];
    size_t ctrl_len = build_control(ctrl_pdu);
    rlen = 0;
    rc = pn_rpc_handle(s, ctrl_pdu, ctrl_len, resp, sizeof(resp), &rlen, 0);
    expect(rc == -EPERM, "control from src_ip 0 must return -EPERM");
    expect(s->ar.prm_end == 0, "control from src_ip 0 must not set prm_end");

    /* 1c. Write from src_ip = 0 must be rejected with -EPERM */
    uint8_t wr_pdu[512];
    size_t wr_len = build_write(wr_pdu);
    rlen = 0;
    rc = pn_rpc_handle(s, wr_pdu, wr_len, resp, sizeof(resp), &rlen, 0);
    expect(rc == -EPERM, "write from src_ip 0 must return -EPERM");

    /* 1d. Release from src_ip = 0 must be rejected with -EPERM */
    uint8_t rel_pdu[512];
    size_t rel_len = build_release(rel_pdu);
    rlen = 0;
    rc = pn_rpc_handle(s, rel_pdu, rel_len, resp, sizeof(resp), &rlen, 0);
    expect(rc == -EPERM, "release from src_ip 0 must return -EPERM");
    expect(pn_stack_ar_up(s) == 1, "AR must remain up after src_ip 0 release");

    /* Release from multicast / broadcast src_ip must also return -EPERM */
    rc = pn_rpc_handle(s, rel_pdu, rel_len, resp, sizeof(resp), &rlen, 0xE0000001);
    expect(rc == -EPERM, "release from multicast src_ip must return -EPERM");
    rc = pn_rpc_handle(s, rel_pdu, rel_len, resp, sizeof(resp), &rlen, 0xFFFFFFFF);
    expect(rc == -EPERM, "release from broadcast src_ip must return -EPERM");

    /* Clean up with valid owner IP */
    rc = pn_rpc_handle(s, rel_pdu, rel_len, resp, sizeof(resp), &rlen, 0x0a000001);
    expect(rc == 0, "release from owner ok");
    expect(pn_stack_ar_up(s) == 0, "AR down after owner release");

    pn_stack_destroy(s);
}

/* Helper to setup a socketpair mock for s->fd_rpc */
static int setup_rpc_socketpair(pn_stack_t *s, int sv[2])
{
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) {
        return -1;
    }
    s->fd_rpc = sv[0];
    return 0;
}

/*
 * Test 2: Real UDP path (pn_rpc_poll) with datagram from 0.0.0.0
 * Connect with 0.0.0.0 via pn_rpc_poll must NOT establish AR.
 */
static void test_poll_connect_source_ip_zero(void)
{
    pn_stack_t *s = make_stack();
    expect(s != NULL, "make_stack");

    int sv[2];
    expect(setup_rpc_socketpair(s, sv) == 0, "setup socketpair");

    uint8_t pdu[512];
    size_t conn_len = build_connect(pdu);

    /* Send Connect datagram through s->fd_rpc */
    ssize_t wn = send(sv[1], pdu, conn_len, 0);
    expect(wn == (ssize_t)conn_len, "send connect datagram");

    /* Poll stack */
    pn_rpc_poll(s);

    /* AR must not be created */
    expect(pn_stack_ar_up(s) == 0, "poll connect from 0.0.0.0 must not establish AR");

    close(sv[1]);
    pn_stack_destroy(s); /* closes sv[0] via s->fd_rpc */
}

/*
 * Test 3: Real UDP path (pn_rpc_poll) with Release/Control/Write from 0.0.0.0
 * after AR is established from 10.0.0.1. AR must stay up and unaffected.
 */
static void test_poll_hijack_source_ip_zero(void)
{
    pn_stack_t *s = make_stack();
    expect(s != NULL, "make_stack");

    int sv[2];
    expect(setup_rpc_socketpair(s, sv) == 0, "setup socketpair");

    /* Establish AR from 10.0.0.1 */
    uint8_t pdu[512];
    uint8_t resp[1024];
    size_t rlen = 0;
    size_t conn_len = build_connect(pdu);
    int rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0x0a000001);
    expect(rc == 0, "connect from 10.0.0.1 ok");
    expect(pn_stack_ar_up(s) == 1, "ar up from 10.0.0.1");
    expect(s->ar.owner_ip == 0x0a000001, "owner_ip is 10.0.0.1");

    /* 3a. Control with 0.0.0.0 via UDP poll */
    uint8_t ctrl_pdu[512];
    size_t ctrl_len = build_control(ctrl_pdu);
    ssize_t wn = send(sv[1], ctrl_pdu, ctrl_len, 0);
    expect(wn == (ssize_t)ctrl_len, "send control datagram");
    pn_rpc_poll(s);
    expect(s->ar.prm_end == 0, "UDP 0.0.0.0 control must not set prm_end");

    /* 3b. Write with 0.0.0.0 via UDP poll */
    uint8_t wr_pdu[512];
    size_t wr_len = build_write(wr_pdu);
    wn = send(sv[1], wr_pdu, wr_len, 0);
    expect(wn == (ssize_t)wr_len, "send write datagram");
    pn_rpc_poll(s);

    /* 3c. Release with 0.0.0.0 via UDP poll */
    uint8_t rel_pdu[512];
    size_t rel_len = build_release(rel_pdu);
    wn = send(sv[1], rel_pdu, rel_len, 0);
    expect(wn == (ssize_t)rel_len, "send release datagram");
    pn_rpc_poll(s);

    /* AR must remain established! */
    expect(pn_stack_ar_up(s) == 1, "AR must remain up after UDP 0.0.0.0 release");
    expect(s->ar.owner_ip == 0x0a000001, "owner_ip must remain 10.0.0.1");

    close(sv[1]);
    pn_stack_destroy(s);
}

/*
 * Test 4: Mock pn_stack_handle_rpc still works as expected
 */
static void test_mock_handle_rpc(void)
{
    pn_stack_t *s = make_stack();
    expect(s != NULL, "make_stack");

    uint8_t pdu[512];
    uint8_t resp[1024];
    size_t rlen = 0;

    /* Connect via pn_stack_handle_rpc */
    size_t conn_len = build_connect(pdu);
    int rc = pn_stack_handle_rpc(s, pdu, conn_len, resp, sizeof(resp), &rlen);
    expect(rc == 0, "mock connect ok");
    expect(pn_stack_ar_up(s) == 1, "mock ar up");

    /* Control via pn_stack_handle_rpc */
    uint8_t ctrl_pdu[512];
    size_t ctrl_len = build_control(ctrl_pdu);
    rlen = 0;
    rc = pn_stack_handle_rpc(s, ctrl_pdu, ctrl_len, resp, sizeof(resp), &rlen);
    expect(rc == 0, "mock control ok");
    expect(s->ar.prm_end == 1, "mock control set prm_end");

    /* Release via pn_stack_handle_rpc */
    uint8_t rel_pdu[512];
    size_t rel_len = build_release(rel_pdu);
    rlen = 0;
    rc = pn_stack_handle_rpc(s, rel_pdu, rel_len, resp, sizeof(resp), &rlen);
    expect(rc == 0, "mock release ok");
    expect(pn_stack_ar_up(s) == 0, "mock ar down");

    pn_stack_destroy(s);
}

/*
 * Test 5: /31 subnet (RFC 3021) controller must be accepted.
 * In a /31 subnet, host bits 0 and 1 are both valid host addresses.
 */
static void test_rfc3021_31_subnet(void)
{
    pn_stack_t *s = make_stack();
    expect(s != NULL, "make_stack");

    s->cfg.ip = 0xC0A80032; /* 192.168.0.50 */
    s->cfg.netmask = 0xFFFFFFFE; /* /31 */

    uint8_t pdu[512];
    uint8_t resp[1024];
    size_t rlen = 0;
    size_t conn_len = build_connect(pdu);

    /* Controller 192.168.0.51 (host bit 1) must be accepted */
    int rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0xC0A80033);
    expect(rc == 0, "connect from 192.168.0.51 on /31 must be accepted");
    expect(pn_stack_ar_up(s) == 1, "ar up from /31 controller");

    /* Release */
    uint8_t rel_pdu[512];
    size_t rel_len = build_release(rel_pdu);
    rlen = 0;
    rc = pn_rpc_handle(s, rel_pdu, rel_len, resp, sizeof(resp), &rlen, 0xC0A80033);
    expect(rc == 0, "release from 192.168.0.51 on /31 ok");
    expect(pn_stack_ar_up(s) == 0, "ar down after release");

    /* Also test device as .51 and controller as .50 */
    s->cfg.ip = 0xC0A80033; /* 192.168.0.51 */
    rlen = 0;
    rc = pn_rpc_handle(s, pdu, conn_len, resp, sizeof(resp), &rlen, 0xC0A80032);
    expect(rc == 0, "connect from 192.168.0.50 on /31 must be accepted");
    expect(pn_stack_ar_up(s) == 1, "ar up from /31 controller .50");

    pn_stack_destroy(s);
}

int main(void)
{
    test_direct_rpc_source_ip_zero();
    test_poll_connect_source_ip_zero();
    test_poll_hijack_source_ip_zero();
    test_mock_handle_rpc();
    test_rfc3021_31_subnet();

    if (g_fail) {
        return 1;
    }
    printf("PASS: test_pn_t_a20261129_3\n");
    return 0;
}

