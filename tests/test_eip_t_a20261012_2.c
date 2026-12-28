/*
 * A20261012-2: Forward Close from another IP must not drop a Class 1
 * connection just because the triad matches.
 *
 * OpENer / CIPster compare the Forward Close TCP peer with the originator
 * IP recorded at Forward Open. A mismatch leaves the connection up and
 * replies General Status 0x0F (no additional status) plus the triad tail:
 *   CE 00 0F 00 | serial | vendor | originator serial | 00 00
 * The same IP on a new TCP session may close (Class 1 is not tied to the
 * TCP session). An unknown peer (mock owner) skips the check. A triad that
 * is not open stays 0x01 / 0x0107.
 *
 * Before the fix the other-IP Forward Close succeeds and the next Forward
 * Open with the same triad is a new connection (status 0x00), not 0x0100.
 */
#include "eip_endian.h"
#include "eip_stack.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

static void hex_cat(char *dst, size_t cap, const uint8_t *p, size_t n)
{
    size_t used = strlen(dst);
    if (!p) {
        if (used + 1 < cap) {
            memcpy(dst + used, "-", 2);
        }
        return;
    }
    for (size_t i = 0; i < n && used + 2 < cap; i++) {
        int k = snprintf(dst + used, cap - used, "%02x", p[i]);
        if (k < 0) {
            return;
        }
        used += (size_t)k;
    }
}

static int reserve_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    if (fd < 0) {
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        getsockname(fd, (struct sockaddr *)&a, &alen) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return (int)ntohs(a.sin_port);
}

static eip_stack_t *make_adapter(int tcp_port, int udp_port)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.tcp_port = tcp_port;
    cfg.udp_io_port = udp_port;
    cfg.input_assembly = 150;
    cfg.output_assembly = 101;
    cfg.config_assembly = 100;
    cfg.input_size = 8;
    cfg.output_size = 4;
    cfg.rpi_us = 20000;
    cfg.security_class = 0;
    cfg.lldp_enable = 0;
    cfg.acd_enable = 0;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s || eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    return s;
}

static eip_stack_t *make_mock(void)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    cfg.mock = 1;
    cfg.input_assembly = 150;
    cfg.output_assembly = 101;
    cfg.config_assembly = 100;
    cfg.input_size = 8;
    cfg.output_size = 4;
    cfg.rpi_us = 20000;
    cfg.security_class = 0;
    cfg.lldp_enable = 0;
    cfg.acd_enable = 0;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s || eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    return s;
}

static int tcp_connect_from(int port, const char *src_ip)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    if (fd < 0) {
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    if (inet_pton(AF_INET, src_ip, &a.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int encap_exchange(eip_stack_t *s, int fd, const uint8_t *req,
                          size_t req_len, uint8_t *resp, size_t cap,
                          size_t *out_len)
{
    size_t got = 0;
    int waited = 0;
    if (send(fd, req, req_len, MSG_NOSIGNAL) != (ssize_t)req_len) {
        return -1;
    }
    while (waited < 1000) {
        eip_stack_poll(s);
        if (got < cap) {
            ssize_t n = recv(fd, resp + got, cap - got, MSG_DONTWAIT);
            if (n > 0) {
                got += (size_t)n;
            }
        }
        if (got >= EIP_ENCAP_HDR_SIZE) {
            uint16_t len = eip_rd_le16(resp + 2);
            if (got >= (size_t)EIP_ENCAP_HDR_SIZE + len) {
                *out_len = (size_t)EIP_ENCAP_HDR_SIZE + len;
                return 0;
            }
        }
        usleep(1000);
        waited++;
    }
    return -1;
}

static uint32_t register_session(eip_stack_t *s, int fd)
{
    uint8_t req[EIP_ENCAP_HDR_SIZE + 4];
    uint8_t resp[64];
    size_t n = 0;
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(req + 2, 4);
    eip_wr_le16(req + EIP_ENCAP_HDR_SIZE, 1);
    if (encap_exchange(s, fd, req, sizeof(req), resp, sizeof(resp), &n) != 0 ||
        n < 8) {
        return 0;
    }
    return eip_rd_le32(resp + 4);
}

static size_t build_fo(uint8_t *fo, uint16_t serial)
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
    eip_wr_le32(fo + off, ORIG_SERIAL);
    off += 4;
    fo[off++] = 7; /* timeout multiplier; first O->T still has the 10 s grace */
    fo[off++] = 0;
    fo[off++] = 0;
    fo[off++] = 0;
    eip_wr_le32(fo + off, 20000);
    off += 4;
    eip_wr_le16(fo + off, (uint16_t)(0x4000u | 6u)); /* O->T = output 4 + sequence 2 (P2P) */
    off += 2;
    eip_wr_le32(fo + off, 20000);
    off += 4;
    eip_wr_le16(fo + off, (uint16_t)(0x4000u | 10u)); /* T->O = input 8 + sequence 2 (P2P) */
    off += 2;
    fo[off++] = 0x01;
    fo[off++] = 4;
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

static size_t build_fc(uint8_t *cip, uint16_t serial)
{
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
    return 18;
}

static size_t build_fo_cip(uint8_t *cip, uint16_t serial)
{
    uint8_t fo[80];
    size_t fo_len = build_fo(fo, serial);
    cip[0] = CIP_SVC_FORWARD_OPEN;
    cip[1] = 2;
    cip[2] = 0x20;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24;
    cip[5] = 1;
    memcpy(cip + 6, fo, fo_len);
    return 6 + fo_len;
}

static size_t build_sendrr(uint8_t *req, uint32_t session, const uint8_t *cip,
                           size_t cip_len)
{
    uint8_t *body = req + EIP_ENCAP_HDR_SIZE;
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
    memset(req, 0, EIP_ENCAP_HDR_SIZE);
    eip_wr_le16(req, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)boff);
    eip_wr_le32(req + 4, session);
    return (size_t)EIP_ENCAP_HDR_SIZE + boff;
}

static const uint8_t *cip_in_reply(const uint8_t *resp, size_t n, size_t *cip_len)
{
    size_t off;
    uint16_t items;
    if (n < (size_t)EIP_ENCAP_HDR_SIZE + 8) {
        return NULL;
    }
    off = (size_t)EIP_ENCAP_HDR_SIZE + 6;
    items = eip_rd_le16(resp + off);
    off += 2;
    for (uint16_t i = 0; i < items; i++) {
        uint16_t typ;
        uint16_t ln;
        if (off + 4 > n) {
            return NULL;
        }
        typ = eip_rd_le16(resp + off);
        ln = eip_rd_le16(resp + off + 2);
        off += 4;
        if (off + ln > n) {
            return NULL;
        }
        if (typ == EIP_ITEM_UNCONNECTED_DATA) {
            *cip_len = ln;
            return resp + off;
        }
        off += ln;
    }
    return NULL;
}

/* CIP reply of one SendRRData. *reply_len is 0 and the return is NULL on failure. */
static const uint8_t *tcp_cip(eip_stack_t *s, int fd, uint32_t session,
                              const uint8_t *cip, size_t cip_len,
                              uint8_t *resp, size_t resp_cap, size_t *reply_len)
{
    uint8_t req[256];
    size_t req_len;
    size_t resp_len = 0;
    *reply_len = 0;
    if (cip_len + 40 > sizeof(req)) {
        return NULL;
    }
    req_len = build_sendrr(req, session, cip, cip_len);
    if (encap_exchange(s, fd, req, req_len, resp, resp_cap, &resp_len) != 0) {
        return NULL;
    }
    return cip_in_reply(resp, resp_len, reply_len);
}

static int is_priv_close(const uint8_t *cip, size_t n, uint16_t serial)
{
    uint8_t want[14];
    if (!cip || n != sizeof(want)) {
        return 0;
    }
    want[0] = (uint8_t)(CIP_SVC_FORWARD_CLOSE | CIP_SVC_REPLY);
    want[1] = 0;
    want[2] = CIP_STATUS_PRIVILEGE;
    want[3] = 0;
    eip_wr_le16(want + 4, serial);
    eip_wr_le16(want + 6, VENDOR);
    eip_wr_le32(want + 8, ORIG_SERIAL);
    want[12] = 0;
    want[13] = 0;
    return memcmp(cip, want, sizeof(want)) == 0;
}

static int is_success_close(const uint8_t *cip, size_t n, uint16_t serial)
{
    uint8_t want[14];
    if (!cip || n != sizeof(want)) {
        return 0;
    }
    want[0] = (uint8_t)(CIP_SVC_FORWARD_CLOSE | CIP_SVC_REPLY);
    want[1] = 0;
    want[2] = CIP_STATUS_SUCCESS;
    want[3] = 0;
    eip_wr_le16(want + 4, serial);
    eip_wr_le16(want + 6, VENDOR);
    eip_wr_le32(want + 8, ORIG_SERIAL);
    want[12] = 0;
    want[13] = 0;
    return memcmp(cip, want, sizeof(want)) == 0;
}

static int is_not_found(const uint8_t *cip, size_t n, uint16_t serial)
{
    uint8_t want[16];
    if (!cip || n != sizeof(want)) {
        return 0;
    }
    want[0] = (uint8_t)(CIP_SVC_FORWARD_CLOSE | CIP_SVC_REPLY);
    want[1] = 0;
    want[2] = CIP_STATUS_CONN_FAILURE;
    want[3] = 1;
    eip_wr_le16(want + 4, CIP_EXT_CONN_NOT_FOUND);
    eip_wr_le16(want + 6, serial);
    eip_wr_le16(want + 8, VENDOR);
    eip_wr_le32(want + 10, ORIG_SERIAL);
    want[14] = 0;
    want[15] = 0;
    return memcmp(cip, want, sizeof(want)) == 0;
}

static int is_duplicate_fo(const uint8_t *cip, size_t n, uint16_t serial)
{
    if (!cip || n < 16) {
        return 0;
    }
    return cip[0] == (uint8_t)(CIP_SVC_FORWARD_OPEN | CIP_SVC_REPLY) &&
           cip[1] == 0 && cip[2] == CIP_STATUS_CONN_FAILURE && cip[3] == 1 &&
           eip_rd_le16(cip + 4) == CIP_EXT_CONN_IN_USE &&
           eip_rd_le16(cip + 6) == serial && eip_rd_le16(cip + 8) == VENDOR &&
           eip_rd_le32(cip + 10) == ORIG_SERIAL;
}

static void test_other_ip_rejected(void)
{
    int tcp = reserve_port();
    int udp = reserve_port();
    eip_stack_t *s = NULL;
    int origin = -1;
    int other = -1;
    uint32_t sess_a = 0;
    uint32_t sess_b = 0;
    uint8_t cip[96];
    uint8_t resp_fc[512];
    uint8_t resp_fo[512];
    size_t fc_len = 0;
    size_t fo_len = 0;
    const uint8_t *fc_rsp;
    const uint8_t *fo_rsp;
    const uint16_t serial = 0xA212;
    char msg[256];

    expect(tcp > 0 && udp > 0, "reserve ports");
    s = make_adapter(tcp, udp);
    expect(s != NULL, "adapter start");
    if (!s) {
        return;
    }
    origin = tcp_connect_from(tcp, "127.0.0.1");
    expect(origin >= 0, "originator connect 127.0.0.1");
    if (origin < 0) {
        eip_stack_destroy(s);
        return;
    }
    sess_a = register_session(s, origin);
    expect(sess_a != 0, "originator RegisterSession");
    if (sess_a == 0) {
        close(origin);
        eip_stack_destroy(s);
        return;
    }
    fo_rsp = tcp_cip(s, origin, sess_a, cip, build_fo_cip(cip, serial), resp_fo,
                     sizeof(resp_fo), &fo_len);
    expect(fo_rsp && fo_len >= 4 &&
               fo_rsp[0] == (uint8_t)(CIP_SVC_FORWARD_OPEN | CIP_SVC_REPLY) &&
               fo_rsp[2] == CIP_STATUS_SUCCESS,
           "Forward Open from 127.0.0.1");
    expect(eip_stack_class1_up(s) == 1, "class1 up after Forward Open");

    other = tcp_connect_from(tcp, "127.0.0.2");
    expect(other >= 0, "other connect 127.0.0.2");
    if (other < 0) {
        close(origin);
        eip_stack_destroy(s);
        return;
    }
    sess_b = register_session(s, other);
    expect(sess_b != 0, "other RegisterSession");
    fc_rsp = tcp_cip(s, other, sess_b, cip, build_fc(cip, serial), resp_fc,
                     sizeof(resp_fc), &fc_len);
    fo_rsp = tcp_cip(s, origin, sess_a, cip, build_fo_cip(cip, serial), resp_fo,
                     sizeof(resp_fo), &fo_len);

    msg[0] = '\0';
    snprintf(msg, sizeof(msg),
             "연결이 닫힘 (다른 IP FC 응답 ");
    hex_cat(msg, sizeof(msg), fc_rsp, fc_len);
    strcat(msg, ", 중복 FO 응답 ");
    hex_cat(msg, sizeof(msg), fo_rsp, fo_len > 8 ? 8 : fo_len);
    strcat(msg, ")");
    expect(is_priv_close(fc_rsp, fc_len, serial) &&
               eip_stack_class1_up(s) == 1 &&
               is_duplicate_fo(fo_rsp, fo_len, serial),
           msg);

    /* A triad this host never opened is still "not found", not 0x0F. */
    fc_rsp = tcp_cip(s, other, sess_b, cip, build_fc(cip, 0xA2FF), resp_fc,
                     sizeof(resp_fc), &fc_len);
    expect(is_not_found(fc_rsp, fc_len, 0xA2FF),
           "other IP, unknown triad stays 0x01/0x0107");
    expect(eip_stack_class1_up(s) == 1,
           "unknown-triad Forward Close leaves the real connection up");

    close(origin);
    close(other);
    eip_stack_destroy(s);
}

static void test_same_ip_new_session_closes(void)
{
    int tcp = reserve_port();
    int udp = reserve_port();
    eip_stack_t *s = NULL;
    int a = -1;
    int b = -1;
    uint32_t sess = 0;
    uint8_t cip[96];
    uint8_t resp[512];
    size_t n = 0;
    const uint8_t *rsp;
    const uint16_t serial = 0xA213;

    expect(tcp > 0 && udp > 0, "same-ip reserve ports");
    s = make_adapter(tcp, udp);
    expect(s != NULL, "same-ip adapter");
    if (!s) {
        return;
    }
    a = tcp_connect_from(tcp, "127.0.0.1");
    expect(a >= 0, "same-ip first connect");
    if (a < 0) {
        eip_stack_destroy(s);
        return;
    }
    sess = register_session(s, a);
    rsp = tcp_cip(s, a, sess, cip, build_fo_cip(cip, serial), resp, sizeof(resp),
                  &n);
    expect(rsp && rsp[2] == CIP_STATUS_SUCCESS, "same-ip Forward Open");
    close(a);
    a = -1;
    /* Let the stack observe the TCP close. Class 1 must stay. */
    for (int i = 0; i < 50; i++) {
        eip_stack_poll(s);
        usleep(1000);
    }
    expect(eip_stack_class1_up(s) == 1, "Class 1 survives the TCP close");

    b = tcp_connect_from(tcp, "127.0.0.1");
    expect(b >= 0, "same-ip second connect");
    if (b < 0) {
        eip_stack_destroy(s);
        return;
    }
    sess = register_session(s, b);
    rsp = tcp_cip(s, b, sess, cip, build_fc(cip, serial), resp, sizeof(resp),
                  &n);
    expect(is_success_close(rsp, n, serial),
           "same IP, new TCP session Forward Close succeeds");
    expect(eip_stack_class1_up(s) == 0, "same-IP Forward Close drops class1");
    close(b);
    eip_stack_destroy(s);
}

static size_t mock_cip(eip_stack_t *s, uint32_t sess, const uint8_t *cip,
                       size_t cip_len, uint8_t *cip_out, size_t cip_cap)
{
    uint8_t req[256];
    uint8_t resp[512];
    size_t resp_len = 0;
    size_t reply_len = 0;
    const uint8_t *reply;
    size_t req_len;
    if (cip_len + 40 > sizeof(req)) {
        return 0;
    }
    req_len = build_sendrr(req, sess, cip, cip_len);
    if (eip_stack_handle_encap(s, req, req_len, resp, sizeof(resp),
                               &resp_len) != 0) {
        return 0;
    }
    reply = cip_in_reply(resp, resp_len, &reply_len);
    if (!reply || reply_len > cip_cap) {
        return 0;
    }
    memcpy(cip_out, reply, reply_len);
    return reply_len;
}

static uint32_t mock_register(eip_stack_t *s)
{
    uint8_t req[EIP_ENCAP_HDR_SIZE + 4];
    uint8_t resp[64];
    size_t n = 0;
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(req + 2, 4);
    eip_wr_le16(req + EIP_ENCAP_HDR_SIZE, 1);
    if (eip_stack_handle_encap(s, req, sizeof(req), resp, sizeof(resp), &n) !=
            0 ||
        n < 8) {
        return 0;
    }
    return eip_rd_le32(resp + 4);
}

static void test_mock_unknown_peer_closes(void)
{
    eip_stack_t *s = make_mock();
    uint32_t sess;
    uint8_t cip[96];
    uint8_t reply[64];
    size_t n;
    const uint16_t serial = 0xA214;

    expect(s != NULL, "mock stack");
    if (!s) {
        return;
    }
    sess = mock_register(s);
    expect(sess != 0, "mock RegisterSession");
    n = mock_cip(s, sess, cip, build_fo_cip(cip, serial), reply, sizeof(reply));
    expect(n >= 4 && reply[2] == CIP_STATUS_SUCCESS, "mock Forward Open");
    expect(eip_stack_class1_up(s) == 1, "mock class1 up");
    n = mock_cip(s, sess, cip, build_fc(cip, serial), reply, sizeof(reply));
    expect(is_success_close(reply, n, serial),
           "mock Forward Close (unknown peer) still succeeds");
    expect(eip_stack_class1_up(s) == 0, "mock Forward Close drops class1");
    n = mock_cip(s, sess, cip, build_fc(cip, serial), reply, sizeof(reply));
    expect(is_not_found(reply, n, serial),
           "second mock Forward Close is 0x01/0x0107");
    eip_stack_destroy(s);
}

int main(void)
{
    test_other_ip_rejected();
    test_same_ip_new_session_closes();
    test_mock_unknown_peer_closes();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261012_2: FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261012_2: ok\n");
    return 0;
}
