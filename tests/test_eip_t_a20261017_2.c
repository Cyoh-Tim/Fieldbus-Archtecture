/*
 * A20261017-2: P2P T->O Sockaddr Info (CPF 0x8001) sin_addr must not choose
 * the produce destination.
 *
 * OpENer OpenProducingPointToPointConnection uses only sin_port from 0x8001
 * (defaulting to UDP 2222 when absent or 0) and always sets the destination
 * IP to the Originator TCP peer (rr_originator_ip). When the TCP peer is
 * unknown (mock eip_stack_handle_encap), the destination still learns from
 * the first O->T packet.
 *
 * Before the fix:
 *  - sin_addr == 0.0.0.0 caused rd_sockaddr_to to fail and drop sin_port,
 *    producing to Originator:2222 instead of the requested port.
 *  - sin_addr == another host (e.g. 127.0.0.2) caused T->O traffic to be
 *    sent to that third host instead of the Originator (127.0.0.1).
 */
#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ORIG_VENDOR 0x1337u
#define ORIG_SERIAL 0xCAFEBABEu
#define T2O_CHOICE 0x44332211u

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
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

static eip_stack_t *make_adapter(void)
{
    for (int attempt = 0; attempt < 4; attempt++) {
        int tcp = reserve_port();
        int udp = reserve_port();
        if (tcp <= 0 || udp <= 0 || tcp == EIP_UDP_IO_PORT_DEFAULT ||
            udp == EIP_UDP_IO_PORT_DEFAULT) {
            continue;
        }
        eip_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.role = EIP_ROLE_ADAPTER;
        snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
        cfg.tcp_port = tcp;
        cfg.udp_io_port = udp;
        cfg.input_assembly = 150;
        cfg.output_assembly = 101;
        cfg.config_assembly = 100;
        cfg.input_size = 8;
        cfg.output_size = 4;
        cfg.config_size = 1;
        cfg.rpi_us = 2000;
        cfg.security_class = 0;
        cfg.lldp_enable = 0;
        cfg.acd_enable = 0;
        eip_stack_t *s = eip_stack_create(&cfg);
        if (s && eip_stack_start(s) == 0) {
            uint8_t in[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
            eip_stack_write_input(s, 0, in, sizeof(in));
            return s;
        }
        eip_stack_destroy(s);
    }
    return NULL;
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
    cfg.config_size = 1;
    cfg.rpi_us = 2000;
    cfg.security_class = 0;
    cfg.lldp_enable = 0;
    cfg.acd_enable = 0;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s || eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    uint8_t in[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    eip_stack_write_input(s, 0, in, sizeof(in));
    return s;
}

static int tcp_connect_from(int port, const char *src_ip)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    if (fd < 0) {
        return -1;
    }
    if (src_ip) {
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        if (inet_pton(AF_INET, src_ip, &a.sin_addr) != 1 ||
            bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
            close(fd);
            return -1;
        }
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

static int udp_bind(const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    int yes = 1;
    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int udp_port_of(int fd)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &alen) != 0) {
        return -1;
    }
    return (int)ntohs(a.sin_port);
}

static int bind_udp_pair(const char *ip1, const char *ip2, int *fd1, int *fd2,
                         uint16_t *port_out)
{
    for (int i = 0; i < 8; i++) {
        int a = udp_bind(ip1, 0);
        if (a < 0) {
            return -1;
        }
        int p = udp_port_of(a);
        if (p <= 0 || p == EIP_UDP_IO_PORT_DEFAULT) {
            close(a);
            continue;
        }
        int b = udp_bind(ip2, p);
        if (b >= 0) {
            *fd1 = a;
            *fd2 = b;
            *port_out = (uint16_t)p;
            return 0;
        }
        close(a);
    }
    return -1;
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

static void wr_sockaddr(uint8_t *p, uint16_t family, uint32_t ip_host,
                        uint16_t port)
{
    memset(p, 0, 16);
    p[0] = (uint8_t)(family >> 8);
    p[1] = (uint8_t)family;
    p[2] = (uint8_t)(port >> 8);
    p[3] = (uint8_t)port;
    p[4] = (uint8_t)(ip_host >> 24);
    p[5] = (uint8_t)(ip_host >> 16);
    p[6] = (uint8_t)(ip_host >> 8);
    p[7] = (uint8_t)ip_host;
}

static size_t build_fo_cip(uint8_t *cip, int large, uint16_t serial,
                           uint16_t cons_cp, uint16_t o2t_size,
                           uint16_t t2o_size, unsigned t2o_type)
{
    uint8_t fo[64];
    size_t off = 0;
    fo[off++] = 0x0Au;
    fo[off++] = 0x05u;
    eip_wr_le32(fo + off, 0u);
    off += 4;
    eip_wr_le32(fo + off, T2O_CHOICE);
    off += 4;
    eip_wr_le16(fo + off, serial);
    off += 2;
    eip_wr_le16(fo + off, ORIG_VENDOR);
    off += 2;
    eip_wr_le32(fo + off, ORIG_SERIAL);
    off += 4;
    fo[off++] = 7u; /* watchdog multiplier */
    fo[off++] = 0u;
    fo[off++] = 0u;
    fo[off++] = 0u;
    eip_wr_le32(fo + off, 2000u);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, (2u << 29) | (uint32_t)o2t_size);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)((2u << 13) | o2t_size));
        off += 2;
    }
    eip_wr_le32(fo + off, 2000u);
    off += 4;
    if (large) {
        eip_wr_le32(fo + off, ((uint32_t)t2o_type << 29) | (uint32_t)t2o_size);
        off += 4;
    } else {
        eip_wr_le16(fo + off, (uint16_t)((t2o_type << 13) | t2o_size));
        off += 2;
    }
    fo[off++] = 0x01u; /* Class 1 cyclic */
    fo[off++] = 4u;    /* path words */
    fo[off++] = 0x20u;
    fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24u;
    fo[off++] = 100u;
    fo[off++] = 0x2Cu;
    fo[off++] = (uint8_t)cons_cp;
    fo[off++] = 0x2Cu;
    fo[off++] = 150u;

    cip[0] = large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN;
    cip[1] = 2u;
    cip[2] = 0x20u;
    cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24u;
    cip[5] = 1u;
    memcpy(cip + 6, fo, off);
    return 6u + off;
}

static size_t build_sendrr(uint8_t *req, uint32_t session, const uint8_t *cip,
                           size_t cip_len, const uint8_t *sa, size_t sa_len)
{
    uint8_t *body = req + EIP_ENCAP_HDR_SIZE;
    size_t boff = 0;
    uint16_t items = sa ? 3u : 2u;
    eip_wr_le32(body + boff, 0u);
    boff += 4;
    eip_wr_le16(body + boff, 0u);
    boff += 2;
    eip_wr_le16(body + boff, items);
    boff += 2;
    eip_wr_le16(body + boff, EIP_ITEM_NULL_ADDR);
    boff += 2;
    eip_wr_le16(body + boff, 0u);
    boff += 2;
    eip_wr_le16(body + boff, EIP_ITEM_UNCONNECTED_DATA);
    boff += 2;
    eip_wr_le16(body + boff, (uint16_t)cip_len);
    boff += 2;
    memcpy(body + boff, cip, cip_len);
    boff += cip_len;
    if (sa) {
        eip_wr_le16(body + boff, EIP_ITEM_SOCKADDR_TO);
        boff += 2;
        eip_wr_le16(body + boff, (uint16_t)sa_len);
        boff += 2;
        memcpy(body + boff, sa, sa_len);
        boff += sa_len;
    }
    memset(req, 0, EIP_ENCAP_HDR_SIZE);
    eip_wr_le16(req, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)boff);
    eip_wr_le32(req + 4, session);
    return (size_t)EIP_ENCAP_HDR_SIZE + boff;
}

static const uint8_t *find_item(const uint8_t *resp, size_t n, uint16_t want,
                                size_t *item_len)
{
    if (n < (size_t)EIP_ENCAP_HDR_SIZE + 8) {
        return NULL;
    }
    size_t off = (size_t)EIP_ENCAP_HDR_SIZE + 6;
    uint16_t items = eip_rd_le16(resp + off);
    off += 2;
    for (uint16_t i = 0; i < items; i++) {
        if (off + 4 > n) {
            return NULL;
        }
        uint16_t typ = eip_rd_le16(resp + off);
        uint16_t ln = eip_rd_le16(resp + off + 2);
        off += 4;
        if (off + ln > n) {
            return NULL;
        }
        if (typ == want) {
            *item_len = ln;
            return resp + off;
        }
        off += ln;
    }
    return NULL;
}

static int send_fo(eip_stack_t *s, int fd, uint32_t session, int large,
                   uint16_t serial, uint16_t cons_cp, uint16_t o2t_size,
                   uint16_t t2o_size, unsigned t2o_type, const uint8_t *sa,
                   size_t sa_len, uint32_t *t2o_id_out, uint8_t *sa_reply,
                   int *has_sa_reply)
{
    uint8_t cip[128];
    uint8_t req[256];
    uint8_t resp[512];
    size_t cip_len =
        build_fo_cip(cip, large, serial, cons_cp, o2t_size, t2o_size, t2o_type);
    size_t req_len = build_sendrr(req, session, cip, cip_len, sa, sa_len);
    size_t resp_len = 0;
    if (encap_exchange(s, fd, req, req_len, resp, sizeof(resp), &resp_len) !=
        0) {
        return -1;
    }
    size_t rlen = 0;
    const uint8_t *reply =
        find_item(resp, resp_len, EIP_ITEM_UNCONNECTED_DATA, &rlen);
    uint8_t exp_svc =
        (uint8_t)((large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN) |
                  CIP_SVC_REPLY);
    if (!reply || rlen < 12 || reply[0] != exp_svc || reply[2] != 0) {
        return -1;
    }
    if (t2o_id_out) {
        *t2o_id_out = eip_rd_le32(reply + 8);
    }
    if (has_sa_reply) {
        size_t slen = 0;
        const uint8_t *saitem =
            find_item(resp, resp_len, EIP_ITEM_SOCKADDR_TO, &slen);
        *has_sa_reply = (saitem && slen == 16);
        if (*has_sa_reply && sa_reply) {
            memcpy(sa_reply, saitem, 16);
        }
    }
    return 0;
}

static int wait_t2o(eip_stack_t *s, int fd, uint32_t conn_id, int ms)
{
    int waited = 0;
    while (waited < ms) {
        uint8_t buf[512];
        ssize_t n;
        eip_stack_poll(s);
        while ((n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
            if (n >= 14 && eip_rd_le16(buf) == 2 &&
                eip_rd_le16(buf + 2) == EIP_ITEM_SEQ_ADDR &&
                eip_rd_le32(buf + 6) == conn_id) {
                return 1;
            }
        }
        usleep(2000);
        waited += 2;
    }
    return 0;
}

/* 1. sin_addr == 0.0.0.0 must still use sin_port and send to Originator IP. */
static void test_t2o_sockaddr_zero_addr_uses_port(void)
{
    eip_stack_t *s = make_adapter();
    expect(s != NULL, "zero_addr adapter");
    if (!s) {
        return;
    }
    int rx = udp_bind("127.0.0.1", 0);
    expect(rx >= 0, "zero_addr rx udp");
    int port = rx >= 0 ? udp_port_of(rx) : -1;
    expect(port > 0 && port != EIP_UDP_IO_PORT_DEFAULT,
           "zero_addr ephemeral port");
    int fd = tcp_connect_from(s->cfg.tcp_port, "127.0.0.1");
    expect(fd >= 0, "zero_addr tcp");
    uint32_t sess = fd >= 0 ? register_session(s, fd) : 0;
    expect(sess != 0, "zero_addr session");

    uint8_t sa[16];
    wr_sockaddr(sa, 2u, 0u, (uint16_t)port);
    uint32_t t2o_id = 0;
    int fo_ok = (sess != 0) &&
                (send_fo(s, fd, sess, 0, 0x7001u, 101u, 6u, 10u, 2u, sa,
                         sizeof(sa), &t2o_id, NULL, NULL) == 0);
    expect(fo_ok, "zero_addr Forward Open");
    if (fo_ok) {
        expect(wait_t2o(s, rx, t2o_id, 400),
               "sin_addr 0.0.0.0 + sin_port must receive T->O on requested port");
    }

    if (fd >= 0) {
        close(fd);
    }
    if (rx >= 0) {
        close(rx);
    }
    eip_stack_destroy(s);
}

/* 2. sin_addr == another host must be ignored; send to Originator:sin_port. */
static void test_t2o_sockaddr_other_addr_ignored(void)
{
    eip_stack_t *s = make_adapter();
    expect(s != NULL, "other_addr adapter");
    if (!s) {
        return;
    }
    int legit = -1, other = -1;
    uint16_t port = 0;
    expect(bind_udp_pair("127.0.0.1", "127.0.0.2", &legit, &other, &port) == 0,
           "other_addr bind udp pair");
    int fd = tcp_connect_from(s->cfg.tcp_port, "127.0.0.1");
    expect(fd >= 0, "other_addr tcp");
    uint32_t sess = fd >= 0 ? register_session(s, fd) : 0;
    expect(sess != 0, "other_addr session");

    uint8_t sa[16];
    wr_sockaddr(sa, 2u, 0x7f000002u, port);
    uint32_t t2o_id = 0;
    int fo_ok = (sess != 0 && legit >= 0 && other >= 0) &&
                (send_fo(s, fd, sess, 0, 0x7002u, 101u, 6u, 10u, 2u, sa,
                         sizeof(sa), &t2o_id, NULL, NULL) == 0);
    expect(fo_ok, "other_addr Forward Open");
    if (fo_ok) {
        expect(wait_t2o(s, legit, t2o_id, 400),
               "T->O must go to Originator (127.0.0.1) at sin_port");
        expect(!wait_t2o(s, other, t2o_id, 150),
               "T->O must not go to 0x8001 sin_addr (127.0.0.2)");
    }

    if (fd >= 0) {
        close(fd);
    }
    if (legit >= 0) {
        close(legit);
    }
    if (other >= 0) {
        close(other);
    }
    eip_stack_destroy(s);
}

/* 3. sin_port == 0 falls back to UDP 2222 while still using Originator IP. */
static void test_t2o_sockaddr_zero_port_uses_2222(void)
{
    const char *orig_ip = "127.0.0.3";
    int legit = udp_bind(orig_ip, EIP_UDP_IO_PORT_DEFAULT);
    if (legit < 0) {
        orig_ip = "127.0.0.4";
        legit = udp_bind(orig_ip, EIP_UDP_IO_PORT_DEFAULT);
    }
    expect(legit >= 0, "zero_port bind originator:2222");
    if (legit < 0) {
        return;
    }
    int other = udp_bind("127.0.0.2", EIP_UDP_IO_PORT_DEFAULT);

    eip_stack_t *s = make_adapter();
    expect(s != NULL, "zero_port adapter");
    if (!s) {
        if (other >= 0) {
            close(other);
        }
        close(legit);
        return;
    }
    int fd = tcp_connect_from(s->cfg.tcp_port, orig_ip);
    expect(fd >= 0, "zero_port tcp");
    uint32_t sess = fd >= 0 ? register_session(s, fd) : 0;
    expect(sess != 0, "zero_port session");

    uint8_t sa[16];
    wr_sockaddr(sa, 2u, 0x7f000002u, 0u);
    uint32_t t2o_id = 0;
    int fo_ok = (sess != 0) &&
                (send_fo(s, fd, sess, 0, 0x7003u, 101u, 6u, 10u, 2u, sa,
                         sizeof(sa), &t2o_id, NULL, NULL) == 0);
    expect(fo_ok, "zero_port Forward Open");
    if (fo_ok) {
        expect(wait_t2o(s, legit, t2o_id, 400),
               "sin_port 0 must fall back to Originator:2222");
        if (other >= 0) {
            expect(!wait_t2o(s, other, t2o_id, 150),
                   "sin_port 0 must not send to 127.0.0.2:2222");
        }
    }

    if (fd >= 0) {
        close(fd);
    }
    if (other >= 0) {
        close(other);
    }
    close(legit);
    eip_stack_destroy(s);
}

/* 4. Large Forward Open and P2P Input Only follow the same rule. */
static void test_t2o_sockaddr_large_and_input_only(void)
{
    eip_stack_t *s = make_adapter();
    expect(s != NULL, "large_io adapter");
    if (!s) {
        return;
    }
    int legit = -1, other = -1;
    uint16_t port = 0;
    expect(bind_udp_pair("127.0.0.1", "127.0.0.2", &legit, &other, &port) == 0,
           "large_io bind udp pair");
    int fd = tcp_connect_from(s->cfg.tcp_port, "127.0.0.1");
    expect(fd >= 0, "large_io tcp");
    uint32_t sess = fd >= 0 ? register_session(s, fd) : 0;
    expect(sess != 0, "large_io session");

    uint8_t sa_other[16];
    wr_sockaddr(sa_other, 2u, 0x7f000002u, port);
    uint32_t t2o_large = 0;
    int ok_large = (sess != 0 && legit >= 0 && other >= 0) &&
                   (send_fo(s, fd, sess, 1, 0x7004u, 101u, 6u, 10u, 2u,
                            sa_other, sizeof(sa_other), &t2o_large, NULL,
                            NULL) == 0);
    expect(ok_large, "Large Forward Open");
    if (ok_large) {
        expect(wait_t2o(s, legit, t2o_large, 400),
               "Large FO T->O must go to Originator:sin_port");
        expect(!wait_t2o(s, other, t2o_large, 150),
               "Large FO T->O must ignore sin_addr 127.0.0.2");
    }

    uint8_t sa_zero[16];
    wr_sockaddr(sa_zero, 2u, 0u, port);
    uint32_t t2o_io = 0;
    int ok_io = (sess != 0 && legit >= 0) &&
                (send_fo(s, fd, sess, 0, 0x7005u, EIP_HB_INPUT_ONLY, 2u, 10u,
                         2u, sa_zero, sizeof(sa_zero), &t2o_io, NULL,
                         NULL) == 0);
    expect(ok_io, "P2P Input Only Forward Open");
    if (ok_io) {
        expect(wait_t2o(s, legit, t2o_io, 400),
               "P2P Input Only with sin_addr 0 must go to Originator:sin_port");
    }

    if (fd >= 0) {
        close(fd);
    }
    if (legit >= 0) {
        close(legit);
    }
    if (other >= 0) {
        close(other);
    }
    eip_stack_destroy(s);
}

/* 5. Malformed 0x8001 item falls back to Originator:2222. */
static void test_t2o_sockaddr_invalid_falls_back(void)
{
    const char *orig_ip = "127.0.0.3";
    int legit = udp_bind(orig_ip, EIP_UDP_IO_PORT_DEFAULT);
    if (legit < 0) {
        orig_ip = "127.0.0.4";
        legit = udp_bind(orig_ip, EIP_UDP_IO_PORT_DEFAULT);
    }
    expect(legit >= 0, "invalid_sa bind originator:2222");
    if (legit < 0) {
        return;
    }

    eip_stack_t *s = make_adapter();
    expect(s != NULL, "invalid_sa adapter");
    if (!s) {
        close(legit);
        return;
    }
    int fd = tcp_connect_from(s->cfg.tcp_port, orig_ip);
    expect(fd >= 0, "invalid_sa tcp");
    uint32_t sess = fd >= 0 ? register_session(s, fd) : 0;
    expect(sess != 0, "invalid_sa session");

    uint8_t bad_sa[16];
    wr_sockaddr(bad_sa, 3u, 0x7f000002u, 55555u); /* non-AF_INET */
    uint32_t t2o_id = 0;
    int fo_ok = (sess != 0) &&
                (send_fo(s, fd, sess, 0, 0x7006u, 101u, 6u, 10u, 2u, bad_sa,
                         sizeof(bad_sa), &t2o_id, NULL, NULL) == 0);
    expect(fo_ok, "invalid_sa Forward Open");
    if (fo_ok) {
        expect(wait_t2o(s, legit, t2o_id, 400),
               "invalid 0x8001 family must fall back to Originator:2222");
    }

    if (fd >= 0) {
        close(fd);
    }
    close(legit);
    eip_stack_destroy(s);
}

typedef struct {
    int calls;
    uint32_t last_dst_ip_be;
    uint16_t last_dst_port;
} mock_udp_cap_t;

static int capture_udp_send(void *ctx, const uint8_t *data, size_t len,
                            uint32_t dst_ip_be, uint16_t dst_port)
{
    (void)data;
    (void)len;
    mock_udp_cap_t *cap = (mock_udp_cap_t *)ctx;
    cap->calls++;
    cap->last_dst_ip_be = dst_ip_be;
    cap->last_dst_port = dst_port;
    return 0;
}

/* 6. Mock mode (unknown Originator IP) still learns from the first O->T. */
static void test_t2o_mock_learns_from_first_o2t(void)
{
    eip_stack_t *s = make_mock();
    expect(s != NULL, "mock adapter");
    if (!s) {
        return;
    }
    mock_udp_cap_t cap = {0, 0, 0};
    eip_transport_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.udp_send = capture_udp_send;
    ops.ctx = &cap;
    eip_stack_set_transport_ops(s, ops);

    uint8_t req[256];
    uint8_t resp[256];
    size_t n = 0;
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(req + 2, 4);
    eip_wr_le16(req + EIP_ENCAP_HDR_SIZE, 1);
    expect(eip_stack_handle_encap(s, req, EIP_ENCAP_HDR_SIZE + 4, resp,
                                  sizeof(resp), &n) == 0 &&
               n >= 8,
           "mock register session");
    uint32_t sess = eip_rd_le32(resp + 4);

    uint8_t cip[128];
    size_t cip_len = build_fo_cip(cip, 0, 0x7007u, 101u, 6u, 10u, 2u);
    uint8_t sa[16];
    wr_sockaddr(sa, 2u, 0x7f000002u, 51234u);
    size_t req_len = build_sendrr(req, sess, cip, cip_len, sa, sizeof(sa));
    expect(eip_stack_handle_encap(s, req, req_len, resp, sizeof(resp), &n) == 0,
           "mock Forward Open");
    size_t rlen = 0;
    const uint8_t *reply =
        find_item(resp, n, EIP_ITEM_UNCONNECTED_DATA, &rlen);
    expect(reply && rlen >= 12 && reply[2] == 0, "mock FO success");
    uint32_t o2t_id = reply ? eip_rd_le32(reply + 4) : 0;

    eip_stack_poll(s);
    expect(cap.calls == 0,
           "mock must not produce to 0x8001 sin_addr when Originator IP unknown");
    expect(s->class1[0].t2o_dst_fixed == 0,
           "mock destination stays unfixed until first O->T");

    uint8_t io[32];
    size_t ioff = 0;
    eip_wr_le16(io + ioff, 2);
    ioff += 2;
    eip_wr_le16(io + ioff, EIP_ITEM_SEQ_ADDR);
    ioff += 2;
    eip_wr_le16(io + ioff, 8);
    ioff += 2;
    eip_wr_le32(io + ioff, o2t_id);
    ioff += 4;
    eip_wr_le32(io + ioff, 1u);
    ioff += 4;
    eip_wr_le16(io + ioff, EIP_ITEM_CONNECTED_DATA);
    ioff += 2;
    eip_wr_le16(io + ioff, 6);
    ioff += 2;
    eip_wr_le16(io + ioff, 1u);
    ioff += 2;
    memset(io + ioff, 0xAA, 4);
    ioff += 4;

    expect(eip_io_handle_udp(s, io, ioff, 0x7f000001u, 44444u) == 0,
           "mock first O->T");
    usleep(3000);
    eip_stack_poll(s);
    expect(cap.calls > 0 && cap.last_dst_ip_be == htonl(0x7f000001u) &&
               cap.last_dst_port == 44444u,
           "mock learns T->O destination from first O->T");

    eip_stack_destroy(s);
}

/* 7. Multicast T->O still replies with multicast 0x8001 and UDP 2222. */
static void test_t2o_multicast_keeps_mcast_addr(void)
{
    eip_stack_t *s = make_adapter();
    expect(s != NULL, "mcast adapter");
    if (!s) {
        return;
    }
    int fd = tcp_connect_from(s->cfg.tcp_port, "127.0.0.1");
    expect(fd >= 0, "mcast tcp");
    uint32_t sess = fd >= 0 ? register_session(s, fd) : 0;
    expect(sess != 0, "mcast session");

    uint8_t sa[16];
    wr_sockaddr(sa, 2u, 0x7f000002u, 55555u);
    uint8_t sa_reply[16];
    int has_sa = 0;
    int fo_ok = (sess != 0) &&
                (send_fo(s, fd, sess, 0, 0x7008u, 101u, 6u, 10u, 1u, sa,
                         sizeof(sa), NULL, sa_reply, &has_sa) == 0);
    expect(fo_ok && has_sa, "multicast FO returns 0x8001");
    if (fo_ok && has_sa) {
        uint16_t fam = (uint16_t)(((uint16_t)sa_reply[0] << 8) | sa_reply[1]);
        uint16_t port = (uint16_t)(((uint16_t)sa_reply[2] << 8) | sa_reply[3]);
        uint32_t ip = ((uint32_t)sa_reply[4] << 24) |
                      ((uint32_t)sa_reply[5] << 16) |
                      ((uint32_t)sa_reply[6] << 8) | (uint32_t)sa_reply[7];
        expect(fam == 2u && port == EIP_UDP_IO_PORT_DEFAULT &&
                   ip == eip_multicast_addr(s),
               "multicast 0x8001 reply keeps multicast IP:2222");
        expect(s->class1[0].peer_ip == eip_multicast_addr(s) &&
                   s->class1[0].peer_udp_port == EIP_UDP_IO_PORT_DEFAULT,
               "multicast slot keeps multicast IP:2222");
    }

    if (fd >= 0) {
        close(fd);
    }
    eip_stack_destroy(s);
}

int main(void)
{
    test_t2o_sockaddr_zero_addr_uses_port();
    test_t2o_sockaddr_other_addr_ignored();
    test_t2o_sockaddr_zero_port_uses_2222();
    test_t2o_sockaddr_large_and_input_only();
    test_t2o_sockaddr_invalid_falls_back();
    test_t2o_mock_learns_from_first_o2t();
    test_t2o_multicast_keeps_mcast_addr();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261017_2: FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261017_2: ok\n");
    return 0;
}
