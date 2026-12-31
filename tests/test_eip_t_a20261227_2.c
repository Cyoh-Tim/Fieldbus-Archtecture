/*
 * A20261227-2: TCP client read budget.
 *   One client flooding data must not starve poll; remaining requests
 *   exceeding the per-poll budget must be processed in the next poll in order.
 *
 * A20261227-3: Zero-length UDP datagrams on I/O port.
 *   recvfrom() returning 0 must continue receiving within the poll budget
 *   instead of breaking and stalling subsequent O->T frames.
 */
#define _POSIX_C_SOURCE 200809L

#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_stack.h"
#include "eip_types.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;

static inline uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)eip_rd_le32(p) | ((uint64_t)eip_rd_le32(p + 4) << 32);
}

static inline void wr_le64(uint8_t *p, uint64_t v)
{
    eip_wr_le32(p, (uint32_t)(v & 0xffffffffULL));
    eip_wr_le32(p + 4, (uint32_t)(v >> 32));
}

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    } else {
        printf("PASS: %s\n", msg);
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

static int set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int tcp_connect(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    int one = 1;
    if (fd < 0) {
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
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static eip_stack_t *start_adapter(int tcp_port, int udp_port)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.tcp_port = tcp_port;
    cfg.udp_io_port = udp_port;
    cfg.input_size = 8;
    cfg.output_size = 4;
    cfg.input_assembly = 150;
    cfg.output_assembly = 101;
    cfg.config_assembly = 100;
    cfg.rpi_us = 20000;
    cfg.vendor_id = 0xABCD;
    cfg.lldp_enable = 0;
    cfg.acd_enable = 0;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s) {
        return NULL;
    }
    if (eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    return s;
}

/*
 * Test 1: A20261227-2
 * Send 12 ListIdentity requests in one TCP write.
 * Per-poll budget is EIP_POLL_TCP_BUDGET (8).
 * Poll 1 must process exactly 8 requests (remaining 4 remain in rx buffer).
 * Poll 2 must process the remaining 4 requests in order without requiring
 * any new data from recv().
 */
static void test_tcp_budget_and_order(void)
{
    printf("\n--- test_tcp_budget_and_order ---\n");
    int tcp_port = reserve_port();
    int udp_port = reserve_port();
    eip_stack_t *s = start_adapter(tcp_port, udp_port);
    expect(s != NULL, "adapter started");
    if (!s) return;

    int fd = tcp_connect(tcp_port);
    expect(fd >= 0, "connected to adapter");
    if (fd < 0) {
        eip_stack_destroy(s);
        return;
    }

    /* Poll 0: accept connection */
    eip_stack_poll(s);
    set_nonblock(fd);

    /* Build 12 ListIdentity requests (cmd=0x0063, len=0), sender_context = 1..12 */
    uint8_t batch[12 * EIP_ENCAP_HDR_SIZE];
    memset(batch, 0, sizeof(batch));
    for (int i = 0; i < 12; i++) {
        uint8_t *p = batch + i * EIP_ENCAP_HDR_SIZE;
        eip_wr_le16(p + 0, EIP_CMD_LISTIDENTITY);
        eip_wr_le16(p + 2, 0);
        wr_le64(p + 12, (uint64_t)(i + 1));
    }

    ssize_t written = write(fd, batch, sizeof(batch));
    expect(written == (ssize_t)sizeof(batch), "write 12 requests in one batch");

    /* Poll 1: must process at most EIP_POLL_TCP_BUDGET (8) requests */
    eip_stack_poll(s);

    /* Read available responses from poll 1 */
    uint8_t resp_buf[16 * 1024];
    size_t total1 = 0;
    usleep(5000); /* give socket brief time to settle buffer */
    for (;;) {
        ssize_t n = recv(fd, resp_buf + total1, sizeof(resp_buf) - total1, 0);
        if (n > 0) {
            total1 += (size_t)n;
        } else {
            break;
        }
    }

    /* Count responses received from Poll 1 */
    int count1 = 0;
    size_t off = 0;
    uint64_t last_ctx = 0;
    while (off + EIP_ENCAP_HDR_SIZE <= total1) {
        uint16_t len = eip_rd_le16(resp_buf + off + 2);
        size_t msg_len = EIP_ENCAP_HDR_SIZE + (size_t)len;
        if (off + msg_len > total1) break;
        uint64_t ctx = rd_le64(resp_buf + off + 12);
        count1++;
        expect(ctx == (uint64_t)count1, "poll 1 response context matches order");
        last_ctx = ctx;
        off += msg_len;
    }

    printf("Poll 1 processed %d responses (last ctx=%llu)\n", count1,
           (unsigned long long)last_ctx);
    expect(count1 == EIP_POLL_TCP_BUDGET,
           "poll 1 processed exactly EIP_POLL_TCP_BUDGET (8) requests");

    /* Poll 2: must process remaining 4 requests from rx buffer without new recv */
    eip_stack_poll(s);
    usleep(5000);

    size_t total2 = 0;
    for (;;) {
        ssize_t n = recv(fd, resp_buf + total2, sizeof(resp_buf) - total2, 0);
        if (n > 0) {
            total2 += (size_t)n;
        } else {
            break;
        }
    }

    int count2 = 0;
    off = 0;
    while (off + EIP_ENCAP_HDR_SIZE <= total2) {
        uint16_t len = eip_rd_le16(resp_buf + off + 2);
        size_t msg_len = EIP_ENCAP_HDR_SIZE + (size_t)len;
        if (off + msg_len > total2) break;
        uint64_t ctx = rd_le64(resp_buf + off + 12);
        count2++;
        expect(ctx == (uint64_t)(count1 + count2),
               "poll 2 response context continues order");
        off += msg_len;
    }

    printf("Poll 2 processed %d responses\n", count2);
    expect(count2 == 4, "poll 2 processed remaining 4 requests");
    expect(count1 + count2 == 12, "all 12 requests processed in total");

    close(fd);
    eip_stack_destroy(s);
}

/*
 * Test 2: A20261227-3
 * Zero-length UDP datagrams followed by a valid O->T datagram.
 * In a single eip_stack_poll(), service_udp() must discard zero-length
 * datagrams and still process the valid O->T frame queued behind them.
 */
static size_t build_o2t_packet(uint8_t *buf, uint32_t conn_id, uint32_t seq,
                               const uint8_t *data, size_t data_len)
{
    size_t off = 0;
    eip_wr_le16(buf + off, 2); off += 2;
    eip_wr_le16(buf + off, 0x8002); off += 2;
    eip_wr_le16(buf + off, 8); off += 2;
    eip_wr_le32(buf + off, conn_id); off += 4;
    eip_wr_le32(buf + off, seq); off += 4;
    eip_wr_le16(buf + off, 0x00B1); off += 2;
    eip_wr_le16(buf + off, (uint16_t)(2 + data_len)); off += 2;
    eip_wr_le16(buf + off, (uint16_t)(seq & 0xFFFF)); off += 2;
    memcpy(buf + off, data, data_len); off += data_len;
    return off;
}

static uint32_t open_test_class1(eip_stack_t *s, int tcp_port, uint32_t o2t_id)
{
    int fd = tcp_connect(tcp_port);
    if (fd < 0) return 0;
    eip_stack_poll(s); /* accept */

    /* RegisterSession */
    uint8_t reg[EIP_ENCAP_HDR_SIZE + 4];
    memset(reg, 0, sizeof(reg));
    eip_wr_le16(reg, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(reg + 2, 4);
    eip_wr_le16(reg + 24, 1);
    if (write(fd, reg, sizeof(reg)) != (ssize_t)sizeof(reg)) {
        close(fd);
        return 0;
    }
    eip_stack_poll(s);
    uint8_t resp[256];
    ssize_t nr = read(fd, resp, sizeof(resp));
    if (nr < 28) {
        close(fd);
        return 0;
    }
    uint32_t sess = eip_rd_le32(resp + 4);

    /* Forward Open */
    uint8_t fo[80];
    size_t off = 0;
    fo[off++] = 0x0A;
    fo[off++] = 0x05;
    eip_wr_le32(fo + off, 0); off += 4;
    eip_wr_le32(fo + off, o2t_id); off += 4;
    eip_wr_le16(fo + off, 0x1234); off += 2;
    eip_wr_le16(fo + off, 0xABCD); off += 2;
    eip_wr_le32(fo + off, 0xCAFEBABE); off += 4;
    fo[off++] = 0; fo[off++] = 0; fo[off++] = 0; fo[off++] = 0;
    eip_wr_le32(fo + off, 20000); off += 4;
    eip_wr_le16(fo + off, (uint16_t)((0x2u << 13) | (0x2u << 10) | 6u)); off += 2; /* 4 + 2 */
    eip_wr_le32(fo + off, 20000); off += 4;
    eip_wr_le16(fo + off, (uint16_t)((0x2u << 13) | (0x2u << 10) | 10u)); off += 2;
    fo[off++] = 0x01; /* Class 1 */
    fo[off++] = 4;
    fo[off++] = 0x20; fo[off++] = CIP_CLASS_ASSEMBLY;
    fo[off++] = 0x24; fo[off++] = 100;
    fo[off++] = 0x2C; fo[off++] = 101;
    fo[off++] = 0x2C; fo[off++] = 150;

    uint8_t cip[128];
    cip[0] = CIP_SVC_FORWARD_OPEN;
    cip[1] = 2;
    cip[2] = 0x20; cip[3] = CIP_CLASS_CONN_MANAGER;
    cip[4] = 0x24; cip[5] = 1;
    memcpy(cip + 6, fo, off);
    size_t cip_len = 6 + off;

    uint8_t body[192];
    size_t boff = 0;
    eip_wr_le32(body + boff, 0); boff += 4;
    eip_wr_le16(body + boff, 0); boff += 2;
    eip_wr_le16(body + boff, 2); boff += 2;
    eip_wr_le16(body + boff, EIP_ITEM_NULL_ADDR); boff += 2;
    eip_wr_le16(body + boff, 0); boff += 2;
    eip_wr_le16(body + boff, EIP_ITEM_UNCONNECTED_DATA); boff += 2;
    eip_wr_le16(body + boff, (uint16_t)cip_len); boff += 2;
    memcpy(body + boff, cip, cip_len); boff += cip_len;

    uint8_t req[256];
    eip_wr_le16(req + 0, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)boff);
    eip_wr_le32(req + 4, sess);
    eip_wr_le32(req + 8, 0);
    wr_le64(req + 12, 0);
    eip_wr_le32(req + 20, 0);
    memcpy(req + 24, body, boff);

    if (write(fd, req, 24 + boff) != (ssize_t)(24 + boff)) {
        close(fd);
        return 0;
    }
    eip_stack_poll(s);
    nr = read(fd, resp, sizeof(resp));
    close(fd);
    if (nr < 48 || eip_rd_le32(resp + 8) != 0) {
        printf("FO failed: nr=%zd, status=%u\n", nr, nr >= 12 ? (unsigned)eip_rd_le32(resp + 8) : 999);
        return 0;
    }
    uint32_t chosen_o2t = eip_rd_le32(resp + 44);
    printf("FO succeeded: chosen_o2t=0x%08X (resp[40]=0x%02X, resp[42]=0x%02X)\n",
           chosen_o2t, resp[40], resp[42]);
    return chosen_o2t;
}

static void test_zero_length_udp_does_not_block_o2t(void)
{
    printf("\n--- test_zero_length_udp_does_not_block_o2t ---\n");
    int tcp_port = reserve_port();
    int udp_port = reserve_port();
    eip_stack_t *s = start_adapter(tcp_port, udp_port);
    expect(s != NULL, "adapter started");
    if (!s) return;

    uint32_t o2t_id = open_test_class1(s, tcp_port, 0);
    expect(o2t_id != 0, "Class 1 connection opened");
    if (!o2t_id) {
        eip_stack_destroy(s);
        return;
    }

    int udp_sock = socket(AF_INET, SOCK_DGRAM, 0);
    expect(udp_sock >= 0, "udp socket created");
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)udp_port);
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);

    /* Send 3 zero-length datagrams followed immediately by valid O->T data */
    uint8_t zero = 0;
    (void)zero;
    sendto(udp_sock, "", 0, 0, (struct sockaddr *)&dst, sizeof(dst));
    sendto(udp_sock, "", 0, 0, (struct sockaddr *)&dst, sizeof(dst));
    sendto(udp_sock, "", 0, 0, (struct sockaddr *)&dst, sizeof(dst));

    uint8_t want[4] = {0x11, 0x22, 0x33, 0x44};
    uint8_t o2t_pkt[64];
    size_t plen = build_o2t_packet(o2t_pkt, o2t_id, 1, want, sizeof(want));
    sendto(udp_sock, o2t_pkt, plen, 0, (struct sockaddr *)&dst, sizeof(dst));

    /* Give kernel queue a brief moment to queue all 4 datagrams */
    usleep(5000);

    /* Call poll EXACTLY ONCE: service_udp must discard zero-length and process O->T */
    eip_stack_poll(s);

    uint8_t got[4] = {0};
    int r = eip_stack_read_output(s, 0, got, sizeof(got));
    expect(r == 4, "read output 4 bytes");
    expect(memcmp(got, want, 4) == 0,
           "O->T data reflected in output image in the same poll");
    if (memcmp(got, want, 4) != 0) {
        printf("got %02X %02X %02X %02X, want %02X %02X %02X %02X\n",
               got[0], got[1], got[2], got[3], want[0], want[1], want[2], want[3]);
    }

    close(udp_sock);
    eip_stack_destroy(s);
}

int main(void)
{
    test_tcp_budget_and_order();
    test_zero_length_udp_does_not_block_o2t();
    if (g_fail) {
        fprintf(stderr, "\nTESTS FAILED\n");
        return 1;
    }
    printf("\nALL TESTS PASSED\n");
    return 0;
}
