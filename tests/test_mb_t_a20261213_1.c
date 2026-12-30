/*
 * A20261213-1: Modbus server event loop busy-looping on a stalled client.
 *
 * When a client stops reading and the server's socket send buffer fills up
 * (tx_len > tx_off), wait_fds must wait ONLY for POLLOUT on that client fd.
 * If POLLIN is also included, unread pipelined requests sitting in the kernel
 * receive buffer keep POLLIN asserted, causing poll() to wake up immediately
 * and loop at 100% CPU.
 */
#include "mb_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define REQ_LEN 12
#define RSP_LEN 259
#define QTY 125
#define TOTAL_REQS 100

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void wr_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static int reserve_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return (int)ntohs(addr.sin_port);
}

static mb_stack_t *start_server(int *port_out)
{
    for (int attempt = 0; attempt < 5; attempt++) {
        int port = reserve_port();
        mb_cfg_t cfg;
        mb_stack_t *s;
        if (port <= 0) {
            continue;
        }
        memset(&cfg, 0, sizeof(cfg));
        cfg.role = MB_ROLE_SERVER;
        snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
        cfg.port = port;
        cfg.unit_id = 1;
        cfg.n_holding = QTY;
        cfg.idle_timeout_ms = 5000;
        s = mb_stack_create(&cfg);
        if (!s) {
            return NULL;
        }
        for (uint16_t i = 0; i < QTY; i++) {
            uint16_t val = (uint16_t)(0xB000u + i);
            if (mb_stack_write_regs(s, MB_REG_HOLDING, i, &val, 1) != 0) {
                mb_stack_destroy(s);
                return NULL;
            }
        }
        if (mb_stack_start(s) == 0) {
            *port_out = port;
            return s;
        }
        mb_stack_destroy(s);
    }
    return NULL;
}

static int connect_client(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    int rcv = 2048;
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv)) != 0 ||
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void build_fc03(uint8_t req[REQ_LEN], uint16_t tid, uint16_t qty)
{
    wr_be16(req, tid);
    wr_be16(req + 2, 0);
    wr_be16(req + 4, 6);
    req[6] = 1;
    req[7] = MB_FC_READ_HOLDING;
    wr_be16(req + 8, 0);
    wr_be16(req + 10, qty);
}

static int send_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

int main(void)
{
    int port = 0;
    mb_stack_t *s = start_server(&port);
    expect(s != NULL, "start_server");
    if (!s) {
        return 1;
    }

    int c1 = connect_client(port);
    expect(c1 >= 0, "connect c1");
    if (c1 < 0) {
        mb_stack_destroy(s);
        return 1;
    }

    /* Server accepts c1 */
    mb_stack_poll(s);

    struct pollfd fds[8];
    int tmo = -1;
    int n = mb_stack_wait_fds(s, fds, 8, &tmo);
    expect(n == 2, "wait_fds reports listen + c1 fd");
    int c1_srv_fd = -1;
    for (int i = 0; i < n; i++) {
        if (fds[i].events & POLLIN) {
            /* listen fd is at index 0 */
            if (i > 0) {
                c1_srv_fd = fds[i].fd;
            }
        }
    }
    expect(c1_srv_fd >= 0, "found c1 server fd");

    /* Reduce server send buffer for c1 so EAGAIN is hit quickly */
    int sndbuf = 2048;
    setsockopt(c1_srv_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    /* Pipeline requests without reading on c1 */
    uint8_t req[REQ_LEN];
    for (int i = 0; i < TOTAL_REQS; i++) {
        build_fc03(req, (uint16_t)i, QTY);
        if (send_all(c1, req, sizeof(req)) != 0) {
            expect(0, "pipeline req on c1");
            break;
        }
    }

    /* Poll server until send buffer fills and tx tail is queued */
    int queued_tail = 0;
    for (int iter = 0; iter < 10; iter++) {
        mb_stack_poll(s);
        n = mb_stack_wait_fds(s, fds, 8, &tmo);
        for (int i = 0; i < n; i++) {
            if (fds[i].fd == c1_srv_fd && (fds[i].events & POLLOUT)) {
                queued_tail = 1;
                break;
            }
        }
        if (queued_tail) {
            break;
        }
        struct timespec brief = {0, 2000000L};
        nanosleep(&brief, NULL);
    }
    expect(queued_tail, "queued tx tail present");

    /* Check wait_fds events for c1: MUST be POLLOUT only, NOT POLLIN */
    n = mb_stack_wait_fds(s, fds, 8, &tmo);
    short c1_events = 0;
    for (int i = 0; i < n; i++) {
        if (fds[i].fd == c1_srv_fd) {
            c1_events = fds[i].events;
        }
    }

    printf("c1_events = 0x%x (POLLIN=0x%x, POLLOUT=0x%x)\n",
           c1_events, POLLIN, POLLOUT);
    expect(c1_events == POLLOUT,
           "queued tx tail sets POLLOUT ONLY (not POLLIN) to avoid busy loop");

    /* Verify poll() does not wake up immediately due to unread rx data on c1 */
    int pr = poll(fds, (nfds_t)n, 20);
    printf("poll with queued tail returned %d\n", pr);
    expect(pr == 0, "poll sleeps without busy loop while c1 send buffer full");

    /* Second healthy client still connects and receives responses */
    int c2 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr2;
    memset(&addr2, 0, sizeof(addr2));
    addr2.sin_family = AF_INET;
    addr2.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &addr2.sin_addr);
    expect(connect(c2, (struct sockaddr *)&addr2, sizeof(addr2)) == 0, "connect c2");

    uint8_t req2[REQ_LEN];
    build_fc03(req2, 0x1234, 2);
    expect(send_all(c2, req2, sizeof(req2)) == 0, "c2 send req");

    for (int iter = 0; iter < 10; iter++) {
        n = mb_stack_wait_fds(s, fds, 8, &tmo);
        if (poll(fds, (nfds_t)n, 50) > 0) {
            mb_stack_poll(s);
        }
    }

    uint8_t resp2[RSP_LEN];
    ssize_t r2 = recv(c2, resp2, sizeof(resp2), 0);
    expect(r2 >= 9, "c2 received response");
    if (r2 >= 9) {
        expect(rd_be16(resp2) == 0x1234 && resp2[7] == MB_FC_READ_HOLDING,
               "c2 response valid");
    }
    close(c2);

    /* Drain all responses from c1 */
    uint8_t acc[8192];
    size_t acc_len = 0;
    int got = 0;
    for (int iter = 0; iter < 200 && got < TOTAL_REQS; iter++) {
        mb_stack_poll(s);
        struct pollfd pfd = {.fd = c1, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
            ssize_t r = recv(c1, acc + acc_len, sizeof(acc) - acc_len, 0);
            if (r > 0) {
                acc_len += (size_t)r;
                while (acc_len >= RSP_LEN) {
                    expect(rd_be16(acc) == (uint16_t)got, "response tid in order");
                    memmove(acc, acc + RSP_LEN, acc_len - RSP_LEN);
                    acc_len -= RSP_LEN;
                    got++;
                }
            }
        }
    }
    printf("got %d / %d responses from c1\n", got, TOTAL_REQS);
    expect(got == TOTAL_REQS, "received all responses from c1");

    close(c1);
    mb_stack_destroy(s);

    if (g_fail) {
        fprintf(stderr, "test_mb_t_a20261213_1: FAIL\n");
        return 1;
    }
    printf("test_mb_t_a20261213_1: ok\n");
    return 0;
}
