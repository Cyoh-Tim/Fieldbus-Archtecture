#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "slmp_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint16_t pick_free_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    uint16_t port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        socklen_t len = sizeof(addr);
        if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0) {
            port = ntohs(addr.sin_port);
        }
    }
    close(fd);
    return port;
}

static int tcp_connect_loopback(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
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

static int recv_exact(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, buf + off, len - off, 0);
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

static slmp_cfg_t make_server_cfg(uint16_t port, int max_clients,
                                  int idle_timeout_ms)
{
    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_SERVER;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.port = (int)port;
    cfg.pc_no = SLMP_PC_OWN_STATION;
    cfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    cfg.max_clients = max_clients;
    cfg.max_conn_per_ip = max_clients > 0 ? max_clients : 4;
    cfg.idle_timeout_ms = idle_timeout_ms;
    cfg.map_words = 1024;
    cfg.map_bits = 1024;
    return cfg;
}

static void build_read_d_req(uint8_t out[21], uint32_t start, uint16_t words)
{
    uint8_t tpl[21] = {
        0x50, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x0C, 0x00,
        0x10, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xA8, 0x01, 0x00
    };
    memcpy(out, tpl, sizeof(tpl));
    out[15] = (uint8_t)(start & 0xffu);
    out[16] = (uint8_t)((start >> 8) & 0xffu);
    out[17] = (uint8_t)((start >> 16) & 0xffu);
    out[19] = (uint8_t)(words & 0xffu);
    out[20] = (uint8_t)((words >> 8) & 0xffu);
}

static void test_wait_fds_basic(void)
{
    struct pollfd fds[8];
    int tmo = -99;

    expect(slmp_stack_wait_fds(NULL, fds, 8, &tmo) == -EINVAL,
           "wait_fds NULL stack rejected");

    uint16_t port = pick_free_port();
    expect(port != 0, "ephemeral port for wait_fds basic");
    slmp_cfg_t cfg = make_server_cfg(port, 2, 200);
    slmp_stack_t *s = slmp_stack_create(&cfg);
    expect(s != NULL, "slmp_stack_create server");

    expect(slmp_stack_wait_fds(s, fds, 8, NULL) == -EINVAL,
           "wait_fds NULL timeout rejected");
    expect(slmp_stack_wait_fds(s, fds, 8, &tmo) == -1,
           "wait_fds before start returns -1");
    expect(slmp_stack_start(s) == 0, "slmp_stack_start server");
    expect(slmp_stack_wait_fds(s, NULL, 8, &tmo) == -1,
           "wait_fds NULL fds returns -1");
    expect(slmp_stack_wait_fds(s, fds, 0, &tmo) == -1,
           "wait_fds cap 0 returns -1");

    int n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    expect(n == 1 && fds[0].fd >= 0 && fds[0].events == POLLIN && tmo == -1,
           "idle server waits on listen fd with timeout -1");
    int listen_fd = fds[0].fd;

    int c1 = tcp_connect_loopback(port);
    expect(c1 >= 0, "connect c1");
    slmp_stack_poll(s);

    n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    expect(n == 2 && fds[0].fd == listen_fd && fds[1].events == POLLIN &&
               tmo > 0 && tmo <= 200,
           "1 active client yields listen+client POLLIN and idle timeout");

    int c2 = tcp_connect_loopback(port);
    expect(c2 >= 0, "connect c2 to fill max_clients=2");
    slmp_stack_poll(s);

    n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    int has_listen = 0;
    for (int i = 0; i < n; i++) {
        if (fds[i].fd == listen_fd) {
            has_listen = 1;
        }
    }
    expect(n == 2 && !has_listen,
           "listen fd omitted when active == max_clients");

    close(c1);
    close(c2);
    slmp_stack_poll(s);
    n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    expect(n == 1 && fds[0].fd == listen_fd && tmo == -1,
           "closing clients restores listen fd wait and timeout -1");

    slmp_stack_destroy(s);
}

static void test_tx_tail_pollout_only_no_busy_loop(void)
{
    uint16_t port = pick_free_port();
    expect(port != 0, "ephemeral port for tx tail test");
    slmp_cfg_t cfg = make_server_cfg(port, 4, 5000);
    slmp_stack_t *s = slmp_stack_create(&cfg);
    expect(s != NULL && slmp_stack_start(s) == 0, "start server for tx tail");

    /* Shrink client SO_RCVBUF so backpressure stalls server send(). */
    int c1 = socket(AF_INET, SOCK_STREAM, 0);
    expect(c1 >= 0, "socket c1");
    int rcvbuf = 2048;
    setsockopt(c1, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    expect(connect(c1, (struct sockaddr *)&addr, sizeof(addr)) == 0,
           "connect c1 with tiny rcvbuf");

    slmp_stack_poll(s);
    struct pollfd fds[8];
    int tmo = -1;
    int n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    expect(n == 2, "listen + c1 fd active");
    int c1_srv_fd = fds[1].fd;
    int sndbuf = 2048;
    setsockopt(c1_srv_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    /* Pipeline 200 large batch read requests (250 words -> 511B resp each,
     * ~102KB total) without reading on c1 so send() hits EAGAIN with unread
     * requests still sitting in the kernel rx buffer. */
    const int total_reqs = 200;
    const uint16_t words = 250;
    uint8_t req[21];
    build_read_d_req(req, 0, words);
    for (int i = 0; i < total_reqs; i++) {
        expect(send_all(c1, req, sizeof(req)) == 0, "pipeline req on c1");
    }

    for (int i = 0; i < 10; i++) {
        slmp_stack_poll(s);
        n = slmp_stack_wait_fds(s, fds, 8, &tmo);
        int found = 0;
        for (int k = 0; k < n; k++) {
            if (fds[k].fd == c1_srv_fd && fds[k].events == POLLOUT) {
                found = 1;
            }
        }
        if (found) {
            break;
        }
        struct timespec brief = {0, 2000000L};
        nanosleep(&brief, NULL);
    }

    n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    short c1_events = 0;
    for (int i = 0; i < n; i++) {
        if (fds[i].fd == c1_srv_fd) {
            c1_events = fds[i].events;
        }
    }
    expect(c1_events == POLLOUT,
           "queued tx tail sets POLLOUT ONLY (not POLLIN) to avoid busy loop");

    /* Confirm poll() does not immediately return on unread c1 POLLIN. */
    int pr = poll(fds, (nfds_t)n, 15);
    expect(pr == 0, "poll sleeps without busy loop while c1 send buffer full");

    /* Second healthy client still responds normally while c1 is blocked. */
    int c2 = tcp_connect_loopback(port);
    expect(c2 >= 0, "connect healthy c2");
    uint8_t req2[21];
    build_read_d_req(req2, 10, 2);
    expect(send_all(c2, req2, sizeof(req2)) == 0, "c2 send req");

    for (int iter = 0; iter < 5; iter++) {
        n = slmp_stack_wait_fds(s, fds, 8, &tmo);
        if (poll(fds, (nfds_t)n, 50) > 0) {
            slmp_stack_poll(s);
        }
    }
    uint8_t resp2[15];
    expect(recv_exact(c2, resp2, sizeof(resp2)) == 0 &&
               resp2[0] == 0xD0 && rd_le16(resp2 + 7) == 6 &&
               rd_le16(resp2 + 9) == 0,
           "c2 receives valid response while c1 stalled");
    close(c2);

    /* Now drain all 200 responses from c1 while driving server via wait_fds. */
    int fl = fcntl(c1, F_GETFL, 0);
    if (fl >= 0) {
        fcntl(c1, F_SETFL, fl | O_NONBLOCK);
    }
    size_t want_bytes = (size_t)total_reqs * (9u + 2u + 2u * (size_t)words);
    size_t got_bytes = 0;
    uint8_t tmp[4096];
    int safety = 0;
    while (got_bytes < want_bytes && safety++ < 500) {
        n = slmp_stack_wait_fds(s, fds, 8, &tmo);
        if (poll(fds, (nfds_t)n, 10) > 0) {
            slmp_stack_poll(s);
        }
        for (;;) {
            ssize_t r = recv(c1, tmp, sizeof(tmp), 0);
            if (r > 0) {
                got_bytes += (size_t)r;
                continue;
            }
            break;
        }
    }
    expect(got_bytes == want_bytes,
           "draining c1 delivers exact 200 responses after POLLOUT flush");

    n = slmp_stack_wait_fds(s, fds, 8, &tmo);
    c1_events = 0;
    for (int i = 0; i < n; i++) {
        if (fds[i].fd == c1_srv_fd) {
            c1_events = fds[i].events;
        }
    }
    expect(c1_events == POLLIN,
           "c1 returns to POLLIN once tx tail finishes flushing");

    close(c1);
    slmp_stack_destroy(s);
}

static void test_client_backoff_ms(void)
{
    uint16_t closed_port = pick_free_port();
    expect(closed_port != 0, "ephemeral closed port");
    expect(slmp_stack_client_backoff_ms(NULL) == 0, "backoff NULL == 0");

    slmp_cfg_t scfg = make_server_cfg(closed_port, 2, 1000);
    slmp_stack_t *srv = slmp_stack_create(&scfg);
    expect(slmp_stack_client_backoff_ms(srv) == 0, "server backoff == 0");
    slmp_stack_destroy(srv);

    slmp_cfg_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.role = SLMP_ROLE_CLIENT;
    ccfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(ccfg.plc_ip, sizeof(ccfg.plc_ip), "127.0.0.1");
    ccfg.port = (int)closed_port;
    ccfg.pc_no = SLMP_PC_OWN_STATION;
    ccfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    ccfg.timeout_ms = 200;

    slmp_stack_t *cli = slmp_stack_create(&ccfg);
    expect(cli != NULL, "create client stack");
    struct pollfd fds[2];
    int tmo = 0;
    expect(slmp_stack_wait_fds(cli, fds, 2, &tmo) == -1,
           "slmp_stack_wait_fds rejects client role");
    expect(slmp_stack_start(cli) != 0, "client start to closed port fails");
    int b = slmp_stack_client_backoff_ms(cli);
    expect(b > 0 && b <= 100, "client backoff armed within (0, 100] ms");

    slmp_stack_destroy(cli);
}

int main(void)
{
    test_wait_fds_basic();
    test_tx_tail_pollout_only_no_busy_loop();
    test_client_backoff_ms();
    if (g_fail) {
        fprintf(stderr, "test_slmp_t_a20261008_3: FAILED\n");
        return 1;
    }
    fprintf(stderr, "test_slmp_t_a20261008_3: ok\n");
    return 0;
}
