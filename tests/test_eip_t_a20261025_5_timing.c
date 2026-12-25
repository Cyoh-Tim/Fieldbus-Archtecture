/*
 * A20261025-5: EIP Originator TCP connect must be non-blocking with a timeout
 * (2000 ms, matching RegisterSession timeout). Unresponsive targets (e.g.
 * powered off or dropping SYN) must not block fb_open / eip_stack_start for
 * the kernel SYN retry duration (~127 s).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "eip_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0;
static volatile sig_atomic_t g_alarm_fired = 0;

static void on_alarm(int sig)
{
    (void)sig;
    g_alarm_fired = 1;
}

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) {
        return -errno;
    }
    if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        return -errno;
    }
    return 0;
}

/*
 * Test 1: Blackhole target (SYN dropped).
 * Using listen(0) and filling the backlog so incoming SYN packets are ignored.
 * Connect should time out in ~2000 ms, well before 5000 ms limit.
 */
static void test_originator_connect_timeout(void)
{
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    expect(srv >= 0, "socket srv");
    if (srv < 0) return;

    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    expect(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind srv");
    expect(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0, "getsockname srv");
    expect(listen(srv, 0) == 0, "listen(0) srv");

    int port = ntohs(addr.sin_port);

    int f1 = socket(AF_INET, SOCK_STREAM, 0);
    int f2 = socket(AF_INET, SOCK_STREAM, 0);
    set_nonblock(f1);
    set_nonblock(f2);
    connect(f1, (struct sockaddr *)&addr, sizeof(addr));
    connect(f2, (struct sockaddr *)&addr, sizeof(addr));
    usleep(200000); /* 200 ms */

    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ORIGINATOR;
    snprintf(cfg.remote_ip, sizeof(cfg.remote_ip), "127.0.0.1");
    cfg.remote_port = port;
    cfg.mock = 0;

    eip_stack_t *st = eip_stack_create(&cfg);
    expect(st != NULL, "eip_stack_create");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);

    g_alarm_fired = 0;
    alarm(5); /* Limit to 5 s; unpatched blocking connect blocks for ~127 s */

    int64_t t0 = now_ms();
    int rc = eip_stack_start(st);
    int64_t elapsed = now_ms() - t0;

    alarm(0);

    if (g_alarm_fired || elapsed >= 5000) {
        fprintf(stderr,
                "FAIL: eip_stack_start blocked for %lld ms (exceeded 5000 ms limit, unpatched blocking connect)\n",
                (long long)elapsed);
        g_fail = 1;
    } else {
        expect(rc != 0, "eip_stack_start should fail on unresponsive target");
        expect(elapsed >= 1500 && elapsed < 4000,
               "connect timeout should take ~2000 ms (1500ms <= elapsed < 4000ms)");
    }

    eip_stack_destroy(st);
    close(f1);
    close(f2);
    close(srv);
}

/*
 * Test 2: Connection refused (immediate RST).
 * Should fail immediately without waiting for timeout.
 */
static void test_originator_connect_refused(void)
{
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    getsockname(srv, (struct sockaddr *)&addr, &alen);
    int port = ntohs(addr.sin_port);
    close(srv); /* port is now closed */

    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ORIGINATOR;
    snprintf(cfg.remote_ip, sizeof(cfg.remote_ip), "127.0.0.1");
    cfg.remote_port = port;
    cfg.mock = 0;

    eip_stack_t *st = eip_stack_create(&cfg);
    expect(st != NULL, "eip_stack_create");

    int64_t t0 = now_ms();
    int rc = eip_stack_start(st);
    int64_t elapsed = now_ms() - t0;

    expect(rc != 0, "connect to closed port should fail");
    expect(elapsed < 1000, "connect to closed port should fail quickly");

    eip_stack_destroy(st);
}

int main(void)
{
    test_originator_connect_refused();
    test_originator_connect_timeout();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261025_5_timing FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261025_5_timing PASSED\n");
    return 0;
}
