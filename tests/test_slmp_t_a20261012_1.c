/*
 * A20261012-1 repro: SLMP client response wait must exceed monitoring_timer
 * (max(timeout_ms, monitor_ms + 1000)) so module expiration abnormal responses
 * are received instead of dropping the connection with -ETIMEDOUT, while
 * connect() wait keeps the user's timeout_ms without mutating cfg.timeout_ms.
 */
#include "slmp_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CONNECT_FILLERS 8
#define CONNECT_STEP_BUDGET_MS 1800

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

static int read_full(int fd, uint8_t *buf, size_t len)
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

static int write_full(int fd, const uint8_t *buf, size_t len)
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

typedef struct {
    int lfd;
    int port;
    int late_ms;       /* relative to timer * 250 ms on first request */
    uint16_t err_code; /* abnormal end code for first request */
    uint16_t ok_value; /* value returned on subsequent requests */
    atomic_int stop;
    atomic_int first_pending;
    atomic_int accepts;
    atomic_int inflight;
    atomic_uint last_timer;
} mod_srv_t;

typedef struct {
    int fd;
    mod_srv_t *srv;
} mod_conn_t;

static void *mod_conn_main(void *arg)
{
    mod_conn_t *c = arg;
    mod_srv_t *srv = c->srv;
    for (;;) {
        uint8_t req[21];
        if (read_full(c->fd, req, sizeof(req)) != 0) {
            break;
        }
        uint16_t timer = rd_le16(req + 9);
        atomic_store(&srv->last_timer, timer);
        int do_first = atomic_exchange(&srv->first_pending, 0);
        if (do_first) {
            int delay_ms = (int)timer * 250 + srv->late_ms;
            if (delay_ms > 0) {
                sleep_ms(delay_ms);
            }
            uint8_t resp[20];
            memset(resp, 0, sizeof(resp));
            wr_le16(resp, SLMP_SUBHEADER_RES_3E);
            memcpy(resp + 2, req + 2, 5);
            wr_le16(resp + 7, 11); /* end_code(2) + error_info(9) */
            wr_le16(resp + 9, srv->err_code);
            memcpy(resp + 11, req + 2, 5);
            memcpy(resp + 16, req + 11, 4);
            if (write_full(c->fd, resp, sizeof(resp)) != 0) {
                break;
            }
        } else {
            uint8_t resp[13];
            memset(resp, 0, sizeof(resp));
            wr_le16(resp, SLMP_SUBHEADER_RES_3E);
            memcpy(resp + 2, req + 2, 5);
            wr_le16(resp + 7, 4); /* end_code(2) + 1 word(2) */
            wr_le16(resp + 9, SLMP_END_OK);
            wr_le16(resp + 11, srv->ok_value);
            if (write_full(c->fd, resp, sizeof(resp)) != 0) {
                break;
            }
        }
    }
    close(c->fd);
    free(c);
    atomic_fetch_sub(&srv->inflight, 1);
    return NULL;
}

static void *mod_accept_main(void *arg)
{
    mod_srv_t *srv = arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = srv->lfd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }
        int fd = accept(srv->lfd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        atomic_fetch_add(&srv->accepts, 1);
        mod_conn_t *c = calloc(1, sizeof(*c));
        if (!c) {
            close(fd);
            continue;
        }
        c->fd = fd;
        c->srv = srv;
        atomic_fetch_add(&srv->inflight, 1);
        pthread_t th;
        if (pthread_create(&th, NULL, mod_conn_main, c) != 0) {
            atomic_fetch_sub(&srv->inflight, 1);
            close(fd);
            free(c);
            continue;
        }
        pthread_detach(th);
    }
    return NULL;
}

static int mod_srv_start(mod_srv_t *srv, pthread_t *acc_out, int late_ms,
                         uint16_t ok_value)
{
    memset(srv, 0, sizeof(*srv));
    srv->lfd = -1;
    srv->late_ms = late_ms;
    srv->err_code = 0xC0B5;
    srv->ok_value = ok_value;
    atomic_init(&srv->stop, 0);
    atomic_init(&srv->first_pending, 1);
    atomic_init(&srv->accepts, 0);
    atomic_init(&srv->inflight, 0);
    atomic_init(&srv->last_timer, 0);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    srv->lfd = fd;
    srv->port = ntohs(addr.sin_port);
    if (pthread_create(acc_out, NULL, mod_accept_main, srv) != 0) {
        close(fd);
        srv->lfd = -1;
        return -1;
    }
    return 0;
}

static void mod_srv_stop(mod_srv_t *srv, pthread_t acc)
{
    atomic_store(&srv->stop, 1);
    pthread_join(acc, NULL);
    if (srv->lfd >= 0) {
        close(srv->lfd);
        srv->lfd = -1;
    }
    for (int i = 0; i < 150 && atomic_load(&srv->inflight) != 0; i++) {
        sleep_ms(20);
    }
}

static void test_cfg_preserves_user_timeout(void)
{
    slmp_cfg_t cfg;
    const slmp_cfg_t *got;
    slmp_stack_t *s;

    /* monitoring_timer=0 still substitutes 0x0010, timeout_ms=0 defaults 1000 */
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    s = slmp_stack_create(&cfg);
    got = slmp_stack_cfg(s);
    if (!s || !got || got->monitoring_timer != 0x0010 ||
        got->timeout_ms != 1000) {
        fprintf(stderr,
                "FAIL: default timer/timeout got timer=0x%04X timeout_ms=%d "
                "(want 0x0010 / 1000)\n",
                got ? got->monitoring_timer : 0, got ? got->timeout_ms : -1);
        g_fail = 1;
    }
    slmp_stack_destroy(s);

    /* Explicit timeout_ms shorter than monitor_ms must NOT be overwritten */
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.monitoring_timer = 0x0010;
    cfg.timeout_ms = 300;
    s = slmp_stack_create(&cfg);
    got = slmp_stack_cfg(s);
    if (!s || !got || got->timeout_ms != 300) {
        fprintf(stderr,
                "FAIL: user timeout_ms overwritten: got=%d want=300\n",
                got ? got->timeout_ms : -1);
        g_fail = 1;
    }
    slmp_stack_destroy(s);

    /* Equal to monitor_ms stays unchanged in cfg */
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.monitoring_timer = 1;
    cfg.timeout_ms = 250;
    s = slmp_stack_create(&cfg);
    got = slmp_stack_cfg(s);
    if (!s || !got || got->timeout_ms != 250) {
        fprintf(stderr,
                "FAIL: equal timeout_ms overwritten: got=%d want=250\n",
                got ? got->timeout_ms : -1);
        g_fail = 1;
    }
    slmp_stack_destroy(s);

    /* Larger than monitor_ms + 1000 stays unchanged in cfg */
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.monitoring_timer = 4;
    cfg.timeout_ms = 2500;
    s = slmp_stack_create(&cfg);
    got = slmp_stack_cfg(s);
    if (!s || !got || got->timeout_ms != 2500) {
        fprintf(stderr,
                "FAIL: large timeout_ms overwritten: got=%d want=2500\n",
                got ? got->timeout_ms : -1);
        g_fail = 1;
    }
    slmp_stack_destroy(s);
}

static void run_abnormal_case(const char *label, uint16_t timer, int timeout_ms,
                              int late_ms, uint16_t ok_val)
{
    mod_srv_t srv;
    pthread_t acc;
    if (mod_srv_start(&srv, &acc, late_ms, ok_val) != 0) {
        fprintf(stderr, "FAIL: %s server start\n", label);
        g_fail = 1;
        return;
    }

    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.port = srv.port;
    cfg.pc_no = SLMP_PC_OWN_STATION;
    cfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    cfg.monitoring_timer = timer;
    cfg.timeout_ms = timeout_ms;

    slmp_stack_t *client = slmp_stack_create(&cfg);
    if (!client || slmp_stack_start(client) != 0) {
        fprintf(stderr, "FAIL: %s client start\n", label);
        g_fail = 1;
        slmp_stack_destroy(client);
        mod_srv_stop(&srv, acc);
        return;
    }

    slmp_range_t r = {.addr = {.device_code = SLMP_DEV_D,
                               .head = 0,
                               .unit = SLMP_ACCESS_WORD},
                      .quantity = 1};
    uint8_t out[4] = {0};
    size_t out_len = 0;

    int rc1 = slmp_stack_client_batch_read(client, &r, out, sizeof(out),
                                           &out_len);
    int rc2 = slmp_stack_client_batch_read(client, &r, out, sizeof(out),
                                           &out_len);
    int accepts = atomic_load(&srv.accepts);
    uint16_t got_val = (uint16_t)(((uint16_t)out[0] << 8) | out[1]);

    if (rc1 != -EIO || rc2 != 0 || out_len != 2 || got_val != ok_val ||
        accepts != 1 || !slmp_stack_connected(client)) {
        fprintf(stderr,
                "FAIL: %s rc1=%d (want %d) rc2=%d (want 0) val=0x%04X "
                "(want 0x%04X) accepts=%d (want 1) connected=%d\n",
                label, rc1, -EIO, rc2, got_val, ok_val, accepts,
                slmp_stack_connected(client));
        g_fail = 1;
    }

    slmp_stack_destroy(client);
    mod_srv_stop(&srv, acc);
}

static void test_response_wait_past_monitoring_timer(void)
{
    /* timeout_ms == monitor_ms (250 ms), reply arrives at monitor + 150 ms */
    run_abnormal_case("equal_to_monitor_late_150ms", 1, 250, 150, 0x1234);

    /* timeout_ms < monitor_ms (100 ms vs 500 ms), reply at monitor + 300 ms */
    run_abnormal_case("shorter_than_monitor_late_300ms", 2, 100, 300, 0x5678);

    /* User timeout_ms > monitor_ms + 1000: max(2000, 1250) = 2000 ms */
    run_abnormal_case("user_timeout_larger_than_monitor_plus_1s", 1, 2000, 1300,
                      0x9ABC);

    /* Reply missing past monitor_ms + 1000 still times out, drops, backs off */
    mod_srv_t srv;
    pthread_t acc;
    if (mod_srv_start(&srv, &acc, 1350, 0xBEEF) != 0) {
        fprintf(stderr, "FAIL: past_slack server start\n");
        g_fail = 1;
        return;
    }
    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.port = srv.port;
    cfg.pc_no = SLMP_PC_OWN_STATION;
    cfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    cfg.monitoring_timer = 1; /* 250 ms -> resp wait 1250 ms */
    cfg.timeout_ms = 250;

    slmp_stack_t *client = slmp_stack_create(&cfg);
    if (!client || slmp_stack_start(client) != 0) {
        fprintf(stderr, "FAIL: past_slack client start\n");
        g_fail = 1;
        slmp_stack_destroy(client);
        mod_srv_stop(&srv, acc);
        return;
    }
    slmp_range_t r = {.addr = {.device_code = SLMP_DEV_D,
                               .head = 0,
                               .unit = SLMP_ACCESS_WORD},
                      .quantity = 1};
    uint8_t out[4] = {0};
    size_t out_len = 0;

    int rc1 = slmp_stack_client_batch_read(client, &r, out, sizeof(out),
                                           &out_len);
    int rc2 = slmp_stack_client_batch_read(client, &r, out, sizeof(out),
                                           &out_len);
    sleep_ms(150);
    int rc3 = slmp_stack_client_batch_read(client, &r, out, sizeof(out),
                                           &out_len);
    int accepts = atomic_load(&srv.accepts);
    uint16_t got_val = (uint16_t)(((uint16_t)out[0] << 8) | out[1]);
    if (rc1 != -ETIMEDOUT || rc2 != -EAGAIN || rc3 != 0 ||
        got_val != 0xBEEF || accepts != 2) {
        fprintf(stderr,
                "FAIL: past_slack rc1=%d (want %d) rc2=%d (want %d) rc3=%d "
                "val=0x%04X accepts=%d (want 2)\n",
                rc1, -ETIMEDOUT, rc2, -EAGAIN, rc3, got_val, accepts);
        g_fail = 1;
    }
    slmp_stack_destroy(client);
    mod_srv_stop(&srv, acc);
}

static int set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int loopback_addr(struct sockaddr_in *addr, int port)
{
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, "127.0.0.1", &addr->sin_addr) == 1 ? 0 : -1;
}

static int open_black_hole(int *keep, int keep_cap, int *nkeep)
{
    *nkeep = 0;
    if (keep_cap < CONNECT_FILLERS + 1) {
        return -1;
    }
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) {
        return -1;
    }
    int on = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in addr;
    if (loopback_addr(&addr, 0) != 0 ||
        bind(ls, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(ls, 0) != 0) {
        close(ls);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(ls, (struct sockaddr *)&addr, &alen) != 0) {
        close(ls);
        return -1;
    }
    int port = ntohs(addr.sin_port);
    keep[(*nkeep)++] = ls;
    for (int i = 0; i < CONNECT_FILLERS; i++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0) {
            break;
        }
        if (set_nonblock(c) != 0) {
            close(c);
            break;
        }
        int rc = connect(c, (struct sockaddr *)&addr, sizeof(addr));
        if (rc != 0 && errno != EINPROGRESS && errno != EALREADY) {
            close(c);
            continue;
        }
        keep[(*nkeep)++] = c;
    }
    sleep_ms(200);
    return port;
}

static void close_kept(int *keep, int nkeep)
{
    for (int i = 0; i < nkeep; i++) {
        if (keep[i] >= 0) {
            close(keep[i]);
        }
    }
}

static int fixture_drops_syn(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "FAIL: black-hole probe socket\n");
        return -1;
    }
    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 0;
    tv.tv_usec = 400000;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    loopback_addr(&addr, port);
    double t0 = now_ms();
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int err = errno;
    double ms = now_ms() - t0;
    close(fd);
    if (rc == 0 || ms < 200.0) {
        fprintf(stderr,
                "FAIL: black-hole fixture did not drop SYN (rc=%d ms=%.1f)\n",
                rc, ms);
        return -1;
    }
    if (err != ETIMEDOUT && err != EINPROGRESS && err != EAGAIN &&
        err != EWOULDBLOCK) {
        fprintf(stderr, "FAIL: black-hole probe errno=%d (%s) ms=%.1f\n", err,
                strerror(err), ms);
        return -1;
    }
    return 0;
}

static void wrline(int fd, const char *line)
{
    size_t n = strlen(line);
    while (n > 0) {
        ssize_t w = write(fd, line, n);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        line += w;
        n -= (size_t)w;
    }
}

static void child_connect_wait(int wr, int port, uint16_t timer, int timeout_ms)
{
    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.port = port;
    cfg.pc_no = SLMP_PC_OWN_STATION;
    cfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    cfg.monitoring_timer = timer;
    cfg.timeout_ms = timeout_ms;

    slmp_stack_t *s = slmp_stack_create(&cfg);
    if (!s) {
        wrline(wr, "ERR create\n");
        _exit(1);
    }
    char line[128];
    double t0 = now_ms();
    int rc = slmp_stack_start(s);
    snprintf(line, sizeof(line), "START %d %d %.1f\n", rc,
             slmp_stack_connected(s), now_ms() - t0);
    wrline(wr, line);

    /* Let initial 100 ms reconnect backoff expire, then verify reconnect wait */
    sleep_ms(150);
    slmp_range_t r = {.addr = {.device_code = SLMP_DEV_D,
                               .head = 0,
                               .unit = SLMP_ACCESS_WORD},
                      .quantity = 1};
    uint8_t out[4] = {0};
    size_t out_len = 0;
    t0 = now_ms();
    rc = slmp_stack_client_batch_read(s, &r, out, sizeof(out), &out_len);
    snprintf(line, sizeof(line), "RECONN %d %d %.1f\n", rc,
             slmp_stack_connected(s), now_ms() - t0);
    wrline(wr, line);

    slmp_stack_destroy(s);
    wrline(wr, "DONE\n");
    _exit(0);
}

static int read_line_budget(int fd, const char *step, char *buf, size_t cap)
{
    size_t n = 0;
    double t0 = now_ms();
    while (n + 1 < cap) {
        int remain = CONNECT_STEP_BUDGET_MS - (int)(now_ms() - t0);
        if (remain < 0) {
            remain = 0;
        }
        struct pollfd pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, remain);
        if (pr <= 0) {
            fprintf(stderr,
                    "FAIL: connect %s did not return within %d ms "
                    "(inflated to monitoring timer?)\n",
                    step, CONNECT_STEP_BUDGET_MS);
            return -1;
        }
        char c = 0;
        ssize_t r = read(fd, &c, 1);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            fprintf(stderr, "FAIL: connect %s pipe closed\n", step);
            return -1;
        }
        if (c == '\n') {
            buf[n] = '\0';
            return 0;
        }
        buf[n++] = c;
    }
    fprintf(stderr, "FAIL: connect %s line too long\n", step);
    return -1;
}

static void run_connect_case(const char *label, int port, uint16_t timer,
                             int timeout_ms)
{
    int fds[2];
    if (pipe(fds) != 0) {
        fprintf(stderr, "FAIL: %s pipe\n", label);
        g_fail = 1;
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: %s fork\n", label);
        g_fail = 1;
        close(fds[0]);
        close(fds[1]);
        return;
    }
    if (pid == 0) {
        close(fds[0]);
        child_connect_wait(fds[1], port, timer, timeout_ms);
    }
    close(fds[1]);

    char line[128];
    int rc = 0;
    int connected = 1;
    double ms = 0.0;
    int ok = 1;

    if (read_line_budget(fds[0], "START", line, sizeof(line)) != 0) {
        ok = 0;
    } else if (sscanf(line, "START %d %d %lf", &rc, &connected, &ms) != 3) {
        fprintf(stderr, "FAIL: %s bad START '%s'\n", label, line);
        ok = 0;
    } else if (rc != -ETIMEDOUT || connected != 0 || ms < 50.0 || ms > 1200.0) {
        fprintf(stderr,
                "FAIL: %s START rc=%d connected=%d ms=%.1f "
                "(want %d, connected=0, 50..1200 ms)\n",
                label, rc, connected, ms, -ETIMEDOUT);
        ok = 0;
    }

    if (ok) {
        if (read_line_budget(fds[0], "RECONN", line, sizeof(line)) != 0) {
            ok = 0;
        } else if (sscanf(line, "RECONN %d %d %lf", &rc, &connected, &ms) !=
                   3) {
            fprintf(stderr, "FAIL: %s bad RECONN '%s'\n", label, line);
            ok = 0;
        } else if (rc != -ETIMEDOUT || connected != 0 || ms < 50.0 ||
                   ms > 1200.0) {
            fprintf(stderr,
                    "FAIL: %s RECONN rc=%d connected=%d ms=%.1f "
                    "(want %d, connected=0, 50..1200 ms)\n",
                    label, rc, connected, ms, -ETIMEDOUT);
            ok = 0;
        }
    }

    if (ok) {
        if (read_line_budget(fds[0], "DONE", line, sizeof(line)) != 0) {
            ok = 0;
        }
    }

    if (!ok) {
        g_fail = 1;
        kill(pid, SIGKILL);
    }
    waitpid(pid, NULL, 0);
    close(fds[0]);
}

static void test_connect_wait_uses_user_timeout(void)
{
    int keep[CONNECT_FILLERS + 1];
    int nkeep = 0;
    int port = open_black_hole(keep, CONNECT_FILLERS + 1, &nkeep);
    if (port <= 0 || fixture_drops_syn(port) != 0) {
        if (port <= 0) {
            fprintf(stderr, "FAIL: connect black-hole listen\n");
        }
        g_fail = 1;
        close_kept(keep, nkeep);
        return;
    }

    /* monitoring_timer=0x0010 (4s) -> connect must still time out at ~250 ms */
    run_connect_case("explicit_timer_4s_connect_250ms", port, 0x0010, 250);
    /* monitoring_timer=0 (defaults 0x0010=4s) -> connect must stay ~250 ms */
    run_connect_case("zero_timer_default_4s_connect_250ms", port, 0, 250);

    close_kept(keep, nkeep);

    /* Control: reachable server connects promptly */
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    expect(ls >= 0, "connect control socket");
    if (ls >= 0) {
        int on = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        struct sockaddr_in addr;
        loopback_addr(&addr, 0);
        if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
            listen(ls, 1) == 0) {
            socklen_t alen = sizeof(addr);
            getsockname(ls, (struct sockaddr *)&addr, &alen);
            slmp_cfg_t cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.role = SLMP_ROLE_CLIENT;
            cfg.frame = SLMP_FRAME_3E_BINARY;
            snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
            cfg.port = ntohs(addr.sin_port);
            cfg.monitoring_timer = 0x0010;
            cfg.timeout_ms = 250;
            slmp_stack_t *s = slmp_stack_create(&cfg);
            expect(s != NULL && slmp_stack_start(s) == 0 &&
                       slmp_stack_connected(s) == 1,
                   "connect control succeeds");
            slmp_stack_destroy(s);
        } else {
            fprintf(stderr, "FAIL: connect control listen\n");
            g_fail = 1;
        }
        close(ls);
    }
}

int main(void)
{
    test_cfg_preserves_user_timeout();
    test_response_wait_past_monitoring_timer();
    test_connect_wait_uses_user_timeout();
    if (g_fail) {
        fprintf(stderr, "test_slmp_t_a20261012_1: FAILED\n");
        return 1;
    }
    printf("test_slmp_t_a20261012_1: OK\n");
    return 0;
}
