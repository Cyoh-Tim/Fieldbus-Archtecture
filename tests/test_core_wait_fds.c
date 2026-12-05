/*
 * A20261008-1 완료 조건. 가짜 어댑터로 코어 이벤트 구동만 본다.
 * 프로토콜 스택은 쓰지 않는다.
 *
 *  1. wait_fds 가 파이프 읽기 fd 를 주고 cycle_ms=1000 이면,
 *     파이프에 1바이트를 쓴 뒤 100ms 안에 poll_cycle 이 불린다.
 *  2. 이벤트가 없으면 1초 동안 poll_cycle 호출이 timeout_ms 로 정한
 *     횟수 이하다 (timeout -1 이면 0회).
 *  3. 대기 중 fb_stop 이 200ms 안에 끝난다.
 *  4. connect 에서 TCP listen 하고 그 fd 를 wait_fds 로 주면,
 *     fb_start 후 같은 설정으로 fb_reload 가 성공한다 (EADDRINUSE 회귀).
 *  5. wait_fds 가 NULL 이면 cycle_ms 주기로 poll_cycle 이 불린다.
 */

#include "fb_api.h"

#include "../core/adapter_registry.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PROTO_NAME "fb_wait_fds_test"
#define POLL_STAMP_MAX 16

enum fake_mode {
    FAKE_PIPE = 0,
    FAKE_LISTEN,
    FAKE_CYCLE
};

typedef struct fake_ctx {
    int mode;
    int timeout_ms;
    int port;
    int listen_fd;
    int pipe_r;
    int pipe_w;
} fake_ctx_t;

static atomic_int g_polls;
static atomic_int g_waits;
static atomic_int g_wake_write;
static atomic_int g_connect_errno;
static int64_t g_poll_ms[POLL_STAMP_MAX];
static int g_fail;

static int fake_wait(protocol_adapter_t *self, struct pollfd *fds, int cap,
                     int *timeout_ms);
static void unlink_configs(const char *dir);

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000L;
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void reset_counts(void)
{
    atomic_store(&g_polls, 0);
    atomic_store(&g_waits, 0);
    atomic_store(&g_wake_write, -1);
    atomic_store(&g_connect_errno, 0);
    memset(g_poll_ms, 0, sizeof(g_poll_ms));
}

static void note_poll(void)
{
    int i = atomic_fetch_add(&g_polls, 1);
    if (i >= 0 && i < POLL_STAMP_MAX) {
        g_poll_ms[i] = mono_ms();
    }
}

static int write_cfg(const char *path, const char *params, int cycle_ms)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        return -1;
    }
    if (fprintf(f,
                "{\n"
                "  \"protocol\": \"%s\",\n"
                "  \"device\": {\"name\": \"wait_fds\", \"role\": \"server\"},\n"
                "  \"cycle_ms\": %d,\n"
                "  \"cycle_warn_us\": 1000000,\n"
                "  \"protocol_params\": %s,\n"
                "  \"points\": []\n"
                "}\n",
                PROTO_NAME, cycle_ms, params) < 0) {
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        return -1;
    }
    return 0;
}

static int json_mode(const char *params)
{
    if (params && strstr(params, "\"mode\":\"listen\"")) {
        return FAKE_LISTEN;
    }
    if (params && strstr(params, "\"mode\":\"cycle\"")) {
        return FAKE_CYCLE;
    }
    return FAKE_PIPE;
}

static int json_int_after(const char *params, const char *key, int fallback)
{
    const char *p;
    if (!params) {
        return fallback;
    }
    p = strstr(params, key);
    if (!p) {
        return fallback;
    }
    p += strlen(key);
    return atoi(p);
}

static int set_nonblock_cloexec(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    int fdfl;
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
        return -1;
    }
    fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl < 0 || fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) != 0) {
        return -1;
    }
    return 0;
}

static int fake_init(protocol_adapter_t *self, const char *protocol_params_json,
                     const char *points_json)
{
    fake_ctx_t *f;
    (void)points_json;
    f = calloc(1, sizeof(*f));
    if (!f) {
        return -ENOMEM;
    }
    f->listen_fd = -1;
    f->pipe_r = -1;
    f->pipe_w = -1;
    f->mode = json_mode(protocol_params_json);
    f->timeout_ms = json_int_after(protocol_params_json, "\"timeout_ms\":", -1);
    f->port = json_int_after(protocol_params_json, "\"port\":", 0);
    self->ctx = f;
    /* 주기 모드는 함수 포인터를 비운다. 코어는 NULL 이면 cycle_ms 로 돈다. */
    self->wait_fds = (f->mode == FAKE_CYCLE) ? NULL : fake_wait;
    return 0;
}

static int fake_connect(protocol_adapter_t *self)
{
    fake_ctx_t *f = self->ctx;
    if (!f) {
        return -EINVAL;
    }
    if (f->mode == FAKE_PIPE) {
        int pfd[2];
        if (pipe(pfd) != 0) {
            atomic_store(&g_connect_errno, errno);
            return -errno;
        }
        if (set_nonblock_cloexec(pfd[0]) != 0 ||
            set_nonblock_cloexec(pfd[1]) != 0) {
            atomic_store(&g_connect_errno, errno);
            close(pfd[0]);
            close(pfd[1]);
            return -errno;
        }
        f->pipe_r = pfd[0];
        f->pipe_w = pfd[1];
        atomic_store(&g_wake_write, pfd[1]);
        return 0;
    }
    if (f->mode == FAKE_LISTEN) {
        int fd;
        int on = 1;
        struct sockaddr_in addr;
        if (f->port <= 0 || f->port > 65535) {
            atomic_store(&g_connect_errno, EINVAL);
            return -EINVAL;
        }
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            atomic_store(&g_connect_errno, errno);
            return -errno;
        }
        if (set_nonblock_cloexec(fd) != 0) {
            atomic_store(&g_connect_errno, errno);
            close(fd);
            return -errno;
        }
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0) {
            atomic_store(&g_connect_errno, errno);
            close(fd);
            return -errno;
        }
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((uint16_t)f->port);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            atomic_store(&g_connect_errno, errno);
            close(fd);
            return -errno;
        }
        if (listen(fd, 8) != 0) {
            atomic_store(&g_connect_errno, errno);
            close(fd);
            return -errno;
        }
        f->listen_fd = fd;
        return 0;
    }
    return 0;
}

static void close_fd(int *fd)
{
    if (fd && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static void fake_disconnect(protocol_adapter_t *self)
{
    fake_ctx_t *f = self->ctx;
    if (!f) {
        return;
    }
    close_fd(&f->listen_fd);
    close_fd(&f->pipe_r);
    close_fd(&f->pipe_w);
}

static void fake_poll(protocol_adapter_t *self)
{
    fake_ctx_t *f = self->ctx;
    note_poll();
    if (!f) {
        return;
    }
    if (f->mode == FAKE_PIPE && f->pipe_r >= 0) {
        char buf[32];
        while (read(f->pipe_r, buf, sizeof(buf)) > 0) {
        }
    } else if (f->mode == FAKE_LISTEN && f->listen_fd >= 0) {
        for (;;) {
            int c = accept(f->listen_fd, NULL, NULL);
            if (c < 0) {
                break;
            }
            close(c);
        }
    }
}

static int fake_wait(protocol_adapter_t *self, struct pollfd *fds, int cap,
                     int *timeout_ms)
{
    fake_ctx_t *f = self->ctx;
    int fd = -1;
    atomic_fetch_add(&g_waits, 1);
    if (!f || cap < 1 || !fds || !timeout_ms) {
        return -1;
    }
    *timeout_ms = f->timeout_ms;
    if (f->mode == FAKE_PIPE) {
        fd = f->pipe_r;
    } else if (f->mode == FAKE_LISTEN) {
        fd = f->listen_fd;
    }
    if (fd < 0) {
        return -1;
    }
    fds[0].fd = fd;
    fds[0].events = POLLIN;
    fds[0].revents = 0;
    return 1;
}

static void fake_destroy(protocol_adapter_t *self)
{
    if (!self) {
        return;
    }
    fake_disconnect(self);
    free(self->ctx);
    self->ctx = NULL;
    free(self);
}

static protocol_adapter_t *fake_create(void)
{
    protocol_adapter_t *a = calloc(1, sizeof(*a));
    if (!a) {
        return NULL;
    }
    a->name = PROTO_NAME;
    a->init = fake_init;
    a->connect = fake_connect;
    a->disconnect = fake_disconnect;
    a->poll_cycle = fake_poll;
    /* wait_fds 는 init 이 모드를 본 뒤에 넣는다. cycle 모드는 NULL 로 남긴다. */
    a->destroy = fake_destroy;
    return a;
}

static int free_tcp_port(void)
{
    int fd;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return (int)ntohs(addr.sin_port);
}

static fb_runtime_t *open_or_fail(const char *path)
{
    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: fb_open %s rc=%d (%s)\n", path, rc,
                fb_strerror(rc));
        g_fail = 1;
        return NULL;
    }
    return rt;
}

static void test_pipe_wakes_poll(const char *dir)
{
    char path[256];
    fb_runtime_t *rt;
    int before;
    int woke = 0;
    int64_t t0;
    char b = 1;
    int wfd;

    snprintf(path, sizeof(path), "%s/pipe.json", dir);
    expect(write_cfg(path, "{\"mode\":\"pipe\",\"timeout_ms\":-1}", 1000) == 0,
           "test1 write config");
    reset_counts();
    rt = open_or_fail(path);
    if (!rt) {
        return;
    }
    expect(fb_start(rt) == FB_OK, "test1 fb_start");
    sleep_ms(30);
    before = atomic_load(&g_polls);
    wfd = atomic_load(&g_wake_write);
    expect(wfd >= 0, "test1 pipe write fd");
    if (wfd >= 0) {
        ssize_t n = write(wfd, &b, 1);
        expect(n == 1, "test1 write 1 byte");
    }
    t0 = mono_ms();
    while (mono_ms() - t0 < 100) {
        if (atomic_load(&g_polls) > before) {
            woke = 1;
            break;
        }
        sleep_ms(5);
    }
    if (!woke) {
        fprintf(stderr,
                "FAIL: test1 poll_cycle not within 100ms (before=%d after=%d "
                "waits=%d)\n",
                before, atomic_load(&g_polls), atomic_load(&g_waits));
        g_fail = 1;
    }
    expect(fb_stop(rt) == FB_OK, "test1 fb_stop");
    expect(fb_close(rt) == FB_OK, "test1 fb_close");
}

static void test_idle_respects_timeout(const char *dir)
{
    char path[256];
    fb_runtime_t *rt;
    int polls;
    int waits;

    snprintf(path, sizeof(path), "%s/idle.json", dir);
    expect(write_cfg(path, "{\"mode\":\"pipe\",\"timeout_ms\":-1}", 1000) == 0,
           "test2 write config");
    reset_counts();
    rt = open_or_fail(path);
    if (!rt) {
        return;
    }
    expect(fb_start(rt) == FB_OK, "test2 fb_start");
    sleep_ms(1000);
    polls = atomic_load(&g_polls);
    waits = atomic_load(&g_waits);
    if (polls != 0 || waits < 1) {
        fprintf(stderr,
                "FAIL: test2 timeout -1 over 1s: poll_cycle=%d (want 0) "
                "wait_fds=%d (want >=1)\n",
                polls, waits);
        g_fail = 1;
    }
    expect(fb_stop(rt) == FB_OK, "test2 fb_stop");
    expect(fb_close(rt) == FB_OK, "test2 fb_close");
}

static void test_stop_while_waiting(const char *dir)
{
    char path[256];
    fb_runtime_t *rt;
    int64_t t0;
    int64_t dt;

    snprintf(path, sizeof(path), "%s/stop.json", dir);
    expect(write_cfg(path, "{\"mode\":\"pipe\",\"timeout_ms\":-1}", 1000) == 0,
           "test3 write config");
    reset_counts();
    rt = open_or_fail(path);
    if (!rt) {
        return;
    }
    expect(fb_start(rt) == FB_OK, "test3 fb_start");
    sleep_ms(50);
    t0 = mono_ms();
    expect(fb_stop(rt) == FB_OK, "test3 fb_stop");
    dt = mono_ms() - t0;
    if (dt >= 200) {
        fprintf(stderr, "FAIL: test3 fb_stop took %lldms (limit 200)\n",
                (long long)dt);
        g_fail = 1;
    }
    expect(fb_close(rt) == FB_OK, "test3 fb_close");
}

static int probe_connect(int port)
{
    int fd;
    struct sockaddr_in addr;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static void test_reload_listen(const char *dir)
{
    char path[256];
    char params[128];
    fb_runtime_t *rt;
    int port;
    int rc;
    fb_health_t health;

    port = free_tcp_port();
    expect(port > 0, "test4 free port");
    if (port <= 0) {
        return;
    }
    snprintf(params, sizeof(params),
             "{\"mode\":\"listen\",\"port\":%d,\"timeout_ms\":-1}", port);
    snprintf(path, sizeof(path), "%s/listen.json", dir);
    expect(write_cfg(path, params, 1000) == 0, "test4 write config");
    reset_counts();
    rt = open_or_fail(path);
    if (!rt) {
        return;
    }
    expect(fb_start(rt) == FB_OK, "test4 fb_start");
    sleep_ms(50);
    atomic_store(&g_connect_errno, 0);
    rc = fb_reload(rt, path);
    if (rc != FB_OK) {
        memset(&health, 0, sizeof(health));
        (void)fb_health(rt, &health);
        fprintf(stderr,
                "FAIL: test4 fb_reload rc=%d (%s) connect_errno=%d (%s) "
                "last_error=%s\n",
                rc, fb_strerror(rc), atomic_load(&g_connect_errno),
                strerror(atomic_load(&g_connect_errno)), health.last_error);
        g_fail = 1;
    } else {
        expect(probe_connect(port) == 0, "test4 port accepts after reload");
    }
    expect(fb_stop(rt) == FB_OK, "test4 fb_stop");
    expect(fb_close(rt) == FB_OK, "test4 fb_close");
}

static void test_cycle_when_wait_fds_null(const char *dir)
{
    char path[256];
    fb_runtime_t *rt;
    int n;
    int stamps;
    int64_t span;
    int64_t mean;

    snprintf(path, sizeof(path), "%s/cycle.json", dir);
    expect(write_cfg(path, "{\"mode\":\"cycle\"}", 100) == 0,
           "test5 write config");
    reset_counts();
    rt = open_or_fail(path);
    if (!rt) {
        return;
    }
    expect(fb_start(rt) == FB_OK, "test5 fb_start");
    sleep_ms(800);
    expect(fb_stop(rt) == FB_OK, "test5 fb_stop");
    n = atomic_load(&g_polls);
    if (n < 4 || n > 25) {
        fprintf(stderr,
                "FAIL: test5 cycle_ms=100 over 800ms: poll_cycle=%d "
                "(want 4..25, not a 1000ms cycle and not a busy loop)\n",
                n);
        g_fail = 1;
    }
    stamps = n < POLL_STAMP_MAX ? n : POLL_STAMP_MAX;
    if (stamps >= 3) {
        span = g_poll_ms[stamps - 1] - g_poll_ms[0];
        mean = span / (stamps - 1);
        if (mean < 50 || mean > 200) {
            fprintf(stderr,
                    "FAIL: test5 mean interval %lldms (want 50..200, "
                    "cycle_ms=100)\n",
                    (long long)mean);
            g_fail = 1;
        }
    }
    expect(atomic_load(&g_waits) == 0, "test5 wait_fds not called");
    expect(fb_close(rt) == FB_OK, "test5 fb_close");
}

int main(void)
{
    char dir[] = "/tmp/fbwaitXXXXXX";

    signal(SIGPIPE, SIG_IGN);
    if (!mkdtemp(dir)) {
        fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
        return 1;
    }
    adapter_registry_test_set(PROTO_NAME, fake_create);

    test_pipe_wakes_poll(dir);
    test_idle_respects_timeout(dir);
    test_stop_while_waiting(dir);
    test_reload_listen(dir);
    test_cycle_when_wait_fds_null(dir);

    adapter_registry_test_set(NULL, NULL);
    unlink_configs(dir);
    if (g_fail) {
        fprintf(stderr, "test_core_wait_fds: FAIL\n");
        return 1;
    }
    printf("test_core_wait_fds: ok\n");
    return 0;
}

static void unlink_configs(const char *dir)
{
    static const char *names[] = {"pipe.json", "idle.json", "stop.json",
                                  "listen.json", "cycle.json"};
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[256];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        unlink(path);
    }
    rmdir(dir);
}
