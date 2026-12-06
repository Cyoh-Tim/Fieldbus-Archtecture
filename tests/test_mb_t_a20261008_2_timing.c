/*
 * A20261008-2: client poll_interval_ms is independent of cycle_ms.
 *
 * With poll_interval_ms=50 and cycle_ms=1000, fb_start makes a fake server
 * see about points×20 read requests in 1 s (±50%). Without
 * poll_interval_ms the same cycle_ms still reads about once per second.
 *
 * Needs fb_api (fieldbus), so CMake registers this target directly instead
 * of the stack-only item-test rule.
 */
#include "fb_api.h"

#include <arpa/inet.h>
#include <errno.h>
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
#include <time.h>
#include <unistd.h>

#define NPOINTS 2
#define WINDOW_MS 1000
#define POLL_INTERVAL_MS 50

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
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

typedef struct {
    atomic_int stop;
    atomic_int listening;
    atomic_uint reads;
    int port;
} fake_srv_t;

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

static int recv_full(int fd, uint8_t *buf, size_t len, const atomic_int *stop)
{
    size_t off = 0;
    while (off < len) {
        if (atomic_load(stop)) {
            return -1;
        }
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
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

/* FC01–04: echo TID/Unit and return a zero payload of the requested size. */
static int reply_read(int fd, const uint8_t *adu, size_t adu_len)
{
    uint8_t resp[16 + 250];
    uint8_t fc;
    uint16_t qty;
    size_t data_len;
    uint16_t mbap_len;
    if (adu_len < 12) {
        return -1;
    }
    fc = adu[7];
    qty = rd_be16(adu + 10);
    if (fc == 0x01 || fc == 0x02) {
        data_len = ((size_t)qty + 7u) / 8u;
    } else if (fc == 0x03 || fc == 0x04) {
        data_len = (size_t)qty * 2u;
    } else {
        return 0;
    }
    if (qty == 0 || data_len > 250) {
        return -1;
    }
    memcpy(resp, adu, 4);
    resp[6] = adu[6];
    resp[7] = fc;
    resp[8] = (uint8_t)data_len;
    memset(resp + 9, 0, data_len);
    mbap_len = (uint16_t)(3u + data_len);
    wr_be16(resp + 4, mbap_len);
    return send_all(fd, resp, (size_t)6u + mbap_len);
}

static void serve_conn(int fd, fake_srv_t *srv)
{
    struct timeval tv;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    while (!atomic_load(&srv->stop)) {
        uint8_t adu[260];
        uint16_t len;
        uint8_t fc;
        if (recv_full(fd, adu, 6, &srv->stop) != 0) {
            return;
        }
        len = rd_be16(adu + 4);
        if (len < 2 || (size_t)len > sizeof(adu) - 6u) {
            return;
        }
        if (recv_full(fd, adu + 6, len, &srv->stop) != 0) {
            return;
        }
        fc = adu[7];
        if (fc >= 0x01 && fc <= 0x04) {
            atomic_fetch_add(&srv->reads, 1u);
            if (reply_read(fd, adu, (size_t)6u + len) != 0) {
                return;
            }
        }
    }
}

static void *server_thread(void *arg)
{
    fake_srv_t *srv = arg;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    int on = 1;
    if (lfd < 0) {
        return NULL;
    }
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(lfd, 4) != 0 ||
        getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        close(lfd);
        return NULL;
    }
    srv->port = ntohs(addr.sin_port);
    atomic_store_explicit(&srv->listening, 1, memory_order_release);
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd;
        int rc;
        int cfd;
        pfd.fd = lfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, 100);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc == 0 || !(pfd.revents & POLLIN)) {
            continue;
        }
        cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            continue;
        }
        serve_conn(cfd, srv);
        close(cfd);
    }
    close(lfd);
    return NULL;
}

static int wait_listen(fake_srv_t *srv)
{
    for (int i = 0; i < 200; i++) {
        if (atomic_load_explicit(&srv->listening, memory_order_acquire)) {
            return srv->port > 0;
        }
        sleep_ms(10);
    }
    return 0;
}

static int write_config(const char *path, int port, int with_interval)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        return -1;
    }
    fprintf(f,
            "{\n"
            "  \"protocol\": \"modbus_tcp\",\n"
            "  \"device\": {\"name\": \"poll_iv\", \"role\": \"client\"},\n"
            "  \"cycle_ms\": 1000,\n"
            "  \"protocol_params\": {\n"
            "    \"role\": \"client\",\n"
            "    \"ip\": \"127.0.0.1\",\n"
            "    \"port\": %d,\n"
            "    \"unit_id\": 1,\n"
            "    \"client_timeout_ms\": 200%s\n"
            "  },\n"
            "  \"points\": [\n"
            "    {\"name\": \"a\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
            "     \"address\": {\"modbus\": {\"register_type\": \"holding\",\n"
            "       \"start\": 0, \"zero_based\": true}}},\n"
            "    {\"name\": \"b\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
            "     \"address\": {\"modbus\": {\"register_type\": \"holding\",\n"
            "       \"start\": 1, \"zero_based\": true}}}\n"
            "  ]\n"
            "}\n",
            port, with_interval ? ",\n    \"poll_interval_ms\": 50" : "");
    if (fclose(f) != 0) {
        return -1;
    }
    return 0;
}

/* Returns the read-request count over WINDOW_MS after fb_start, or -1. */
static int measure(const char *dir, int with_interval)
{
    fake_srv_t srv;
    pthread_t th;
    char path[256];
    fb_runtime_t *rt = NULL;
    int rc;
    unsigned reads;
    memset(&srv, 0, sizeof(srv));
    if (pthread_create(&th, NULL, server_thread, &srv) != 0) {
        fprintf(stderr, "FAIL: server thread\n");
        g_fail = 1;
        return -1;
    }
    if (!wait_listen(&srv)) {
        atomic_store(&srv.stop, 1);
        pthread_join(th, NULL);
        fprintf(stderr, "FAIL: fake server did not listen\n");
        g_fail = 1;
        return -1;
    }
    snprintf(path, sizeof(path), "%s/modbus-%d.json", dir, with_interval);
    if (write_config(path, srv.port, with_interval) != 0) {
        atomic_store(&srv.stop, 1);
        pthread_join(th, NULL);
        fprintf(stderr, "FAIL: config write\n");
        g_fail = 1;
        return -1;
    }
    rc = fb_open(path, &rt);
    if (rc != FB_OK) {
        fprintf(stderr, "FAIL: fb_open %d (%s)\n", rc, fb_strerror(rc));
        atomic_store(&srv.stop, 1);
        pthread_join(th, NULL);
        g_fail = 1;
        return -1;
    }
    rc = fb_start(rt);
    if (rc != FB_OK) {
        fprintf(stderr, "FAIL: fb_start %d (%s)\n", rc, fb_strerror(rc));
        fb_close(rt);
        atomic_store(&srv.stop, 1);
        pthread_join(th, NULL);
        g_fail = 1;
        return -1;
    }
    sleep_ms(WINDOW_MS);
    reads = atomic_load(&srv.reads);
    fb_stop(rt);
    fb_close(rt);
    atomic_store(&srv.stop, 1);
    pthread_join(th, NULL);
    unlink(path);
    return (int)reads;
}

int main(void)
{
    char dir[] = "/tmp/mb-a20261008-2-XXXXXX";
    int with_iv;
    int plain;
    int expect_n;
    int lo;
    int hi;
    char msg[160];
    signal(SIGPIPE, SIG_IGN);
    if (!mkdtemp(dir)) {
        fprintf(stderr, "FAIL: mkdtemp\n");
        return 1;
    }
    with_iv = measure(dir, 1);
    plain = measure(dir, 0);
    rmdir(dir);

    expect_n = NPOINTS * (WINDOW_MS / POLL_INTERVAL_MS);
    lo = expect_n / 2;
    hi = expect_n + expect_n / 2;
    snprintf(msg, sizeof(msg),
             "poll_interval_ms=50 cycle_ms=1000 reads=%d want %d..%d "
             "(points=%d x ~20)",
             with_iv, lo, hi, NPOINTS);
    fprintf(stderr, "%s\n", msg);
    expect(with_iv >= lo && with_iv <= hi, msg);

    snprintf(msg, sizeof(msg),
             "no poll_interval_ms cycle_ms=1000 reads=%d want %d..%d "
             "(about one cycle, unchanged)",
             plain, NPOINTS, NPOINTS * 3);
    fprintf(stderr, "%s\n", msg);
    expect(plain >= NPOINTS && plain <= NPOINTS * 3, msg);

    if (g_fail) {
        fprintf(stderr, "test_mb_t_a20261008_2_timing: FAIL\n");
        return 1;
    }
    printf("test_mb_t_a20261008_2_timing: ok\n");
    return 0;
}
