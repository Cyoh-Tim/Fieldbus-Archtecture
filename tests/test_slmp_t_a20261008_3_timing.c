#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "fb_api.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static uint64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int tcp_listen_loopback(uint16_t *out_port)
{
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
        listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static uint16_t pick_free_port(void)
{
    uint16_t port = 0;
    int fd = tcp_listen_loopback(&port);
    if (fd >= 0) {
        close(fd);
    }
    return port;
}

static int tcp_connect_loopback(uint16_t port)
{
    for (int attempt = 0; attempt < 50; attempt++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            return -1;
        }
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        struct timespec req = {0, 20000000L};
        nanosleep(&req, NULL);
    }
    return -1;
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

static int write_text_file(const char *path, const char *content)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        return -1;
    }
    size_t len = strlen(content);
    size_t n = fwrite(content, 1, len, f);
    fclose(f);
    return (n == len) ? 0 : -1;
}

static void test_server_event_driven_latency(void)
{
    uint16_t port = pick_free_port();
    expect(port != 0, "ephemeral port for slmp server");
    if (port == 0) {
        return;
    }

    char cfg_path[256];
    snprintf(cfg_path, sizeof(cfg_path),
             "/tmp/test_slmp_srv_%ld.json", (long)getpid());
    char cfg[1024];
    snprintf(cfg, sizeof(cfg),
             "{"
             "\"protocol\":\"slmp\","
             "\"device\":{\"name\":\"t_srv\",\"role\":\"server\"},"
             "\"cycle_ms\":1000,"
             "\"protocol_params\":{\"role\":\"server\",\"ip\":\"127.0.0.1\",\"port\":%u},"
             "\"points\":[{"
             "\"name\":\"p0\","
             "\"access\":\"readwrite\","
             "\"data_type\":\"uint16\","
             "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":400}}"
             "}]"
             "}",
             (unsigned)port);
    expect(write_text_file(cfg_path, cfg) == 0, "write server config");

    fb_runtime_t *rt = NULL;
    int rc = fb_open(cfg_path, &rt);
    expect(rc == FB_OK && rt != NULL, "fb_open server");
    if (rc != FB_OK || !rt) {
        unlink(cfg_path);
        return;
    }
    rc = fb_start(rt);
    expect(rc == FB_OK, "fb_start server");

    int sock = tcp_connect_loopback(port);
    expect(sock >= 0, "connect to slmp server");
    if (sock >= 0) {
        /* 3E Binary batchread D400, 1 word */
        uint8_t req[21] = {
            0x50, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x0C, 0x00,
            0x10, 0x00, 0x01, 0x04, 0x00, 0x00, 0x90, 0x01, 0x00,
            0xA8, 0x01, 0x00
        };
        double worst_ms = 0.0;
        for (int i = 0; i < 5; i++) {
            struct timespec gap = {0, 137000000L};
            nanosleep(&gap, NULL);

            uint64_t t0 = mono_ns();
            if (send_all(sock, req, sizeof(req)) != 0) {
                expect(0, "send slmp server req");
                break;
            }
            uint8_t hdr[9];
            if (recv_exact(sock, hdr, sizeof(hdr)) != 0) {
                expect(0, "recv slmp server hdr");
                break;
            }
            uint16_t dlen = rd_le16(hdr + 7);
            uint8_t body[64];
            if (dlen < 2 || dlen > sizeof(body) ||
                recv_exact(sock, body, dlen) != 0) {
                expect(0, "recv slmp server body");
                break;
            }
            double dt_ms = (double)(mono_ns() - t0) / 1e6;
            if (dt_ms > worst_ms) {
                worst_ms = dt_ms;
            }
            uint16_t end_code = rd_le16(body);
            expect(end_code == 0, "slmp batch read end_code == 0");
        }
        close(sock);
        fprintf(stderr, "INFO: slmp server cycle_ms=1000 worst_ms=%.1f\n",
                worst_ms);
        expect(worst_ms < 100.0,
               "slmp server cycle_ms=1000 responds within <100ms");
    }

    fb_stop(rt);
    fb_close(rt);
    unlink(cfg_path);
}

typedef struct {
    int listen_fd;
    int stop;
    pthread_mutex_t mu;
    int read_count;
} fake_plc_t;

static void *fake_plc_thread(void *arg)
{
    fake_plc_t *p = (fake_plc_t *)arg;
    int cfd = -1;
    uint8_t rx[1024];
    size_t rx_len = 0;

    while (!__atomic_load_n(&p->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd[2];
        nfds_t nfds = 0;
        if (cfd < 0) {
            pfd[nfds].fd = p->listen_fd;
            pfd[nfds].events = POLLIN;
            pfd[nfds].revents = 0;
            nfds++;
        } else {
            pfd[nfds].fd = cfd;
            pfd[nfds].events = POLLIN;
            pfd[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(pfd, nfds, 25);
        if (pr <= 0) {
            continue;
        }
        if (cfd < 0) {
            int nfd = accept(p->listen_fd, NULL, NULL);
            if (nfd >= 0) {
                cfd = nfd;
                rx_len = 0;
            }
            continue;
        }
        if (rx_len >= sizeof(rx)) {
            close(cfd);
            cfd = -1;
            rx_len = 0;
            continue;
        }
        ssize_t n = recv(cfd, rx + rx_len, sizeof(rx) - rx_len, 0);
        if (n <= 0) {
            close(cfd);
            cfd = -1;
            rx_len = 0;
            continue;
        }
        rx_len += (size_t)n;
        while (rx_len >= 9) {
            uint16_t dlen = rd_le16(rx + 7);
            size_t need = 9u + (size_t)dlen;
            if (need < 9 || need > sizeof(rx)) {
                close(cfd);
                cfd = -1;
                rx_len = 0;
                break;
            }
            if (rx_len < need) {
                break;
            }
            uint16_t cmd = (need >= 15) ? rd_le16(rx + 11) : 0;
            uint16_t sub = (need >= 15) ? rd_le16(rx + 13) : 0;
            uint8_t resp[256];
            memset(resp, 0, sizeof(resp));
            resp[0] = 0xD0;
            resp[1] = 0x00;
            resp[2] = rx[2];
            resp[3] = rx[3];
            resp[4] = rx[4];
            resp[5] = rx[5];
            resp[6] = rx[6];
            uint16_t resp_dlen = 2;
            if (cmd == 0x0401 && need >= 21) {
                pthread_mutex_lock(&p->mu);
                p->read_count++;
                pthread_mutex_unlock(&p->mu);
                uint16_t pts = rd_le16(rx + 19);
                if (sub == 0x0000 && pts <= 64u) {
                    resp_dlen = (uint16_t)(2u + 2u * pts);
                }
            }
            wr_le16(resp + 7, resp_dlen);
            if (send_all(cfd, resp, 9u + resp_dlen) != 0) {
                close(cfd);
                cfd = -1;
                rx_len = 0;
                break;
            }
            memmove(rx, rx + need, rx_len - need);
            rx_len -= need;
        }
    }
    if (cfd >= 0) {
        close(cfd);
    }
    return NULL;
}

static int run_client_poll_window(int poll_interval_ms, int *out_reads)
{
    uint16_t port = 0;
    int lfd = tcp_listen_loopback(&port);
    if (lfd < 0) {
        return -1;
    }

    fake_plc_t plc;
    memset(&plc, 0, sizeof(plc));
    plc.listen_fd = lfd;
    pthread_mutex_init(&plc.mu, NULL);

    pthread_t th;
    if (pthread_create(&th, NULL, fake_plc_thread, &plc) != 0) {
        close(lfd);
        pthread_mutex_destroy(&plc.mu);
        return -1;
    }

    char cfg_path[256];
    snprintf(cfg_path, sizeof(cfg_path),
             "/tmp/test_slmp_cli_%ld_%d.json", (long)getpid(),
             poll_interval_ms);
    char extra_param[64] = "";
    if (poll_interval_ms > 0) {
        snprintf(extra_param, sizeof(extra_param),
                 ",\"poll_interval_ms\":%d", poll_interval_ms);
    }
    char cfg[1024];
    snprintf(cfg, sizeof(cfg),
             "{"
             "\"protocol\":\"slmp\","
             "\"device\":{\"name\":\"t_cli\",\"role\":\"client\"},"
             "\"cycle_ms\":1000,"
             "\"protocol_params\":{\"role\":\"client\",\"ip\":\"127.0.0.1\",\"port\":%u%s},"
             "\"points\":["
             "{\"name\":\"p0\",\"access\":\"write\",\"data_type\":\"uint16\","
             "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":0}}},"
             "{\"name\":\"p1\",\"access\":\"write\",\"data_type\":\"uint16\","
             "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":1}}}"
             "]"
             "}",
             (unsigned)port, extra_param);
    int wrc = write_text_file(cfg_path, cfg);

    fb_runtime_t *rt = NULL;
    int rc = (wrc == 0) ? fb_open(cfg_path, &rt) : -1;
    if (rc == FB_OK && rt) {
        rc = fb_start(rt);
        if (rc == FB_OK) {
            struct timespec one_sec = {1, 0L};
            nanosleep(&one_sec, NULL);
            fb_stop(rt);
        }
        fb_close(rt);
    }
    unlink(cfg_path);

    __atomic_store_n(&plc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    pthread_mutex_lock(&plc.mu);
    *out_reads = plc.read_count;
    pthread_mutex_unlock(&plc.mu);
    pthread_mutex_destroy(&plc.mu);
    close(lfd);
    return (rc == FB_OK) ? 0 : -1;
}

static void test_client_poll_interval(void)
{
    int fast_reads = 0;
    expect(run_client_poll_window(50, &fast_reads) == 0,
           "run slmp client with poll_interval_ms=50");
    fprintf(stderr,
            "INFO: slmp client poll_interval_ms=50 cycle_ms=1000 reads=%d\n",
            fast_reads);
    expect(fast_reads >= 20 && fast_reads <= 60,
           "poll_interval_ms=50 with 2 points produces 20..60 reads in 1s");

    int legacy_reads = 0;
    expect(run_client_poll_window(0, &legacy_reads) == 0,
           "run slmp client without poll_interval_ms");
    fprintf(stderr,
            "INFO: slmp client no poll_interval_ms cycle_ms=1000 reads=%d\n",
            legacy_reads);
    expect(legacy_reads >= 2 && legacy_reads <= 8,
           "without poll_interval_ms follows cycle_ms=1000 (2..8 reads in 1s)");
}

int main(void)
{
    test_server_event_driven_latency();
    test_client_poll_interval();
    if (g_fail) {
        fprintf(stderr, "test_slmp_t_a20261008_3_timing: FAILED\n");
        return 1;
    }
    fprintf(stderr, "test_slmp_t_a20261008_3_timing: ok\n");
    return 0;
}
