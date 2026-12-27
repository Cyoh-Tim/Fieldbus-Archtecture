/*
 * A20261028-1: EIP TCP and TLS responses with short send / EAGAIN / SSL_ERROR_WANT_WRITE
 * treated as success and remainder discarded (response loss, stream corruption).
 *
 * Completion criteria:
 * - Outbound send queue buffers unsent bytes upon short send / EAGAIN.
 * - While outbound bytes remain, incoming requests are not processed from the connection.
 * - Next poll continues sending from the outbound queue when writable.
 * - Over TCP and TLS paths, slow readers get every reply intact and in order.
 */
#define _POSIX_C_SOURCE 200809L

#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_sec.h"
#include "eip_stack.h"
#include "eip_types.h"
#include "logger.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;
static volatile int g_stop_poller;
static uint8_t g_psk[EIP_PSK_LEN];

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

static int tcp_connect(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    int one = 1;
    if (fd < 0) {
        return -1;
    }
    int rb = 2048;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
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

static void *poller_thread(void *arg)
{
    eip_stack_t *s = (eip_stack_t *)arg;
    while (!g_stop_poller) {
        eip_stack_poll(s);
        usleep(500);
    }
    return NULL;
}

static void fill_adapter_cfg(eip_cfg_t *cfg, int tcp_port, int sec_class)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->role = EIP_ROLE_ADAPTER;
    snprintf(cfg->bind_ip, sizeof(cfg->bind_ip), "127.0.0.1");
    cfg->tcp_port = tcp_port;
    cfg->udp_io_port = reserve_port();
    cfg->security_class = sec_class;
    cfg->lldp_enable = 0;
    cfg->acd_enable = 0;
    cfg->input_size = 8;
    cfg->output_size = 4;
    cfg->idle_timeout_ms = 10000;
}

static unsigned int psk_client_cb(SSL *ssl, const char *hint, char *identity,
                                  unsigned int max_identity_len,
                                  unsigned char *psk, unsigned int max_psk_len)
{
    (void)ssl;
    (void)hint;
    if (max_identity_len < 4 || max_psk_len < EIP_PSK_LEN) {
        return 0;
    }
    memcpy(identity, "eip", 4);
    memcpy(psk, g_psk, EIP_PSK_LEN);
    return EIP_PSK_LEN;
}

static SSL_CTX *create_tls_client_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        return NULL;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_set_cipher_list(
            ctx, "PSK-AES128-CBC-SHA256:PSK-AES128-CBC-SHA") != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_psk_client_callback(ctx, psk_client_cb);
    return ctx;
}

/* ========================================================================= */
/* Test 1: TCP Path Slow Reader                                              */
/* ========================================================================= */
static void test_tcp_slow_reader(void)
{
    printf("\n=== Running Test: TCP Path Slow Reader ===\n");
    int tcp_port = reserve_port();
    eip_cfg_t cfg;
    fill_adapter_cfg(&cfg, tcp_port, 0);

    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create TCP adapter stack");
    if (!s) {
        return;
    }
    expect(eip_stack_start(s) == 0, "start TCP adapter stack");

    g_stop_poller = 0;
    pthread_t th;
    pthread_create(&th, NULL, poller_thread, s);

    int fd = tcp_connect(tcp_port);
    expect(fd >= 0, "connect to TCP adapter");
    if (fd < 0) {
        g_stop_poller = 1;
        pthread_join(th, NULL);
        eip_stack_destroy(s);
        return;
    }

    /* Small socket receive buffer on client side to induce TCP backpressure */
    int rcvbuf = 2048;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    usleep(5000);
    int srv_fd = -1;
    for (int i = 0; i < EIP_TCP_CLIENTS_MAX; i++) {
        if (s->clients[i].active && s->clients[i].fd >= 0) {
            srv_fd = s->clients[i].fd;
            break;
        }
    }
    expect(srv_fd >= 0, "server TCP socket active");
    if (srv_fd >= 0) {
        int sndbuf = 2048;
        setsockopt(srv_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    }

    /* Send burst of N ListIdentity requests (each 24 bytes) */
    int n = 2000;
    uint8_t req[EIP_ENCAP_HDR_SIZE];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_LISTIDENTITY);

    for (int i = 0; i < n; i++) {
        ssize_t w = send(fd, req, sizeof(req), MSG_NOSIGNAL);
        if (w != (ssize_t)sizeof(req)) {
            expect(0, "send ListIdentity request burst");
            break;
        }
    }

    /* Wait 100ms before reading so adapter writes into full socket buffer */
    usleep(100000);

    /* Read and parse responses */
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int got = 0;
    int bad = 0;
    uint8_t buf[65536];
    size_t buf_len = 0;

    while (got < n && !bad) {
        ssize_t r = recv(fd, buf + buf_len, sizeof(buf) - buf_len, 0);
        if (r <= 0) {
            fprintf(stderr, "recv failed or timeout at got=%d/%d: %s\n", got, n,
                    r == 0 ? "EOF" : strerror(errno));
            break;
        }
        buf_len += (size_t)r;

        while (buf_len >= EIP_ENCAP_HDR_SIZE) {
            uint16_t cmd = eip_rd_le16(buf);
            uint16_t length = eip_rd_le16(buf + 2);
            size_t frame_len = EIP_ENCAP_HDR_SIZE + length;

            if (cmd != EIP_CMD_LISTIDENTITY) {
                fprintf(stderr, "corrupted frame at got=%d: cmd=0x%04x length=%u\n",
                        got, cmd, length);
                bad = 1;
                break;
            }
            if (buf_len < frame_len) {
                break; /* wait for rest of frame */
            }
            memmove(buf, buf + frame_len, buf_len - frame_len);
            buf_len -= frame_len;
            got++;
        }
    }

    close(fd);
    g_stop_poller = 1;
    pthread_join(th, NULL);
    eip_stack_destroy(s);

    expect(!bad, "no corrupted encapsulation frame boundaries");
    expect(got == n, "slow reader received every reply intact without loss");
    printf("TCP slow reader got %d/%d replies\n", got, n);
}

/* ========================================================================= */
/* Test 2: TLS Path Slow Reader                                              */
/* ========================================================================= */
static void test_tls_slow_reader(void)
{
    printf("\n=== Running Test: TLS Path Slow Reader ===\n");
    int tcp_port = reserve_port();
    int sec_port = reserve_port();
    eip_cfg_t cfg;
    fill_adapter_cfg(&cfg, tcp_port, 2); /* security_class 2 enables TLS */
    cfg.secure_tcp_port = sec_port;

    memset(g_psk, 0x42, sizeof(g_psk));
    cfg.psk_set = 1;
    memcpy(cfg.psk, g_psk, sizeof(g_psk));

    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create TLS adapter stack");
    if (!s) {
        return;
    }
    expect(eip_stack_start(s) == 0, "start TLS adapter stack");

    int tls_port = sec_port;
    expect(tls_port > 0, "secure port bound");

    g_stop_poller = 0;
    pthread_t th;
    pthread_create(&th, NULL, poller_thread, s);

    SSL_CTX *ctx = create_tls_client_ctx();
    expect(ctx != NULL, "create client TLS ctx");

    int fd = tcp_connect(tls_port);
    expect(fd >= 0, "connect to TLS secure port");

    int rcvbuf = 2048;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);

    /* Perform TLS handshake with retry */
    int hs_ok = 0;
    for (int i = 0; i < 200; i++) {
        int r = SSL_connect(ssl);
        if (r == 1) {
            hs_ok = 1;
            break;
        }
        int err = SSL_get_error(ssl, r);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            break;
        }
        usleep(5000);
    }
    expect(hs_ok, "TLS handshake completed");

    /* Small server SO_SNDBUF to test TLS partial write under backpressure */
    int srv_fd = -1;
    for (int i = 0; i < EIP_TLS_CLIENTS_MAX; i++) {
        if (s->tls_clients[i].active && s->tls_clients[i].fd >= 0) {
            srv_fd = s->tls_clients[i].fd;
            break;
        }
    }
    expect(srv_fd >= 0, "server TLS socket active");
    if (srv_fd >= 0) {
        int sndbuf = 2048;
        setsockopt(srv_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    }

    /* Send burst of N ListIdentity requests over TLS */
    int n = 500;
    uint8_t req[EIP_ENCAP_HDR_SIZE];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_LISTIDENTITY);

    for (int i = 0; i < n; i++) {
        int w = SSL_write(ssl, req, (int)sizeof(req));
        if (w != (int)sizeof(req)) {
            expect(0, "SSL_write burst");
            break;
        }
    }

    /* Wait 50ms before reading so adapter writes into full socket buffer */
    usleep(50000);

    /* Read responses over TLS */
    int got = 0;
    int bad = 0;
    uint8_t buf[65536];
    size_t buf_len = 0;

    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (got < n && !bad) {
        int r = SSL_read(ssl, buf + buf_len, (int)(sizeof(buf) - buf_len));
        if (r <= 0) {
            int err = SSL_get_error(ssl, r);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                usleep(1000);
                continue;
            }
            fprintf(stderr, "SSL_read failed at got=%d/%d err=%d\n", got, n, err);
            break;
        }
        buf_len += (size_t)r;

        while (buf_len >= EIP_ENCAP_HDR_SIZE) {
            uint16_t cmd = eip_rd_le16(buf);
            uint16_t length = eip_rd_le16(buf + 2);
            size_t frame_len = EIP_ENCAP_HDR_SIZE + length;

            if (cmd != EIP_CMD_LISTIDENTITY) {
                fprintf(stderr, "TLS corrupted frame at got=%d: cmd=0x%04x length=%u\n",
                        got, cmd, length);
                bad = 1;
                break;
            }
            if (buf_len < frame_len) {
                break;
            }
            memmove(buf, buf + frame_len, buf_len - frame_len);
            buf_len -= frame_len;
            got++;
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);

    g_stop_poller = 1;
    pthread_join(th, NULL);
    eip_stack_destroy(s);

    expect(!bad, "no corrupted TLS encapsulation frame boundaries");
    expect(got == n, "TLS slow reader received every reply intact without loss");
    printf("TLS slow reader got %d/%d replies\n", got, n);
}

int main(void)
{
    test_tcp_slow_reader();
    test_tls_slow_reader();

    if (g_fail) {
        fprintf(stderr, "\n--- OVERALL RESULT: FAILED ---\n");
        return 1;
    }
    printf("\n--- OVERALL RESULT: PASSED ---\n");
    return 0;
}
