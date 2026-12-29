/*
 * A20261227-1: TLS connection failure leaves errors in OpenSSL error queue,
 * causing subsequent WANT_READ on other healthy TLS connections to be interpreted
 * as SSL_ERROR_SSL and dropping healthy connections (pre-auth DoS).
 *
 * A20261227-6: TLS port ignores bind_ip and listens on INADDR_ANY.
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
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;
static volatile int g_stop_poller;
static uint8_t g_psk[EIP_PSK_LEN];
static uint8_t g_wrong_psk[EIP_PSK_LEN];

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

static int tcp_connect_ip(const char *ip_str, int port)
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
    inet_pton(AF_INET, ip_str, &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static int tcp_connect(int port)
{
    return tcp_connect_ip("127.0.0.1", port);
}

static void *poller_thread(void *arg)
{
    eip_stack_t *s = (eip_stack_t *)arg;
    while (!g_stop_poller) {
        eip_stack_poll(s);
        usleep(1000);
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

static unsigned int psk_wrong_client_cb(SSL *ssl, const char *hint, char *identity,
                                        unsigned int max_identity_len,
                                        unsigned char *psk, unsigned int max_psk_len)
{
    (void)ssl;
    (void)hint;
    if (max_identity_len < 4 || max_psk_len < EIP_PSK_LEN) {
        return 0;
    }
    memcpy(identity, "eip", 4);
    memcpy(psk, g_wrong_psk, EIP_PSK_LEN);
    return EIP_PSK_LEN;
}

static SSL_CTX *create_tls_client_ctx(int wrong_psk)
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
    if (wrong_psk) {
        SSL_CTX_set_psk_client_callback(ctx, psk_wrong_client_cb);
    } else {
        SSL_CTX_set_psk_client_callback(ctx, psk_client_cb);
    }
    return ctx;
}

static int do_tls_request_roundtrip(SSL *ssl, int fd)
{
    uint8_t req[EIP_ENCAP_HDR_SIZE];
    memset(req, 0, sizeof(req));
    eip_wr_le16(req, EIP_CMD_LISTIDENTITY);

    int w = SSL_write(ssl, req, (int)sizeof(req));
    if (w != (int)sizeof(req)) {
        return -1;
    }

    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t buf[2048];
    size_t buf_len = 0;
    while (buf_len < EIP_ENCAP_HDR_SIZE) {
        int r = SSL_read(ssl, buf + buf_len, (int)(sizeof(buf) - buf_len));
        if (r <= 0) {
            int err = SSL_get_error(ssl, r);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                usleep(5000);
                continue;
            }
            return -1;
        }
        buf_len += (size_t)r;
    }
    uint16_t cmd = eip_rd_le16(buf);
    return (cmd == EIP_CMD_LISTIDENTITY) ? 0 : -1;
}

/* ========================================================================= */
/* Test 1: Bad peer sending garbage does not drop healthy TLS connection     */
/* ========================================================================= */
static void test_garbage_peer_does_not_drop_healthy(void)
{
    printf("\n=== Running Test: Garbage peer does not drop healthy TLS ===\n");
    int tcp_port = reserve_port();
    int sec_port = reserve_port();
    eip_cfg_t cfg;
    fill_adapter_cfg(&cfg, tcp_port, 2);
    cfg.secure_tcp_port = sec_port;

    memset(g_psk, 0x42, sizeof(g_psk));
    cfg.psk_set = 1;
    memcpy(cfg.psk, g_psk, sizeof(g_psk));

    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create TLS adapter stack");
    if (!s) return;
    expect(eip_stack_start(s) == 0, "start TLS adapter stack");

    g_stop_poller = 0;
    pthread_t th;
    pthread_create(&th, NULL, poller_thread, s);

    /* 1. Connect healthy TLS client */
    SSL_CTX *ctx = create_tls_client_ctx(0);
    int fd = tcp_connect(sec_port);
    expect(fd >= 0, "connect healthy client fd");
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);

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
    expect(hs_ok, "healthy TLS handshake completed");

    /* Verify healthy connection can send and receive */
    expect(do_tls_request_roundtrip(ssl, fd) == 0, "healthy client initial roundtrip");

    /* 2. Connect attacker peer and send garbage bytes */
    int bad_fd = tcp_connect(sec_port);
    expect(bad_fd >= 0, "connect garbage attacker fd");
    if (bad_fd >= 0) {
        const char *garbage = "GET / HTTP/1.0\r\n\r\n";
        (void)send(bad_fd, garbage, strlen(garbage), MSG_NOSIGNAL);
        usleep(50000); /* wait for poller to process garbage and fail */
        close(bad_fd);
    }

    /* Wait a bit more for poller to run tls_service across all slots */
    usleep(50000);

    /* 3. Verify healthy TLS client is STILL ALIVE and can roundtrip */
    int roundtrip_after = do_tls_request_roundtrip(ssl, fd);
    expect(roundtrip_after == 0, "healthy TLS client remains alive after garbage attacker");

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);

    g_stop_poller = 1;
    pthread_join(th, NULL);
    eip_stack_destroy(s);
}

/* ========================================================================= */
/* Test 2: Bad peer with wrong PSK does not drop healthy TLS connection      */
/* ========================================================================= */
static void test_wrong_psk_peer_does_not_drop_healthy(void)
{
    printf("\n=== Running Test: Wrong PSK peer does not drop healthy TLS ===\n");
    int tcp_port = reserve_port();
    int sec_port = reserve_port();
    eip_cfg_t cfg;
    fill_adapter_cfg(&cfg, tcp_port, 2);
    cfg.secure_tcp_port = sec_port;

    memset(g_psk, 0x42, sizeof(g_psk));
    memset(g_wrong_psk, 0xff, sizeof(g_wrong_psk));
    cfg.psk_set = 1;
    memcpy(cfg.psk, g_psk, sizeof(g_psk));

    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create TLS adapter stack");
    if (!s) return;
    expect(eip_stack_start(s) == 0, "start TLS adapter stack");

    g_stop_poller = 0;
    pthread_t th;
    pthread_create(&th, NULL, poller_thread, s);

    /* 1. Connect healthy TLS client */
    SSL_CTX *ctx = create_tls_client_ctx(0);
    int fd = tcp_connect(sec_port);
    expect(fd >= 0, "connect healthy client fd");
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);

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
    expect(hs_ok, "healthy TLS handshake completed");

    /* Verify healthy connection can send and receive */
    expect(do_tls_request_roundtrip(ssl, fd) == 0, "healthy client initial roundtrip");

    /* 2. Connect attacker peer with wrong PSK and attempt handshake */
    SSL_CTX *bad_ctx = create_tls_client_ctx(1);
    int bad_fd = tcp_connect(sec_port);
    expect(bad_fd >= 0, "connect wrong PSK attacker fd");
    if (bad_fd >= 0) {
        SSL *bad_ssl = SSL_new(bad_ctx);
        SSL_set_fd(bad_ssl, bad_fd);
        for (int i = 0; i < 20; i++) {
            int r = SSL_connect(bad_ssl);
            if (r == 1) {
                break;
            }
            int err = SSL_get_error(bad_ssl, r);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                break;
            }
            usleep(5000);
        }
        SSL_shutdown(bad_ssl);
        SSL_free(bad_ssl);
        close(bad_fd);
    }
    SSL_CTX_free(bad_ctx);

    /* Wait a bit for poller to run tls_service across all slots */
    usleep(50000);

    /* 3. Verify healthy TLS client is STILL ALIVE and can roundtrip */
    int roundtrip_after = do_tls_request_roundtrip(ssl, fd);
    expect(roundtrip_after == 0, "healthy TLS client remains alive after wrong PSK attacker");

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);

    g_stop_poller = 1;
    pthread_join(th, NULL);
    eip_stack_destroy(s);
}

/* ========================================================================= */
/* Test 3: TLS listen adheres to bind_ip (A20261227-6)                       */
/* ========================================================================= */
static void test_tls_bind_ip(void)
{
    printf("\n=== Running Test: TLS listener respects bind_ip ===\n");
    int tcp_port = reserve_port();
    int sec_port = reserve_port();
    eip_cfg_t cfg;
    fill_adapter_cfg(&cfg, tcp_port, 2);
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.2");
    cfg.secure_tcp_port = sec_port;

    memset(g_psk, 0x42, sizeof(g_psk));
    cfg.psk_set = 1;
    memcpy(cfg.psk, g_psk, sizeof(g_psk));

    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create TLS adapter stack with bind_ip 127.0.0.2");
    if (!s) return;
    expect(eip_stack_start(s) == 0, "start TLS adapter stack");

    /* Connect to 127.0.0.2 should succeed */
    int fd_bind = tcp_connect_ip("127.0.0.2", sec_port);
    expect(fd_bind >= 0, "connect to bind_ip 127.0.0.2 succeeds");
    if (fd_bind >= 0) {
        close(fd_bind);
    }

    /* Connect to 127.0.0.1 should fail if properly bound to 127.0.0.2 */
    int fd_other = tcp_connect_ip("127.0.0.1", sec_port);
    expect(fd_other < 0, "connect to other IP 127.0.0.1 fails");
    if (fd_other >= 0) {
        close(fd_other);
    }

    eip_stack_destroy(s);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    test_garbage_peer_does_not_drop_healthy();
    test_wrong_psk_peer_does_not_drop_healthy();
    test_tls_bind_ip();

    if (g_fail) {
        fprintf(stderr, "\n--- OVERALL RESULT: FAILED ---\n");
        return 1;
    }
    printf("\n--- OVERALL RESULT: PASSED ---\n");
    return 0;
}
