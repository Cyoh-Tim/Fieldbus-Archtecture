/*
 * A20261129-2: EIP poll budget round-robin / idle connection starvation test.
 *
 * Problem:
 *  eip_stack_poll services active TCP slots from index 0 up to EIP_POLL_TCP_BUDGET (8),
 *  and eip_sec_tls_poll services active TLS slots from index 0 up to EIP_POLL_TLS_BUDGET (4).
 *  When idle connections occupy the lowest slot indices, subsequent connections
 *  (index >= budget) are starved because the budget is consumed every poll by the
 *  idle slots.
 *
 * Expected:
 *  - 8 idle TCP connections from 127.0.0.2/.3 do not starve 127.0.0.4 RegisterSession.
 *  - 4 idle TLS connections from 127.0.0.2 do not starve 127.0.0.4 TLS-PSK handshake
 *    and RegisterSession.
 */
#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;
static unsigned char g_psk[EIP_PSK_LEN];

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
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
    a.sin_addr.s_addr = htonl(INADDR_ANY);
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
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        return -1;
    }
    return 0;
}

static int tcp_connect_from(const char *src_ip, const char *dst_ip, int dst_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    if (inet_pton(AF_INET, src_ip, &src.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&src, sizeof(src)) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)dst_port);
    if (inet_pton(AF_INET, dst_ip, &dst.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static unsigned int psk_client_cb(SSL *ssl, const char *hint,
                                   char *identity, unsigned int max_identity_len,
                                   unsigned char *psk, unsigned int max_psk_len)
{
    (void)ssl;
    (void)hint;
    if (max_identity_len < 4 || max_psk_len < EIP_PSK_LEN) {
        return 0;
    }
    snprintf(identity, max_identity_len, "psk");
    memcpy(psk, g_psk, EIP_PSK_LEN);
    return EIP_PSK_LEN;
}

static SSL_CTX *client_ctx(void)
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

static void test_tcp_idle_budget(void)
{
    int tcp_port = reserve_port();
    int udp_port = reserve_port();
    if (tcp_port <= 0 || udp_port <= 0) {
        expect(0, "reserve ports");
        return;
    }
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "0.0.0.0");
    cfg.tcp_port = tcp_port;
    cfg.udp_io_port = udp_port;
    cfg.input_size = 8;
    cfg.output_size = 8;
    cfg.max_conn_per_ip = 4;
    cfg.idle_timeout_ms = 10000;
    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create eip adapter");
    if (!s || eip_stack_start(s) != 0) {
        expect(0, "start eip adapter");
        if (s) {
            eip_stack_destroy(s);
        }
        return;
    }

    int idle_fds[8];
    for (int i = 0; i < 8; i++) {
        const char *src = (i < 4) ? "127.0.0.2" : "127.0.0.3";
        idle_fds[i] = tcp_connect_from(src, "127.0.0.1", tcp_port);
        expect(idle_fds[i] >= 0, "connect idle tcp");
    }
    /* Let the stack accept all 8 idle connections */
    for (int i = 0; i < 20; i++) {
        eip_stack_poll(s);
        usleep(1000);
    }

    int active_fd = tcp_connect_from("127.0.0.4", "127.0.0.1", tcp_port);
    expect(active_fd >= 0, "connect active tcp");
    if (active_fd >= 0) {
        set_nonblock(active_fd);

        uint8_t req[EIP_ENCAP_HDR_SIZE + 4];
        memset(req, 0, sizeof(req));
        eip_wr_le16(req + 0, EIP_CMD_REGISTERSESSION);
        eip_wr_le16(req + 2, 4);
        eip_wr_le16(req + 24, 1);
        ssize_t sn = send(active_fd, req, sizeof(req), 0);
        expect(sn == (ssize_t)sizeof(req), "send RegisterSession");

        uint8_t resp[64];
        ssize_t rn = -1;
        for (int i = 0; i < 2000; i++) {
            eip_stack_poll(s);
            rn = recv(active_fd, resp, sizeof(resp), MSG_DONTWAIT);
            if (rn > 0) {
                break;
            }
            usleep(1000);
        }
        expect(rn == (ssize_t)sizeof(req), "RegisterSession reply received within 2s");
        if (rn > 0) {
            expect(eip_rd_le16(resp + 0) == EIP_CMD_REGISTERSESSION,
                   "RegisterSession cmd in reply");
            expect(eip_rd_le32(resp + 4) != 0, "non-zero session handle");
        }
        close(active_fd);
    }

    for (int i = 0; i < 8; i++) {
        if (idle_fds[i] >= 0) {
            close(idle_fds[i]);
        }
    }
    eip_stack_destroy(s);
}

static void test_tls_idle_budget(void)
{
    int tcp_port = reserve_port();
    int udp_port = reserve_port();
    int sec_port = reserve_port();
    if (tcp_port <= 0 || udp_port <= 0 || sec_port <= 0) {
        expect(0, "reserve tls ports");
        return;
    }
    memset(g_psk, 0x11, sizeof(g_psk));
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "0.0.0.0");
    cfg.tcp_port = tcp_port;
    cfg.udp_io_port = udp_port;
    cfg.secure_tcp_port = sec_port;
    cfg.security_class = EIP_SECURITY_CLASS_2;
    memcpy(cfg.psk, g_psk, EIP_PSK_LEN);
    cfg.psk_set = 1;
    cfg.input_size = 8;
    cfg.output_size = 8;
    cfg.max_conn_per_ip = 4;
    cfg.idle_timeout_ms = 10000;
    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create eip tls adapter");
    if (!s || eip_stack_start(s) != 0) {
        expect(0, "start eip tls adapter");
        if (s) {
            eip_stack_destroy(s);
        }
        return;
    }

    int idle_fds[4];
    for (int i = 0; i < 4; i++) {
        idle_fds[i] = tcp_connect_from("127.0.0.2", "127.0.0.1", sec_port);
        expect(idle_fds[i] >= 0, "connect idle tls tcp");
    }
    /* Let the stack accept the 4 idle TLS connections */
    for (int i = 0; i < 20; i++) {
        eip_stack_poll(s);
        usleep(1000);
    }

    SSL_CTX *ctx = client_ctx();
    expect(ctx != NULL, "client_ctx");

    int active_fd = tcp_connect_from("127.0.0.4", "127.0.0.1", sec_port);
    expect(active_fd >= 0, "connect active tls tcp");
    if (active_fd >= 0 && ctx != NULL) {
        set_nonblock(active_fd);

        SSL *ssl = SSL_new(ctx);
        expect(ssl != NULL, "ssl new");
        if (ssl) {
            SSL_set_fd(ssl, active_fd);

            int hs_ok = 0;
            for (int i = 0; i < 3000; i++) {
                int rc = SSL_connect(ssl);
                if (rc == 1) {
                    hs_ok = 1;
                    break;
                }
                int err = SSL_get_error(ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    break;
                }
                eip_stack_poll(s);
                usleep(1000);
            }
            expect(hs_ok, "TLS handshake completed within 3s");

            if (hs_ok) {
                uint8_t req[EIP_ENCAP_HDR_SIZE + 4];
                memset(req, 0, sizeof(req));
                eip_wr_le16(req + 0, EIP_CMD_REGISTERSESSION);
                eip_wr_le16(req + 2, 4);
                eip_wr_le16(req + 24, 1);
                int wn = SSL_write(ssl, req, (int)sizeof(req));
                expect(wn == (int)sizeof(req), "SSL_write RegisterSession");

                uint8_t resp[64];
                int rn = -1;
                for (int i = 0; i < 2000; i++) {
                    eip_stack_poll(s);
                    rn = SSL_read(ssl, resp, (int)sizeof(resp));
                    if (rn > 0) {
                        break;
                    }
                    int err = SSL_get_error(ssl, rn);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        break;
                    }
                    usleep(1000);
                }
                expect(rn == (int)sizeof(req), "TLS RegisterSession reply received");
                if (rn > 0) {
                    expect(eip_rd_le16(resp + 0) == EIP_CMD_REGISTERSESSION,
                           "TLS RegisterSession cmd in reply");
                    expect(eip_rd_le32(resp + 4) != 0, "TLS non-zero session handle");
                }
            }

            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        close(active_fd);
    }

    if (ctx) {
        SSL_CTX_free(ctx);
    }
    for (int i = 0; i < 4; i++) {
        if (idle_fds[i] >= 0) {
            close(idle_fds[i]);
        }
    }
    eip_stack_destroy(s);
}

static void test_tls_closed_before_handshake(void)
{
    int tcp_port = reserve_port();
    int udp_port = reserve_port();
    int sec_port = reserve_port();
    if (tcp_port <= 0 || udp_port <= 0 || sec_port <= 0) {
        expect(0, "reserve tls ports closed test");
        return;
    }
    memset(g_psk, 0x11, sizeof(g_psk));
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "0.0.0.0");
    cfg.tcp_port = tcp_port;
    cfg.udp_io_port = udp_port;
    cfg.secure_tcp_port = sec_port;
    cfg.security_class = EIP_SECURITY_CLASS_2;
    memcpy(cfg.psk, g_psk, EIP_PSK_LEN);
    cfg.psk_set = 1;
    cfg.input_size = 8;
    cfg.output_size = 8;
    cfg.max_conn_per_ip = 4;
    cfg.idle_timeout_ms = 10000;
    eip_stack_t *s = eip_stack_create(&cfg);
    expect(s != NULL, "create eip tls adapter (closed test)");
    if (!s || eip_stack_start(s) != 0) {
        expect(0, "start eip tls adapter (closed test)");
        if (s) {
            eip_stack_destroy(s);
        }
        return;
    }

    int fds[4];
    for (int i = 0; i < 4; i++) {
        fds[i] = tcp_connect_from("127.0.0.2", "127.0.0.1", sec_port);
        expect(fds[i] >= 0, "connect tcp before close");
    }
    /* Let the stack accept the 4 connections */
    for (int i = 0; i < 20; i++) {
        eip_stack_poll(s);
        usleep(1000);
    }
    /* Close the 4 connections from client before handshake */
    for (int i = 0; i < 4; i++) {
        if (fds[i] >= 0) {
            close(fds[i]);
        }
    }
    /* Poll stack for 1 second */
    for (int i = 0; i < 1000; i++) {
        eip_stack_poll(s);
        usleep(1000);
    }

    /* Same IP (127.0.0.2) now connects and completes TLS-PSK handshake */
    SSL_CTX *ctx = client_ctx();
    expect(ctx != NULL, "client_ctx");

    int active_fd = tcp_connect_from("127.0.0.2", "127.0.0.1", sec_port);
    expect(active_fd >= 0, "connect active tls from same IP");
    if (active_fd >= 0 && ctx != NULL) {
        set_nonblock(active_fd);
        SSL *ssl = SSL_new(ctx);
        expect(ssl != NULL, "ssl new");
        if (ssl) {
            SSL_set_fd(ssl, active_fd);
            int hs_ok = 0;
            for (int i = 0; i < 3000; i++) {
                int rc = SSL_connect(ssl);
                if (rc == 1) {
                    hs_ok = 1;
                    break;
                }
                int err = SSL_get_error(ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    break;
                }
                eip_stack_poll(s);
                usleep(1000);
            }
            expect(hs_ok, "TLS handshake after 4 closed connections immediately succeeded");
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        close(active_fd);
    }

    if (ctx) {
        SSL_CTX_free(ctx);
    }
    eip_stack_destroy(s);
}

int main(void)
{
    test_tcp_idle_budget();
    test_tls_idle_budget();
    test_tls_closed_before_handshake();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261129_2 FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261129_2 OK\n");
    return 0;
}
