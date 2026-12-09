/*
 * A20261025-2 (+ A20261025-3):
 *   - Originator SendRRData must send a fresh non-zero Sender Context per
 *     request, validate Command/Session/Status/Context/CIP reply service,
 *     discard mismatched responses while waiting within the remaining timeout,
 *     and close/drop the TCP connection on timeout or EOF/error so a late
 *     reply from an earlier request can never be consumed by the next request.
 *   - On target close (detected via poll or request EOF/error), session_up
 *     drops to 0 and subsequent requests reconnect + RegisterSession.
 *
 * Uses only public stack headers (auto-registered via fb_add_item_tests).
 */
#include "eip_endian.h"
#include "eip_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FAKE_MODE_LATE_FIRST     1
#define FAKE_MODE_BAD_CONTEXT    2
#define FAKE_MODE_BAD_SERVICE    3
#define FAKE_MODE_BAD_CMD_SESS   4
#define FAKE_MODE_BAD_STATUS     5
#define FAKE_MODE_CLOSE_AFTER    6

#define MAX_CTX_LOG 16

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

typedef struct {
    int lfd;
    int mode;
    atomic_int stop;
    atomic_int reject_reg;
    atomic_int req_count;
    atomic_int conn_count;
    atomic_int active_conns;
    pthread_mutex_t mu;
    uint8_t ctx_log[MAX_CTX_LOG][8];
    int ctx_count;
} fake_target_t;

static int listen_loopback(int *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    int yes = 1;
    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0 ||
        getsockname(fd, (struct sockaddr *)&a, &alen) != 0) {
        close(fd);
        return -1;
    }
    *port = (int)ntohs(a.sin_port);
    return fd;
}

static int recv_full(int fd, uint8_t *buf, size_t need)
{
    size_t got = 0;
    while (got < need) {
        ssize_t n = recv(fd, buf + got, need - got, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int read_encap(int fd, uint8_t *buf, size_t cap, size_t *out_len)
{
    uint16_t body;
    if (cap < EIP_ENCAP_HDR_SIZE || recv_full(fd, buf, EIP_ENCAP_HDR_SIZE) != 0) {
        return -1;
    }
    body = eip_rd_le16(buf + 2);
    if ((size_t)EIP_ENCAP_HDR_SIZE + body > cap) {
        return -1;
    }
    if (body && recv_full(fd, buf + EIP_ENCAP_HDR_SIZE, body) != 0) {
        return -1;
    }
    *out_len = (size_t)EIP_ENCAP_HDR_SIZE + body;
    return 0;
}

static int send_encap(int fd, uint16_t cmd, uint32_t session, uint32_t status,
                      const uint8_t ctx[8], const uint8_t *body,
                      size_t body_len)
{
    uint8_t pkt[512];
    if (EIP_ENCAP_HDR_SIZE + body_len > sizeof(pkt)) {
        return -1;
    }
    memset(pkt, 0, EIP_ENCAP_HDR_SIZE);
    eip_wr_le16(pkt + 0, cmd);
    eip_wr_le16(pkt + 2, (uint16_t)body_len);
    eip_wr_le32(pkt + 4, session);
    eip_wr_le32(pkt + 8, status);
    if (ctx) {
        memcpy(pkt + 12, ctx, 8);
    }
    if (body_len && body) {
        memcpy(pkt + EIP_ENCAP_HDR_SIZE, body, body_len);
    }
    return send(fd, pkt, EIP_ENCAP_HDR_SIZE + body_len, MSG_NOSIGNAL) ==
                   (ssize_t)(EIP_ENCAP_HDR_SIZE + body_len)
               ? 0
               : -1;
}

static size_t wrap_rr_u16(uint8_t *out, size_t cap, uint8_t reply_svc,
                          uint16_t val)
{
    uint8_t cip[6];
    size_t n = 16 + sizeof(cip);
    size_t o = 0;
    if (n > cap) {
        return 0;
    }
    memset(cip, 0, sizeof(cip));
    cip[0] = reply_svc;
    eip_wr_le16(cip + 4, val);

    eip_wr_le32(out + o, 0);
    o += 4;
    eip_wr_le16(out + o, 0);
    o += 2;
    eip_wr_le16(out + o, 2);
    o += 2;
    eip_wr_le16(out + o, 0x0000);
    o += 2;
    eip_wr_le16(out + o, 0);
    o += 2;
    eip_wr_le16(out + o, 0x00B2);
    o += 2;
    eip_wr_le16(out + o, (uint16_t)sizeof(cip));
    o += 2;
    memcpy(out + o, cip, sizeof(cip));
    return n;
}

static uint16_t extract_attr(const uint8_t *pkt, size_t len)
{
    size_t off = 24 + 6;
    uint16_t items;
    if (off + 2 > len) {
        return 0;
    }
    items = eip_rd_le16(pkt + off);
    off += 2;
    for (uint16_t i = 0; i < items; i++) {
        if (off + 4 > len) {
            return 0;
        }
        uint16_t typ = eip_rd_le16(pkt + off);
        uint16_t ilen = eip_rd_le16(pkt + off + 2);
        off += 4;
        if (off + ilen > len) {
            return 0;
        }
        if (typ == 0x00B2 && ilen >= 8) {
            const uint8_t *cip = pkt + off;
            size_t plen = (size_t)cip[1] * 2u;
            if (2 + plen <= ilen && plen >= 6 && cip[2 + plen - 2] == 0x30) {
                return cip[2 + plen - 1];
            }
        }
        off += ilen;
    }
    return 0;
}

static void log_ctx(fake_target_t *t, const uint8_t ctx[8])
{
    pthread_mutex_lock(&t->mu);
    if (t->ctx_count < MAX_CTX_LOG) {
        memcpy(t->ctx_log[t->ctx_count], ctx, 8);
        t->ctx_count++;
    }
    pthread_mutex_unlock(&t->mu);
}

typedef struct {
    fake_target_t *t;
    int fd;
} conn_arg_t;

static void *conn_thread(void *arg)
{
    conn_arg_t *ctx_arg = arg;
    fake_target_t *t = ctx_arg->t;
    int fd = ctx_arg->fd;
    int one = 1;
    struct timeval tv = {.tv_sec = 4, .tv_usec = 0};
    uint32_t sess = 0x12340000u + (uint32_t)atomic_fetch_add(&t->conn_count, 1) + 1u;
    int reqs_on_conn = 0;

    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (!atomic_load(&t->stop)) {
        uint8_t pkt[512];
        size_t len = 0;
        uint16_t cmd;
        if (read_encap(fd, pkt, sizeof(pkt), &len) != 0) {
            break;
        }
        cmd = eip_rd_le16(pkt);
        if (cmd == EIP_CMD_REGISTERSESSION) {
            uint8_t body[4];
            eip_wr_le16(body, 1);
            eip_wr_le16(body + 2, 0);
            if (atomic_load(&t->reject_reg)) {
                send_encap(fd, EIP_CMD_REGISTERSESSION, 0,
                           EIP_ENCAP_STATUS_UNSUPPORTED_REV, pkt + 12, body, 4);
                break;
            }
            if (send_encap(fd, EIP_CMD_REGISTERSESSION, sess,
                           EIP_ENCAP_STATUS_SUCCESS, pkt + 12, body, 4) != 0) {
                break;
            }
            continue;
        }
        if (cmd != EIP_CMD_SENDRRDATA) {
            break;
        }

        int nreq = atomic_fetch_add(&t->req_count, 1) + 1;
        reqs_on_conn++;
        log_ctx(t, pkt + 12);
        uint16_t attr = extract_attr(pkt, len);
        uint16_t good_val = (attr == 2) ? 0x2222u : 0x1111u;

        if (t->mode == FAKE_MODE_LATE_FIRST && nreq == 1) {
            struct timespec ts = {.tv_sec = 2, .tv_nsec = 300000000L};
            nanosleep(&ts, NULL);
            uint8_t body[64];
            size_t bn = wrap_rr_u16(body, sizeof(body),
                                    (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                                    0x1111u);
            if (send_encap(fd, EIP_CMD_SENDRRDATA, sess,
                           EIP_ENCAP_STATUS_SUCCESS, pkt + 12, body, bn) != 0) {
                break;
            }
            continue;
        }

        if (t->mode == FAKE_MODE_BAD_CONTEXT && reqs_on_conn == 1) {
            uint8_t bad_ctx[8] = {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4};
            uint8_t body[64];
            size_t bn;
            if (memcmp(pkt + 12, bad_ctx, 8) == 0) {
                bad_ctx[0] ^= 0xFFu;
            }
            bn = wrap_rr_u16(body, sizeof(body),
                             (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                             0x1111u);
            if (send_encap(fd, EIP_CMD_SENDRRDATA, sess,
                           EIP_ENCAP_STATUS_SUCCESS, bad_ctx, body, bn) != 0) {
                break;
            }
            bn = wrap_rr_u16(body, sizeof(body),
                             (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                             0x2222u);
            send_encap(fd, EIP_CMD_SENDRRDATA, sess, EIP_ENCAP_STATUS_SUCCESS,
                       pkt + 12, body, bn);
            continue;
        }

        if (t->mode == FAKE_MODE_BAD_SERVICE && reqs_on_conn == 1) {
            uint8_t body[64];
            size_t bn = wrap_rr_u16(body, sizeof(body), 0xCDu, 0x1111u);
            if (send_encap(fd, EIP_CMD_SENDRRDATA, sess,
                           EIP_ENCAP_STATUS_SUCCESS, pkt + 12, body, bn) != 0) {
                break;
            }
            bn = wrap_rr_u16(body, sizeof(body),
                             (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                             0x2222u);
            send_encap(fd, EIP_CMD_SENDRRDATA, sess, EIP_ENCAP_STATUS_SUCCESS,
                       pkt + 12, body, bn);
            continue;
        }

        if (t->mode == FAKE_MODE_BAD_CMD_SESS && reqs_on_conn == 1) {
            uint8_t body[64];
            size_t bn = wrap_rr_u16(body, sizeof(body),
                                    (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                                    0x1111u);
            /* Wrong Command */
            if (send_encap(fd, EIP_CMD_LISTIDENTITY, sess,
                           EIP_ENCAP_STATUS_SUCCESS, pkt + 12, body, bn) != 0) {
                break;
            }
            /* Wrong Session Handle */
            if (send_encap(fd, EIP_CMD_SENDRRDATA, sess ^ 0x00FF00FFu,
                           EIP_ENCAP_STATUS_SUCCESS, pkt + 12, body, bn) != 0) {
                break;
            }
            bn = wrap_rr_u16(body, sizeof(body),
                             (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                             0x2222u);
            send_encap(fd, EIP_CMD_SENDRRDATA, sess, EIP_ENCAP_STATUS_SUCCESS,
                       pkt + 12, body, bn);
            continue;
        }

        if (t->mode == FAKE_MODE_BAD_STATUS) {
            uint8_t body[64];
            size_t bn = wrap_rr_u16(body, sizeof(body),
                                    (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                                    0x1111u);
            send_encap(fd, EIP_CMD_SENDRRDATA, sess, EIP_ENCAP_STATUS_INVALID_CMD,
                       pkt + 12, body, bn);
            continue;
        }

        {
            uint8_t body[64];
            size_t bn = wrap_rr_u16(body, sizeof(body),
                                    (uint8_t)(CIP_SVC_GET_ATTR_SINGLE | CIP_SVC_REPLY),
                                    good_val);
            if (send_encap(fd, EIP_CMD_SENDRRDATA, sess,
                           EIP_ENCAP_STATUS_SUCCESS, pkt + 12, body, bn) != 0) {
                break;
            }
        }
        if (t->mode == FAKE_MODE_CLOSE_AFTER && reqs_on_conn == 1) {
            break;
        }
    }

    close(fd);
    atomic_fetch_sub(&t->active_conns, 1);
    return NULL;
}

static void *detached_conn(void *arg)
{
    conn_arg_t *ca = arg;
    conn_arg_t local = *ca;
    free(ca);
    return conn_thread(&local);
}

static void *accept_loop(void *arg)
{
    fake_target_t *t = arg;
    while (!atomic_load(&t->stop)) {
        int fd = accept(t->lfd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        conn_arg_t *ca = malloc(sizeof(*ca));
        pthread_t cth;
        if (!ca) {
            close(fd);
            continue;
        }
        ca->t = t;
        ca->fd = fd;
        atomic_fetch_add(&t->active_conns, 1);
        if (pthread_create(&cth, NULL, detached_conn, ca) == 0) {
            pthread_detach(cth);
        } else {
            atomic_fetch_sub(&t->active_conns, 1);
            free(ca);
            close(fd);
        }
    }
    return NULL;
}

static int start_target(fake_target_t *t, int mode, pthread_t *th, int *port)
{
    memset(t, 0, sizeof(*t));
    t->mode = mode;
    t->lfd = -1;
    atomic_init(&t->stop, 0);
    atomic_init(&t->reject_reg, 0);
    atomic_init(&t->req_count, 0);
    atomic_init(&t->conn_count, 0);
    atomic_init(&t->active_conns, 0);
    pthread_mutex_init(&t->mu, NULL);
    t->lfd = listen_loopback(port);
    if (t->lfd < 0) {
        pthread_mutex_destroy(&t->mu);
        return -1;
    }
    if (pthread_create(th, NULL, accept_loop, t) != 0) {
        close(t->lfd);
        t->lfd = -1;
        pthread_mutex_destroy(&t->mu);
        return -1;
    }
    return 0;
}

static void stop_target(fake_target_t *t, pthread_t th)
{
    atomic_store(&t->stop, 1);
    if (t->lfd >= 0) {
        shutdown(t->lfd, SHUT_RDWR);
        close(t->lfd);
        t->lfd = -1;
    }
    pthread_join(th, NULL);
    while (atomic_load(&t->active_conns) > 0) {
        usleep(10000);
    }
    pthread_mutex_destroy(&t->mu);
}

static eip_stack_t *start_originator(int port)
{
    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ORIGINATOR;
    snprintf(cfg.remote_ip, sizeof(cfg.remote_ip), "127.0.0.1");
    cfg.remote_port = port;
    cfg.security_class = 0;
    cfg.lldp_enable = 0;
    cfg.acd_enable = 0;
    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s || eip_stack_start(s) != 0) {
        eip_stack_destroy(s);
        return NULL;
    }
    return s;
}

static void test_late_reply_after_timeout_not_taken(void)
{
    fake_target_t t;
    pthread_t th;
    int port = 0;
    uint8_t out[8];
    size_t n;
    int rc1, rc2;
    uint16_t v2 = 0;
    const uint8_t zero8[8] = {0};

    if (start_target(&t, FAKE_MODE_LATE_FIRST, &th, &port) != 0) {
        expect(0, "late_first target listen");
        return;
    }
    eip_stack_t *s = start_originator(port);
    expect(s != NULL, "late_first originator start");
    if (!s) {
        stop_target(&t, th);
        return;
    }

    n = sizeof(out);
    memset(out, 0, sizeof(out));
    rc1 = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    expect(rc1 == -ETIMEDOUT, "first delayed get returns -ETIMEDOUT");

    n = sizeof(out);
    memset(out, 0, sizeof(out));
    rc2 = eip_stack_explicit_get(s, 1, 1, 2, out, &n);
    v2 = (rc2 == 0 && n >= 2) ? eip_rd_le16(out) : 0;
    if (rc2 != 0 || v2 != 0x2222u) {
        fprintf(stderr,
                "FAIL: A20261025-2 late reply: rc1=%d rc2=%d n=%zu v2=0x%04x "
                "(want rc2=0 v2=0x2222, stale=0x1111)\n",
                rc1, rc2, n, v2);
        g_fail = 1;
    }

    pthread_mutex_lock(&t.mu);
    if (t.ctx_count < 2 || memcmp(t.ctx_log[0], zero8, 8) == 0 ||
        memcmp(t.ctx_log[1], zero8, 8) == 0 ||
        memcmp(t.ctx_log[0], t.ctx_log[1], 8) == 0) {
        fprintf(stderr,
                "FAIL: Sender Context must be non-zero and distinct per request "
                "(ctx_count=%d)\n",
                t.ctx_count);
        g_fail = 1;
    }
    pthread_mutex_unlock(&t.mu);

    eip_stack_destroy(s);
    /* Let the 2.3s detached sleep finish cleanly before tearing down target */
    usleep(400000);
    stop_target(&t, th);
}

static void test_discard_mismatched_response(int mode, const char *label)
{
    fake_target_t t;
    pthread_t th;
    int port = 0;
    uint8_t out[8];
    size_t n;
    int rc;
    uint16_t v = 0;

    if (start_target(&t, mode, &th, &port) != 0) {
        expect(0, "mismatch target listen");
        return;
    }
    eip_stack_t *s = start_originator(port);
    expect(s != NULL, "mismatch originator start");
    if (!s) {
        stop_target(&t, th);
        return;
    }

    n = sizeof(out);
    memset(out, 0, sizeof(out));
    rc = eip_stack_explicit_get(s, 1, 1, 2, out, &n);
    v = (rc == 0 && n >= 2) ? eip_rd_le16(out) : 0;
    if (rc != 0 || v != 0x2222u) {
        fprintf(stderr,
                "FAIL: %s: rc=%d n=%zu v=0x%04x (want rc=0 v=0x2222)\n",
                label, rc, n, v);
        g_fail = 1;
    }

    eip_stack_destroy(s);
    stop_target(&t, th);
}

static void test_reject_nonzero_encap_status(void)
{
    fake_target_t t;
    pthread_t th;
    int port = 0;
    uint8_t out[8];
    size_t n;
    int rc;

    if (start_target(&t, FAKE_MODE_BAD_STATUS, &th, &port) != 0) {
        expect(0, "bad_status target listen");
        return;
    }
    eip_stack_t *s = start_originator(port);
    expect(s != NULL, "bad_status originator start");
    if (!s) {
        stop_target(&t, th);
        return;
    }

    n = sizeof(out);
    memset(out, 0, sizeof(out));
    rc = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    if (rc >= 0) {
        fprintf(stderr,
                "FAIL: bad encap status accepted (rc=%d val=0x%04x, want < 0)\n",
                rc, n >= 2 ? eip_rd_le16(out) : 0);
        g_fail = 1;
    }

    eip_stack_destroy(s);
    stop_target(&t, th);
}

static void test_disconnect_session_up_and_reconnect(void)
{
    fake_target_t t;
    pthread_t th;
    int port = 0;
    uint8_t out[8];
    size_t n;
    int rc;

    if (start_target(&t, FAKE_MODE_CLOSE_AFTER, &th, &port) != 0) {
        expect(0, "close_after target listen");
        return;
    }
    eip_stack_t *s = start_originator(port);
    expect(s != NULL, "close_after originator start");
    if (!s) {
        stop_target(&t, th);
        return;
    }

    expect(eip_stack_session_up(s) == 1, "session_up initially 1");
    n = sizeof(out);
    rc = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    expect(rc == 0 && n >= 2 && eip_rd_le16(out) == 0x1111u,
           "initial get succeeds");

    /* Target closed the connection after the first reply. Wait briefly for FIN,
     * then eip_stack_poll must drop the dead session so session_up == 0. */
    usleep(50000);
    eip_stack_poll(s);
    if (eip_stack_session_up(s) != 0) {
        fprintf(stderr,
                "FAIL: A20261025-3 poll after peer close left session_up=%d "
                "(want 0)\n",
                eip_stack_session_up(s));
        g_fail = 1;
    }

    /* Next request must reconnect and succeed. */
    n = sizeof(out);
    memset(out, 0, sizeof(out));
    rc = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    if (rc != 0 || n < 2 || eip_rd_le16(out) != 0x1111u ||
        eip_stack_session_up(s) != 1) {
        fprintf(stderr,
                "FAIL: A20261025-3 reconnect after poll drop rc=%d val=0x%04x "
                "session_up=%d\n",
                rc, n >= 2 ? eip_rd_le16(out) : 0, eip_stack_session_up(s));
        g_fail = 1;
    }

    /* Without calling eip_stack_poll: target closed conn2 after replying above.
     * Next request hits EOF, drops session_up to 0, and fails cleanly;
     * when RegisterSession is rejected briefly, backoff kicks in and recovery
     * succeeds once target accepts again. */
    usleep(50000);
    atomic_store(&t.reject_reg, 1);
    n = sizeof(out);
    rc = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    expect(rc < 0, "request on closed socket fails");
    expect(eip_stack_session_up(s) == 0,
           "session_up == 0 after request EOF");

    /* Reconnect fails with RegisterSession rejection -> session_up stays 0. */
    n = sizeof(out);
    rc = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    expect(rc < 0, "rejected RegisterSession fails");
    expect(eip_stack_session_up(s) == 0,
           "session_up == 0 after rejected RegisterSession");

    /* Allow target to accept again and wait past initial 100 ms backoff. */
    atomic_store(&t.reject_reg, 0);
    usleep(150000);
    n = sizeof(out);
    memset(out, 0, sizeof(out));
    rc = eip_stack_explicit_get(s, 1, 1, 1, out, &n);
    if (rc != 0 || n < 2 || eip_rd_le16(out) != 0x1111u ||
        eip_stack_session_up(s) != 1) {
        fprintf(stderr,
                "FAIL: A20261025-3 recovery after target return rc=%d "
                "val=0x%04x session_up=%d\n",
                rc, n >= 2 ? eip_rd_le16(out) : 0, eip_stack_session_up(s));
        g_fail = 1;
    }

    eip_stack_destroy(s);
    stop_target(&t, th);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    test_late_reply_after_timeout_not_taken();
    test_discard_mismatched_response(FAKE_MODE_BAD_CONTEXT,
                                     "bad Sender Context discarded");
    test_discard_mismatched_response(FAKE_MODE_BAD_SERVICE,
                                     "bad CIP reply service discarded");
    test_discard_mismatched_response(FAKE_MODE_BAD_CMD_SESS,
                                     "bad Command/Session discarded");
    test_reject_nonzero_encap_status();
    test_disconnect_session_up_and_reconnect();
    if (g_fail) {
        fprintf(stderr, "test_eip_t_a20261025_2: FAILED\n");
        return 1;
    }
    printf("test_eip_t_a20261025_2: ok\n");
    return 0;
}
