/*
 * A20261019-1 repro: Binary 3E head device numbers are 3 bytes (0..0xFFFFFF).
 *
 * The stack encoder and client batch read/write must reject head > 0xFFFFFF or
 * head + quantity - 1 > 0xFFFFFF with -ERANGE without sending a truncated
 * 24-bit head over TCP. 0xFFFFFF with quantity 1 stays valid.
 */
#include "slmp_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le24(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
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

static void fill_cfg(slmp_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->role = SLMP_ROLE_CLIENT;
    cfg->frame = SLMP_FRAME_3E_BINARY;
    cfg->pc_no = SLMP_PC_OWN_STATION;
    cfg->dest_module_io = SLMP_DEST_MODULE_CPU;
    cfg->monitoring_timer = 0x0010;
    cfg->timeout_ms = 4000;
}

static void test_encode_head_24bit_bounds(void)
{
    slmp_cfg_t cfg;
    fill_cfg(&cfg);

    uint8_t frame[64];
    size_t len = 0;
    uint8_t word_raw[4] = {0x12, 0x34, 0x56, 0x78};
    uint8_t bit_raw[2] = {1, 0};

    /* Boundary: head=0xFFFFFF qty=1 succeeds and encodes FF FF FF */
    slmp_range_t r = {.addr = {.device_code = SLMP_DEV_D,
                               .head = 0xFFFFFFu,
                               .unit = SLMP_ACCESS_WORD},
                      .quantity = 1};
    int rc = slmp_encode_batch_read(&cfg, &r, frame, sizeof(frame), &len);
    expect(rc == 0 && len == 21 && rd_le24(frame + 15) == 0xFFFFFFu,
           "encode_batch_read 0xFFFFFF qty=1 ok");

    len = 0;
    rc = slmp_encode_batch_write(&cfg, &r, word_raw, 2, frame, sizeof(frame),
                                 &len);
    expect(rc == 0 && len == 23 && rd_le24(frame + 15) == 0xFFFFFFu,
           "encode_batch_write word 0xFFFFFF qty=1 ok");

    r.addr.head = 0xFFFFFEu;
    r.quantity = 2;
    len = 0;
    rc = slmp_encode_batch_read(&cfg, &r, frame, sizeof(frame), &len);
    expect(rc == 0 && len == 21 && rd_le24(frame + 15) == 0xFFFFFEu,
           "encode_batch_read 0xFFFFFE qty=2 ok");

    r.addr.device_code = SLMP_DEV_M;
    r.addr.head = 0xFFFFFFu;
    r.addr.unit = SLMP_ACCESS_BIT;
    r.quantity = 1;
    len = 0;
    rc = slmp_encode_batch_write(&cfg, &r, bit_raw, 1, frame, sizeof(frame),
                                 &len);
    expect(rc == 0 && len == 22 && rd_le24(frame + 15) == 0xFFFFFFu,
           "encode_batch_write bit 0xFFFFFF qty=1 ok");

    /* Out of 24-bit range: must fail with -ERANGE */
    const struct {
        const char *name;
        uint8_t dev;
        slmp_access_unit_t unit;
        uint32_t head;
        uint16_t qty;
    } bad[] = {
        {"0x1000000 qty=1", SLMP_DEV_D, SLMP_ACCESS_WORD, 0x1000000u, 1},
        {"0x1000005 qty=1", SLMP_DEV_D, SLMP_ACCESS_WORD, 0x1000005u, 1},
        {"0xFFFFFFFF qty=1", SLMP_DEV_D, SLMP_ACCESS_WORD, 0xFFFFFFFFu, 1},
        {"0xFFFFFF qty=2", SLMP_DEV_D, SLMP_ACCESS_WORD, 0xFFFFFFu, 2},
        {"0xFFFE00 qty=513", SLMP_DEV_D, SLMP_ACCESS_WORD, 0xFFFE00u, 513},
        {"0x1000000 qty=0", SLMP_DEV_D, SLMP_ACCESS_WORD, 0x1000000u, 0},
        {"bit 0x1000000 qty=1", SLMP_DEV_M, SLMP_ACCESS_BIT, 0x1000000u, 1},
        {"bit 0xFFFFFF qty=2", SLMP_DEV_M, SLMP_ACCESS_BIT, 0xFFFFFFu, 2},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char msg[128];
        slmp_range_t br = {.addr = {.device_code = bad[i].dev,
                                    .head = bad[i].head,
                                    .unit = bad[i].unit},
                           .quantity = bad[i].qty};
        len = 99;
        rc = slmp_encode_batch_read(&cfg, &br, frame, sizeof(frame), &len);
        snprintf(msg, sizeof(msg), "encode_batch_read %s rc=%d want %d",
                 bad[i].name, rc, -ERANGE);
        expect(rc == -ERANGE, msg);

        if (bad[i].qty <= 2) {
            len = 99;
            rc = slmp_encode_batch_write(&cfg, &br, word_raw, sizeof(word_raw),
                                         frame, sizeof(frame), &len);
            snprintf(msg, sizeof(msg), "encode_batch_write %s rc=%d want %d",
                     bad[i].name, rc, -ERANGE);
            expect(rc == -ERANGE, msg);
        }
    }
}

typedef struct {
    uint16_t cmd;
    uint16_t sub;
    uint32_t head;
    uint8_t dev;
    uint16_t qty;
} req_rec_t;

typedef struct {
    int lfd;
    pthread_mutex_t mu;
    req_rec_t reqs[16];
    size_t n;
} peer_t;

static void *peer_main(void *arg)
{
    peer_t *peer = arg;
    int fd = accept(peer->lfd, NULL, NULL);
    if (fd < 0) {
        return NULL;
    }
    for (;;) {
        uint8_t hdr[9];
        uint8_t body[64];
        if (read_full(fd, hdr, sizeof(hdr)) != 0) {
            break;
        }
        uint16_t body_len = rd_le16(hdr + 7);
        if (body_len < 12 || body_len > sizeof(body) ||
            read_full(fd, body, body_len) != 0) {
            break;
        }
        req_rec_t rec;
        rec.cmd = rd_le16(body + 2);
        rec.sub = rd_le16(body + 4);
        rec.head = rd_le24(body + 6);
        rec.dev = body[9];
        rec.qty = rd_le16(body + 10);
        pthread_mutex_lock(&peer->mu);
        if (peer->n < sizeof(peer->reqs) / sizeof(peer->reqs[0])) {
            peer->reqs[peer->n++] = rec;
        }
        pthread_mutex_unlock(&peer->mu);

        uint8_t resp[16];
        memset(resp, 0, sizeof(resp));
        wr_le16(resp, SLMP_SUBHEADER_RES_3E);
        memcpy(resp + 2, hdr + 2, 5);
        if (rec.cmd == SLMP_CMD_BATCH_WRITE) {
            wr_le16(resp + 7, 2);
            wr_le16(resp + 9, SLMP_END_OK);
            if (write_full(fd, resp, 11) != 0) {
                break;
            }
            continue;
        }
        if (rec.sub == SLMP_SUB_BIT) {
            wr_le16(resp + 7, 3);
            wr_le16(resp + 9, SLMP_END_OK);
            resp[11] = 0x10;
            if (write_full(fd, resp, 12) != 0) {
                break;
            }
            continue;
        }
        size_t pay = (size_t)(rec.qty <= 2 ? rec.qty : 2) * 2u;
        wr_le16(resp + 7, (uint16_t)(2u + pay));
        wr_le16(resp + 9, SLMP_END_OK);
        for (size_t i = 0; i < pay / 2u; i++) {
            wr_le16(resp + 11 + i * 2u,
                    (uint16_t)((0x1000u + rec.head + i) & 0xFFFFu));
        }
        if (write_full(fd, resp, 11u + pay) != 0) {
            break;
        }
    }
    close(fd);
    return NULL;
}

static size_t peer_count(peer_t *peer)
{
    pthread_mutex_lock(&peer->mu);
    size_t n = peer->n;
    pthread_mutex_unlock(&peer->mu);
    return n;
}

static int peer_get(peer_t *peer, size_t idx, req_rec_t *out)
{
    int ok = 0;
    pthread_mutex_lock(&peer->mu);
    if (idx < peer->n) {
        *out = peer->reqs[idx];
        ok = 1;
    }
    pthread_mutex_unlock(&peer->mu);
    return ok;
}

static void test_client_batch_rejects_above_24bit(void)
{
    peer_t peer;
    memset(&peer, 0, sizeof(peer));
    pthread_mutex_init(&peer.mu, NULL);
    peer.lfd = socket(AF_INET, SOCK_STREAM, 0);
    expect(peer.lfd >= 0, "peer socket");
    if (peer.lfd < 0) {
        pthread_mutex_destroy(&peer.mu);
        return;
    }
    int one = 1;
    setsockopt(peer.lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(peer.lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(peer.lfd, 1) != 0) {
        expect(0, "peer bind/listen");
        close(peer.lfd);
        pthread_mutex_destroy(&peer.mu);
        return;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(peer.lfd, (struct sockaddr *)&addr, &alen) != 0) {
        expect(0, "peer getsockname");
        close(peer.lfd);
        pthread_mutex_destroy(&peer.mu);
        return;
    }
    pthread_t th;
    if (pthread_create(&th, NULL, peer_main, &peer) != 0) {
        expect(0, "peer thread");
        close(peer.lfd);
        pthread_mutex_destroy(&peer.mu);
        return;
    }

    slmp_cfg_t cfg;
    fill_cfg(&cfg);
    cfg.port = (int)ntohs(addr.sin_port);
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    slmp_stack_t *client = slmp_stack_create(&cfg);
    expect(client != NULL && slmp_stack_start(client) == 0, "client start");
    if (!client || !slmp_stack_connected(client)) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c >= 0) {
            connect(c, (struct sockaddr *)&addr, sizeof(addr));
            close(c);
        }
        if (client) {
            slmp_stack_destroy(client);
        }
        pthread_join(th, NULL);
        close(peer.lfd);
        pthread_mutex_destroy(&peer.mu);
        return;
    }

    /* Control: D0xFFFFFF (max 24-bit) read & write still sent and succeed. */
    uint8_t out[4] = {0};
    size_t out_len = 0;
    slmp_range_t ok_r = {.addr = {.device_code = SLMP_DEV_D,
                                  .head = 0xFFFFFFu,
                                  .unit = SLMP_ACCESS_WORD},
                         .quantity = 1};
    int rc = slmp_stack_client_batch_read(client, &ok_r, out, sizeof(out),
                                          &out_len);
    expect(rc == 0 && out_len == 2, "control D0xFFFFFF read rc=0");
    req_rec_t rec;
    expect(peer_get(&peer, 0, &rec) && rec.cmd == SLMP_CMD_BATCH_READ &&
               rec.head == 0xFFFFFFu,
           "control D0xFFFFFF read sent head=0xFFFFFF");

    uint8_t wr[4] = {0x12, 0x34, 0x56, 0x78};
    rc = slmp_stack_client_batch_write(client, &ok_r, wr, 2);
    expect(rc == 0, "control D0xFFFFFF write rc=0");
    expect(peer_get(&peer, 1, &rec) && rec.cmd == SLMP_CMD_BATCH_WRITE &&
               rec.head == 0xFFFFFFu,
           "control D0xFFFFFF write sent head=0xFFFFFF");

    size_t sent_before = peer_count(&peer);

    /* Out of 24-bit range reads/writes must fail -ERANGE and send 0 frames. */
    const struct {
        const char *name;
        uint8_t dev;
        slmp_access_unit_t unit;
        uint32_t head;
        uint16_t qty;
    } cases[] = {
        {"D0x1000005", SLMP_DEV_D, SLMP_ACCESS_WORD, 0x1000005u, 1},
        {"D0x1000000", SLMP_DEV_D, SLMP_ACCESS_WORD, 0x1000000u, 1},
        {"D0xFFFFFF00", SLMP_DEV_D, SLMP_ACCESS_WORD, 0xFFFFFF00u, 1},
        {"M0x1000005 bit", SLMP_DEV_M, SLMP_ACCESS_BIT, 0x1000005u, 1},
        {"D0xFFFFFF qty=2", SLMP_DEV_D, SLMP_ACCESS_WORD, 0xFFFFFFu, 2},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char msg[128];
        slmp_range_t bad = {.addr = {.device_code = cases[i].dev,
                                     .head = cases[i].head,
                                     .unit = cases[i].unit},
                            .quantity = cases[i].qty};
        out_len = 0;
        rc = slmp_stack_client_batch_read(client, &bad, out, sizeof(out),
                                          &out_len);
        snprintf(msg, sizeof(msg), "client_batch_read %s rc=%d want %d",
                 cases[i].name, rc, -ERANGE);
        expect(rc == -ERANGE, msg);
        snprintf(msg, sizeof(msg), "client_batch_read %s sent=0 (saw %zu)",
                 cases[i].name, peer_count(&peer) - sent_before);
        expect(peer_count(&peer) == sent_before, msg);

        rc = slmp_stack_client_batch_write(client, &bad, wr, sizeof(wr));
        snprintf(msg, sizeof(msg), "client_batch_write %s rc=%d want %d",
                 cases[i].name, rc, -ERANGE);
        expect(rc == -ERANGE, msg);
        snprintf(msg, sizeof(msg), "client_batch_write %s sent=0 (saw %zu)",
                 cases[i].name, peer_count(&peer) - sent_before);
        expect(peer_count(&peer) == sent_before, msg);
    }

    /* Socket stays connected and usable after rejected requests. */
    out_len = 0;
    rc = slmp_stack_client_batch_read(client, &ok_r, out, sizeof(out),
                                      &out_len);
    expect(rc == 0 && peer_count(&peer) == sent_before + 1,
           "follow-up valid read works on same connection");

    slmp_stack_destroy(client);
    pthread_join(th, NULL);
    close(peer.lfd);
    pthread_mutex_destroy(&peer.mu);
}

int main(void)
{
    test_encode_head_24bit_bounds();
    test_client_batch_rejects_above_24bit();
    if (g_fail) {
        fprintf(stderr, "test_slmp_t_a20261019_1: FAILED\n");
        return 1;
    }
    printf("test_slmp_t_a20261019_1: OK\n");
    return 0;
}
