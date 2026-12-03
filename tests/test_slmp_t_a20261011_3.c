/*
 * A20261011-3: a client batch read/write must talk to the PLC even when the
 * local device map cannot hold the address. The map (word devices 4096
 * words, bit devices 8192 bits) is not the PLC's device range.
 *
 *   D5001 word     — word-device head past 4096
 *   M512 word      — bit-device word-unit head past 512 storage words
 *   M8193 bit      — bit-device bit-unit head past 8192
 *
 * The peer accepts every address (end code 0000), the way a PLC with a
 * larger device range would. Before the fix the client returns -ERANGE and
 * the peer sees no 1401. A high read already returns the PLC value, but the
 * failed cache update is silent; it must be logged once.
 *
 * Server role is unchanged: a map miss is still end code C056.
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

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le24(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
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

typedef struct {
    uint16_t cmd;
    uint16_t sub;
    uint32_t head;
    uint8_t dev;
    uint16_t qty;
    uint8_t data[8];
    size_t dlen;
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
        memset(&rec, 0, sizeof(rec));
        rec.cmd = rd_le16(body + 2);
        rec.sub = rd_le16(body + 4);
        rec.head = rd_le24(body + 6);
        rec.dev = body[9];
        rec.qty = rd_le16(body + 10);
        if (body_len > 12) {
            rec.dlen = (size_t)body_len - 12u;
            if (rec.dlen > sizeof(rec.data)) {
                rec.dlen = sizeof(rec.data);
            }
            memcpy(rec.data, body + 12, rec.dlen);
        }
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
            resp[11] = (rec.head % 2u) ? 0x10 : 0x00;
            if (write_full(fd, resp, 12) != 0) {
                break;
            }
            continue;
        }
        wr_le16(resp + 7, 4);
        wr_le16(resp + 9, SLMP_END_OK);
        wr_le16(resp + 11, (uint16_t)((0x1000u + rec.head) & 0xFFFFu));
        if (write_full(fd, resp, 13) != 0) {
            break;
        }
    }
    close(fd);
    return NULL;
}

static int peer_start(peer_t *peer, uint16_t *port)
{
    memset(peer, 0, sizeof(*peer));
    pthread_mutex_init(&peer->mu, NULL);
    peer->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (peer->lfd < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(peer->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(peer->lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(peer->lfd, 1) != 0) {
        close(peer->lfd);
        peer->lfd = -1;
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(peer->lfd, (struct sockaddr *)&addr, &alen) != 0) {
        close(peer->lfd);
        peer->lfd = -1;
        return -1;
    }
    *port = ntohs(addr.sin_port);
    return 0;
}

static slmp_stack_t *make_client(uint16_t port)
{
    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_CLIENT;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    cfg.port = (int)port;
    snprintf(cfg.plc_ip, sizeof(cfg.plc_ip), "127.0.0.1");
    cfg.pc_no = 0xFF;
    cfg.dest_module_io = 0x03FF;
    cfg.monitoring_timer = 0x0010;
    cfg.timeout_ms = 4000;
    return slmp_stack_create(&cfg);
}

static size_t peer_count(peer_t *peer)
{
    pthread_mutex_lock(&peer->mu);
    size_t n = peer->n;
    pthread_mutex_unlock(&peer->mu);
    return n;
}

static int peer_get(peer_t *peer, size_t i, req_rec_t *out)
{
    int ok = 0;
    pthread_mutex_lock(&peer->mu);
    if (i < peer->n) {
        *out = peer->reqs[i];
        ok = 1;
    }
    pthread_mutex_unlock(&peer->mu);
    return ok;
}

static void expect_write_sent(peer_t *peer, size_t index, const char *name,
                              uint16_t sub, uint32_t head, uint8_t dev,
                              const uint8_t *data, size_t dlen)
{
    req_rec_t rec;
    char msg[160];
    if (!peer_get(peer, index, &rec)) {
        snprintf(msg, sizeof(msg), "%s: no 1401 (peer saw %zu requests)", name,
                 peer_count(peer));
        expect(0, msg);
        return;
    }
    int ok = rec.cmd == SLMP_CMD_BATCH_WRITE && rec.sub == sub &&
             rec.head == head && rec.dev == dev && rec.qty == 1 &&
             rec.dlen >= dlen && memcmp(rec.data, data, dlen) == 0;
    snprintf(msg, sizeof(msg),
             "%s: 1401 sub=%04X head=%u dev=%02X qty=%u data=%02X%02X", name,
             rec.sub, rec.head, rec.dev, rec.qty, rec.dlen > 0 ? rec.data[0] : 0,
             rec.dlen > 1 ? rec.data[1] : 0);
    expect(ok, msg);
}

/* Redirect stderr into a temp file for the duration of one client call. */
static int capture_begin(int *saved, FILE **tmp)
{
    *tmp = tmpfile();
    if (!*tmp) {
        return -1;
    }
    fflush(stderr);
    *saved = dup(fileno(stderr));
    if (*saved < 0) {
        fclose(*tmp);
        *tmp = NULL;
        return -1;
    }
    if (dup2(fileno(*tmp), fileno(stderr)) < 0) {
        close(*saved);
        fclose(*tmp);
        *tmp = NULL;
        return -1;
    }
    return 0;
}

static void capture_end(int saved, FILE *tmp, char *buf, size_t cap)
{
    fflush(stderr);
    if (saved >= 0) {
        dup2(saved, fileno(stderr));
        close(saved);
    }
    buf[0] = '\0';
    if (!tmp) {
        return;
    }
    rewind(tmp);
    size_t n = fread(buf, 1, cap - 1, tmp);
    buf[n] = '\0';
    fclose(tmp);
}

static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t len = strlen(needle);
    if (len == 0) {
        return 0;
    }
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += len) {
        n++;
    }
    return n;
}

static size_t build_req(uint8_t *out, uint16_t cmd, uint16_t sub, uint8_t code,
                        uint32_t head, uint16_t qty, const uint8_t *payload,
                        size_t plen)
{
    wr_le16(out, SLMP_SUBHEADER_REQ_3E);
    out[2] = 0x00;
    out[3] = 0xFF;
    wr_le16(out + 4, 0x03FF);
    out[6] = 0x00;
    wr_le16(out + 7, (uint16_t)(12u + plen));
    wr_le16(out + 9, 0x0010);
    wr_le16(out + 11, cmd);
    wr_le16(out + 13, sub);
    out[15] = (uint8_t)(head & 0xff);
    out[16] = (uint8_t)((head >> 8) & 0xff);
    out[17] = (uint8_t)((head >> 16) & 0xff);
    out[18] = code;
    wr_le16(out + 19, qty);
    if (plen && payload) {
        memcpy(out + 21, payload, plen);
    }
    return 21u + plen;
}

static uint16_t response_end(slmp_stack_t *s, const uint8_t *req, size_t n)
{
    uint8_t resp[64];
    size_t resp_len = 0;
    int rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    if (rc != 0 || resp_len < 11) {
        return 0xFFFF;
    }
    return rd_le16(resp + 9);
}

/* Server simulator still answers from the local map. */
static void test_server_map_unchanged(void)
{
    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_SERVER;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    cfg.port = 5000;
    cfg.pc_no = 0xFF;
    cfg.dest_module_io = 0x03FF;
    cfg.monitoring_timer = 0x10;
    slmp_stack_t *s = slmp_stack_create(&cfg);
    expect(s != NULL, "server create");
    if (!s) {
        return;
    }

    uint8_t word[2] = {0x34, 0x12};
    uint8_t one[2] = {0x01, 0x00}; /* LE 0x0001, bit0 of the word */
    uint8_t bit = 0x10;
    uint8_t req[32];
    size_t n = build_req(req, SLMP_CMD_BATCH_WRITE, SLMP_SUB_WORD, SLMP_DEV_D,
                         5001, 1, word, 2);
    expect(response_end(s, req, n) == SLMP_END_DEVICE, "server D5001 -> C056");

    n = build_req(req, SLMP_CMD_BATCH_WRITE, SLMP_SUB_BIT, SLMP_DEV_M, 8193, 1,
                  &bit, 1);
    expect(response_end(s, req, n) == SLMP_END_DEVICE, "server M8193 bit -> C056");

    n = build_req(req, SLMP_CMD_BATCH_WRITE, SLMP_SUB_WORD, SLMP_DEV_M, 512, 1,
                  one, 2);
    expect(response_end(s, req, n) == SLMP_END_OK, "server M512 word still accepted");
    uint8_t m512 = 0xFF;
    expect(slmp_stack_read_bits(s, SLMP_DEV_M, 512, &m512, 1) == 0 && m512 == 1,
           "server M512 word bit0 is M512");

    n = build_req(req, SLMP_CMD_BATCH_WRITE, SLMP_SUB_WORD, SLMP_DEV_D, 4095, 1,
                  word, 2);
    expect(response_end(s, req, n) == SLMP_END_OK, "server D4095 still accepted");

    /* Local-only write on a server stack still stops at the map. */
    uint8_t be[2] = {0x12, 0x34};
    slmp_range_t range;
    memset(&range, 0, sizeof(range));
    range.addr.device_code = SLMP_DEV_D;
    range.addr.head = 5001;
    range.addr.unit = SLMP_ACCESS_WORD;
    range.quantity = 1;
    int rc = slmp_stack_client_batch_write(s, &range, be, 2);
    char msg[80];
    snprintf(msg, sizeof(msg), "server-role batch_write D5001 rc=%d want %d", rc,
             -ERANGE);
    expect(rc == -ERANGE, msg);

    slmp_stack_destroy(s);
}

static void test_client_writes_outside_map(void)
{
    peer_t peer;
    uint16_t port = 0;
    expect(peer_start(&peer, &port) == 0, "peer listen");
    pthread_t th;
    expect(pthread_create(&th, NULL, peer_main, &peer) == 0, "peer thread");

    slmp_stack_t *client = make_client(port);
    expect(client != NULL && slmp_stack_start(client) == 0, "client start");
    if (!client || !slmp_stack_connected(client)) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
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

    uint8_t be[2] = {0x12, 0x34};
    uint8_t wire_word[2] = {0x34, 0x12};
    uint8_t bit = 1;
    uint8_t wire_bit[1] = {0x10};
    slmp_range_t range;
    memset(&range, 0, sizeof(range));
    range.quantity = 1;
    range.addr.unit = SLMP_ACCESS_WORD;
    range.addr.device_code = SLMP_DEV_D;

    /* Control: inside the word map, still written locally and remotely. */
    range.addr.head = 4095;
    int rc = slmp_stack_client_batch_write(client, &range, be, 2);
    char msg[120];
    snprintf(msg, sizeof(msg), "control D4095 write rc=%d want 0", rc);
    expect(rc == 0, msg);
    expect_write_sent(&peer, 0, "D4095", SLMP_SUB_WORD, 4095, SLMP_DEV_D,
                      wire_word, 2);
    uint16_t cached = 0;
    expect(slmp_stack_read_words(client, SLMP_DEV_D, 4095, &cached, 1) == 0 &&
               cached == 0x1234,
           "in-range client cache still updated");

    struct {
        const char *name;
        uint8_t dev;
        uint32_t head;
        int bit_unit;
        const uint8_t *raw;
        size_t raw_len;
        uint16_t sub;
        const uint8_t *wire;
        size_t wire_len;
    } cases[] = {
        {"D5001-word", SLMP_DEV_D, 5001, 0, be, 2, SLMP_SUB_WORD, wire_word, 2},
        {"M512-word", SLMP_DEV_M, 512, 0, be, 2, SLMP_SUB_WORD, wire_word, 2},
        {"M8193-bit", SLMP_DEV_M, 8193, 1, &bit, 1, SLMP_SUB_BIT, wire_bit, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t before = peer_count(&peer);
        range.addr.device_code = cases[i].dev;
        range.addr.head = cases[i].head;
        range.addr.unit = cases[i].bit_unit ? SLMP_ACCESS_BIT : SLMP_ACCESS_WORD;
        rc = slmp_stack_client_batch_write(client, &range, cases[i].raw,
                                           cases[i].raw_len);
        snprintf(msg, sizeof(msg), "%s write rc=%d want 0 (not -ERANGE)",
                 cases[i].name, rc);
        expect(rc == 0, msg);
        snprintf(msg, sizeof(msg), "%s sent a request (before=%zu after=%zu)",
                 cases[i].name, before, peer_count(&peer));
        expect(peer_count(&peer) == before + 1, msg);
        expect_write_sent(&peer, before, cases[i].name, cases[i].sub,
                          cases[i].head, cases[i].dev, cases[i].wire,
                          cases[i].wire_len);
    }

    /* Word-device cache is still 4096 words. The remote result was success. */
    uint16_t gone = 0xFFFF;
    rc = slmp_stack_read_words(client, SLMP_DEV_D, 5001, &gone, 1);
    snprintf(msg, sizeof(msg), "client cache D5001 rc=%d want %d", rc, -ERANGE);
    expect(rc == -ERANGE, msg);

    uint8_t mbit = 0xFF;
    rc = slmp_stack_read_bits(client, SLMP_DEV_M, 8193, &mbit, 1);
    snprintf(msg, sizeof(msg), "client cache M8193 rc=%d want %d", rc, -ERANGE);
    expect(rc == -ERANGE, msg);

    slmp_stack_destroy(client);
    pthread_join(th, NULL);
    close(peer.lfd);
    pthread_mutex_destroy(&peer.mu);
}

static void test_client_read_logs_cache_miss_once(void)
{
    peer_t peer;
    uint16_t port = 0;
    expect(peer_start(&peer, &port) == 0, "read peer listen");
    pthread_t th;
    expect(pthread_create(&th, NULL, peer_main, &peer) == 0, "read peer thread");

    slmp_stack_t *client = make_client(port);
    expect(client != NULL && slmp_stack_start(client) == 0, "read client start");
    if (!client || !slmp_stack_connected(client)) {
        if (client) {
            slmp_stack_destroy(client);
        }
        int c = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (c >= 0) {
            connect(c, (struct sockaddr *)&addr, sizeof(addr));
            close(c);
        }
        pthread_join(th, NULL);
        close(peer.lfd);
        pthread_mutex_destroy(&peer.mu);
        return;
    }

    slmp_range_t range;
    memset(&range, 0, sizeof(range));
    range.addr.device_code = SLMP_DEV_D;
    range.addr.head = 5000;
    range.addr.unit = SLMP_ACCESS_WORD;
    range.quantity = 1;

    int saved = -1;
    FILE *tmp = NULL;
    char log[4096];
    expect(capture_begin(&saved, &tmp) == 0, "capture stderr");
    uint8_t out[2] = {0, 0};
    size_t out_len = 0;
    int rc = slmp_stack_client_batch_read(client, &range, out, sizeof(out),
                                          &out_len);
    range.addr.head = 5001;
    uint8_t out2[2] = {0, 0};
    size_t out2_len = 0;
    int rc2 = slmp_stack_client_batch_read(client, &range, out2, sizeof(out2),
                                           &out2_len);
    capture_end(saved, tmp, log, sizeof(log));

    char msg[160];
    snprintf(msg, sizeof(msg), "D5000 read rc=%d len=%zu bytes=%02X%02X", rc,
             out_len, out[0], out[1]);
    /* 0x1000+5000 = 0x2388, canonical big-endian window. */
    expect(rc == 0 && out_len == 2 && out[0] == 0x23 && out[1] == 0x88, msg);
    snprintf(msg, sizeof(msg), "D5001 read rc=%d len=%zu bytes=%02X%02X", rc2,
             out2_len, out2[0], out2[1]);
    expect(rc2 == 0 && out2_len == 2 && out2[0] == 0x23 && out2[1] == 0x89, msg);

    int warns = count_substr(log, "remote result unchanged");
    snprintf(msg, sizeof(msg),
             "cache-miss warning count=%d want 1 (second miss stays quiet)",
             warns);
    expect(warns == 1, msg);

    slmp_stack_destroy(client);
    pthread_join(th, NULL);
    close(peer.lfd);
    pthread_mutex_destroy(&peer.mu);
}

int main(void)
{
    test_server_map_unchanged();
    test_client_writes_outside_map();
    test_client_read_logs_cache_miss_once();
    if (g_fail) {
        fprintf(stderr, "test_slmp_t_a20261011_3: FAILED\n");
        return 1;
    }
    printf("test_slmp_t_a20261011_3: OK\n");
    return 0;
}
