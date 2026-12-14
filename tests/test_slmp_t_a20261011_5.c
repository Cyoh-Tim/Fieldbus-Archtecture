/*
 * A20261011-5 repro: SLMP server simulator must accept bit-unit batch
 * read and write up to the Binary 3E specification limit of 7168 points
 * (SLMP_QTY_BIT_MAX).
 *
 * Before fix:
 *   - SLMP_PAYLOAD_MAX (1920) caps bit batch reads at 3840 points and rejects
 *     3841..7168 with end code 0xC051 (SLMP_END_POINTS).
 *   - SLMP_FRAME_MAX (2048) caps incoming frames at 2048 bytes, so bit batch
 *     writes of 4055..7168 points (2049..3605 bytes) close the TCP socket
 *     with no response.
 */
#include "slmp_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST_FRAME_BUF 4096u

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

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

static void wr_le24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
}

static size_t bit_wire_bytes(uint16_t qty)
{
    return ((size_t)qty + 1u) / 2u;
}

static void fill_bit_pattern(uint8_t *bits, uint16_t qty, uint32_t seed)
{
    for (uint16_t i = 0; i < qty; i++) {
        bits[i] = (uint8_t)(((uint32_t)i * 5u + seed) % 3u == 0u ? 1u : 0u);
    }
}

static void pack_nibbles(const uint8_t *bits, uint16_t qty, uint8_t *out)
{
    size_t n = bit_wire_bytes(qty);
    memset(out, 0, n);
    for (uint16_t i = 0; i < qty; i++) {
        if (bits[i]) {
            out[i / 2u] =
                (uint8_t)(out[i / 2u] | (((i % 2u) == 0u) ? 0x10u : 0x01u));
        }
    }
}

static size_t build_bit_req(uint8_t *out, size_t cap, uint16_t cmd,
                            uint8_t code, uint32_t head, uint16_t qty,
                            const uint8_t *payload, size_t plen)
{
    if (21u + plen > cap) {
        return 0;
    }
    wr_le16(out, SLMP_SUBHEADER_REQ_3E);
    out[2] = 0x00;
    out[3] = SLMP_PC_OWN_STATION;
    wr_le16(out + 4, SLMP_DEST_MODULE_CPU);
    out[6] = 0x00;
    wr_le16(out + 7, (uint16_t)(12u + plen));
    wr_le16(out + 9, 0x0010);
    wr_le16(out + 11, cmd);
    wr_le16(out + 13, SLMP_SUB_BIT);
    wr_le24(out + 15, head);
    out[18] = code;
    wr_le16(out + 19, qty);
    if (plen && payload) {
        memcpy(out + 21, payload, plen);
    }
    return 21u + plen;
}

static slmp_stack_t *make_server(int port)
{
    slmp_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = SLMP_ROLE_SERVER;
    cfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.port = port;
    cfg.pc_no = SLMP_PC_OWN_STATION;
    cfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    cfg.monitoring_timer = 0x0010;
    cfg.timeout_ms = 2000;
    cfg.max_clients = 4;
    return slmp_stack_create(&cfg);
}

static int verify_packed_bits(const char *label, const uint8_t *got,
                              size_t got_len, const uint8_t *want_bits,
                              uint16_t qty)
{
    size_t want_len = bit_wire_bytes(qty);
    if (got_len != want_len) {
        fprintf(stderr, "FAIL: %s payload len=%zu want=%zu\n", label, got_len,
                want_len);
        g_fail = 1;
        return 0;
    }
    for (uint16_t i = 0; i < qty; i++) {
        uint8_t nib = (uint8_t)(((i % 2u) == 0u) ? (got[i / 2u] >> 4)
                                                  : (got[i / 2u] & 0x0Fu));
        uint8_t b = nib ? 1u : 0u;
        if (b != want_bits[i]) {
            fprintf(stderr, "FAIL: %s bit[%u]=%u want=%u\n", label, i, b,
                    want_bits[i]);
            g_fail = 1;
            return 0;
        }
    }
    if ((qty % 2u) != 0u && (got[want_len - 1u] & 0x0Fu) != 0u) {
        fprintf(stderr, "FAIL: %s odd-point trailing nibble=0x%02X want 0\n",
                label, got[want_len - 1u] & 0x0Fu);
        g_fail = 1;
        return 0;
    }
    return 1;
}

static void test_handle_request_bit_7168(void)
{
    slmp_stack_t *s = make_server(5000);
    expect(s != NULL, "handle server create");
    if (!s) {
        return;
    }

    uint8_t req[TEST_FRAME_BUF];
    uint8_t resp[TEST_FRAME_BUF];
    uint8_t pay[TEST_FRAME_BUF];
    uint8_t bits[7169];
    uint8_t map_bits[7169];
    size_t resp_len = 0;
    uint16_t end = 0xFFFF;
    const uint8_t *data = NULL;
    size_t dlen = 0;

    /* Control: 3840 bits (1920 B payload) */
    fill_bit_pattern(bits, 3840, 1);
    expect(slmp_stack_write_bits(s, SLMP_DEV_M, 0, bits, 3840) == 0,
           "seed 3840 bits");
    size_t n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_READ, SLMP_DEV_M,
                             0, 3840, NULL, 0);
    int rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0,
           "handle read 3840");
    if (rc == 0 && end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: handle read 3840 end=0x%04X want 0x0000\n", end);
        g_fail = 1;
    } else if (rc == 0) {
        verify_packed_bits("handle read 3840", data, dlen, bits, 3840);
    }

    /* 3841 bits (1921 B payload, odd count) */
    fill_bit_pattern(bits, 3841, 2);
    expect(slmp_stack_write_bits(s, SLMP_DEV_M, 0, bits, 3841) == 0,
           "seed 3841 bits");
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_READ, SLMP_DEV_M, 0,
                      3841, NULL, 0);
    resp_len = 0;
    end = 0xFFFF;
    data = NULL;
    dlen = 0;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0,
           "handle read 3841");
    if (rc == 0 && end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: handle read 3841 end=0x%04X want 0x0000\n", end);
        g_fail = 1;
    } else if (rc == 0) {
        verify_packed_bits("handle read 3841", data, dlen, bits, 3841);
    }

    /* 7167 bits write + read (odd max-1, 3584 B payload, M7167 sentinel) */
    uint8_t zero = 0;
    expect(slmp_stack_write_bits(s, SLMP_DEV_M, 7167, &zero, 1) == 0,
           "clear M7167");
    fill_bit_pattern(bits, 7167, 3);
    pack_nibbles(bits, 7167, pay);
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_WRITE, SLMP_DEV_M, 0,
                      7167, pay, bit_wire_bytes(7167));
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0,
           "handle write 7167");
    if (rc == 0 && end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: handle write 7167 end=0x%04X want 0x0000\n", end);
        g_fail = 1;
    }
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_READ, SLMP_DEV_M, 0,
                      7167, NULL, 0);
    resp_len = 0;
    end = 0xFFFF;
    data = NULL;
    dlen = 0;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0,
           "handle read 7167");
    if (rc == 0 && end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: handle read 7167 end=0x%04X want 0x0000\n", end);
        g_fail = 1;
    } else if (rc == 0) {
        verify_packed_bits("handle read 7167", data, dlen, bits, 7167);
    }
    uint8_t m7167 = 0xFF;
    expect(slmp_stack_read_bits(s, SLMP_DEV_M, 7167, &m7167, 1) == 0 &&
               m7167 == 0,
           "write 7167 must leave M7167 unchanged");

    /* 7168 bits write (3605 B req) + read (3595 B resp) */
    fill_bit_pattern(bits, 7168, 7);
    pack_nibbles(bits, 7168, pay);
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_WRITE, SLMP_DEV_M, 0,
                      7168, pay, bit_wire_bytes(7168));
    expect(n == 3605u, "7168 bit write frame length 3605");
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0,
           "handle write 7168");
    if (rc == 0 && end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: handle write 7168 end=0x%04X want 0x0000\n", end);
        g_fail = 1;
    }
    expect(slmp_stack_read_bits(s, SLMP_DEV_M, 0, map_bits, 7168) == 0 &&
               memcmp(map_bits, bits, 7168) == 0,
           "handle write 7168 map matches");

    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_READ, SLMP_DEV_M, 0,
                      7168, NULL, 0);
    resp_len = 0;
    end = 0xFFFF;
    data = NULL;
    dlen = 0;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0,
           "handle read 7168");
    if (rc == 0 && end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: handle read 7168 end=0x%04X want 0x0000\n", end);
        g_fail = 1;
    } else if (rc == 0) {
        expect(resp_len == 3595u, "7168 bit read frame length 3595");
        verify_packed_bits("handle read 7168", data, dlen, bits, 7168);
    }

    /* Non-zero head inside 8192-bit map: head=1024 qty=7168 (end=8192) -> OK */
    fill_bit_pattern(bits, 7168, 11);
    pack_nibbles(bits, 7168, pay);
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_WRITE, SLMP_DEV_M, 1024,
                      7168, pay, bit_wire_bytes(7168));
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0 &&
               end == SLMP_END_OK,
           "handle write M1024 x7168 end=0x0000");

    /* Out of map: head=1025 qty=7168 (end=8193 > 8192) -> 0xC056 */
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_READ, SLMP_DEV_M, 1025,
                      7168, NULL, 0);
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0 &&
               end == SLMP_END_DEVICE,
           "handle read M1025 x7168 -> 0xC056");

    /* Over spec max: 7169 read & write -> 0xC051 */
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_READ, SLMP_DEV_M, 0,
                      7169, NULL, 0);
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0 &&
               end == SLMP_END_POINTS,
           "handle read 7169 -> 0xC051");

    memset(pay, 0x11, bit_wire_bytes(7169));
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_WRITE, SLMP_DEV_M, 0,
                      7169, pay, bit_wire_bytes(7169));
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0 &&
               end == SLMP_END_POINTS,
           "handle write 7169 -> 0xC051");

    /* Short payload on 7168-bit write -> 0xC061 */
    n = build_bit_req(req, sizeof(req), SLMP_CMD_BATCH_WRITE, SLMP_DEV_M, 0,
                      7168, pay, 3583u);
    resp_len = 0;
    end = 0xFFFF;
    rc = slmp_stack_handle_request(s, req, n, resp, sizeof(resp), &resp_len);
    expect(rc == 0 && slmp_decode_response(resp, resp_len, &end, &data,
                                           &dlen) == 0 &&
               end == SLMP_END_DATA_LEN,
           "handle write 7168 short payload -> 0xC061");

    slmp_stack_destroy(s);
}

typedef struct {
    slmp_stack_t *srv;
    atomic_int stop;
} srv_thr_t;

static void *srv_loop(void *arg)
{
    srv_thr_t *ctx = arg;
    while (!atomic_load(&ctx->stop)) {
        slmp_stack_poll(ctx->srv);
        usleep(1000);
    }
    return NULL;
}

static slmp_stack_t *start_loopback_server(int *port_out)
{
    for (int port = 16511; port < 16560; port++) {
        slmp_stack_t *s = make_server(port);
        if (!s) {
            return NULL;
        }
        if (slmp_stack_start(s) == 0) {
            *port_out = port;
            return s;
        }
        slmp_stack_destroy(s);
    }
    return NULL;
}

static int tcp_connect_loopback(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all_fd(int fd, const uint8_t *buf, size_t len)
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

static int recv_3e_resp(int fd, uint8_t *resp, size_t cap, size_t *out_len)
{
    size_t have = 0;
    size_t need = 9;
    while (have < need) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int pr = poll(&pfd, 1, 3000);
        if (pr <= 0) {
            return -1;
        }
        ssize_t n = recv(fd, resp + have, cap - have, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return -1;
        }
        have += (size_t)n;
        if (have >= 9) {
            uint16_t body_len = rd_le16(resp + 7);
            need = 9u + (size_t)body_len;
            if (need > cap) {
                return -1;
            }
        }
    }
    *out_len = have;
    return 0;
}

static void tcp_roundtrip_bit(int port, const char *label, uint16_t cmd,
                              uint16_t qty, const uint8_t *bits, size_t split)
{
    uint8_t req[TEST_FRAME_BUF];
    uint8_t pay[TEST_FRAME_BUF];
    uint8_t resp[TEST_FRAME_BUF];
    size_t plen = 0;
    if (cmd == SLMP_CMD_BATCH_WRITE) {
        plen = bit_wire_bytes(qty);
        pack_nibbles(bits, qty, pay);
    }
    size_t n =
        build_bit_req(req, sizeof(req), cmd, SLMP_DEV_M, 0, qty, pay, plen);
    expect(n > 0, label);
    int fd = tcp_connect_loopback(port);
    expect(fd >= 0, label);
    if (fd < 0) {
        return;
    }
    int ok = 0;
    if (split > 0 && split < n) {
        ok = (send_all_fd(fd, req, split) == 0);
        usleep(15000);
        if (ok) {
            ok = (send_all_fd(fd, req + split, n - split) == 0);
        }
    } else {
        ok = (send_all_fd(fd, req, n) == 0);
    }
    size_t resp_len = 0;
    if (!ok || recv_3e_resp(fd, resp, sizeof(resp), &resp_len) != 0) {
        fprintf(stderr, "FAIL: %s no TCP response (connection reset/EOF)\n",
                label);
        g_fail = 1;
        close(fd);
        return;
    }
    close(fd);

    uint16_t end = 0xFFFF;
    const uint8_t *data = NULL;
    size_t dlen = 0;
    if (slmp_decode_response(resp, resp_len, &end, &data, &dlen) != 0) {
        fprintf(stderr, "FAIL: %s decode failed (len=%zu)\n", label, resp_len);
        g_fail = 1;
        return;
    }
    if (end != SLMP_END_OK) {
        fprintf(stderr, "FAIL: %s end=0x%04X want=0x0000\n", label, end);
        g_fail = 1;
        return;
    }
    if (cmd == SLMP_CMD_BATCH_READ) {
        verify_packed_bits(label, data, dlen, bits, qty);
    } else {
        expect(dlen == 0, "TCP bit write response has empty data");
    }
}

static void test_tcp_loopback_bit_7168(void)
{
    int port = 0;
    slmp_stack_t *srv = start_loopback_server(&port);
    expect(srv != NULL, "TCP server start");
    if (!srv) {
        return;
    }

    srv_thr_t ctx;
    ctx.srv = srv;
    atomic_init(&ctx.stop, 0);
    pthread_t th;
    if (pthread_create(&th, NULL, srv_loop, &ctx) != 0) {
        fprintf(stderr, "FAIL: TCP server thread create\n");
        g_fail = 1;
        slmp_stack_destroy(srv);
        return;
    }

    uint8_t bits[7168];

    /* Control write: 4054 bits (2048 B frame) */
    fill_bit_pattern(bits, 4054, 1);
    tcp_roundtrip_bit(port, "tcp write 4054 (control)", SLMP_CMD_BATCH_WRITE,
                      4054, bits, 0);

    /* Defect boundary write: 4055 bits (2049 B frame) */
    fill_bit_pattern(bits, 4055, 2);
    tcp_roundtrip_bit(port, "tcp write 4055", SLMP_CMD_BATCH_WRITE, 4055, bits,
                      0);

    /* Defect max write: 7168 bits (3605 B frame) */
    fill_bit_pattern(bits, 7168, 5);
    tcp_roundtrip_bit(port, "tcp write 7168", SLMP_CMD_BATCH_WRITE, 7168, bits,
                      0);
    tcp_roundtrip_bit(port, "tcp read 7168", SLMP_CMD_BATCH_READ, 7168, bits,
                      0);

    /* Fragmented 7168-bit write (1000 B + 2605 B) + 3841-bit odd read */
    fill_bit_pattern(bits, 7168, 9);
    tcp_roundtrip_bit(port, "tcp write 7168 fragmented", SLMP_CMD_BATCH_WRITE,
                      7168, bits, 1000u);
    tcp_roundtrip_bit(port, "tcp read 3841", SLMP_CMD_BATCH_READ, 3841, bits,
                      0);
    tcp_roundtrip_bit(port, "tcp read 7168 after frag", SLMP_CMD_BATCH_READ,
                      7168, bits, 0);

    /* Frame above SLMP_FRAME_MAX (need = 4097) is dropped cleanly without
     * harming subsequent requests. */
    int bad_fd = tcp_connect_loopback(port);
    expect(bad_fd >= 0, "connect oversized frame");
    if (bad_fd >= 0) {
        uint8_t hdr[21];
        memset(hdr, 0, sizeof(hdr));
        wr_le16(hdr, SLMP_SUBHEADER_REQ_3E);
        hdr[3] = SLMP_PC_OWN_STATION;
        wr_le16(hdr + 4, SLMP_DEST_MODULE_CPU);
        wr_le16(hdr + 7, 4088u); /* 9 + 4088 = 4097 > 4096 */
        expect(send_all_fd(bad_fd, hdr, sizeof(hdr)) == 0, "send oversized hdr");
        uint8_t tmp[16];
        size_t rlen = 0;
        expect(recv_3e_resp(bad_fd, tmp, sizeof(tmp), &rlen) != 0,
               "oversized frame closed without reply");
        close(bad_fd);
    }

    /* Client API roundtrip of 7168 bits against the loopback server */
    slmp_cfg_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.role = SLMP_ROLE_CLIENT;
    ccfg.frame = SLMP_FRAME_3E_BINARY;
    snprintf(ccfg.plc_ip, sizeof(ccfg.plc_ip), "127.0.0.1");
    ccfg.port = port;
    ccfg.pc_no = SLMP_PC_OWN_STATION;
    ccfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    ccfg.monitoring_timer = 0x0010;
    ccfg.timeout_ms = 4000;

    slmp_stack_t *cli = slmp_stack_create(&ccfg);
    expect(cli != NULL && slmp_stack_start(cli) == 0, "client start");
    if (cli && slmp_stack_connected(cli)) {
        fill_bit_pattern(bits, 7168, 13);
        slmp_range_t r = {.addr = {.device_code = SLMP_DEV_M,
                                   .head = 0,
                                   .unit = SLMP_ACCESS_BIT},
                          .quantity = 7168};
        int wrc = slmp_stack_client_batch_write(cli, &r, bits, 7168);
        if (wrc != 0) {
            fprintf(stderr, "FAIL: client_batch_write 7168 rc=%d want 0\n",
                    wrc);
            g_fail = 1;
        }
        uint8_t out[7168];
        memset(out, 0, sizeof(out));
        size_t out_len = 0;
        int rrc =
            slmp_stack_client_batch_read(cli, &r, out, sizeof(out), &out_len);
        if (rrc != 0 || out_len != 7168 || memcmp(out, bits, 7168) != 0) {
            fprintf(stderr,
                    "FAIL: client_batch_read 7168 rc=%d len=%zu want 0/7168\n",
                    rrc, out_len);
            g_fail = 1;
        }
    }
    slmp_stack_destroy(cli);

    atomic_store(&ctx.stop, 1);
    pthread_join(th, NULL);
    slmp_stack_destroy(srv);
}

int main(void)
{
    test_handle_request_bit_7168();
    test_tcp_loopback_bit_7168();
    if (g_fail) {
        fprintf(stderr, "test_slmp_t_a20261011_5: FAILED\n");
        return 1;
    }
    printf("test_slmp_t_a20261011_5: OK\n");
    return 0;
}
