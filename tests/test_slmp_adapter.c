#include "slmp_adapter.h"
#include "slmp_codec.h"
#include "slmp_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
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

static uint32_t be_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void test_codec_helpers(void)
{
    uint8_t b[4] = {0x12, 0x34, 0x56, 0x78};
    slmp_wire_to_canonical(b, 4, SLMP_END_CDAB);
    expect(b[0] == 0x56 && b[1] == 0x78 && b[2] == 0x12 && b[3] == 0x34,
           "CDAB");
    expect(slmp_parse_data_type("REAL") == SLMP_DT_FLOAT32, "alias REAL");
    expect(slmp_parse_data_type("ascii") == SLMP_DT_STRING, "alias ascii");
    expect(slmp_bcd_to_u32(0x1234) == 1234, "bcd");
}

static void test_adapter_mapping(void)
{
    const char *params =
        "{\"role\":\"server\",\"ip\":\"127.0.0.1\",\"port\":15558,"
        "\"network_no\":0,\"pc_no\":255,\"frame\":\"3E\","
        "\"timeout_ms\":200,\"max_clients\":2}";
    const char *points =
        "["
        "{\"name\":\"barcode_value\",\"access\":\"read\",\"data_type\":"
        "\"string\",\"length\":6,"
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":100}}},"
        "{\"name\":\"temperature\",\"access\":\"read\",\"data_type\":\"u16\","
        "\"scale\":0.1,"
        "\"address\":{\"slmp\":{\"device\":\"D\",\"address\":\"110\","
        "\"offset\":0,\"count\":1}}},"
        "{\"name\":\"pressure\",\"access\":\"read\",\"data_type\":\"float\","
        "\"endian\":\"CDAB\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":200,"
        "\"quantity\":2}}},"
        "{\"name\":\"trigger\",\"access\":\"write\",\"data_type\":\"bool\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":0,"
        "\"unit\":\"bit\"}}},"
        "{\"name\":\"alarm_bit\",\"access\":\"write\",\"data_type\":\"bool\","
        "\"address\":{\"slmp\":{\"device\":\"D\",\"start\":300,\"bit\":3}}},"
        "{\"name\":\"hex_in\",\"access\":\"write\",\"data_type\":\"bool\","
        "\"address\":{\"slmp\":{\"device_code\":\"X\",\"start\":\"1A\","
        "\"unit\":\"bit\"}}}"
        "]";

    protocol_adapter_t *a = slmp_adapter_create();
    expect(a->init(a, params, points) == 0, "init");
    expect(a->connect(a) == 0, "connect");

    uint8_t tag[6] = {'A', 'B', 'C', '1', '2', '3'};
    point_value_t tw = {.data = tag, .len = 6};
    expect(a->write_point(a, "barcode_value", &tw) == 0, "write barcode");
    point_value_t tr = {0};
    expect(a->read_point(a, "barcode_value", &tr) == 0, "read barcode");
    expect(tr.len == 6 && memcmp(tr.data, "ABC123", 6) == 0, "barcode match");
    free(tr.data);

    float eng = 25.5f;
    uint32_t u;
    memcpy(&u, &eng, sizeof(u));
    uint8_t eng_be[4] = {(uint8_t)(u >> 24), (uint8_t)(u >> 16),
                         (uint8_t)(u >> 8), (uint8_t)u};
    point_value_t wv = {.data = eng_be, .len = 4};
    expect(a->write_point(a, "temperature", &wv) == 0, "write temp");
    point_value_t rv = {0};
    expect(a->read_point(a, "temperature", &rv) == 0, "read temp");
    float rf;
    u = be_u32(rv.data);
    memcpy(&rf, &u, sizeof(rf));
    expect(fabsf(rf - 25.5f) < 0.05f, "temp eng");
    free(rv.data);

    float f = 1.5f;
    memcpy(&u, &f, sizeof(u));
    uint8_t fb[4] = {(uint8_t)(u >> 24), (uint8_t)(u >> 16), (uint8_t)(u >> 8),
                     (uint8_t)u};
    point_value_t fw = {.data = fb, .len = 4};
    expect(a->write_point(a, "pressure", &fw) == 0, "write pressure");
    point_value_t fr = {0};
    expect(a->read_point(a, "pressure", &fr) == 0, "read pressure");
    u = be_u32(fr.data);
    float f2;
    memcpy(&f2, &u, sizeof(f2));
    expect(fabsf(f2 - 1.5f) < 0.01f, "pressure roundtrip");
    free(fr.data);

    uint8_t one = 1;
    point_value_t bw = {.data = &one, .len = 1};
    expect(a->write_point(a, "alarm_bit", &bw) == 0, "write bit-in-word");
    point_value_t br = {0};
    expect(a->read_point(a, "alarm_bit", &br) == 0, "read bit-in-word");
    expect(br.len >= 1 && br.data[0] == 1, "bit set");
    free(br.data);

    expect(a->write_point(a, "hex_in", &bw) == 0, "write X1A");
    point_value_t xr = {0};
    expect(a->read_point(a, "hex_in", &xr) == 0, "read X1A");
    expect(xr.len >= 1 && xr.data[0] == 1, "X1A set");
    free(xr.data);

    a->disconnect(a);
    a->destroy(a);
}

static void expect_init_result(const char *params, const char *points,
                               int want_ok, const char *msg)
{
    protocol_adapter_t *a = slmp_adapter_create();
    expect(a != NULL, "slmp_adapter_create");
    if (!a) {
        return;
    }
    int rc = a->init(a, params, points);
    if (want_ok) {
        if (rc != 0) {
            fprintf(stderr, "FAIL: %s init rc=%d want 0\n", msg, rc);
            g_fail = 1;
        }
    } else if (rc == 0) {
        fprintf(stderr, "FAIL: %s init succeeded (want failure)\n", msg);
        g_fail = 1;
    }
    a->destroy(a);
}

static void test_head_24bit_bounds(void)
{
    const char *client_params =
        "{\"role\":\"client\",\"plc_ip\":\"127.0.0.1\",\"port\":5000}";
    const char *server_params =
        "{\"role\":\"server\",\"ip\":\"127.0.0.1\",\"port\":0}";

    const struct {
        const char *name;
        const char *params;
        const char *points;
    } bad[] = {
        {"numeric start 16777216 (client)", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":16777216}}}]"},
        {"numeric start 16777221 (server)", server_params,
         "[{\"name\":\"p\",\"access\":\"read\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":16777221}}}]"},
        {"numeric start -1", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":-1}}}]"},
        {"numeric start 4294967296", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":4294967296}}}]"},
        {"numeric start 100.5", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":100.5}}}]"},
        {"numeric address 16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"address\":16777216}}}]"},
        {"numeric head 16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"head\":16777216}}}]"},
        {"numeric addr 16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"addr\":16777216}}}]"},
        {"numeric register 16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"register\":16777216}}}]"},
        {"numeric addr -1", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"addr\":-1}}}]"},
        {"string start 16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":\"16777216\"}}}]"},
        {"string start D16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"start\":\"D16777216\"}}}]"},
        {"string start W1000000", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"start\":\"W1000000\"}}}]"},
        {"string addr 16777216", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"addr\":\"16777216\"}}}]"},
        {"string start D-0", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":\"-0\"}}}]"},
        {"numeric start 16777215 + offset 1", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":16777215,"
         "\"offset\":1}}}]"},
        {"numeric start 0 + offset -1", client_params,
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":0,"
         "\"offset\":-1}}}]"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        expect_init_result(bad[i].params, bad[i].points, 0, bad[i].name);
    }

    /* Confirm LOG_ERROR is emitted on numeric start 16777216 rejection. */
    protocol_adapter_t *log_a = slmp_adapter_create();
    expect(log_a != NULL, "log_a create");
    if (log_a) {
        int saved = -1;
        FILE *tmp = NULL;
        char logbuf[2048];
        expect(capture_begin(&saved, &tmp) == 0, "capture stderr");
        int lrc = log_a->init(log_a, client_params, bad[0].points);
        capture_end(saved, tmp, logbuf, sizeof(logbuf));
        expect(lrc != 0 && strstr(logbuf, "[ERROR][slmp]") != NULL,
               "numeric start 16777216 logs LOG_ERROR");
        log_a->destroy(log_a);
    }

    const struct {
        const char *name;
        const char *points;
    } good[] = {
        {"numeric start 0",
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":0}}}]"},
        {"numeric start 16777215",
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":16777215}}}]"},
        {"numeric start 16777214 + offset 1",
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":16777214,"
         "\"offset\":1}}}]"},
        {"string start D16777215",
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"start\":\"D16777215\"}}}]"},
        {"string start WFFFFFF",
         "[{\"name\":\"p\",\"access\":\"write\",\"data_type\":\"uint16\","
         "\"address\":{\"slmp\":{\"start\":\"WFFFFFF\"}}}]"},
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        expect_init_result(client_params, good[i].points, 1, good[i].name);
    }
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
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

static int sock_write_full(int fd, const uint8_t *buf, size_t len)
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

static int sock_read_full(int fd, uint8_t *buf, size_t len)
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
    uint16_t sub;
    uint32_t head;
    uint8_t dev;
    uint16_t qty;
    uint8_t data[16];
    size_t dlen;
} mock_write_t;

typedef struct {
    int used;
    uint8_t dev;
    uint32_t head;
    uint16_t val;
} mock_word_t;

typedef struct {
    int lfd;
    pthread_mutex_t mu;
    mock_write_t writes[64];
    size_t nwrites;
    mock_word_t words[32];
} mock_plc_t;

static void mock_plc_set_word(mock_plc_t *plc, uint8_t dev, uint32_t head,
                              uint16_t val)
{
    pthread_mutex_lock(&plc->mu);
    for (size_t i = 0; i < sizeof(plc->words) / sizeof(plc->words[0]); i++) {
        if (plc->words[i].used && plc->words[i].dev == dev &&
            plc->words[i].head == head) {
            plc->words[i].val = val;
            pthread_mutex_unlock(&plc->mu);
            return;
        }
    }
    for (size_t i = 0; i < sizeof(plc->words) / sizeof(plc->words[0]); i++) {
        if (!plc->words[i].used) {
            plc->words[i].used = 1;
            plc->words[i].dev = dev;
            plc->words[i].head = head;
            plc->words[i].val = val;
            break;
        }
    }
    pthread_mutex_unlock(&plc->mu);
}

static uint16_t mock_plc_get_word_locked(const mock_plc_t *plc, uint8_t dev,
                                         uint32_t head)
{
    for (size_t i = 0; i < sizeof(plc->words) / sizeof(plc->words[0]); i++) {
        if (plc->words[i].used && plc->words[i].dev == dev &&
            plc->words[i].head == head) {
            return plc->words[i].val;
        }
    }
    return (uint16_t)((0x1000u + head) & 0xFFFFu);
}

static void *mock_plc_main(void *arg)
{
    mock_plc_t *plc = arg;
    int fd = accept(plc->lfd, NULL, NULL);
    if (fd < 0) {
        return NULL;
    }
    for (;;) {
        uint8_t hdr[9];
        uint8_t body[256];
        if (sock_read_full(fd, hdr, sizeof(hdr)) != 0) {
            break;
        }
        uint16_t blen = rd_le16(hdr + 7);
        if (blen < 12 || blen > sizeof(body) ||
            sock_read_full(fd, body, blen) != 0) {
            break;
        }
        uint16_t cmd = rd_le16(body + 2);
        uint16_t sub = rd_le16(body + 4);
        uint32_t head = rd_le24(body + 6);
        uint8_t dev = body[9];
        uint16_t qty = rd_le16(body + 10);

        uint8_t resp[256];
        memset(resp, 0, sizeof(resp));
        wr_le16(resp, SLMP_SUBHEADER_RES_3E);
        memcpy(resp + 2, hdr + 2, 5);

        if (cmd == SLMP_CMD_BATCH_WRITE) {
            if (head == 57005u || head == 57006u) {
                wr_le16(resp + 7, 11);
                wr_le16(resp + 9, SLMP_END_DEVICE);
                memcpy(resp + 11, hdr + 2, 5);
                memcpy(resp + 16, body + 2, 4);
                if (sock_write_full(fd, resp, 20) != 0) {
                    break;
                }
                continue;
            }
            size_t dlen = (size_t)blen - 12u;
            pthread_mutex_lock(&plc->mu);
            if (plc->nwrites < sizeof(plc->writes) / sizeof(plc->writes[0])) {
                mock_write_t *w = &plc->writes[plc->nwrites++];
                memset(w, 0, sizeof(*w));
                w->sub = sub;
                w->head = head;
                w->dev = dev;
                w->qty = qty;
                w->dlen = dlen < sizeof(w->data) ? dlen : sizeof(w->data);
                if (w->dlen > 0) {
                    memcpy(w->data, body + 12, w->dlen);
                }
            }
            if (sub == SLMP_SUB_WORD) {
                for (uint16_t i = 0; i < qty && (size_t)i * 2u + 1u < dlen;
                     i++) {
                    uint16_t v = rd_le16(body + 12 + (size_t)i * 2u);
                    size_t slot_idx = sizeof(plc->words) / sizeof(plc->words[0]);
                    for (size_t j = 0;
                         j < sizeof(plc->words) / sizeof(plc->words[0]); j++) {
                        if (plc->words[j].used && plc->words[j].dev == dev &&
                            plc->words[j].head == head + i) {
                            slot_idx = j;
                            break;
                        }
                        if (!plc->words[j].used &&
                            slot_idx ==
                                sizeof(plc->words) / sizeof(plc->words[0])) {
                            slot_idx = j;
                        }
                    }
                    if (slot_idx < sizeof(plc->words) / sizeof(plc->words[0])) {
                        plc->words[slot_idx].used = 1;
                        plc->words[slot_idx].dev = dev;
                        plc->words[slot_idx].head = head + i;
                        plc->words[slot_idx].val = v;
                    }
                }
            }
            pthread_mutex_unlock(&plc->mu);
            wr_le16(resp + 7, 2);
            wr_le16(resp + 9, SLMP_END_OK);
            if (sock_write_full(fd, resp, 11) != 0) {
                break;
            }
            continue;
        }

        if (cmd == SLMP_CMD_BATCH_READ && sub == SLMP_SUB_BIT) {
            size_t plen = ((size_t)qty + 1u) / 2u;
            if (11u + plen > sizeof(resp)) {
                break;
            }
            wr_le16(resp + 7, (uint16_t)(2u + plen));
            wr_le16(resp + 9, SLMP_END_OK);
            for (uint16_t i = 0; i < qty; i++) {
                if ((head + i) % 2u) {
                    resp[11u + i / 2u] |= (i % 2u == 0) ? 0x10u : 0x01u;
                }
            }
            if (sock_write_full(fd, resp, 11u + plen) != 0) {
                break;
            }
            continue;
        }

        if (cmd == SLMP_CMD_BATCH_READ && sub == SLMP_SUB_WORD) {
            size_t plen = (size_t)qty * 2u;
            if (11u + plen > sizeof(resp)) {
                break;
            }
            wr_le16(resp + 7, (uint16_t)(2u + plen));
            wr_le16(resp + 9, SLMP_END_OK);
            pthread_mutex_lock(&plc->mu);
            for (uint16_t i = 0; i < qty; i++) {
                uint16_t v = mock_plc_get_word_locked(plc, dev, head + i);
                wr_le16(resp + 11u + (size_t)i * 2u, v);
            }
            pthread_mutex_unlock(&plc->mu);
            if (sock_write_full(fd, resp, 11u + plen) != 0) {
                break;
            }
            continue;
        }

        wr_le16(resp + 7, 2);
        wr_le16(resp + 9, SLMP_END_CMD);
        if (sock_write_full(fd, resp, 11) != 0) {
            break;
        }
    }
    close(fd);
    return NULL;
}

static int mock_plc_start(mock_plc_t *plc, uint16_t *port)
{
    memset(plc, 0, sizeof(*plc));
    pthread_mutex_init(&plc->mu, NULL);
    plc->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (plc->lfd < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(plc->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(plc->lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(plc->lfd, 1) != 0) {
        close(plc->lfd);
        plc->lfd = -1;
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(plc->lfd, (struct sockaddr *)&addr, &alen) != 0) {
        close(plc->lfd);
        plc->lfd = -1;
        return -1;
    }
    *port = ntohs(addr.sin_port);
    return 0;
}

static void expect_client_u16(protocol_adapter_t *a, const char *name,
                              uint16_t want)
{
    point_value_t pv = {0};
    int rc = a->read_point(a, name, &pv);
    uint16_t got = 0;
    if (pv.data && pv.len >= 2) {
        got = (uint16_t)(((uint16_t)pv.data[0] << 8) | pv.data[1]);
    }
    char msg[128];
    snprintf(msg, sizeof(msg), "%s read u16 rc=%d len=%zu got=0x%04X want=0x%04X",
             name, rc, pv.data ? pv.len : 0, got, want);
    expect(rc == 0 && pv.data && pv.len >= 2 && got == want, msg);
    free(pv.data);
}

static void expect_client_u8(protocol_adapter_t *a, const char *name,
                             uint8_t want)
{
    point_value_t pv = {0};
    int rc = a->read_point(a, name, &pv);
    uint8_t got = (pv.data && pv.len >= 1) ? pv.data[0] : 0;
    char msg[128];
    snprintf(msg, sizeof(msg), "%s read u8 rc=%d len=%zu got=0x%02X want=0x%02X",
             name, rc, pv.data ? pv.len : 0, got, want);
    expect(rc == 0 && pv.data && pv.len >= 1 && got == want, msg);
    free(pv.data);
}

static void test_client_out_of_map_boundary(void)
{
    mock_plc_t plc;
    uint16_t port = 0;
    expect(mock_plc_start(&plc, &port) == 0, "mock plc listen");
    /* Seed MELSEC $MOV string "ABCD" at D5010..D5011 (low byte = earlier). */
    mock_plc_set_word(&plc, SLMP_DEV_D, 5010, 0x4241u);
    mock_plc_set_word(&plc, SLMP_DEV_D, 5011, 0x4443u);

    pthread_t th;
    expect(pthread_create(&th, NULL, mock_plc_main, &plc) == 0,
           "mock plc thread");

    char params[256];
    snprintf(params, sizeof(params),
             "{\"role\":\"client\",\"plc_ip\":\"127.0.0.1\",\"port\":%u,"
             "\"monitoring_timer\":4,\"timeout_ms\":1000,\"frame\":\"3E\"}",
             (unsigned)port);
    const char *points =
        "["
        "{\"name\":\"d_in\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":4095}}},"
        "{\"name\":\"d_out_in\",\"access\":\"read\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":4094}}},"
        "{\"name\":\"d_hi\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":5000}}},"
        "{\"name\":\"w_hi\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"W\",\"start\":\"1000\"}}},"
        "{\"name\":\"zr_hi\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"ZR\",\"start\":100000}}},"
        "{\"name\":\"m_word_hi\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":512,"
        "\"unit\":\"word\"}}},"
        "{\"name\":\"m_word_in\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":16,"
        "\"unit\":\"word\"}}},"
        "{\"name\":\"m_bit_hi\",\"access\":\"write\",\"data_type\":\"bool\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":8193,"
        "\"unit\":\"bit\"}}},"
        "{\"name\":\"m_bit_even\",\"access\":\"write\",\"data_type\":\"bool\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":8192,"
        "\"unit\":\"bit\"}}},"
        "{\"name\":\"d_bf_hi\",\"access\":\"write\",\"data_type\":\"uint8\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":5005,"
        "\"bit\":4,\"bit_count\":4}}},"
        "{\"name\":\"d_str_hi\",\"access\":\"write\",\"data_type\":\"string\","
        "\"length\":4,\"address\":{\"slmp\":{\"device_code\":\"D\","
        "\"start\":5010}}},"
        "{\"name\":\"d_out_hi\",\"access\":\"read\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":5001}}},"
        "{\"name\":\"m_word_out\",\"access\":\"read\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":512,"
        "\"unit\":\"word\"}}},"
        "{\"name\":\"m_bit_out\",\"access\":\"read\",\"data_type\":\"bool\","
        "\"address\":{\"slmp\":{\"device_code\":\"M\",\"start\":8193,"
        "\"unit\":\"bit\"}}},"
        "{\"name\":\"d_bf_rw\",\"access\":\"readwrite\",\"data_type\":\"uint8\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":5020,"
        "\"bit\":4,\"bit_count\":4}}},"
        "{\"name\":\"d_bf_word\",\"access\":\"write\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":5020}}},"
        "{\"name\":\"d_rw_hi\",\"access\":\"readwrite\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":5040}}},"
        "{\"name\":\"d_rw_err\",\"access\":\"readwrite\","
        "\"data_type\":\"uint16\",\"address\":{\"slmp\":{\"device_code\":\"D\","
        "\"start\":57005}}},"
        "{\"name\":\"d_ro_err\",\"access\":\"read\",\"data_type\":\"uint16\","
        "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":57006}}}"
        "]";

    protocol_adapter_t *a = slmp_adapter_create();
    expect(a != NULL, "client create");
    if (!a) {
        return;
    }
    expect(a->init(a, params, points) == 0, "client init");
    if (a->connect(a) != 0) {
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
        a->destroy(a);
        pthread_join(th, NULL);
        close(plc.lfd);
        pthread_mutex_destroy(&plc.mu);
        expect(0, "client connect");
        return;
    }

    a->poll_cycle(a);
    int connected = 0;
    char errbuf[128] = {0};
    expect(a->health(a, &connected, errbuf, sizeof(errbuf)) == 0 &&
               connected == 1 && errbuf[0] == '\0',
           "poll_cycle high addresses leaves health clean");

    /* Control (inside local map) and out-of-map reads */
    expect_client_u16(a, "d_in", 0x1FFFu);
    expect_client_u16(a, "d_hi", 0x2388u);
    expect_client_u16(a, "w_hi", 0x2000u);
    expect_client_u16(a, "zr_hi", (uint16_t)((0x1000u + 100000u) & 0xFFFFu));
    expect_client_u16(a, "m_word_hi", 0x1200u);
    expect_client_u16(a, "m_word_in", 0x1010u);
    expect_client_u8(a, "m_bit_hi", 1u);
    expect_client_u8(a, "m_bit_even", 0u);
    /* D5005 = 0x1000 + 5005 = 0x238D -> bits 4..7 = 0x8 */
    expect_client_u8(a, "d_bf_hi", 0x8u);

    {
        point_value_t sr = {0};
        int src = a->read_point(a, "d_str_hi", &sr);
        expect(src == 0 && sr.data && sr.len == 4 &&
                   memcmp(sr.data, "ABCD", 4) == 0,
               "out-of-map string read");
        free(sr.data);
    }

    /* Control and out-of-map writes */
    uint8_t w1234[2] = {0x12, 0x34};
    point_value_t pv_1234 = {.data = w1234, .len = 2};
    expect(a->write_point(a, "d_out_in", &pv_1234) == 0, "write D4094");
    expect_client_u16(a, "d_out_in", 0x1234u);

    expect(a->write_point(a, "d_out_hi", &pv_1234) == 0, "write D5001");
    expect_client_u16(a, "d_out_hi", 0x1234u);

    uint8_t wcafe[2] = {0xCA, 0xFE};
    point_value_t pv_cafe = {.data = wcafe, .len = 2};
    expect(a->write_point(a, "m_word_out", &pv_cafe) == 0,
           "write M512 word");

    uint8_t bit1 = 1;
    point_value_t pv_bit1 = {.data = &bit1, .len = 1};
    expect(a->write_point(a, "m_bit_out", &pv_bit1) == 0, "write M8193 bit");

    /* Out-of-map bitfield RMW: D5020 starts at 0x239C; replace nibble 4..7 -> 5 */
    expect_client_u8(a, "d_bf_rw", 0x9u);
    uint8_t nib5 = 0x5u;
    point_value_t pv_nib5 = {.data = &nib5, .len = 1};
    expect(a->write_point(a, "d_bf_rw", &pv_nib5) == 0, "write D5020 bitfield");
    expect_client_u8(a, "d_bf_rw", 0x5u);
    expect_client_u16(a, "d_bf_word", 0x235Cu);

    /* readwrite syncs remotely on every read */
    uint8_t w55aa[2] = {0x55, 0xAA};
    point_value_t pv_55aa = {.data = w55aa, .len = 2};
    expect(a->write_point(a, "d_rw_hi", &pv_55aa) == 0, "write D5040");
    expect_client_u16(a, "d_rw_hi", 0x55AAu);
    mock_plc_set_word(&plc, SLMP_DEV_D, 5040, 0x7788u);
    expect_client_u16(a, "d_rw_hi", 0x7788u);

    /* Failed write must not leave stale value in readwrite or read-only copy */
    uint8_t w9999[2] = {0x99, 0x99};
    point_value_t pv_9999 = {.data = w9999, .len = 2};
    expect(a->write_point(a, "d_rw_err", &pv_9999) != 0,
           "D57005 write returns error");
    expect_client_u16(a, "d_rw_err", (uint16_t)((0x1000u + 57005u) & 0xFFFFu));
    expect(a->write_point(a, "d_ro_err", &pv_9999) != 0,
           "D57006 write returns error");
    expect_client_u16(a, "d_ro_err", 0x0000u);

    pthread_mutex_lock(&plc.mu);
    expect(plc.nwrites == 6, "mock plc recorded 6 successful writes");
    if (plc.nwrites >= 5) {
        expect(plc.writes[0].sub == SLMP_SUB_WORD &&
                   plc.writes[0].head == 4094 &&
                   plc.writes[0].dev == SLMP_DEV_D &&
                   plc.writes[0].data[0] == 0x34 &&
                   plc.writes[0].data[1] == 0x12,
               "wire D4094");
        expect(plc.writes[1].sub == SLMP_SUB_WORD &&
                   plc.writes[1].head == 5001 &&
                   plc.writes[1].dev == SLMP_DEV_D &&
                   plc.writes[1].data[0] == 0x34 &&
                   plc.writes[1].data[1] == 0x12,
               "wire D5001");
        expect(plc.writes[2].sub == SLMP_SUB_WORD &&
                   plc.writes[2].head == 512 &&
                   plc.writes[2].dev == SLMP_DEV_M &&
                   plc.writes[2].data[0] == 0xFE &&
                   plc.writes[2].data[1] == 0xCA,
               "wire M512 word");
        expect(plc.writes[3].sub == SLMP_SUB_BIT &&
                   plc.writes[3].head == 8193 &&
                   plc.writes[3].dev == SLMP_DEV_M &&
                   plc.writes[3].data[0] == 0x10,
               "wire M8193 bit");
        expect(plc.writes[4].sub == SLMP_SUB_WORD &&
                   plc.writes[4].head == 5020 &&
                   plc.writes[4].dev == SLMP_DEV_D &&
                   plc.writes[4].data[0] == 0x5C &&
                   plc.writes[4].data[1] == 0x23,
               "wire D5020 RMW");
    }
    pthread_mutex_unlock(&plc.mu);

    a->disconnect(a);
    a->destroy(a);
    pthread_join(th, NULL);
    close(plc.lfd);
    pthread_mutex_destroy(&plc.mu);
}

static void expect_mem(const uint8_t *got, size_t glen, const uint8_t *exp,
                       size_t elen, const char *msg)
{
    int ok = got && glen == elen && (elen == 0 || memcmp(got, exp, elen) == 0);
    if (!ok) {
        fprintf(stderr, "FAIL: %s (len %zu, bytes", msg, glen);
        for (size_t i = 0; i < glen && i < 8; i++) {
            fprintf(stderr, " %02X", got ? got[i] : 0);
        }
        fprintf(stderr, ", expected len %zu, bytes", elen);
        for (size_t i = 0; i < elen && i < 8; i++) {
            fprintf(stderr, " %02X", exp[i]);
        }
        fprintf(stderr, ")\n");
        g_fail = 1;
    }
}

static void test_a20261213_6_bitfield_byte_position(void)
{
    /* --- 1. Server role --- */
    {
        const char *params =
            "{\"role\":\"server\",\"ip\":\"127.0.0.1\",\"port\":0,"
            "\"network_no\":0,\"pc_no\":255,\"frame\":\"3E\","
            "\"timeout_ms\":200,\"max_clients\":2}";
        const char *points =
            "["
            "{\"name\":\"d300_word\",\"access\":\"write\",\"data_type\":\"uint16\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"quantity\":1}}},"
            "{\"name\":\"bf_u16\",\"access\":\"write\",\"data_type\":\"uint16\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_i16\",\"access\":\"write\",\"data_type\":\"int16\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_default\",\"access\":\"write\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_u32\",\"access\":\"write\",\"data_type\":\"uint32\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_u8\",\"access\":\"write\",\"data_type\":\"uint8\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_bool\",\"access\":\"write\",\"data_type\":\"bool\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4}}}"
            "]";

        protocol_adapter_t *a = slmp_adapter_create();
        expect(a->init(a, params, points) == 0, "server init");
        expect(a->connect(a) == 0, "server connect");

        /* Seed D300 = 0x1234 */
        uint8_t seed_1234[2] = {0x12, 0x34};
        point_value_t pv_seed = {.data = seed_1234, .len = 2};
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "seed d300=0x1234");

        /* Verify D300 read */
        point_value_t pv_read = {0};
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300");
        expect_mem(pv_read.data, pv_read.len, seed_1234, 2, "d300 word is 0x1234");
        free(pv_read.data);

        /* Read bitfields: bits 4..7 of 0x1234 is 3 */
        const uint8_t exp_u16[2] = {0x00, 0x03};
        expect(a->read_point(a, "bf_u16", &pv_read) == 0, "read bf_u16");
        expect_mem(pv_read.data, pv_read.len, exp_u16, 2, "server bf_u16 read is 00 03");
        free(pv_read.data);

        expect(a->read_point(a, "bf_i16", &pv_read) == 0, "read bf_i16");
        expect_mem(pv_read.data, pv_read.len, exp_u16, 2, "server bf_i16 read is 00 03");
        free(pv_read.data);

        expect(a->read_point(a, "bf_default", &pv_read) == 0, "read bf_default");
        expect_mem(pv_read.data, pv_read.len, exp_u16, 2, "server bf_default read is 00 03");
        free(pv_read.data);

        const uint8_t exp_u32[4] = {0x00, 0x00, 0x00, 0x03};
        expect(a->read_point(a, "bf_u32", &pv_read) == 0, "read bf_u32");
        expect_mem(pv_read.data, pv_read.len, exp_u32, 4, "server bf_u32 read is 00 00 00 03");
        free(pv_read.data);

        const uint8_t exp_u8[1] = {0x03};
        expect(a->read_point(a, "bf_u8", &pv_read) == 0, "read bf_u8");
        expect_mem(pv_read.data, pv_read.len, exp_u8, 1, "server bf_u8 read is 03");
        free(pv_read.data);

        const uint8_t exp_bool[1] = {0x01};
        expect(a->read_point(a, "bf_bool", &pv_read) == 0, "read bf_bool");
        expect_mem(pv_read.data, pv_read.len, exp_bool, 1, "server bf_bool read is 01");
        free(pv_read.data);

        /* Write tests: write 5 to bitfield, check that D300 becomes 0x1254 (bits 0..3 and 8..15 unchanged) */
        const uint8_t exp_d300_1254[2] = {0x12, 0x54};

        /* bf_u16 write */
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "re-seed d300=0x1234");
        uint8_t w5_16[2] = {0x00, 0x05};
        point_value_t pv_w5_16 = {.data = w5_16, .len = 2};
        expect(a->write_point(a, "bf_u16", &pv_w5_16) == 0, "write bf_u16=5");
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300 after bf_u16 write");
        expect_mem(pv_read.data, pv_read.len, exp_d300_1254, 2, "d300 after bf_u16 write is 0x1254");
        free(pv_read.data);
        expect(a->read_point(a, "bf_u16", &pv_read) == 0, "readback bf_u16");
        expect_mem(pv_read.data, pv_read.len, w5_16, 2, "server bf_u16 readback is 00 05");
        free(pv_read.data);

        /* bf_i16 write */
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "re-seed d300=0x1234");
        expect(a->write_point(a, "bf_i16", &pv_w5_16) == 0, "write bf_i16=5");
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300 after bf_i16 write");
        expect_mem(pv_read.data, pv_read.len, exp_d300_1254, 2, "d300 after bf_i16 write is 0x1254");
        free(pv_read.data);
        expect(a->read_point(a, "bf_i16", &pv_read) == 0, "readback bf_i16");
        expect_mem(pv_read.data, pv_read.len, w5_16, 2, "server bf_i16 readback is 00 05");
        free(pv_read.data);

        /* bf_default write */
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "re-seed d300=0x1234");
        expect(a->write_point(a, "bf_default", &pv_w5_16) == 0, "write bf_default=5");
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300 after bf_default write");
        expect_mem(pv_read.data, pv_read.len, exp_d300_1254, 2, "d300 after bf_default write is 0x1254");
        free(pv_read.data);
        expect(a->read_point(a, "bf_default", &pv_read) == 0, "readback bf_default");
        expect_mem(pv_read.data, pv_read.len, w5_16, 2, "server bf_default readback is 00 05");
        free(pv_read.data);

        /* bf_u32 write */
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "re-seed d300=0x1234");
        uint8_t w5_32[4] = {0x00, 0x00, 0x00, 0x05};
        point_value_t pv_w5_32 = {.data = w5_32, .len = 4};
        expect(a->write_point(a, "bf_u32", &pv_w5_32) == 0, "write bf_u32=5");
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300 after bf_u32 write");
        expect_mem(pv_read.data, pv_read.len, exp_d300_1254, 2, "d300 after bf_u32 write is 0x1254");
        free(pv_read.data);
        expect(a->read_point(a, "bf_u32", &pv_read) == 0, "readback bf_u32");
        expect_mem(pv_read.data, pv_read.len, w5_32, 4, "server bf_u32 readback is 00 00 00 05");
        free(pv_read.data);

        /* bf_u8 write */
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "re-seed d300=0x1234");
        uint8_t w5_8[1] = {0x05};
        point_value_t pv_w5_8 = {.data = w5_8, .len = 1};
        expect(a->write_point(a, "bf_u8", &pv_w5_8) == 0, "write bf_u8=5");
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300 after bf_u8 write");
        expect_mem(pv_read.data, pv_read.len, exp_d300_1254, 2, "d300 after bf_u8 write is 0x1254");
        free(pv_read.data);
        expect(a->read_point(a, "bf_u8", &pv_read) == 0, "readback bf_u8");
        expect_mem(pv_read.data, pv_read.len, w5_8, 1, "server bf_u8 readback is 05");
        free(pv_read.data);

        /* bf_bool write 0: 0x1234 -> 0x1224 */
        expect(a->write_point(a, "d300_word", &pv_seed) == 0, "re-seed d300=0x1234");
        uint8_t w0_b[1] = {0x00};
        point_value_t pv_w0_b = {.data = w0_b, .len = 1};
        expect(a->write_point(a, "bf_bool", &pv_w0_b) == 0, "write bf_bool=0");
        expect(a->read_point(a, "d300_word", &pv_read) == 0, "read d300 after bf_bool write");
        const uint8_t exp_d300_1224[2] = {0x12, 0x24};
        expect_mem(pv_read.data, pv_read.len, exp_d300_1224, 2, "d300 after bf_bool write is 0x1224");
        free(pv_read.data);

        a->disconnect(a);
        a->destroy(a);
    }

    /* --- 2. Client role --- */
    {
        mock_plc_t plc;
        uint16_t port = 0;
        expect(mock_plc_start(&plc, &port) == 0, "client mock plc listen");
        mock_plc_set_word(&plc, SLMP_DEV_D, 300, 0x1234u);

        pthread_t th;
        expect(pthread_create(&th, NULL, mock_plc_main, &plc) == 0,
               "client mock plc thread");

        char params[256];
        snprintf(params, sizeof(params),
                 "{\"role\":\"client\",\"plc_ip\":\"127.0.0.1\",\"port\":%u,"
                 "\"monitoring_timer\":4,\"timeout_ms\":1000,\"frame\":\"3E\"}",
                 (unsigned)port);
        const char *points =
            "["
            "{\"name\":\"d300_word\",\"access\":\"readwrite\",\"data_type\":\"uint16\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"quantity\":1}}},"
            "{\"name\":\"bf_u16\",\"access\":\"readwrite\",\"data_type\":\"uint16\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_i16\",\"access\":\"readwrite\",\"data_type\":\"int16\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_default\",\"access\":\"readwrite\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_u32\",\"access\":\"readwrite\",\"data_type\":\"uint32\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_u8\",\"access\":\"readwrite\",\"data_type\":\"uint8\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4,\"bit_count\":4}}},"
            "{\"name\":\"bf_bool\",\"access\":\"readwrite\",\"data_type\":\"bool\","
            "\"address\":{\"slmp\":{\"device_code\":\"D\",\"start\":300,\"bit\":4}}}"
            "]";

        protocol_adapter_t *a = slmp_adapter_create();
        expect(a->init(a, params, points) == 0, "client init");
        expect(a->connect(a) == 0, "client connect");

        point_value_t pv_read = {0};

        /* Client reads */
        const uint8_t exp_u16[2] = {0x00, 0x03};
        expect(a->read_point(a, "bf_u16", &pv_read) == 0, "client read bf_u16");
        expect_mem(pv_read.data, pv_read.len, exp_u16, 2, "client bf_u16 read is 00 03");
        free(pv_read.data);

        expect(a->read_point(a, "bf_i16", &pv_read) == 0, "client read bf_i16");
        expect_mem(pv_read.data, pv_read.len, exp_u16, 2, "client bf_i16 read is 00 03");
        free(pv_read.data);

        expect(a->read_point(a, "bf_default", &pv_read) == 0, "client read bf_default");
        expect_mem(pv_read.data, pv_read.len, exp_u16, 2, "client bf_default read is 00 03");
        free(pv_read.data);

        const uint8_t exp_u32[4] = {0x00, 0x00, 0x00, 0x03};
        expect(a->read_point(a, "bf_u32", &pv_read) == 0, "client read bf_u32");
        expect_mem(pv_read.data, pv_read.len, exp_u32, 4, "client bf_u32 read is 00 00 00 03");
        free(pv_read.data);

        const uint8_t exp_u8[1] = {0x03};
        expect(a->read_point(a, "bf_u8", &pv_read) == 0, "client read bf_u8");
        expect_mem(pv_read.data, pv_read.len, exp_u8, 1, "client bf_u8 read is 03");
        free(pv_read.data);

        const uint8_t exp_bool[1] = {0x01};
        expect(a->read_point(a, "bf_bool", &pv_read) == 0, "client read bf_bool");
        expect_mem(pv_read.data, pv_read.len, exp_bool, 1, "client bf_bool read is 01");
        free(pv_read.data);

        /* Client writes: write 5 to bitfield */
        uint8_t w5_16[2] = {0x00, 0x05};
        point_value_t pv_w5_16 = {.data = w5_16, .len = 2};
        expect(a->write_point(a, "bf_u16", &pv_w5_16) == 0, "client write bf_u16=5");

        pthread_mutex_lock(&plc.mu);
        uint16_t plc_d300 = mock_plc_get_word_locked(&plc, SLMP_DEV_D, 300);
        pthread_mutex_unlock(&plc.mu);
        expect(plc_d300 == 0x1254u, "client mock plc D300 is 0x1254 after bf_u16 write");

        expect(a->read_point(a, "bf_u16", &pv_read) == 0, "client readback bf_u16");
        expect_mem(pv_read.data, pv_read.len, w5_16, 2, "client bf_u16 readback is 00 05");
        free(pv_read.data);

        /* Reset PLC D300 = 0x1234, write bf_u32 */
        mock_plc_set_word(&plc, SLMP_DEV_D, 300, 0x1234u);
        uint8_t w5_32[4] = {0x00, 0x00, 0x00, 0x05};
        point_value_t pv_w5_32 = {.data = w5_32, .len = 4};
        expect(a->write_point(a, "bf_u32", &pv_w5_32) == 0, "client write bf_u32=5");

        pthread_mutex_lock(&plc.mu);
        plc_d300 = mock_plc_get_word_locked(&plc, SLMP_DEV_D, 300);
        pthread_mutex_unlock(&plc.mu);
        expect(plc_d300 == 0x1254u, "client mock plc D300 is 0x1254 after bf_u32 write");

        expect(a->read_point(a, "bf_u32", &pv_read) == 0, "client readback bf_u32");
        expect_mem(pv_read.data, pv_read.len, w5_32, 4, "client bf_u32 readback is 00 00 00 05");
        free(pv_read.data);

        /* Reset PLC D300 = 0x1234, write bf_default */
        mock_plc_set_word(&plc, SLMP_DEV_D, 300, 0x1234u);
        expect(a->write_point(a, "bf_default", &pv_w5_16) == 0, "client write bf_default=5");

        pthread_mutex_lock(&plc.mu);
        plc_d300 = mock_plc_get_word_locked(&plc, SLMP_DEV_D, 300);
        pthread_mutex_unlock(&plc.mu);
        expect(plc_d300 == 0x1254u, "client mock plc D300 is 0x1254 after bf_default write");

        expect(a->read_point(a, "bf_default", &pv_read) == 0, "client readback bf_default");
        expect_mem(pv_read.data, pv_read.len, w5_16, 2, "client bf_default readback is 00 05");
        free(pv_read.data);

        a->disconnect(a);
        a->destroy(a);
        pthread_join(th, NULL);
        close(plc.lfd);
        pthread_mutex_destroy(&plc.mu);
    }
}

int main(void)
{
    test_codec_helpers();
    test_adapter_mapping();
    test_head_24bit_bounds();
    test_client_out_of_map_boundary();
    test_a20261213_6_bitfield_byte_position();
    if (g_fail) {
        fprintf(stderr, "test_slmp_adapter: FAILED\n");
        return 1;
    }
    printf("test_slmp_adapter: OK\n");
    return 0;
}
