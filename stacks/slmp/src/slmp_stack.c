#include "slmp_stack.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <time.h>

#include "logger.h"

/* Binary 3E has no request id. After a send/recv error or timeout the socket
 * is closed; the next transaction reconnects only after this backoff. */
#define SLMP_RECONNECT_BACKOFF_MIN_MS 100
#define SLMP_RECONNECT_BACKOFF_MAX_MS 2000

typedef struct {
    uint8_t code;
    int is_bit;
    uint16_t *words; /* bit devices: packed LSB-first within each word */
    uint32_t capacity; /* words, or bit-count rounded up into words storage */
    uint32_t bit_capacity;
} slmp_dev_slot_t;

typedef struct {
    int fd;
    uint32_t peer_ip;
    uint64_t last_rx_ns;
    uint8_t rx[SLMP_FRAME_MAX];
    size_t rx_len;
    uint8_t tx[SLMP_FRAME_MAX];
    size_t tx_len;
    size_t tx_off;
} slmp_client_t;

struct slmp_stack {
    slmp_cfg_t cfg;
    int sockfd; /* client: connected fd; server: listen fd */
    slmp_client_t clients[SLMP_CLIENTS_MAX];
    int connected;
    int reconnect_backoff_ms;
    uint64_t reconnect_not_before_ns;
    slmp_dev_slot_t maps[SLMP_DEV_MAP_MAX];
    int map_count;
    char last_error[128];
    int resp_timeout_ms; /* client response wait >= monitor_ms + 1000 */
    int client_cache_warned; /* one LOG_WARN per stack for a map miss */
};

typedef struct {
    const char *name;
    uint8_t code;
    int is_bit;
    int hex_addr; /* X/Y/B/W/SB/SW style hex head numbers in manuals */
} slmp_dev_info_t;

static const slmp_dev_info_t g_devices[] = {
    {"X", SLMP_DEV_X, 1, 1},     {"Y", SLMP_DEV_Y, 1, 1},
    {"M", SLMP_DEV_M, 1, 0},     {"L", SLMP_DEV_L, 1, 0},
    {"F", SLMP_DEV_F, 1, 0},     {"V", SLMP_DEV_V, 1, 0},
    {"B", SLMP_DEV_B, 1, 1},     {"D", SLMP_DEV_D, 0, 0},
    {"W", SLMP_DEV_W, 0, 1},     {"TS", SLMP_DEV_TS, 1, 0},
    {"TC", SLMP_DEV_TC, 1, 0},   {"TN", SLMP_DEV_TN, 0, 0},
    {"SS", SLMP_DEV_SS, 1, 0},   {"SC", SLMP_DEV_SC, 1, 0},
    {"SN", SLMP_DEV_SN, 0, 0},   {"CS", SLMP_DEV_CS, 1, 0},
    {"CC", SLMP_DEV_CC, 1, 0},   {"CN", SLMP_DEV_CN, 0, 0},
    {"SB", SLMP_DEV_SB, 1, 1},   {"SW", SLMP_DEV_SW, 0, 1},
    {"S", SLMP_DEV_S, 1, 0},     {"DX", SLMP_DEV_DX, 1, 1},
    {"DY", SLMP_DEV_DY, 1, 1},   {"Z", SLMP_DEV_Z, 0, 0},
    {"R", SLMP_DEV_R, 0, 0},     {"ZR", SLMP_DEV_ZR, 0, 0},
    {"SM", SLMP_DEV_SM, 1, 0},   {"SD", SLMP_DEV_SD, 0, 0},
};

static int eqi_ch(char a, char b)
{
    if (a >= 'A' && a <= 'Z') {
        a = (char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
        b = (char)(b - 'A' + 'a');
    }
    return a == b;
}

static int eqi(const char *a, const char *b)
{
    if (!a || !b) {
        return 0;
    }
    while (*a && *b) {
        if (!eqi_ch(*a, *b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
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

static void wr_le24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
}

static uint32_t rd_le24(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

int slmp_device_code_from_name(const char *name, uint8_t *code_out, int *is_bit)
{
    if (!name || !name[0] || !code_out) {
        return -EINVAL;
    }
    /* Raw numeric / 0xNN */
    if ((name[0] >= '0' && name[0] <= '9') ||
        (name[0] == '0' && (name[1] == 'x' || name[1] == 'X'))) {
        char *end = NULL;
        unsigned long v = strtoul(name, &end, 0);
        if (end == name || v > 0xFF) {
            return -EINVAL;
        }
        *code_out = (uint8_t)v;
        if (is_bit) {
            *is_bit = 0;
            for (size_t i = 0; i < sizeof(g_devices) / sizeof(g_devices[0]);
                 i++) {
                if (g_devices[i].code == (uint8_t)v) {
                    *is_bit = g_devices[i].is_bit;
                    break;
                }
            }
        }
        return 0;
    }
    for (size_t i = 0; i < sizeof(g_devices) / sizeof(g_devices[0]); i++) {
        if (eqi(name, g_devices[i].name)) {
            *code_out = g_devices[i].code;
            if (is_bit) {
                *is_bit = g_devices[i].is_bit;
            }
            return 0;
        }
    }
    return -ENOENT;
}

const char *slmp_device_name_from_code(uint8_t code)
{
    for (size_t i = 0; i < sizeof(g_devices) / sizeof(g_devices[0]); i++) {
        if (g_devices[i].code == code) {
            return g_devices[i].name;
        }
    }
    return NULL;
}

int slmp_device_is_hex_addr(uint8_t code)
{
    for (size_t i = 0; i < sizeof(g_devices) / sizeof(g_devices[0]); i++) {
        if (g_devices[i].code == code) {
            return g_devices[i].hex_addr;
        }
    }
    return 0;
}

int slmp_device_known(uint8_t code)
{
    return slmp_device_name_from_code(code) != NULL;
}

static slmp_dev_slot_t *find_slot(slmp_stack_t *s, uint8_t code)
{
    for (int i = 0; i < s->map_count; i++) {
        if (s->maps[i].code == code) {
            return &s->maps[i];
        }
    }
    return NULL;
}

int slmp_stack_map_ensure(slmp_stack_t *s, uint8_t device_code, int is_bit)
{
    if (!s) {
        return -EINVAL;
    }
    slmp_dev_slot_t *slot = find_slot(s, device_code);
    if (slot) {
        return 0;
    }
    if (s->map_count >= SLMP_DEV_MAP_MAX) {
        return -ENOSPC;
    }
    slot = &s->maps[s->map_count];
    memset(slot, 0, sizeof(*slot));
    slot->code = device_code;
    slot->is_bit = is_bit ? 1 : 0;
    if (slot->is_bit) {
        slot->bit_capacity =
            s->cfg.map_bits ? s->cfg.map_bits : SLMP_DEV_BITS_DEFAULT;
        slot->capacity = (slot->bit_capacity + 15u) / 16u;
    } else {
        slot->capacity =
            s->cfg.map_words ? s->cfg.map_words : SLMP_DEV_WORDS_DEFAULT;
        slot->bit_capacity = 0;
    }
    slot->words = calloc(slot->capacity, sizeof(uint16_t));
    if (!slot->words) {
        return -ENOMEM;
    }
    s->map_count++;
    return 0;
}

static int default_is_bit(uint8_t code)
{
    for (size_t i = 0; i < sizeof(g_devices) / sizeof(g_devices[0]); i++) {
        if (g_devices[i].code == code) {
            return g_devices[i].is_bit;
        }
    }
    return 0;
}

slmp_stack_t *slmp_stack_create(const slmp_cfg_t *cfg)
{
    if (!cfg) {
        return NULL;
    }
    if (cfg->frame != SLMP_FRAME_3E_BINARY) {
        LOG_ERROR("slmp", "현재 Binary 3E 만 지원 (frame=%d)", (int)cfg->frame);
        return NULL;
    }
    slmp_stack_t *s = calloc(1, sizeof(*s));
    if (!s) {
        return NULL;
    }
    s->cfg = *cfg;
    s->sockfd = -1;
    for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
        s->clients[i].fd = -1;
    }
    if (s->cfg.port <= 0) {
        s->cfg.port = SLMP_TCP_DEFAULT_PORT;
    }
    if (s->cfg.pc_no == 0 && cfg->pc_no == 0) {
        /* Keep 0 if explicitly set; default own-station is 0xFF when unset.
         * Callers should set pc_no; adapter defaults to 0xFF. */
    }
    if (s->cfg.dest_module_io == 0) {
        s->cfg.dest_module_io = SLMP_DEST_MODULE_CPU;
    }
    if (s->cfg.timeout_ms <= 0) {
        s->cfg.timeout_ms = 1000;
    }
    if (s->cfg.max_clients <= 0 || s->cfg.max_clients > SLMP_CLIENTS_MAX) {
        s->cfg.max_clients = 4;
    }
    if (s->cfg.idle_timeout_ms <= 0) {
        s->cfg.idle_timeout_ms = SLMP_IDLE_TIMEOUT_MS_DEFAULT;
    }
    if (s->cfg.max_conn_per_ip <= 0) {
        s->cfg.max_conn_per_ip = SLMP_MAX_CONN_PER_IP_DEFAULT;
    }
    if (s->cfg.monitoring_timer == 0) {
        s->cfg.monitoring_timer = 0x0010; /* 4s */
    }
    /* PLC monitoring timer is in 250 ms units and starts when the module
     * forwards the request, so an expiration abnormal reply arrives after
     * timer * 250 ms + RTT. Keep cfg.timeout_ms intact for connect() and
     * raise only the internal response wait to max(timeout_ms, monitor + 1000). */
    s->resp_timeout_ms = s->cfg.timeout_ms;
    if (s->cfg.role == SLMP_ROLE_CLIENT) {
        int64_t monitor_ms = (int64_t)s->cfg.monitoring_timer * 250;
        int64_t min_resp_ms = monitor_ms + 1000;
        if (min_resp_ms > INT_MAX) {
            min_resp_ms = INT_MAX;
        }
        if (s->resp_timeout_ms < (int)min_resp_ms) {
            LOG_WARN("slmp",
                     "response timeout raised from %d ms to %d ms "
                     "(monitoring timer %lld ms + 1000 ms; connect stays %d ms)",
                     s->cfg.timeout_ms, (int)min_resp_ms,
                     (long long)monitor_ms, s->cfg.timeout_ms);
            s->resp_timeout_ms = (int)min_resp_ms;
        }
    }
    /* Pre-seed common maps for server/sim convenience */
    slmp_stack_map_ensure(s, SLMP_DEV_D, 0);
    slmp_stack_map_ensure(s, SLMP_DEV_W, 0);
    slmp_stack_map_ensure(s, SLMP_DEV_R, 0);
    slmp_stack_map_ensure(s, SLMP_DEV_M, 1);
    slmp_stack_map_ensure(s, SLMP_DEV_X, 1);
    slmp_stack_map_ensure(s, SLMP_DEV_Y, 1);
    slmp_stack_map_ensure(s, SLMP_DEV_B, 1);
    return s;
}

void slmp_stack_destroy(slmp_stack_t *s)
{
    if (!s) {
        return;
    }
    slmp_stack_stop(s);
    for (int i = 0; i < s->map_count; i++) {
        free(s->maps[i].words);
    }
    free(s);
}

const slmp_cfg_t *slmp_stack_cfg(const slmp_stack_t *s)
{
    return s ? &s->cfg : NULL;
}

int slmp_stack_connected(const slmp_stack_t *s)
{
    return s ? s->connected : 0;
}

/* Bit devices are packed 16 points per storage word, LSB = the lowest number.
 * A word-unit head on the server simulator is that bit number: M16 is
 * M16..M31, and bit0 of the returned word is M16 (slmp.md 4.5, 8.6). The
 * span is head .. head+16*quantity-1, so a head that is not a multiple of
 * 16 straddles two storage words. The client cache still stores that head
 * as a word slot (appendix D-5). Client batch read/write still tries the
 * cache, but a map miss does not change the remote result (A20261011-3). */
static int server_bit_word_span(const slmp_dev_slot_t *slot, uint32_t head,
                                uint16_t quantity)
{
    uint64_t end = (uint64_t)head + (uint64_t)quantity * 16u;
    if (end > (uint64_t)slot->bit_capacity) {
        return -ERANGE;
    }
    return 0;
}

static uint16_t load_bit_word(const uint16_t *words, uint32_t bit)
{
    uint32_t wi = bit >> 4;
    unsigned sh = bit & 15u;
    if (sh == 0) {
        return words[wi];
    }
    uint32_t lo = (uint32_t)words[wi] >> sh;
    uint32_t hi = (uint32_t)words[wi + 1u] & ((1u << sh) - 1u);
    return (uint16_t)(lo | (hi << (16u - sh)));
}

static void store_bit_word(uint16_t *words, uint32_t bit, uint16_t value)
{
    uint32_t wi = bit >> 4;
    unsigned sh = bit & 15u;
    if (sh == 0) {
        words[wi] = value;
        return;
    }
    uint32_t lo_keep = (1u << sh) - 1u;
    words[wi] = (uint16_t)((words[wi] & lo_keep) | ((uint32_t)value << sh));
    uint32_t hi_mask = (1u << sh) - 1u;
    uint32_t hi_src = (uint32_t)value >> (16u - sh);
    words[wi + 1u] =
        (uint16_t)((words[wi + 1u] & (uint16_t)~hi_mask) | hi_src);
}

static int use_bit_number_head(const slmp_stack_t *s, const slmp_dev_slot_t *slot)
{
    return slot->is_bit && s->cfg.role == SLMP_ROLE_SERVER;
}

int slmp_stack_read_words(slmp_stack_t *s, uint8_t device_code, uint32_t head,
                          uint16_t *dst, uint16_t quantity)
{
    if (!s || !dst || quantity == 0) {
        return -EINVAL;
    }
    if (slmp_stack_map_ensure(s, device_code, default_is_bit(device_code)) !=
        0) {
        return -ENOMEM;
    }
    slmp_dev_slot_t *slot = find_slot(s, device_code);
    if (!slot) {
        return -ENOENT;
    }
    if (use_bit_number_head(s, slot)) {
        int rc = server_bit_word_span(slot, head, quantity);
        if (rc != 0) {
            return rc;
        }
        for (uint16_t i = 0; i < quantity; i++) {
            dst[i] = load_bit_word(slot->words, head + (uint32_t)i * 16u);
        }
        return 0;
    }
    if (head + quantity > slot->capacity) {
        return -ERANGE;
    }
    memcpy(dst, slot->words + head, quantity * sizeof(uint16_t));
    return 0;
}

int slmp_stack_write_words(slmp_stack_t *s, uint8_t device_code, uint32_t head,
                           const uint16_t *src, uint16_t quantity)
{
    if (!s || !src || quantity == 0) {
        return -EINVAL;
    }
    if (slmp_stack_map_ensure(s, device_code, default_is_bit(device_code)) !=
        0) {
        return -ENOMEM;
    }
    slmp_dev_slot_t *slot = find_slot(s, device_code);
    if (!slot) {
        return -ENOENT;
    }
    if (use_bit_number_head(s, slot)) {
        int rc = server_bit_word_span(slot, head, quantity);
        if (rc != 0) {
            return rc;
        }
        for (uint16_t i = 0; i < quantity; i++) {
            store_bit_word(slot->words, head + (uint32_t)i * 16u, src[i]);
        }
        return 0;
    }
    if (head + quantity > slot->capacity) {
        return -ERANGE;
    }
    memcpy(slot->words + head, src, quantity * sizeof(uint16_t));
    return 0;
}

int slmp_stack_read_bits(slmp_stack_t *s, uint8_t device_code, uint32_t head,
                         uint8_t *dst, uint16_t quantity)
{
    if (!s || !dst || quantity == 0) {
        return -EINVAL;
    }
    if (slmp_stack_map_ensure(s, device_code, 1) != 0) {
        return -ENOMEM;
    }
    slmp_dev_slot_t *slot = find_slot(s, device_code);
    if (!slot) {
        return -ENOENT;
    }
    uint32_t lim = slot->is_bit ? slot->bit_capacity : slot->capacity * 16u;
    if (head + quantity > lim) {
        return -ERANGE;
    }
    for (uint16_t i = 0; i < quantity; i++) {
        uint32_t bit = head + i;
        uint16_t w = slot->words[bit / 16u];
        dst[i] = (uint8_t)((w >> (bit % 16u)) & 1u);
    }
    return 0;
}

int slmp_stack_write_bits(slmp_stack_t *s, uint8_t device_code, uint32_t head,
                          const uint8_t *src, uint16_t quantity)
{
    if (!s || !src || quantity == 0) {
        return -EINVAL;
    }
    if (slmp_stack_map_ensure(s, device_code, 1) != 0) {
        return -ENOMEM;
    }
    slmp_dev_slot_t *slot = find_slot(s, device_code);
    if (!slot) {
        return -ENOENT;
    }
    uint32_t lim = slot->is_bit ? slot->bit_capacity : slot->capacity * 16u;
    if (head + quantity > lim) {
        return -ERANGE;
    }
    for (uint16_t i = 0; i < quantity; i++) {
        uint32_t bit = head + i;
        uint32_t wi = bit / 16u;
        uint16_t mask = (uint16_t)(1u << (bit % 16u));
        if (src[i]) {
            slot->words[wi] = (uint16_t)(slot->words[wi] | mask);
        } else {
            slot->words[wi] = (uint16_t)(slot->words[wi] & (uint16_t)~mask);
        }
    }
    return 0;
}

int slmp_stack_read_bytes(slmp_stack_t *s, uint8_t device_code, uint32_t head,
                          uint8_t *dst, size_t len)
{
    if (!dst || len == 0) {
        return -EINVAL;
    }
    uint16_t nwords = (uint16_t)((len + 1) / 2);
    uint16_t *tmp = calloc(nwords, sizeof(uint16_t));
    if (!tmp) {
        return -ENOMEM;
    }
    int rc = slmp_stack_read_words(s, device_code, head, tmp, nwords);
    if (rc == 0) {
        for (uint16_t i = 0; i < nwords; i++) {
            size_t o = (size_t)i * 2u;
            if (o < len) {
                dst[o] = (uint8_t)(tmp[i] >> 8); /* canonical BE window */
            }
            if (o + 1 < len) {
                dst[o + 1] = (uint8_t)(tmp[i] & 0xff);
            }
        }
    }
    free(tmp);
    return rc;
}

int slmp_stack_write_bytes(slmp_stack_t *s, uint8_t device_code, uint32_t head,
                           const uint8_t *src, size_t len)
{
    if (!src || len == 0) {
        return -EINVAL;
    }
    uint16_t nwords = (uint16_t)((len + 1) / 2);
    uint16_t *tmp = calloc(nwords, sizeof(uint16_t));
    if (!tmp) {
        return -ENOMEM;
    }
    for (uint16_t i = 0; i < nwords; i++) {
        size_t o = (size_t)i * 2u;
        uint8_t hi = o < len ? src[o] : 0;
        uint8_t lo = (o + 1 < len) ? src[o + 1] : 0;
        tmp[i] = (uint16_t)(((uint16_t)hi << 8) | lo);
    }
    int rc = slmp_stack_write_words(s, device_code, head, tmp, nwords);
    free(tmp);
    return rc;
}

static int encode_subheader(const slmp_cfg_t *cfg, uint16_t data_len,
                            uint8_t *out, size_t out_cap)
{
    if (out_cap < 11) {
        return -ENOSPC;
    }
    wr_le16(out, SLMP_SUBHEADER_REQ_3E);
    out[2] = cfg->network_no;
    out[3] = cfg->pc_no;
    wr_le16(out + 4, cfg->dest_module_io);
    out[6] = cfg->dest_multidrop;
    wr_le16(out + 7, data_len);
    return 11;
}

static int check_3e_head_range(const slmp_range_t *range)
{
    if (range->addr.head > 0xFFFFFFu) {
        return -ERANGE;
    }
    if (range->quantity > 0 &&
        (uint64_t)range->addr.head + (uint64_t)range->quantity - 1ull >
            0xFFFFFFull) {
        return -ERANGE;
    }
    return 0;
}

int slmp_encode_batch_read(const slmp_cfg_t *cfg, const slmp_range_t *range,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!cfg || !range || !out || !out_len) {
        return -EINVAL;
    }
    int rrc = check_3e_head_range(range);
    if (rrc != 0) {
        return rrc;
    }
    /* monitoring(2)+cmd(2)+sub(2)+dev(4)+qty(2) = 12 */
    const uint16_t data_len = 12;
    if (out_cap < (size_t)9 + (size_t)data_len) {
        return -ENOSPC;
    }
    encode_subheader(cfg, data_len, out, out_cap);
    wr_le16(out + 9, cfg->monitoring_timer);
    wr_le16(out + 11, SLMP_CMD_BATCH_READ);
    wr_le16(out + 13, range->addr.unit == SLMP_ACCESS_BIT ? SLMP_SUB_BIT
                                                          : SLMP_SUB_WORD);
    wr_le24(out + 15, range->addr.head);
    out[18] = range->addr.device_code;
    wr_le16(out + 19, range->quantity);
    *out_len = 21;
    return 0;
}

/* Binary 3E bit-unit data (subcommand 0001): one point per nibble, two points
 * per byte. The earlier point is the high nibble (bits 4..7); the next point
 * is the low nibble (bits 0..3). ON = 1, OFF = 0. An odd count pads the last
 * low nibble with 0, so the wire length is ceil(points / 2).
 *
 * Caller buffers (encode raw, client batch raw, read_bits/write_bits) stay
 * one byte per point, 0 or 1. Only the on-wire frame is nibble-packed. */
static size_t bit_wire_len(uint16_t quantity)
{
    return ((size_t)quantity + 1u) / 2u;
}

static void pack_bit_nibbles(const uint8_t *points, uint16_t quantity,
                             uint8_t *wire)
{
    size_t n = bit_wire_len(quantity);
    memset(wire, 0, n);
    for (uint16_t i = 0; i < quantity; i++) {
        if (!points[i]) {
            continue;
        }
        wire[i / 2u] =
            (uint8_t)(wire[i / 2u] | (((i % 2u) == 0) ? 0x10 : 0x01));
    }
}

static void unpack_bit_nibbles(const uint8_t *wire, uint16_t quantity,
                               uint8_t *points)
{
    for (uint16_t i = 0; i < quantity; i++) {
        unsigned nib = ((i % 2u) == 0) ? (unsigned)(wire[i / 2u] >> 4)
                                       : (unsigned)(wire[i / 2u] & 0x0fu);
        points[i] = nib ? 1u : 0u;
    }
}

int slmp_encode_batch_write(const slmp_cfg_t *cfg, const slmp_range_t *range,
                            const uint8_t *raw, size_t raw_len, uint8_t *out,
                            size_t out_cap, size_t *out_len)
{
    if (!cfg || !range || !out || !out_len) {
        return -EINVAL;
    }
    int bit = range->addr.unit == SLMP_ACCESS_BIT;
    /* Bit raw is 1 byte/point. Word raw is canonical BE, 2 bytes/word. */
    size_t api_len = bit ? (size_t)range->quantity
                         : (size_t)range->quantity * 2u;
    size_t wire_len = bit ? bit_wire_len(range->quantity) : api_len;
    if (raw_len < api_len || (api_len > 0 && !raw)) {
        return -EINVAL;
    }
    int rrc = check_3e_head_range(range);
    if (rrc != 0) {
        return rrc;
    }
    if (wire_len > (size_t)UINT16_MAX - 12u) {
        return -ENOSPC;
    }
    uint16_t data_len = (uint16_t)(12 + wire_len);
    if (out_cap < (size_t)9 + data_len) {
        return -ENOSPC;
    }
    encode_subheader(cfg, data_len, out, out_cap);
    wr_le16(out + 9, cfg->monitoring_timer);
    wr_le16(out + 11, SLMP_CMD_BATCH_WRITE);
    wr_le16(out + 13, bit ? SLMP_SUB_BIT : SLMP_SUB_WORD);
    wr_le24(out + 15, range->addr.head);
    out[18] = range->addr.device_code;
    wr_le16(out + 19, range->quantity);
    if (bit) {
        if (wire_len > 0) {
            pack_bit_nibbles(raw, range->quantity, out + 21);
        }
    } else {
        /* raw is canonical BE bytes from adapter; convert to SLMP LE words */
        for (uint16_t i = 0; i < range->quantity; i++) {
            uint8_t hi = raw[i * 2u];
            uint8_t lo = raw[i * 2u + 1u];
            out[21 + i * 2u] = lo;
            out[21 + i * 2u + 1u] = hi;
        }
    }
    *out_len = 21 + wire_len;
    return 0;
}

int slmp_decode_response(const uint8_t *frame, size_t frame_len,
                         uint16_t *end_code, const uint8_t **data,
                         size_t *data_len)
{
    if (!frame || frame_len < 11 || !end_code) {
        return -EINVAL;
    }
    if (rd_le16(frame) != SLMP_SUBHEADER_RES_3E) {
        return -EBADMSG;
    }
    uint16_t resp_len = rd_le16(frame + 7);
    if (frame_len < (size_t)9 + resp_len) {
        return -EBADMSG;
    }
    if (resp_len < 2) {
        return -EBADMSG;
    }
    *end_code = rd_le16(frame + 9);
    if (data && data_len) {
        if (resp_len > 2) {
            *data = frame + 11;
            *data_len = (size_t)resp_len - 2u;
        } else {
            *data = NULL;
            *data_len = 0;
        }
    }
    return 0;
}

static int set_nonblock(int fd, int on)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if (on) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    return fcntl(fd, F_SETFL, flags);
}

static uint64_t slmp_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int wait_fd(int fd, int write, int timeout_ms)
{
    struct pollfd pfd = {.fd = fd, .events = write ? POLLOUT : POLLIN};
    int rc = poll(&pfd, 1, timeout_ms);
    if (rc <= 0) {
        return rc == 0 ? -ETIMEDOUT : -errno;
    }
    return 0;
}

static int send_all(int fd, const uint8_t *buf, size_t len, int timeout_ms)
{
    size_t off = 0;
    while (off < len) {
        int w = wait_fd(fd, 1, timeout_ms);
        if (w != 0) {
            return w;
        }
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            return -errno;
        }
        off += (size_t)n;
    }
    return 0;
}

static int recv_exact(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    size_t off = 0;
    while (off < len) {
        int w = wait_fd(fd, 0, timeout_ms);
        if (w != 0) {
            return w;
        }
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n == 0) {
            return -ECONNRESET;
        }
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            return -errno;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Returns the delay just armed. The stored backoff doubles up to the cap. */
static int client_arm_backoff(slmp_stack_t *s)
{
    int wait_ms = s->reconnect_backoff_ms;
    if (wait_ms < SLMP_RECONNECT_BACKOFF_MIN_MS) {
        wait_ms = SLMP_RECONNECT_BACKOFF_MIN_MS;
    }
    if (wait_ms > SLMP_RECONNECT_BACKOFF_MAX_MS) {
        wait_ms = SLMP_RECONNECT_BACKOFF_MAX_MS;
    }
    s->reconnect_not_before_ns =
        slmp_now_ns() + (uint64_t)wait_ms * 1000000ull;
    int next = wait_ms * 2;
    if (next > SLMP_RECONNECT_BACKOFF_MAX_MS) {
        next = SLMP_RECONNECT_BACKOFF_MAX_MS;
    }
    s->reconnect_backoff_ms = next;
    return wait_ms;
}

static void client_drop(slmp_stack_t *s, int err)
{
    if (s->sockfd >= 0) {
        close(s->sockfd);
        s->sockfd = -1;
    }
    s->connected = 0;
    int wait_ms = client_arm_backoff(s);
    LOG_WARN("slmp",
             "closed client socket after error %d; reconnect in %d ms", err,
             wait_ms);
}

static void client_note_success(slmp_stack_t *s)
{
    s->reconnect_backoff_ms = SLMP_RECONNECT_BACKOFF_MIN_MS;
    s->reconnect_not_before_ns = 0;
}

static int tcp_connect_client(slmp_stack_t *s);

static int client_ensure_connected(slmp_stack_t *s)
{
    if (s->cfg.role != SLMP_ROLE_CLIENT) {
        return s->sockfd >= 0 ? 0 : -ENOTCONN;
    }
    if (s->sockfd >= 0 && s->connected) {
        return 0;
    }
    if (s->sockfd >= 0) {
        close(s->sockfd);
        s->sockfd = -1;
        s->connected = 0;
    }
    uint64_t now = slmp_now_ns();
    if (s->reconnect_not_before_ns != 0 && now < s->reconnect_not_before_ns) {
        return -EAGAIN;
    }
    int rc = tcp_connect_client(s);
    if (rc != 0) {
        int wait_ms = client_arm_backoff(s);
        LOG_WARN("slmp", "reconnect %s:%d failed (%d); retry in %d ms",
                 s->cfg.plc_ip, s->cfg.port, rc, wait_ms);
        return rc;
    }
    LOG_INFO("slmp", "connected to %s:%d", s->cfg.plc_ip, s->cfg.port);
    return 0;
}

static int client_transact(slmp_stack_t *s, const uint8_t *req, size_t req_len,
                           uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    if (!s) {
        return -ENOTCONN;
    }
    int rc = client_ensure_connected(s);
    if (rc != 0) {
        return rc;
    }
    rc = send_all(s->sockfd, req, req_len, s->cfg.timeout_ms);
    if (rc != 0) {
        client_drop(s, rc);
        return rc;
    }
    uint8_t hdr[9];
    rc = recv_exact(s->sockfd, hdr, sizeof(hdr), s->resp_timeout_ms);
    if (rc != 0) {
        client_drop(s, rc);
        return rc;
    }
    if (rd_le16(hdr) != SLMP_SUBHEADER_RES_3E) {
        client_drop(s, -EBADMSG);
        return -EBADMSG;
    }
    uint16_t data_len = rd_le16(hdr + 7);
    size_t total = 9u + (size_t)data_len;
    if (total > resp_cap) {
        /* Header is consumed; the body is still on the socket. Closing is
         * the only way to avoid feeding those bytes to the next request. */
        client_drop(s, -ENOSPC);
        return -ENOSPC;
    }
    memcpy(resp, hdr, 9);
    if (data_len > 0) {
        rc = recv_exact(s->sockfd, resp + 9, data_len, s->resp_timeout_ms);
        if (rc != 0) {
            client_drop(s, rc);
            return rc;
        }
    }
    *resp_len = total;
    client_note_success(s);
    return 0;
}

/* The local map is a simulator/cache limit, not the PLC device range.
 * Log the first miss on this stack and leave the caller's result alone. */
static void warn_client_cache(slmp_stack_t *s, const char *op, int err,
                              const slmp_range_t *range)
{
    if (s->client_cache_warned) {
        return;
    }
    s->client_cache_warned = 1;
    LOG_WARN("slmp",
             "client %s cache update failed (%d) dev=0x%02X head=%u qty=%u; "
             "remote result unchanged",
             op, err, range->addr.device_code, range->addr.head,
             range->quantity);
}

static void wire_words_to_be(const uint8_t *le_words, uint16_t quantity,
                             uint8_t *be_out)
{
    for (uint16_t i = 0; i < quantity; i++) {
        uint16_t w = rd_le16(le_words + i * 2u);
        be_out[i * 2u] = (uint8_t)(w >> 8);
        be_out[i * 2u + 1u] = (uint8_t)(w & 0xff);
    }
}

int slmp_stack_client_batch_read(slmp_stack_t *s, const slmp_range_t *range,
                                 uint8_t *raw_out, size_t raw_cap,
                                 size_t *raw_len)
{
    if (!s || !range || !raw_out || !raw_len) {
        return -EINVAL;
    }
    if (s->cfg.role != SLMP_ROLE_CLIENT) {
        /* Local-only read from map */
        if (range->addr.unit == SLMP_ACCESS_BIT) {
            if (raw_cap < range->quantity) {
                return -ENOSPC;
            }
            int rc = slmp_stack_read_bits(s, range->addr.device_code,
                                          range->addr.head, raw_out,
                                          range->quantity);
            if (rc == 0) {
                *raw_len = range->quantity;
            }
            return rc;
        }
        size_t need = (size_t)range->quantity * 2u;
        if (raw_cap < need) {
            return -ENOSPC;
        }
        int rc = slmp_stack_read_bytes(s, range->addr.device_code,
                                       range->addr.head, raw_out, need);
        if (rc == 0) {
            *raw_len = need;
        }
        return rc;
    }

    uint8_t req[64];
    size_t req_len = 0;
    int rc = slmp_encode_batch_read(&s->cfg, range, req, sizeof(req), &req_len);
    if (rc != 0) {
        return rc;
    }
    uint8_t resp[SLMP_FRAME_MAX];
    size_t resp_len = 0;
    rc = client_transact(s, req, req_len, resp, sizeof(resp), &resp_len);
    if (rc != 0) {
        snprintf(s->last_error, sizeof(s->last_error), "batch_read io %d", rc);
        return rc;
    }
    uint16_t end = 0;
    const uint8_t *data = NULL;
    size_t dlen = 0;
    rc = slmp_decode_response(resp, resp_len, &end, &data, &dlen);
    if (rc != 0) {
        return rc;
    }
    if (end != SLMP_END_OK) {
        snprintf(s->last_error, sizeof(s->last_error), "end_code=0x%04X", end);
        LOG_WARN("slmp", "batch_read end_code=0x%04X", end);
        return -EIO;
    }
    if (range->addr.unit == SLMP_ACCESS_BIT) {
        size_t wire = bit_wire_len(range->quantity);
        if (dlen < wire || raw_cap < range->quantity) {
            return -ENOSPC;
        }
        if (range->quantity > 0) {
            if (!data) {
                return -EIO;
            }
            unpack_bit_nibbles(data, range->quantity, raw_out);
        }
        *raw_len = range->quantity;
        int cache_rc = slmp_stack_write_bits(s, range->addr.device_code,
                                             range->addr.head, raw_out,
                                             range->quantity);
        if (cache_rc != 0) {
            warn_client_cache(s, "batch_read", cache_rc, range);
        }
        return 0;
    }
    size_t need = (size_t)range->quantity * 2u;
    if (dlen < need || raw_cap < need) {
        return -ENOSPC;
    }
    if (need > 0) {
        if (!data) {
            return -EIO;
        }
        wire_words_to_be(data, range->quantity, raw_out);
    }
    *raw_len = need;
    int cache_rc = slmp_stack_write_bytes(s, range->addr.device_code,
                                          range->addr.head, raw_out, need);
    if (cache_rc != 0) {
        warn_client_cache(s, "batch_read", cache_rc, range);
    }
    return 0;
}

int slmp_stack_client_batch_write(slmp_stack_t *s, const slmp_range_t *range,
                                  const uint8_t *raw, size_t raw_len)
{
    if (!s || !range || !raw) {
        return -EINVAL;
    }
    if (s->cfg.role != SLMP_ROLE_CLIENT) {
        /* A server stack has no remote peer: the cache result is the
         * result. */
        if (range->addr.unit == SLMP_ACCESS_BIT) {
            return slmp_stack_write_bits(s, range->addr.device_code,
                                         range->addr.head, raw,
                                         range->quantity);
        }
        size_t need = (size_t)range->quantity * 2u;
        if (raw_len < need) {
            return -EINVAL;
        }
        return slmp_stack_write_bytes(s, range->addr.device_code,
                                      range->addr.head, raw, need);
    }

    if (range->quantity == 0) {
        return -EINVAL;
    }
    uint8_t req[SLMP_FRAME_MAX];
    size_t req_len = 0;
    int rc = slmp_encode_batch_write(&s->cfg, range, raw, raw_len, req,
                                     sizeof(req), &req_len);
    if (rc != 0) {
        return rc;
    }

    /* Update the local cache when it can hold the address. A client still
     * sends the remote request when the cache cannot (A20261011-3). */
    int cache_rc;
    if (range->addr.unit == SLMP_ACCESS_BIT) {
        cache_rc = slmp_stack_write_bits(s, range->addr.device_code,
                                         range->addr.head, raw,
                                         range->quantity);
    } else {
        size_t need = (size_t)range->quantity * 2u;
        cache_rc = slmp_stack_write_bytes(s, range->addr.device_code,
                                          range->addr.head, raw, need);
    }
    if (cache_rc != 0) {
        warn_client_cache(s, "batch_write", cache_rc, range);
    }
    uint8_t resp[64];
    size_t resp_len = 0;
    rc = client_transact(s, req, req_len, resp, sizeof(resp), &resp_len);
    if (rc != 0) {
        snprintf(s->last_error, sizeof(s->last_error), "batch_write io %d", rc);
        return rc;
    }
    uint16_t end = 0;
    rc = slmp_decode_response(resp, resp_len, &end, NULL, NULL);
    if (rc != 0) {
        return rc;
    }
    if (end != SLMP_END_OK) {
        snprintf(s->last_error, sizeof(s->last_error), "end_code=0x%04X", end);
        LOG_WARN("slmp", "batch_write end_code=0x%04X", end);
        return -EIO;
    }
    return 0;
}

/* Abnormal 3E response error information (slmp.md 5.9, 9 bytes):
 * network, PC, request-destination I/O, multidrop, command, subcommand.
 * The 5.9 / B-7s example copies the request route and the request
 * command/subcommand. req is a parsed 3E request (handle_request
 * requires 21 bytes, so offsets 2..6 and 11..14 are present). */
static void fill_error_info(const uint8_t *req, uint8_t *dst)
{
    memcpy(dst, req + 2, 5);
    memcpy(dst + 5, req + 11, 4);
}

static int build_response(const uint8_t *req, uint16_t end_code,
                          const uint8_t *payload, size_t payload_len,
                          uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    int abnormal = (end_code != SLMP_END_OK);
    size_t tail = abnormal ? 9u : payload_len;
    uint16_t data_len = (uint16_t)(2u + tail);
    size_t total = 9u + data_len;
    if (total > resp_cap) {
        return -ENOSPC;
    }
    wr_le16(resp, SLMP_SUBHEADER_RES_3E);
    resp[2] = req[2];
    resp[3] = req[3];
    resp[4] = req[4];
    resp[5] = req[5];
    resp[6] = req[6];
    wr_le16(resp + 7, data_len);
    wr_le16(resp + 9, end_code);
    if (abnormal) {
        fill_error_info(req, resp + 11);
    } else if (payload_len && payload) {
        memcpy(resp + 11, payload, payload_len);
    }
    *resp_len = total;
    return 0;
}

int slmp_stack_handle_request(slmp_stack_t *s, const uint8_t *req,
                              size_t req_len, uint8_t *resp, size_t resp_cap,
                              size_t *resp_len)
{
    if (!s || !req || !resp || !resp_len || req_len < 21) {
        return -EINVAL;
    }
    if (rd_le16(req) != SLMP_SUBHEADER_REQ_3E) {
        return -EBADMSG;
    }
    uint16_t cmd = rd_le16(req + 11);
    uint16_t sub = rd_le16(req + 13);
    uint32_t head = rd_le24(req + 15);
    uint8_t code = req[18];
    uint16_t qty = rd_le16(req + 19);

    if (cmd != SLMP_CMD_BATCH_READ && cmd != SLMP_CMD_BATCH_WRITE) {
        return build_response(req, SLMP_END_CMD, NULL, 0, resp, resp_cap,
                              resp_len);
    }
    if (sub != SLMP_SUB_WORD && sub != SLMP_SUB_BIT) {
        return build_response(req, SLMP_END_CMD, NULL, 0, resp, resp_cap,
                              resp_len);
    }
    if (!slmp_device_known(code)) {
        return build_response(req, SLMP_END_DEVICE, NULL, 0, resp, resp_cap,
                              resp_len);
    }

    int bit_unit = (sub == SLMP_SUB_BIT);
    uint16_t qty_max = bit_unit ? SLMP_QTY_BIT_MAX : SLMP_QTY_WORD_MAX;
    if (qty == 0 || qty > qty_max) {
        return build_response(req, SLMP_END_POINTS, NULL, 0, resp, resp_cap,
                              resp_len);
    }

    if (cmd == SLMP_CMD_BATCH_READ) {
        uint8_t payload[SLMP_PAYLOAD_MAX];
        size_t plen = 0;
        int rc;
        if (bit_unit) {
            size_t wire = bit_wire_len(qty);
            if (wire > sizeof(payload)) {
                return build_response(req, SLMP_END_POINTS, NULL, 0, resp,
                                      resp_cap, resp_len);
            }
            uint8_t points[SLMP_QTY_BIT_MAX];
            rc = slmp_stack_read_bits(s, code, head, points, qty);
            if (rc == 0) {
                pack_bit_nibbles(points, qty, payload);
                plen = wire;
            }
        } else {
            if ((size_t)qty * 2u > sizeof(payload)) {
                return build_response(req, SLMP_END_POINTS, NULL, 0, resp,
                                      resp_cap, resp_len);
            }
            uint16_t words[SLMP_QTY_WORD_MAX];
            rc = slmp_stack_read_words(s, code, head, words, qty);
            if (rc == 0) {
                for (uint16_t i = 0; i < qty; i++) {
                    wr_le16(payload + i * 2u, words[i]);
                }
                plen = (size_t)qty * 2u;
            }
        }
        if (rc != 0) {
            return build_response(req, SLMP_END_DEVICE, NULL, 0, resp, resp_cap,
                                  resp_len);
        }
        return build_response(req, SLMP_END_OK, payload, plen, resp, resp_cap,
                              resp_len);
    }

    const uint8_t *data = req + 21;
    size_t have = req_len - 21u;
    size_t need = bit_unit ? bit_wire_len(qty) : (size_t)qty * 2u;
    /* C061h: the declared write data (length field, already sliced into
     * req_len by the server) is not the point count times the unit size.
     * Too short used to return -EBADMSG and the server sent nothing. */
    if (have != need) {
        return build_response(req, SLMP_END_DATA_LEN, NULL, 0, resp, resp_cap,
                              resp_len);
    }
    int rc;
    if (bit_unit) {
        uint8_t points[SLMP_QTY_BIT_MAX];
        unpack_bit_nibbles(data, qty, points);
        rc = slmp_stack_write_bits(s, code, head, points, qty);
    } else {
        uint16_t words[SLMP_QTY_WORD_MAX];
        for (uint16_t i = 0; i < qty; i++) {
            words[i] = rd_le16(data + i * 2u);
        }
        rc = slmp_stack_write_words(s, code, head, words, qty);
    }
    if (rc != 0) {
        return build_response(req, SLMP_END_DEVICE, NULL, 0, resp, resp_cap,
                              resp_len);
    }
    return build_response(req, SLMP_END_OK, NULL, 0, resp, resp_cap, resp_len);
}

static int tcp_connect_client(slmp_stack_t *s)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)s->cfg.port);
    if (inet_pton(AF_INET, s->cfg.plc_ip, &addr.sin_addr) != 1) {
        close(fd);
        return -EINVAL;
    }
    set_nonblock(fd, 1);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        int e = errno;
        close(fd);
        return -e;
    }
    rc = wait_fd(fd, 1, s->cfg.timeout_ms);
    if (rc != 0) {
        close(fd);
        return rc;
    }
    int soerr = 0;
    socklen_t sl = sizeof(soerr);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    if (soerr != 0) {
        close(fd);
        return -soerr;
    }
    s->sockfd = fd;
    s->connected = 1;
    return 0;
}

static int tcp_listen_server(slmp_stack_t *s)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)s->cfg.port);
    const char *ip =
        s->cfg.bind_ip[0] ? s->cfg.bind_ip : "0.0.0.0";
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(fd);
        return -EINVAL;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (listen(fd, s->cfg.max_clients) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    set_nonblock(fd, 1);
    s->sockfd = fd;
    s->connected = 1;
    return 0;
}

int slmp_stack_start(slmp_stack_t *s)
{
    if (!s) {
        return -EINVAL;
    }
    if (s->cfg.role == SLMP_ROLE_CLIENT) {
        if (!s->cfg.plc_ip[0]) {
            return -EINVAL;
        }
        int rc = tcp_connect_client(s);
        if (rc != 0) {
            int wait_ms = client_arm_backoff(s);
            LOG_ERROR("slmp", "connect %s:%d failed (%d); retry in %d ms",
                      s->cfg.plc_ip, s->cfg.port, rc, wait_ms);
            snprintf(s->last_error, sizeof(s->last_error), "connect failed %d",
                     rc);
        } else {
            LOG_INFO("slmp", "connected to %s:%d", s->cfg.plc_ip, s->cfg.port);
        }
        return rc;
    }
    int rc = tcp_listen_server(s);
    if (rc != 0) {
        LOG_ERROR("slmp", "listen failed (%d)", rc);
    } else {
        LOG_INFO("slmp", "listening on %s:%d",
                 s->cfg.bind_ip[0] ? s->cfg.bind_ip : "0.0.0.0", s->cfg.port);
    }
    return rc;
}

void slmp_stack_stop(slmp_stack_t *s)
{
    if (!s) {
        return;
    }
    for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
        if (s->clients[i].fd >= 0) {
            close(s->clients[i].fd);
            s->clients[i].fd = -1;
            s->clients[i].rx_len = 0;
            s->clients[i].tx_len = 0;
            s->clients[i].tx_off = 0;
            s->clients[i].peer_ip = 0;
            s->clients[i].last_rx_ns = 0;
        }
    }
    if (s->sockfd >= 0) {
        close(s->sockfd);
        s->sockfd = -1;
    }
    s->connected = 0;
}

static void slmp_close_client(slmp_client_t *c)
{
    if (c->fd >= 0) {
        close(c->fd);
    }
    c->fd = -1;
    c->rx_len = 0;
    c->tx_len = 0;
    c->tx_off = 0;
    c->peer_ip = 0;
    c->last_rx_ns = 0;
}

static int slmp_count_active(const slmp_stack_t *s)
{
    int n = 0;
    for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
        if (s->clients[i].fd >= 0) {
            n++;
        }
    }
    return n;
}

static int slmp_count_ip(const slmp_stack_t *s, uint32_t ip)
{
    int n = 0;
    for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
        if (s->clients[i].fd >= 0 && s->clients[i].peer_ip == ip) {
            n++;
        }
    }
    return n;
}

static void server_accept(slmp_stack_t *s)
{
    for (;;) {
        if (slmp_count_active(s) >= s->cfg.max_clients) {
            break;
        }
        struct sockaddr_in peer;
        socklen_t pl = sizeof(peer);
        int cfd = accept(s->sockfd, (struct sockaddr *)&peer, &pl);
        if (cfd < 0) {
            break;
        }
        uint32_t ip = ntohl(peer.sin_addr.s_addr);
        if (slmp_count_ip(s, ip) >= s->cfg.max_conn_per_ip) {
            LOG_WARN("slmp", "per-IP limit %d from %u.%u.%u.%u",
                     s->cfg.max_conn_per_ip, (ip >> 24) & 0xff,
                     (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
            close(cfd);
            continue;
        }
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        set_nonblock(cfd, 1);
        int slot = -1;
        for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
            if (s->clients[i].fd < 0) {
                slot = i;
                break;
            }
        }
        if (slot < 0) {
            close(cfd);
            continue;
        }
        s->clients[slot].fd = cfd;
        s->clients[slot].peer_ip = ip;
        s->clients[slot].rx_len = 0;
        s->clients[slot].tx_len = 0;
        s->clients[slot].tx_off = 0;
        s->clients[slot].last_rx_ns = slmp_now_ns();
        LOG_INFO("slmp", "server accept client fd=%d slot=%d", cfd, slot);
    }
}

static int flush_tx(slmp_client_t *c)
{
    while (c->tx_off < c->tx_len) {
        ssize_t w = send(c->fd, c->tx + c->tx_off, c->tx_len - c->tx_off,
                         MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 1;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        c->tx_off += (size_t)w;
    }
    c->tx_len = 0;
    c->tx_off = 0;
    return 0;
}

static int send_response(slmp_client_t *c, const uint8_t *resp,
                         size_t resp_len)
{
    size_t off = 0;
    while (off < resp_len) {
        ssize_t w = send(c->fd, resp + off, resp_len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                size_t rem = resp_len - off;
                if (rem > sizeof(c->tx)) {
                    return -1;
                }
                memcpy(c->tx, resp + off, rem);
                c->tx_len = rem;
                c->tx_off = 0;
                return 1;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int serve_rx_frames(slmp_stack_t *s, slmp_client_t *c)
{
    while (c->rx_len >= 9) {
        uint16_t data_len = rd_le16(c->rx + 7);
        size_t need = 9u + (size_t)data_len;
        if (need < 9 || need > SLMP_FRAME_MAX) {
            return -1;
        }
        if (c->rx_len < need) {
            break;
        }
        uint8_t resp[SLMP_FRAME_MAX];
        size_t resp_len = 0;
        int hrc = slmp_stack_handle_request(s, c->rx, need, resp, sizeof(resp),
                                            &resp_len);
        memmove(c->rx, c->rx + need, c->rx_len - need);
        c->rx_len -= need;
        if (hrc == 0 && resp_len > 0) {
            int src = send_response(c, resp, resp_len);
            if (src != 0) {
                return src;
            }
        }
    }
    return 0;
}

static void serve_client(slmp_stack_t *s, slmp_client_t *c)
{
    if (c->tx_len > c->tx_off) {
        int frc = flush_tx(c);
        if (frc < 0) {
            slmp_close_client(c);
            return;
        }
        if (frc > 0) {
            return;
        }
    }

    int rrc = serve_rx_frames(s, c);
    if (rrc < 0) {
        slmp_close_client(c);
        return;
    }
    if (rrc > 0) {
        return;
    }

    for (;;) {
        if (c->rx_len >= SLMP_FRAME_MAX) {
            slmp_close_client(c);
            return;
        }
        ssize_t n = recv(c->fd, c->rx + c->rx_len, SLMP_FRAME_MAX - c->rx_len, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                break;
            }
            slmp_close_client(c);
            return;
        }
        if (n == 0) {
            slmp_close_client(c);
            return;
        }
        c->rx_len += (size_t)n;
        c->last_rx_ns = slmp_now_ns();

        rrc = serve_rx_frames(s, c);
        if (rrc < 0) {
            slmp_close_client(c);
            return;
        }
        if (rrc > 0) {
            return;
        }
    }
}

void slmp_stack_poll(slmp_stack_t *s)
{
    if (!s || s->cfg.role != SLMP_ROLE_SERVER || s->sockfd < 0) {
        return;
    }
    server_accept(s);
    for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
        if (s->clients[i].fd >= 0) {
            serve_client(s, &s->clients[i]);
        }
    }
    uint64_t now = slmp_now_ns();
    uint64_t idle_ns = (uint64_t)s->cfg.idle_timeout_ms * 1000000ull;
    for (int i = 0; i < SLMP_CLIENTS_MAX; i++) {
        uint64_t last = s->clients[i].last_rx_ns;
        if (s->clients[i].fd >= 0 && idle_ns > 0 && last != 0 && now > last &&
            now - last > idle_ns) {
            LOG_INFO("slmp", "idle timeout slot %d", i);
            slmp_close_client(&s->clients[i]);
        }
    }
}

int slmp_stack_client_backoff_ms(const slmp_stack_t *s)
{
    uint64_t now;
    uint64_t left;
    uint64_t ms;
    if (!s || s->cfg.role != SLMP_ROLE_CLIENT) {
        return 0;
    }
    if (s->connected && s->sockfd >= 0) {
        return 0;
    }
    if (s->reconnect_not_before_ns == 0) {
        return 0;
    }
    now = slmp_now_ns();
    if (now >= s->reconnect_not_before_ns) {
        return 0;
    }
    left = s->reconnect_not_before_ns - now;
    ms = (left + 999999ull) / 1000000ull;
    if (ms < 1ull) {
        ms = 1ull;
    }
    if (ms > (uint64_t)INT_MAX) {
        ms = (uint64_t)INT_MAX;
    }
    return (int)ms;
}

static int slmp_timeout_from_deadline(uint64_t now, uint64_t deadline)
{
    uint64_t ms;
    if (now > deadline) {
        return 0;
    }
    ms = (deadline - now + 999999ull) / 1000000ull;
    if (ms < 1ull) {
        ms = 1ull;
    }
    if (ms > (uint64_t)INT_MAX) {
        ms = (uint64_t)INT_MAX;
    }
    return (int)ms;
}

int slmp_stack_wait_fds(slmp_stack_t *s, struct pollfd *fds, int cap,
                        int *timeout_ms)
{
    int n = 0;
    int active = 0;
    int have_deadline = 0;
    uint64_t now;
    uint64_t soonest = 0;
    uint64_t idle_ns;
    int i;
    if (!s || !timeout_ms) {
        return -EINVAL;
    }
    if (s->cfg.role != SLMP_ROLE_SERVER || s->sockfd < 0) {
        return -1;
    }
    if (!fds || cap < 1) {
        return -1;
    }
    *timeout_ms = -1;
    active = slmp_count_active(s);
    if (active < s->cfg.max_clients) {
        fds[n].fd = s->sockfd;
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    now = slmp_now_ns();
    idle_ns = (uint64_t)s->cfg.idle_timeout_ms * 1000000ull;
    for (i = 0; i < SLMP_CLIENTS_MAX; i++) {
        slmp_client_t *c = &s->clients[i];
        uint64_t deadline;
        if (c->fd < 0) {
            continue;
        }
        if (n < cap) {
            fds[n].fd = c->fd;
            /* Queue tail present: wait ONLY for POLLOUT so unread pipelined
             * requests in kernel rx buffer cannot trigger a busy loop. */
            fds[n].events = (c->tx_len > c->tx_off) ? POLLOUT : POLLIN;
            fds[n].revents = 0;
            n++;
        } else {
            LOG_WARN("slmp", "wait_fds cap %d drops client fd", cap);
        }
        if (c->last_rx_ns != 0 && idle_ns > 0) {
            deadline = c->last_rx_ns + idle_ns;
            if (!have_deadline || deadline < soonest) {
                soonest = deadline;
                have_deadline = 1;
            }
        }
    }
    if (active > 0 && s->cfg.idle_timeout_ms > 0) {
        if (!have_deadline) {
            *timeout_ms = s->cfg.idle_timeout_ms;
        } else {
            *timeout_ms = slmp_timeout_from_deadline(now, soonest);
        }
    }
    return n;
}
