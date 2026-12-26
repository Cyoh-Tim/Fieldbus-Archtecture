/*
 * A20261112-1: EIP HMAC integrity material truncated at 572 bytes.
 * CIP body beyond 568 bytes was not protected (tail tampering accepted,
 * full-body HMAC rejected).
 *
 * Completion criteria:
 * Unit tests: 1000-byte Set:
 *   - Full-body HMAC accepted (status 0x00)
 *   - Truncated(572) HMAC rejected (status 0x0F)
 *   - Tail-tampered request rejected (status 0x0F)
 * Over TCP, TLS, and Originator paths.
 */
#include "eip_crypto.h"
#include "eip_endian.h"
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
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_fail;
static volatile int g_stop_adapter;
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

static int send_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) {
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int read_encap_tcp(int fd, uint8_t *buf, size_t cap, size_t *out_len)
{
    if (cap < EIP_ENCAP_HDR_SIZE) {
        return -1;
    }
    if (recv_all(fd, buf, EIP_ENCAP_HDR_SIZE) != 0) {
        return -1;
    }
    uint16_t body = eip_rd_le16(buf + 2);
    if (EIP_ENCAP_HDR_SIZE + (size_t)body > cap) {
        return -1;
    }
    if (body > 0 && recv_all(fd, buf + EIP_ENCAP_HDR_SIZE, body) != 0) {
        return -1;
    }
    *out_len = EIP_ENCAP_HDR_SIZE + body;
    return 0;
}

static void *adapter_poller(void *arg)
{
    eip_stack_t *s = (eip_stack_t *)arg;
    while (!g_stop_adapter) {
        eip_stack_poll(s);
        usleep(1000);
    }
    return NULL;
}

/* Helper to parse CIP status from SendRRData response */
static int parse_cip_status(const uint8_t *resp, size_t resp_len, uint8_t *status)
{
    if (resp_len < EIP_ENCAP_HDR_SIZE + 6 + 2) {
        return -1;
    }
    uint16_t encap_cmd = eip_rd_le16(resp);
    uint32_t encap_stat = eip_rd_le32(resp + 8);
    if (encap_cmd != EIP_CMD_SENDRRDATA || encap_stat != 0) {
        return -1;
    }
    const uint8_t *body = resp + EIP_ENCAP_HDR_SIZE;
    size_t body_len = resp_len - EIP_ENCAP_HDR_SIZE;
    size_t boff = 6; /* iface + timeout */
    uint16_t items = eip_rd_le16(body + boff);
    boff += 2;
    for (uint16_t i = 0; i < items; i++) {
        if (boff + 4 > body_len) {
            return -1;
        }
        uint16_t type = eip_rd_le16(body + boff);
        uint16_t length = eip_rd_le16(body + boff + 2);
        boff += 4;
        if (boff + length > body_len) {
            return -1;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA) {
            if (length >= 4) {
                *status = body[boff + 2];
                return 0;
            }
        }
        boff += length;
    }
    return -1;
}

/* Helper to build RegisterSession packet */
static size_t build_register_session(uint8_t *pkt, size_t cap)
{
    if (cap < 28) return 0;
    memset(pkt, 0, 28);
    eip_wr_le16(pkt + 0, EIP_CMD_REGISTERSESSION);
    eip_wr_le16(pkt + 2, 4);
    eip_wr_le16(pkt + 24, 1); /* protocol version */
    eip_wr_le16(pkt + 26, 0); /* options */
    return 28;
}

/* Helper to build 1000-byte Set_Attribute_Single CIP request */
static size_t build_1000b_set_cip(uint8_t *cip, size_t cap, const uint8_t *val, size_t val_len)
{
    if (cap < 2 + 6 + val_len) return 0;
    size_t off = 0;
    cip[off++] = CIP_SVC_SET_ATTR_SINGLE;
    cip[off++] = 3; /* 3 words path */
    cip[off++] = 0x20; /* Class */
    cip[off++] = 0x04; /* Assembly */
    cip[off++] = 0x24; /* Instance */
    cip[off++] = 101;  /* Output Assembly 101 */
    cip[off++] = 0x30; /* Attribute */
    cip[off++] = 3;    /* Data attr 3 */
    memcpy(cip + off, val, val_len);
    off += val_len;
    return off;
}

/* Helper to build SendRRData packet with custom MAC */
static size_t build_sendrr_data(uint8_t *pkt, size_t cap, uint32_t session,
                                const uint8_t *cip, size_t cip_len,
                                const uint8_t *mac)
{
    size_t boff = 0;
    uint8_t body[2048];
    eip_wr_le32(body + boff, 0); /* iface */
    boff += 4;
    eip_wr_le16(body + boff, 10); /* timeout */
    boff += 2;
    eip_wr_le16(body + boff, 3); /* item count: null addr, data, integrity */
    boff += 2;
    /* Null addr item */
    eip_wr_le16(body + boff, EIP_ITEM_NULL_ADDR);
    boff += 2;
    eip_wr_le16(body + boff, 0);
    boff += 2;
    /* Unconnected data item */
    eip_wr_le16(body + boff, EIP_ITEM_UNCONNECTED_DATA);
    boff += 2;
    eip_wr_le16(body + boff, (uint16_t)cip_len);
    boff += 2;
    memcpy(body + boff, cip, cip_len);
    boff += cip_len;
    /* Integrity item */
    eip_wr_le16(body + boff, EIP_SEC_ITEM_INTEGRITY);
    boff += 2;
    eip_wr_le16(body + boff, EIP_HMAC_LEN);
    boff += 2;
    memcpy(body + boff, mac, EIP_HMAC_LEN);
    boff += EIP_HMAC_LEN;

    if (EIP_ENCAP_HDR_SIZE + boff > cap) return 0;
    memset(pkt, 0, EIP_ENCAP_HDR_SIZE);
    eip_wr_le16(pkt + 0, EIP_CMD_SENDRRDATA);
    eip_wr_le16(pkt + 2, (uint16_t)boff);
    eip_wr_le32(pkt + 4, session);
    memcpy(pkt + EIP_ENCAP_HDR_SIZE, body, boff);
    return EIP_ENCAP_HDR_SIZE + boff;
}

/* TLS client helpers */
static unsigned int psk_cb(SSL *ssl, const char *hint, char *identity,
                          unsigned int max_id_len, unsigned char *psk,
                          unsigned int max_psk_len)
{
    (void)ssl;
    (void)hint;
    if (max_id_len < 4 || max_psk_len < EIP_PSK_LEN) return 0;
    memcpy(identity, "eip", 4);
    memcpy(psk, g_psk, EIP_PSK_LEN);
    return EIP_PSK_LEN;
}

static SSL_CTX *create_tls_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(ctx, "PSK-AES128-CBC-SHA256:PSK-AES128-CBC-SHA");
    SSL_CTX_set_psk_client_callback(ctx, psk_cb);
    return ctx;
}

static int tls_send_all(SSL *ssl, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, buf + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int tls_recv_all(SSL *ssl, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        int n = SSL_read(ssl, buf + got, (int)(len - got));
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int read_encap_tls(SSL *ssl, uint8_t *buf, size_t cap, size_t *out_len)
{
    if (cap < EIP_ENCAP_HDR_SIZE) return -1;
    if (tls_recv_all(ssl, buf, EIP_ENCAP_HDR_SIZE) != 0) return -1;
    uint16_t body = eip_rd_le16(buf + 2);
    if (EIP_ENCAP_HDR_SIZE + (size_t)body > cap) return -1;
    if (body > 0 && tls_recv_all(ssl, buf + EIP_ENCAP_HDR_SIZE, body) != 0) return -1;
    *out_len = EIP_ENCAP_HDR_SIZE + body;
    return 0;
}

/* ---------------- Test 1: TCP Path ---------------- */
static void test_tcp_path(int tcp_port, uint32_t session_out)
{
    (void)session_out;
    printf("\n=== Running Test: TCP Path ===\n");
    int fd = tcp_connect(tcp_port);
    expect(fd >= 0, "TCP connect to adapter");
    if (fd < 0) return;

    /* Register session */
    uint8_t pkt[2048];
    uint8_t resp[2048];
    size_t pkt_len = build_register_session(pkt, sizeof(pkt));
    size_t resp_len = 0;
    expect(send_all(fd, pkt, pkt_len) == 0, "TCP send RegisterSession");
    expect(read_encap_tcp(fd, resp, sizeof(resp), &resp_len) == 0, "TCP recv RegisterSession");
    uint32_t sess = eip_rd_le32(resp + 4);
    expect(sess != 0, "TCP session established");

    /* 1000 bytes payload */
    uint8_t val[1000];
    memset(val, 0x42, sizeof(val));
    uint8_t cip[1024];
    size_t cip_len = build_1000b_set_cip(cip, sizeof(cip), val, sizeof(val));
    expect(cip_len == 1008, "1000b CIP request length is 1008");

    /* Compute Full-body HMAC: material = session (4B LE) || cip (1008B) -> 1012B */
    uint8_t full_mat[1012];
    eip_wr_le32(full_mat, sess);
    memcpy(full_mat + 4, cip, cip_len);
    uint8_t full_mac[EIP_HMAC_LEN];
    eip_hmac_sha256(g_psk, EIP_PSK_LEN, full_mat, sizeof(full_mat), full_mac);

    /* Compute Truncated(572) HMAC: material = session (4B LE) || cip[0..568] -> 572B */
    uint8_t trunc_mat[572];
    eip_wr_le32(trunc_mat, sess);
    memcpy(trunc_mat + 4, cip, 568);
    uint8_t trunc_mac[EIP_HMAC_LEN];
    eip_hmac_sha256(g_psk, EIP_PSK_LEN, trunc_mat, sizeof(trunc_mat), trunc_mac);

    /* A. Full-body HMAC -> Expected CIP status 0x00 */
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip, cip_len, full_mac);
    expect(send_all(fd, pkt, pkt_len) == 0, "TCP send full-body HMAC request");
    expect(read_encap_tcp(fd, resp, sizeof(resp), &resp_len) == 0, "TCP recv response A");
    uint8_t st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TCP parse status A");
    printf("TCP Test A (full-body HMAC): CIP status = 0x%02x (want 0x00)\n", st);
    expect(st == CIP_STATUS_SUCCESS, "TCP Test A: full-body HMAC accepted (status 0x00)");

    /* B. Truncated(572) HMAC -> Expected CIP status 0x0F */
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip, cip_len, trunc_mac);
    expect(send_all(fd, pkt, pkt_len) == 0, "TCP send truncated HMAC request");
    expect(read_encap_tcp(fd, resp, sizeof(resp), &resp_len) == 0, "TCP recv response B");
    st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TCP parse status B");
    printf("TCP Test B (truncated HMAC): CIP status = 0x%02x (want 0x0F)\n", st);
    expect(st == CIP_STATUS_PRIVILEGE, "TCP Test B: truncated HMAC rejected (status 0x0F)");

    /* C. Tail tampered (last 100 bytes = 0xEE) with same B MAC (truncated) -> Expected CIP status 0x0F */
    uint8_t cip_tampered[1024];
    memcpy(cip_tampered, cip, cip_len);
    memset(cip_tampered + cip_len - 100, 0xEE, 100);
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip_tampered, cip_len, trunc_mac);
    expect(send_all(fd, pkt, pkt_len) == 0, "TCP send tampered tail request (same B MAC)");
    expect(read_encap_tcp(fd, resp, sizeof(resp), &resp_len) == 0, "TCP recv response C");
    st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TCP parse status C");
    printf("TCP Test C (tampered tail, same B MAC): CIP status = 0x%02x (want 0x0F)\n", st);
    expect(st == CIP_STATUS_PRIVILEGE, "TCP Test C: tampered tail rejected (status 0x0F)");

    /* C2. Tail tampered with full-body MAC -> Expected CIP status 0x0F */
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip_tampered, cip_len, full_mac);
    expect(send_all(fd, pkt, pkt_len) == 0, "TCP send tampered tail request (full MAC)");
    expect(read_encap_tcp(fd, resp, sizeof(resp), &resp_len) == 0, "TCP recv response C2");
    st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TCP parse status C2");
    printf("TCP Test C2 (tampered tail, full MAC): CIP status = 0x%02x (want 0x0F)\n", st);
    expect(st == CIP_STATUS_PRIVILEGE, "TCP Test C2: tampered tail rejected (status 0x0F)");

    close(fd);
}

/* ---------------- Test 2: TLS Path ---------------- */
static void test_tls_path(int sec_port)
{
    printf("\n=== Running Test: TLS Path ===\n");
    SSL_CTX *ctx = create_tls_ctx();
    expect(ctx != NULL, "create TLS client ctx");
    if (!ctx) return;

    int fd = tcp_connect(sec_port);
    expect(fd >= 0, "connect to TLS port");
    if (fd < 0) {
        SSL_CTX_free(ctx);
        return;
    }
    SSL *ssl = SSL_new(ctx);
    expect(ssl != NULL, "create SSL object");
    SSL_set_fd(ssl, fd);
    expect(SSL_connect(ssl) == 1, "TLS connect handshake");

    /* Register session over TLS */
    uint8_t pkt[2048];
    uint8_t resp[2048];
    size_t pkt_len = build_register_session(pkt, sizeof(pkt));
    size_t resp_len = 0;
    expect(tls_send_all(ssl, pkt, pkt_len) == 0, "TLS send RegisterSession");
    expect(read_encap_tls(ssl, resp, sizeof(resp), &resp_len) == 0, "TLS recv RegisterSession");
    uint32_t sess = eip_rd_le32(resp + 4);
    expect(sess != 0, "TLS session established");

    /* 1000 bytes payload */
    uint8_t val[1000];
    memset(val, 0x55, sizeof(val));
    uint8_t cip[1024];
    size_t cip_len = build_1000b_set_cip(cip, sizeof(cip), val, sizeof(val));

    /* Full-body HMAC */
    uint8_t full_mat[1012];
    eip_wr_le32(full_mat, sess);
    memcpy(full_mat + 4, cip, cip_len);
    uint8_t full_mac[EIP_HMAC_LEN];
    eip_hmac_sha256(g_psk, EIP_PSK_LEN, full_mat, sizeof(full_mat), full_mac);

    /* Truncated(572) HMAC */
    uint8_t trunc_mat[572];
    eip_wr_le32(trunc_mat, sess);
    memcpy(trunc_mat + 4, cip, 568);
    uint8_t trunc_mac[EIP_HMAC_LEN];
    eip_hmac_sha256(g_psk, EIP_PSK_LEN, trunc_mat, sizeof(trunc_mat), trunc_mac);

    /* A. Full-body HMAC -> Expected CIP status 0x00 */
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip, cip_len, full_mac);
    expect(tls_send_all(ssl, pkt, pkt_len) == 0, "TLS send full-body HMAC request");
    expect(read_encap_tls(ssl, resp, sizeof(resp), &resp_len) == 0, "TLS recv response A");
    uint8_t st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TLS parse status A");
    printf("TLS Test A (full-body HMAC): CIP status = 0x%02x (want 0x00)\n", st);
    expect(st == CIP_STATUS_SUCCESS, "TLS Test A: full-body HMAC accepted (status 0x00)");

    /* B. Truncated(572) HMAC -> Expected CIP status 0x0F */
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip, cip_len, trunc_mac);
    expect(tls_send_all(ssl, pkt, pkt_len) == 0, "TLS send truncated HMAC request");
    expect(read_encap_tls(ssl, resp, sizeof(resp), &resp_len) == 0, "TLS recv response B");
    st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TLS parse status B");
    printf("TLS Test B (truncated HMAC): CIP status = 0x%02x (want 0x0F)\n", st);
    expect(st == CIP_STATUS_PRIVILEGE, "TLS Test B: truncated HMAC rejected (status 0x0F)");

    /* C. Tail tampered (last 100 bytes = 0xEE) with same B MAC (truncated) -> Expected CIP status 0x0F */
    uint8_t cip_tampered[1024];
    memcpy(cip_tampered, cip, cip_len);
    memset(cip_tampered + cip_len - 100, 0xEE, 100);
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip_tampered, cip_len, trunc_mac);
    expect(tls_send_all(ssl, pkt, pkt_len) == 0, "TLS send tampered tail request (same B MAC)");
    expect(read_encap_tls(ssl, resp, sizeof(resp), &resp_len) == 0, "TLS recv response C");
    st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TLS parse status C");
    printf("TLS Test C (tampered tail, same B MAC): CIP status = 0x%02x (want 0x0F)\n", st);
    expect(st == CIP_STATUS_PRIVILEGE, "TLS Test C: tampered tail rejected (status 0x0F)");

    /* C2. Tail tampered with full-body MAC -> Expected CIP status 0x0F */
    pkt_len = build_sendrr_data(pkt, sizeof(pkt), sess, cip_tampered, cip_len, full_mac);
    expect(tls_send_all(ssl, pkt, pkt_len) == 0, "TLS send tampered tail request (full MAC)");
    expect(read_encap_tls(ssl, resp, sizeof(resp), &resp_len) == 0, "TLS recv response C2");
    st = 0xFF;
    expect(parse_cip_status(resp, resp_len, &st) == 0, "TLS parse status C2");
    printf("TLS Test C2 (tampered tail, full MAC): CIP status = 0x%02x (want 0x0F)\n", st);
    expect(st == CIP_STATUS_PRIVILEGE, "TLS Test C2: tampered tail rejected (status 0x0F)");

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
}

/* ---------------- Test 3: Originator Path ---------------- */
static void test_originator_path(int tcp_port, eip_stack_t *adapter_stack)
{
    printf("\n=== Running Test: Originator Path ===\n");
    eip_cfg_t ocfg;
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.role = EIP_ROLE_ORIGINATOR;
    snprintf(ocfg.remote_ip, sizeof(ocfg.remote_ip), "127.0.0.1");
    ocfg.remote_port = tcp_port;
    ocfg.security_class = EIP_SECURITY_CLASS_1;
    memcpy(ocfg.psk, g_psk, EIP_PSK_LEN);
    ocfg.psk_set = 1;

    eip_stack_t *orig = eip_stack_create(&ocfg);
    expect(orig != NULL, "create originator stack");
    if (!orig) return;

    expect(eip_stack_start(orig) == 0, "start originator (connect to adapter)");

    uint8_t val[1000];
    memset(val, 0x77, sizeof(val));
    int rc = eip_stack_explicit_set(orig, 4, 101, 3, val, sizeof(val));
    printf("Originator explicit set 1000 bytes rc = %d (want 0)\n", rc);
    expect(rc == 0, "Originator explicit set 1000 bytes succeeds");

    /* Verify that adapter Assembly 101 has received the 1000 bytes of 0x77 */
    uint8_t out[1000];
    expect(eip_stack_read_output(adapter_stack, 0, out, sizeof(out)) == (int)sizeof(out),
           "read adapter output");
    expect(memcmp(out, val, sizeof(val)) == 0,
           "adapter output matches 1000 bytes written by originator");

    eip_stack_stop(orig);
    eip_stack_destroy(orig);
}

int main(void)
{
    memset(g_psk, 0xA5, EIP_PSK_LEN);

    int tcp_port = reserve_port();
    int udp_port = reserve_port();
    int sec_port = reserve_port();

    eip_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = EIP_ROLE_ADAPTER;
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    cfg.tcp_port = tcp_port;
    cfg.udp_io_port = udp_port;
    cfg.secure_tcp_port = sec_port;
    cfg.security_class = EIP_SECURITY_CLASS_2; /* Enables both TCP (HMAC) and TLS */
    memcpy(cfg.psk, g_psk, EIP_PSK_LEN);
    cfg.psk_set = 1;
    cfg.input_size = 8;
    cfg.output_size = 1000;
    cfg.output_assembly = 101;
    cfg.input_assembly = 150;
    cfg.config_assembly = 100;

    eip_stack_t *s = eip_stack_create(&cfg);
    if (!s) {
        fprintf(stderr, "FAIL: failed to create adapter stack\n");
        return 1;
    }
    if (eip_stack_start(s) != 0) {
        fprintf(stderr, "FAIL: failed to start adapter stack\n");
        eip_stack_destroy(s);
        return 1;
    }

    pthread_t th;
    g_stop_adapter = 0;
    if (pthread_create(&th, NULL, adapter_poller, s) != 0) {
        fprintf(stderr, "FAIL: failed to start adapter poller thread\n");
        eip_stack_stop(s);
        eip_stack_destroy(s);
        return 1;
    }

    test_tcp_path(tcp_port, 0);
    test_tls_path(sec_port);
    test_originator_path(tcp_port, s);

    g_stop_adapter = 1;
    pthread_join(th, NULL);
    eip_stack_stop(s);
    eip_stack_destroy(s);

    if (g_fail) {
        fprintf(stderr, "\n--- OVERALL RESULT: FAILED ---\n");
        return 1;
    }
    printf("\n--- OVERALL RESULT: ALL TESTS PASSED ---\n");
    return 0;
}
