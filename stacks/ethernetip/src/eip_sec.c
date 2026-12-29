#include "eip_sec.h"

#include "eip_crypto.h"
#include "eip_endian.h"
#include "eip_internal.h"
#include "logger.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int eip_sec_required(const eip_stack_t *s)
{
    return s && s->cfg.security_class >= EIP_SECURITY_CLASS_1;
}

int eip_sec_confidentiality(const eip_stack_t *s)
{
    return s && s->cfg.security_class >= EIP_SECURITY_CLASS_2;
}

int eip_sec_service_needs_mac(uint8_t service)
{
    switch (service) {
    case CIP_SVC_SET_ATTR_SINGLE:
    case CIP_SVC_RESET:
    case CIP_SVC_FORWARD_OPEN:
    case CIP_SVC_LARGE_FORWARD_OPEN:
    case CIP_SVC_FORWARD_CLOSE:
        return 1;
    default:
        return 0;
    }
}

int eip_sec_check_ucmm(eip_stack_t *s, uint32_t session, const uint8_t *cip,
                       size_t cip_len, const uint8_t *mac_item, size_t mac_len)
{
    if (!eip_sec_required(s)) {
        return 0;
    }
    if (!cip || cip_len < 2) {
        return -EINVAL;
    }
    if (!eip_sec_service_needs_mac(cip[0])) {
        return 0;
    }
    if (!s->cfg.psk_set) {
        LOG_ERROR("ethernetip", "security_class>=1 인데 PSK 없음");
        return -EPERM;
    }
    if (!mac_item || mac_len < EIP_HMAC_LEN) {
        LOG_WARN("ethernetip",
                 "%s: mutating UCMM 에 integrity MAC 없음 — 거부 (security_class=%d)",
                 EIP_OWN_SECURITY_PROFILE, s->cfg.security_class);
        return -EPERM;
    }
    uint8_t sess_buf[4];
    eip_wr_le32(sess_buf, session);
    if (eip_hmac_verify_parts(s->cfg.psk, EIP_PSK_LEN, sess_buf, sizeof(sess_buf),
                             cip, cip_len, mac_item) != 0) {
        LOG_WARN("ethernetip",
                 "%s: integrity MAC 검증 실패 (security_class=%d)",
                 EIP_OWN_SECURITY_PROFILE, s->cfg.security_class);
        return -EPERM;
    }
    return 0;
}

size_t eip_sec_append_mac_item(eip_stack_t *s, uint32_t session,
                               const uint8_t *cip, size_t cip_len, uint8_t *out,
                               size_t cap)
{
    if (!eip_sec_required(s) || !s->cfg.psk_set || !out ||
        cap < 4 + EIP_HMAC_LEN) {
        return 0;
    }
    uint8_t sess_buf[4];
    eip_wr_le32(sess_buf, session);
    uint8_t mac[EIP_HMAC_LEN];
    eip_hmac_sha256_parts(s->cfg.psk, EIP_PSK_LEN, sess_buf, sizeof(sess_buf),
                          cip, cip_len, mac);
    eip_wr_le16(out + 0, EIP_SEC_ITEM_INTEGRITY);
    eip_wr_le16(out + 2, EIP_HMAC_LEN);
    memcpy(out + 4, mac, EIP_HMAC_LEN);
    return 4 + EIP_HMAC_LEN;
}

/* ---- TLS socket BIO: send(MSG_NOSIGNAL) so a closed peer returns EPIPE ---- */

typedef struct {
    int fd;
    int shutdown;
} eip_nosig_bio_t;

static BIO_METHOD *g_nosig_method;
static int g_nosig_users;

static int nosig_write(BIO *b, const char *in, int inl)
{
    eip_nosig_bio_t *d = BIO_get_data(b);
    ssize_t n;
    int ret;

    errno = 0;
    if (!d || !BIO_get_init(b) || !in || inl <= 0) {
        return 0;
    }
    n = send(d->fd, in, (size_t)inl, MSG_NOSIGNAL);
    ret = (int)n;
    BIO_clear_retry_flags(b);
    if (ret <= 0 && BIO_sock_should_retry(ret)) {
        BIO_set_retry_write(b);
    }
    return ret;
}

static int nosig_read(BIO *b, char *out, int outl)
{
    eip_nosig_bio_t *d = BIO_get_data(b);
    ssize_t n;
    int ret;

    errno = 0;
    if (!d || !BIO_get_init(b) || !out || outl <= 0) {
        return 0;
    }
    n = recv(d->fd, out, (size_t)outl, 0);
    ret = (int)n;
    BIO_clear_retry_flags(b);
    if (ret <= 0) {
        if (BIO_sock_should_retry(ret)) {
            BIO_set_retry_read(b);
        } else if (ret == 0) {
            BIO_set_flags(b, BIO_FLAGS_IN_EOF);
        }
    }
    return ret;
}

static int nosig_puts(BIO *b, const char *str)
{
    if (!str) {
        return 0;
    }
    return nosig_write(b, str, (int)strlen(str));
}

static int nosig_create(BIO *b)
{
    eip_nosig_bio_t *d = calloc(1, sizeof(*d));
    if (!d) {
        return 0;
    }
    d->fd = -1;
    BIO_set_data(b, d);
    BIO_set_init(b, 0);
    BIO_set_shutdown(b, 0);
    return 1;
}

static int nosig_destroy(BIO *b)
{
    eip_nosig_bio_t *d;
    if (!b) {
        return 0;
    }
    d = BIO_get_data(b);
    if (d) {
        if (d->shutdown && d->fd >= 0) {
            close(d->fd);
        }
        free(d);
        BIO_set_data(b, NULL);
    }
    BIO_set_init(b, 0);
    return 1;
}

static long nosig_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    eip_nosig_bio_t *d = b ? BIO_get_data(b) : NULL;

    switch (cmd) {
    case BIO_C_SET_FD:
        if (!d || !ptr) {
            return 0;
        }
        if (d->shutdown && d->fd >= 0) {
            close(d->fd);
        }
        d->fd = *(int *)ptr;
        d->shutdown = (int)num;
        BIO_set_shutdown(b, d->shutdown);
        BIO_set_init(b, 1);
        BIO_clear_flags(b, BIO_FLAGS_IN_EOF);
        return 1;
    case BIO_C_GET_FD:
        if (!d || !BIO_get_init(b)) {
            return -1;
        }
        if (ptr) {
            *(int *)ptr = d->fd;
        }
        return d->fd;
    case BIO_CTRL_GET_CLOSE:
        return d ? d->shutdown : 0;
    case BIO_CTRL_SET_CLOSE:
        if (d) {
            d->shutdown = (int)num;
            BIO_set_shutdown(b, d->shutdown);
        }
        return 1;
    case BIO_CTRL_DUP:
    case BIO_CTRL_FLUSH:
        return 1;
    case BIO_CTRL_EOF:
        return (BIO_test_flags(b, BIO_FLAGS_IN_EOF) != 0) ? 1 : 0;
    default:
        return 0;
    }
}

static int nosig_method_acquire(void)
{
    BIO_METHOD *m;
    int idx;
    if (g_nosig_method) {
        g_nosig_users++;
        return 0;
    }
    idx = BIO_get_new_index();
    if (idx < 0) {
        return -1;
    }
    m = BIO_meth_new(idx, "eip-tcp-nosignal");
    if (!m) {
        return -1;
    }
    if (BIO_meth_set_write(m, nosig_write) != 1 ||
        BIO_meth_set_read(m, nosig_read) != 1 ||
        BIO_meth_set_puts(m, nosig_puts) != 1 ||
        BIO_meth_set_ctrl(m, nosig_ctrl) != 1 ||
        BIO_meth_set_create(m, nosig_create) != 1 ||
        BIO_meth_set_destroy(m, nosig_destroy) != 1) {
        BIO_meth_free(m);
        return -1;
    }
    g_nosig_method = m;
    g_nosig_users = 1;
    return 0;
}

static void nosig_method_release(void)
{
    if (g_nosig_users > 0) {
        g_nosig_users--;
    }
    if (g_nosig_users == 0 && g_nosig_method) {
        BIO_meth_free(g_nosig_method);
        g_nosig_method = NULL;
    }
}

static int tls_attach_nosig(SSL *ssl, int fd)
{
    BIO *bio;
    if (!g_nosig_method) {
        return -1;
    }
    bio = BIO_new(g_nosig_method);
    if (!bio || BIO_set_fd(bio, fd, BIO_NOCLOSE) != 1) {
        BIO_free(bio);
        return -1;
    }
    SSL_set_bio(ssl, bio, bio);
    return 0;
}

/* ---- TLS confidentiality listener (port 2221) ---- */

static unsigned int psk_server_cb(SSL *ssl, const char *identity,
                                 unsigned char *psk, unsigned int max_psk_len)
{
    eip_stack_t *s = SSL_get_ex_data(ssl, 0);
    (void)identity;
    if (!s || !s->cfg.psk_set || max_psk_len < EIP_PSK_LEN) {
        return 0;
    }
    memcpy(psk, s->cfg.psk, EIP_PSK_LEN);
    return EIP_PSK_LEN;
}

int eip_sec_tls_start(eip_stack_t *s)
{
    if (!eip_sec_confidentiality(s) || s->cfg.mock) {
        return 0;
    }
    if (!s->cfg.psk_set) {
        LOG_ERROR("ethernetip",
                  "security_class>=2 이면 protocol_params.psk_hex 필요");
        return -EINVAL;
    }

    SSL_library_init();
    OpenSSL_add_ssl_algorithms();
    SSL_load_error_strings();
    s->tls_ctx = SSL_CTX_new(TLS_server_method());
    if (!s->tls_ctx) {
        return -ENOMEM;
    }
    SSL_CTX_set_min_proto_version(s->tls_ctx, TLS1_2_VERSION);
    /* PSK cipher suites for the repository TLS-PSK profile. Not ODVA CIP Security. */
    if (SSL_CTX_set_cipher_list(
            s->tls_ctx, "PSK-AES128-CBC-SHA256:PSK-AES128-CBC-SHA") != 1) {
        LOG_WARN("ethernetip", "PSK cipher list 설정 실패 — 기본 cipher 사용");
    }
    SSL_CTX_set_psk_server_callback(s->tls_ctx, psk_server_cb);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        SSL_CTX_free(s->tls_ctx);
        s->tls_ctx = NULL;
        return -errno;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)s->cfg.secure_tcp_port);
    addr.sin_addr.s_addr =
        s->bind_ip_host ? htonl(s->bind_ip_host) : htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(fd, 8) < 0) {
        int e = errno;
        close(fd);
        SSL_CTX_free(s->tls_ctx);
        s->tls_ctx = NULL;
        return -e;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    if (nosig_method_acquire() != 0) {
        close(fd);
        SSL_CTX_free(s->tls_ctx);
        s->tls_ctx = NULL;
        LOG_ERROR("ethernetip", "MSG_NOSIGNAL TLS BIO setup failed");
        return -ENOMEM;
    }
    s->tls_listen_fd = fd;
    LOG_INFO("ethernetip", "%s: TLS-PSK listen port %d",
             EIP_OWN_SECURITY_PROFILE, s->cfg.secure_tcp_port);
    return 0;
}

void eip_sec_tls_stop(eip_stack_t *s)
{
    int release_nosig;
    if (!s) {
        return;
    }
    /* Acquire runs only on the successful path that installs the listener. */
    release_nosig = s->tls_listen_fd >= 0;
    for (int i = 0; i < EIP_TLS_CLIENTS_MAX; i++) {
        if (s->tls_clients[i].ssl) {
            SSL_shutdown(s->tls_clients[i].ssl);
            SSL_free(s->tls_clients[i].ssl);
            s->tls_clients[i].ssl = NULL;
        }
        if (s->tls_clients[i].fd >= 0) {
            close(s->tls_clients[i].fd);
            s->tls_clients[i].fd = -1;
        }
        pthread_mutex_lock(&s->lock);
        eip_encap_drop_owner(s, eip_tls_owner_id(i));
        pthread_mutex_unlock(&s->lock);
        s->tls_clients[i].active = 0;
        s->tls_clients[i].tx_len = 0;
        s->tls_clients[i].tx_off = 0;
        s->tls_clients[i].rx_len = 0;
    }
    if (s->tls_listen_fd >= 0) {
        close(s->tls_listen_fd);
        s->tls_listen_fd = -1;
    }
    if (s->tls_ctx) {
        SSL_CTX_free(s->tls_ctx);
        s->tls_ctx = NULL;
    }
    if (release_nosig) {
        nosig_method_release();
    }
}

static int tls_set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static uint32_t tls_client_owner(eip_stack_t *s, eip_tls_client_t *c)
{
    ptrdiff_t slot = c - s->tls_clients;
    if (slot < 0 || slot >= EIP_TLS_CLIENTS_MAX) {
        return 0;
    }
    return eip_tls_owner_id((int)slot);
}

static void tls_drop(eip_stack_t *s, eip_tls_client_t *c)
{
    uint32_t owner = tls_client_owner(s, c);
    pthread_mutex_lock(&s->lock);
    eip_encap_drop_owner(s, owner);
    pthread_mutex_unlock(&s->lock);
    if (c->ssl) {
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    c->active = 0;
    c->hs_done = 0;
    c->rx_len = 0;
    c->tx_len = 0;
    c->tx_off = 0;
    c->peer_ip = 0;
    c->last_rx_ns = 0;
}

static int tls_count_ip(const eip_stack_t *s, uint32_t ip)
{
    int n = 0;
    for (int i = 0; i < EIP_TLS_CLIENTS_MAX; i++) {
        if (s->tls_clients[i].active && s->tls_clients[i].peer_ip == ip) {
            n++;
        }
    }
    return n;
}

static void tls_accept(eip_stack_t *s, int budget)
{
    if (s->tls_listen_fd < 0 || !s->tls_ctx) {
        return;
    }
    while (budget-- > 0) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(s->tls_listen_fd, (struct sockaddr *)&peer, &plen);
        if (fd < 0) {
            break;
        }
        uint32_t ip = ntohl(peer.sin_addr.s_addr);
        if (tls_count_ip(s, ip) >= s->cfg.max_conn_per_ip) {
            LOG_WARN("ethernetip", "TLS per-IP limit %d from %u.%u.%u.%u",
                     s->cfg.max_conn_per_ip, (ip >> 24) & 0xff,
                     (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
            close(fd);
            continue;
        }
        int slot = -1;
        for (int i = 0; i < EIP_TLS_CLIENTS_MAX; i++) {
            if (!s->tls_clients[i].active) {
                slot = i;
                break;
            }
        }
        if (slot < 0) {
            close(fd);
            continue;
        }
        if (tls_set_nonblock(fd) != 0) {
            close(fd);
            continue;
        }
        SSL *ssl = SSL_new(s->tls_ctx);
        if (!ssl) {
            close(fd);
            continue;
        }
        if (tls_attach_nosig(ssl, fd) != 0) {
            LOG_ERROR("ethernetip", "TLS socket BIO attach failed");
            SSL_free(ssl);
            close(fd);
            continue;
        }
        SSL_set_ex_data(ssl, 0, s);
        SSL_set_accept_state(ssl);
        SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        memset(&s->tls_clients[slot], 0, sizeof(s->tls_clients[slot]));
        s->tls_clients[slot].fd = fd;
        s->tls_clients[slot].ssl = ssl;
        s->tls_clients[slot].active = 1;
        s->tls_clients[slot].hs_done = 0;
        s->tls_clients[slot].peer_ip = ip;
        s->tls_clients[slot].last_rx_ns = eip_now_ns();
        eip_stack_apply_qos(s);
    }
}

static int tls_ssl_accept(SSL *ssl)
{
    ERR_clear_error();
    return SSL_accept(ssl);
}

static int tls_ssl_read(SSL *ssl, void *buf, int num)
{
    ERR_clear_error();
    return SSL_read(ssl, buf, num);
}

static int tls_ssl_write(SSL *ssl, const void *buf, int num)
{
    ERR_clear_error();
    return SSL_write(ssl, buf, num);
}

static int tls_handshake(eip_stack_t *s, eip_tls_client_t *c)
{
    int n = tls_ssl_accept(c->ssl);
    if (n == 1) {
        c->hs_done = 1;
        LOG_INFO("ethernetip", "%s: TLS session accepted",
                 EIP_OWN_SECURITY_PROFILE);
        return 0;
    }
    int err = SSL_get_error(c->ssl, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        return 0;
    }
    tls_drop(s, c);
    return -1;
}

/* Push a queued TLS tail. WANT_WRITE leaves remainder in place for next poll. */
static int flush_tls_tx(eip_tls_client_t *c)
{
    while (c->tx_off < c->tx_len) {
        int w = tls_ssl_write(c->ssl, c->tx + c->tx_off, (int)(c->tx_len - c->tx_off));
        if (w <= 0) {
            int err = SSL_get_error(c->ssl, w);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                return 0;
            }
            return -1;
        }
        c->tx_off += (size_t)w;
    }
    c->tx_len = 0;
    c->tx_off = 0;
    return 0;
}

/* Send one TLS response. A short write or WANT_WRITE keeps unsent tail in c->tx.
 * Caller must not queue another response until flush_tls_tx clears it. */
static int send_tls_response(eip_tls_client_t *c, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    if (c->tx_len != 0 || len == 0 || len > EIP_TCP_BUF_MAX) {
        return -1;
    }
    while (off < len) {
        int w = tls_ssl_write(c->ssl, buf + off, (int)(len - off));
        if (w <= 0) {
            int err = SSL_get_error(c->ssl, w);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                break;
            }
            return -1;
        }
        off += (size_t)w;
    }
    if (off < len) {
        size_t left = len - off;
        memcpy(c->tx, buf + off, left);
        c->tx_len = left;
        c->tx_off = 0;
    }
    return 0;
}

static int tls_service(eip_stack_t *s, eip_tls_client_t *c, int budget)
{
    int did_work = 0;
    if (!c->hs_done) {
        uint8_t peek = 0;
        ssize_t pr = recv(c->fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
        if (pr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0;
        }
        if (tls_handshake(s, c) != 0 || !c->hs_done) {
            return (pr > 0);
        }
        did_work = 1;
    }

    if (c->tx_len > 0) {
        size_t prev_off = c->tx_off;
        if (flush_tls_tx(c) != 0) {
            tls_drop(s, c);
            return 1;
        }
        if (c->tx_off > prev_off || c->tx_len == 0) {
            did_work = 1;
        }
        if (c->tx_len > 0) {
            return did_work;
        }
    }

    uint8_t tmp[2048];
    while (budget-- > 0) {
        while (c->tx_len == 0 && c->rx_len >= EIP_ENCAP_HDR_SIZE) {
            uint16_t length = eip_rd_le16(c->rx + 2);
            size_t need = EIP_ENCAP_HDR_SIZE + length;
            if ((size_t)length > EIP_ENCAP_LEN_MAX || need > sizeof(c->rx)) {
                LOG_WARN("ethernetip",
                         "encapsulation length %u exceeds %u — closing TLS",
                         length, (unsigned)EIP_ENCAP_LEN_MAX);
                tls_drop(s, c);
                return 1;
            }
            if (c->rx_len < need) {
                break;
            }
            uint8_t resp[EIP_TCP_BUF_MAX];
            size_t resp_len = 0;
            memset(resp, 0, sizeof(resp));
            pthread_mutex_lock(&s->lock);
            s->encap_local_ip = eip_ipv4_local(c->fd);
            int rc = eip_encap_process(s, c->rx, need, resp, sizeof(resp),
                                       &resp_len, tls_client_owner(s, c));
            s->encap_local_ip = 0;
            pthread_mutex_unlock(&s->lock);
            if (rc == -ECONNRESET) {
                tls_drop(s, c);
                return 1;
            }
            if (rc == 0 && resp_len > 0) {
                if (send_tls_response(c, resp, resp_len) != 0) {
                    tls_drop(s, c);
                    return 1;
                }
            }
            memmove(c->rx, c->rx + need, c->rx_len - need);
            c->rx_len -= need;
            did_work = 1;
        }

        if (c->tx_len > 0) {
            return did_work;
        }

        if (c->rx_len >= sizeof(c->rx)) {
            tls_drop(s, c);
            return 1;
        }

        int n = tls_ssl_read(c->ssl, tmp, (int)sizeof(tmp));
        if (n <= 0) {
            int err = SSL_get_error(c->ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                break;
            }
            tls_drop(s, c);
            return 1;
        }
        did_work = 1;
        c->last_rx_ns = eip_now_ns();
        if (c->rx_len + (size_t)n > sizeof(c->rx)) {
            tls_drop(s, c);
            return 1;
        }
        memcpy(c->rx + c->rx_len, tmp, (size_t)n);
        c->rx_len += (size_t)n;
    }
    return did_work;
}

void eip_sec_tls_poll(eip_stack_t *s)
{
    if (!eip_sec_confidentiality(s) || s->cfg.mock) {
        return;
    }
    int budget = EIP_POLL_TLS_BUDGET;
    tls_accept(s, budget);
    int start = s->tls_poll_cursor;
    int last_serviced = -1;
    for (int step = 0; step < EIP_TLS_CLIENTS_MAX && budget > 0; step++) {
        int i = (start + step) % EIP_TLS_CLIENTS_MAX;
        if (s->tls_clients[i].active) {
            if (tls_service(s, &s->tls_clients[i], budget)) {
                budget--;
                last_serviced = i;
            }
        }
    }
    if (last_serviced >= 0) {
        s->tls_poll_cursor = (last_serviced + 1) % EIP_TLS_CLIENTS_MAX;
    } else {
        s->tls_poll_cursor = (start + 1) % EIP_TLS_CLIENTS_MAX;
    }
    uint64_t now = eip_now_ns();
    uint64_t idle_ns = (uint64_t)s->cfg.idle_timeout_ms * 1000000ull;
    for (int i = 0; i < EIP_TLS_CLIENTS_MAX; i++) {
        uint64_t last = s->tls_clients[i].last_rx_ns;
        if (s->tls_clients[i].active && idle_ns > 0 && last != 0 && now > last &&
            now - last > idle_ns) {
            LOG_INFO("ethernetip", "idle timeout TLS slot %d", i);
            tls_drop(s, &s->tls_clients[i]);
        }
    }
}
