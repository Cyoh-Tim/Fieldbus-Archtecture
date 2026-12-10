#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_sec.h"

#include <errno.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "logger.h"

int eip_originator_recv_encap_until(int fd, uint8_t *buf, size_t cap,
                                    uint64_t deadline_ns)
{
    size_t got = 0;
    size_t need = EIP_ENCAP_HDR_SIZE;
    int header_done = 0;

    if (!buf || fd < 0 || cap < EIP_ENCAP_HDR_SIZE) {
        return -EINVAL;
    }
    while (got < need) {
        fd_set rfds;
        struct timeval tv;
        uint64_t now = eip_now_ns();
        uint64_t rem_ns;
        int sel;
        ssize_t n;
        size_t want;

        if (now >= deadline_ns) {
            return -ETIMEDOUT;
        }
        rem_ns = deadline_ns - now;
        tv.tv_sec = (time_t)(rem_ns / 1000000000ull);
        tv.tv_usec = (suseconds_t)((rem_ns % 1000000000ull) / 1000ull);
        if (tv.tv_sec == 0 && tv.tv_usec == 0) {
            tv.tv_usec = 1;
        }
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        sel = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (sel == 0) {
            return -ETIMEDOUT;
        }
        want = need - got;
        if (want > cap - got) {
            want = cap - got;
        }
        if (want == 0) {
            return -EIO;
        }
        n = recv(fd, buf + got, want, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        got += (size_t)n;
        if (!header_done && got >= EIP_ENCAP_HDR_SIZE) {
            uint16_t body = eip_rd_le16(buf + 2);
            need = (size_t)EIP_ENCAP_HDR_SIZE + (size_t)body;
            header_done = 1;
            if (need > cap) {
                return -EIO;
            }
        }
    }
    return (int)got;
}

int eip_originator_recv_encap(int fd, uint8_t *buf, size_t cap, int timeout_ms)
{
    if (timeout_ms < 0) {
        return -EINVAL;
    }
    return eip_originator_recv_encap_until(
        fd, buf, cap, eip_now_ns() + (uint64_t)timeout_ms * 1000000ull);
}

static int build_cia_path(uint8_t *path, size_t cap, size_t *used,
                          uint16_t class_id, uint16_t instance,
                          uint16_t attribute, int with_attr)
{
    *used = 0;
    if (eip_path_append_class(path, cap, used, class_id) != 0) {
        return -ENOSPC;
    }
    if (eip_path_append_instance(path, cap, used, instance) != 0) {
        return -ENOSPC;
    }
    if (with_attr) {
        if (eip_path_append_attribute(path, cap, used, attribute) != 0) {
            return -ENOSPC;
        }
    }
    return 0;
}

static void next_sender_ctx(eip_stack_t *s, uint8_t ctx[8])
{
    uint64_t seq = ++s->originator_ctx_seq;
    if (seq == 0) {
        seq = ++s->originator_ctx_seq;
    }
    eip_wr_le32(ctx + 0, (uint32_t)(seq & 0xffffffffu));
    eip_wr_le32(ctx + 4, (uint32_t)(seq >> 32));
}

static int send_all_nosig(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (w == 0) {
            return -EIO;
        }
        off += (size_t)w;
    }
    return 0;
}

static int originator_sendrr(eip_stack_t *s, const uint8_t *cip, size_t cip_len,
                             uint8_t *cip_resp, size_t cip_resp_cap,
                             size_t *cip_resp_len)
{
    uint8_t mac_item[4 + EIP_HMAC_LEN];
    size_t mac_len = 0;
    uint8_t req[EIP_TCP_BUF_MAX];
    size_t off;
    uint8_t ctx[8];
    uint8_t resp[EIP_TCP_BUF_MAX];
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    size_t data_off;
    size_t copy;
    uint8_t want_svc;
    uint64_t deadline;
    int rc;

    if (!s || !cip || cip_len == 0) {
        return -EINVAL;
    }
    rc = eip_originator_ensure_connected(s);
    if (rc != 0) {
        return rc;
    }
    if (eip_sec_required(s) && eip_sec_service_needs_mac(cip[0])) {
        mac_len = eip_sec_append_mac_item(s, s->clients[0].session, cip, cip_len,
                                          mac_item, sizeof(mac_item));
        if (mac_len == 0) {
            LOG_ERROR("ethernetip",
                      "security_class>=1: mutating UCMM 에 integrity MAC 을 "
                      "붙이지 못함");
            return -EPERM;
        }
    }

    off = EIP_ENCAP_HDR_SIZE;
    eip_wr_le32(req + off, 0);
    off += 4;
    eip_wr_le16(req + off, 10); /* timeout ticks-ish */
    off += 2;
    eip_wr_le16(req + off, mac_len ? 3 : 2);
    off += 2;
    eip_wr_le16(req + off, EIP_ITEM_NULL_ADDR);
    off += 2;
    eip_wr_le16(req + off, 0);
    off += 2;
    eip_wr_le16(req + off, EIP_ITEM_UNCONNECTED_DATA);
    off += 2;
    eip_wr_le16(req + off, (uint16_t)cip_len);
    off += 2;
    if (off + cip_len + mac_len > sizeof(req)) {
        return -ENOSPC;
    }
    memcpy(req + off, cip, cip_len);
    off += cip_len;
    if (mac_len) {
        memcpy(req + off, mac_item, mac_len);
        off += mac_len;
    }

    next_sender_ctx(s, ctx);
    memset(req, 0, EIP_ENCAP_HDR_SIZE);
    eip_wr_le16(req + 0, EIP_CMD_SENDRRDATA);
    eip_wr_le16(req + 2, (uint16_t)(off - EIP_ENCAP_HDR_SIZE));
    eip_wr_le32(req + 4, s->clients[0].session);
    memcpy(req + 12, ctx, sizeof(ctx));

    rc = send_all_nosig(s->originator_fd, req, off);
    if (rc != 0) {
        eip_originator_drop(s);
        return rc;
    }

    want_svc = (uint8_t)(cip[0] | CIP_SVC_REPLY);
    deadline = eip_now_ns() + 2000ull * 1000000ull;

    for (;;) {
        int n;
        uint16_t rcmd;
        uint16_t body_len;
        uint32_t rsess;
        uint32_t rstat;
        const uint8_t *body;
        size_t boff;
        uint16_t items;

        n = eip_originator_recv_encap_until(s->originator_fd, resp,
                                            sizeof(resp), deadline);
        if (n < EIP_ENCAP_HDR_SIZE) {
            eip_originator_drop(s);
            return n < 0 ? n : -EIO;
        }
        rcmd = eip_rd_le16(resp + 0);
        body_len = eip_rd_le16(resp + 2);
        rsess = eip_rd_le32(resp + 4);
        rstat = eip_rd_le32(resp + 8);
        if ((size_t)n < (size_t)EIP_ENCAP_HDR_SIZE + (size_t)body_len) {
            eip_originator_drop(s);
            return -EIO;
        }
        if (memcmp(resp + 12, ctx, sizeof(ctx)) != 0) {
            LOG_WARN("ethernetip",
                     "originator: Sender Context 불일치 응답 버림");
            continue;
        }
        if (rcmd != EIP_CMD_SENDRRDATA) {
            LOG_WARN("ethernetip",
                     "originator: Command 0x%04x 불일치 응답 버림",
                     (unsigned)rcmd);
            continue;
        }
        if (rsess != s->clients[0].session) {
            if (rstat == EIP_ENCAP_STATUS_INVALID_SESSION && rsess == 0) {
                LOG_WARN("ethernetip",
                         "originator: 세션 만료 응답 (status 0x%04x)",
                         (unsigned)rstat);
                eip_originator_drop(s);
                return -EPROTO;
            }
            LOG_WARN("ethernetip",
                     "originator: Session 0x%08x 불일치 응답 버림 (기대 0x%08x)",
                     (unsigned)rsess, (unsigned)s->clients[0].session);
            continue;
        }
        if (rstat != EIP_ENCAP_STATUS_SUCCESS) {
            LOG_WARN("ethernetip",
                     "originator: SendRRData encap status 0x%04x",
                     (unsigned)rstat);
            if (rstat == EIP_ENCAP_STATUS_INVALID_SESSION) {
                eip_originator_drop(s);
            }
            return -EPROTO;
        }

        payload = NULL;
        payload_len = 0;
        body = resp + EIP_ENCAP_HDR_SIZE;
        boff = 6; /* iface + timeout */
        if (boff + 2 > body_len) {
            return -EIO;
        }
        items = eip_rd_le16(body + boff);
        boff += 2;
        for (uint16_t i = 0; i < items; i++) {
            uint16_t type;
            uint16_t length;
            if (boff + 4 > body_len) {
                return -EIO;
            }
            type = eip_rd_le16(body + boff);
            length = eip_rd_le16(body + boff + 2);
            boff += 4;
            if (boff + length > body_len) {
                return -EIO;
            }
            if (type == EIP_ITEM_UNCONNECTED_DATA) {
                payload = body + boff;
                payload_len = length;
            }
            boff += length;
        }
        if (!payload || payload_len < 4) {
            return -EIO;
        }
        if (payload[0] != want_svc) {
            LOG_WARN("ethernetip",
                     "originator: CIP 응답 서비스 0x%02x 불일치 버림 (기대 0x%02x)",
                     (unsigned)payload[0], (unsigned)want_svc);
            continue;
        }
        break;
    }

    if (payload[2] != CIP_STATUS_SUCCESS) {
        return -EPROTO;
    }
    data_off = 4;
    if (payload[3] > 0) {
        data_off += 2u * payload[3];
    }
    if (data_off > payload_len) {
        return -EIO;
    }
    copy = payload_len - data_off;
    if (copy > cip_resp_cap) {
        copy = cip_resp_cap;
    }
    memcpy(cip_resp, payload + data_off, copy);
    *cip_resp_len = copy;
    return 0;
}

int eip_stack_explicit_get(eip_stack_t *s, uint16_t class_id, uint16_t instance,
                           uint16_t attribute, uint8_t *out, size_t *inout_len)
{
    if (!s || !out || !inout_len) {
        return -EINVAL;
    }
    if (s->cfg.mock) {
        /* Local loopback against our own objects */
        uint8_t path[EIP_PATH_MAX];
        size_t path_used = 0;
        if (build_cia_path(path, sizeof(path), &path_used, class_id, instance,
                           attribute, 1) != 0) {
            return -EINVAL;
        }
        uint8_t req[2 + EIP_PATH_MAX];
        req[0] = CIP_SVC_GET_ATTR_SINGLE;
        req[1] = (uint8_t)((path_used + 1) / 2);
        memcpy(req + 2, path, path_used);
        uint8_t resp[EIP_EXPLICIT_DATA_MAX + 8];
        size_t resp_len = 0;
        pthread_mutex_lock(&s->lock);
        eip_cip_route(s, req, 2 + path_used, resp, sizeof(resp), &resp_len);
        pthread_mutex_unlock(&s->lock);
        if (resp_len < 4 || resp[2] != CIP_STATUS_SUCCESS) {
            return -EIO;
        }
        size_t data_off = 4;
        size_t n = resp_len - data_off;
        if (n > *inout_len) {
            n = *inout_len;
        }
        memcpy(out, resp + data_off, n);
        *inout_len = n;
        return 0;
    }

    uint8_t path[EIP_PATH_MAX];
    size_t path_used = 0;
    if (build_cia_path(path, sizeof(path), &path_used, class_id, instance,
                       attribute, 1) != 0) {
        return -EINVAL;
    }
    uint8_t cip[2 + EIP_PATH_MAX];
    cip[0] = CIP_SVC_GET_ATTR_SINGLE;
    cip[1] = (uint8_t)((path_used + 1) / 2);
    memcpy(cip + 2, path, path_used);
    return originator_sendrr(s, cip, 2 + path_used, out, *inout_len, inout_len);
}

int eip_stack_explicit_set(eip_stack_t *s, uint16_t class_id, uint16_t instance,
                           uint16_t attribute, const uint8_t *data, size_t len)
{
    if (!s || !data) {
        return -EINVAL;
    }
    uint8_t path[EIP_PATH_MAX];
    size_t path_used = 0;
    if (build_cia_path(path, sizeof(path), &path_used, class_id, instance,
                       attribute, 1) != 0) {
        return -EINVAL;
    }
    uint8_t cip[2 + EIP_PATH_MAX + EIP_EXPLICIT_DATA_MAX];
    size_t cip_len = 0;
    cip[cip_len++] = CIP_SVC_SET_ATTR_SINGLE;
    cip[cip_len++] = (uint8_t)((path_used + 1) / 2);
    memcpy(cip + cip_len, path, path_used);
    cip_len += path_used;
    if (cip_len + len > sizeof(cip)) {
        return -ENOSPC;
    }
    memcpy(cip + cip_len, data, len);
    cip_len += len;

    if (s->cfg.mock) {
        uint8_t resp[64];
        size_t resp_len = 0;
        pthread_mutex_lock(&s->lock);
        eip_cip_route_auth(s, EIP_CIP_AUTH_SESSION | EIP_CIP_AUTH_SECURE, cip,
                           cip_len, resp, sizeof(resp), &resp_len);
        pthread_mutex_unlock(&s->lock);
        return (resp_len >= 4 && resp[2] == CIP_STATUS_SUCCESS) ? 0 : -EIO;
    }
    uint8_t out[8];
    size_t out_len = sizeof(out);
    return originator_sendrr(s, cip, cip_len, out, out_len, &out_len);
}

static int originator_read_tag(eip_stack_t *s, const uint8_t *path,
                               size_t path_used, uint8_t *raw, size_t raw_cap,
                               size_t *raw_len)
{
    uint8_t cip[2 + EIP_PATH_MAX + 2];
    size_t cip_len;

    if (path_used > EIP_PATH_MAX) {
        return -EINVAL;
    }
    cip[0] = CIP_SVC_READ_TAG;
    cip[1] = (uint8_t)((path_used + 1) / 2);
    memcpy(cip + 2, path, path_used);
    /* One element. The oracle and Logix5000 Data Access use a UINT count. */
    eip_wr_le16(cip + 2 + path_used, 1);
    cip_len = 2 + path_used + 2;
    *raw_len = raw_cap;
    return originator_sendrr(s, cip, cip_len, raw, raw_cap, raw_len);
}

int eip_stack_tag_read(eip_stack_t *s, const char *tag, uint8_t *out,
                       size_t *inout_len)
{
    if (!s || !tag || !out || !inout_len) {
        return -EINVAL;
    }
    /* Prefer CIP symbolic path; map locally to input assembly when adapter. */
    uint8_t path[EIP_PATH_MAX];
    size_t path_used = 0;
    if (eip_path_append_ansi_tag(path, sizeof(path), &path_used, tag) != 0) {
        return -EINVAL;
    }

    if (s->cfg.mock || s->cfg.role == EIP_ROLE_ADAPTER) {
        uint8_t cip[2 + EIP_PATH_MAX];
        cip[0] = CIP_SVC_GET_ATTR_SINGLE;
        cip[1] = (uint8_t)((path_used + 1) / 2);
        memcpy(cip + 2, path, path_used);
        uint8_t resp[EIP_EXPLICIT_DATA_MAX + 8];
        size_t resp_len = 0;
        pthread_mutex_lock(&s->lock);
        eip_cip_route(s, cip, 2 + path_used, resp, sizeof(resp), &resp_len);
        pthread_mutex_unlock(&s->lock);
        if (resp_len < 4 || resp[2] != CIP_STATUS_SUCCESS) {
            return -EIO;
        }
        size_t n = resp_len - 4;
        if (n > *inout_len) {
            n = *inout_len;
        }
        memcpy(out, resp + 4, n);
        *inout_len = n;
        return 0;
    }

    uint8_t raw[EIP_EXPLICIT_DATA_MAX];
    size_t raw_len = 0;
    int rc = originator_read_tag(s, path, path_used, raw, sizeof(raw), &raw_len);
    if (rc != 0) {
        return rc;
    }
    /* Response data is type UINT + value (ethernetip.md 9.5). Callers
     * receive the value; the type stays on the wire only. */
    if (raw_len < 2) {
        LOG_WARN("ethernetip", "Read Tag 응답에 데이터 타입 UINT 이 없음");
        return -EPROTO;
    }
    {
        size_t n = raw_len - 2;
        if (n > *inout_len) {
            n = *inout_len;
        }
        memcpy(out, raw + 2, n);
        *inout_len = n;
    }
    return 0;
}

int eip_stack_tag_write(eip_stack_t *s, const char *tag, const uint8_t *data,
                        size_t len)
{
    if (!s || !tag || !data) {
        return -EINVAL;
    }
    uint8_t path[EIP_PATH_MAX];
    size_t path_used = 0;
    if (eip_path_append_ansi_tag(path, sizeof(path), &path_used, tag) != 0) {
        return -EINVAL;
    }

    if (s->cfg.mock || s->cfg.role == EIP_ROLE_ADAPTER) {
        uint8_t cip[2 + EIP_PATH_MAX + EIP_EXPLICIT_DATA_MAX];
        size_t cip_len = 0;
        cip[cip_len++] = CIP_SVC_SET_ATTR_SINGLE;
        cip[cip_len++] = (uint8_t)((path_used + 1) / 2);
        memcpy(cip + cip_len, path, path_used);
        cip_len += path_used;
        if (cip_len + len > sizeof(cip)) {
            return -ENOSPC;
        }
        memcpy(cip + cip_len, data, len);
        cip_len += len;
        uint8_t resp[64];
        size_t resp_len = 0;
        pthread_mutex_lock(&s->lock);
        eip_cip_route_auth(s, EIP_CIP_AUTH_SESSION | EIP_CIP_AUTH_SECURE, cip,
                           cip_len, resp, sizeof(resp), &resp_len);
        pthread_mutex_unlock(&s->lock);
        return (resp_len >= 4 && resp[2] == CIP_STATUS_SUCCESS) ? 0 : -EIO;
    }

    /* Write Tag data is type UINT + element count UINT + value. The API
     * has no type argument, so the type is the one Read Tag just reported
     * and the count is one element. */
    uint8_t typed[8];
    size_t typed_len = sizeof(typed);
    int rc = originator_read_tag(s, path, path_used, typed, sizeof(typed),
                                 &typed_len);
    uint16_t typ;
    uint8_t cip[2 + EIP_PATH_MAX + 4 + EIP_EXPLICIT_DATA_MAX];
    size_t cip_len = 0;
    uint8_t out[8];
    size_t out_len;
    if (rc != 0) {
        return rc;
    }
    if (typed_len < 2) {
        LOG_WARN("ethernetip", "Write Tag 전에 Read Tag 타입을 얻지 못함");
        return -EPROTO;
    }
    typ = eip_rd_le16(typed);
    cip[cip_len++] = CIP_SVC_WRITE_TAG;
    cip[cip_len++] = (uint8_t)((path_used + 1) / 2);
    memcpy(cip + cip_len, path, path_used);
    cip_len += path_used;
    eip_wr_le16(cip + cip_len, typ);
    cip_len += 2;
    eip_wr_le16(cip + cip_len, 1);
    cip_len += 2;
    if (cip_len + len > sizeof(cip)) {
        return -ENOSPC;
    }
    memcpy(cip + cip_len, data, len);
    cip_len += len;
    out_len = sizeof(out);
    return originator_sendrr(s, cip, cip_len, out, out_len, &out_len);
}
