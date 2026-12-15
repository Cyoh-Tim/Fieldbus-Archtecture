#include "eip_endian.h"
#include "eip_internal.h"
#include "eip_sec.h"

#include <errno.h>
#include <string.h>

#include "logger.h"

static void encap_hdr(uint8_t *out, uint16_t cmd, uint16_t length,
                      uint32_t session, uint32_t status, const uint8_t ctx[8])
{
    eip_wr_le16(out + 0, cmd);
    eip_wr_le16(out + 2, length);
    eip_wr_le32(out + 4, session);
    eip_wr_le32(out + 8, status);
    if (ctx) {
        memcpy(out + 12, ctx, 8);
    } else {
        memset(out + 12, 0, 8);
    }
    eip_wr_le32(out + 20, 0);
}

/* Vol 2 socket address: sin_family, sin_port, sin_addr are big-endian. */
static void wr_encap_sockaddr(uint8_t *p, uint16_t port, uint32_t ip_host)
{
    p[0] = 0x00;
    p[1] = 0x02; /* AF_INET */
    p[2] = (uint8_t)((port >> 8) & 0xff);
    p[3] = (uint8_t)(port & 0xff);
    p[4] = (uint8_t)((ip_host >> 24) & 0xff);
    p[5] = (uint8_t)((ip_host >> 16) & 0xff);
    p[6] = (uint8_t)((ip_host >> 8) & 0xff);
    p[7] = (uint8_t)(ip_host & 0xff);
    memset(p + 8, 0, 8);
}

/* Same layout as wr_encap_sockaddr. Port 0 or address 0 is not a destination. */
static int rd_sockaddr_to(const uint8_t *p, size_t n, uint32_t *ip_host,
                          uint16_t *port)
{
    if (n < 16 || p[0] != 0x00 || p[1] != 0x02) {
        return -1;
    }
    *port = (uint16_t)(((uint16_t)p[2] << 8) | p[3]);
    *ip_host = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
               ((uint32_t)p[6] << 8) | (uint32_t)p[7];
    if (*port == 0 || *ip_host == 0) {
        return -1;
    }
    return 0;
}

static void rr_io_reset(eip_stack_t *s)
{
    s->rr_originator_ip = 0;
    s->rr_t2o_sockaddr = 0;
    s->rr_t2o_ip = 0;
    s->rr_t2o_port = 0;
    s->rr_reply_t2o_sockaddr = 0;
    s->rr_reply_t2o_ip = 0;
    s->rr_reply_t2o_port = 0;
}

static uint32_t encap_owner_ip(const eip_stack_t *s, uint32_t owner_id)
{
    unsigned slot;
    if (owner_id == 0 || owner_id == EIP_ENCAP_OWNER_MOCK) {
        return 0;
    }
    slot = owner_id & 0x0fffffffu;
    if ((owner_id & 0xF0000000u) == EIP_ENCAP_OWNER_TCP) {
        if (slot == 0 || slot > EIP_TCP_CLIENTS_MAX) {
            return 0;
        }
        if (!s->clients[slot - 1].active) {
            return 0;
        }
        return s->clients[slot - 1].peer_ip;
    }
    if ((owner_id & 0xF0000000u) == EIP_ENCAP_OWNER_TLS) {
        if (slot == 0 || slot > EIP_TLS_CLIENTS_MAX) {
            return 0;
        }
        if (!s->tls_clients[slot - 1].active) {
            return 0;
        }
        return s->tls_clients[slot - 1].peer_ip;
    }
    return 0;
}

static int build_list_identity(eip_stack_t *s, uint8_t *payload, size_t cap,
                               size_t *out_len)
{
    /* CPF: 1 item — Identity */
    if (cap < 60) {
        return -ENOSPC;
    }
    size_t off = 0;
    eip_wr_le16(payload + off, 1);
    off += 2;
    eip_wr_le16(payload + off, 0x000C); /* ListIdentity response item */
    off += 2;
    size_t len_at = off;
    off += 2; /* fill later */

    eip_wr_le16(payload + off, 1); /* encap protocol version */
    off += 2;
    {
        /* Arrival address when the request came in on a socket; otherwise
         * the configured bind address. 0.0.0.0 stays 0 only if neither is
         * a unicast address. */
        uint32_t ip = s->encap_local_ip ? s->encap_local_ip : s->bind_ip_host;
        if (ip == 0xffffffffu) {
            ip = 0;
        }
        wr_encap_sockaddr(payload + off, (uint16_t)s->cfg.tcp_port, ip);
    }
    off += 16;
    eip_wr_le16(payload + off, s->cfg.vendor_id);
    off += 2;
    eip_wr_le16(payload + off, s->cfg.device_type);
    off += 2;
    eip_wr_le16(payload + off, s->cfg.product_code);
    off += 2;
    payload[off++] = s->cfg.major_rev;
    payload[off++] = s->cfg.minor_rev;
    eip_wr_le16(payload + off, eip_identity_status(s));
    off += 2;
    eip_wr_le32(payload + off, s->cfg.serial_number);
    off += 4;
    size_t n = strlen(s->cfg.product_name);
    if (n > 32) {
        n = 32;
    }
    payload[off++] = (uint8_t)n;
    memcpy(payload + off, s->cfg.product_name, n);
    off += n;
    payload[off++] = eip_identity_state(s);

    eip_wr_le16(payload + len_at, (uint16_t)(off - (len_at + 2)));
    *out_len = off;
    return 0;
}

static int session_find(const eip_stack_t *s, uint32_t session)
{
    if (session == 0) {
        return -1;
    }
    for (int i = 0; i < s->n_sessions && i < EIP_CLASS3_SESSIONS_MAX; i++) {
        if (s->sessions[i].handle == session) {
            return i;
        }
    }
    return -1;
}

static int session_owned(const eip_stack_t *s, uint32_t session,
                         uint32_t owner_id)
{
    int i = session_find(s, session);
    if (i < 0) {
        return 0;
    }
    return s->sessions[i].owner_id == owner_id;
}

static uint32_t session_handle_for_owner(const eip_stack_t *s, uint32_t owner_id)
{
    if (owner_id == 0) {
        return 0;
    }
    for (int i = 0; i < s->n_sessions && i < EIP_CLASS3_SESSIONS_MAX; i++) {
        if (s->sessions[i].owner_id == owner_id) {
            return s->sessions[i].handle;
        }
    }
    return 0;
}

static uint32_t session_new_handle(eip_stack_t *s)
{
    for (int n = 0; n < EIP_CLASS3_SESSIONS_MAX + 8; n++) {
        uint32_t seq = s->next_session++;
        if (seq == 0) {
            seq = s->next_session++;
        }
        uint32_t h = seq ^ s->session_secret;
        if (h != 0 && session_find(s, h) < 0) {
            return h;
        }
    }
    return 0;
}

static uint32_t session_alloc(eip_stack_t *s, uint32_t owner_id)
{
    if (owner_id == 0) {
        return 0;
    }
    uint32_t existing = session_handle_for_owner(s, owner_id);
    if (existing != 0) {
        return existing;
    }
    if (s->n_sessions >= EIP_CLASS3_SESSIONS_MAX) {
        return 0;
    }
    uint32_t h = session_new_handle(s);
    if (h == 0) {
        return 0;
    }
    s->sessions[s->n_sessions].handle = h;
    s->sessions[s->n_sessions].owner_id = owner_id;
    s->n_sessions++;
    return h;
}

static void session_drop(eip_stack_t *s, uint32_t session, uint32_t owner_id)
{
    int i = session_find(s, session);
    if (i < 0 || s->sessions[i].owner_id != owner_id) {
        return;
    }
    s->sessions[i] = s->sessions[s->n_sessions - 1];
    s->n_sessions--;
}

void eip_encap_drop_owner(eip_stack_t *s, uint32_t owner_id)
{
    if (!s || owner_id == 0) {
        return;
    }
    int i = 0;
    while (i < s->n_sessions) {
        if (s->sessions[i].owner_id == owner_id) {
            s->sessions[i] = s->sessions[s->n_sessions - 1];
            s->n_sessions--;
            continue;
        }
        i++;
    }
}

static int handle_sendrr(eip_stack_t *s, uint32_t session, uint32_t owner_id,
                         const uint8_t *body, size_t body_len,
                         uint8_t *resp_body, size_t resp_cap, size_t *resp_len,
                         uint32_t *encap_status)
{
    /* interface handle(4) + timeout(2) + CPF */
    if (body_len < 6) {
        return -EINVAL;
    }
    if (!session_owned(s, session, owner_id)) {
        if (encap_status) {
            *encap_status = EIP_ENCAP_STATUS_INVALID_SESSION;
        }
        return -EINVAL;
    }
    size_t off = 6;
    if (off + 2 > body_len) {
        return -EINVAL;
    }
    uint16_t items = eip_rd_le16(body + off);
    off += 2;
    const uint8_t *cip = NULL;
    size_t cip_len = 0;
    const uint8_t *mac = NULL;
    size_t mac_len = 0;
    /* Originator of this TCP/TLS session, plus optional T->O sockaddr.
     * Cleared before every return so a later request cannot reuse it. */
    rr_io_reset(s);
    s->rr_originator_ip = encap_owner_ip(s, owner_id);
    for (uint16_t i = 0; i < items; i++) {
        if (off + 4 > body_len) {
            rr_io_reset(s);
            return -EINVAL;
        }
        uint16_t type = eip_rd_le16(body + off);
        uint16_t length = eip_rd_le16(body + off + 2);
        off += 4;
        if (off + length > body_len) {
            rr_io_reset(s);
            return -EINVAL;
        }
        if (type == EIP_ITEM_UNCONNECTED_DATA) {
            cip = body + off;
            cip_len = length;
        } else if (type == EIP_SEC_ITEM_INTEGRITY) {
            mac = body + off;
            mac_len = length;
        } else if (type == EIP_ITEM_SOCKADDR_TO && !s->rr_t2o_sockaddr) {
            uint32_t ip = 0;
            uint16_t port = 0;
            if (rd_sockaddr_to(body + off, length, &ip, &port) == 0) {
                s->rr_t2o_sockaddr = 1;
                s->rr_t2o_ip = ip;
                s->rr_t2o_port = port;
            } else {
                LOG_WARN("ethernetip",
                         "Sockaddr Info T->O ignored (len=%u)", length);
            }
        }
        off += length;
    }
    if (!cip || cip_len < 2) {
        rr_io_reset(s);
        return -EINVAL;
    }

    if (eip_sec_check_ucmm(s, session, cip, cip_len, mac, mac_len) != 0) {
        /* Privilege / security failure as CIP-shaped bare reply via empty */
        uint8_t err[6];
        err[0] = (uint8_t)(cip[0] | CIP_SVC_REPLY);
        err[1] = 0;
        err[2] = CIP_STATUS_PRIVILEGE;
        err[3] = 0;
        size_t r = 0;
        eip_wr_le32(resp_body + r, 0);
        r += 4;
        eip_wr_le16(resp_body + r, 0);
        r += 2;
        eip_wr_le16(resp_body + r, 2);
        r += 2;
        eip_wr_le16(resp_body + r, EIP_ITEM_NULL_ADDR);
        r += 2;
        eip_wr_le16(resp_body + r, 0);
        r += 2;
        eip_wr_le16(resp_body + r, EIP_ITEM_UNCONNECTED_DATA);
        r += 2;
        eip_wr_le16(resp_body + r, 4);
        r += 2;
        memcpy(resp_body + r, err, 4);
        r += 4;
        *resp_len = r;
        rr_io_reset(s);
        return 0;
    }

    /* Largest Assembly attr 3 plus the Message Router header. The old
     * 504+64 byte cap turned a 1000-byte Get into CIP status 0x02. */
    uint8_t cip_resp[EIP_ASSEMBLY_SIZE_MAX + 64];
    size_t cip_resp_len = 0;
    /* Session ownership was checked above. Class 0 is lab-open; class ≥1
     * mutating UCMM already passed eip_sec_check_ucmm (HMAC). */
    eip_cip_route_auth(s, EIP_CIP_AUTH_SESSION | EIP_CIP_AUTH_SECURE, cip,
                       cip_len, cip_resp, sizeof(cip_resp), &cip_resp_len);

    size_t mac_item_len = 0;
    uint8_t mac_item[4 + EIP_HMAC_LEN];
    if (eip_sec_required(s) && eip_sec_service_needs_mac(cip[0])) {
        mac_item_len = eip_sec_append_mac_item(s, session, cip_resp,
                                               cip_resp_len, mac_item,
                                               sizeof(mac_item));
    }

    size_t sa_item_len = s->rr_reply_t2o_sockaddr ? 20u : 0u;
    uint16_t item_count = (uint16_t)(2u + (mac_item_len ? 1u : 0u) +
                                     (sa_item_len ? 1u : 0u));
    if (resp_cap < 6 + 2 + 8 + cip_resp_len + mac_item_len + sa_item_len) {
        rr_io_reset(s);
        return -ENOSPC;
    }
    size_t r = 0;
    eip_wr_le32(resp_body + r, 0);
    r += 4;
    eip_wr_le16(resp_body + r, 0);
    r += 2;
    eip_wr_le16(resp_body + r, item_count);
    r += 2;
    eip_wr_le16(resp_body + r, EIP_ITEM_NULL_ADDR);
    r += 2;
    eip_wr_le16(resp_body + r, 0);
    r += 2;
    eip_wr_le16(resp_body + r, EIP_ITEM_UNCONNECTED_DATA);
    r += 2;
    eip_wr_le16(resp_body + r, (uint16_t)cip_resp_len);
    r += 2;
    memcpy(resp_body + r, cip_resp, cip_resp_len);
    r += cip_resp_len;
    if (sa_item_len) {
        eip_wr_le16(resp_body + r, EIP_ITEM_SOCKADDR_TO);
        r += 2;
        eip_wr_le16(resp_body + r, 16);
        r += 2;
        wr_encap_sockaddr(resp_body + r, s->rr_reply_t2o_port,
                          s->rr_reply_t2o_ip);
        r += 16;
    }
    if (mac_item_len) {
        memcpy(resp_body + r, mac_item, mac_item_len);
        r += mac_item_len;
    }
    *resp_len = r;
    rr_io_reset(s);
    return 0;
}

int eip_encap_process(eip_stack_t *s, const uint8_t *req, size_t req_len,
                      uint8_t *resp, size_t resp_cap, size_t *resp_len,
                      uint32_t owner_id)
{
    if (resp_len) {
        *resp_len = 0;
    }
    if (!req || req_len < EIP_ENCAP_HDR_SIZE || !resp || !resp_len) {
        return -EINVAL;
    }
    if (resp_cap < EIP_ENCAP_HDR_SIZE) {
        return -ENOSPC;
    }

    uint16_t cmd = eip_rd_le16(req + 0);
    uint16_t length = eip_rd_le16(req + 2);
    uint32_t session = eip_rd_le32(req + 4);
    const uint8_t *ctx = req + 12;
    const uint8_t *body = req + EIP_ENCAP_HDR_SIZE;
    /* Fail closed: claimed Encaps length must fit the received buffer.
     * Do not clamp and process a truncated PDU. */
    if ((size_t)EIP_ENCAP_HDR_SIZE + (size_t)length > req_len) {
        return -EINVAL;
    }
    /* Header Options must be 0 (ethernetip.md 5.1). A non-zero value is
     * discarded: no reply, and the command is not processed. */
    if (eip_rd_le32(req + 20) != 0) {
        return 0;
    }

    uint8_t body_resp[EIP_TCP_BUF_MAX];
    size_t body_len = 0;
    uint32_t status = EIP_ENCAP_STATUS_SUCCESS;
    uint32_t out_session = session;

    switch (cmd) {
    case EIP_CMD_NOP:
        /* Keep-alive. The body is ignored and there is no reply. */
        *resp_len = 0;
        return 0;

    case EIP_CMD_REGISTERSESSION: {
        uint16_t ver = 1;
        uint16_t opt = 0;
        if (length >= 4) {
            ver = eip_rd_le16(body);
            opt = eip_rd_le16(body + 2);
        }
        /* Response data names the highest supported revision.
         * Unsupported version and non-zero option flags are both 0x0069.
         * No session is issued. */
        eip_wr_le16(body_resp, 1);
        eip_wr_le16(body_resp + 2, 0);
        body_len = 4;
        if (length >= 4 && (ver == 0 || ver > 1 || opt != 0)) {
            status = EIP_ENCAP_STATUS_UNSUPPORTED_REV;
            out_session = 0;
            break;
        }
        out_session = session_alloc(s, owner_id);
        if (out_session == 0) {
            status = EIP_ENCAP_STATUS_INVALID_CMD;
            body_len = 0;
            break;
        }
        break;
    }

    case EIP_CMD_UNREGISTERSESSION:
        /* This connection's session: no reply, drop it, caller closes
         * this TCP/TLS connection. A missing handle or another
         * connection's session is status 0x0064. Nothing is deleted
         * and this TCP stays open. */
        if (session_owned(s, session, owner_id)) {
            session_drop(s, session, owner_id);
            *resp_len = 0;
            return -ECONNRESET;
        }
        status = EIP_ENCAP_STATUS_INVALID_SESSION;
        body_len = 0;
        break;

    case EIP_CMD_LISTIDENTITY:
        if (build_list_identity(s, body_resp, sizeof(body_resp), &body_len) !=
            0) {
            status = EIP_ENCAP_STATUS_INVALID_CMD;
            body_len = 0;
        }
        break;

    case EIP_CMD_LISTINTERFACES:
        /* Non-CIP interfaces. A CIP device reports an empty list. */
        eip_wr_le16(body_resp, 0);
        body_len = 2;
        break;

    case EIP_CMD_LISTSERVICES:
        /* one service: Communications */
        eip_wr_le16(body_resp, 1);
        eip_wr_le16(body_resp + 2, 0x0100);
        eip_wr_le16(body_resp + 4, 20);
        eip_wr_le16(body_resp + 6, 1); /* version */
        eip_wr_le16(body_resp + 8, 0x0120); /* TCP + UDP caps */
        memset(body_resp + 10, 0, 16);
        memcpy(body_resp + 10, "Communications", 14);
        body_len = 26;
        break;

    case EIP_CMD_SENDRRDATA: {
        uint32_t sendrr_st = EIP_ENCAP_STATUS_INVALID_CMD;
        if (handle_sendrr(s, session, owner_id, body, length, body_resp,
                          sizeof(body_resp), &body_len, &sendrr_st) != 0) {
            status = sendrr_st;
            body_len = 0;
        }
        break;
    }

    case EIP_CMD_SENDUNITDATA:
        /* Class 3 connected explicit is not implemented; T11-7 rejects
         * that Forward Open. A registered session has no connection to
         * answer, so there is no encapsulation reply. An unregistered
         * or foreign handle is status 0x0064. */
        if (!session_owned(s, session, owner_id)) {
            status = EIP_ENCAP_STATUS_INVALID_SESSION;
            body_len = 0;
            break;
        }
        *resp_len = 0;
        return 0;

    default:
        status = EIP_ENCAP_STATUS_INVALID_CMD;
        body_len = 0;
        break;
    }

    if (EIP_ENCAP_HDR_SIZE + body_len > resp_cap) {
        return -ENOSPC;
    }
    encap_hdr(resp, cmd, (uint16_t)body_len, out_session, status, ctx);
    if (body_len) {
        memcpy(resp + EIP_ENCAP_HDR_SIZE, body_resp, body_len);
    }
    *resp_len = EIP_ENCAP_HDR_SIZE + body_len;
    return 0;
}
