#include "pn_internal.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "logger.h"
#include "pn_endian.h"

static const uint8_t k_dcp_mc[6] = {0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00};

typedef struct {
    uint8_t *p;
    size_t cap;
    size_t n;
} wr_t;

static int wr_ok(wr_t *w, size_t add)
{
    return w->n + add <= w->cap;
}

static void wr_u8(wr_t *w, uint8_t v)
{
    if (wr_ok(w, 1)) {
        w->p[w->n++] = v;
    } else {
        w->n = w->cap + 1;
    }
}

static void wr_be16(wr_t *w, uint16_t v)
{
    wr_u8(w, (uint8_t)(v >> 8));
    wr_u8(w, (uint8_t)v);
}

static void wr_bytes(wr_t *w, const void *s, size_t n)
{
    if (!wr_ok(w, n)) {
        w->n = w->cap + 1;
        return;
    }
    memcpy(w->p + w->n, s, n);
    w->n += n;
}

static void wr_pad_even(wr_t *w, size_t payload_len)
{
    if (payload_len & 1u) {
        wr_u8(w, 0);
    }
}

/* Identify.res / Get.res / Hello.req block: BlockInfo then value.
 * DCPBlockLength includes BlockInfo and excludes the odd-length pad. */
static void wr_block(wr_t *w, uint8_t opt, uint8_t sub, uint16_t block_info,
                     const void *data, size_t dlen)
{
    uint16_t blen = (uint16_t)(2u + dlen);
    wr_u8(w, opt);
    wr_u8(w, sub);
    wr_be16(w, blen);
    wr_be16(w, block_info);
    wr_bytes(w, data, dlen);
    wr_pad_even(w, blen);
}

static int parse_hdr(const uint8_t *p, size_t n, uint16_t *fid, uint8_t *sid,
                     uint8_t *st, uint32_t *xid, uint16_t *delay,
                     uint16_t *dlen, const uint8_t **blocks)
{
    if (n < 10) {
        return -EINVAL;
    }
    *fid = pn_rd_be16(p);
    *sid = p[2];
    *st = p[3];
    *xid = pn_rd_be32(p + 4);
    *delay = pn_rd_be16(p + 8);
    if (n < 12) {
        return -EINVAL;
    }
    *dlen = pn_rd_be16(p + 10);
    *blocks = p + 12;
    if (12u + *dlen > n) {
        return -EINVAL;
    }
    return 0;
}

static int is_hex_lc(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

int pn_dcp_name_ok(const uint8_t *name, size_t n)
{
    if (!name || n == 0 || n > PN_STATION_NAME_MAX) {
        return 0;
    }
    /* Reserved PortName: "port-" + exactly 3 hex digits (+ optional rest). */
    if (n >= 8 && memcmp(name, "port-", 5) == 0 && is_hex_lc(name[5]) &&
        is_hex_lc(name[6]) && is_hex_lc(name[7]) &&
        (n == 8 || name[8] == '-')) {
        return 0;
    }

    int labels = 0;
    int ip_like = 1;
    int ip_octets = 0;
    size_t i = 0;
    while (i < n) {
        if (name[i] == '.') {
            return 0; /* empty label */
        }
        size_t start = i;
        int all_digit = 1;
        while (i < n && name[i] != '.') {
            uint8_t c = name[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-')) {
                return 0;
            }
            if (c < '0' || c > '9') {
                all_digit = 0;
            }
            i++;
        }
        size_t lab = i - start;
        if (lab < 1 || lab > 63) {
            return 0;
        }
        if (name[start] == '-' || name[i - 1] == '-') {
            return 0;
        }
        labels++;
        if (ip_like && all_digit && lab <= 3 && ip_octets < 4) {
            int v = 0;
            for (size_t k = start; k < i; k++) {
                v = v * 10 + (name[k] - '0');
            }
            if (v > 255) {
                ip_like = 0;
            } else {
                ip_octets++;
            }
        } else {
            ip_like = 0;
        }
        if (i < n) {
            if (name[i] != '.') {
                return 0;
            }
            i++;
            if (i == n) {
                return 0; /* trailing dot */
            }
        }
    }
    if (ip_like && ip_octets == 4 && labels == 4) {
        return 0;
    }
    return labels >= 1;
}

/* HMAC over FrameID..end excluding the Security block itself. */
static int extract_hmac_and_body(const uint8_t *payload, size_t plen,
                                 uint8_t mac[PN_HMAC_LEN], uint8_t *body,
                                 size_t *body_len)
{
    uint16_t fid, dlen, delay;
    uint8_t sid, st;
    uint32_t xid;
    const uint8_t *blocks;
    if (parse_hdr(payload, plen, &fid, &sid, &st, &xid, &delay, &dlen,
                  &blocks) != 0) {
        return -EINVAL;
    }

    uint8_t rebuilt[PN_FRAME_MAX];
    wr_t w = {rebuilt, sizeof(rebuilt), 0};
    wr_be16(&w, fid);
    wr_u8(&w, sid);
    wr_u8(&w, st);
    wr_bytes(&w, payload + 4, 4);
    wr_be16(&w, delay);
    size_t dlen_off = w.n;
    wr_be16(&w, 0);

    int have_mac = 0;
    size_t off = 0;
    while (off + 4 <= dlen) {
        uint8_t opt = blocks[off];
        uint8_t sub = blocks[off + 1];
        uint16_t bl = pn_rd_be16(blocks + off + 2);
        size_t total = 4u + bl + (bl & 1u);
        if (off + total > dlen) {
            return -EINVAL;
        }
        if (opt == PN_DCP_OPT_SEC && sub == PN_DCP_SUB_SEC_HMAC) {
            if (bl != PN_HMAC_LEN) {
                return -EINVAL;
            }
            memcpy(mac, blocks + off + 4, PN_HMAC_LEN);
            have_mac = 1;
        } else {
            wr_bytes(&w, blocks + off, total);
        }
        off += total;
    }
    if (!have_mac) {
        return -ENOENT;
    }
    {
        size_t cap = w.cap;
        if (w.n > cap) {
            return -EINVAL;
        }
    }
    if (w.n < 12) {
        return -EINVAL;
    }
    uint16_t new_dlen = (uint16_t)(w.n - 12);
    pn_wr_be16(rebuilt + dlen_off, new_dlen);
    memcpy(body, rebuilt, w.n);
    *body_len = w.n;
    return 0;
}

static int dcp_require_integrity(const pn_stack_t *s)
{
#ifdef PN_ENFORCE_SECURITY_CLASS
    return 1;
#else
    return s->cfg.security_class >= PN_VENDOR_INTEGRITY ||
           s->cfg.enforce_security_class;
#endif
}

int pn_dcp_verify_set(const pn_stack_t *s, const uint8_t *payload, size_t plen)
{
    if (!dcp_require_integrity(s)) {
        return 0;
    }
    uint8_t mac[PN_HMAC_LEN];
    uint8_t body[PN_FRAME_MAX];
    size_t body_len = 0;
    if (extract_hmac_and_body(payload, plen, mac, body, &body_len) != 0) {
        return -EPERM;
    }
    return pn_sec_ok(s, body, body_len, mac) ? 0 : -EPERM;
}

static int ar_in_operation(const pn_stack_t *s)
{
    return s->ar.established != 0;
}

static void note_abort(int *abort_code2, int code)
{
    if (abort_code2 && *abort_code2 == 0) {
        *abort_code2 = code;
    }
}

/* Factory communication parameters are an empty NameOfStation and
 * 0.0.0.0, not the values from pn_stack_create. */
static void clear_comm_factory(pn_stack_t *s, int *ip_changed)
{
    uint32_t old_ip = s->cfg.ip;
    s->cfg.station_name[0] = '\0';
    s->cfg.ip = 0;
    s->cfg.netmask = 0;
    s->cfg.gateway = 0;
    if (old_ip != 0) {
        *ip_changed = 1;
    }
    LOG_INFO("pn_dcp", "Reset communication parameters: empty name, ip 0.0.0.0");
}

static void clear_im_factory(pn_stack_t *s)
{
    memset(s->im1_function, ' ', sizeof(s->im1_function));
    memset(s->im1_location, ' ', sizeof(s->im1_location));
    memset(s->im2_date, ' ', sizeof(s->im2_date));
    memset(s->im3_desc, ' ', sizeof(s->im3_desc));
    memset(s->im4_sig, 0, sizeof(s->im4_sig));
}

static int ip_suite_same(const pn_stack_t *s, const uint8_t *val, size_t vlen)
{
    if (!val || vlen < 12) {
        return 0;
    }
    return pn_rd_be32(val) == s->cfg.ip && pn_rd_be32(val + 4) == s->cfg.netmask &&
           pn_rd_be32(val + 8) == s->cfg.gateway;
}

/* ResetToFactory mode is BlockQualifier >> 1.
 * 1 = I&M1–4, 2 = name+IP, 3/4/8/9 = all of those.
 * 0, 5–7, and >=10 are reserved: change nothing, BlockError 0x03.
 * Reset Factory Settings (5/5) is all supported, ignoring the mode.
 * An accepted reset aborts an AR (ErrorCode2 0x20). The cleared fields
 * are erased from nonvolatile storage when a store is attached. */
static uint8_t apply_reset(pn_stack_t *s, int factory_settings, uint16_t qual,
                           int *ip_changed, int *abort_code2)
{
    int comm = 0;
    int im = 0;
    if (factory_settings) {
        comm = 1;
        im = 1;
    } else {
        unsigned mode = (unsigned)qual >> 1;
        if (mode == 1) {
            im = 1;
        } else if (mode == 2) {
            comm = 1;
        } else if (mode == 3 || mode == 4 || mode == 8 || mode == 9) {
            comm = 1;
            im = 1;
        } else {
            return PN_DCP_BLOCK_ERR_SUB_NOT_SET;
        }
    }
    if (comm) {
        clear_comm_factory(s, ip_changed);
    }
    if (im) {
        clear_im_factory(s);
    }
    pn_nvm_after_reset(s, comm, im);
    if (comm) {
        pn_os_apply_configured_ip(s);
    }
    if (ar_in_operation(s)) {
        note_abort(abort_code2, 0x20);
    }
    return PN_DCP_BLOCK_ERR_OK;
}

/* Set.req value is BlockQualifier(2) + payload. Returns BlockError.
 * *ip_changed is set when cfg.ip actually changes (Hello follows).
 * *abort_code2 is 0x1F (name) or 0x20 (reset) when an active AR must be
 * released after the Set.res is sent. The first reason wins. */
static uint8_t apply_set_block(pn_stack_t *s, uint8_t opt, uint8_t sub,
                               uint16_t qual, const uint8_t *val, size_t vlen,
                               int *ip_changed, int *abort_code2)
{
    if (opt == PN_DCP_OPT_IP) {
        if (sub == PN_DCP_SUB_IP_MAC) {
            return PN_DCP_BLOCK_ERR_SUB_NOT_SET;
        }
        if (sub != PN_DCP_SUB_IP_PARAM) {
            return PN_DCP_BLOCK_ERR_SUB_UNSUP;
        }
        /* Same suite is not a change (CMINA case 24). A different value
         * during an AR is rejected and the AR stays (case 26). */
        if (ip_suite_same(s, val, vlen)) {
            /* Still commit the qualifier. Temporary clears the stored suite
             * even when the running value does not change (p-net). */
            pn_nvm_after_ip(s, (qual & 1) != 0);
            return PN_DCP_BLOCK_ERR_OK;
        }
        if (ar_in_operation(s)) {
            return PN_DCP_BLOCK_ERR_IN_OPERATION;
        }
        if (vlen < 12) {
            return PN_DCP_BLOCK_ERR_SUB_NOT_SET;
        }
        uint32_t ip = pn_rd_be32(val);
        if (ip != s->cfg.ip) {
            *ip_changed = 1;
        }
        s->cfg.ip = ip;
        s->cfg.netmask = pn_rd_be32(val + 4);
        s->cfg.gateway = pn_rd_be32(val + 8);
        /* Bit 0 set = permanent. Temporary zeros the stored suite. */
        pn_nvm_after_ip(s, (qual & 1) != 0);
        pn_os_apply_configured_ip(s);
        LOG_INFO("pn_dcp", "IP set %u.%u.%u.%u", (s->cfg.ip >> 24) & 0xff,
                 (s->cfg.ip >> 16) & 0xff, (s->cfg.ip >> 8) & 0xff,
                 s->cfg.ip & 0xff);
        return PN_DCP_BLOCK_ERR_OK;
    }
    if (opt == PN_DCP_OPT_DEV) {
        if (sub == PN_DCP_SUB_DEV_NAME) {
            if (!val || vlen == 0 || !pn_dcp_name_ok(val, vlen)) {
                LOG_WARN("pn_dcp", "DCP Set NameOfStation invalid — 거부");
                return PN_DCP_BLOCK_ERR_SUB_NOT_SET;
            }
            size_t cur = strlen(s->cfg.station_name);
            if (vlen == cur && memcmp(val, s->cfg.station_name, cur) == 0) {
                pn_nvm_after_name(s, (qual & 1) != 0);
                return PN_DCP_BLOCK_ERR_OK;
            }
            /* Reject only when this AR asked for it. Otherwise accept
             * and abort (CMINA case 27/28, ErrorCode2 0x1F). */
            if (ar_in_operation(s) && s->ar.reject_dcp_set) {
                return PN_DCP_BLOCK_ERR_IN_OPERATION;
            }
            size_t n = vlen < PN_STATION_NAME_MAX ? vlen : PN_STATION_NAME_MAX;
            memcpy(s->cfg.station_name, val, n);
            s->cfg.station_name[n] = '\0';
            pn_nvm_after_name(s, (qual & 1) != 0);
            LOG_INFO("pn_dcp", "NameOfStation=%s", s->cfg.station_name);
            if (ar_in_operation(s)) {
                note_abort(abort_code2, 0x1F);
            }
            return PN_DCP_BLOCK_ERR_OK;
        }
        if (sub == PN_DCP_SUB_DEV_TYPE || sub == PN_DCP_SUB_DEV_ID ||
            sub == PN_DCP_SUB_DEV_ROLE || sub == PN_DCP_SUB_DEV_OPTS) {
            return PN_DCP_BLOCK_ERR_SUB_NOT_SET;
        }
        return PN_DCP_BLOCK_ERR_SUB_UNSUP;
    }
    if (opt == PN_DCP_OPT_CTRL) {
        /* Start/Stop bracket a transaction. Blocks are applied as they
         * are read, so the markers themselves have no extra effect. */
        if (sub == PN_DCP_SUB_CTRL_START || sub == PN_DCP_SUB_CTRL_STOP) {
            return PN_DCP_BLOCK_ERR_OK;
        }
        if (sub == PN_DCP_SUB_CTRL_SIGNAL) {
            LOG_INFO("pn_dcp", "DCP Signal accepted (LED flash stub)");
            return PN_DCP_BLOCK_ERR_OK;
        }
        if (sub == PN_DCP_SUB_CTRL_FACTORY || sub == PN_DCP_SUB_CTRL_RESET) {
            return apply_reset(s, sub == PN_DCP_SUB_CTRL_FACTORY, qual, ip_changed,
                               abort_code2);
        }
        if (sub == PN_DCP_SUB_CTRL_RESPONSE) {
            return PN_DCP_BLOCK_ERR_SUB_NOT_SET;
        }
        return PN_DCP_BLOCK_ERR_SUB_UNSUP;
    }
    return PN_DCP_BLOCK_ERR_OPT_UNSUP;
}

static void wr_set_response(wr_t *w, uint8_t opt, uint8_t sub, uint8_t err)
{
    wr_u8(w, PN_DCP_OPT_CTRL);
    wr_u8(w, PN_DCP_SUB_CTRL_RESPONSE);
    wr_be16(w, 3);
    wr_u8(w, opt);
    wr_u8(w, sub);
    wr_u8(w, err);
    wr_u8(w, 0); /* odd DCPBlockLength pad; included in DCPDataLength */
}

static int ident_filters_match(const pn_stack_t *s, const uint8_t *blocks,
                               uint16_t dlen)
{
    size_t off = 0;
    while (off + 4 <= dlen) {
        uint8_t o = blocks[off];
        uint8_t su = blocks[off + 1];
        uint16_t bl = pn_rd_be16(blocks + off + 2);
        size_t total = 4u + bl + (bl & 1u);
        if (off + total > dlen) {
            return 0;
        }
        const uint8_t *data = blocks + off + 4;
        if (o == PN_DCP_OPT_ALL) {
            /* All selector matches every station. */
        } else if (o == PN_DCP_OPT_DEV && su == PN_DCP_SUB_DEV_NAME) {
            size_t n = strlen(s->cfg.station_name);
            if (bl != n || memcmp(data, s->cfg.station_name, n) != 0) {
                return 0;
            }
        } else if (o == PN_DCP_OPT_DEV && su == PN_DCP_SUB_DEV_ID) {
            if (bl < 4) {
                return 0;
            }
            if (pn_rd_be16(data) != s->cfg.vendor_id ||
                pn_rd_be16(data + 2) != s->cfg.device_id) {
                return 0;
            }
        } else if (o == PN_DCP_OPT_DEV && su == PN_DCP_SUB_DEV_TYPE) {
            size_t n = strlen(s->cfg.device_type);
            if (bl != n || memcmp(data, s->cfg.device_type, n) != 0) {
                return 0;
            }
        } else if (o == PN_DCP_OPT_DEV && su == PN_DCP_SUB_DEV_ROLE) {
            if (bl < 1 || data[0] != PN_DCP_ROLE_IO_DEVICE) {
                return 0;
            }
        } else {
            return 0;
        }
        off += total;
    }
    return 1;
}

static void append_dev_type(const pn_stack_t *s, wr_t *w)
{
    wr_block(w, PN_DCP_OPT_DEV, PN_DCP_SUB_DEV_TYPE, PN_DCP_BLOCKINFO_NONE,
             s->cfg.device_type, strlen(s->cfg.device_type));
}

static void append_dev_name(const pn_stack_t *s, wr_t *w)
{
    wr_block(w, PN_DCP_OPT_DEV, PN_DCP_SUB_DEV_NAME, PN_DCP_BLOCKINFO_NONE,
             s->cfg.station_name, strlen(s->cfg.station_name));
}

static void append_dev_id(const pn_stack_t *s, wr_t *w)
{
    uint8_t devid[4];
    pn_wr_be16(devid, s->cfg.vendor_id);
    pn_wr_be16(devid + 2, s->cfg.device_id);
    wr_block(w, PN_DCP_OPT_DEV, PN_DCP_SUB_DEV_ID, PN_DCP_BLOCKINFO_NONE, devid,
             4);
}

static void append_dev_role(const pn_stack_t *s, wr_t *w)
{
    (void)s;
    /* RoleDetails bit0 = IO-Device. Reserved byte stays 0. */
    uint8_t role[2] = {PN_DCP_ROLE_IO_DEVICE, 0x00};
    wr_block(w, PN_DCP_OPT_DEV, PN_DCP_SUB_DEV_ROLE, PN_DCP_BLOCKINFO_NONE, role,
             sizeof(role));
}

static void append_ip_param(const pn_stack_t *s, wr_t *w)
{
    uint8_t ipb[12];
    pn_wr_be32(ipb, s->cfg.ip);
    pn_wr_be32(ipb + 4, s->cfg.netmask);
    pn_wr_be32(ipb + 8, s->cfg.gateway);
    uint16_t ip_info =
        s->cfg.ip != 0 ? PN_DCP_BLOCKINFO_IP_SET : PN_DCP_BLOCKINFO_NONE;
    wr_block(w, PN_DCP_OPT_IP, PN_DCP_SUB_IP_PARAM, ip_info, ipb, 12);
}

static void append_ip_mac(const pn_stack_t *s, wr_t *w)
{
    wr_block(w, PN_DCP_OPT_IP, PN_DCP_SUB_IP_MAC, PN_DCP_BLOCKINFO_NONE,
             s->cfg.mac, 6);
}

static void append_dev_opts(const pn_stack_t *s, wr_t *w)
{
    (void)s;
    /* DeviceOptions: IP, Device */
    uint8_t opts[] = {PN_DCP_OPT_IP, PN_DCP_SUB_IP_PARAM, PN_DCP_OPT_DEV,
                      PN_DCP_SUB_DEV_NAME};
    wr_block(w, PN_DCP_OPT_DEV, PN_DCP_SUB_DEV_OPTS, PN_DCP_BLOCKINFO_NONE, opts,
             sizeof(opts));
}

/* Identify.res / Hello.req / Get All-selector payload, in that order. */
static void append_all_readable_blocks(const pn_stack_t *s, wr_t *w)
{
    append_dev_type(s, w);
    append_dev_name(s, w);
    append_dev_id(s, w);
    append_dev_role(s, w);
    append_ip_param(s, w);
    append_ip_mac(s, w);
    append_dev_opts(s, w);
}

static size_t build_identify_blocks(const pn_stack_t *s, uint8_t *out,
                                    size_t cap)
{
    wr_t w = {out, cap, 0};
    append_all_readable_blocks(s, &w);
    if (w.n > cap) {
        return 0;
    }
    return w.n;
}

/* One Get.req selector (Option, Suboption; no length). Readable pairs share
 * the Identify block writers. Anything else is a GetNegResBlock:
 * Control/Response, DCPBlockLength 3, the requested pair, BlockError.
 * Option 0xFF suboption 0xFF is the All selector and expands to every
 * readable block. ServiceType stays Success either way. */
static void append_get_selector(const pn_stack_t *s, wr_t *w, uint8_t opt,
                                uint8_t sub)
{
    if (opt == PN_DCP_OPT_ALL && sub == 0xFFu) {
        append_all_readable_blocks(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_IP && sub == PN_DCP_SUB_IP_MAC) {
        append_ip_mac(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_IP && sub == PN_DCP_SUB_IP_PARAM) {
        append_ip_param(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_DEV && sub == PN_DCP_SUB_DEV_TYPE) {
        append_dev_type(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_DEV && sub == PN_DCP_SUB_DEV_NAME) {
        append_dev_name(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_DEV && sub == PN_DCP_SUB_DEV_ID) {
        append_dev_id(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_DEV && sub == PN_DCP_SUB_DEV_ROLE) {
        append_dev_role(s, w);
        return;
    }
    if (opt == PN_DCP_OPT_DEV && sub == PN_DCP_SUB_DEV_OPTS) {
        append_dev_opts(s, w);
        return;
    }
    uint8_t err = (opt == PN_DCP_OPT_IP || opt == PN_DCP_OPT_DEV)
                      ? PN_DCP_BLOCK_ERR_SUB_UNSUP
                      : PN_DCP_BLOCK_ERR_OPT_UNSUP;
    wr_set_response(w, opt, sub, err);
}

static void send_dcp(pn_stack_t *s, const uint8_t dst[6], uint16_t fid,
                     uint8_t sid, uint8_t st, uint32_t xid, uint16_t delay,
                     const uint8_t *blocks, size_t blen)
{
    uint8_t pay[PN_FRAME_MAX];
    wr_t w = {pay, sizeof(pay), 0};
    wr_be16(&w, fid);
    wr_u8(&w, sid);
    wr_u8(&w, st);
    uint8_t xidb[4];
    pn_wr_be32(xidb, xid);
    wr_bytes(&w, xidb, 4);
    wr_be16(&w, delay);
    wr_be16(&w, (uint16_t)blen);
    wr_bytes(&w, blocks, blen);

    uint8_t frame[PN_FRAME_MAX];
    size_t flen = pn_eth_build(frame, sizeof(frame), dst, s->cfg.mac,
                               PN_ETHTYPE_PN, pay, w.n);
    if (flen) {
        pn_eth_send(s, frame, flen);
    }
}

static uint64_t ident_delay_ns(const pn_stack_t *s, uint16_t delay_factor)
{
    if (delay_factor == 0) {
        return 0;
    }
    uint32_t mac16 =
        ((uint32_t)s->cfg.mac[4] << 8) | (uint32_t)s->cfg.mac[5];
    uint32_t slots = mac16 % (uint32_t)delay_factor;
    return (uint64_t)slots * 10000000ull; /* 10 ms units */
}

static void send_identify_res(pn_stack_t *s, const uint8_t dst[6], uint32_t xid)
{
    uint8_t b[512];
    size_t n = build_identify_blocks(s, b, sizeof(b));
    send_dcp(s, dst, PN_FRAMEID_DCP_ID_RES, PN_DCP_IDENTIFY, PN_DCP_RESP_SUCCESS,
             xid, 0, b, n);
}

static int ident_slot_key(const pn_dcp_ident_pend_t *slot, const uint8_t src[6],
                          uint32_t xid)
{
    return slot->used && slot->xid == xid && memcmp(slot->dst, src, 6) == 0;
}

static void queue_or_send_ident(pn_stack_t *s, const uint8_t src[6], uint32_t xid,
                                uint16_t delay)
{
    for (int i = 0; i < PN_DCP_IDENT_PENDING_MAX; i++) {
        if (ident_slot_key(&s->dcp_ident_q[i], src, xid)) {
            /* Retransmission of a response already waiting. */
            return;
        }
    }
    uint64_t wait = ident_delay_ns(s, delay);
    if (wait == 0) {
        send_identify_res(s, src, xid);
        return;
    }
    for (int i = 0; i < PN_DCP_IDENT_PENDING_MAX; i++) {
        pn_dcp_ident_pend_t *slot = &s->dcp_ident_q[i];
        if (slot->used) {
            continue;
        }
        memcpy(slot->dst, src, 6);
        slot->xid = xid;
        slot->due_ns = pn_now_ns() + wait;
        slot->used = 1;
        return;
    }
    LOG_WARN("pn_dcp",
             "Identify delay queue full (max %d); ignoring xid=0x%08x",
             PN_DCP_IDENT_PENDING_MAX, (unsigned)xid);
}

void pn_dcp_poll(pn_stack_t *s)
{
    if (!s) {
        return;
    }
    uint64_t now = pn_now_ns();
    for (int i = 0; i < PN_DCP_IDENT_PENDING_MAX; i++) {
        pn_dcp_ident_pend_t *slot = &s->dcp_ident_q[i];
        if (!slot->used || now < slot->due_ns) {
            continue;
        }
        send_identify_res(s, slot->dst, slot->xid);
        slot->used = 0;
    }
}

/* Signature failure: ServiceType success, BlockError 0x03 on each Set
 * block (not ServiceType 5). The HMAC block is not a Set target. */
static void send_set_rejected(pn_stack_t *s, const uint8_t src[6], uint32_t xid,
                              const uint8_t *blocks, uint16_t dlen)
{
    uint8_t resp[512];
    wr_t w = {resp, sizeof(resp), 0};
    size_t off = 0;
    int answered = 0;
    while (off + 4 <= dlen) {
        uint8_t opt = blocks[off];
        uint8_t sub = blocks[off + 1];
        uint16_t bl = pn_rd_be16(blocks + off + 2);
        size_t total = 4u + bl + (bl & 1u);
        if (off + total > dlen) {
            break;
        }
        if (!(opt == PN_DCP_OPT_SEC && sub == PN_DCP_SUB_SEC_HMAC)) {
            wr_set_response(&w, opt, sub, PN_DCP_BLOCK_ERR_SUB_NOT_SET);
            answered = 1;
        }
        off += total;
    }
    if (!answered) {
        wr_set_response(&w, PN_DCP_OPT_SEC, PN_DCP_SUB_SEC_HMAC,
                        PN_DCP_BLOCK_ERR_SUB_NOT_SET);
    }
    if (w.n > sizeof(resp)) {
        LOG_ERROR("pn_dcp", "Set.res blocks exceed buffer");
        return;
    }
    send_dcp(s, src, PN_FRAMEID_DCP_GETSET, PN_DCP_SET, PN_DCP_RESP_SUCCESS, xid,
             0, resp, w.n);
}

static int dcp_dst_is_ours(const pn_stack_t *s, const uint8_t *dst)
{
    return s && dst && (dst[0] & 1) == 0 && memcmp(dst, s->cfg.mac, 6) == 0;
}

void pn_dcp_on_frame(pn_stack_t *s, const uint8_t *dst, const uint8_t *src,
                     const uint8_t *payload, size_t plen)
{
    uint16_t fid, dlen, delay;
    uint8_t sid, st;
    uint32_t xid;
    const uint8_t *blocks;
    if (parse_hdr(payload, plen, &fid, &sid, &st, &xid, &delay, &dlen,
                  &blocks) != 0) {
        return;
    }
    if (st != PN_DCP_REQ) {
        return;
    }

    if (sid == PN_DCP_IDENTIFY &&
        (fid == PN_FRAMEID_DCP_ID_REQ ||
         (fid == PN_FRAMEID_DCP_GETSET && dcp_dst_is_ours(s, dst)))) {
        if (!ident_filters_match(s, blocks, dlen)) {
            return;
        }
        queue_or_send_ident(s, src, xid, delay);
        return;
    }

    if (sid == PN_DCP_GET && fid == PN_FRAMEID_DCP_GETSET) {
        if (!dcp_dst_is_ours(s, dst)) {
            return;
        }
        /* Selectors are 2-byte pairs. A trailing odd byte is not a pair. */
        uint8_t b[512];
        wr_t w = {b, sizeof(b), 0};
        size_t off = 0;
        while (off + 2 <= dlen) {
            append_get_selector(s, &w, blocks[off], blocks[off + 1]);
            off += 2;
        }
        if (w.n > sizeof(b)) {
            LOG_ERROR("pn_dcp", "Get.res blocks exceed buffer");
            return;
        }
        send_dcp(s, src, PN_FRAMEID_DCP_GETSET, PN_DCP_GET,
                 PN_DCP_RESP_SUCCESS, xid, 0, b, w.n);
        return;
    }

    if (sid == PN_DCP_SET && fid == PN_FRAMEID_DCP_GETSET) {
        if (!dcp_dst_is_ours(s, dst)) {
            return;
        }
        if (pn_dcp_verify_set(s, payload, plen) != 0) {
            LOG_WARN("pn_dcp",
                     "vendor integrity extension: unsigned/invalid DCP Set 거부");
            send_set_rejected(s, src, xid, blocks, dlen);
            return;
        }
        uint8_t resp[512];
        wr_t w = {resp, sizeof(resp), 0};
        int ip_changed = 0;
        int abort_code2 = 0;
        size_t off = 0;
        while (off + 4 <= dlen) {
            uint8_t opt = blocks[off];
            uint8_t sub = blocks[off + 1];
            uint16_t bl = pn_rd_be16(blocks + off + 2);
            size_t total = 4u + bl + (bl & 1u);
            if (off + total > dlen) {
                break;
            }
            /* HMAC is not a Set target and has no BlockQualifier. */
            if (!(opt == PN_DCP_OPT_SEC && sub == PN_DCP_SUB_SEC_HMAC)) {
                const uint8_t *data = blocks + off + 4;
                uint16_t qual = (bl >= 2) ? pn_rd_be16(data) : 0;
                const uint8_t *val = (bl >= 2) ? data + 2 : data;
                size_t vlen = (bl >= 2) ? (size_t)bl - 2 : 0;
                uint8_t berr = apply_set_block(s, opt, sub, qual, val, vlen,
                                               &ip_changed, &abort_code2);
                wr_set_response(&w, opt, sub, berr);
            }
            off += total;
        }
        if (w.n > sizeof(resp)) {
            LOG_ERROR("pn_dcp", "Set.res blocks exceed buffer");
            return;
        }
        send_dcp(s, src, PN_FRAMEID_DCP_GETSET, PN_DCP_SET, PN_DCP_RESP_SUCCESS,
                 xid, 0, resp, w.n);
        if (abort_code2 == 0x1F) {
            pn_ar_abort(s, "DCP station name changed");
        } else if (abort_code2 == 0x20) {
            pn_ar_abort(s, "DCP reset to factory");
        }
        if (ip_changed) {
            /* Device announces the new IP (DCP Hello.Req, FrameID 0xFEFC). */
            pn_dcp_send_hello(s);
        }
        return;
    }

    /* Hello.Req from a peer is ignored (Device originates Hello). */
}

void pn_dcp_send_hello(pn_stack_t *s)
{
    if (!s) {
        return;
    }
    uint8_t b[512];
    size_t n = build_identify_blocks(s, b, sizeof(b));
    send_dcp(s, k_dcp_mc, PN_FRAMEID_DCP_HELLO, PN_DCP_HELLO, PN_DCP_REQ, 0, 0,
             b, n);
    LOG_INFO("pn_dcp", "TX Hello FrameID=0x%04x name=%s", PN_FRAMEID_DCP_HELLO,
             s->cfg.station_name);
}
