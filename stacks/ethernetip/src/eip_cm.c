#include "eip_endian.h"
#include "eip_internal.h"

#include <errno.h>
#include "logger.h"
#include <string.h>

/* Unsuccessful Connection Manager reply.
 * General Status is always 0x01, then `add_words` of additional status,
 * then Connection Serial, Originator Vendor, Originator Serial, and a
 * trailing USINT + reserved (10 bytes). Forward Open uses that USINT as
 * Remaining Path Size; Forward Close uses it as Application Reply Size.
 * A target that is not a router sets the size byte to 0.
 */
static size_t cm_fail(uint8_t *resp, size_t cap, uint8_t service,
                      const uint8_t *add, uint8_t add_words,
                      uint16_t conn_serial, uint16_t vendor,
                      uint32_t orig_serial, uint8_t size_byte)
{
    size_t add_bytes = (size_t)add_words * 2u;
    size_t need = 4u + add_bytes + 10u;
    if (!resp || cap < need || (add_bytes > 0 && !add)) {
        return 0;
    }
    resp[0] = (uint8_t)(service | CIP_SVC_REPLY);
    resp[1] = 0;
    resp[2] = CIP_STATUS_CONN_FAILURE;
    resp[3] = add_words;
    if (add_bytes > 0) {
        memcpy(resp + 4, add, add_bytes);
    }
    size_t tail = 4u + add_bytes;
    eip_wr_le16(resp + tail, conn_serial);
    eip_wr_le16(resp + tail + 2, vendor);
    eip_wr_le32(resp + tail + 4, orig_serial);
    resp[tail + 8] = size_byte;
    resp[tail + 9] = 0;
    return need;
}

static size_t cm_err(uint8_t *resp, size_t cap, uint8_t service, uint16_t ext,
                     uint16_t conn_serial, uint16_t vendor, uint32_t orig_serial,
                     uint8_t size_byte)
{
    uint8_t add[2];
    eip_wr_le16(add, ext);
    return cm_fail(resp, cap, service, add, 1, conn_serial, vendor, orig_serial,
                   size_byte);
}

/* CIP Vol 1 extended status 0x0112: RPI type 2 = minimum acceptable RPI. */
#define EIP_RPI_TYPE_MINIMUM 2u

/* Additional status is 6 words: 0x0112, O->T type + T->O type, both RPIs.
 * Both directions report type 2 and the configured minimum. The tail is
 * the same triad + Remaining Path Size that cm_err writes.
 */
static size_t cm_err_rpi(uint8_t *resp, size_t cap, uint8_t service,
                         uint16_t conn_serial, uint16_t vendor,
                         uint32_t orig_serial, uint32_t min_us)
{
    uint8_t add[12];
    eip_wr_le16(add, CIP_EXT_RPI_NOT_ACCEPTABLE);
    add[2] = EIP_RPI_TYPE_MINIMUM;
    add[3] = EIP_RPI_TYPE_MINIMUM;
    eip_wr_le32(add + 4, min_us);
    eip_wr_le32(add + 8, min_us);
    return cm_fail(resp, cap, service, add, 6, conn_serial, vendor, orig_serial,
                   0);
}

/* 0 when `requested` can be produced at a multiple of `min_us`.
 * *api is `requested` rounded up to that multiple. -1 when `requested`
 * is shorter than the minimum, or the rounded value does not fit in a UDINT.
 */
static int rpi_actual_us(uint32_t requested, uint32_t min_us, uint32_t *api)
{
    if (min_us == 0 || requested < min_us) {
        return -1;
    }
    if ((requested % min_us) == 0u) {
        *api = requested;
        return 0;
    }
    uint64_t units = ((uint64_t)requested / (uint64_t)min_us) + 1ull;
    uint64_t v = units * (uint64_t)min_us;
    if (v > 0xffffffffull) {
        return -1;
    }
    *api = (uint32_t)v;
    return 0;
}

/* Triad starts after priority, timeout, and the two connection IDs (10 bytes). */
static void fo_triad_or_zero(const uint8_t *data, size_t len, uint16_t *serial,
                             uint16_t *vendor, uint32_t *orig_serial)
{
    *serial = 0;
    *vendor = 0;
    *orig_serial = 0;
    if (data && len >= 18) {
        *serial = eip_rd_le16(data + 10);
        *vendor = eip_rd_le16(data + 12);
        *orig_serial = eip_rd_le32(data + 14);
    }
}

static eip_class1_conn_t *alloc_conn(eip_stack_t *s)
{
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        if (!s->class1[i].in_use) {
            memset(&s->class1[i], 0, sizeof(s->class1[i]));
            s->class1[i].in_use = 1;
            return &s->class1[i];
        }
    }
    return NULL;
}

static uint16_t conn_size_from_net(uint32_t net_params, int large)
{
    if (large) {
        return (uint16_t)(net_params & 0xffff);
    }
    return (uint16_t)(net_params & 0x1ff);
}

/* 0 Null, 1 Multicast, 2 Point-to-point, 3 Reserved.
 * Forward Open stores the type in 16-bit NCP bits 13-14.
 * Large Forward Open stores it in 32-bit NCP bits 29-30.
 */
static unsigned ncp_conn_type(uint32_t net_params, int large)
{
    if (large) {
        return (unsigned)((net_params >> 29) & 3u);
    }
    return (unsigned)((net_params >> 13) & 3u);
}

static unsigned ncp_fv(uint32_t net_params, int large)
{
    if (large) {
        return (unsigned)((net_params >> 25) & 1u);
    }
    return (unsigned)((net_params >> 9) & 1u);
}

static unsigned ncp_prio(uint32_t net_params, int large)
{
    if (large) {
        return (unsigned)((net_params >> 26) & 3u);
    }
    return (unsigned)((net_params >> 10) & 3u);
}

/* Class 1 size is assembly data plus a 2-byte sequence, and O->T may add
 * the 4-byte Run/Idle header (data+6). T->O stays modeless (data+2).
 */
static int o2t_size_ok(uint16_t net, uint16_t asm_sz, int *run_idle)
{
    *run_idle = 0;
    if ((uint32_t)net == (uint32_t)asm_sz + 2u) {
        return 1;
    }
    if ((uint32_t)net == (uint32_t)asm_sz + 6u) {
        *run_idle = 1;
        return 1;
    }
    return 0;
}

static int t2o_size_ok(uint16_t net, uint16_t asm_sz)
{
    return (uint32_t)net == (uint32_t)asm_sz + 2u;
}

static int conn_id_used(const eip_stack_t *s, uint32_t id)
{
    if (id == 0) {
        return 1;
    }
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        const eip_class1_conn_t *c = &s->class1[i];
        if (!c->in_use) {
            continue;
        }
        if (c->o2t_conn_id == id || c->t2o_conn_id == id) {
            return 1;
        }
    }
    return 0;
}

/* Target connection IDs start at 0x20000001 and skip any ID still in use. */
static uint32_t alloc_conn_id(eip_stack_t *s)
{
    for (int n = 0; n < EIP_CLASS1_CONN_MAX * 4; n++) {
        uint32_t id = s->next_conn_id++;
        if (id == 0) {
            s->next_conn_id = 0x20000001u;
            id = s->next_conn_id++;
        }
        if (!conn_id_used(s, id)) {
            return id;
        }
    }
    return 0;
}

static eip_class1_conn_t *find_dup_triad(eip_stack_t *s, uint16_t serial,
                                         uint16_t vendor, uint32_t orig_serial)
{
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *c = &s->class1[i];
        if (c->in_use && c->conn_serial == serial && c->vendor_id == vendor &&
            c->originator_serial == orig_serial) {
            return c;
        }
    }
    return NULL;
}

/* True when an Exclusive Owner of the output assembly is already open. */
static int exclusive_owner_active(const eip_stack_t *s)
{
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        const eip_class1_conn_t *c = &s->class1[i];
        if (c->in_use && c->exclusive_owner) {
            return 1;
        }
    }
    return 0;
}

/* Active non-Listen-Only multicast T->O producer for shared produced assembly. */
static eip_class1_conn_t *find_mcast_producer(eip_stack_t *s)
{
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *c = &s->class1[i];
        if (c->in_use && c->t2o_multicast && c->t2o_producer &&
            c->conn_kind != EIP_CONN_LISTEN_ONLY) {
            return c;
        }
    }
    return NULL;
}

/* Format-4 electronic key (ethernetip.md 5.6.6). 0 skips vendor, device
 * type, or product code. Major 0 with the compatibility bit clear skips
 * the revision check. Minor 0 in that mode skips the minor only.
 * Compatibility bit set: major must match and minor is in 1..device minor.
 * *ext is 0x0114, 0x0115, or 0x0116. Returns 0 on match.
 */
static int ekey_check(const eip_stack_t *s, const uint8_t *key, uint16_t *ext)
{
    uint16_t vendor = eip_rd_le16(key);
    uint16_t dtype = eip_rd_le16(key + 2);
    uint16_t product = eip_rd_le16(key + 4);
    uint8_t major_byte = key[6];
    uint8_t minor = key[7];
    int compat = (major_byte & 0x80u) != 0;
    uint8_t major = (uint8_t)(major_byte & 0x7fu);

    if ((vendor != 0 && vendor != s->cfg.vendor_id) ||
        (product != 0 && product != s->cfg.product_code)) {
        *ext = CIP_EXT_EKEY_VENDOR_PRODUCT;
        return -1;
    }
    if (dtype != 0 && dtype != s->cfg.device_type) {
        *ext = CIP_EXT_EKEY_DEVICE_TYPE;
        return -1;
    }
    if (!compat) {
        if (major == 0) {
            return 0;
        }
        if (major != s->cfg.major_rev ||
            (minor != s->cfg.minor_rev && minor != 0)) {
            *ext = CIP_EXT_EKEY_REVISION;
            return -1;
        }
        return 0;
    }
    if (major == s->cfg.major_rev && minor > 0 && minor <= s->cfg.minor_rev) {
        return 0;
    }
    *ext = CIP_EXT_EKEY_REVISION;
    return -1;
}

/* Position-based path validation (A20261018-3 + Q80):
 * Optional Port (0x01) / Electronic Key (0x34) / Data (0x80) segments plus
 * Class 0x04 -> [Config Instance (0x24/0x25)] -> Consumed CP (0x2C/0x2D)
 * -> Produced CP (0x2C/0x2D).
 */
static int fo_path_ok(eip_stack_t *s, const uint8_t *path, size_t path_bytes,
                      uint8_t *conn_kind, uint16_t *ext,
                      const uint8_t **cfg_data, size_t *cfg_len,
                      int *cfg_present)
{
    size_t i = 0;
    int saw_cls = 0;
    int has_cfg = 0;
    uint16_t cfg_inst = 0;
    uint16_t cp[2] = {0, 0};
    int n_cp = 0;

    *conn_kind = EIP_CONN_EO;
    *ext = 0;
    *cfg_data = NULL;
    *cfg_len = 0;
    *cfg_present = 0;
    if (path_bytes == 0) {
        *ext = CIP_EXT_INVALID_APP_PATH;
        return 0;
    }

    while (i < path_bytes) {
        uint8_t seg = path[i++];
        if ((seg == 0x20 && i < path_bytes) ||
            (seg == 0x21 && i + 2 < path_bytes)) {
            uint16_t cls;
            if (seg == 0x20) {
                cls = path[i++];
            } else {
                i += 1; /* pad */
                cls = eip_rd_le16(path + i);
                i += 2;
            }
            if (saw_cls || cls != CIP_CLASS_ASSEMBLY) {
                *ext = CIP_EXT_INVALID_SEGMENT;
                return 0;
            }
            saw_cls = 1;
        } else if ((seg == 0x24 && i < path_bytes) ||
                   (seg == 0x25 && i + 2 < path_bytes)) {
            uint16_t val;
            if (seg == 0x24) {
                val = path[i++];
            } else {
                i += 1; /* pad */
                val = eip_rd_le16(path + i);
                i += 2;
            }
            if (!saw_cls || has_cfg || n_cp > 0 ||
                val != s->cfg.config_assembly) {
                *ext = CIP_EXT_INVALID_SEGMENT;
                return 0;
            }
            has_cfg = 1;
            cfg_inst = val;
        } else if ((seg == 0x2C && i < path_bytes) ||
                   (seg == 0x2D && i + 2 < path_bytes)) {
            uint16_t val;
            if (seg == 0x2C) {
                val = path[i++];
            } else {
                i += 1; /* pad */
                val = eip_rd_le16(path + i);
                i += 2;
            }
            if (!saw_cls || n_cp >= 2) {
                *ext = CIP_EXT_INVALID_SEGMENT;
                return 0;
            }
            cp[n_cp++] = val;
        } else if (seg == 0x34 && i < path_bytes) {
            uint8_t key_fmt = path[i++];
            if (key_fmt != 4 || i + 8 > path_bytes) {
                *ext = CIP_EXT_INVALID_SEGMENT;
                return 0;
            }
            if (ekey_check(s, path + i, ext) != 0) {
                return 0;
            }
            i += 8;
        } else if (seg == 0x80 && i < path_bytes) {
            uint8_t words = path[i++];
            size_t nbytes = (size_t)words * 2u;
            if (i + nbytes > path_bytes) {
                *ext = CIP_EXT_INVALID_SEGMENT;
                return 0;
            }
            *cfg_data = path + i;
            *cfg_len = nbytes;
            *cfg_present = 1;
            i += nbytes;
        } else if (seg == 0x01 && i < path_bytes) {
            /* Port segment — skip remaining of this word. */
            i += 1;
        } else {
            *ext = CIP_EXT_INVALID_SEGMENT;
            return 0;
        }
    }

    if (!saw_cls || n_cp != 2) {
        *ext = CIP_EXT_INVALID_SEGMENT;
        return 0;
    }
    if (has_cfg && cfg_inst != s->cfg.config_assembly) {
        *ext = CIP_EXT_INVALID_SEGMENT;
        return 0;
    }
    if (*cfg_present && *cfg_len != s->config_size) {
        *ext = CIP_EXT_CONFIG_DATA_SIZE;
        return 0;
    }

    uint16_t cons = cp[0];
    uint16_t prod = cp[1];
    if (prod != s->cfg.input_assembly) {
        *ext = CIP_EXT_INVALID_APP_PATH;
        return 0;
    }
    if (cons == s->cfg.output_assembly) {
        if (!has_cfg) {
            *ext = CIP_EXT_INVALID_SEGMENT;
            return 0;
        }
        *conn_kind = EIP_CONN_EO;
        return 1;
    }
    if (cons == EIP_HB_INPUT_ONLY) {
        if (*cfg_present && !has_cfg) {
            *ext = CIP_EXT_INVALID_SEGMENT;
            return 0;
        }
        *conn_kind = EIP_CONN_INPUT_ONLY;
        return 1;
    }
    if (cons == EIP_HB_LISTEN_ONLY) {
        if (*cfg_present && !has_cfg) {
            *ext = CIP_EXT_INVALID_SEGMENT;
            return 0;
        }
        *conn_kind = EIP_CONN_LISTEN_ONLY;
        return 1;
    }

    *ext = CIP_EXT_INVALID_APP_PATH;
    return 0;
}

int eip_cm_forward_open(eip_stack_t *s, const uint8_t *data, size_t len,
                        int large, uint8_t *resp, size_t resp_cap,
                        size_t *resp_len)
{
    uint8_t service =
        large ? CIP_SVC_LARGE_FORWARD_OPEN : CIP_SVC_FORWARD_OPEN;
    /* Minimum Forward Open body (no connection path) ~36 bytes + path */
    size_t min_len = large ? 40 : 36;
    if (len < min_len) {
        uint16_t cs = 0;
        uint16_t vend = 0;
        uint32_t os = 0;
        fo_triad_or_zero(data, len, &cs, &vend, &os);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_PARAM_ERROR, cs,
                           vend, os, 0);
        return 0;
    }

    size_t off = 0;
    /* priority/tick + timeout ticks */
    off += 2;
    uint32_t o2t_id = eip_rd_le32(data + off);
    off += 4;
    uint32_t t2o_id = eip_rd_le32(data + off);
    off += 4;
    uint16_t conn_serial = eip_rd_le16(data + off);
    off += 2;
    uint16_t orig_vendor = eip_rd_le16(data + off);
    off += 2;
    uint32_t orig_serial = eip_rd_le32(data + off);
    off += 4;
    uint8_t timeout_mult = data[off];
    off += 1; /* timeout multiplier */
    off += 3; /* reserved */
    uint32_t o2t_rpi = eip_rd_le32(data + off);
    off += 4;
    uint32_t o2t_params;
    if (large) {
        o2t_params = eip_rd_le32(data + off);
        off += 4;
    } else {
        o2t_params = eip_rd_le16(data + off);
        off += 2;
    }
    uint32_t t2o_rpi = eip_rd_le32(data + off);
    off += 4;
    uint32_t t2o_params;
    if (large) {
        t2o_params = eip_rd_le32(data + off);
        off += 4;
    } else {
        t2o_params = eip_rd_le16(data + off);
        off += 2;
    }
    /* Transport type/trigger (ethernetip.md 5.6.5): bits 0-3 class,
     * bits 4-6 trigger, bit 7 direction. Read before the path.
     */
    uint8_t transport = data[off];
    off += 1;
    if (off >= len) {
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_PARAM_ERROR,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }
    uint8_t path_words = data[off++];
    size_t path_bytes = (size_t)path_words * 2u;
    if (off + path_bytes > len) {
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_PARAM_ERROR,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    /* Only Class 1 cyclic I/O is produced. Class 3 (and COS / Class 0)
     * would otherwise be installed in a Class 1 slot, while SendUnitData
     * (0x70) is not implemented. Direction is not this combination.
     * Unsupported class/trigger → 0x01 / 0x0103 (ethernetip.md M5, 6.3).
     */
    if ((transport & 0x0Fu) != 1u || ((transport >> 4) & 0x07u) != 0u) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: transport class/trigger 0x%02x "
                 "serial=0x%04x vendor=0x%04x orig=0x%08x",
                 transport, conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_TRANSPORT_TRIGGER,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    /* Multiplier 0..7 selects 4*RPI*2^N. 8..255 are reserved (0x0133).
     * Do not clamp them to 7 and accept the connection.
     */
    if (timeout_mult > 7u) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: timeout multiplier %u serial=0x%04x "
                 "vendor=0x%04x orig=0x%08x",
                 timeout_mult, conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_TIMEOUT_MULTIPLIER,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    uint8_t conn_kind = EIP_CONN_EO;
    uint16_t path_ext = 0;
    const uint8_t *cfg_data = NULL;
    size_t cfg_len = 0;
    int cfg_present = 0;
    if (!fo_path_ok(s, data + off, path_bytes, &conn_kind, &path_ext, &cfg_data,
                    &cfg_len, &cfg_present)) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: connection path ext=0x%04x in=%u "
                 "out=%u",
                 path_ext, s->cfg.input_assembly, s->cfg.output_assembly);
        *resp_len = cm_err(resp, resp_cap, service, path_ext, conn_serial,
                           orig_vendor, orig_serial, 0);
        return 0;
    }

    /* Minimum packet interval is cfg.rpi_us (the device cycle). A shorter
     * request in either direction is 0x01/0x0112 with the minimum in the
     * additional status. A longer request that is not a multiple of the
     * cycle is accepted at the next multiple; that value is the API.
     */
    uint32_t min_us = s->cfg.rpi_us ? s->cfg.rpi_us : 8000u;
    uint32_t o2t_api = 0;
    uint32_t t2o_api = 0;
    if (rpi_actual_us(o2t_rpi, min_us, &o2t_api) != 0 ||
        rpi_actual_us(t2o_rpi, min_us, &t2o_api) != 0) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: RPI O->T=%u T->O=%u not acceptable "
                 "(minimum %u) serial=0x%04x vendor=0x%04x orig=0x%08x",
                 o2t_rpi, t2o_rpi, min_us, conn_serial, orig_vendor,
                 orig_serial);
        *resp_len = cm_err_rpi(resp, resp_cap, service, conn_serial,
                               orig_vendor, orig_serial, min_us);
        return 0;
    }

    unsigned o2t_type = ncp_conn_type(o2t_params, large);
    unsigned t2o_type = ncp_conn_type(t2o_params, large);
    if (o2t_type == 0u && t2o_type == 0u) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: Null Forward Open not supported "
                 "serial=0x%04x vendor=0x%04x orig=0x%08x",
                 conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service,
                           CIP_EXT_NULL_FO_NOT_SUPPORTED, conn_serial,
                           orig_vendor, orig_serial, 0);
        return 0;
    }
    if (o2t_type == 1u || o2t_type == 3u) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: O->T connection type %u "
                 "serial=0x%04x vendor=0x%04x orig=0x%08x",
                 o2t_type, conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_INVALID_O2T_TYPE,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    eip_class1_conn_t *mcast_prod = find_mcast_producer(s);
    if (t2o_type == 3u ||
        (conn_kind == EIP_CONN_LISTEN_ONLY && t2o_type != 1u)) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: T->O connection type %u kind=%u "
                 "serial=0x%04x vendor=0x%04x orig=0x%08x",
                 t2o_type, conn_kind, conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_INVALID_T2O_TYPE,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    int t2o_multicast = (t2o_type == 1u) ? 1 : 0;
    if (conn_kind == EIP_CONN_LISTEN_ONLY && !mcast_prod) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: Listen Only without multicast producer "
                 "serial=0x%04x vendor=0x%04x orig=0x%08x",
                 conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service,
                           CIP_EXT_NON_LISTEN_ONLY_NOT_OPEN, conn_serial,
                           orig_vendor, orig_serial, 0);
        return 0;
    }

    uint16_t o2t_size = conn_size_from_net(o2t_params, large);
    uint16_t t2o_size = conn_size_from_net(t2o_params, large);
    uint8_t t2o_fv = (uint8_t)ncp_fv(t2o_params, large);
    uint8_t t2o_prio = (uint8_t)ncp_prio(t2o_params, large);

    int o2t_run_idle = 0;
    if (conn_kind == EIP_CONN_EO) {
        if (!o2t_size_ok(o2t_size, s->output_size, &o2t_run_idle) ||
            !t2o_size_ok(t2o_size, s->input_size)) {
            LOG_WARN("ethernetip",
                     "Forward Open rejected: size o2t=%u (need %u+2 or "
                     "%u+6 run/idle) t2o=%u (need %u+2)",
                     o2t_size, s->output_size, s->output_size,
                     t2o_size, s->input_size);
            *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_CONN_SIZE,
                               conn_serial, orig_vendor, orig_serial, 0);
            return 0;
        }
    } else {
        if (o2t_size != 2u) {
            LOG_WARN("ethernetip",
                     "Forward Open rejected: heartbeat O->T size %u != 2",
                     o2t_size);
            *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_INVALID_O2T_SIZE,
                               conn_serial, orig_vendor, orig_serial, 0);
            return 0;
        }
        if (!t2o_size_ok(t2o_size, s->input_size)) {
            LOG_WARN("ethernetip",
                     "Forward Open rejected: heartbeat T->O size %u invalid",
                     t2o_size);
            *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_INVALID_T2O_SIZE,
                               conn_serial, orig_vendor, orig_serial, 0);
            return 0;
        }
    }

    if (find_dup_triad(s, conn_serial, orig_vendor, orig_serial)) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: duplicate triad serial=0x%04x "
                 "vendor=0x%04x orig=0x%08x",
                 conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_CONN_IN_USE,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    if (conn_kind == EIP_CONN_EO && exclusive_owner_active(s)) {
        LOG_WARN("ethernetip",
                 "Forward Open rejected: ownership conflict serial=0x%04x "
                 "vendor=0x%04x orig=0x%08x",
                 conn_serial, orig_vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_OWNERSHIP_CONFLICT,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    if (t2o_multicast && mcast_prod) {
        if (t2o_api != mcast_prod->t2o_rpi_us) {
            *resp_len = cm_err_rpi(resp, resp_cap, service, conn_serial,
                                   orig_vendor, orig_serial,
                                   mcast_prod->t2o_rpi_us);
            return 0;
        }
        if (t2o_fv != mcast_prod->t2o_fv) {
            *resp_len = cm_err(resp, resp_cap, service,
                               CIP_EXT_MCAST_FV_MISMATCH, conn_serial,
                               orig_vendor, orig_serial, 0);
            return 0;
        }
        if (t2o_prio != mcast_prod->t2o_prio) {
            *resp_len = cm_err(resp, resp_cap, service,
                               CIP_EXT_MCAST_PRIO_MISMATCH, conn_serial,
                               orig_vendor, orig_serial, 0);
            return 0;
        }
        if ((transport & 0x0Fu) != (mcast_prod->transport & 0x0Fu)) {
            *resp_len = cm_err(resp, resp_cap, service,
                               CIP_EXT_MCAST_CLASS_MISMATCH, conn_serial,
                               orig_vendor, orig_serial, 0);
            return 0;
        }
        if (((transport >> 4) & 0x07u) !=
            ((mcast_prod->transport >> 4) & 0x07u)) {
            *resp_len = cm_err(resp, resp_cap, service,
                               CIP_EXT_MCAST_TRIGGER_MISMATCH, conn_serial,
                               orig_vendor, orig_serial, 0);
            return 0;
        }
        if (t2o_size != mcast_prod->t2o_size) {
            *resp_len = cm_err(resp, resp_cap, service,
                               CIP_EXT_INVALID_T2O_SIZE, conn_serial,
                               orig_vendor, orig_serial, 0);
            return 0;
        }
    }

    eip_class1_conn_t *c = alloc_conn(s);
    if (!c) {
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_OUT_OF_CONNECTIONS,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }

    /* Point-to-point O->T ID is chosen by the Target. Multicast T->O ID is
     * chosen by the Target on first producer and shared with subsequent
     * Input Only / Listen Only connections on the same group. */
    {
        uint32_t chosen_o2t = alloc_conn_id(s);
        uint32_t chosen_t2o = t2o_id;
        if (chosen_o2t == 0) {
            c->in_use = 0;
            *resp_len = cm_err(resp, resp_cap, service,
                               CIP_EXT_OUT_OF_CONNECTIONS, conn_serial,
                               orig_vendor, orig_serial, 0);
            return 0;
        }
        c->o2t_conn_id = chosen_o2t;
        if (t2o_multicast) {
            if (mcast_prod) {
                chosen_t2o = mcast_prod->t2o_conn_id;
                c->t2o_producer = 0;
            } else {
                chosen_t2o = alloc_conn_id(s);
                if (chosen_t2o == 0) {
                    c->in_use = 0;
                    *resp_len = cm_err(resp, resp_cap, service,
                                       CIP_EXT_OUT_OF_CONNECTIONS, conn_serial,
                                       orig_vendor, orig_serial, 0);
                    return 0;
                }
                c->t2o_producer = 1;
            }
        } else {
            if (chosen_t2o == 0) {
                chosen_t2o = alloc_conn_id(s);
                if (chosen_t2o == 0) {
                    c->in_use = 0;
                    *resp_len = cm_err(resp, resp_cap, service,
                                       CIP_EXT_OUT_OF_CONNECTIONS, conn_serial,
                                       orig_vendor, orig_serial, 0);
                    return 0;
                }
            }
            c->t2o_producer = 1;
        }
        c->t2o_conn_id = chosen_t2o;
        o2t_id = chosen_o2t;
        t2o_id = chosen_t2o;
    }
    c->o2t_size = o2t_size;
    c->t2o_size = t2o_size;
    c->o2t_run_idle = (conn_kind == EIP_CONN_EO && o2t_run_idle) ? 1u : 0u;
    c->o2t_rpi_us = o2t_api;
    c->t2o_rpi_us = t2o_api;
    c->conn_serial = conn_serial;
    c->vendor_id = orig_vendor;
    c->originator_serial = orig_serial;
    c->timeout_multiplier = timeout_mult;
    c->conn_kind = conn_kind;
    c->exclusive_owner = (conn_kind == EIP_CONN_EO) ? 1u : 0u;
    c->t2o_multicast = t2o_multicast ? 1u : 0u;
    c->t2o_fv = t2o_fv;
    c->t2o_prio = t2o_prio;
    c->transport = transport;
    c->watchdog_us = eip_class1_watchdog_us(o2t_api, timeout_mult);
    /* Arm at Forward Open so a connection that never sends I/O is still
     * reclaimed. o2t_seen stays 0: until the first O->T the timer is
     * max(watchdog, 10s). After that packet, watchdog_us applies. */
    c->last_rx_ns = eip_now_ns();
    c->o2t_seen = 0;
    c->last_tx_ns = 0;
    c->originator_ip = s->rr_originator_ip;
    if (t2o_multicast) {
        uint32_t mcast_ip = eip_multicast_addr(s);
        c->peer_ip = mcast_ip;
        c->peer_udp_port = EIP_UDP_IO_PORT_DEFAULT;
        c->t2o_dst_fixed = 1;
        s->rr_reply_t2o_sockaddr = 1;
        s->rr_reply_t2o_ip = mcast_ip;
        s->rr_reply_t2o_port = EIP_UDP_IO_PORT_DEFAULT;
    } else if (s->rr_originator_ip != 0) {
        /* P2P T->O always targets the TCP peer (Originator); CPF 0x8001
         * supplies only sin_port (0 or absent -> UDP 2222). */
        c->peer_ip = s->rr_originator_ip;
        c->peer_udp_port = (s->rr_t2o_sockaddr && s->rr_t2o_port != 0)
                               ? s->rr_t2o_port
                               : EIP_UDP_IO_PORT_DEFAULT;
        c->t2o_dst_fixed = 1;
    }

    /* Success reply is 30 bytes for both standard and Large Forward Open. */
    size_t need = 30u;
    if (!resp || resp_cap < need) {
        s->rr_reply_t2o_sockaddr = 0;
        s->rr_reply_t2o_ip = 0;
        s->rr_reply_t2o_port = 0;
        memset(c, 0, sizeof(*c));
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_NO_BUFFER,
                           conn_serial, orig_vendor, orig_serial, 0);
        return 0;
    }
    /* Apply configuration data only once the connection is accepted. */
    if (cfg_present && s->config_data && cfg_len == s->config_size) {
        memcpy(s->config_data, cfg_data, cfg_len);
    }
    size_t r = 0;
    resp[r++] = (uint8_t)(service | CIP_SVC_REPLY);
    resp[r++] = 0;
    resp[r++] = CIP_STATUS_SUCCESS;
    resp[r++] = 0;
    eip_wr_le32(resp + r, o2t_id);
    r += 4;
    eip_wr_le32(resp + r, t2o_id);
    r += 4;
    eip_wr_le16(resp + r, conn_serial);
    r += 2;
    eip_wr_le16(resp + r, orig_vendor);
    r += 2;
    eip_wr_le32(resp + r, orig_serial);
    r += 4;
    eip_wr_le32(resp + r, o2t_api);
    r += 4;
    eip_wr_le32(resp + r, t2o_api);
    r += 4;
    resp[r++] = 0; /* application reply size */
    resp[r++] = 0; /* reserved */
    *resp_len = r;
    return 0;
}

int eip_cm_forward_close(eip_stack_t *s, const uint8_t *data, size_t len,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    uint8_t service = CIP_SVC_FORWARD_CLOSE;
    if (len < 10) {
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_PARAM_ERROR, 0, 0,
                           0, 0);
        return 0;
    }
    /* priority/tick + timeout, then serial/vendor/serial */
    uint16_t conn_serial = eip_rd_le16(data + 2);
    uint16_t vendor = eip_rd_le16(data + 4);
    uint32_t orig_serial = eip_rd_le32(data + 6);

    int slot = -1;
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *c = &s->class1[i];
        if (!c->in_use) {
            continue;
        }
        if (c->conn_serial == conn_serial && c->vendor_id == vendor &&
            c->originator_serial == orig_serial) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        LOG_WARN("ethernetip",
                 "Forward Close rejected: connection not found serial=0x%04x "
                 "vendor=0x%04x orig=0x%08x",
                 conn_serial, vendor, orig_serial);
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_CONN_NOT_FOUND,
                           conn_serial, vendor, orig_serial, 0);
        return 0;
    }

    /* Triad match is not enough when both addresses are known. A different
     * TCP/TLS peer leaves the connection up: General 0x0F, no additional
     * status, then the triad and a zero application reply. Peer 0 (mock)
     * or an originator recorded as 0 skips the check. */
    {
        eip_class1_conn_t *c = &s->class1[slot];
        uint32_t closer = s->rr_originator_ip;
        if (closer != 0 && c->originator_ip != 0 && closer != c->originator_ip) {
            LOG_WARN("ethernetip",
                     "Forward Close rejected: peer %u.%u.%u.%u is not "
                     "originator %u.%u.%u.%u serial=0x%04x vendor=0x%04x "
                     "orig=0x%08x",
                     (closer >> 24) & 0xff, (closer >> 16) & 0xff,
                     (closer >> 8) & 0xff, closer & 0xff,
                     (c->originator_ip >> 24) & 0xff,
                     (c->originator_ip >> 16) & 0xff,
                     (c->originator_ip >> 8) & 0xff, c->originator_ip & 0xff,
                     conn_serial, vendor, orig_serial);
            if (resp_cap < 14) {
                *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_NO_BUFFER,
                                   conn_serial, vendor, orig_serial, 0);
                return 0;
            }
            size_t r = 0;
            resp[r++] = (uint8_t)(service | CIP_SVC_REPLY);
            resp[r++] = 0;
            resp[r++] = CIP_STATUS_PRIVILEGE;
            resp[r++] = 0; /* no additional status */
            eip_wr_le16(resp + r, conn_serial);
            r += 2;
            eip_wr_le16(resp + r, vendor);
            r += 2;
            eip_wr_le32(resp + r, orig_serial);
            r += 4;
            resp[r++] = 0; /* application reply size */
            resp[r++] = 0;
            *resp_len = r;
            return 0;
        }
        eip_class1_close_conn(s, c);
    }

    if (resp_cap < 14) {
        *resp_len = cm_err(resp, resp_cap, service, CIP_EXT_NO_BUFFER,
                           conn_serial, vendor, orig_serial, 0);
        return 0;
    }
    size_t r = 0;
    resp[r++] = (uint8_t)(service | CIP_SVC_REPLY);
    resp[r++] = 0;
    resp[r++] = CIP_STATUS_SUCCESS;
    resp[r++] = 0;
    eip_wr_le16(resp + r, conn_serial);
    r += 2;
    eip_wr_le16(resp + r, vendor);
    r += 2;
    eip_wr_le32(resp + r, orig_serial);
    r += 4;
    resp[r++] = 0; /* app reply size */
    resp[r++] = 0;
    *resp_len = r;
    return 0;
}
